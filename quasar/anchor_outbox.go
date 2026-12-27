// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"hanzo.ai/ha/quasarha"
)

const (
	outboxWALFileName     = "anchor.outbox.wal"
	outboxCursorFileName  = "anchor.outbox.cursor"
	outboxWALMagic        = uint32(0x515A414F) // "QZAO"
	outboxCursorMagic     = uint32(0x515A4143) // "QZAC"
	outboxCursorRecLen    = 48                 // [magic:4][crc32:4][seq:8][receiptID:32]
	outboxCursorSyncBatch = 32
	maxOutboxRecordLen    = 16 * 1024 * 1024

	// ZAPOpAnchorOutboxRecord is the native binary ZAP opcode wrapping each
	// persisted economic/PoAI anchor receipt in the append-only outbox WAL.
	ZAPOpAnchorOutboxRecord uint16 = 0x3E

	defaultOutboxInitialBackoff = 5 * time.Millisecond
	defaultOutboxMaxBackoff     = 500 * time.Millisecond
)

// ReceiptID returns the deterministic 32-byte idempotency key for an
// AnchorEvent so retries, WAL replays, and crash recoveries never double-settle.
func (e AnchorEvent) ReceiptID() [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("hanzo/quasar/anchor-receipt/v1:"))
	var hdr [24]byte
	binary.BigEndian.PutUint64(hdr[0:8], e.TargetChainID)
	binary.BigEndian.PutUint64(hdr[8:16], e.Epoch)
	binary.BigEndian.PutUint64(hdr[16:24], e.Height)
	_, _ = h.Write(hdr[:])
	_, _ = h.Write([]byte(e.Domain))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(e.StateHash[:])
	_, _ = h.Write(e.Cert.FinalityDigest)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// AnchorSettler settles an economic/PoAI AnchorEvent idempotently by receiptID.
// Returning a non-nil error triggers bounded exponential-backoff replay without
// dropping the receipt.
type AnchorSettler interface {
	Settle(ctx context.Context, receiptID [32]byte, event AnchorEvent) error
}

// AnchorSettlerFunc adapts a function into an AnchorSettler.
type AnchorSettlerFunc func(ctx context.Context, receiptID [32]byte, event AnchorEvent) error

func (f AnchorSettlerFunc) Settle(ctx context.Context, receiptID [32]byte, event AnchorEvent) error {
	if f == nil {
		return nil
	}
	return f(ctx, receiptID, event)
}

type observerSettler struct {
	obs AnchorObserver
}

func (s observerSettler) Settle(_ context.Context, _ [32]byte, event AnchorEvent) error {
	if s.obs != nil {
		s.obs.OnFinalized(event)
	}
	return nil
}

// OutboxStats reports durable outbox delivery and idempotency counters.
type OutboxStats struct {
	Enqueued         uint64
	Settled          uint64
	Deduplicated     uint64
	DuplicateAcks    uint64
	Retries          uint64
	BackpressureHits uint64
	Dropped          uint64 // always 0 — lossy drops are forbidden
	Pending          int
	Saturated        bool
	SettledSeq       uint64
	AckedHeight      uint64
}

// DurableOutboxConfig configures a DurableAnchorOutbox.
type DurableOutboxConfig struct {
	// Dir enables disk-backed append-only pure-binary ZAP WAL + fsync +
	// persisted binary replay cursor. When empty, the outbox operates purely in
	// memory with an unbounded queue (still zero drops, idempotent).
	Dir string
	// Settler receives ordered, idempotent settlement calls. If nil and
	// Observer is non-nil, Observer is wrapped automatically.
	Settler AnchorSettler
	// Observer is an optional fallback when Settler is nil.
	Observer AnchorObserver
	// SoftCapacity is the optional backpressure watermark (default 256).
	// Exceeding SoftCapacity NEVER drops receipts; it increments BackpressureHits
	// and fires OnBackpressure reactively.
	SoftCapacity int
	// OnBackpressure is invoked reactively whenever pending count >= SoftCapacity.
	OnBackpressure func(pending int, softCapacity int)
	// ReactiveOnly disables timer-based retry backoff completely: on settlement
	// error (e.g. L1 partition), the worker parks on the reactive notify channel
	// until TriggerFlush / NotifyReconnected / Ack / Enqueue wakes it.
	ReactiveOnly bool
	// InitialBackoff and MaxBackoff bound retry delays when ReactiveOnly is false.
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
}

type outboxItem struct {
	seq       uint64
	receiptID [32]byte
	event     AnchorEvent
}

// DurableAnchorOutbox is a zero-drop, disk-backed, idempotent replay outbox
// for Quasar economic/PoAI anchor receipts.
//
// Invariants:
//   - OnFinalized/Enqueue NEVER drops on saturation (unbounded queue backed by
//     append-only pure-binary ZAP WAL with fsync when Dir != "").
//   - Every receipt is deduplicated by deterministic ReceiptID both in memory
//     and across process restarts via an append-only CRC32-framed binary cursor.
//   - Transient sink failures trigger exponential backoff retries; receipts
//     advance the persisted cursor ONLY after Settle returns nil.
type DurableAnchorOutbox struct {
	dir            string
	settler        AnchorSettler
	softCapacity   int
	onBackpressure func(pending int, softCapacity int)
	reactiveOnly   bool
	initialBackoff time.Duration
	maxBackoff     time.Duration

	mu                 sync.Mutex
	walFile            *os.File
	cursorFile         *os.File
	cursorDirty        int
	nextSeq            uint64
	settledSeq         uint64
	maxDurableHeight   uint64
	unflushedMinHeight uint64
	unflushedMaxHeight uint64
	queue              []outboxItem
	queuedIDs          map[[32]byte]struct{}
	settledIDs         map[[32]byte]struct{}
	closed             bool

	enqueued         atomic.Uint64
	settled          atomic.Uint64
	deduplicated     atomic.Uint64
	duplicateAcks    atomic.Uint64
	retries          atomic.Uint64
	backpressureHits atomic.Uint64

	notify  chan struct{}
	drained chan struct{} // closed and replaced whenever pending hits 0
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	once    sync.Once
}

// NewDurableAnchorOutbox opens (or recovers) a durable pure-binary ZAP outbox
// and starts its background replay worker.
func NewDurableAnchorOutbox(cfg DurableOutboxConfig) (*DurableAnchorOutbox, error) {
	settler := cfg.Settler
	if settler == nil && cfg.Observer != nil {
		settler = observerSettler{obs: cfg.Observer}
	}
	softCap := cfg.SoftCapacity
	if softCap <= 0 {
		softCap = 256
	}
	initBO := cfg.InitialBackoff
	if initBO <= 0 {
		initBO = defaultOutboxInitialBackoff
	}
	maxBO := cfg.MaxBackoff
	if maxBO <= 0 {
		maxBO = defaultOutboxMaxBackoff
	}
	if maxBO < initBO {
		maxBO = initBO
	}

	ctx, cancel := context.WithCancel(context.Background())
	o := &DurableAnchorOutbox{
		dir:            cfg.Dir,
		settler:        settler,
		softCapacity:   softCap,
		onBackpressure: cfg.OnBackpressure,
		reactiveOnly:   cfg.ReactiveOnly,
		initialBackoff: initBO,
		maxBackoff:     maxBO,
		queuedIDs:      make(map[[32]byte]struct{}),
		settledIDs:     make(map[[32]byte]struct{}),
		notify:         make(chan struct{}, 1),
		drained:        make(chan struct{}),
		ctx:            ctx,
		cancel:         cancel,
	}
	close(o.drained)

	if cfg.Dir != "" {
		if err := os.MkdirAll(cfg.Dir, 0o750); err != nil {
			cancel()
			return nil, fmt.Errorf("quasar outbox: mkdir %q: %w", cfg.Dir, err)
		}
		if err := o.recoverFromDisk(); err != nil {
			cancel()
			return nil, err
		}
		walPath := filepath.Join(cfg.Dir, outboxWALFileName)
		wf, err := os.OpenFile(walPath, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o640)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("quasar outbox: open wal: %w", err)
		}
		curPath := filepath.Join(cfg.Dir, outboxCursorFileName)
		cf, err := os.OpenFile(curPath, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o640)
		if err != nil {
			_ = wf.Close()
			cancel()
			return nil, fmt.Errorf("quasar outbox: open cursor: %w", err)
		}
		o.walFile = wf
		o.cursorFile = cf
	}

	hasPending := len(o.queue) > 0
	o.wg.Add(1)
	go o.worker()
	if hasPending {
		o.signal()
	}
	return o, nil
}

// OnFinalized implements AnchorObserver with zero drops and idempotent
// persistence to the binary ZAP outbox WAL.
func (o *DurableAnchorOutbox) OnFinalized(event AnchorEvent) {
	_ = o.Enqueue(event)
}

// Enqueue durably persists event (with fsync when Dir != "") and schedules it
// for ordered, idempotent settlement. Enqueue never drops on saturation.
func (o *DurableAnchorOutbox) Enqueue(event AnchorEvent) error {
	rid := event.ReceiptID()

	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return ErrClosed
	}
	if _, ok := o.settledIDs[rid]; ok {
		o.mu.Unlock()
		o.deduplicated.Add(1)
		return nil
	}
	if _, ok := o.queuedIDs[rid]; ok {
		o.mu.Unlock()
		o.deduplicated.Add(1)
		return nil
	}

	seq := o.nextSeq + 1
	item := outboxItem{
		seq:       seq,
		receiptID: rid,
		event:     event,
	}

	if o.walFile != nil {
		if err := appendOutboxWALRecord(o.walFile, &item); err != nil {
			o.mu.Unlock()
			return fmt.Errorf("quasar outbox: append wal: %w", err)
		}
	}

	o.nextSeq = seq
	wasEmpty := len(o.queue) == 0
	o.queue = append(o.queue, item)
	o.queuedIDs[rid] = struct{}{}
	if wasEmpty {
		o.drained = make(chan struct{})
	}
	pendingNow := len(o.queue)
	saturated := pendingNow >= o.softCapacity
	o.mu.Unlock()

	o.enqueued.Add(1)
	if saturated {
		o.backpressureHits.Add(1)
		if o.onBackpressure != nil {
			o.onBackpressure(pendingNow, o.softCapacity)
		}
	}
	o.signal()
	return nil
}

// TriggerFlush wakes the reactive replay worker immediately (e.g. on L1
// reconnect or external ACK) without waiting for any timer.
func (o *DurableAnchorOutbox) TriggerFlush() {
	o.signal()
}

// NotifyReconnected signals the outbox that L1 connectivity has recovered so
// unacked receipts replay immediately in FIFO order.
func (o *DurableAnchorOutbox) NotifyReconnected() {
	o.signal()
}

// Ack durably acknowledges receiptID in the replay cursor and removes it from
// pending. Duplicate ACKs are idempotent no-ops tracked via DuplicateAcks.
func (o *DurableAnchorOutbox) Ack(receiptID [32]byte) error {
	o.mu.Lock()
	if _, already := o.settledIDs[receiptID]; already {
		o.mu.Unlock()
		o.duplicateAcks.Add(1)
		return nil
	}
	seq := o.settledSeq
	var itemHeight uint64
	idx := -1
	for i, ent := range o.queue {
		if ent.receiptID == receiptID {
			seq = ent.seq
			itemHeight = ent.event.Height
			idx = i
			break
		}
	}
	if o.cursorFile != nil {
		if err := appendOutboxCursorRecord(o.cursorFile, seq, receiptID); err != nil {
			o.mu.Unlock()
			return err
		}
		if err := o.cursorFile.Sync(); err != nil {
			o.mu.Unlock()
			return err
		}
		o.promoteFlushedLocked()
	}
	if itemHeight > o.maxDurableHeight {
		o.maxDurableHeight = itemHeight
	}
	if seq > o.settledSeq {
		o.settledSeq = seq
	}
	o.settledIDs[receiptID] = struct{}{}
	delete(o.queuedIDs, receiptID)
	if idx >= 0 {
		copy(o.queue[idx:], o.queue[idx+1:])
		o.queue[len(o.queue)-1] = outboxItem{}
		o.queue = o.queue[:len(o.queue)-1]
	}
	if len(o.queue) == 0 {
		o.queue = nil
		select {
		case <-o.drained:
		default:
			close(o.drained)
		}
	}
	o.mu.Unlock()

	o.settled.Add(1)
	o.signal()
	return nil
}

// Saturated reports whether pending count has reached SoftCapacity.
func (o *DurableAnchorOutbox) Saturated() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.queue) >= o.softCapacity
}

// AcknowledgedAnchorHeight returns the lowest durably acknowledged contiguous
// anchor height. No unacknowledged or unflushed anchor exists at or below this
// height, so consensus WAL compaction MUST NOT advance past it.
func (o *DurableAnchorOutbox) AcknowledgedAnchorHeight() uint64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.ackedHeightLocked()
}

func (o *DurableAnchorOutbox) ackedHeightLocked() uint64 {
	watermark := o.maxDurableHeight
	if o.unflushedMinHeight > 0 && o.unflushedMinHeight-1 < watermark {
		watermark = o.unflushedMinHeight - 1
	}
	for _, item := range o.queue {
		if item.event.Height == 0 {
			return 0
		}
		if item.event.Height-1 < watermark {
			watermark = item.event.Height - 1
		}
	}
	return watermark
}

func (o *DurableAnchorOutbox) promoteFlushedLocked() {
	if o.unflushedMaxHeight > o.maxDurableHeight {
		o.maxDurableHeight = o.unflushedMaxHeight
	}
	o.unflushedMinHeight = 0
	o.unflushedMaxHeight = 0
	o.cursorDirty = 0
}

func (o *DurableAnchorOutbox) signal() {
	select {
	case o.notify <- struct{}{}:
	default:
	}
}

func (o *DurableAnchorOutbox) worker() {
	defer o.wg.Done()
	backoff := o.initialBackoff

	for {
		item, ok := o.peekNext()
		if !ok {
			o.flushCursor()
			select {
			case <-o.notify:
				continue
			case <-o.ctx.Done():
				return
			}
		}

		// Deliver via settler; on failure, flush prior cursor progress, back off,
		// and retry without dropping.
		var err error
		if o.settler != nil {
			err = o.settler.Settle(o.ctx, item.receiptID, item.event)
		}
		if err != nil {
			o.flushCursor()
			if o.ctx.Err() != nil {
				return
			}
			o.retries.Add(1)
			if o.reactiveOnly {
				select {
				case <-o.notify:
					continue
				case <-o.ctx.Done():
					return
				}
			}
			timer := time.NewTimer(backoff)
			select {
			case <-o.notify:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				backoff = o.initialBackoff
			case <-timer.C:
				backoff *= 2
				if backoff > o.maxBackoff {
					backoff = o.maxBackoff
				}
			case <-o.ctx.Done():
				timer.Stop()
				return
			}
			continue
		}

		backoff = o.initialBackoff
		if err := o.markSettled(item); err != nil {
			if o.ctx.Err() != nil {
				return
			}
			o.retries.Add(1)
			continue
		}
		o.settled.Add(1)
	}
}

func (o *DurableAnchorOutbox) peekNext() (outboxItem, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.queue) == 0 {
		return outboxItem{}, false
	}
	return o.queue[0], true
}

func (o *DurableAnchorOutbox) flushCursor() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.cursorFile != nil && o.cursorDirty > 0 {
		if err := o.cursorFile.Sync(); err == nil {
			o.promoteFlushedLocked()
		}
	}
}

func (o *DurableAnchorOutbox) markSettled(item outboxItem) error {
	o.mu.Lock()
	defer o.mu.Unlock()

	if o.cursorFile != nil {
		if err := appendOutboxCursorRecord(o.cursorFile, item.seq, item.receiptID); err != nil {
			return err
		}
		if item.event.Height > 0 {
			if o.unflushedMinHeight == 0 || item.event.Height < o.unflushedMinHeight {
				o.unflushedMinHeight = item.event.Height
			}
			if item.event.Height > o.unflushedMaxHeight {
				o.unflushedMaxHeight = item.event.Height
			}
		}
		o.cursorDirty++
		if o.cursorDirty >= outboxCursorSyncBatch || len(o.queue) <= 1 {
			if err := o.cursorFile.Sync(); err != nil {
				return err
			}
			o.promoteFlushedLocked()
		}
	} else if item.event.Height > o.maxDurableHeight {
		o.maxDurableHeight = item.event.Height
	}

	if item.seq > o.settledSeq {
		o.settledSeq = item.seq
	}
	o.settledIDs[item.receiptID] = struct{}{}
	delete(o.queuedIDs, item.receiptID)
	if len(o.queue) > 0 && o.queue[0].seq == item.seq {
		o.queue[0] = outboxItem{} // clear references for GC
		o.queue = o.queue[1:]
	}
	if len(o.queue) == 0 {
		o.queue = nil
		select {
		case <-o.drained:
		default:
			close(o.drained)
		}
	}
	return nil
}

// WaitDrained blocks until all currently enqueued receipts have been settled
// or ctx is cancelled.
func (o *DurableAnchorOutbox) WaitDrained(ctx context.Context) error {
	for {
		o.mu.Lock()
		if len(o.queue) == 0 {
			o.mu.Unlock()
			return nil
		}
		ch := o.drained
		o.mu.Unlock()

		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Stats returns a point-in-time snapshot of outbox metrics.
func (o *DurableAnchorOutbox) Stats() OutboxStats {
	o.mu.Lock()
	pending := len(o.queue)
	saturated := pending >= o.softCapacity
	settledSeq := o.settledSeq
	ackedHeight := o.ackedHeightLocked()
	o.mu.Unlock()
	return OutboxStats{
		Enqueued:         o.enqueued.Load(),
		Settled:          o.settled.Load(),
		Deduplicated:     o.deduplicated.Load(),
		DuplicateAcks:    o.duplicateAcks.Load(),
		Retries:          o.retries.Load(),
		BackpressureHits: o.backpressureHits.Load(),
		Dropped:          0,
		Pending:          pending,
		Saturated:        saturated,
		SettledSeq:       settledSeq,
		AckedHeight:      ackedHeight,
	}
}

// Close stops the replay worker, fsyncs both cursor and WAL files, and closes
// them cleanly. Any unsettled records remain durably on disk for replay on restart.
func (o *DurableAnchorOutbox) Close() error {
	var closeErr error
	o.once.Do(func() {
		o.mu.Lock()
		o.closed = true
		o.mu.Unlock()

		o.cancel()
		o.wg.Wait()

		o.mu.Lock()
		if o.cursorFile != nil {
			if err := o.cursorFile.Sync(); err == nil {
				o.promoteFlushedLocked()
			}
			if err := o.cursorFile.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
			o.cursorFile = nil
		}
		if o.walFile != nil {
			_ = o.walFile.Sync()
			if err := o.walFile.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
			o.walFile = nil
		}
		o.mu.Unlock()
	})
	return closeErr
}

// CloseAndDrain waits for pending receipts to finish settling (bounded by ctx)
// before stopping the worker and closing the WAL.
func (o *DurableAnchorOutbox) CloseAndDrain(ctx context.Context) error {
	_ = o.WaitDrained(ctx)
	return o.Close()
}

// --- Pure binary ZAP WAL & append-only binary cursor persistence (ZERO JSON) ---

func encodeOutboxItemPayload(item *outboxItem) []byte {
	dst := make([]byte, 0, 256)
	dst = binary.BigEndian.AppendUint64(dst, item.seq)
	dst = append(dst, item.receiptID[:]...)
	dst = binary.BigEndian.AppendUint64(dst, item.event.TargetChainID)
	dst = appendString(dst, string(item.event.Domain))
	dst = binary.BigEndian.AppendUint64(dst, item.event.Epoch)
	dst = binary.BigEndian.AppendUint64(dst, item.event.Height)
	dst = append(dst, item.event.StateHash[:]...)
	dst = appendQuasarCert(dst, &item.event.Cert)
	return dst
}

func decodeOutboxItemPayload(raw []byte) (outboxItem, error) {
	r := binReader{b: raw}
	var item outboxItem
	var err error
	if item.seq, err = r.u64(); err != nil {
		return item, err
	}
	if item.receiptID, err = r.hash32(); err != nil {
		return item, err
	}
	if item.event.TargetChainID, err = r.u64(); err != nil {
		return item, err
	}
	dom, err := r.str()
	if err != nil {
		return item, err
	}
	item.event.Domain = quasarha.Domain(dom)
	if item.event.Epoch, err = r.u64(); err != nil {
		return item, err
	}
	if item.event.Height, err = r.u64(); err != nil {
		return item, err
	}
	if item.event.StateHash, err = r.hash32(); err != nil {
		return item, err
	}
	if item.event.Cert, err = readQuasarCert(&r); err != nil {
		return item, err
	}
	return item, nil
}

func encodeOutboxZAPFrame(item *outboxItem) ([]byte, error) {
	msg, err := encodeZAPRaw(ZAPOpAnchorOutboxRecord, encodeOutboxItemPayload(item))
	if err != nil {
		return nil, err
	}
	raw := msg.Bytes()
	out := make([]byte, len(raw))
	copy(out, raw)
	return out, nil
}

func decodeOutboxZAPFrame(frame []byte) (outboxItem, error) {
	msg, err := zapParseOutbox(frame)
	if err != nil {
		return outboxItem{}, err
	}
	payload, err := decodeZAPRaw(msg)
	if err != nil {
		return outboxItem{}, err
	}
	return decodeOutboxItemPayload(payload)
}

func appendOutboxWALRecord(f *os.File, item *outboxItem) error {
	zapFrame, err := encodeOutboxZAPFrame(item)
	if err != nil {
		return err
	}
	buf := make([]byte, 12+len(zapFrame))
	binary.BigEndian.PutUint32(buf[0:4], outboxWALMagic)
	binary.BigEndian.PutUint32(buf[4:8], uint32(len(zapFrame)))
	binary.BigEndian.PutUint32(buf[8:12], crc32.ChecksumIEEE(zapFrame))
	copy(buf[12:], zapFrame)

	if _, err := f.Write(buf); err != nil {
		return err
	}
	return f.Sync()
}

func appendOutboxCursorRecord(f *os.File, seq uint64, receiptID [32]byte) error {
	var rec [outboxCursorRecLen]byte
	binary.BigEndian.PutUint32(rec[0:4], outboxCursorMagic)
	binary.BigEndian.PutUint64(rec[8:16], seq)
	copy(rec[16:48], receiptID[:])
	binary.BigEndian.PutUint32(rec[4:8], crc32.ChecksumIEEE(rec[8:48]))
	_, err := f.Write(rec[:])
	return err
}

func readOutboxCursor(dir string) (uint64, map[[32]byte]struct{}, error) {
	settled := make(map[[32]byte]struct{})
	f, err := os.Open(filepath.Join(dir, outboxCursorFileName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, settled, nil
		}
		return 0, nil, err
	}
	defer f.Close()

	br := bufio.NewReaderSize(f, 64*1024)
	var (
		rec        [outboxCursorRecLen]byte
		settledSeq uint64
	)
	for {
		if _, err := io.ReadFull(br, rec[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break // clean EOF or torn trailing cursor record
			}
			return 0, nil, err
		}
		if binary.BigEndian.Uint32(rec[0:4]) != outboxCursorMagic {
			break
		}
		if crc32.ChecksumIEEE(rec[8:48]) != binary.BigEndian.Uint32(rec[4:8]) {
			break
		}
		seq := binary.BigEndian.Uint64(rec[8:16])
		var rid [32]byte
		copy(rid[:], rec[16:48])
		if seq > settledSeq {
			settledSeq = seq
		}
		settled[rid] = struct{}{}
	}
	return settledSeq, settled, nil
}

func (o *DurableAnchorOutbox) recoverFromDisk() error {
	settledSeq, settledIDs, err := readOutboxCursor(o.dir)
	if err != nil {
		return err
	}
	o.settledSeq = settledSeq
	o.nextSeq = settledSeq
	o.settledIDs = settledIDs

	walPath := filepath.Join(o.dir, outboxWALFileName)
	f, err := os.Open(walPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("quasar outbox: open wal for recovery: %w", err)
	}
	defer f.Close()

	br := bufio.NewReaderSize(f, 64*1024)
	var hdr [12]byte
	for {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break // clean EOF or torn tail record
			}
			return fmt.Errorf("quasar outbox: read wal header: %w", err)
		}
		magic := binary.BigEndian.Uint32(hdr[0:4])
		n := binary.BigEndian.Uint32(hdr[4:8])
		wantCRC := binary.BigEndian.Uint32(hdr[8:12])
		if magic != outboxWALMagic || n == 0 || n > maxOutboxRecordLen {
			break // torn tail
		}
		frame := make([]byte, n)
		if _, err := io.ReadFull(br, frame); err != nil {
			break // torn tail
		}
		if crc32.ChecksumIEEE(frame) != wantCRC {
			break // torn tail
		}
		item, err := decodeOutboxZAPFrame(frame)
		if err != nil {
			break
		}
		if item.seq > o.nextSeq {
			o.nextSeq = item.seq
		}
		if _, done := o.settledIDs[item.receiptID]; done {
			if item.event.Height > o.maxDurableHeight {
				o.maxDurableHeight = item.event.Height
			}
			continue
		}
		if _, dup := o.queuedIDs[item.receiptID]; dup {
			continue
		}
		o.queue = append(o.queue, item)
		o.queuedIDs[item.receiptID] = struct{}{}
	}
	if len(o.queue) > 0 {
		o.drained = make(chan struct{})
	}
	return nil
}

// Compile-time interface checks.
var (
	_ AnchorObserver   = (*DurableAnchorOutbox)(nil)
	_ AnchorAckTracker = (*DurableAnchorOutbox)(nil)
)

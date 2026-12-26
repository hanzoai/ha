// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

import (
	"bufio"
	"context"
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
	outboxEventsFileName = "anchor_events.wal"
	outboxAcksFileName   = "anchor_acks.wal"
	outboxEventMagic     = uint32(0x48414F45) // "HAOE"
	outboxAckMagic       = uint32(0x48414F41) // "HAOA"
	maxOutboxFrameLen    = 16 * 1024 * 1024

	defaultOutboxMinBackoff = 10 * time.Millisecond
	defaultOutboxMaxBackoff = 1 * time.Second
)

type outboxEntry struct {
	seq   uint64
	key   string
	event AnchorEvent
}

// AnchorOutbox is a crash-safe, replayable FIFO outbox for Quasar AnchorEvents.
// When dir is non-empty, every Append and Ack is CRC32-framed and fsynced to
// disk BEFORE returning, surviving process crashes without dropping events or
// losing settlement acknowledgements. When dir is empty, it operates as a
// growable in-memory deduplicated FIFO backlog that never silently drops events.
type AnchorOutbox struct {
	mu             sync.Mutex
	dir            string
	eventsFile     *os.File
	acksFile       *os.File
	nextSeq        uint64
	ackedWatermark uint64
	ackedCount     uint64
	pending        []outboxEntry
	head           int
	seenKeys       map[string]struct{}
	ackedKeys      map[string]struct{}
	ackedSeqs      map[uint64]struct{}
	closed         bool
}

// OpenAnchorOutbox opens (or creates) a durable AnchorOutbox in dir.
// If dir is empty, an in-memory growable FIFO outbox is returned.
func OpenAnchorOutbox(dir string) (*AnchorOutbox, error) {
	o := &AnchorOutbox{
		dir:       dir,
		nextSeq:   1,
		seenKeys:  make(map[string]struct{}),
		ackedKeys: make(map[string]struct{}),
		ackedSeqs: make(map[uint64]struct{}),
	}
	if dir == "" {
		return o, nil
	}

	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("quasar: mkdir anchor outbox dir %q: %w", dir, err)
	}

	eventsPath := filepath.Join(dir, outboxEventsFileName)
	acksPath := filepath.Join(dir, outboxAcksFileName)

	eventsFile, events, err := openAndReadOutboxEvents(eventsPath)
	if err != nil {
		return nil, err
	}
	acksFile, acks, err := openAndReadOutboxAcks(acksPath)
	if err != nil {
		_ = eventsFile.Close()
		return nil, err
	}
	// Ensure directory entries for newly created WAL files are durable.
	if df, derr := os.Open(dir); derr == nil {
		_ = df.Sync()
		_ = df.Close()
	}

	o.eventsFile = eventsFile
	o.acksFile = acksFile

	for _, a := range acks {
		if _, dup := o.ackedKeys[a.key]; !dup {
			o.ackedKeys[a.key] = struct{}{}
			o.ackedCount++
		}
		o.seenKeys[a.key] = struct{}{}
		if a.seq > 0 {
			o.ackedSeqs[a.seq] = struct{}{}
			if a.seq >= o.nextSeq {
				o.nextSeq = a.seq + 1
			}
		}
	}
	o.advanceWatermarkLocked()

	for _, rec := range events {
		if rec.seq >= o.nextSeq {
			o.nextSeq = rec.seq + 1
		}
		if _, acked := o.ackedKeys[rec.key]; acked {
			continue
		}
		if _, seen := o.seenKeys[rec.key]; seen {
			continue
		}
		o.seenKeys[rec.key] = struct{}{}
		o.pending = append(o.pending, rec)
	}

	return o, nil
}

// Append durably records ev in the outbox (fsynced before returning when
// disk-backed) and enqueues it for FIFO delivery. Duplicate events matching an
// already-seen or already-acked IdempotencyKey are ignored idempotently.
func (o *AnchorOutbox) Append(ev AnchorEvent) (bool, error) {
	key := ev.IdempotencyKey()

	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return false, ErrClosed
	}
	if _, exists := o.seenKeys[key]; exists {
		return false, nil
	}

	seq := o.nextSeq
	if o.eventsFile != nil {
		if err := writeOutboxEventFrame(o.eventsFile, seq, key, &ev); err != nil {
			return false, err
		}
	}

	o.nextSeq = seq + 1
	o.seenKeys[key] = struct{}{}
	o.pending = append(o.pending, outboxEntry{
		seq:   seq,
		key:   key,
		event: ev,
	})
	return true, nil
}

// Peek returns the oldest unacknowledged AnchorEvent and its idempotency key
// without removing it from the outbox.
func (o *AnchorOutbox) Peek() (AnchorEvent, string, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.head >= len(o.pending) {
		return AnchorEvent{}, "", false
	}
	item := o.pending[o.head]
	return item.event, item.key, true
}

// Ack durably persists the acknowledgement of key (fsynced before returning
// when disk-backed), removes it from the pending FIFO queue, and advances the
// contiguous ack watermark. Repeated Acks for the same key are idempotent.
func (o *AnchorOutbox) Ack(key string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return ErrClosed
	}
	if _, already := o.ackedKeys[key]; already {
		return nil
	}

	idx := -1
	var seq uint64
	if o.head < len(o.pending) && o.pending[o.head].key == key {
		idx = o.head
		seq = o.pending[o.head].seq
	} else {
		for i := o.head; i < len(o.pending); i++ {
			if o.pending[i].key == key {
				idx = i
				seq = o.pending[i].seq
				break
			}
		}
	}
	if idx < 0 {
		return fmt.Errorf("quasar: anchor outbox ack unknown key %q", key)
	}

	if o.acksFile != nil {
		if err := writeOutboxAckFrame(o.acksFile, seq, key); err != nil {
			return err
		}
	}

	o.ackedKeys[key] = struct{}{}
	o.ackedCount++
	if seq > 0 {
		o.ackedSeqs[seq] = struct{}{}
		o.advanceWatermarkLocked()
	}

	if idx == o.head {
		o.pending[o.head] = outboxEntry{}
		o.head++
		if o.head == len(o.pending) {
			o.pending = o.pending[:0]
			o.head = 0
		} else if o.head >= 1024 && o.head*2 >= len(o.pending) {
			n := copy(o.pending, o.pending[o.head:])
			clear(o.pending[n:])
			o.pending = o.pending[:n]
			o.head = 0
		}
	} else {
		copy(o.pending[idx:], o.pending[idx+1:])
		o.pending[len(o.pending)-1] = outboxEntry{}
		o.pending = o.pending[:len(o.pending)-1]
	}
	return nil
}

func (o *AnchorOutbox) advanceWatermarkLocked() {
	for {
		next := o.ackedWatermark + 1
		if _, ok := o.ackedSeqs[next]; !ok {
			return
		}
		delete(o.ackedSeqs, next)
		o.ackedWatermark = next
	}
}

// Pending returns the number of unacknowledged events currently in the outbox.
func (o *AnchorOutbox) Pending() int {
	o.mu.Lock()
	n := len(o.pending) - o.head
	o.mu.Unlock()
	return n
}

// AckedCount returns the total number of uniquely acknowledged events.
func (o *AnchorOutbox) AckedCount() uint64 {
	o.mu.Lock()
	n := o.ackedCount
	o.mu.Unlock()
	return n
}

// AckedWatermark returns the highest contiguous sequence number acknowledged.
func (o *AnchorOutbox) AckedWatermark() uint64 {
	o.mu.Lock()
	w := o.ackedWatermark
	o.mu.Unlock()
	return w
}

// IsAcked reports whether key has been durably acknowledged.
func (o *AnchorOutbox) IsAcked(key string) bool {
	o.mu.Lock()
	_, ok := o.ackedKeys[key]
	o.mu.Unlock()
	return ok
}

// Close syncs and closes the underlying WAL files.
func (o *AnchorOutbox) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return nil
	}
	o.closed = true
	var firstErr error
	if o.eventsFile != nil {
		_ = o.eventsFile.Sync()
		if err := o.eventsFile.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		o.eventsFile = nil
	}
	if o.acksFile != nil {
		_ = o.acksFile.Sync()
		if err := o.acksFile.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		o.acksFile = nil
	}
	return firstErr
}

// DurableAnchorDispatcher implements AnchorObserver atop an AnchorOutbox,
// durably persisting every finalized AnchorEvent before returning and replaying
// unacknowledged events in strict FIFO order with bounded exponential backoff.
type DurableAnchorDispatcher struct {
	outbox    *AnchorOutbox
	deliver   func(AnchorEvent) error
	notifyCh  chan struct{}
	stopCh    chan struct{}
	wg        sync.WaitGroup
	once      sync.Once
	delivered atomic.Uint64

	backoffMu  sync.RWMutex
	minBackoff time.Duration
	maxBackoff time.Duration

	errMu   sync.RWMutex
	lastErr error

	idleMu sync.Mutex
	idleCh chan struct{}
}

// NewDurableAnchorDispatcher opens (or creates) a crash-safe AnchorOutbox at
// dir and launches the FIFO replay worker calling deliver. Every event appended
// via OnFinalized or Enqueue is fsynced before returning, deduplicated by
// IdempotencyKey, retried with bounded exponential backoff on delivery failure,
// and fsync-acked once deliver returns nil.
func NewDurableAnchorDispatcher(dir string, deliver func(AnchorEvent) error) (*DurableAnchorDispatcher, error) {
	if deliver == nil {
		return nil, errors.New("quasar: durable anchor dispatcher deliver function is required")
	}
	outbox, err := OpenAnchorOutbox(dir)
	if err != nil {
		return nil, err
	}
	d := &DurableAnchorDispatcher{
		outbox:     outbox,
		deliver:    deliver,
		notifyCh:   make(chan struct{}, 1),
		stopCh:     make(chan struct{}),
		minBackoff: defaultOutboxMinBackoff,
		maxBackoff: defaultOutboxMaxBackoff,
		idleCh:     make(chan struct{}),
	}
	d.wg.Add(1)
	go d.run()
	return d, nil
}

// SetBackoff configures the initial and maximum retry backoff bounds for failed
// deliveries.
func (d *DurableAnchorDispatcher) SetBackoff(initial, max time.Duration) {
	if initial <= 0 {
		initial = defaultOutboxMinBackoff
	}
	if max < initial {
		max = initial
	}
	d.backoffMu.Lock()
	d.minBackoff = initial
	d.maxBackoff = max
	d.backoffMu.Unlock()
}

func (d *DurableAnchorDispatcher) backoffBounds() (time.Duration, time.Duration) {
	d.backoffMu.RLock()
	minB, maxB := d.minBackoff, d.maxBackoff
	d.backoffMu.RUnlock()
	return minB, maxB
}

func (d *DurableAnchorDispatcher) setLastError(err error) {
	d.errMu.Lock()
	d.lastErr = err
	d.errMu.Unlock()
}

// LastError returns the most recent delivery or persistence error observed.
func (d *DurableAnchorDispatcher) LastError() error {
	d.errMu.RLock()
	err := d.lastErr
	d.errMu.RUnlock()
	return err
}

// OnFinalized implements AnchorObserver by durably persisting event before
// returning. Any persistence error is recorded and inspectable via LastError.
func (d *DurableAnchorDispatcher) OnFinalized(event AnchorEvent) {
	if err := d.Enqueue(event); err != nil {
		d.setLastError(err)
	}
}

// Enqueue durably persists event (fsynced before returning), deduplicates by
// IdempotencyKey, and schedules FIFO delivery.
func (d *DurableAnchorDispatcher) Enqueue(event AnchorEvent) error {
	added, err := d.outbox.Append(event)
	if err != nil {
		return err
	}
	if added {
		select {
		case d.notifyCh <- struct{}{}:
		default:
		}
	}
	return nil
}

// Pending returns the number of unacknowledged events remaining in the outbox.
func (d *DurableAnchorDispatcher) Pending() int {
	return d.outbox.Pending()
}

// Delivered returns the number of events successfully delivered and acked by
// this dispatcher instance.
func (d *DurableAnchorDispatcher) Delivered() uint64 {
	return d.delivered.Load()
}

// AckedWatermark returns the durable contiguous acknowledged sequence watermark.
func (d *DurableAnchorDispatcher) AckedWatermark() uint64 {
	return d.outbox.AckedWatermark()
}

// WaitIdle blocks until all currently queued events are delivered and durably
// acknowledged, ctx expires, or the dispatcher is closed.
func (d *DurableAnchorDispatcher) WaitIdle(ctx context.Context) error {
	for {
		d.idleMu.Lock()
		if d.outbox.Pending() == 0 {
			d.idleMu.Unlock()
			return nil
		}
		ch := d.idleCh
		d.idleMu.Unlock()

		select {
		case <-ch:
		case <-d.stopCh:
			if d.outbox.Pending() == 0 {
				return nil
			}
			return ErrClosed
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (d *DurableAnchorDispatcher) notifyIdle() {
	d.idleMu.Lock()
	close(d.idleCh)
	d.idleCh = make(chan struct{})
	d.idleMu.Unlock()
}

func (d *DurableAnchorDispatcher) run() {
	defer d.wg.Done()
	minB, maxB := d.backoffBounds()
	backoff := minB

	for {
		select {
		case <-d.stopCh:
			return
		default:
		}

		ev, key, ok := d.outbox.Peek()
		if !ok {
			d.notifyIdle()
			select {
			case <-d.notifyCh:
				continue
			case <-d.stopCh:
				return
			}
		}

		if err := d.deliver(ev); err != nil {
			d.setLastError(err)
			minB, maxB = d.backoffBounds()
			if backoff < minB {
				backoff = minB
			}
			timer := time.NewTimer(backoff)
			select {
			case <-timer.C:
			case <-d.stopCh:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				return
			}
			backoff *= 2
			if backoff > maxB {
				backoff = maxB
			}
			continue
		}

		if err := d.outbox.Ack(key); err != nil {
			d.setLastError(err)
			minB, maxB = d.backoffBounds()
			timer := time.NewTimer(minB)
			select {
			case <-timer.C:
			case <-d.stopCh:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				return
			}
			continue
		}

		minB, _ = d.backoffBounds()
		backoff = minB
		d.delivered.Add(1)
		if d.outbox.Pending() == 0 {
			d.notifyIdle()
		}
	}
}

// Close stops the replay worker promptly (preserving any unacknowledged events
// durably on disk for restart replay) and closes the outbox WAL files.
func (d *DurableAnchorDispatcher) Close() error {
	var closeErr error
	d.once.Do(func() {
		close(d.stopCh)
		d.wg.Wait()
		d.notifyIdle()
		closeErr = d.outbox.Close()
	})
	return closeErr
}

// --- Binary WAL framing and AnchorEvent codecs ---

func appendAnchorEvent(dst []byte, ev *AnchorEvent) []byte {
	dst = binary.BigEndian.AppendUint64(dst, ev.TargetChainID)
	dst = appendString(dst, string(ev.Domain))
	dst = binary.BigEndian.AppendUint64(dst, ev.Epoch)
	dst = binary.BigEndian.AppendUint64(dst, ev.Height)
	dst = append(dst, ev.StateHash[:]...)
	dst = appendQuasarCert(dst, &ev.Cert)
	return dst
}

func readAnchorEvent(r *binReader) (AnchorEvent, error) {
	var ev AnchorEvent
	var err error
	if ev.TargetChainID, err = r.u64(); err != nil {
		return ev, err
	}
	dom, err := r.str()
	if err != nil {
		return ev, err
	}
	ev.Domain = quasarha.Domain(dom)
	if ev.Epoch, err = r.u64(); err != nil {
		return ev, err
	}
	if ev.Height, err = r.u64(); err != nil {
		return ev, err
	}
	if ev.StateHash, err = r.hash32(); err != nil {
		return ev, err
	}
	if ev.Cert, err = readQuasarCert(r); err != nil {
		return ev, err
	}
	return ev, nil
}

func writeFramedSync(f *os.File, magic uint32, buildPayload func(buf []byte) []byte) error {
	bp := getFrameBuf(4096)
	defer putFrameBuf(bp)

	buf := *bp
	buf = append(buf, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	buf = buildPayload(buf)
	payload := buf[12:]
	binary.BigEndian.PutUint32(buf[0:4], magic)
	binary.BigEndian.PutUint32(buf[4:8], uint32(len(payload)))
	binary.BigEndian.PutUint32(buf[8:12], crc32.ChecksumIEEE(payload))
	*bp = buf

	pos, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	if _, err := f.Write(buf); err != nil {
		_ = f.Truncate(pos)
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return nil
}

func writeOutboxEventFrame(f *os.File, seq uint64, key string, ev *AnchorEvent) error {
	return writeFramedSync(f, outboxEventMagic, func(buf []byte) []byte {
		buf = binary.BigEndian.AppendUint64(buf, seq)
		buf = appendString(buf, key)
		return appendAnchorEvent(buf, ev)
	})
}

func writeOutboxAckFrame(f *os.File, seq uint64, key string) error {
	return writeFramedSync(f, outboxAckMagic, func(buf []byte) []byte {
		buf = binary.BigEndian.AppendUint64(buf, seq)
		return appendString(buf, key)
	})
}

type outboxAckRecord struct {
	seq uint64
	key string
}

func openAndReadOutboxEvents(path string) (*os.File, []outboxEntry, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o640)
	if err != nil {
		return nil, nil, fmt.Errorf("quasar: open anchor outbox events %q: %w", path, err)
	}
	var entries []outboxEntry
	validEnd, err := scanFramedFile(f, outboxEventMagic, func(payload []byte) error {
		r := binReader{b: payload}
		seq, err := r.u64()
		if err != nil {
			return err
		}
		key, err := r.str()
		if err != nil {
			return err
		}
		ev, err := readAnchorEvent(&r)
		if err != nil {
			return err
		}
		if key == "" {
			key = ev.IdempotencyKey()
		}
		entries = append(entries, outboxEntry{seq: seq, key: key, event: ev})
		return nil
	})
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("quasar: read anchor outbox events %q: %w", path, err)
	}
	if err := trimAndSeekEnd(f, validEnd); err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, entries, nil
}

func openAndReadOutboxAcks(path string) (*os.File, []outboxAckRecord, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o640)
	if err != nil {
		return nil, nil, fmt.Errorf("quasar: open anchor outbox acks %q: %w", path, err)
	}
	var acks []outboxAckRecord
	validEnd, err := scanFramedFile(f, outboxAckMagic, func(payload []byte) error {
		r := binReader{b: payload}
		seq, err := r.u64()
		if err != nil {
			return err
		}
		key, err := r.str()
		if err != nil {
			return err
		}
		if key == "" {
			return errors.New("empty ack key")
		}
		acks = append(acks, outboxAckRecord{seq: seq, key: key})
		return nil
	})
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("quasar: read anchor outbox acks %q: %w", path, err)
	}
	if err := trimAndSeekEnd(f, validEnd); err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, acks, nil
}

func scanFramedFile(f *os.File, wantMagic uint32, onPayload func(payload []byte) error) (int64, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	br := bufio.NewReaderSize(f, 64*1024)
	var (
		validEnd int64
		hdr      [12]byte
	)
	for {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			return validEnd, err
		}
		magic := binary.BigEndian.Uint32(hdr[0:4])
		length := binary.BigEndian.Uint32(hdr[4:8])
		wantCRC := binary.BigEndian.Uint32(hdr[8:12])
		if magic != wantMagic || length > maxOutboxFrameLen {
			break // Ignore corrupt/torn tail after crash.
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(br, payload); err != nil {
			break
		}
		if crc32.ChecksumIEEE(payload) != wantCRC {
			break
		}
		if err := onPayload(payload); err != nil {
			break
		}
		validEnd += 12 + int64(length)
	}
	return validEnd, nil
}

func trimAndSeekEnd(f *os.File, validEnd int64) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Size() > validEnd {
		if err := f.Truncate(validEnd); err != nil {
			return err
		}
		if err := f.Sync(); err != nil {
			return err
		}
	}
	_, err = f.Seek(validEnd, io.SeekStart)
	return err
}

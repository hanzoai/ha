// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasarkeeper

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hanzo.ai/ha/kine"
	"hanzo.ai/ha/quasar"
)

// zkWireClient is a lightweight synchronous binary ZooKeeper protocol client
// (protocol version 0, uncompressed) used for high-speed znode export and
// byte-for-byte pre-cutover verification against legacy ClickHouse Keeper.
type zkWireClient struct {
	conn net.Conn
	xid  int32
}

func dialZKWire(addr string, timeout time.Duration) (*zkWireClient, error) {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	var w wireWriter
	w.writeInt32(ProtoVersionDefault)
	w.writeInt64(0)
	w.writeInt32(30000)
	w.writeInt64(0)
	var pwd [PasswordLength]byte
	w.writeBytes(pwd[:])
	w.writeBool(true) // readOnly allowed
	if _, err := conn.Write(w.framed()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	respFrame, err := readFrame(conn)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	wr := newWireReader(respFrame)
	proto, err := wr.readInt32()
	if err != nil || proto == ProtoVersionReject {
		_ = conn.Close()
		return nil, fmt.Errorf("quasarkeeper: zk handshake rejected (proto=%d, err=%v)", proto, err)
	}
	_ = conn.SetDeadline(time.Time{})
	return &zkWireClient{conn: conn}, nil
}

func (c *zkWireClient) close() {
	if c == nil || c.conn == nil {
		return
	}
	var w wireWriter
	w.writeInt32(int32(CloseXID32))
	w.writeInt32(int32(OpClose))
	_ = c.conn.SetWriteDeadline(time.Now().Add(time.Second))
	_, _ = c.conn.Write(w.framed())
	_ = c.conn.Close()
}

func (c *zkWireClient) roundTrip(op OpNum, writeBody func(*wireWriter)) (ErrorCode, int64, *wireReader, error) {
	c.xid++
	xid := c.xid
	var w wireWriter
	w.writeInt32(xid)
	w.writeInt32(int32(op))
	if writeBody != nil {
		writeBody(&w)
	}
	_ = c.conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := c.conn.Write(w.framed()); err != nil {
		return ErrZConnectionLoss, 0, nil, err
	}
	for {
		frame, err := readFrame(c.conn)
		if err != nil {
			return ErrZConnectionLoss, 0, nil, err
		}
		wr := newWireReader(frame)
		rxid, err := wr.readInt32()
		if err != nil {
			return ErrZMarshallingError, 0, nil, err
		}
		zxid, err := wr.readInt64()
		if err != nil {
			return ErrZMarshallingError, 0, nil, err
		}
		errRaw, err := wr.readInt32()
		if err != nil {
			return ErrZMarshallingError, 0, nil, err
		}
		if int64(rxid) == WatchXID || int64(rxid) == PingXID {
			continue
		}
		if rxid != xid {
			return ErrZMarshallingError, zxid, nil, fmt.Errorf("unexpected xid %d want %d", rxid, xid)
		}
		return ErrorCode(errRaw), zxid, wr, nil
	}
}

func (c *zkWireClient) get(path string) ([]byte, Stat, ErrorCode, error) {
	code, _, wr, err := c.roundTrip(OpGet, func(w *wireWriter) {
		w.writeString(path)
		w.writeBool(false)
	})
	if err != nil || code != ErrZOK {
		return nil, Stat{}, code, err
	}
	data, err := wr.readBytes()
	if err != nil {
		return nil, Stat{}, ErrZMarshallingError, err
	}
	st, err := wr.readStat()
	if err != nil {
		return nil, Stat{}, ErrZMarshallingError, err
	}
	return data, st, ErrZOK, nil
}

func (c *zkWireClient) list(path string) ([]string, Stat, ErrorCode, error) {
	code, _, wr, err := c.roundTrip(OpList, func(w *wireWriter) {
		w.writeString(path)
		w.writeBool(false)
	})
	if err != nil || code != ErrZOK {
		return nil, Stat{}, code, err
	}
	children, err := wr.readStrings()
	if err != nil {
		return nil, Stat{}, ErrZMarshallingError, err
	}
	st, err := wr.readStat()
	if err != nil {
		return nil, Stat{}, ErrZMarshallingError, err
	}
	return children, st, ErrZOK, nil
}

// ExportStats summarizes a live ZooKeeper/ClickHouse Keeper tree export.
type ExportStats struct {
	PersistentNodes int
	SkippedEphNodes int
	TotalDataBytes  int64
	MaxZxid         int64
	Duration        time.Duration
}

// ExportSubtree walks rootPath on a live ZooKeeper / ClickHouse Keeper server
// using concurrent worker sessions and returns all persistent znodes (skipping
// ephemeral session nodes) sorted parent-before-child.
func ExportSubtree(ctx context.Context, addr, rootPath string, workers int) ([]ZNode, ExportStats, error) {
	if workers <= 0 {
		workers = 16
	}
	rootClean, ok := normalizePath(rootPath)
	if !ok {
		return nil, ExportStats{}, fmt.Errorf("quasarkeeper: invalid root path %q", rootPath)
	}
	start := time.Now()

	var (
		qMu      sync.Mutex
		qCond    = sync.NewCond(&qMu)
		queue    = []string{rootClean}
		inFlight int
		aborted  bool
		firstErr error

		resMu      sync.Mutex
		nodes      = make([]ZNode, 0, 65536)
		skippedEph atomic.Int64
		totalBytes atomic.Int64
		maxZxid    atomic.Int64
	)

	updateMaxZxid := func(v int64) {
		for {
			cur := maxZxid.Load()
			if v <= cur {
				return
			}
			if maxZxid.CompareAndSwap(cur, v) {
				return
			}
		}
	}

	setErr := func(err error) {
		qMu.Lock()
		if firstErr == nil {
			firstErr = err
			aborted = true
		}
		qCond.Broadcast()
		qMu.Unlock()
	}

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cli, err := dialZKWire(addr, 10*time.Second)
			if err != nil {
				setErr(fmt.Errorf("dial source keeper %s: %w", addr, err))
				return
			}
			defer cli.close()

			for {
				if ctx.Err() != nil {
					setErr(ctx.Err())
					return
				}
				qMu.Lock()
				for len(queue) == 0 && inFlight > 0 && !aborted {
					qCond.Wait()
				}
				if aborted || (len(queue) == 0 && inFlight == 0) {
					qMu.Unlock()
					return
				}
				p := queue[len(queue)-1]
				queue = queue[:len(queue)-1]
				inFlight++
				qMu.Unlock()

				data, st, code, err := cli.get(p)
				if err != nil {
					// One transparent reconnect attempt on transient socket reset.
					cli.close()
					cli, err = dialZKWire(addr, 10*time.Second)
					if err != nil {
						qMu.Lock()
						inFlight--
						qCond.Broadcast()
						qMu.Unlock()
						setErr(fmt.Errorf("redial source keeper %s on %s: %w", addr, p, err))
						return
					}
					data, st, code, err = cli.get(p)
				}
				if err != nil {
					qMu.Lock()
					inFlight--
					qCond.Broadcast()
					qMu.Unlock()
					setErr(fmt.Errorf("get %s: %w", p, err))
					return
				}

				if code == ErrZNoNode {
					qMu.Lock()
					inFlight--
					qCond.Broadcast()
					qMu.Unlock()
					continue
				}
				if code != ErrZOK {
					qMu.Lock()
					inFlight--
					qCond.Broadcast()
					qMu.Unlock()
					setErr(fmt.Errorf("get %s returned zk error %d", p, code))
					return
				}

				if st.EphemeralOwner != 0 {
					skippedEph.Add(1)
					qMu.Lock()
					inFlight--
					qCond.Broadcast()
					qMu.Unlock()
					continue
				}

				updateMaxZxid(st.Czxid)
				updateMaxZxid(st.Mzxid)
				updateMaxZxid(st.Pzxid)

				var children []string
				if st.NumChildren > 0 {
					var lcode ErrorCode
					children, _, lcode, err = cli.list(p)
					if err != nil {
						qMu.Lock()
						inFlight--
						qCond.Broadcast()
						qMu.Unlock()
						setErr(fmt.Errorf("list %s: %w", p, err))
						return
					}
					if lcode != ErrZOK && lcode != ErrZNoNode {
						qMu.Lock()
						inFlight--
						qCond.Broadcast()
						qMu.Unlock()
						setErr(fmt.Errorf("list %s returned zk error %d", p, lcode))
						return
					}
				}

				seq := st.Cversion
				for _, ch := range children {
					if s, hasSeq := parseTrailingSeq10(ch); hasSeq && s+1 > seq {
						seq = s + 1
					}
				}

				resMu.Lock()
				nodes = append(nodes, ZNode{
					Path:       p,
					Data:       data,
					Stat:       st,
					SeqCounter: seq,
				})
				resMu.Unlock()
				totalBytes.Add(int64(len(data)))

				qMu.Lock()
				for _, ch := range children {
					queue = append(queue, joinPath(p, ch))
				}
				inFlight--
				qCond.Broadcast()
				qMu.Unlock()
			}
		}()
	}
	wg.Wait()

	if firstErr != nil {
		return nil, ExportStats{}, firstErr
	}

	// Sort parent-before-child by path depth then lexicographically.
	sort.Slice(nodes, func(i, j int) bool {
		di := strings.Count(nodes[i].Path, "/")
		dj := strings.Count(nodes[j].Path, "/")
		if di != dj {
			return di < dj
		}
		return nodes[i].Path < nodes[j].Path
	})

	stats := ExportStats{
		PersistentNodes: len(nodes),
		SkippedEphNodes: int(skippedEph.Load()),
		TotalDataBytes:  totalBytes.Load(),
		MaxZxid:         maxZxid.Load(),
		Duration:        time.Since(start),
	}
	return nodes, stats, nil
}

// ImportBatchesZAP streams nodes in chunked ImportBatch mutations directly over
// native Pure-PQ binary ZAP (`ZAPOpClientApplyBatch = 0x39`) into a running
// Quasar Keeper's ZAP listener (e.g. `zap+pq://host:9234`), committing every
// chunk through 3-node BLS-12-381 + ML-DSA-65 Quasar consensus with zero HTTP.
func ImportBatchesZAP(ctx context.Context, zapEndpoint string, tlsCfg *tls.Config, purePQ bool, nodes []ZNode, maxZxid int64, batchSize int) (int, error) {
	if batchSize <= 0 {
		batchSize = 2000
	}
	ep := strings.TrimSpace(zapEndpoint)
	lower := strings.ToLower(ep)
	switch {
	case strings.HasPrefix(lower, "zap+pq://"):
		purePQ = true
		ep = strings.TrimRight(ep[len("zap+pq://"):], "/")
	case strings.HasPrefix(lower, "zap://"):
		if purePQ {
			return 0, errors.New("quasarkeeper: plain zap:// is forbidden when purePQ=true; use zap+pq://")
		}
		ep = strings.TrimRight(ep[len("zap://"):], "/")
	}
	if ep == "" {
		return 0, errors.New("quasarkeeper: empty ZAP target address")
	}
	if purePQ && tlsCfg == nil {
		return 0, kine.ErrPQConfigRequired
	}

	cli, err := quasar.DialZAPClient(quasar.ZAPClientConfig{
		TargetAddr: ep,
		TLSConfig:  tlsCfg,
		PurePQ:     purePQ,
	})
	if err != nil {
		return 0, fmt.Errorf("quasarkeeper: dial Pure-PQ ZAP %s: %w", ep, err)
	}
	defer cli.Close()

	batches := 0
	for start := 0; start < len(nodes); start += batchSize {
		end := start + batchSize
		if end > len(nodes) {
			end = len(nodes)
		}
		isLast := end == len(nodes)
		mut := Mutation{
			Kind: MutImportBatch,
			ImportBatch: &ImportBatch{
				Nodes:   nodes[start:end],
				MaxZxid: maxZxid,
				Compact: isLast,
			},
		}
		raw, err := json.Marshal(mut)
		if err != nil {
			return batches, err
		}
		batchCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		resp, err := cli.Apply(batchCtx, raw, true)
		cancel()
		if err != nil {
			return batches, fmt.Errorf("zap apply batch %d (%d..%d): %w", batches, start, end, err)
		}
		if !resp.OK {
			return batches, fmt.Errorf("zap apply batch %d rejected: %s", batches, resp.Err)
		}
		batches++
	}
	return batches, nil
}

// ImportBatchesHTTP streams nodes in chunked gzipped ImportBatch requests to
// a running Quasar Keeper admin endpoint (/admin/import-batch), committing
// every chunk through 3-node BLS-12-381 + ML-DSA-65 Quasar consensus.
// Prefer ImportBatchesZAP (`zap+pq://host:9234`) for zero-HTTP migrations.
func ImportBatchesHTTP(ctx context.Context, adminURL string, nodes []ZNode, maxZxid int64, batchSize int) (int, error) {
	if batchSize <= 0 {
		batchSize = 2000
	}
	endpoint := strings.TrimRight(adminURL, "/") + "/admin/import-batch"
	client := &http.Client{Timeout: 60 * time.Second}

	batches := 0
	for start := 0; start < len(nodes); start += batchSize {
		end := start + batchSize
		if end > len(nodes) {
			end = len(nodes)
		}
		isLast := end == len(nodes)
		batch := ImportBatch{
			Nodes:   nodes[start:end],
			MaxZxid: maxZxid,
			Compact: isLast,
		}
		raw, err := json.Marshal(batch)
		if err != nil {
			return batches, err
		}
		var gzBuf bytes.Buffer
		gw, err := gzip.NewWriterLevel(&gzBuf, gzip.BestSpeed)
		if err != nil {
			return batches, err
		}
		if _, err := gw.Write(raw); err != nil {
			return batches, err
		}
		if err := gw.Close(); err != nil {
			return batches, err
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(gzBuf.Bytes()))
		if err != nil {
			return batches, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Encoding", "gzip")
		resp, err := client.Do(req)
		if err != nil {
			return batches, fmt.Errorf("post batch %d (%d..%d): %w", batches, start, end, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return batches, fmt.Errorf("post batch %d HTTP %d: %s", batches, resp.StatusCode, strings.TrimSpace(string(body)))
		}
		batches++
	}
	return batches, nil
}

// VerifySpotChecks compares sample znode payloads and stats byte-for-byte
// between exported source nodes and a live Quasar Keeper TCP :9181 endpoint.
func VerifySpotChecks(addr string, nodes []ZNode, maxSamples int) (int, error) {
	if maxSamples <= 0 {
		maxSamples = 50
	}
	cli, err := dialZKWire(addr, 10*time.Second)
	if err != nil {
		return 0, fmt.Errorf("dial target %s: %w", addr, err)
	}
	defer cli.close()

	var candidates []ZNode
	for _, n := range nodes {
		if strings.HasSuffix(n.Path, "/metadata") ||
			strings.HasSuffix(n.Path, "/log") ||
			strings.HasSuffix(n.Path, "/block_numbers") ||
			strings.Contains(n.Path, "/task_queue/ddl") {
			candidates = append(candidates, n)
			if len(candidates) >= maxSamples {
				break
			}
		}
	}
	if len(candidates) == 0 && len(nodes) > 0 {
		limit := maxSamples
		if limit > len(nodes) {
			limit = len(nodes)
		}
		candidates = nodes[:limit]
	}

	checked := 0
	for _, want := range candidates {
		gotData, gotStat, code, err := cli.get(want.Path)
		if err != nil {
			return checked, fmt.Errorf("verify get %s on %s: %w", want.Path, addr, err)
		}
		if code != ErrZOK {
			return checked, fmt.Errorf("verify %s on %s: got zk error %d", want.Path, addr, code)
		}
		if !bytes.Equal(gotData, want.Data) {
			return checked, fmt.Errorf("verify %s on %s: data mismatch (got %d bytes, want %d bytes)", want.Path, addr, len(gotData), len(want.Data))
		}
		if gotStat.Version != want.Stat.Version {
			return checked, fmt.Errorf("verify %s on %s: version mismatch (got %d, want %d)", want.Path, addr, gotStat.Version, want.Stat.Version)
		}
		checked++
	}
	return checked, nil
}

// QueryFourLetterWord sends a 4-letter admin command (ruok, mntr, isro, stat)
// to addr and returns the raw response.
func QueryFourLetterWord(addr, cmd string, timeout time.Duration) (string, error) {
	if len(cmd) != 4 {
		return "", errors.New("quasarkeeper: 4lw command must be 4 bytes")
	}
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	var b [4]byte
	copy(b[:], cmd)
	_ = binary.BigEndian.Uint32(b[:])
	if _, err := conn.Write(b[:]); err != nil {
		return "", err
	}
	out, err := io.ReadAll(conn)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

import (
	"sort"
	"time"
)

const (
	// maxRetainedLogBytes bounds the in-memory catch-up log. A follower that
	// trails by more than the retained window is served a snapshot instead.
	maxRetainedLogBytes = 128 << 20
	// maxRetainedLogAge drops catch-up entries older than any follower is
	// expected to need them.
	maxRetainedLogAge = 10 * time.Minute
)

// retainedLog is the contiguous tail of committed entries served to lagging
// followers. It is guarded by Quasar.mu.
type retainedLog struct {
	base    uint64 // height immediately preceding entries[0]
	entries []CommittedEntry
	bytes   int
}

// entrySize is the retained size of ent: payloads plus its quorum certificate.
func entrySize(ent *CommittedEntry) int {
	n := len(ent.Payload) + len(ent.Cert.FinalityDigest) + len(ent.Cert.AggregateBLS) + 256
	for _, p := range ent.Batch {
		n += len(p)
	}
	for id, sig := range ent.Cert.MLDSASigs {
		n += len(id) + len(sig)
	}
	return n
}

// push appends ent, then drops the oldest entries until the log fits
// maxRetainedLogBytes and none is older than maxRetainedLogAge at now. The
// newest entry is always kept.
func (l *retainedLog) push(ent CommittedEntry, now time.Time) {
	l.entries = append(l.entries, ent)
	l.bytes += entrySize(&ent)
	cutoff := now.Add(-maxRetainedLogAge).UnixMilli()
	drop := 0
	for drop < len(l.entries)-1 && (l.bytes > maxRetainedLogBytes || l.entries[drop].TimestampMs < cutoff) {
		l.bytes -= entrySize(&l.entries[drop])
		l.base = l.entries[drop].Height
		l.entries[drop] = CommittedEntry{}
		drop++
	}
	l.entries = l.entries[drop:]
}

// reset empties the log so that the next pushed entry follows base.
func (l *retainedLog) reset(base uint64) {
	l.base = base
	l.entries = nil
	l.bytes = 0
}

// last returns the newest retained entry.
func (l *retainedLog) last() (CommittedEntry, bool) {
	if len(l.entries) == 0 {
		return CommittedEntry{}, false
	}
	return l.entries[len(l.entries)-1], true
}

// after returns retained entries with Height > from, bounded to
// syncMaxEntriesPerRPC entries and syncMaxBytesPerRPC bytes per call. ok is
// false when from precedes the retained window and a snapshot is required.
func (l *retainedLog) after(from uint64) (out []CommittedEntry, hasMore, ok bool) {
	if from < l.base {
		return nil, false, false
	}
	start := sort.Search(len(l.entries), func(i int) bool { return l.entries[i].Height > from })
	size := 0
	for i := start; i < len(l.entries); i++ {
		sz := entrySize(&l.entries[i])
		if len(out) >= syncMaxEntriesPerRPC || (len(out) > 0 && size+sz > syncMaxBytesPerRPC) {
			return out, true, true
		}
		out = append(out, l.entries[i])
		size += sz
	}
	return out, false, true
}

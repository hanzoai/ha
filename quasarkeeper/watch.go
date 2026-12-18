// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasarkeeper

import (
	"strings"
	"sync"
)

// WatchSink delivers an asynchronous WatchNotification to a connected client.
type WatchSink func(WatchNotification)

type watchManager struct {
	mu sync.Mutex

	sinks map[int64]WatchSink

	// One-shot watches: path -> set of sessionIDs.
	dataWatches  map[string]map[int64]struct{}
	childWatches map[string]map[int64]struct{}

	// Persistent watches (ZooKeeper 3.6+ / ClickHouse Keeper AddWatch / SetWatch2).
	persistWatches    map[string]map[int64]struct{}
	persistRecWatches map[string]map[int64]struct{}

	// Reverse index: sessionID -> set of watched paths for O(watches) cleanup on disconnect.
	sessionData       map[int64]map[string]struct{}
	sessionChild      map[int64]map[string]struct{}
	sessionPersist    map[int64]map[string]struct{}
	sessionPersistRec map[int64]map[string]struct{}
}

func newWatchManager() *watchManager {
	return &watchManager{
		sinks:             make(map[int64]WatchSink),
		dataWatches:       make(map[string]map[int64]struct{}),
		childWatches:      make(map[string]map[int64]struct{}),
		persistWatches:    make(map[string]map[int64]struct{}),
		persistRecWatches: make(map[string]map[int64]struct{}),
		sessionData:       make(map[int64]map[string]struct{}),
		sessionChild:      make(map[int64]map[string]struct{}),
		sessionPersist:    make(map[int64]map[string]struct{}),
		sessionPersistRec: make(map[int64]map[string]struct{}),
	}
}

func (w *watchManager) registerSession(sessionID int64, sink WatchSink) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.sinks[sessionID] = sink
}

func (w *watchManager) unregisterSession(sessionID int64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.sinks, sessionID)
	clearSessionMap(w.sessionData, w.dataWatches, sessionID)
	clearSessionMap(w.sessionChild, w.childWatches, sessionID)
	clearSessionMap(w.sessionPersist, w.persistWatches, sessionID)
	clearSessionMap(w.sessionPersistRec, w.persistRecWatches, sessionID)
}

func clearSessionMap(rev map[int64]map[string]struct{}, fwd map[string]map[int64]struct{}, sid int64) {
	paths, ok := rev[sid]
	if !ok {
		return
	}
	for p := range paths {
		if set, exists := fwd[p]; exists {
			delete(set, sid)
			if len(set) == 0 {
				delete(fwd, p)
			}
		}
	}
	delete(rev, sid)
}

func addWatchEntry(fwd map[string]map[int64]struct{}, rev map[int64]map[string]struct{}, path string, sid int64) {
	if fwd[path] == nil {
		fwd[path] = make(map[int64]struct{})
	}
	fwd[path][sid] = struct{}{}
	if rev[sid] == nil {
		rev[sid] = make(map[string]struct{})
	}
	rev[sid][path] = struct{}{}
}

func removeWatchEntry(fwd map[string]map[int64]struct{}, rev map[int64]map[string]struct{}, path string, sid int64) bool {
	removed := false
	if set, ok := fwd[path]; ok {
		if _, exists := set[sid]; exists {
			delete(set, sid)
			removed = true
		}
		if len(set) == 0 {
			delete(fwd, path)
		}
	}
	if set, ok := rev[sid]; ok {
		delete(set, path)
		if len(set) == 0 {
			delete(rev, sid)
		}
	}
	return removed
}

func (w *watchManager) addDataWatch(sessionID int64, path string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.sinks[sessionID]; !ok {
		return
	}
	addWatchEntry(w.dataWatches, w.sessionData, path, sessionID)
}

func (w *watchManager) addChildWatch(sessionID int64, path string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.sinks[sessionID]; !ok {
		return
	}
	addWatchEntry(w.childWatches, w.sessionChild, path, sessionID)
}

func (w *watchManager) addPersistentWatch(sessionID int64, path string, recursive bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.sinks[sessionID]; !ok {
		return
	}
	if recursive {
		addWatchEntry(w.persistRecWatches, w.sessionPersistRec, path, sessionID)
	} else {
		addWatchEntry(w.persistWatches, w.sessionPersist, path, sessionID)
	}
}

func (w *watchManager) checkWatch(sessionID int64, path string, watchType int32) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, hasData := w.dataWatches[path][sessionID]
	_, hasChild := w.childWatches[path][sessionID]
	_, hasPersist := w.persistWatches[path][sessionID]
	_, hasPersistRec := w.persistRecWatches[path][sessionID]
	switch watchType {
	case 0: // Children
		return hasChild
	case 1: // Data
		return hasData
	case 3: // Persistent
		return hasPersist
	case 4: // PersistentRecursive
		return hasPersistRec
	default: // Any (2)
		return hasData || hasChild || hasPersist || hasPersistRec
	}
}

func (w *watchManager) removeWatch(sessionID int64, path string, watchType int32) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch watchType {
	case 0: // Children
		return removeWatchEntry(w.childWatches, w.sessionChild, path, sessionID)
	case 1: // Data
		return removeWatchEntry(w.dataWatches, w.sessionData, path, sessionID)
	case 3: // Persistent
		return removeWatchEntry(w.persistWatches, w.sessionPersist, path, sessionID)
	case 4: // PersistentRecursive
		return removeWatchEntry(w.persistRecWatches, w.sessionPersistRec, path, sessionID)
	default: // Any (2)
		r1 := removeWatchEntry(w.dataWatches, w.sessionData, path, sessionID)
		r2 := removeWatchEntry(w.childWatches, w.sessionChild, path, sessionID)
		r3 := removeWatchEntry(w.persistWatches, w.sessionPersist, path, sessionID)
		r4 := removeWatchEntry(w.persistRecWatches, w.sessionPersistRec, path, sessionID)
		return r1 || r2 || r3 || r4
	}
}

func (w *watchManager) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	total := 0
	for _, m := range w.dataWatches {
		total += len(m)
	}
	for _, m := range w.childWatches {
		total += len(m)
	}
	for _, m := range w.persistWatches {
		total += len(m)
	}
	for _, m := range w.persistRecWatches {
		total += len(m)
	}
	return total
}

type pendingWatchDelivery struct {
	sink WatchSink
	note WatchNotification
}

// fire dispatches all watches matching triggers. Sinks are invoked AFTER
// releasing w.mu so a slow/closing connection can never deadlock watch updates.
func (w *watchManager) fire(triggers []WatchTrigger) {
	if len(triggers) == 0 {
		return
	}
	var deliveries []pendingWatchDelivery

	w.mu.Lock()
	for _, tr := range triggers {
		sent := make(map[int64]struct{})
		deliver := func(sid int64, ev WatchEventType) {
			if _, dup := sent[sid]; dup {
				return
			}
			if sink, ok := w.sinks[sid]; ok && sink != nil {
				sent[sid] = struct{}{}
				deliveries = append(deliveries, pendingWatchDelivery{
					sink: sink,
					note: WatchNotification{
						Type:  ev,
						State: StateSyncConnected,
						Path:  tr.Path,
					},
				})
			}
		}

		switch tr.Type {
		case EventCreated, EventChanged:
			if sids, ok := w.dataWatches[tr.Path]; ok {
				for sid := range sids {
					deliver(sid, tr.Type)
					if rev, ok := w.sessionData[sid]; ok {
						delete(rev, tr.Path)
						if len(rev) == 0 {
							delete(w.sessionData, sid)
						}
					}
				}
				delete(w.dataWatches, tr.Path)
			}
		case EventDeleted:
			if sids, ok := w.dataWatches[tr.Path]; ok {
				for sid := range sids {
					deliver(sid, EventDeleted)
					if rev, ok := w.sessionData[sid]; ok {
						delete(rev, tr.Path)
						if len(rev) == 0 {
							delete(w.sessionData, sid)
						}
					}
				}
				delete(w.dataWatches, tr.Path)
			}
			if sids, ok := w.childWatches[tr.Path]; ok {
				for sid := range sids {
					deliver(sid, EventDeleted)
					if rev, ok := w.sessionChild[sid]; ok {
						delete(rev, tr.Path)
						if len(rev) == 0 {
							delete(w.sessionChild, sid)
						}
					}
				}
				delete(w.childWatches, tr.Path)
			}
		case EventChild:
			if sids, ok := w.childWatches[tr.Path]; ok {
				for sid := range sids {
					deliver(sid, EventChild)
					if rev, ok := w.sessionChild[sid]; ok {
						delete(rev, tr.Path)
						if len(rev) == 0 {
							delete(w.sessionChild, sid)
						}
					}
				}
				delete(w.childWatches, tr.Path)
			}
		}

		// Persistent watches at exact path.
		if sids, ok := w.persistWatches[tr.Path]; ok {
			for sid := range sids {
				deliver(sid, tr.Type)
			}
		}

		// Persistent recursive watches on any ancestor (including exact path).
		if tr.Type != EventChild && len(w.persistRecWatches) > 0 {
			for wp, sids := range w.persistRecWatches {
				if isPathPrefix(wp, tr.Path) {
					for sid := range sids {
						deliver(sid, tr.Type)
					}
				}
			}
		}
	}
	w.mu.Unlock()

	for _, d := range deliveries {
		d.sink(d.note)
	}
}

func isPathPrefix(prefix, path string) bool {
	if prefix == "/" {
		return true
	}
	if path == prefix {
		return true
	}
	return strings.HasPrefix(path, prefix+"/")
}

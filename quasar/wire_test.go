// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

// Wire and log constructors the interleaving tests share. Peer identity is the
// authenticated ZAP sender, so none of these payloads names its sender.

// votePayload asks voter for its vote in epoch, from a candidate whose log is
// exactly as current as the voter's.
func votePayload(voter *Quasar, _ string, epoch uint64) []byte {
	voter.mu.RLock()
	h, last := voter.acceptedLocked()
	voter.mu.RUnlock()
	return encodeViewChangeReq(&viewChangeReq{Epoch: epoch, Height: h, LastEpoch: last})
}

func proposePayload(_ string, epoch, height uint64, prev [32]byte, payload []byte) []byte {
	return encodeProposeReq(&proposeReq{Epoch: epoch, Height: height, PrevHash: prev, Payload: payload})
}

func heartbeatPayload(_ string, epoch, height uint64) []byte {
	return encodeHeartbeatReq(&heartbeatReq{Epoch: epoch, Height: height})
}

func takeTicket(w *walStore) (walTicket, error) { return w.rotate(false) }

func saveWith(w *walStore, snap SnapshotMeta, t walTicket) error {
	return w.saveSnapshot(snap, t, nil)
}

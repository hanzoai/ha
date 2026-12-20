// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

import (
	"fmt"
	"time"

	stdmldsa "crypto/mldsa"
)

// A node's promises are its epoch, the candidate it voted for in that epoch,
// and the one proposal it has accepted for the next height. Each is written to
// disk and fsynced before the node acts on it (grants a vote, signs a
// proposal), so a restart can never forget a promise. promiseMu serializes
// every read-decide-persist-update sequence over them; lock order is
// applyMu, promiseMu, mu.

// legacyPeerTTL is how long a peer that spoke the previous wire format stays
// listed in the status.
const legacyPeerTTL = 30 * time.Second

func mldsaSign(priv *stdmldsa.PrivateKey, msg []byte) ([]byte, error) {
	return priv.Sign(nil, msg, &stdmldsa.Options{Context: quasarFIPSContext})
}

func mldsaVerify(pub *stdmldsa.PublicKey, msg, sig []byte) bool {
	return stdmldsa.Verify(pub, msg, sig, &stdmldsa.Options{Context: quasarFIPSContext}) == nil
}

func parseMLDSAPublic(b []byte) (*stdmldsa.PublicKey, error) {
	return stdmldsa.NewPublicKey(stdmldsa.MLDSA65(), b)
}

// halt stops the node's participation after a storage failure. It never
// recovers: a WAL that failed to write or sync may hold a torn record, and
// continuing would acknowledge writes that a restart cannot reproduce.
func (e *Quasar) halt(err error) {
	if !e.haltedFlag.CompareAndSwap(false, true) {
		return
	}
	e.logger.Error("quasar halting on storage failure", "node_id", e.cfg.NodeID, "err", err)
	e.mu.Lock()
	e.leaderID = ""
	e.mu.Unlock()
}

func (e *Quasar) halted() bool { return e.haltedFlag.Load() }

// setTerm persists (epoch, votedFor) and then installs it. promiseMu must be
// held, mu must not.
//
// A node leads only the epoch it won in tryElect, under the vote it cast for
// itself there. Any change of that pair ends the leadership, so leaderID names
// this node only while it holds the epoch it won.
func (e *Quasar) setTerm(epoch uint64, votedFor string) error {
	if e.wal != nil {
		defer e.noteSlowSync("vote", time.Now())
		if err := saveHardState(e.wal.dir, hardState{epoch: epoch, votedFor: votedFor}); err != nil {
			e.halt(err)
			return err
		}
	}
	e.mu.Lock()
	e.epoch = epoch
	e.votedFor = votedFor
	if e.leaderID == e.cfg.NodeID && len(e.valOrder) > 1 {
		e.leaderID = ""
	}
	e.mu.Unlock()
	return nil
}

// learnEpoch raises the epoch to at least epoch and forgets any leader of the
// lower epoch. A higher epoch carries no vote of ours.
func (e *Quasar) learnEpoch(epoch uint64) {
	e.promiseMu.Lock()
	defer e.promiseMu.Unlock()
	e.mu.RLock()
	cur := e.epoch
	e.mu.RUnlock()
	if epoch <= cur {
		return
	}
	if e.setTerm(epoch, "") != nil {
		return
	}
	e.mu.Lock()
	e.leaderID = ""
	e.mu.Unlock()
}

// persistPending makes p the accepted proposal for the next height, durably.
// promiseMu must be held, mu must not.
func (e *Quasar) persistPending(p *CommittedEntry) error {
	if e.wal != nil {
		defer e.noteSlowSync("proposal", time.Now())
		if err := e.wal.appendProposal(p); err != nil {
			e.halt(err)
			return err
		}
	}
	e.mu.Lock()
	e.pending = p
	e.mu.Unlock()
	return nil
}

// noteSlowSync reports a durable write that took longer than a heartbeat: the
// follower's connection answers nothing while it waits, so the cost shows up as
// lag and unknown outcomes, and this is where it is measured on the real disk.
func (e *Quasar) noteSlowSync(what string, start time.Time) {
	if d := time.Since(start); d > e.cfg.HeartbeatInterval {
		e.logger.Warn("quasar durable write is slow", "node_id", e.cfg.NodeID, "what", what, "took", d)
	}
}

// acceptedLocked is the position of this node's durable log for elections: the
// height of its last committed entry or accepted proposal and the epoch that
// wrote it. mu must be held.
func (e *Quasar) acceptedLocked() (height, epoch uint64) {
	if e.pending != nil {
		return e.pending.Height, e.pending.Epoch
	}
	return e.height, e.lastEntryEpoch
}

// atLeastAsCurrentLocked reports whether a candidate whose log ends at
// (height, epoch) holds everything this node holds. mu must be held.
func (e *Quasar) atLeastAsCurrentLocked(height, epoch uint64) bool {
	h, ep := e.acceptedLocked()
	return height > h || (height == h && epoch >= ep)
}

// inheritedLocked reports whether the accepted proposal is one a previous
// leader left: it may have been acknowledged to a client, so a new leader must
// commit it before it serves a read. mu must be held.
func (e *Quasar) inheritedLocked() bool {
	return e.pending != nil && e.pending.Epoch < e.epoch
}

// bootstrappedLocked reports whether this node may vote and lead. A node with
// no log and no word from its peers might be a wiped replacement; it must not
// form a quorum over an empty tree. mu must be held.
func (e *Quasar) bootstrappedLocked() bool {
	return e.boot || len(e.valOrder) == 1 || e.height > 0 || e.pending != nil
}

// noteLegacy records that peer sent a message in the previous wire format. The
// two formats cannot form a quorum, so a node that hears one reports not ready.
func (e *Quasar) noteLegacy(peer string) {
	e.mu.Lock()
	if e.legacyPeers == nil {
		e.legacyPeers = make(map[string]time.Time)
	}
	e.legacyPeers[peer] = time.Now()
	e.mu.Unlock()
}

// unknownOutcome marks an error as "the proposal may still commit". The cause
// is carried as text only, so a retry loop matching on ErrNotLeader or
// ErrQuorumLost never mistakes it for a proposal that was not sent.
func unknownOutcome(cause error) error {
	return fmt.Errorf("%w: %v", ErrOutcomeUnknown, cause)
}

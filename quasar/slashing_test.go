// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

import (
	"crypto/sha256"
	"errors"
	"testing"

	"hanzo.ai/ha/quasarha"
)

func setupSlashingValidators(t *testing.T) ([]*ValidatorKeyPair, []ValidatorIdentity) {
	t.Helper()
	kps := make([]*ValidatorKeyPair, 3)
	vals := make([]ValidatorIdentity, 3)
	for i, id := range []string{"val-0", "val-1", "val-2"} {
		kp, err := GenerateValidatorKeyPair(id, "127.0.0.1:9000")
		if err != nil {
			t.Fatalf("GenerateValidatorKeyPair(%s): %v", id, err)
		}
		kps[i] = kp
		vals[i] = kp.Identity()
	}
	return kps, vals
}

func TestVerifySlashingEvidenceRejectsPartitionAndLiveness(t *testing.T) {
	_, vals := setupSlashingValidators(t)

	cases := []struct {
		name string
		ev   SlashingEvidence
	}{
		{
			name: "partition",
			ev:   SlashingEvidence{Kind: FaultPartition, ValidatorID: "val-0", Reason: "az-1 split"},
		},
		{
			name: "timeout",
			ev:   SlashingEvidence{Kind: FaultTimeout, ValidatorID: "val-0", Reason: "rpc deadline exceeded"},
		},
		{
			name: "missed_heartbeat",
			ev:   SlashingEvidence{Kind: FaultMissedHeartbeat, ValidatorID: "val-0"},
		},
		{
			name: "offline",
			ev:   SlashingEvidence{Kind: FaultOffline, ValidatorID: "val-0"},
		},
		{
			name: "unreachable",
			ev:   SlashingEvidence{Kind: FaultUnreachable, ValidatorID: "val-0"},
		},
		{
			name: "liveness",
			ev:   SlashingEvidence{Kind: FaultLiveness, ValidatorID: "val-0"},
		},
		{
			name: "custom_network_partition_string",
			ev:   SlashingEvidence{Kind: SlashingFaultKind("network_partition"), ValidatorID: "val-0"},
		},
		{
			name: "custom_heartbeat_timeout_string",
			ev:   SlashingEvidence{Kind: SlashingFaultKind("heartbeat_timeout"), ValidatorID: "val-0"},
		},
		{
			name: "empty_kind_with_unreachable_reason",
			ev:   SlashingEvidence{ValidatorID: "val-0", Reason: "peer unreachable during packet loss"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifySlashingEvidence(tc.ev, vals)
			if !errors.Is(err, ErrPartitionNotSlashable) {
				t.Fatalf("VerifySlashingEvidence(%s) = %v, want ErrPartitionNotSlashable", tc.name, err)
			}
		})
	}
}

func TestVerifySlashingEvidenceDoubleSignVote(t *testing.T) {
	kps, vals := setupSlashingValidators(t)

	hashA := sha256.Sum256([]byte("block-A"))
	stateA := sha256.Sum256([]byte("state-A"))
	hashB := sha256.Sum256([]byte("block-B"))
	stateB := sha256.Sum256([]byte("state-B"))

	voteA := &QuasarVote{
		Domain:    quasarha.DomainDataSQL,
		Epoch:     7,
		Height:    100,
		BlockHash: hashA,
		StateHash: stateA,
	}
	if err := voteA.Sign(kps[0]); err != nil {
		t.Fatalf("sign voteA: %v", err)
	}

	voteB := &QuasarVote{
		Domain:    quasarha.DomainDataSQL,
		Epoch:     7,
		Height:    100,
		BlockHash: hashB,
		StateHash: stateB,
	}
	if err := voteB.Sign(kps[0]); err != nil {
		t.Fatalf("sign voteB: %v", err)
	}

	validEv := SlashingEvidence{
		Kind:        FaultDoubleSignVote,
		ValidatorID: "val-0",
		VoteA:       voteA,
		VoteB:       voteB,
	}
	if err := VerifySlashingEvidence(validEv, vals); err != nil {
		t.Fatalf("expected valid double-sign vote proof to pass, got: %v", err)
	}

	// 1. Identical vote (retransmission, not equivocation) must fail.
	sameVoteEv := validEv
	sameVoteEv.VoteB = voteA
	if err := VerifySlashingEvidence(sameVoteEv, vals); !errors.Is(err, ErrInvalidSlashingEvidence) {
		t.Fatalf("identical vote should fail with ErrInvalidSlashingEvidence, got: %v", err)
	}

	// 2. Forged signature (1 bit flipped) must fail.
	forgedSigVote := *voteB
	forgedSigVote.Signature = append([]byte(nil), voteB.Signature...)
	forgedSigVote.Signature[0] ^= 0x01
	forgedEv := validEv
	forgedEv.VoteB = &forgedSigVote
	if err := VerifySlashingEvidence(forgedEv, vals); !errors.Is(err, ErrInvalidSlashingEvidence) {
		t.Fatalf("forged signature should fail with ErrInvalidSlashingEvidence, got: %v", err)
	}

	// 3. Tampered payload after signing must fail.
	tamperedVote := *voteB
	tamperedVote.StateHash[31] ^= 0x80
	tamperedEv := validEv
	tamperedEv.VoteB = &tamperedVote
	if err := VerifySlashingEvidence(tamperedEv, vals); !errors.Is(err, ErrInvalidSlashingEvidence) {
		t.Fatalf("tampered vote should fail with ErrInvalidSlashingEvidence, got: %v", err)
	}

	// 4. VoteB signed by a DIFFERENT validator must fail.
	otherVote := &QuasarVote{
		Domain:    quasarha.DomainDataSQL,
		Epoch:     7,
		Height:    100,
		BlockHash: hashB,
		StateHash: stateB,
	}
	if err := otherVote.Sign(kps[1]); err != nil {
		t.Fatalf("sign otherVote: %v", err)
	}
	otherVote.ValidatorID = "val-0" // spoofed ID with val-1's signature
	crossSignerEv := validEv
	crossSignerEv.VoteB = otherVote
	if err := VerifySlashingEvidence(crossSignerEv, vals); !errors.Is(err, ErrInvalidSlashingEvidence) {
		t.Fatalf("cross-validator signature should fail, got: %v", err)
	}

	// 5. Different heights must fail.
	diffHeightVote := &QuasarVote{
		Domain:    quasarha.DomainDataSQL,
		Epoch:     7,
		Height:    101,
		BlockHash: hashB,
		StateHash: stateB,
	}
	if err := diffHeightVote.Sign(kps[0]); err != nil {
		t.Fatalf("sign diffHeightVote: %v", err)
	}
	diffHeightEv := validEv
	diffHeightEv.VoteB = diffHeightVote
	if err := VerifySlashingEvidence(diffHeightEv, vals); !errors.Is(err, ErrInvalidSlashingEvidence) {
		t.Fatalf("different heights should fail, got: %v", err)
	}

	// 6. Unregistered validator must fail closed.
	unregKP, err := GenerateValidatorKeyPair("rogue-val", "127.0.0.1:9999")
	if err != nil {
		t.Fatalf("GenerateValidatorKeyPair rogue: %v", err)
	}
	rvA := &QuasarVote{Domain: quasarha.DomainDataSQL, Epoch: 1, Height: 1, BlockHash: hashA, StateHash: stateA}
	rvB := &QuasarVote{Domain: quasarha.DomainDataSQL, Epoch: 1, Height: 1, BlockHash: hashB, StateHash: stateB}
	_ = rvA.Sign(unregKP)
	_ = rvB.Sign(unregKP)
	err = VerifySlashingEvidence(SlashingEvidence{
		Kind:        FaultDoubleSignVote,
		ValidatorID: "rogue-val",
		VoteA:       rvA,
		VoteB:       rvB,
	}, vals)
	if !errors.Is(err, ErrUnknownValidator) || !errors.Is(err, ErrInvalidSlashingEvidence) {
		t.Fatalf("unregistered validator should fail with ErrUnknownValidator, got: %v", err)
	}

	// 7. Cross-type replay (Proposal signature replayed as Vote) must fail.
	prop := &QuasarProposal{
		Domain:    quasarha.DomainDataSQL,
		Epoch:     7,
		Height:    100,
		BlockHash: hashB,
		StateHash: stateB,
	}
	if err := prop.Sign(kps[0]); err != nil {
		t.Fatalf("sign proposal: %v", err)
	}
	replayedVote := &QuasarVote{
		ValidatorID: prop.ValidatorID,
		Domain:      prop.Domain,
		Epoch:       prop.Epoch,
		Height:      prop.Height,
		BlockHash:   prop.BlockHash,
		StateHash:   prop.StateHash,
		Signature:   prop.Signature,
	}
	replayEv := validEv
	replayEv.VoteB = replayedVote
	if err := VerifySlashingEvidence(replayEv, vals); !errors.Is(err, ErrInvalidSlashingEvidence) {
		t.Fatalf("proposal signature replayed as vote must fail, got: %v", err)
	}
}

func TestVerifySlashingEvidenceDoubleSignProposal(t *testing.T) {
	kps, vals := setupSlashingValidators(t)

	propA := &QuasarProposal{
		Domain:    quasarha.DomainChain,
		Epoch:     3,
		Height:    55,
		BlockHash: sha256.Sum256([]byte("prop-block-1")),
		StateHash: sha256.Sum256([]byte("prop-state-1")),
	}
	propB := &QuasarProposal{
		Domain:    quasarha.DomainChain,
		Epoch:     3,
		Height:    55,
		BlockHash: sha256.Sum256([]byte("prop-block-2")),
		StateHash: sha256.Sum256([]byte("prop-state-2")),
	}
	if err := propA.Sign(kps[1]); err != nil {
		t.Fatalf("sign propA: %v", err)
	}
	if err := propB.Sign(kps[1]); err != nil {
		t.Fatalf("sign propB: %v", err)
	}

	ev := SlashingEvidence{
		Kind:        FaultDoubleSignProposal,
		ValidatorID: "val-1",
		ProposalA:   propA,
		ProposalB:   propB,
	}
	if err := VerifySlashingEvidence(ev, vals); err != nil {
		t.Fatalf("expected valid double-sign proposal proof to pass, got: %v", err)
	}

	// Corrupt signature must fail.
	bad := *propB
	bad.Signature = append([]byte(nil), propB.Signature...)
	bad.Signature[len(bad.Signature)-1] ^= 0xff
	ev.ProposalB = &bad
	if err := VerifySlashingEvidence(ev, vals); !errors.Is(err, ErrInvalidSlashingEvidence) {
		t.Fatalf("expected forged proposal signature to fail, got: %v", err)
	}
}

func TestVerifySlashingEvidenceForgedReceiptAttestation(t *testing.T) {
	kps, vals := setupSlashingValidators(t)

	recA := &ReceiptAttestation{
		Domain:        quasarha.DomainBridge,
		ReceiptID:     "rcpt-hanzo-2026-0001",
		ReceiptDigest: sha256.Sum256([]byte("amount=1000")),
	}
	recB := &ReceiptAttestation{
		Domain:        quasarha.DomainBridge,
		ReceiptID:     "rcpt-hanzo-2026-0001",
		ReceiptDigest: sha256.Sum256([]byte("amount=999999")),
	}
	if err := recA.Sign(kps[2]); err != nil {
		t.Fatalf("sign recA: %v", err)
	}
	if err := recB.Sign(kps[2]); err != nil {
		t.Fatalf("sign recB: %v", err)
	}

	ev := SlashingEvidence{
		Kind:        FaultForgedReceipt,
		ValidatorID: "val-2",
		ReceiptA:    recA,
		ReceiptB:    recB,
	}
	if err := VerifySlashingEvidence(ev, vals); err != nil {
		t.Fatalf("expected valid contradictory receipt proof to pass, got: %v", err)
	}

	// Identical receipt digests must fail (not contradictory).
	sameEv := ev
	sameEv.ReceiptB = recA
	if err := VerifySlashingEvidence(sameEv, vals); !errors.Is(err, ErrInvalidSlashingEvidence) {
		t.Fatalf("identical receipt digest must fail, got: %v", err)
	}

	// Different ReceiptIDs must fail.
	otherID := &ReceiptAttestation{
		Domain:        quasarha.DomainBridge,
		ReceiptID:     "rcpt-hanzo-2026-0002",
		ReceiptDigest: sha256.Sum256([]byte("amount=999999")),
	}
	_ = otherID.Sign(kps[2])
	diffIDEv := ev
	diffIDEv.ReceiptB = otherID
	if err := VerifySlashingEvidence(diffIDEv, vals); !errors.Is(err, ErrInvalidSlashingEvidence) {
		t.Fatalf("different ReceiptID must fail, got: %v", err)
	}

	// Forged signature must fail.
	badRec := *recB
	badRec.Signature = append([]byte(nil), recB.Signature...)
	badRec.Signature[4] ^= 0x04
	forgedEv := ev
	forgedEv.ReceiptB = &badRec
	if err := VerifySlashingEvidence(forgedEv, vals); !errors.Is(err, ErrInvalidSlashingEvidence) {
		t.Fatalf("forged receipt signature must fail, got: %v", err)
	}
}

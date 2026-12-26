// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"lux.network/crypto/mldsa"

	"hanzo.ai/ha/quasarha"
)

var (
	// ErrPartitionNotSlashable is returned fail-closed whenever a slashing
	// claim alleges only a network partition, timeout, missed heartbeat,
	// liveness failure, or unreachable/offline operator without cryptographic
	// proof of equivocation or forged receipt attestation.
	ErrPartitionNotSlashable = errors.New("quasar: network partition, timeout, or liveness fault is not slashable")
	// ErrInvalidSlashingEvidence is returned when slashing evidence is missing,
	// malformed, non-conflicting, or fails FIPS 204 ML-DSA-65 verification.
	ErrInvalidSlashingEvidence = errors.New("quasar: invalid or unverifiable slashing evidence")
	// ErrUnknownValidator is returned when slashing evidence references a
	// validator not registered in the active validator set.
	ErrUnknownValidator = errors.New("quasar: validator not registered in validator set")
)

// SlashingFaultKind identifies the category of a slashing claim.
type SlashingFaultKind string

const (
	// Slashable cryptographic fault kinds:
	FaultDoubleSignVote     SlashingFaultKind = "double_sign_vote"
	FaultDoubleSignProposal SlashingFaultKind = "double_sign_proposal"
	FaultForgedReceipt      SlashingFaultKind = "forged_receipt_attestation"

	// Explicitly non-slashable liveness / partition fault kinds:
	FaultPartition       SlashingFaultKind = "partition"
	FaultTimeout         SlashingFaultKind = "timeout"
	FaultMissedHeartbeat SlashingFaultKind = "missed_heartbeat"
	FaultOffline         SlashingFaultKind = "offline"
	FaultUnreachable     SlashingFaultKind = "unreachable"
	FaultLiveness        SlashingFaultKind = "liveness"
)

// QuasarVote is a validator's ML-DSA-65 signed consensus vote committing to
// (BlockHash, StateHash) for a specific (Domain, Epoch, Height).
type QuasarVote struct {
	ValidatorID string          `json:"validator_id"`
	Domain      quasarha.Domain `json:"domain"`
	Epoch       uint64          `json:"epoch"`
	Height      uint64          `json:"height"`
	BlockHash   [32]byte        `json:"block_hash"`
	StateHash   [32]byte        `json:"state_hash"`
	Signature   []byte          `json:"signature"`
}

// SigningDigest returns the canonical domain-separated SHA-256 digest signed by
// the validator's FIPS 204 ML-DSA-65 key under quasarFIPSContext.
func (v QuasarVote) SigningDigest() []byte {
	return consensusMsgSigningDigest("hanzo/ha/quasar/vote/v1:", v.ValidatorID, v.Domain, v.Epoch, v.Height, v.BlockHash, v.StateHash)
}

// Sign signs v using kp's ML-DSA-65 key under quasarFIPSContext.
func (v *QuasarVote) Sign(kp *ValidatorKeyPair) error {
	if kp == nil {
		return errors.New("quasar: validator keypair is required")
	}
	v.ValidatorID = kp.NodeID
	sig, err := signMLDSA65(kp.MLDSAPriv, v.SigningDigest())
	if err != nil {
		return err
	}
	v.Signature = sig
	return nil
}

// QuasarProposal is a validator's ML-DSA-65 signed block/state proposal for a
// specific (Domain, Epoch, Height).
type QuasarProposal struct {
	ValidatorID string          `json:"validator_id"`
	Domain      quasarha.Domain `json:"domain"`
	Epoch       uint64          `json:"epoch"`
	Height      uint64          `json:"height"`
	BlockHash   [32]byte        `json:"block_hash"`
	StateHash   [32]byte        `json:"state_hash"`
	Signature   []byte          `json:"signature"`
}

// SigningDigest returns the canonical domain-separated SHA-256 digest signed by
// the validator's FIPS 204 ML-DSA-65 key under quasarFIPSContext.
func (p QuasarProposal) SigningDigest() []byte {
	return consensusMsgSigningDigest("hanzo/ha/quasar/proposal/v1:", p.ValidatorID, p.Domain, p.Epoch, p.Height, p.BlockHash, p.StateHash)
}

// Sign signs p using kp's ML-DSA-65 key under quasarFIPSContext.
func (p *QuasarProposal) Sign(kp *ValidatorKeyPair) error {
	if kp == nil {
		return errors.New("quasar: validator keypair is required")
	}
	p.ValidatorID = kp.NodeID
	sig, err := signMLDSA65(kp.MLDSAPriv, p.SigningDigest())
	if err != nil {
		return err
	}
	p.Signature = sig
	return nil
}

// ReceiptAttestation is a validator's ML-DSA-65 signed attestation over an
// economic/settlement receipt digest identified by ReceiptID.
type ReceiptAttestation struct {
	ValidatorID   string          `json:"validator_id"`
	Domain        quasarha.Domain `json:"domain"`
	ReceiptID     string          `json:"receipt_id"`
	ReceiptDigest [32]byte        `json:"receipt_digest"`
	Signature     []byte          `json:"signature"`
}

// SigningDigest returns the canonical domain-separated SHA-256 digest signed by
// the validator's FIPS 204 ML-DSA-65 key under quasarFIPSContext.
func (r ReceiptAttestation) SigningDigest() []byte {
	h := sha256.New()
	_, _ = h.Write([]byte("hanzo/ha/quasar/receipt/v1:"))
	var lenBuf [4]byte
	writeLenPrefixed := func(s string) {
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write([]byte(s))
	}
	writeLenPrefixed(r.ValidatorID)
	writeLenPrefixed(string(r.Domain))
	writeLenPrefixed(r.ReceiptID)
	_, _ = h.Write(r.ReceiptDigest[:])
	return h.Sum(nil)
}

// Sign signs r using kp's ML-DSA-65 key under quasarFIPSContext.
func (r *ReceiptAttestation) Sign(kp *ValidatorKeyPair) error {
	if kp == nil {
		return errors.New("quasar: validator keypair is required")
	}
	r.ValidatorID = kp.NodeID
	sig, err := signMLDSA65(kp.MLDSAPriv, r.SigningDigest())
	if err != nil {
		return err
	}
	r.Signature = sig
	return nil
}

// SlashingEvidence packages an operator fault claim and its cryptographic
// proofs for validation by VerifySlashingEvidence.
type SlashingEvidence struct {
	Kind        SlashingFaultKind   `json:"kind"`
	ValidatorID string              `json:"validator_id"`
	Reason      string              `json:"reason,omitempty"`
	VoteA       *QuasarVote         `json:"vote_a,omitempty"`
	VoteB       *QuasarVote         `json:"vote_b,omitempty"`
	ProposalA   *QuasarProposal     `json:"proposal_a,omitempty"`
	ProposalB   *QuasarProposal     `json:"proposal_b,omitempty"`
	ReceiptA    *ReceiptAttestation `json:"receipt_a,omitempty"`
	ReceiptB    *ReceiptAttestation `json:"receipt_b,omitempty"`
}

// VerifySlashingEvidence enforces the HIP-1482 verifiable fault-evidence
// slashing guard fail-closed:
//   - Network partitions, timeouts, missed heartbeats, and offline/unreachable
//     claims are ALWAYS rejected with ErrPartitionNotSlashable.
//   - Only cryptographically verifiable ML-DSA-65 double-sign equivocation
//     (Vote or Proposal) or contradictory signed receipt attestations from a
//     registered validator in validators are accepted.
func VerifySlashingEvidence(ev SlashingEvidence, validators []ValidatorIdentity) error {
	if isNonSlashableLivenessClaim(ev.Kind, ev.Reason, ev.VoteA == nil && ev.VoteB == nil && ev.ProposalA == nil && ev.ProposalB == nil && ev.ReceiptA == nil && ev.ReceiptB == nil) {
		return fmt.Errorf("%w: kind=%q", ErrPartitionNotSlashable, ev.Kind)
	}

	if ev.ValidatorID == "" {
		return fmt.Errorf("%w: missing validator_id", ErrInvalidSlashingEvidence)
	}

	var val *ValidatorIdentity
	for i := range validators {
		if validators[i].NodeID == ev.ValidatorID {
			val = &validators[i]
			break
		}
	}
	if val == nil {
		return fmt.Errorf("%w: %w: %q", ErrInvalidSlashingEvidence, ErrUnknownValidator, ev.ValidatorID)
	}

	pubKey, err := parseValidatorMLDSAPubKey(val.MLDSAPubKey)
	if err != nil {
		return fmt.Errorf("%w: parse validator ML-DSA-65 key: %v", ErrInvalidSlashingEvidence, err)
	}

	switch ev.Kind {
	case FaultDoubleSignVote:
		return verifyDoubleSignVote(ev, pubKey)
	case FaultDoubleSignProposal:
		return verifyDoubleSignProposal(ev, pubKey)
	case FaultForgedReceipt:
		return verifyForgedReceipt(ev, pubKey)
	default:
		return fmt.Errorf("%w: unsupported slashing fault kind %q", ErrInvalidSlashingEvidence, ev.Kind)
	}
}

func verifyDoubleSignVote(ev SlashingEvidence, pubKey *mldsa.PublicKey) error {
	if ev.VoteA == nil || ev.VoteB == nil {
		return fmt.Errorf("%w: double-sign vote requires both VoteA and VoteB", ErrInvalidSlashingEvidence)
	}
	a, b := ev.VoteA, ev.VoteB
	if a.ValidatorID != ev.ValidatorID || b.ValidatorID != ev.ValidatorID {
		return fmt.Errorf("%w: vote validator_id mismatch", ErrInvalidSlashingEvidence)
	}
	if a.Domain == "" || a.Domain != b.Domain {
		return fmt.Errorf("%w: vote domain missing or mismatched", ErrInvalidSlashingEvidence)
	}
	if a.Epoch != b.Epoch || a.Height != b.Height {
		return fmt.Errorf("%w: votes are not for the same (epoch, height)", ErrInvalidSlashingEvidence)
	}
	if a.StateHash == b.StateHash && a.BlockHash == b.BlockHash {
		return fmt.Errorf("%w: votes commit to identical (block_hash, state_hash); not equivocation", ErrInvalidSlashingEvidence)
	}
	if !verifyMLDSA65(pubKey, a.SigningDigest(), a.Signature) {
		return fmt.Errorf("%w: VoteA ML-DSA-65 signature verification failed", ErrInvalidSlashingEvidence)
	}
	if !verifyMLDSA65(pubKey, b.SigningDigest(), b.Signature) {
		return fmt.Errorf("%w: VoteB ML-DSA-65 signature verification failed", ErrInvalidSlashingEvidence)
	}
	return nil
}

func verifyDoubleSignProposal(ev SlashingEvidence, pubKey *mldsa.PublicKey) error {
	if ev.ProposalA == nil || ev.ProposalB == nil {
		return fmt.Errorf("%w: double-sign proposal requires both ProposalA and ProposalB", ErrInvalidSlashingEvidence)
	}
	a, b := ev.ProposalA, ev.ProposalB
	if a.ValidatorID != ev.ValidatorID || b.ValidatorID != ev.ValidatorID {
		return fmt.Errorf("%w: proposal validator_id mismatch", ErrInvalidSlashingEvidence)
	}
	if a.Domain == "" || a.Domain != b.Domain {
		return fmt.Errorf("%w: proposal domain missing or mismatched", ErrInvalidSlashingEvidence)
	}
	if a.Epoch != b.Epoch || a.Height != b.Height {
		return fmt.Errorf("%w: proposals are not for the same (epoch, height)", ErrInvalidSlashingEvidence)
	}
	if a.StateHash == b.StateHash && a.BlockHash == b.BlockHash {
		return fmt.Errorf("%w: proposals commit to identical (block_hash, state_hash); not equivocation", ErrInvalidSlashingEvidence)
	}
	if !verifyMLDSA65(pubKey, a.SigningDigest(), a.Signature) {
		return fmt.Errorf("%w: ProposalA ML-DSA-65 signature verification failed", ErrInvalidSlashingEvidence)
	}
	if !verifyMLDSA65(pubKey, b.SigningDigest(), b.Signature) {
		return fmt.Errorf("%w: ProposalB ML-DSA-65 signature verification failed", ErrInvalidSlashingEvidence)
	}
	return nil
}

func verifyForgedReceipt(ev SlashingEvidence, pubKey *mldsa.PublicKey) error {
	if ev.ReceiptA == nil || ev.ReceiptB == nil {
		return fmt.Errorf("%w: forged receipt proof requires both ReceiptA and ReceiptB", ErrInvalidSlashingEvidence)
	}
	a, b := ev.ReceiptA, ev.ReceiptB
	if a.ValidatorID != ev.ValidatorID || b.ValidatorID != ev.ValidatorID {
		return fmt.Errorf("%w: receipt attestation validator_id mismatch", ErrInvalidSlashingEvidence)
	}
	if a.ReceiptID == "" || a.ReceiptID != b.ReceiptID {
		return fmt.Errorf("%w: receipt_id missing or mismatched", ErrInvalidSlashingEvidence)
	}
	if a.Domain != b.Domain {
		return fmt.Errorf("%w: receipt domain mismatch", ErrInvalidSlashingEvidence)
	}
	if a.ReceiptDigest == b.ReceiptDigest {
		return fmt.Errorf("%w: receipt attestations carry identical digest; not contradictory", ErrInvalidSlashingEvidence)
	}
	if !verifyMLDSA65(pubKey, a.SigningDigest(), a.Signature) {
		return fmt.Errorf("%w: ReceiptA ML-DSA-65 signature verification failed", ErrInvalidSlashingEvidence)
	}
	if !verifyMLDSA65(pubKey, b.SigningDigest(), b.Signature) {
		return fmt.Errorf("%w: ReceiptB ML-DSA-65 signature verification failed", ErrInvalidSlashingEvidence)
	}
	return nil
}

func isNonSlashableLivenessClaim(kind SlashingFaultKind, reason string, noCryptoProof bool) bool {
	if matchesNonSlashableToken(string(kind)) {
		return true
	}
	if kind == "" && noCryptoProof && matchesNonSlashableToken(reason) {
		return true
	}
	return false
}

func matchesNonSlashableToken(s string) bool {
	norm := strings.ToLower(strings.TrimSpace(s))
	if norm == "" {
		return false
	}
	switch SlashingFaultKind(norm) {
	case FaultPartition, FaultTimeout, FaultMissedHeartbeat, FaultOffline, FaultUnreachable, FaultLiveness:
		return true
	}
	for _, tok := range []string{"partition", "timeout", "heartbeat", "offline", "unreachable", "liveness", "disconnect", "latency"} {
		if strings.Contains(norm, tok) {
			return true
		}
	}
	return false
}

func consensusMsgSigningDigest(prefix, validatorID string, domain quasarha.Domain, epoch, height uint64, blockHash, stateHash [32]byte) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte(prefix))
	var buf [16]byte
	binary.BigEndian.PutUint32(buf[0:4], uint32(len(validatorID)))
	_, _ = h.Write(buf[0:4])
	_, _ = h.Write([]byte(validatorID))
	dom := string(domain)
	binary.BigEndian.PutUint32(buf[0:4], uint32(len(dom)))
	_, _ = h.Write(buf[0:4])
	_, _ = h.Write([]byte(dom))
	binary.BigEndian.PutUint64(buf[0:8], epoch)
	binary.BigEndian.PutUint64(buf[8:16], height)
	_, _ = h.Write(buf[:])
	_, _ = h.Write(blockHash[:])
	_, _ = h.Write(stateHash[:])
	return h.Sum(nil)
}

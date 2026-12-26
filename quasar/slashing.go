// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasar

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"lux.network/crypto/mldsa"
	"lux.network/zap"

	"hanzo.ai/ha/quasarha"
)

const (
	faultProofFIPSContext = "Hanzo/HA/Quasar/FaultProof/v1"

	// ZAPOpFaultProof is the native binary ZAP opcode for verifiable operator
	// fault-proof transport (zero JSON, zero gRPC).
	ZAPOpFaultProof uint16 = 0x3F
)

var (
	// ErrNonSlashableIncident is returned fail-closed whenever a caller attempts
	// to slash an operator for a liveness/network event (network partition,
	// missed heartbeat, or RPC timeout). Only verifiable cryptographic fault
	// proofs may ever trigger slashing.
	ErrNonSlashableIncident = errors.New("quasar slash: non-slashable liveness/network incident (partition/heartbeat/timeout never slashes)")
	// ErrInvalidFaultProof is returned when a submitted fault proof is malformed,
	// missing required fields, or fails FIPS 204 ML-DSA-65 cryptographic verification.
	ErrInvalidFaultProof = errors.New("quasar slash: invalid cryptographic fault proof")
	// ErrUnknownValidator is returned when the accused node or verifier is not
	// in the committed validator set.
	ErrUnknownValidator = errors.New("quasar slash: unknown validator")
	// ErrAlreadySlashed is returned idempotently when the same cryptographic
	// fault proof has already been executed (prevents double-slashing).
	ErrAlreadySlashed = errors.New("quasar slash: fault proof already executed")
)

// OperatorIncidentKind classifies operator incidents. Only FaultEquivocation
// and FaultInvalidComputation are slashable, and ONLY with verified ML-DSA-65
// cryptographic proofs.
type OperatorIncidentKind uint8

const (
	IncidentNetworkPartition OperatorIncidentKind = 1 // NEVER slashable
	IncidentMissedHeartbeat  OperatorIncidentKind = 2 // NEVER slashable
	IncidentTimeout          OperatorIncidentKind = 3 // NEVER slashable
	FaultEquivocation        OperatorIncidentKind = 4 // Slashable with double-sign ML-DSA-65 proof
	FaultInvalidComputation  OperatorIncidentKind = 5 // Slashable with signed invalid PoAI/state proof
)

// IsSlashable reports whether kind is eligible for slashing (strictly
// cryptographic safety faults — never partitions, missed heartbeats, or timeouts).
func (k OperatorIncidentKind) IsSlashable() bool {
	return k == FaultEquivocation || k == FaultInvalidComputation
}

// EquivocationProof proves that validator NodeID signed two conflicting
// ValueHashes at the exact same (Domain, Epoch, Height) using its registered
// FIPS 204 ML-DSA-65 key.
type EquivocationProof struct {
	NodeID     string
	Domain     quasarha.Domain
	Epoch      uint64
	Height     uint64
	ValueHashA [32]byte
	SigA       []byte
	ValueHashB [32]byte
	SigB       []byte
}

// InvalidComputationProof proves that operator NodeID signed an invalid
// computation/PoAI result (ClaimedOutputHash != ExpectedOutputHash) for
// (Domain, TaskID, Epoch, Height, InputHash), independently refuted either by
// deterministic re-execution (ComputationVerifier) or >= Threshold ML-DSA-65
// signatures from distinct validators other than NodeID.
type InvalidComputationProof struct {
	NodeID             string
	Domain             quasarha.Domain
	TaskID             string
	Epoch              uint64
	Height             uint64
	InputHash          [32]byte
	ClaimedOutputHash  [32]byte
	OperatorSig        []byte
	ExpectedOutputHash [32]byte
	VerifierSigs       map[string][]byte // distinct registered validators attesting ExpectedOutputHash
}

// FaultProof wraps an operator incident / verifiable fault proof for SlashGate.
type FaultProof struct {
	Kind               OperatorIncidentKind
	NodeID             string
	Equivocation       *EquivocationProof
	InvalidComputation *InvalidComputationProof
}

// ProofID computes the canonical 32-byte idempotency digest of a FaultProof
// so replays of the same fault proof never double-slash.
func (p *FaultProof) ProofID() [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("hanzo/quasar/fault-proof-id/v1:"))
	_, _ = h.Write([]byte{byte(p.Kind)})
	_, _ = h.Write([]byte(p.NodeID))
	_, _ = h.Write([]byte{0})
	switch p.Kind {
	case FaultEquivocation:
		if p.Equivocation != nil {
			eq := p.Equivocation
			var hdr [16]byte
			binary.BigEndian.PutUint64(hdr[0:8], eq.Epoch)
			binary.BigEndian.PutUint64(hdr[8:16], eq.Height)
			_, _ = h.Write([]byte(eq.Domain))
			_, _ = h.Write(hdr[:])
			// Order hashes canonically so swapping (A, B) yields the same ProofID.
			if compareHash32(eq.ValueHashA, eq.ValueHashB) <= 0 {
				_, _ = h.Write(eq.ValueHashA[:])
				_, _ = h.Write(eq.ValueHashB[:])
			} else {
				_, _ = h.Write(eq.ValueHashB[:])
				_, _ = h.Write(eq.ValueHashA[:])
			}
		}
	case FaultInvalidComputation:
		if p.InvalidComputation != nil {
			ic := p.InvalidComputation
			var hdr [16]byte
			binary.BigEndian.PutUint64(hdr[0:8], ic.Epoch)
			binary.BigEndian.PutUint64(hdr[8:16], ic.Height)
			_, _ = h.Write([]byte(ic.Domain))
			_, _ = h.Write([]byte{0})
			_, _ = h.Write([]byte(ic.TaskID))
			_, _ = h.Write([]byte{0})
			_, _ = h.Write(hdr[:])
			_, _ = h.Write(ic.InputHash[:])
			_, _ = h.Write(ic.ClaimedOutputHash[:])
			_, _ = h.Write(ic.ExpectedOutputHash[:])
		}
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func compareHash32(a, b [32]byte) int {
	for i := range a {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

// EquivocationVoteDigest returns the canonical digest signed by a validator
// for one consensus vote at (domain, epoch, height, valueHash).
func EquivocationVoteDigest(domain quasarha.Domain, epoch, height uint64, valueHash [32]byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("hanzo/quasar/equivocation-vote/v1:"))
	_, _ = h.Write([]byte(domain))
	_, _ = h.Write([]byte{0})
	var hdr [16]byte
	binary.BigEndian.PutUint64(hdr[0:8], epoch)
	binary.BigEndian.PutUint64(hdr[8:16], height)
	_, _ = h.Write(hdr[:])
	_, _ = h.Write(valueHash[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// ComputationAttestationDigest returns the canonical digest signed by an
// operator (for ClaimedOutputHash) or by verifier validators (for
// ExpectedOutputHash) on a PoAI/state computation.
func ComputationAttestationDigest(domain quasarha.Domain, taskID string, epoch, height uint64, inputHash, outputHash [32]byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("hanzo/quasar/computation-attestation/v1:"))
	_, _ = h.Write([]byte(domain))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(taskID))
	_, _ = h.Write([]byte{0})
	var hdr [16]byte
	binary.BigEndian.PutUint64(hdr[0:8], epoch)
	binary.BigEndian.PutUint64(hdr[8:16], height)
	_, _ = h.Write(hdr[:])
	_, _ = h.Write(inputHash[:])
	_, _ = h.Write(outputHash[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// SignEquivocationVote signs a canonical vote digest using keys.MLDSAPriv
// under faultProofFIPSContext.
func SignEquivocationVote(keys *ValidatorKeyPair, domain quasarha.Domain, epoch, height uint64, valueHash [32]byte) ([]byte, error) {
	if keys == nil || keys.MLDSAPriv == nil {
		return nil, errors.New("quasar slash: ML-DSA-65 private key required")
	}
	digest := EquivocationVoteDigest(domain, epoch, height, valueHash)
	return keys.MLDSAPriv.SignCtx(rand.Reader, digest[:], []byte(faultProofFIPSContext))
}

// SignComputationAttestation signs a canonical computation attestation digest
// using keys.MLDSAPriv under faultProofFIPSContext.
func SignComputationAttestation(keys *ValidatorKeyPair, domain quasarha.Domain, taskID string, epoch, height uint64, inputHash, outputHash [32]byte) ([]byte, error) {
	if keys == nil || keys.MLDSAPriv == nil {
		return nil, errors.New("quasar slash: ML-DSA-65 private key required")
	}
	digest := ComputationAttestationDigest(domain, taskID, epoch, height, inputHash, outputHash)
	return keys.MLDSAPriv.SignCtx(rand.Reader, digest[:], []byte(faultProofFIPSContext))
}

// ComputationVerifier deterministically checks whether expectedOutputHash is
// the true output for (taskID, inputHash).
type ComputationVerifier func(taskID string, inputHash, expectedOutputHash [32]byte) bool

// SlashDecision is emitted ONLY after a FaultProof passes full FIPS 204
// ML-DSA-65 cryptographic verification.
type SlashDecision struct {
	ProofID    [32]byte
	NodeID     string
	Kind       OperatorIncidentKind
	Epoch      uint64
	Height     uint64
	VerifiedAt time.Time
}

// SlashGateConfig configures a verifiable SlashGate.
type SlashGateConfig struct {
	Validators []ValidatorIdentity
	// VerifierThreshold is the minimum distinct non-accused validators required
	// to attest ExpectedOutputHash on an InvalidComputationProof when no local
	// ComputationVerifier is configured (defaults to quorum (len/2)+1, min 1).
	VerifierThreshold int
	// ComputationVerifier optionally provides deterministic local verification
	// of ExpectedOutputHash for InvalidComputationProofs.
	ComputationVerifier ComputationVerifier
	// Now overrides the clock for tests.
	Now func() time.Time
}

// SlashGate enforces HIP-1482 fault-proof slashing:
//   - Network partitions, missed heartbeats, and timeouts NEVER trigger slashing.
//   - Only cryptographically verified FIPS 204 ML-DSA-65 equivocation or
//     invalid-computation proofs are admitted.
//   - Decisions are deduplicated by ProofID so replayed proofs never double-slash.
type SlashGate struct {
	mu          sync.Mutex
	validators  map[string]*mldsa.PublicKey
	threshold   int
	compVerify  ComputationVerifier
	now         func() time.Time
	slashedByID map[[32]byte]SlashDecision
	decisions   []SlashDecision
}

// NewSlashGate constructs a fail-closed SlashGate over the committed validator set.
func NewSlashGate(cfg SlashGateConfig) (*SlashGate, error) {
	if len(cfg.Validators) == 0 {
		return nil, errors.New("quasar slash: at least one validator identity is required")
	}
	vals := make(map[string]*mldsa.PublicKey, len(cfg.Validators))
	for _, vi := range cfg.Validators {
		if vi.NodeID == "" || len(vi.MLDSAPubKey) == 0 {
			return nil, fmt.Errorf("quasar slash: validator %q missing ML-DSA-65 public key", vi.NodeID)
		}
		pk, err := mldsa.PublicKeyFromBytes(vi.MLDSAPubKey, mldsa.MLDSA65)
		if err != nil {
			return nil, fmt.Errorf("quasar slash: parse ML-DSA-65 pubkey for %q: %w", vi.NodeID, err)
		}
		vals[vi.NodeID] = pk
	}
	thresh := cfg.VerifierThreshold
	if thresh <= 0 {
		thresh = (len(vals) / 2) + 1
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &SlashGate{
		validators:  vals,
		threshold:   thresh,
		compVerify:  cfg.ComputationVerifier,
		now:         nowFn,
		slashedByID: make(map[[32]byte]SlashDecision),
	}, nil
}

// VerifyProof cryptographically validates proof without mutating SlashGate state.
func (g *SlashGate) VerifyProof(proof *FaultProof) error {
	if proof == nil {
		return fmt.Errorf("%w: nil proof", ErrInvalidFaultProof)
	}
	if !proof.Kind.IsSlashable() {
		return fmt.Errorf("%w: incident kind %d for %q", ErrNonSlashableIncident, proof.Kind, proof.NodeID)
	}

	switch proof.Kind {
	case FaultEquivocation:
		return g.verifyEquivocation(proof.Equivocation, proof.NodeID)
	case FaultInvalidComputation:
		return g.verifyInvalidComputation(proof.InvalidComputation, proof.NodeID)
	default:
		return fmt.Errorf("%w: unknown incident kind %d", ErrNonSlashableIncident, proof.Kind)
	}
}

func (g *SlashGate) verifyEquivocation(eq *EquivocationProof, nodeID string) error {
	if eq == nil {
		return fmt.Errorf("%w: missing equivocation payload", ErrInvalidFaultProof)
	}
	if eq.NodeID == "" || (nodeID != "" && eq.NodeID != nodeID) {
		return fmt.Errorf("%w: node ID mismatch", ErrInvalidFaultProof)
	}
	if eq.Height == 0 {
		return fmt.Errorf("%w: height must be positive", ErrInvalidFaultProof)
	}
	if eq.ValueHashA == eq.ValueHashB {
		return fmt.Errorf("%w: identical value hashes are not equivocation", ErrInvalidFaultProof)
	}
	pk, ok := g.validators[eq.NodeID]
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownValidator, eq.NodeID)
	}
	if len(eq.SigA) == 0 || len(eq.SigB) == 0 {
		return fmt.Errorf("%w: missing ML-DSA-65 signature(s)", ErrInvalidFaultProof)
	}
	fipsCtx := []byte(faultProofFIPSContext)
	digA := EquivocationVoteDigest(eq.Domain, eq.Epoch, eq.Height, eq.ValueHashA)
	if !pk.VerifySignatureCtx(digA[:], eq.SigA, fipsCtx) {
		return fmt.Errorf("%w: invalid ML-DSA-65 signature A for %q", ErrInvalidFaultProof, eq.NodeID)
	}
	digB := EquivocationVoteDigest(eq.Domain, eq.Epoch, eq.Height, eq.ValueHashB)
	if !pk.VerifySignatureCtx(digB[:], eq.SigB, fipsCtx) {
		return fmt.Errorf("%w: invalid ML-DSA-65 signature B for %q", ErrInvalidFaultProof, eq.NodeID)
	}
	return nil
}

func (g *SlashGate) verifyInvalidComputation(ic *InvalidComputationProof, nodeID string) error {
	if ic == nil {
		return fmt.Errorf("%w: missing invalid-computation payload", ErrInvalidFaultProof)
	}
	if ic.NodeID == "" || (nodeID != "" && ic.NodeID != nodeID) {
		return fmt.Errorf("%w: node ID mismatch", ErrInvalidFaultProof)
	}
	if ic.TaskID == "" || ic.Height == 0 {
		return fmt.Errorf("%w: taskID and positive height required", ErrInvalidFaultProof)
	}
	if ic.ClaimedOutputHash == ic.ExpectedOutputHash {
		return fmt.Errorf("%w: claimed output matches expected output", ErrInvalidFaultProof)
	}
	pk, ok := g.validators[ic.NodeID]
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownValidator, ic.NodeID)
	}
	if len(ic.OperatorSig) == 0 {
		return fmt.Errorf("%w: missing operator ML-DSA-65 signature", ErrInvalidFaultProof)
	}
	fipsCtx := []byte(faultProofFIPSContext)
	claimedDigest := ComputationAttestationDigest(ic.Domain, ic.TaskID, ic.Epoch, ic.Height, ic.InputHash, ic.ClaimedOutputHash)
	if !pk.VerifySignatureCtx(claimedDigest[:], ic.OperatorSig, fipsCtx) {
		return fmt.Errorf("%w: invalid operator ML-DSA-65 signature for %q", ErrInvalidFaultProof, ic.NodeID)
	}

	// ExpectedOutputHash must be independently proven either via deterministic
	// local re-execution or via >= Threshold valid ML-DSA-65 verifier signatures
	// from distinct registered validators other than the accused operator.
	if g.compVerify != nil && g.compVerify(ic.TaskID, ic.InputHash, ic.ExpectedOutputHash) {
		return nil
	}

	expectedDigest := ComputationAttestationDigest(ic.Domain, ic.TaskID, ic.Epoch, ic.Height, ic.InputHash, ic.ExpectedOutputHash)
	validVerifiers := 0
	for vid, sig := range ic.VerifierSigs {
		if vid == ic.NodeID {
			continue // accused operator cannot self-verify expected output
		}
		vpk, exists := g.validators[vid]
		if !exists || len(sig) == 0 {
			continue
		}
		if vpk.VerifySignatureCtx(expectedDigest[:], sig, fipsCtx) {
			validVerifiers++
		}
	}
	if validVerifiers < g.threshold {
		return fmt.Errorf("%w: verified refutations=%d < threshold=%d", ErrInvalidFaultProof, validVerifiers, g.threshold)
	}
	return nil
}

// VerifyAndSlash validates proof fail-closed and records an idempotent
// SlashDecision. Partitions, missed heartbeats, and timeouts always return
// ErrNonSlashableIncident and never produce a SlashDecision.
func (g *SlashGate) VerifyAndSlash(proof *FaultProof) (SlashDecision, error) {
	if err := g.VerifyProof(proof); err != nil {
		return SlashDecision{}, err
	}

	pid := proof.ProofID()
	var epoch, height uint64
	nodeID := proof.NodeID
	switch proof.Kind {
	case FaultEquivocation:
		epoch = proof.Equivocation.Epoch
		height = proof.Equivocation.Height
		nodeID = proof.Equivocation.NodeID
	case FaultInvalidComputation:
		epoch = proof.InvalidComputation.Epoch
		height = proof.InvalidComputation.Height
		nodeID = proof.InvalidComputation.NodeID
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if prev, exists := g.slashedByID[pid]; exists {
		return prev, ErrAlreadySlashed
	}
	dec := SlashDecision{
		ProofID:    pid,
		NodeID:     nodeID,
		Kind:       proof.Kind,
		Epoch:      epoch,
		Height:     height,
		VerifiedAt: g.now(),
	}
	g.slashedByID[pid] = dec
	g.decisions = append(g.decisions, dec)
	return dec, nil
}

// Decisions returns a copy of all verified SlashDecisions recorded so far.
func (g *SlashGate) Decisions() []SlashDecision {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]SlashDecision, len(g.decisions))
	copy(out, g.decisions)
	return out
}

// --- Pure binary ZAP encoding for FaultProof (zero JSON) ---

// EncodeFaultProofZAP encodes proof as a native binary ZAP frame.
func EncodeFaultProofZAP(proof *FaultProof) ([]byte, error) {
	if proof == nil {
		return nil, fmt.Errorf("%w: nil proof", ErrInvalidFaultProof)
	}
	dst := make([]byte, 0, 256)
	dst = append(dst, byte(proof.Kind))
	dst = appendString(dst, proof.NodeID)
	switch proof.Kind {
	case FaultEquivocation:
		appendBoolVal := proof.Equivocation != nil
		dst = appendBool(dst, appendBoolVal)
		if appendBoolVal {
			eq := proof.Equivocation
			dst = appendString(dst, eq.NodeID)
			dst = appendString(dst, string(eq.Domain))
			dst = binary.BigEndian.AppendUint64(dst, eq.Epoch)
			dst = binary.BigEndian.AppendUint64(dst, eq.Height)
			dst = append(dst, eq.ValueHashA[:]...)
			dst = appendBytes(dst, eq.SigA)
			dst = append(dst, eq.ValueHashB[:]...)
			dst = appendBytes(dst, eq.SigB)
		}
	case FaultInvalidComputation:
		hasIC := proof.InvalidComputation != nil
		dst = appendBool(dst, hasIC)
		if hasIC {
			ic := proof.InvalidComputation
			dst = appendString(dst, ic.NodeID)
			dst = appendString(dst, string(ic.Domain))
			dst = appendString(dst, ic.TaskID)
			dst = binary.BigEndian.AppendUint64(dst, ic.Epoch)
			dst = binary.BigEndian.AppendUint64(dst, ic.Height)
			dst = append(dst, ic.InputHash[:]...)
			dst = append(dst, ic.ClaimedOutputHash[:]...)
			dst = appendBytes(dst, ic.OperatorSig)
			dst = append(dst, ic.ExpectedOutputHash[:]...)
			dst = binary.BigEndian.AppendUint32(dst, uint32(len(ic.VerifierSigs)))
			ids := make([]string, 0, len(ic.VerifierSigs))
			for id := range ic.VerifierSigs {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, id := range ids {
				dst = appendString(dst, id)
				dst = appendBytes(dst, ic.VerifierSigs[id])
			}
		}
	}
	msg, err := encodeZAPRaw(ZAPOpFaultProof, dst)
	if err != nil {
		return nil, err
	}
	raw := msg.Bytes()
	out := make([]byte, len(raw))
	copy(out, raw)
	return out, nil
}

// DecodeFaultProofZAP decodes a native binary ZAP-framed FaultProof.
func DecodeFaultProofZAP(frame []byte) (*FaultProof, error) {
	msg, err := zap.Parse(frame)
	if err != nil {
		return nil, err
	}
	raw, err := decodeZAPRaw(msg)
	if err != nil {
		return nil, err
	}
	r := binReader{b: raw}
	k, err := r.u8()
	if err != nil {
		return nil, err
	}
	nodeID, err := r.str()
	if err != nil {
		return nil, err
	}
	p := &FaultProof{
		Kind:   OperatorIncidentKind(k),
		NodeID: nodeID,
	}
	switch p.Kind {
	case FaultEquivocation:
		hasEq, err := r.boolVal()
		if err != nil {
			return nil, err
		}
		if hasEq {
			var eq EquivocationProof
			if eq.NodeID, err = r.str(); err != nil {
				return nil, err
			}
			dom, err := r.str()
			if err != nil {
				return nil, err
			}
			eq.Domain = quasarha.Domain(dom)
			if eq.Epoch, err = r.u64(); err != nil {
				return nil, err
			}
			if eq.Height, err = r.u64(); err != nil {
				return nil, err
			}
			if eq.ValueHashA, err = r.hash32(); err != nil {
				return nil, err
			}
			if eq.SigA, err = r.bytesCopy(); err != nil {
				return nil, err
			}
			if eq.ValueHashB, err = r.hash32(); err != nil {
				return nil, err
			}
			if eq.SigB, err = r.bytesCopy(); err != nil {
				return nil, err
			}
			p.Equivocation = &eq
		}
	case FaultInvalidComputation:
		hasIC, err := r.boolVal()
		if err != nil {
			return nil, err
		}
		if hasIC {
			var ic InvalidComputationProof
			if ic.NodeID, err = r.str(); err != nil {
				return nil, err
			}
			dom, err := r.str()
			if err != nil {
				return nil, err
			}
			ic.Domain = quasarha.Domain(dom)
			if ic.TaskID, err = r.str(); err != nil {
				return nil, err
			}
			if ic.Epoch, err = r.u64(); err != nil {
				return nil, err
			}
			if ic.Height, err = r.u64(); err != nil {
				return nil, err
			}
			if ic.InputHash, err = r.hash32(); err != nil {
				return nil, err
			}
			if ic.ClaimedOutputHash, err = r.hash32(); err != nil {
				return nil, err
			}
			if ic.OperatorSig, err = r.bytesCopy(); err != nil {
				return nil, err
			}
			if ic.ExpectedOutputHash, err = r.hash32(); err != nil {
				return nil, err
			}
			vn, err := r.u32()
			if err != nil {
				return nil, err
			}
			if vn > 0 {
				ic.VerifierSigs = make(map[string][]byte, vn)
				for i := uint32(0); i < vn; i++ {
					vid, err := r.str()
					if err != nil {
						return nil, err
					}
					vsig, err := r.bytesCopy()
					if err != nil {
						return nil, err
					}
					ic.VerifierSigs[vid] = vsig
				}
			}
			p.InvalidComputation = &ic
		}
	}
	return p, nil
}

func zapParseOutbox(frame []byte) (*zap.Message, error) {
	return zap.Parse(frame)
}

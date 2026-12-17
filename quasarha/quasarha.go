// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package quasarha integrates native Lux Quasar post-quantum consensus
// (github.com/luxfi/consensus/protocol/quasar) into Hanzo HA v1.
//
// Every lease grant, failover epoch transition, ingress route update, and
// chain validator checkpoint is certified by a real FIPS 204 ML-DSA-65
// WeightedQuorumCert verified against a committed WeightedValidatorSet Merkle
// root and domain-separated QuorumMessageEnvelope.
//
// It strictly enforces the configured topology.QuorumProfile (e.g. 2/3 CFT vs
// 4/5 BFT vs HIP-0125 5/7 BFT) by pinning MinThreshold on the Quasar verifier
// and failing closed whenever reachable voter weight falls below quorum.
package quasarha

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/luxfi/consensus/config"
	"github.com/luxfi/consensus/protocol/quasar"
	"github.com/luxfi/crypto/mldsa"

	"hanzo.ai/ha"
	"hanzo.ai/ha/topology"
)

// Domain isolates Quasar certificates across Hanzo infrastructure planes so a
// certificate signed for one domain can never be replayed in another.
type Domain string

const (
	DomainCloud         Domain = "cloud"
	DomainIngress       Domain = "ingress"
	DomainDataSQL       Domain = "data.sql"
	DomainDataKV        Domain = "data.kv"
	DomainDataS3        Domain = "data.s3"
	DomainDataDatastore Domain = "data.datastore"
	DomainDataBase      Domain = "data.base"
	DomainChain         Domain = "chain"
	DomainGit           Domain = "service.git"
	DomainZT            Domain = "service.zt"
	DomainPubSub        Domain = "data.pubsub"
	DomainCD            Domain = "service.cd"
	DomainBridge        Domain = "service.bridge"
)

// ChainID returns the unique domain-separated uint32 chain identifier bound
// into Quasar's QuorumMessageEnvelope and QuasarFinalityParams.
func (d Domain) ChainID() uint32 {
	switch d {
	case DomainCloud:
		return 0x48410001
	case DomainIngress:
		return 0x48410002
	case DomainDataSQL:
		return 0x48410003
	case DomainDataKV:
		return 0x48410004
	case DomainDataS3:
		return 0x48410005
	case DomainDataDatastore:
		return 0x48410006
	case DomainDataBase:
		return 0x48410007
	case DomainChain:
		return 0x48410008
	case DomainGit:
		return 0x48410009
	case DomainZT:
		return 0x4841000A
	case DomainPubSub:
		return 0x4841000B
	case DomainCD:
		return 0x4841000C
	case DomainBridge:
		return 0x4841000D
	default:
		sum := sha256.Sum256([]byte("hanzo/ha/domain/v1:" + string(d)))
		id := binary.BigEndian.Uint32(sum[:4])
		if id == 0 {
			return 0x4841FFFF
		}
		return id
	}
}

const (
	// DefaultNetworkID identifies Hanzo HA's Quasar coordination network.
	DefaultNetworkID uint32 = 0x48414E5A // "HANZ"
	// DefaultProfileID pins the Hanzo HA Quasar security profile envelope ID.
	DefaultProfileID uint32 = 0x48410100
	// QCTypeLeaseGrant tags Quasar weighted quorum certs that authorize a writer lease.
	QCTypeLeaseGrant uint8 = 1
	// QCTypeChainCheckpoint tags Quasar certs that attest chain validator checkpoints.
	QCTypeChainCheckpoint uint8 = 2
	// DefaultFIPSContext is the FIPS 204 ML-DSA signing context for Hanzo HA certs.
	DefaultFIPSContext = "Hanzo/HA/Quasar/v1"
)

var (
	// ErrQuorumNotReached is returned when reachable voters cannot assemble the
	// required CFT or BFT quorum weight (fail-closed).
	ErrQuorumNotReached = errors.New("quasarha: quorum not reached (fail-closed)")
	// ErrCertInvalid is returned when a LeaseCertificate fails structural,
	// domain, value-hash, Merkle inclusion, or FIPS 204 ML-DSA verification.
	ErrCertInvalid = errors.New("quasarha: lease certificate verification failed")
	// ErrInvalidAuthorityConfig indicates a misconfigured Quasar Authority.
	ErrInvalidAuthorityConfig = errors.New("quasarha: invalid authority configuration")
	// ErrVerifyOnlyAuthority indicates CertifyLease/CertifyCheckpoint was called
	// on a verify-only Authority created via NewVerifier (no private signing keys).
	ErrVerifyOnlyAuthority = errors.New("quasarha: verify-only authority cannot sign certificates")
)

// VoterSigner represents one independent consensus voter capable of producing
// FIPS 204 ML-DSA-65 signatures over domain-separated Quasar messages.
type VoterSigner interface {
	NodeID() string
	FaultDomain() string
	ValidatorID() [32]byte
	PublicKey() []byte
	Weight() uint64
	KeyVersion() uint32
	Scheme() quasar.QuorumSchemeID
	Sign(ctx context.Context, message, fipsCtx []byte) ([]byte, error)
}

// PublicVoter describes the public-key-only consensus identity of one Quasar
// voter. Used by verify-only consumers (such as Hanzo Ingress) that must verify
// FIPS 204 ML-DSA-65 WeightedQuorumCerts without holding private signing keys.
type PublicVoter struct {
	NodeID      string
	FaultDomain string
	ValidatorID [32]byte // optional; derived from NodeID via DeriveValidatorID when zero
	PublicKey   []byte
	Weight      uint64                // defaults to 1 when 0
	KeyVersion  uint32                // defaults to 1 when 0
	Scheme      quasar.QuorumSchemeID // defaults to QuorumSchemeMLDSA65 when 0
}

// PublicVoterFromSigner projects a VoterSigner onto its public-key-only identity.
func PublicVoterFromSigner(v VoterSigner) PublicVoter {
	if v == nil {
		return PublicVoter{}
	}
	return PublicVoter{
		NodeID:      v.NodeID(),
		FaultDomain: v.FaultDomain(),
		ValidatorID: v.ValidatorID(),
		PublicKey:   v.PublicKey(),
		Weight:      v.Weight(),
		KeyVersion:  v.KeyVersion(),
		Scheme:      v.Scheme(),
	}
}

// LocalVoter is an in-process FIPS 204 ML-DSA-65 voter used for local Quasar
// consensus nodes, embedded tests, and deterministic partition fault injection.
type LocalVoter struct {
	nodeID      string
	faultDomain string
	validatorID [32]byte
	weight      uint64
	keyVersion  uint32
	priv        *mldsa.PrivateKey
	pubBytes    []byte
	online      atomic.Bool
}

// GenerateVoter generates a real FIPS 204 ML-DSA-65 keypair for a consensus voter.
func GenerateVoter(nodeID, faultDomain string, weight uint64) (*LocalVoter, error) {
	if nodeID == "" || faultDomain == "" {
		return nil, fmt.Errorf("%w: nodeID and faultDomain are required", ErrInvalidAuthorityConfig)
	}
	if weight == 0 {
		weight = 1
	}
	priv, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	if err != nil {
		return nil, fmt.Errorf("quasarha: generate ML-DSA-65 key for %s: %w", nodeID, err)
	}
	pub := priv.Public().(*mldsa.PublicKey)
	v := &LocalVoter{
		nodeID:      nodeID,
		faultDomain: faultDomain,
		validatorID: DeriveValidatorID(nodeID),
		weight:      weight,
		keyVersion:  1,
		priv:        priv,
		pubBytes:    append([]byte(nil), pub.Bytes()...),
	}
	v.online.Store(true)
	return v, nil
}

// DeriveValidatorID derives a deterministic 32-byte Quasar ValidatorID from a
// stable Hanzo node ID.
func DeriveValidatorID(nodeID string) [32]byte {
	return sha256.Sum256([]byte("hanzo/ha/quasar/voter/v1:" + nodeID))
}

func (v *LocalVoter) NodeID() string               { return v.nodeID }
func (v *LocalVoter) FaultDomain() string          { return v.faultDomain }
func (v *LocalVoter) ValidatorID() [32]byte        { return v.validatorID }
func (v *LocalVoter) PublicKey() []byte            { return append([]byte(nil), v.pubBytes...) }
func (v *LocalVoter) Weight() uint64               { return v.weight }
func (v *LocalVoter) KeyVersion() uint32           { return v.keyVersion }
func (v *LocalVoter) Scheme() quasar.QuorumSchemeID { return quasar.QuorumSchemeMLDSA65 }

// SetOnline toggles whether this voter participates in signing (for partition tests).
func (v *LocalVoter) SetOnline(online bool) { v.online.Store(online) }

// Online reports whether this voter is currently reachable.
func (v *LocalVoter) Online() bool { return v.online.Load() }

// Sign signs message under the FIPS 204 ML-DSA-65 context if the voter is online.
func (v *LocalVoter) Sign(ctx context.Context, message, fipsCtx []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !v.online.Load() {
		return nil, fmt.Errorf("voter %s offline", v.nodeID)
	}
	return v.priv.SignCtx(rand.Reader, message, fipsCtx)
}

// LeaseCertificate binds a fenced ha.Lease to a real, verifiable Lux Quasar
// post-quantum WeightedQuorumCert and canonical QuasarFinalityMessage digest.
type LeaseCertificate struct {
	Domain           Domain                     `json:"domain"`
	Profile          topology.QuorumProfile     `json:"profile"`
	Lease            ha.Lease                   `json:"lease"`
	ValidatorSetRoot [48]byte                   `json:"validator_set_root"`
	FinalityDigest   []byte                     `json:"finality_digest"`
	Cert             *quasar.WeightedQuorumCert `json:"cert"`
}

// AuthorityConfig configures a native Quasar consensus Authority.
type AuthorityConfig struct {
	Domain      Domain
	Profile     topology.QuorumProfile
	NetworkID   uint32
	SetEpoch    uint64
	FIPSContext []byte
	Voters      []VoterSigner
}

// Authority certifies and verifies fenced writer leases and checkpoints using
// real Lux Quasar post-quantum WeightedQuorumCerts (FIPS 204 ML-DSA-65).
type Authority struct {
	domain       Domain
	profile      topology.QuorumProfile
	networkID    uint32
	setEpoch     uint64
	fipsCtx      []byte
	minThreshold uint64
	validatorSet *quasar.WeightedValidatorSet
	voters       []VoterSigner
	leafIndices  map[[32]byte]int
	height       atomic.Uint64
}

// NewAuthority validates the quorum profile and fault-domain placement, commits
// the Quasar WeightedValidatorSet Merkle tree, and returns an Authority.
func NewAuthority(cfg AuthorityConfig) (*Authority, error) {
	if cfg.Domain == "" {
		return nil, fmt.Errorf("%w: domain is required", ErrInvalidAuthorityConfig)
	}
	if err := cfg.Profile.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAuthorityConfig, err)
	}
	if len(cfg.Voters) != cfg.Profile.Voters {
		return nil, fmt.Errorf("%w: profile %q requires %d voters, got %d",
			ErrInvalidAuthorityConfig, cfg.Profile.Name, cfg.Profile.Voters, len(cfg.Voters))
	}

	voterDomains := make(map[string]string, len(cfg.Voters))
	leaves := make([]quasar.WeightedValidatorLeaf, len(cfg.Voters))
	for i, v := range cfg.Voters {
		if v == nil {
			return nil, fmt.Errorf("%w: nil voter at index %d", ErrInvalidAuthorityConfig, i)
		}
		voterDomains[v.NodeID()] = v.FaultDomain()
		leaves[i] = quasar.WeightedValidatorLeaf{
			ValidatorID:    v.ValidatorID(),
			PublicKey:      v.PublicKey(),
			VotingWeight:   v.Weight(),
			ParameterSetID: uint8(v.Scheme()),
			KeyVersion:     v.KeyVersion(),
		}
	}
	if err := topology.ValidatePlacement(cfg.Profile, voterDomains); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAuthorityConfig, err)
	}

	setEpoch := cfg.SetEpoch
	if setEpoch == 0 {
		setEpoch = 1
	}
	wset, err := quasar.BuildWeightedValidatorSet(setEpoch, leaves)
	if err != nil {
		return nil, fmt.Errorf("%w: build weighted validator set: %v", ErrInvalidAuthorityConfig, err)
	}

	sorted := wset.Leaves()
	leafIndices := make(map[[32]byte]int, len(sorted))
	for i, leaf := range sorted {
		leafIndices[leaf.ValidatorID] = i
	}

	// Derive the minimum weight threshold corresponding to Profile.Quorum
	// (smallest sum of Profile.Quorum voters so weight threshold never weakens
	// the profile's voter quorum count).
	weights := make([]uint64, len(sorted))
	for i, l := range sorted {
		weights[i] = l.VotingWeight
	}
	// Simple insertion sort ascending.
	for i := 1; i < len(weights); i++ {
		for j := i; j > 0 && weights[j] < weights[j-1]; j-- {
			weights[j], weights[j-1] = weights[j-1], weights[j]
		}
	}
	var minThreshold uint64
	for i := 0; i < cfg.Profile.Quorum; i++ {
		minThreshold += weights[i]
	}

	netID := cfg.NetworkID
	if netID == 0 {
		netID = DefaultNetworkID
	}
	fipsCtx := cfg.FIPSContext
	if len(fipsCtx) == 0 {
		fipsCtx = []byte(DefaultFIPSContext)
	}

	votersCopy := make([]VoterSigner, len(cfg.Voters))
	copy(votersCopy, cfg.Voters)

	return &Authority{
		domain:       cfg.Domain,
		profile:      cfg.Profile,
		networkID:    netID,
		setEpoch:     setEpoch,
		fipsCtx:      append([]byte(nil), fipsCtx...),
		minThreshold: minThreshold,
		validatorSet: wset,
		voters:       votersCopy,
		leafIndices:  leafIndices,
	}, nil
}

// VerifierOption customizes a verify-only Authority created by NewVerifier.
type VerifierOption func(*verifierOptions)

type verifierOptions struct {
	profile     topology.QuorumProfile
	hasProfile  bool
	networkID   uint32
	setEpoch    uint64
	fipsContext []byte
}

// WithProfile sets an explicit CFT or BFT QuorumProfile on a verify-only Authority.
func WithProfile(profile topology.QuorumProfile) VerifierOption {
	return func(o *verifierOptions) {
		o.profile = profile
		o.hasProfile = true
	}
}

// WithNetworkID overrides the default Quasar network ID on a verify-only Authority.
func WithNetworkID(networkID uint32) VerifierOption {
	return func(o *verifierOptions) { o.networkID = networkID }
}

// WithSetEpoch pins the expected validator-set epoch on a verify-only Authority.
func WithSetEpoch(setEpoch uint64) VerifierOption {
	return func(o *verifierOptions) { o.setEpoch = setEpoch }
}

// WithFIPSContext overrides the FIPS 204 ML-DSA signing context on a verify-only Authority.
func WithFIPSContext(fipsCtx []byte) VerifierOption {
	return func(o *verifierOptions) { o.fipsContext = append([]byte(nil), fipsCtx...) }
}

func defaultProfileForVoterCount(n int) (topology.QuorumProfile, error) {
	switch n {
	case 3:
		return topology.ProfileCFT3, nil
	case 4:
		return topology.ProfileBFT4, nil
	case 5:
		return topology.ProfileBFT5, nil
	case 7:
		return topology.ProfileBFT7HIP0125, nil
	default:
		return topology.QuorumProfile{}, fmt.Errorf("%w: cannot infer quorum profile for %d voters; pass WithProfile", ErrInvalidAuthorityConfig, n)
	}
}

// NewVerifier constructs a verify-only Quasar Authority using only committed
// public voter keys (no private signing material). Consumers such as Hanzo
// Ingress use NewVerifier to verify ML-DSA-65 WeightedQuorumCerts without
// holding consensus signing keys. Calling CertifyLease/CertifyCheckpoint on
// the returned Authority fails closed with ErrVerifyOnlyAuthority.
func NewVerifier(voters []PublicVoter, domain Domain, opts ...VerifierOption) (*Authority, error) {
	if domain == "" {
		return nil, fmt.Errorf("%w: domain is required", ErrInvalidAuthorityConfig)
	}
	if len(voters) == 0 {
		return nil, fmt.Errorf("%w: at least 3 public voters are required", ErrInvalidAuthorityConfig)
	}

	var vo verifierOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&vo)
		}
	}
	profile := vo.profile
	if !vo.hasProfile {
		var err error
		profile, err = defaultProfileForVoterCount(len(voters))
		if err != nil {
			return nil, err
		}
	}
	if err := profile.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAuthorityConfig, err)
	}
	if len(voters) != profile.Voters {
		return nil, fmt.Errorf("%w: profile %q requires %d voters, got %d",
			ErrInvalidAuthorityConfig, profile.Name, profile.Voters, len(voters))
	}

	voterDomains := make(map[string]string, len(voters))
	leaves := make([]quasar.WeightedValidatorLeaf, len(voters))
	for i, v := range voters {
		if v.NodeID == "" || v.FaultDomain == "" {
			return nil, fmt.Errorf("%w: voter %d requires nodeID and faultDomain", ErrInvalidAuthorityConfig, i)
		}
		if len(v.PublicKey) == 0 {
			return nil, fmt.Errorf("%w: voter %q requires non-empty public key", ErrInvalidAuthorityConfig, v.NodeID)
		}
		vid := v.ValidatorID
		if vid == ([32]byte{}) {
			vid = DeriveValidatorID(v.NodeID)
		}
		weight := v.Weight
		if weight == 0 {
			weight = 1
		}
		keyVer := v.KeyVersion
		if keyVer == 0 {
			keyVer = 1
		}
		scheme := v.Scheme
		if scheme == 0 {
			scheme = quasar.QuorumSchemeMLDSA65
		}
		voterDomains[v.NodeID] = v.FaultDomain
		leaves[i] = quasar.WeightedValidatorLeaf{
			ValidatorID:    vid,
			PublicKey:      append([]byte(nil), v.PublicKey...),
			VotingWeight:   weight,
			ParameterSetID: uint8(scheme),
			KeyVersion:     keyVer,
		}
	}
	if err := topology.ValidatePlacement(profile, voterDomains); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAuthorityConfig, err)
	}

	setEpoch := vo.setEpoch
	if setEpoch == 0 {
		setEpoch = 1
	}
	wset, err := quasar.BuildWeightedValidatorSet(setEpoch, leaves)
	if err != nil {
		return nil, fmt.Errorf("%w: build weighted validator set: %v", ErrInvalidAuthorityConfig, err)
	}

	sorted := wset.Leaves()
	leafIndices := make(map[[32]byte]int, len(sorted))
	weights := make([]uint64, len(sorted))
	for i, leaf := range sorted {
		leafIndices[leaf.ValidatorID] = i
		weights[i] = leaf.VotingWeight
	}
	for i := 1; i < len(weights); i++ {
		for j := i; j > 0 && weights[j] < weights[j-1]; j-- {
			weights[j], weights[j-1] = weights[j-1], weights[j]
		}
	}
	var minThreshold uint64
	for i := 0; i < profile.Quorum; i++ {
		minThreshold += weights[i]
	}

	netID := vo.networkID
	if netID == 0 {
		netID = DefaultNetworkID
	}
	fipsCtx := vo.fipsContext
	if len(fipsCtx) == 0 {
		fipsCtx = []byte(DefaultFIPSContext)
	}

	return &Authority{
		domain:       domain,
		profile:      profile,
		networkID:    netID,
		setEpoch:     setEpoch,
		fipsCtx:      append([]byte(nil), fipsCtx...),
		minThreshold: minThreshold,
		validatorSet: wset,
		voters:       nil, // verify-only: holds no signing keys
		leafIndices:  leafIndices,
	}, nil
}

// Domain returns the Authority's isolated domain.
func (a *Authority) Domain() Domain { return a.domain }

// Profile returns the Authority's CFT or BFT QuorumProfile.
func (a *Authority) Profile() topology.QuorumProfile { return a.profile }

// ValidatorSetRoot returns the 48-byte Quasar Merkle commitment over all voters.
func (a *Authority) ValidatorSetRoot() [48]byte { return a.validatorSet.Root() }

// MinThreshold returns the pinned quorum weight floor enforced on every cert.
func (a *Authority) MinThreshold() uint64 { return a.minThreshold }

// LeaseValueHash deterministically binds a domain, key, owner, address, epoch,
// and quorum profile into a 32-byte Quasar ValueHash.
func LeaseValueHash(domain Domain, profile topology.QuorumProfile, lease ha.Lease) [32]byte {
	h := sha256.New()
	writePart := func(s string) {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write([]byte(s))
	}
	writePart("hanzo/ha/lease/v1")
	writePart(string(domain))
	writePart(profile.Name)
	writePart(string(profile.Model))
	writePart(lease.Key)
	writePart(lease.Owner.ID)
	writePart(lease.Owner.Addr)
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], uint64(lease.Round))
	_, _ = h.Write(u64[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (a *Authority) baseEnvelope(height uint64, round uint32, qcType uint8, valueHash [32]byte) quasar.QuorumMessageEnvelope {
	return quasar.QuorumMessageEnvelope{
		ProfileID:        DefaultProfileID,
		HashSuite:        config.HashSuiteSHA3NIST,
		IdentityScheme:   config.IdentitySchemeMLDSA65,
		FinalityScheme:   config.SigSchemePulsar65,
		ProofPolicy:      config.ProofPolicySTARKFRISHA3PQ,
		ProofBackend:     config.ProofBackendDirectWeightedQuorum,
		ProofFormat:      config.ProofFormatDirectWeightedQuorumV1,
		VerifierID:       config.VerifierDirectWeightedQuorumPQ,
		EffectivePolicy:  1,
		NetworkID:        a.networkID,
		ChainID:          a.domain.ChainID(),
		Epoch:            a.setEpoch,
		Height:           height,
		Round:            round,
		ValueHash:        valueHash,
		QCType:           qcType,
		ValidatorSetRoot: a.validatorSet.Root(),
		QuorumThreshold:  a.minThreshold,
	}
}

func (a *Authority) verifierConfig() quasar.QuorumVerifierConfig {
	return quasar.QuorumVerifierConfig{
		AllowedSchemes: map[quasar.QuorumSchemeID]bool{
			quasar.QuorumSchemeMLDSA65: true,
		},
		Context:      a.fipsCtx,
		MinThreshold: a.minThreshold,
	}
}

// CertifyLease collects independent FIPS 204 ML-DSA-65 signatures from reachable
// voters and produces a verified Quasar WeightedQuorumCert for lease.
// Fails closed with ErrQuorumNotReached if reachable voter weight < MinThreshold.
func (a *Authority) CertifyLease(ctx context.Context, lease ha.Lease) (*LeaseCertificate, error) {
	return a.certify(ctx, lease, QCTypeLeaseGrant)
}

// CertifyCheckpoint produces a Quasar WeightedQuorumCert for a chain/service
// state checkpoint (QCTypeChainCheckpoint, domain-separated from lease grants).
func (a *Authority) CertifyCheckpoint(ctx context.Context, lease ha.Lease) (*LeaseCertificate, error) {
	return a.certify(ctx, lease, QCTypeChainCheckpoint)
}

func (a *Authority) certify(ctx context.Context, lease ha.Lease, qcType uint8) (*LeaseCertificate, error) {
	if len(a.voters) == 0 {
		return nil, ErrVerifyOnlyAuthority
	}
	if lease.Key == "" || lease.Owner.ID == "" || lease.Round == 0 {
		return nil, fmt.Errorf("%w: invalid lease %+v", ha.ErrInvalidLease, lease)
	}
	height := a.height.Add(1)
	round32 := uint32(lease.Round)
	valHash := LeaseValueHash(a.domain, a.profile, lease)
	env := a.baseEnvelope(height, round32, qcType, valHash)

	msg, err := quasar.QuorumConsensusMessage(env)
	if err != nil {
		return nil, fmt.Errorf("quasarha: build quorum consensus message: %w", err)
	}

	type voteRes struct {
		rec quasar.QuorumSignerRecord
		ok  bool
	}
	results := make([]voteRes, len(a.voters))
	var wg sync.WaitGroup
	for i, voter := range a.voters {
		wg.Add(1)
		go func(idx int, v VoterSigner) {
			defer wg.Done()
			sig, signErr := v.Sign(ctx, msg, a.fipsCtx)
			if signErr != nil || len(sig) == 0 {
				return
			}
			leafIdx, ok := a.leafIndices[v.ValidatorID()]
			if !ok {
				return
			}
			proof, proofErr := a.validatorSet.InclusionProof(leafIdx)
			if proofErr != nil {
				return
			}
			results[idx] = voteRes{
				ok: true,
				rec: quasar.QuorumSignerRecord{
					ValidatorID:  v.ValidatorID(),
					PublicKey:    v.PublicKey(),
					VotingWeight: v.Weight(),
					Scheme:       v.Scheme(),
					ParamSetID:   uint8(v.Scheme()),
					KeyVersion:   v.KeyVersion(),
					MerklePath:   proof,
					Signature:    sig,
				},
			}
		}(i, voter)
	}
	wg.Wait()

	var (
		records     []quasar.QuorumSignerRecord
		totalWeight uint64
	)
	for _, r := range results {
		if !r.ok {
			continue
		}
		records = append(records, r.rec)
		totalWeight += r.rec.VotingWeight
	}
	if totalWeight < a.minThreshold || len(records) < a.profile.Quorum {
		return nil, fmt.Errorf(
			"%w: domain=%s profile=%s voters=%d/%d weight=%d/%d",
			ErrQuorumNotReached,
			a.domain,
			a.profile.Name,
			len(records),
			a.profile.Quorum,
			totalWeight,
			a.minThreshold,
		)
	}

	cert, err := quasar.BuildWeightedQuorumCert(quasar.QuorumCertParams{
		ChainID:          env.ChainID,
		Epoch:            env.Epoch,
		Height:           env.Height,
		Round:            env.Round,
		ValueHash:        env.ValueHash,
		QCType:           env.QCType,
		ValidatorSetRoot: env.ValidatorSetRoot,
		QuorumThreshold:  env.QuorumThreshold,
	}, records)
	if err != nil {
		return nil, fmt.Errorf("quasarha: build weighted quorum cert: %w", err)
	}

	// Build canonical Quasar finality digest M binding the full consensus tuple.
	finalityDigest := quasar.QuasarFinalityMessage(quasar.QuasarFinalityParams{
		ChainID:          env.ChainID,
		Epoch:            env.Epoch,
		Height:           env.Height,
		Round:            env.Round,
		BlockID:          env.ValueHash,
		StateRoot:        env.ValueHash,
		SignerSetID:      env.ValidatorSetRoot,
		KeyEraID:         uint64(lease.Round),
		EvidencePolicyID: uint32(env.EffectivePolicy),
		Profile:          uint8(DefaultProfileID & 0xFF),
	})

	lc := &LeaseCertificate{
		Domain:           a.domain,
		Profile:          a.profile,
		Lease:            lease,
		ValidatorSetRoot: a.validatorSet.Root(),
		FinalityDigest:   finalityDigest,
		Cert:             cert,
	}
	if err := a.VerifyLeaseCert(lc); err != nil {
		return nil, err
	}
	return lc, nil
}

// VerifyLeaseCert performs complete fail-closed cryptographic verification of a
// LeaseCertificate against this Authority's domain, profile, validator set root,
// MinThreshold floor, Merkle inclusion proofs, and FIPS 204 ML-DSA-65 signatures.
func (a *Authority) VerifyLeaseCert(lc *LeaseCertificate) error {
	if lc == nil || lc.Cert == nil {
		return fmt.Errorf("%w: nil lease certificate", ErrCertInvalid)
	}
	if lc.Domain != a.domain {
		return fmt.Errorf("%w: domain mismatch got %q want %q", ErrCertInvalid, lc.Domain, a.domain)
	}
	if lc.Profile.Name != a.profile.Name || lc.Profile.Model != a.profile.Model {
		return fmt.Errorf("%w: profile mismatch got %q (%s) want %q (%s)",
			ErrCertInvalid, lc.Profile.Name, lc.Profile.Model, a.profile.Name, a.profile.Model)
	}
	if lc.Cert.ValidatorSetRoot != a.validatorSet.Root() {
		return fmt.Errorf("%w: validator set root mismatch", ErrCertInvalid)
	}
	if lc.Cert.Epoch != a.setEpoch {
		return fmt.Errorf("%w: validator set epoch %d != %d", ErrCertInvalid, lc.Cert.Epoch, a.setEpoch)
	}
	wantHash := LeaseValueHash(lc.Domain, lc.Profile, lc.Lease)
	if lc.Cert.ValueHash != wantHash {
		return fmt.Errorf("%w: value hash does not match claimed lease", ErrCertInvalid)
	}
	env := a.baseEnvelope(lc.Cert.Height, lc.Cert.Round, lc.Cert.QCType, wantHash)
	if err := lc.Cert.Verify(env, a.verifierConfig()); err != nil {
		return fmt.Errorf("%w: %v", ErrCertInvalid, err)
	}
	return nil
}

// VerifyBoundLeaseGrant performs VerifyLeaseCert AND additionally enforces that:
//   - lc.Lease matches expected exactly (preventing cert substitution across keys/owners/epochs/addrs);
//   - lc.Cert.QCType == QCTypeLeaseGrant (rejecting QCTypeChainCheckpoint substitution).
func (a *Authority) VerifyBoundLeaseGrant(lc *LeaseCertificate, expected ha.Lease) error {
	if err := a.VerifyLeaseCert(lc); err != nil {
		return err
	}
	if lc.Lease != expected {
		return fmt.Errorf("%w: certificate lease %+v does not match expected %+v", ErrCertInvalid, lc.Lease, expected)
	}
	if lc.Cert.QCType != QCTypeLeaseGrant {
		return fmt.Errorf("%w: expected QCTypeLeaseGrant (%d), got %d", ErrCertInvalid, QCTypeLeaseGrant, lc.Cert.QCType)
	}
	return nil
}

// LeaseProvider adapts an Authority into ha.Leases for a specific owner member,
// issuing strictly monotonic, Quasar-certified leases per key.
type LeaseProvider struct {
	auth  *Authority
	owner ha.Member

	mu     sync.Mutex
	leases map[string]*LeaseCertificate
}

// NewLeaseProvider creates a ha.Leases backed directly by a Quasar Authority.
func NewLeaseProvider(auth *Authority, owner ha.Member) *LeaseProvider {
	return &LeaseProvider{
		auth:   auth,
		owner:  owner,
		leases: make(map[string]*LeaseCertificate),
	}
}

// Acquire returns a Quasar-certified ha.Lease for key, preserving the round on
// stable renewal and strictly advancing on initial acquisition or owner change.
func (p *LeaseProvider) Acquire(ctx context.Context, key string) (ha.Lease, error) {
	if p.auth == nil {
		return ha.Lease{}, fmt.Errorf("%w: nil authority", ErrInvalidAuthorityConfig)
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	var nextRound ha.Round = 1
	if cur, ok := p.leases[key]; ok {
		if cur.Lease.Owner.ID == p.owner.ID {
			nextRound = cur.Lease.Round
		} else {
			nextRound = cur.Lease.Round + 1
		}
	}
	candidate := ha.Lease{Key: key, Owner: p.owner, Round: nextRound}
	cert, err := p.auth.CertifyLease(ctx, candidate)
	if err != nil {
		return ha.Lease{}, err
	}
	p.leases[key] = cert
	return cert.Lease, nil
}

// LatestCertificate returns the most recent verified Quasar LeaseCertificate for key.
func (p *LeaseProvider) LatestCertificate(key string) (*LeaseCertificate, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c, ok := p.leases[key]
	return c, ok
}

var _ ha.Leases = (*LeaseProvider)(nil)

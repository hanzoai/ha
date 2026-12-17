// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasarha

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/luxfi/consensus/protocol/quasar"

	"hanzo.ai/ha"
	"hanzo.ai/ha/topology"
)

func makeLocalVoters(t *testing.T, n int) ([]*LocalVoter, []VoterSigner) {
	t.Helper()
	locals := make([]*LocalVoter, n)
	signers := make([]VoterSigner, n)
	for i := 0; i < n; i++ {
		v, err := GenerateVoter(fmt.Sprintf("node-%d", i+1), fmt.Sprintf("domain-%d", i+1), 1)
		if err != nil {
			t.Fatalf("GenerateVoter(%d): %v", i+1, err)
		}
		locals[i] = v
		signers[i] = v
	}
	return locals, signers
}

func TestQuasarCFT3CertifiesAndFailsClosedOnQuorumLoss(t *testing.T) {
	locals, signers := makeLocalVoters(t, 3)
	auth, err := NewAuthority(AuthorityConfig{
		Domain:  DomainDataSQL,
		Profile: topology.ProfileCFT3,
		Voters:  signers,
	})
	if err != nil {
		t.Fatalf("NewAuthority(CFT3): %v", err)
	}

	ctx := context.Background()
	l1 := ha.Lease{Key: "/hanzo/ha/pg/writer", Owner: ha.Member{ID: "evo", Addr: "10.0.0.1:5432"}, Round: 1}

	// All 3 voters online -> valid ML-DSA-65 Quasar cert.
	cert, err := auth.CertifyLease(ctx, l1)
	if err != nil {
		t.Fatalf("CertifyLease(3/3): %v", err)
	}
	if err := auth.VerifyLeaseCert(cert); err != nil {
		t.Fatalf("VerifyLeaseCert(3/3): %v", err)
	}
	if len(cert.FinalityDigest) != 32 {
		t.Fatalf("expected 32-byte QuasarFinalityMessage digest, got %d", len(cert.FinalityDigest))
	}

	// 1 voter partitioned (2/3 CFT quorum still held) -> still certifies cleanly.
	locals[2].SetOnline(false)
	l2 := ha.Lease{Key: "/hanzo/ha/pg/writer", Owner: ha.Member{ID: "dgx", Addr: "10.0.0.2:5432"}, Round: 2}
	cert2, err := auth.CertifyLease(ctx, l2)
	if err != nil {
		t.Fatalf("CertifyLease(2/3): %v", err)
	}
	if err := auth.VerifyLeaseCert(cert2); err != nil {
		t.Fatalf("VerifyLeaseCert(2/3): %v", err)
	}

	// 2 voters partitioned (1/3 < 2/3) -> MUST FAIL CLOSED.
	locals[1].SetOnline(false)
	_, err = auth.CertifyLease(ctx, ha.Lease{Key: "/hanzo/ha/pg/writer", Owner: ha.Member{ID: "evo"}, Round: 3})
	if !errors.Is(err, ErrQuorumNotReached) {
		t.Fatalf("expected ErrQuorumNotReached with 1/3 voters, got %v", err)
	}
}

func TestQuasarHIP0125BFT7FinalityAndDomainIsolation(t *testing.T) {
	// HIP-0125: 7 independent voters across 7 fault domains, Q=5/7 BFT finality (tolerates f=2).
	locals, signers := makeLocalVoters(t, 7)
	chainAuth, err := NewAuthority(AuthorityConfig{
		Domain:  DomainChain,
		Profile: topology.ProfileBFT7HIP0125,
		Voters:  signers,
	})
	if err != nil {
		t.Fatalf("NewAuthority(HIP-0125): %v", err)
	}
	kvAuth, err := NewAuthority(AuthorityConfig{
		Domain:  DomainDataKV,
		Profile: topology.ProfileBFT7HIP0125,
		Voters:  signers,
	})
	if err != nil {
		t.Fatalf("NewAuthority(KV): %v", err)
	}

	ctx := context.Background()
	// Lose 2 voters (5/7 remaining) -> still meets HIP-0125 BFT quorum!
	locals[5].SetOnline(false)
	locals[6].SetOnline(false)

	lease := ha.Lease{Key: "hanzod/validator-epoch", Owner: ha.Member{ID: "node-1", Addr: "10.0.0.1:9650"}, Round: 7}
	cert, err := chainAuth.CertifyLease(ctx, lease)
	if err != nil {
		t.Fatalf("CertifyLease(5/7 HIP-0125): %v", err)
	}
	if err := chainAuth.VerifyLeaseCert(cert); err != nil {
		t.Fatalf("VerifyLeaseCert(5/7): %v", err)
	}

	// Cross-domain replay protection: a DomainChain cert MUST NOT verify under DomainDataKV.
	if err := kvAuth.VerifyLeaseCert(cert); !errors.Is(err, ErrCertInvalid) {
		t.Fatalf("expected ErrCertInvalid on cross-domain replay, got %v", err)
	}

	// Tampering with lease owner or epoch MUST fail verification.
	tampered := *cert
	tampered.Lease.Owner.ID = "evil-node"
	if err := chainAuth.VerifyLeaseCert(&tampered); !errors.Is(err, ErrCertInvalid) {
		t.Fatalf("expected ErrCertInvalid on tampered owner, got %v", err)
	}

	// Lose a 3rd voter (4/7 < 5/7) -> MUST FAIL CLOSED.
	locals[4].SetOnline(false)
	if _, err := chainAuth.CertifyLease(ctx, lease); !errors.Is(err, ErrQuorumNotReached) {
		t.Fatalf("expected ErrQuorumNotReached at 4/7 (< 5/7), got %v", err)
	}
}

func TestQuasarLeaseProviderImplementsHaLeases(t *testing.T) {
	_, signers := makeLocalVoters(t, 4)
	auth, err := NewAuthority(AuthorityConfig{
		Domain:  DomainIngress,
		Profile: topology.ProfileBFT4,
		Voters:  signers,
	})
	if err != nil {
		t.Fatalf("NewAuthority(BFT4): %v", err)
	}
	lp := NewLeaseProvider(auth, ha.Member{ID: "ingress-1", Addr: "10.0.0.1:443"})

	l1, err := lp.Acquire(context.Background(), "route/pg-primary")
	if err != nil {
		t.Fatalf("Acquire(1): %v", err)
	}
	l2, err := lp.Acquire(context.Background(), "route/pg-primary")
	if err != nil {
		t.Fatalf("Acquire(2): %v", err)
	}
	if l1 != l2 || l1.Round != 1 {
		t.Fatalf("stable owner renewal should preserve round 1, got %+v vs %+v", l1, l2)
	}
	cert, ok := lp.LatestCertificate("route/pg-primary")
	if !ok || auth.VerifyLeaseCert(cert) != nil {
		t.Fatalf("expected verified latest certificate")
	}
}

func TestNewVerifierPublicKeyOnlyAndVerifyBoundLeaseGrant(t *testing.T) {
	_, signers := makeLocalVoters(t, 3)
	signerAuth, err := NewAuthority(AuthorityConfig{
		Domain:  DomainDataSQL,
		Profile: topology.ProfileCFT3,
		Voters:  signers,
	})
	if err != nil {
		t.Fatalf("NewAuthority: %v", err)
	}

	pubVoters := make([]PublicVoter, len(signers))
	for i, s := range signers {
		pubVoters[i] = PublicVoterFromSigner(s)
	}

	verifier, err := NewVerifier(pubVoters, DomainDataSQL)
	if err != nil {
		t.Fatalf("NewVerifier(CFT3): %v", err)
	}
	if verifier.ValidatorSetRoot() != signerAuth.ValidatorSetRoot() {
		t.Fatalf("validator set root mismatch between signer and verify-only authority")
	}

	ctx := context.Background()
	l1 := ha.Lease{Key: "/hanzo/ha/pg/writer", Owner: ha.Member{ID: "pg-1", Addr: "10.0.0.1:5432"}, Round: 1}

	// Verify-only authority MUST refuse signing.
	if _, err := verifier.CertifyLease(ctx, l1); !errors.Is(err, ErrVerifyOnlyAuthority) {
		t.Fatalf("expected ErrVerifyOnlyAuthority on CertifyLease, got %v", err)
	}
	if _, err := verifier.CertifyCheckpoint(ctx, l1); !errors.Is(err, ErrVerifyOnlyAuthority) {
		t.Fatalf("expected ErrVerifyOnlyAuthority on CertifyCheckpoint, got %v", err)
	}

	// Valid lease grant signed by quorum MUST verify via public-key-only verifier.
	cert, err := signerAuth.CertifyLease(ctx, l1)
	if err != nil {
		t.Fatalf("CertifyLease: %v", err)
	}
	if err := verifier.VerifyBoundLeaseGrant(cert, l1); err != nil {
		t.Fatalf("VerifyBoundLeaseGrant(valid): %v", err)
	}

	// Cert substitution for a different lease (different owner or epoch) MUST fail.
	otherLease := ha.Lease{Key: "/hanzo/ha/pg/writer", Owner: ha.Member{ID: "pg-2", Addr: "10.0.0.2:5432"}, Round: 1}
	if err := verifier.VerifyBoundLeaseGrant(cert, otherLease); !errors.Is(err, ErrCertInvalid) {
		t.Fatalf("expected ErrCertInvalid on lease substitution, got %v", err)
	}

	// Checkpoint cert MUST be rejected by VerifyBoundLeaseGrant.
	ckptCert, err := signerAuth.CertifyCheckpoint(ctx, l1)
	if err != nil {
		t.Fatalf("CertifyCheckpoint: %v", err)
	}
	if err := verifier.VerifyBoundLeaseGrant(ckptCert, l1); !errors.Is(err, ErrCertInvalid) {
		t.Fatalf("expected ErrCertInvalid on QCTypeChainCheckpoint substitution, got %v", err)
	}

	// Domain mismatch verifier MUST reject SQL cert.
	kvVerifier, err := NewVerifier(pubVoters, DomainDataKV)
	if err != nil {
		t.Fatalf("NewVerifier(KV): %v", err)
	}
	if err := kvVerifier.VerifyBoundLeaseGrant(cert, l1); !errors.Is(err, ErrCertInvalid) {
		t.Fatalf("expected ErrCertInvalid on cross-domain verification, got %v", err)
	}

	// Explicit WithProfile option works for 5-voter CFT5.
	_, signers5 := makeLocalVoters(t, 5)
	pub5 := make([]PublicVoter, len(signers5))
	for i, s := range signers5 {
		pub5[i] = PublicVoterFromSigner(s)
	}
	cft5Verifier, err := NewVerifier(pub5, DomainDataKV, WithProfile(topology.ProfileCFT5))
	if err != nil {
		t.Fatalf("NewVerifier(CFT5): %v", err)
	}
	if cft5Verifier.Profile().Name != topology.ProfileCFT5.Name {
		t.Fatalf("expected profile %s, got %s", topology.ProfileCFT5.Name, cft5Verifier.Profile().Name)
	}
}

func TestAllBuiltInDomainsDistinctChainIDs(t *testing.T) {
	want := []struct {
		domain  Domain
		chainID uint32
	}{
		{DomainCloud, 0x48410001},
		{DomainIngress, 0x48410002},
		{DomainDataSQL, 0x48410003},
		{DomainDataKV, 0x48410004},
		{DomainDataS3, 0x48410005},
		{DomainDataDatastore, 0x48410006},
		{DomainDataBase, 0x48410007},
		{DomainChain, 0x48410008},
		{DomainGit, 0x48410009},
		{DomainZT, 0x4841000A},
		{DomainPubSub, 0x4841000B},
		{DomainCD, 0x4841000C},
		{DomainBridge, 0x4841000D},
	}

	seenIDs := make(map[uint32]Domain, len(want))
	seenDomains := make(map[Domain]bool, len(want))
	for _, tc := range want {
		if seenDomains[tc.domain] {
			t.Fatalf("duplicate domain constant %q", tc.domain)
		}
		seenDomains[tc.domain] = true

		got := tc.domain.ChainID()
		if got != tc.chainID {
			t.Fatalf("Domain(%q).ChainID() = %#x, want %#x", tc.domain, got, tc.chainID)
		}
		if prev, dup := seenIDs[got]; dup {
			t.Fatalf("ChainID collision %#x between %q and %q", got, prev, tc.domain)
		}
		seenIDs[got] = tc.domain
	}
}

func TestVerifyLeaseCertRejectsEveryTamperVector(t *testing.T) {
	_, signers := makeLocalVoters(t, 4)
	auth, err := NewAuthority(AuthorityConfig{
		Domain:  DomainDataSQL,
		Profile: topology.ProfileBFT4,
		Voters:  signers,
	})
	if err != nil {
		t.Fatalf("NewAuthority: %v", err)
	}

	lease := ha.Lease{Key: "/hanzo/ha/pg/writer", Owner: ha.Member{ID: "evo", Addr: "10.0.0.1:5432"}, Round: 1}
	orig, err := auth.CertifyLease(context.Background(), lease)
	if err != nil {
		t.Fatalf("CertifyLease: %v", err)
	}
	if err := auth.VerifyLeaseCert(orig); err != nil {
		t.Fatalf("VerifyLeaseCert(orig): %v", err)
	}

	cloneCert := func() *LeaseCertificate {
		cp := *orig
		c := *orig.Cert
		c.Signers = append([]quasar.QuorumSignerRecord(nil), orig.Cert.Signers...)
		for i := range c.Signers {
			c.Signers[i].Signature = append([]byte(nil), c.Signers[i].Signature...)
			c.Signers[i].PublicKey = append([]byte(nil), c.Signers[i].PublicKey...)
			if c.Signers[i].MerklePath != nil {
				mp := *c.Signers[i].MerklePath
				mp.Steps = append([]quasar.WeightedProofStep(nil), mp.Steps...)
				c.Signers[i].MerklePath = &mp
			}
		}
		cp.Cert = &c
		return &cp
	}

	t.Run("tampered signature", func(t *testing.T) {
		bad := cloneCert()
		bad.Cert.Signers[0].Signature[0] ^= 0xFF
		if err := auth.VerifyLeaseCert(bad); !errors.Is(err, ErrCertInvalid) {
			t.Fatalf("expected ErrCertInvalid, got %v", err)
		}
	})
	t.Run("tampered merkle sibling", func(t *testing.T) {
		bad := cloneCert()
		bad.Cert.Signers[0].MerklePath.Steps[0].Sibling[0] ^= 0x01
		if err := auth.VerifyLeaseCert(bad); !errors.Is(err, ErrCertInvalid) {
			t.Fatalf("expected ErrCertInvalid, got %v", err)
		}
	})
	t.Run("tampered public key", func(t *testing.T) {
		bad := cloneCert()
		bad.Cert.Signers[0].PublicKey[0] ^= 0x01
		if err := auth.VerifyLeaseCert(bad); !errors.Is(err, ErrCertInvalid) {
			t.Fatalf("expected ErrCertInvalid, got %v", err)
		}
	})
	t.Run("tampered signer commitment", func(t *testing.T) {
		bad := cloneCert()
		bad.Cert.SignerCommitment[0] ^= 0x01
		if err := auth.VerifyLeaseCert(bad); !errors.Is(err, ErrCertInvalid) {
			t.Fatalf("expected ErrCertInvalid, got %v", err)
		}
	})
	t.Run("tampered aggregate weight", func(t *testing.T) {
		bad := cloneCert()
		bad.Cert.AggregateWeight++
		if err := auth.VerifyLeaseCert(bad); !errors.Is(err, ErrCertInvalid) {
			t.Fatalf("expected ErrCertInvalid, got %v", err)
		}
	})
	t.Run("tampered quorum threshold below floor", func(t *testing.T) {
		bad := cloneCert()
		bad.Cert.QuorumThreshold = 1
		if err := auth.VerifyLeaseCert(bad); !errors.Is(err, ErrCertInvalid) {
			t.Fatalf("expected ErrCertInvalid, got %v", err)
		}
	})
	t.Run("unsorted signers", func(t *testing.T) {
		bad := cloneCert()
		bad.Cert.Signers[0], bad.Cert.Signers[1] = bad.Cert.Signers[1], bad.Cert.Signers[0]
		if err := auth.VerifyLeaseCert(bad); !errors.Is(err, ErrCertInvalid) {
			t.Fatalf("expected ErrCertInvalid, got %v", err)
		}
	})
}


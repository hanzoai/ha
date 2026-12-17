// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasarha

import (
	"context"
	"fmt"
	"testing"

	"hanzo.ai/ha"
	"hanzo.ai/ha/topology"
)

func makeBenchVoters(b *testing.B, n int) ([]*LocalVoter, []VoterSigner) {
	b.Helper()
	locals := make([]*LocalVoter, n)
	signers := make([]VoterSigner, n)
	for i := 0; i < n; i++ {
		v, err := GenerateVoter(fmt.Sprintf("bench-node-%d", i+1), fmt.Sprintf("zone-%d", i+1), 1)
		if err != nil {
			b.Fatalf("GenerateVoter(%d): %v", i+1, err)
		}
		locals[i] = v
		signers[i] = v
	}
	return locals, signers
}

// BenchmarkMLDSA65_KeyGen measures real FIPS 204 ML-DSA-65 voter keypair
// generation latency and allocations.
func BenchmarkMLDSA65_KeyGen(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := GenerateVoter("bench-voter", "zone-1", 1); err != nil {
			b.Fatalf("GenerateVoter: %v", err)
		}
	}
}

// BenchmarkWeightedQuorumCert_3of4_Sign measures end-to-end 3-of-4 BFT
// WeightedQuorumCert certification (parallel FIPS 204 ML-DSA-65 signing across
// 3 online voters of 4, Merkle inclusion proof generation, cert assembly, and
// self-verification).
func BenchmarkWeightedQuorumCert_3of4_Sign(b *testing.B) {
	locals, signers := makeBenchVoters(b, 4)
	// Take 1 voter offline so exactly 3-of-4 quorum signatures are produced.
	locals[3].SetOnline(false)

	auth, err := NewAuthority(AuthorityConfig{
		Domain:  DomainDataSQL,
		Profile: topology.ProfileBFT4,
		Voters:  signers,
	})
	if err != nil {
		b.Fatalf("NewAuthority(BFT4): %v", err)
	}

	ctx := context.Background()
	lease := ha.Lease{
		Key:   "/hanzo/ha/pg/writer",
		Owner: ha.Member{ID: "evo", Addr: "10.0.0.1:5432"},
		Round: 1,
	}

	// Warmup & verify exact 3-of-4 signer count.
	cert, err := auth.CertifyLease(ctx, lease)
	if err != nil {
		b.Fatalf("CertifyLease warmup: %v", err)
	}
	if got := len(cert.Cert.Signers); got != 3 {
		b.Fatalf("expected 3 signers in 3-of-4 cert, got %d", got)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		lease.Round = ha.Round(i + 1)
		if _, err := auth.CertifyLease(ctx, lease); err != nil {
			b.Fatalf("CertifyLease: %v", err)
		}
	}
}

// BenchmarkWeightedQuorumCert_3of4_Verify measures verify-only FIPS 204
// ML-DSA-65 WeightedQuorumCert verification (Merkle root inclusion proofs,
// threshold check, domain-separated QuorumMessageEnvelope, and 3 ML-DSA-65
// signature verifications).
func BenchmarkWeightedQuorumCert_3of4_Verify(b *testing.B) {
	locals, signers := makeBenchVoters(b, 4)
	locals[3].SetOnline(false)

	auth, err := NewAuthority(AuthorityConfig{
		Domain:  DomainDataSQL,
		Profile: topology.ProfileBFT4,
		Voters:  signers,
	})
	if err != nil {
		b.Fatalf("NewAuthority(BFT4): %v", err)
	}

	pubVoters := make([]PublicVoter, len(signers))
	for i, s := range signers {
		pubVoters[i] = PublicVoterFromSigner(s)
	}
	verifier, err := NewVerifier(pubVoters, DomainDataSQL, WithProfile(topology.ProfileBFT4))
	if err != nil {
		b.Fatalf("NewVerifier(BFT4): %v", err)
	}

	lease := ha.Lease{
		Key:   "/hanzo/ha/pg/writer",
		Owner: ha.Member{ID: "evo", Addr: "10.0.0.1:5432"},
		Round: 1,
	}
	cert, err := auth.CertifyLease(context.Background(), lease)
	if err != nil {
		b.Fatalf("CertifyLease: %v", err)
	}
	if len(cert.Cert.Signers) != 3 {
		b.Fatalf("expected 3 signers, got %d", len(cert.Cert.Signers))
	}

	b.Run("Sequential", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := verifier.VerifyLeaseCert(cert); err != nil {
				b.Fatalf("VerifyLeaseCert: %v", err)
			}
		}
	})

	b.Run("VerifyBoundLeaseGrant", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := verifier.VerifyBoundLeaseGrant(cert, lease); err != nil {
				b.Fatalf("VerifyBoundLeaseGrant: %v", err)
			}
		}
	})

	b.Run("Parallel", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				if err := verifier.VerifyLeaseCert(cert); err != nil {
					b.Errorf("VerifyLeaseCert: %v", err)
					return
				}
			}
		})
	})
}

// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package adapters

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"hanzo.ai/ha"
	"hanzo.ai/ha/quasarha"
	"hanzo.ai/ha/topology"
)

func buildBenchSharedVoters(tb testing.TB, profile topology.QuorumProfile) ([]*quasarha.LocalVoter, []quasarha.VoterSigner) {
	tb.Helper()
	locals := make([]*quasarha.LocalVoter, profile.Voters)
	signers := make([]quasarha.VoterSigner, profile.Voters)
	for i := 0; i < profile.Voters; i++ {
		v, err := quasarha.GenerateVoter(fmt.Sprintf("quasar-node-%d", i+1), fmt.Sprintf("zone-%d", i+1), 1)
		if err != nil {
			tb.Fatalf("GenerateVoter(%d): %v", i+1, err)
		}
		locals[i] = v
		signers[i] = v
	}
	return locals, signers
}

// TestNinePlaneCryptographicNonReplay proves that across all 9 canonical Quasar
// network planes (sql, kv, s3, datastore, pubsub, git, zt, cd, bridge) sharing
// a single ML-DSA-65 BFT4 (3-of-4) voter set:
//   - All 9 own-domain certs verify cleanly.
//   - All 72 cross-domain pairs fail closed directly.
//   - All 72 cross-domain pairs ALSO fail cryptographically inside ML-DSA-65
//     WeightedQuorumCert verification even when an attacker rewrites Domain and
//     ValueHash to match the target plane (ChainID is bound in the signed
//     QuorumMessageEnvelope).
func TestNinePlaneCryptographicNonReplay(t *testing.T) {
	ctx := context.Background()
	planes := CanonicalNetworkPlanes()
	if len(planes) != 9 {
		t.Fatalf("expected 9 canonical network planes, got %d", len(planes))
	}

	locals, signers := buildBenchSharedVoters(t, topology.ProfileBFT4)
	locals[3].SetOnline(false) // exact 3-of-4 BFT quorum

	auths := make(map[string]*quasarha.Authority, len(planes))
	certs := make(map[string]*quasarha.LeaseCertificate, len(planes))
	for _, p := range planes {
		auth, err := quasarha.NewAuthority(quasarha.AuthorityConfig{
			Domain:  p.Domain,
			Profile: topology.ProfileBFT4,
			Voters:  signers,
		})
		if err != nil {
			t.Fatalf("NewAuthority(%s): %v", p.Name, err)
		}
		auths[p.Name] = auth

		leaseVal := ha.Lease{
			Key:   p.LeaseKey,
			Owner: ha.Member{ID: "evo", Addr: fmt.Sprintf("10.0.0.1:%d", p.ZAPPort)},
			Round: 1,
		}
		cert, err := auth.CertifyLease(ctx, leaseVal)
		if err != nil {
			t.Fatalf("CertifyLease(%s): %v", p.Name, err)
		}
		certs[p.Name] = cert
	}

	verifiedOwn := 0
	rejectedDirect := 0
	rejectedCrypto := 0
	for _, src := range planes {
		for _, dst := range planes {
			if src.Name == dst.Name {
				if err := auths[dst.Name].VerifyLeaseCert(certs[src.Name]); err != nil {
					t.Fatalf("own-domain VerifyLeaseCert(%s): %v", src.Name, err)
				}
				verifiedOwn++
				continue
			}

			// 1. Direct cross-domain replay fails closed.
			if err := auths[dst.Name].VerifyLeaseCert(certs[src.Name]); !errors.Is(err, quasarha.ErrCertInvalid) {
				t.Fatalf("direct cross-domain replay %s -> %s not rejected: %v", src.Name, dst.Name, err)
			}
			rejectedDirect++

			// 2. Active header-spoofed replay rewriting Domain + ValueHash still
			// fails cryptographically inside WeightedQuorumCert.Verify (ChainID mismatch).
			forged := *certs[src.Name]
			forgedCert := *certs[src.Name].Cert
			forged.Domain = dst.Domain
			forgedCert.ValueHash = quasarha.LeaseValueHash(dst.Domain, forged.Profile, forged.Lease)
			forged.Cert = &forgedCert
			if err := auths[dst.Name].VerifyLeaseCert(&forged); !errors.Is(err, quasarha.ErrCertInvalid) {
				t.Fatalf("spoofed cross-domain replay %s -> %s not rejected: %v", src.Name, dst.Name, err)
			}
			rejectedCrypto++
		}
	}

	if verifiedOwn != 9 || rejectedDirect != 72 || rejectedCrypto != 72 {
		t.Fatalf("unexpected counts: own=%d direct=%d crypto=%d", verifiedOwn, rejectedDirect, rejectedCrypto)
	}
}

// BenchmarkNinePlaneCrossDomainNonReplay benchmarks cross-domain non-replay
// verification across all 9 canonical Quasar HA network planes (9 valid own-domain
// verifies + 72 cross-domain rejections).
func BenchmarkNinePlaneCrossDomainNonReplay(b *testing.B) {
	ctx := context.Background()
	planes := CanonicalNetworkPlanes()
	locals, signers := buildBenchSharedVoters(b, topology.ProfileBFT4)
	locals[3].SetOnline(false) // 3-of-4 BFT quorum

	auths := make([]*quasarha.Authority, len(planes))
	certs := make([]*quasarha.LeaseCertificate, len(planes))
	spoofed := make([][]*quasarha.LeaseCertificate, len(planes))

	for i, p := range planes {
		auth, err := quasarha.NewAuthority(quasarha.AuthorityConfig{
			Domain:  p.Domain,
			Profile: topology.ProfileBFT4,
			Voters:  signers,
		})
		if err != nil {
			b.Fatalf("NewAuthority(%s): %v", p.Name, err)
		}
		auths[i] = auth
		cert, err := auth.CertifyLease(ctx, ha.Lease{
			Key:   p.LeaseKey,
			Owner: ha.Member{ID: "evo", Addr: fmt.Sprintf("10.0.0.1:%d", p.ZAPPort)},
			Round: 1,
		})
		if err != nil {
			b.Fatalf("CertifyLease(%s): %v", p.Name, err)
		}
		certs[i] = cert
	}
	for i := range planes {
		spoofed[i] = make([]*quasarha.LeaseCertificate, len(planes))
		for j, dst := range planes {
			if i == j {
				continue
			}
			forged := *certs[i]
			forgedCert := *certs[i].Cert
			forged.Domain = dst.Domain
			forgedCert.ValueHash = quasarha.LeaseValueHash(dst.Domain, forged.Profile, forged.Lease)
			forged.Cert = &forgedCert
			spoofed[i][j] = &forged
		}
	}

	b.Run("Full9x9Matrix_Verify9_Reject72", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for n := 0; n < b.N; n++ {
			for i := range planes {
				for j := range planes {
					err := auths[j].VerifyLeaseCert(certs[i])
					if i == j && err != nil {
						b.Fatalf("own-domain verify failed: %v", err)
					}
					if i != j && !errors.Is(err, quasarha.ErrCertInvalid) {
						b.Fatalf("cross-domain replay %s->%s not rejected", planes[i].Name, planes[j].Name)
					}
				}
			}
		}
	})

	b.Run("SingleSpoofedCrossDomainCryptoReject", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for n := 0; n < b.N; n++ {
			if err := auths[1].VerifyLeaseCert(spoofed[0][1]); !errors.Is(err, quasarha.ErrCertInvalid) {
				b.Fatalf("spoofed replay not rejected: %v", err)
			}
		}
	})
}

// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package topology

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/hanzoai/ha"
)

func TestQuorumProfilesCFTvsBFTExplicitSeparation(t *testing.T) {
	// Verify all canonical profiles pass mathematical validation.
	for _, p := range []QuorumProfile{
		ProfileCFT3,
		ProfileCFT5,
		ProfileBFT4,
		ProfileBFT5,
		ProfileBFT7HIP0125,
	} {
		if err := p.Validate(); err != nil {
			t.Fatalf("canonical profile %q failed validation: %v", p.Name, err)
		}
	}

	// Explicitly verify 3-node 2/3 CFT is NEVER conflated with HIP-0125 7-voter 5/7 BFT.
	if !ProfileCFT3.IsCFT() || ProfileCFT3.IsBFT() || ProfileCFT3.Voters != 3 || ProfileCFT3.Quorum != 2 {
		t.Fatalf("unexpected ProfileCFT3: %+v", ProfileCFT3)
	}
	if !ProfileBFT7HIP0125.IsBFT() || ProfileBFT7HIP0125.IsCFT() || ProfileBFT7HIP0125.Voters != 7 || ProfileBFT7HIP0125.Quorum != 5 || ProfileBFT7HIP0125.SpecRef != "HIP-0125" {
		t.Fatalf("unexpected ProfileBFT7HIP0125: %+v", ProfileBFT7HIP0125)
	}

	// Weakened BFT threshold (3/5 where 2Q-N = 1 <= f=1) MUST be rejected.
	weakBFT := QuorumProfile{
		Name:                        "unsafe-bft-3of5",
		Model:                       ModelBFT,
		Voters:                      5,
		Quorum:                      3,
		MaxFaults:                   1,
		RequireDistinctFaultDomains: true,
	}
	if err := weakBFT.Validate(); !errors.Is(err, ErrUnsafeQuorumThreshold) {
		t.Fatalf("expected ErrUnsafeQuorumThreshold for 3/5 BFT, got %v", err)
	}

	// 3-node BFT is mathematically impossible (N < 3f+1).
	threeNodeBFT := QuorumProfile{
		Name:                        "invalid-3node-bft",
		Model:                       ModelBFT,
		Voters:                      3,
		Quorum:                      2,
		MaxFaults:                   1,
		RequireDistinctFaultDomains: true,
	}
	if err := threeNodeBFT.Validate(); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("expected ErrInvalidProfile for 3-node BFT, got %v", err)
	}
}

func TestValidatePlacementBlocks221OnThreeHostsForBFT(t *testing.T) {
	// Classic broken 2-2-1 BFT placement across 3 hosts MUST be rejected.
	broken221 := map[string]string{
		"v1": "evo",
		"v2": "evo",
		"v3": "dgx",
		"v4": "dgx",
		"v5": "van",
	}
	if err := ValidatePlacement(ProfileBFT5, broken221); !errors.Is(err, ErrFaultDomainViolation) {
		t.Fatalf("expected ErrFaultDomainViolation for 2-2-1 BFT-5 placement, got %v", err)
	}

	// Valid 5-domain 1-1-1-1-1 BFT-5 passes.
	valid5 := map[string]string{
		"v1": "evo",
		"v2": "dgx",
		"v3": "van",
		"v4": "us-west-2",
		"v5": "eu-central-1",
	}
	if err := ValidatePlacement(ProfileBFT5, valid5); err != nil {
		t.Fatalf("valid 5-domain BFT-5 failed: %v", err)
	}

	// Valid 7-domain HIP-0125 BFT-7 passes.
	valid7 := map[string]string{
		"v1": "dom-1", "v2": "dom-2", "v3": "dom-3", "v4": "dom-4",
		"v5": "dom-5", "v6": "dom-6", "v7": "dom-7",
	}
	if err := ValidatePlacement(ProfileBFT7HIP0125, valid7); err != nil {
		t.Fatalf("valid 7-domain HIP-0125 BFT-7 failed: %v", err)
	}
}

func TestClusterLivenessAndQuorumLossFailsClosed(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	cluster, err := NewCluster(ClusterConfig{
		SelfID:      "evo",
		Profile:     ProfileCFT3,
		LivenessTTL: 10 * time.Second,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewCluster: %v", err)
	}

	// Admit 3 independent fault-domain voters: evo, dgx, van.
	for _, n := range []Node{
		{ID: "evo", Addr: "10.0.0.1:5432", FaultDomain: "host-evo", Role: RoleVoter},
		{ID: "dgx", Addr: "10.0.0.2:5432", FaultDomain: "host-dgx", Role: RoleVoter},
		{ID: "van", Addr: "10.0.0.3:5432", FaultDomain: "host-van", Role: RoleVoter},
	} {
		if err := cluster.Admit(n); err != nil {
			t.Fatalf("Admit(%s): %v", n.ID, err)
		}
	}

	// Reject co-locating a duplicate voter in an existing fault domain.
	if err := cluster.Admit(Node{ID: "evo-2", Addr: "10.0.0.4:5432", FaultDomain: "host-evo", Role: RoleVoter}); !errors.Is(err, ErrFaultDomainViolation) {
		t.Fatalf("expected ErrFaultDomainViolation, got %v", err)
	}

	if err := cluster.ValidateFaultDomains(); err != nil {
		t.Fatalf("ValidateFaultDomains: %v", err)
	}

	// All 3 live -> quorum held (3/3 >= 2).
	var m ha.Membership = cluster
	members, err := m.Members(context.Background())
	if err != nil || len(members) != 3 {
		t.Fatalf("Members with 3/3 live = %v, err=%v", members, err)
	}

	// 1 node times out (van expires) -> still holds 2/3 CFT quorum.
	now = now.Add(11 * time.Second)
	_ = cluster.Heartbeat("evo", now)
	_ = cluster.Heartbeat("dgx", now)
	members, err = m.Members(context.Background())
	if err != nil || len(members) != 2 {
		t.Fatalf("Members with 2/3 live = %v, err=%v", members, err)
	}

	// 2nd node times out (only evo remains: 1/3 < 2) -> MUST FAIL CLOSED.
	now = now.Add(11 * time.Second)
	_ = cluster.Heartbeat("evo", now)
	members, err = m.Members(context.Background())
	if !errors.Is(err, ErrQuorumLost) || members != nil {
		t.Fatalf("expected ErrQuorumLost with 1/3 live, got members=%v err=%v", members, err)
	}
}

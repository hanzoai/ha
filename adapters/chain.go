// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package adapters

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/hanzoai/ha"
	"github.com/hanzoai/ha/lease"
	"github.com/hanzoai/ha/quasarha"
	"github.com/hanzoai/ha/topology"
)

// ChainKind identifies a Hanzo/Lux/Zoo sovereign blockchain daemon managed by
// Hanzo HA v1's native Quasar BFT coordination plane.
type ChainKind string

const (
	ChainHanzo ChainKind = "hanzod"
	ChainLux   ChainKind = "luxd"
	ChainZoo   ChainKind = "zood"
)

var (
	// ErrBFTProfileRequired indicates a blockchain chain coordinator was given
	// a non-BFT profile (e.g. 2/3 CFT cannot secure a BFT validator network).
	ErrBFTProfileRequired = errors.New("adapters/chain: blockchain validator coordination requires a BFT quorum profile (e.g. 4/5 or HIP-0125 5/7)")
)

// ValidatorNode describes a blockchain validator managed by ChainCoordinator.
type ValidatorNode struct {
	ID          string
	Addr        string
	FaultDomain string
	Weight      uint64
	KeyEra      uint32
	Draining    bool
}

// ChainCoordinator manages blockchain validator lifecycle, strict BFT fault-domain
// separation (blocking 2-2-1 placements on 3 hosts), deterministic RPC/archive
// placement preferences, and native Lux Quasar PQ checkpoint certification for
// hanzod, luxd, and zood networks.
type ChainCoordinator struct {
	kind    ChainKind
	chainID string
	cluster *topology.Cluster
	auth    *quasarha.Authority
	fence   *ha.EpochFence

	mu      sync.RWMutex
	keyEras map[string]uint32
}

// ChainCoordinatorConfig configures a ChainCoordinator.
type ChainCoordinatorConfig struct {
	Kind        ChainKind
	ChainID     string
	SelfID      string
	Profile     topology.QuorumProfile
	Authority   *quasarha.Authority
	LivenessTTL time.Duration
	Now         func() time.Time
}

// NewChainCoordinator creates a BFT-enforced blockchain coordinator.
// Rejects CFT profiles so 2/3 CFT is never conflated with BFT validator finality.
func NewChainCoordinator(cfg ChainCoordinatorConfig) (*ChainCoordinator, error) {
	if cfg.Kind == "" || cfg.ChainID == "" {
		return nil, fmt.Errorf("%w: chain kind and chainID required", lease.ErrInvalidConfig)
	}
	if !cfg.Profile.IsBFT() {
		return nil, fmt.Errorf("%w: got %q (%s)", ErrBFTProfileRequired, cfg.Profile.Name, cfg.Profile.Model)
	}
	cluster, err := topology.NewCluster(topology.ClusterConfig{
		SelfID:      cfg.SelfID,
		Profile:     cfg.Profile,
		LivenessTTL: cfg.LivenessTTL,
		Now:         cfg.Now,
	})
	if err != nil {
		return nil, err
	}
	return &ChainCoordinator{
		kind:    cfg.Kind,
		chainID: cfg.ChainID,
		cluster: cluster,
		auth:    cfg.Authority,
		fence:   ha.NewEpochFence(),
		keyEras: make(map[string]uint32),
	}, nil
}

// Kind returns the chain daemon kind (hanzod, luxd, or zood).
func (c *ChainCoordinator) Kind() ChainKind { return c.kind }

// Cluster returns the underlying BFT topology cluster.
func (c *ChainCoordinator) Cluster() *topology.Cluster { return c.cluster }

// AdmitValidator enrolls a validator node after enforcing strict 1-validator-per-
// fault-domain BFT placement (preventing 2-2-1 liveness failures).
func (c *ChainCoordinator) AdmitValidator(v ValidatorNode) error {
	if v.KeyEra == 0 {
		v.KeyEra = 1
	}
	err := c.cluster.Admit(topology.Node{
		ID:          v.ID,
		Addr:        v.Addr,
		FaultDomain: v.FaultDomain,
		Role:        topology.RoleVoter,
		Weight:      v.Weight,
		State:       topology.StateAdmitted,
		Metadata: map[string]string{
			"chain_kind": string(c.kind),
			"chain_id":   c.chainID,
		},
	})
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.keyEras[v.ID] = v.KeyEra
	c.mu.Unlock()
	return nil
}

// DrainValidator safely removes a validator from active scheduling while checking
// whether the remaining set still maintains BFT quorum.
func (c *ChainCoordinator) DrainValidator(nodeID string) error {
	return c.cluster.Drain(nodeID)
}

// RotateKeyEra monotonically advances a validator's PQ key-era counter.
func (c *ChainCoordinator) RotateKeyEra(nodeID string) (uint32, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cur, ok := c.keyEras[nodeID]
	if !ok {
		return 0, fmt.Errorf("%w: validator %q", topology.ErrNodeNotFound, nodeID)
	}
	next := cur + 1
	c.keyEras[nodeID] = next
	return next, nil
}

// RPCPlacement returns deterministic Rendezvous placement preferences for RPC /
// archive / indexer workloads across currently live chain nodes.
func (c *ChainCoordinator) RPCPlacement(ctx context.Context, workloadKey string, replicas int) (ha.PlacementPreference, error) {
	members, err := c.cluster.Members(ctx)
	if err != nil {
		return ha.PlacementPreference{}, err
	}
	pref, ok := ha.RankPreferences(fmt.Sprintf("chain/%s/%s/%s", c.kind, c.chainID, workloadKey), members, replicas)
	if !ok {
		return ha.PlacementPreference{}, topology.ErrQuorumLost
	}
	return pref, nil
}

// CertifyCheckpoint produces a real Lux Quasar PQ WeightedQuorumCert (ML-DSA-65)
// attesting a monotonic chain epoch/checkpoint under DomainChain.
func (c *ChainCoordinator) CertifyCheckpoint(ctx context.Context, proposer ha.Member, epoch uint64) (*quasarha.LeaseCertificate, error) {
	if c.auth == nil {
		return nil, fmt.Errorf("%w: quasar authority required for chain checkpoint", quasarha.ErrInvalidAuthorityConfig)
	}
	l := ha.Lease{
		Key:   fmt.Sprintf("chain/%s/%s/checkpoint", c.kind, c.chainID),
		Owner: proposer,
		Round: ha.Round(epoch),
	}
	if err := c.fence.Validate(l); err != nil {
		return nil, err
	}
	cert, err := c.auth.CertifyCheckpoint(ctx, l)
	if err != nil {
		return nil, err
	}
	if err := c.fence.Admit(l); err != nil {
		return nil, err
	}
	return cert, nil
}

// VerifyCheckpoint cryptographically verifies a Quasar PQ chain checkpoint cert
// and checks it against the monotonic epoch fence.
func (c *ChainCoordinator) VerifyCheckpoint(cert *quasarha.LeaseCertificate) error {
	if c.auth == nil {
		return fmt.Errorf("%w: quasar authority required", quasarha.ErrInvalidAuthorityConfig)
	}
	if err := c.auth.VerifyLeaseCert(cert); err != nil {
		return err
	}
	return c.fence.Admit(cert.Lease)
}

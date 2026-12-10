// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package topology provides cluster membership, node admission, liveness
// tracking, fault-domain verification, and explicit quorum accounting for
// Hanzo HA v1.
//
// It strictly separates Crash Fault Tolerant (CFT) profiles (e.g. 3-node 2/3
// CFT control-plane quorum) from Byzantine Fault Tolerant (BFT) profiles
// (e.g. 4-node 3/4, 5-node 4/5, and HIP-0125's 7-voter 5/7 BFT finality) so
// they can never be conflated or weakened.
package topology

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hanzoai/ha"
)

// FaultModel distinguishes crash-fault vs Byzantine-fault quorum mathematics.
type FaultModel string

const (
	// ModelCFT represents Crash Fault Tolerance: N >= 2f + 1, Q = floor(N/2) + 1.
	ModelCFT FaultModel = "cft"
	// ModelBFT represents Byzantine Fault Tolerance: N >= 3f + 1, Q = floor(2N/3) + 1.
	ModelBFT FaultModel = "bft"
)

// NodeRole classifies a cluster member's participation in voting and placement.
type NodeRole string

const (
	RoleVoter    NodeRole = "voter"
	RoleStandby  NodeRole = "standby"
	RoleObserver NodeRole = "observer"
)

// NodeState tracks the admission lifecycle of a node.
type NodeState string

const (
	StatePending  NodeState = "pending"
	StateAdmitted NodeState = "admitted"
	StateDraining NodeState = "draining"
	StateRevoked  NodeState = "revoked"
)

var (
	// ErrInvalidProfile indicates a malformed or mathematically unsafe quorum profile.
	ErrInvalidProfile = errors.New("topology: invalid quorum profile")
	// ErrUnsafeQuorumThreshold indicates a quorum threshold violates CFT majority
	// or BFT intersection safety (2Q - N > f).
	ErrUnsafeQuorumThreshold = errors.New("topology: unsafe quorum threshold violates intersection safety")
	// ErrFaultDomainViolation indicates voters are co-located in the same fault
	// domain (e.g. 2-2-1 across 3 hosts for 5-voter BFT), breaking outage survival.
	ErrFaultDomainViolation = errors.New("topology: fault domain violation")
	// ErrQuorumLost indicates live admitted voters fell below the profile quorum.
	ErrQuorumLost = errors.New("topology: quorum lost (fail-closed)")
	// ErrNodeNotFound indicates an operation referenced an unknown node ID.
	ErrNodeNotFound = errors.New("topology: node not found")
	// ErrInvalidNode indicates missing ID, address, or fault domain on admission.
	ErrInvalidNode = errors.New("topology: invalid node specification")
)

// QuorumProfile defines the exact fault model, voter count, quorum threshold,
// and fault-domain separation policy for a coordination group.
type QuorumProfile struct {
	Name                        string
	Model                       FaultModel
	Voters                      int
	Quorum                      int
	MaxFaults                   int
	RequireDistinctFaultDomains bool
	SpecRef                     string
}

var (
	// ProfileCFT3 is the 3-node 2/3 CFT control-plane quorum (tolerates f=1 crash).
	// Explicitly NOT HIP-0125's 7-voter 5/7 BFT finality.
	ProfileCFT3 = QuorumProfile{
		Name:                        "cft-3-2of3",
		Model:                       ModelCFT,
		Voters:                      3,
		Quorum:                      2,
		MaxFaults:                   1,
		RequireDistinctFaultDomains: true,
		SpecRef:                     "CFT-2/3",
	}

	// ProfileCFT5 is the 5-node 3/5 CFT quorum (tolerates f=2 crashes).
	ProfileCFT5 = QuorumProfile{
		Name:                        "cft-5-3of5",
		Model:                       ModelCFT,
		Voters:                      5,
		Quorum:                      3,
		MaxFaults:                   2,
		RequireDistinctFaultDomains: true,
		SpecRef:                     "CFT-3/5",
	}

	// ProfileBFT4 is the minimum BFT quorum: 4 independent fault domains, Q=3/4 (f=1).
	ProfileBFT4 = QuorumProfile{
		Name:                        "bft-4-3of4",
		Model:                       ModelBFT,
		Voters:                      4,
		Quorum:                      3,
		MaxFaults:                   1,
		RequireDistinctFaultDomains: true,
		SpecRef:                     "BFT-3/4",
	}

	// ProfileBFT5 is the recommended BFT quorum: 5 independent fault domains, Q=4/5 (f=1).
	ProfileBFT5 = QuorumProfile{
		Name:                        "bft-5-4of5",
		Model:                       ModelBFT,
		Voters:                      5,
		Quorum:                      4,
		MaxFaults:                   1,
		RequireDistinctFaultDomains: true,
		SpecRef:                     "BFT-4/5",
	}

	// ProfileBFT7HIP0125 is HIP-0125's 7-voter 5/7 BFT finality quorum (tolerates f=2).
	// Explicitly distinct from ProfileCFT3 (2/3 CFT).
	ProfileBFT7HIP0125 = QuorumProfile{
		Name:                        "bft-7-5of7-hip0125",
		Model:                       ModelBFT,
		Voters:                      7,
		Quorum:                      5,
		MaxFaults:                   2,
		RequireDistinctFaultDomains: true,
		SpecRef:                     "HIP-0125",
	}
)

// Validate verifies the mathematical safety invariants of the quorum profile.
func (p QuorumProfile) Validate() error {
	if p.Voters < 1 || p.Quorum < 1 || p.Quorum > p.Voters {
		return fmt.Errorf("%w: invalid voters=%d quorum=%d", ErrInvalidProfile, p.Voters, p.Quorum)
	}
	switch p.Model {
	case ModelCFT:
		if p.Voters < 3 {
			return fmt.Errorf("%w: CFT quorum requires at least 3 voters, got %d", ErrInvalidProfile, p.Voters)
		}
		minQ := p.Voters/2 + 1
		if p.Quorum < minQ {
			return fmt.Errorf("%w: CFT quorum %d/%d is below strict majority %d", ErrUnsafeQuorumThreshold, p.Quorum, p.Voters, minQ)
		}
		if 2*p.Quorum <= p.Voters {
			return fmt.Errorf("%w: CFT quorums do not intersect (%d+%d <= %d)", ErrUnsafeQuorumThreshold, p.Quorum, p.Quorum, p.Voters)
		}
		maxF := (p.Voters - 1) / 2
		if p.MaxFaults < 0 || p.MaxFaults > maxF {
			return fmt.Errorf("%w: CFT max faults %d exceeds floor((N-1)/2)=%d", ErrInvalidProfile, p.MaxFaults, maxF)
		}
		return nil

	case ModelBFT:
		if p.Voters < 4 {
			return fmt.Errorf("%w: BFT quorum requires N >= 3f+1 >= 4 voters, got %d", ErrInvalidProfile, p.Voters)
		}
		maxF := (p.Voters - 1) / 3
		if p.MaxFaults <= 0 || p.MaxFaults > maxF || p.Voters < 3*p.MaxFaults+1 {
			return fmt.Errorf("%w: BFT requires N >= 3f+1 (N=%d f=%d)", ErrInvalidProfile, p.Voters, p.MaxFaults)
		}
		minQ := (2*p.Voters)/3 + 1
		if p.Quorum < minQ {
			return fmt.Errorf("%w: BFT quorum %d/%d is below floor(2N/3)+1=%d", ErrUnsafeQuorumThreshold, p.Quorum, p.Voters, minQ)
		}
		// BFT quorum intersection guarantee: any two quorums share > f voters,
		// ensuring at least one honest voter in every intersection.
		if 2*p.Quorum-p.Voters <= p.MaxFaults {
			return fmt.Errorf("%w: BFT intersection 2Q-N=%d <= f=%d", ErrUnsafeQuorumThreshold, 2*p.Quorum-p.Voters, p.MaxFaults)
		}
		if !p.RequireDistinctFaultDomains {
			return fmt.Errorf("%w: BFT profile %q must require distinct fault domains", ErrFaultDomainViolation, p.Name)
		}
		return nil

	default:
		return fmt.Errorf("%w: unknown fault model %q", ErrInvalidProfile, p.Model)
	}
}

// IsBFT reports whether the profile enforces Byzantine fault tolerance.
func (p QuorumProfile) IsBFT() bool { return p.Model == ModelBFT }

// IsCFT reports whether the profile enforces Crash fault tolerance.
func (p QuorumProfile) IsCFT() bool { return p.Model == ModelCFT }

// Node describes one admitted or candidate replica in the cluster topology.
type Node struct {
	ID            string
	Addr          string
	FaultDomain   string
	Role          NodeRole
	Weight        uint64
	State         NodeState
	LastHeartbeat time.Time
	Metadata      map[string]string
}

// QuorumReport summarizes live quorum reachability at a point in time.
type QuorumReport struct {
	Profile           QuorumProfile
	EvaluatedAt       time.Time
	AdmittedVoters    int
	LiveVoters        int
	LiveWeight        uint64
	RequiredQuorum    int
	HasQuorum         bool
	LiveFaultDomains  int
	LiveVoterIDs      []string
	UnhealthyVoterIDs []string
}

// ClusterConfig configures a topology Cluster.
type ClusterConfig struct {
	SelfID      string
	Profile     QuorumProfile
	LivenessTTL time.Duration
	Now         func() time.Time
}

// Cluster tracks node admission, liveness heartbeats, fault-domain isolation,
// and fail-closed quorum membership. It implements ha.Membership.
type Cluster struct {
	selfID      string
	profile     QuorumProfile
	livenessTTL time.Duration
	now         func() time.Time

	mu    sync.RWMutex
	nodes map[string]*Node
}

const defaultLivenessTTL = 15 * time.Second

// NewCluster constructs a validated Cluster topology manager.
func NewCluster(cfg ClusterConfig) (*Cluster, error) {
	if err := cfg.Profile.Validate(); err != nil {
		return nil, err
	}
	ttl := cfg.LivenessTTL
	if ttl <= 0 {
		ttl = defaultLivenessTTL
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Cluster{
		selfID:      cfg.SelfID,
		profile:     cfg.Profile,
		livenessTTL: ttl,
		now:         nowFn,
		nodes:       make(map[string]*Node),
	}, nil
}

// Profile returns the immutable QuorumProfile enforced by this cluster.
func (c *Cluster) Profile() QuorumProfile { return c.profile }

// Self returns this node's stable ID (implements ha.Membership).
func (c *Cluster) Self() string { return c.selfID }

// Admit enrolls or updates a node in the cluster after validating identity,
// fault-domain separation, and voter capacity.
func (c *Cluster) Admit(n Node) error {
	if strings.TrimSpace(n.ID) == "" || strings.TrimSpace(n.Addr) == "" {
		return fmt.Errorf("%w: id and addr are required", ErrInvalidNode)
	}
	if strings.TrimSpace(n.FaultDomain) == "" {
		return fmt.Errorf("%w: fault_domain is required for node %q", ErrInvalidNode, n.ID)
	}
	if n.Role == "" {
		n.Role = RoleVoter
	}
	if n.Weight == 0 {
		n.Weight = 1
	}
	if n.State == "" || n.State == StatePending {
		n.State = StateAdmitted
	}
	if n.LastHeartbeat.IsZero() {
		n.LastHeartbeat = c.now().UTC()
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if n.Role == RoleVoter && n.State == StateAdmitted {
		voterCount := 0
		for id, existing := range c.nodes {
			if id == n.ID || existing.Role != RoleVoter || existing.State != StateAdmitted {
				continue
			}
			voterCount++
			if c.profile.RequireDistinctFaultDomains && existing.FaultDomain == n.FaultDomain {
				return fmt.Errorf(
					"%w: profile %q forbids co-locating voters %q and %q in fault domain %q",
					ErrFaultDomainViolation,
					c.profile.Name,
					existing.ID,
					n.ID,
					n.FaultDomain,
				)
			}
		}
		if voterCount+1 > c.profile.Voters {
			return fmt.Errorf(
				"%w: profile %q allows at most %d admitted voters (attempting %d)",
				ErrInvalidNode,
				c.profile.Name,
				c.profile.Voters,
				voterCount+1,
			)
		}
	}

	copied := n
	if len(n.Metadata) > 0 {
		copied.Metadata = make(map[string]string, len(n.Metadata))
		for k, v := range n.Metadata {
			copied.Metadata[k] = v
		}
	}
	c.nodes[n.ID] = &copied
	return nil
}

// Heartbeat updates a node's liveness timestamp.
func (c *Cluster) Heartbeat(nodeID string, at time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	n, ok := c.nodes[nodeID]
	if !ok {
		return fmt.Errorf("%w: %q", ErrNodeNotFound, nodeID)
	}
	if at.IsZero() {
		at = c.now().UTC()
	}
	n.LastHeartbeat = at.UTC()
	return nil
}

// Drain transitions a node out of writer/voter eligibility while retaining its record.
func (c *Cluster) Drain(nodeID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	n, ok := c.nodes[nodeID]
	if !ok {
		return fmt.Errorf("%w: %q", ErrNodeNotFound, nodeID)
	}
	n.State = StateDraining
	return nil
}

// Revoke permanently removes a node from admitted participation.
func (c *Cluster) Revoke(nodeID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	n, ok := c.nodes[nodeID]
	if !ok {
		return fmt.Errorf("%w: %q", ErrNodeNotFound, nodeID)
	}
	n.State = StateRevoked
	return nil
}

// ValidateFaultDomains verifies that admitted voters satisfy single-fault-domain
// survival: losing any single fault domain leaves at least Profile.Quorum voters.
func (c *Cluster) ValidateFaultDomains() error {
	c.mu.RLock()
	defer c.mu.RUnlock()

	perDomain := make(map[string]int)
	totalVoters := 0
	for _, n := range c.nodes {
		if n.Role == RoleVoter && n.State == StateAdmitted {
			perDomain[n.FaultDomain]++
			totalVoters++
		}
	}
	if totalVoters < c.profile.Quorum {
		return fmt.Errorf("%w: only %d admitted voters (need quorum %d)", ErrQuorumLost, totalVoters, c.profile.Quorum)
	}
	for domain, count := range perDomain {
		if c.profile.RequireDistinctFaultDomains && count > 1 {
			return fmt.Errorf(
				"%w: fault domain %q hosts %d voters under profile %q (max 1)",
				ErrFaultDomainViolation,
				domain,
				count,
				c.profile.Name,
			)
		}
		if totalVoters-count < c.profile.Quorum {
			return fmt.Errorf(
				"%w: losing fault domain %q removes %d/%d voters leaving %d < quorum %d",
				ErrFaultDomainViolation,
				domain,
				count,
				totalVoters,
				totalVoters-count,
				c.profile.Quorum,
			)
		}
	}
	return nil
}

// ValidatePlacement checks an arbitrary set of (nodeID -> faultDomain) voter
// placements against a QuorumProfile without mutating cluster state.
// Catches classic misconfigurations such as 2-2-1 across 3 hosts for BFT-5.
func ValidatePlacement(profile QuorumProfile, voterDomains map[string]string) error {
	if err := profile.Validate(); err != nil {
		return err
	}
	if len(voterDomains) != profile.Voters {
		return fmt.Errorf("%w: profile %q requires %d voters, got %d", ErrInvalidNode, profile.Name, profile.Voters, len(voterDomains))
	}
	perDomain := make(map[string]int)
	for id, dom := range voterDomains {
		if strings.TrimSpace(id) == "" || strings.TrimSpace(dom) == "" {
			return fmt.Errorf("%w: voter ID and fault domain must be non-empty", ErrInvalidNode)
		}
		perDomain[dom]++
	}
	for dom, count := range perDomain {
		if profile.RequireDistinctFaultDomains && count > 1 {
			return fmt.Errorf(
				"%w: fault domain %q hosts %d voters under %s (losing %q leaves %d/%d < quorum %d)",
				ErrFaultDomainViolation,
				dom,
				count,
				profile.Name,
				dom,
				profile.Voters-count,
				profile.Voters,
				profile.Quorum,
			)
		}
		if profile.Voters-count < profile.Quorum {
			return fmt.Errorf(
				"%w: single fault domain %q outage drops voters to %d < quorum %d",
				ErrFaultDomainViolation,
				dom,
				profile.Voters-count,
				profile.Quorum,
			)
		}
	}
	return nil
}

// QuorumStatus evaluates live voter health and quorum availability at now.
func (c *Cluster) QuorumStatus(now time.Time) QuorumReport {
	if now.IsZero() {
		now = c.now().UTC()
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	report := QuorumReport{
		Profile:        c.profile,
		EvaluatedAt:    now.UTC(),
		RequiredQuorum: c.profile.Quorum,
	}
	liveDomains := make(map[string]struct{})
	for _, n := range c.nodes {
		if n.Role != RoleVoter || n.State != StateAdmitted {
			continue
		}
		report.AdmittedVoters++
		if now.Sub(n.LastHeartbeat) <= c.livenessTTL {
			report.LiveVoters++
			report.LiveWeight += n.Weight
			report.LiveVoterIDs = append(report.LiveVoterIDs, n.ID)
			liveDomains[n.FaultDomain] = struct{}{}
		} else {
			report.UnhealthyVoterIDs = append(report.UnhealthyVoterIDs, n.ID)
		}
	}
	sort.Strings(report.LiveVoterIDs)
	sort.Strings(report.UnhealthyVoterIDs)
	report.LiveFaultDomains = len(liveDomains)
	report.HasQuorum = report.LiveVoters >= c.profile.Quorum
	return report
}

// Nodes returns a snapshot of all nodes sorted by ID.
func (c *Cluster) Nodes() []Node {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]Node, 0, len(c.nodes))
	for _, n := range c.nodes {
		cp := *n
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Members implements ha.Membership, returning live, admitted, writer-eligible
// members ONLY while the cluster holds quorum. If quorum is lost, Members
// FAILS CLOSED by returning ErrQuorumLost.
func (c *Cluster) Members(ctx context.Context) ([]ha.Member, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := c.now().UTC()
	report := c.QuorumStatus(now)
	if !report.HasQuorum {
		return nil, fmt.Errorf(
			"%w: profile=%s live_voters=%d/%d required=%d",
			ErrQuorumLost,
			c.profile.Name,
			report.LiveVoters,
			c.profile.Voters,
			report.RequiredQuorum,
		)
	}

	c.mu.RLock()
	defer c.mu.RUnlock()
	members := make([]ha.Member, 0, len(c.nodes))
	for _, n := range c.nodes {
		if n.State != StateAdmitted {
			continue
		}
		if n.Role != RoleVoter && n.Role != RoleStandby {
			continue
		}
		if now.Sub(n.LastHeartbeat) > c.livenessTTL {
			continue
		}
		members = append(members, ha.Member{ID: n.ID, Addr: n.Addr})
	}
	sort.Slice(members, func(i, j int) bool { return members[i].ID < members[j].ID })
	return members, nil
}

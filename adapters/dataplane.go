// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package adapters

import (
	"fmt"
	"strings"

	"hanzo.ai/ha"
	"hanzo.ai/ha/lease"
	"hanzo.ai/ha/quasarha"
)

// DataPlaneSpec describes one canonical Hanzo data-plane service coordinated by
// unified Quasar post-quantum consensus (lease.Elector + ha.EpochFence +
// quasarha.Authority FIPS 204 ML-DSA-65).
type DataPlaneSpec struct {
	Name     string          `json:"name"`
	Domain   quasarha.Domain `json:"domain"`
	LeaseKey string          `json:"lease_key"`
	ZAPPort  int             `json:"zap_port"`
}

// ChainID returns the unique domain-separated Quasar chain identifier for this
// data plane.
func (s DataPlaneSpec) ChainID() uint32 {
	return s.Domain.ChainID()
}

// NewElector builds a unified Quasar-backed lease.Elector bound strictly to
// this data plane's canonical LeaseKey and Domain. If auth is non-nil and its
// domain does not match s.Domain, NewElector fails closed with ErrCertInvalid.
func (s DataPlaneSpec) NewElector(
	store lease.Store,
	self ha.Member,
	peers []ha.Member,
	auth *quasarha.Authority,
) (*lease.Elector, error) {
	if auth != nil && auth.Domain() != s.Domain {
		return nil, fmt.Errorf("%w: data plane %q requires domain %q, got %q",
			quasarha.ErrCertInvalid, s.Name, s.Domain, auth.Domain())
	}
	return lease.NewElector(lease.ElectorConfig{
		Store:     store,
		Key:       s.LeaseKey,
		Self:      self,
		Peers:     peers,
		Authority: auth,
	})
}

const coreDataPlaneCount = 4

var canonicalNetworkPlanes = []DataPlaneSpec{
	{
		Name:     "sql",
		Domain:   quasarha.DomainDataSQL,
		LeaseKey: "/hanzo/ha/pg/writer",
		ZAPPort:  9651,
	},
	{
		Name:     "kv",
		Domain:   quasarha.DomainDataKV,
		LeaseKey: "/hanzo/ha/kv/master",
		ZAPPort:  9653,
	},
	{
		Name:     "s3",
		Domain:   quasarha.DomainDataS3,
		LeaseKey: "/hanzo/ha/s3/master",
		ZAPPort:  18901,
	},
	{
		Name:     "datastore",
		Domain:   quasarha.DomainDataDatastore,
		LeaseKey: "/hanzo/ha/datastore/writer",
		ZAPPort:  9996,
	},
	{
		Name:     "pubsub",
		Domain:   quasarha.DomainPubSub,
		LeaseKey: "/hanzo/ha/pubsub/leader",
		ZAPPort:  4222,
	},
	{
		Name:     "git",
		Domain:   quasarha.DomainGit,
		LeaseKey: "/hanzo/ha/git/writer",
		ZAPPort:  3030,
	},
	{
		Name:     "zt",
		Domain:   quasarha.DomainZT,
		LeaseKey: "/hanzo/ha/zt/controller",
		ZAPPort:  1280,
	},
	{
		Name:     "cd",
		Domain:   quasarha.DomainCD,
		LeaseKey: "/hanzo/ha/cd/controller",
		ZAPPort:  8081,
	},
	{
		Name:     "bridge",
		Domain:   quasarha.DomainBridge,
		LeaseKey: "/hanzo/ha/bridge/writer",
		ZAPPort:  9658,
	},
}

// CanonicalDataPlanes returns a fresh copy of the 4 canonical Hanzo data planes
// (sql, kv, s3, datastore) unified on Quasar HA consensus and monotonic fencing.
func CanonicalDataPlanes() []DataPlaneSpec {
	out := make([]DataPlaneSpec, coreDataPlaneCount)
	copy(out, canonicalNetworkPlanes[:coreDataPlaneCount])
	return out
}

// DataPlaneByName looks up one of the 4 canonical data planes by name
// ("sql", "kv", "s3", or "datastore").
func DataPlaneByName(name string) (DataPlaneSpec, bool) {
	return planeByName(canonicalNetworkPlanes[:coreDataPlaneCount], name)
}

// DataPlaneByDomain looks up one of the 4 canonical data planes by its
// isolated quasarha.Domain.
func DataPlaneByDomain(domain quasarha.Domain) (DataPlaneSpec, bool) {
	return planeByDomain(canonicalNetworkPlanes[:coreDataPlaneCount], domain)
}

// CanonicalNetworkPlanes returns a fresh copy of all 9 unified Quasar HA
// network planes (sql, kv, s3, datastore, pubsub, git, zt, cd, bridge) sharing
// one unified Quasar consensus & monotonic fencing authority.
func CanonicalNetworkPlanes() []DataPlaneSpec {
	out := make([]DataPlaneSpec, len(canonicalNetworkPlanes))
	copy(out, canonicalNetworkPlanes)
	return out
}

// NetworkPlaneByName looks up any of the 9 canonical unified Quasar HA network
// planes by name ("sql", "kv", "s3", "datastore", "pubsub", "git", "zt", "cd",
// or "bridge").
func NetworkPlaneByName(name string) (DataPlaneSpec, bool) {
	return planeByName(canonicalNetworkPlanes, name)
}

// NetworkPlaneByDomain looks up any of the 9 canonical unified Quasar HA
// network planes by its isolated quasarha.Domain.
func NetworkPlaneByDomain(domain quasarha.Domain) (DataPlaneSpec, bool) {
	return planeByDomain(canonicalNetworkPlanes, domain)
}

func planeByName(specs []DataPlaneSpec, name string) (DataPlaneSpec, bool) {
	key := strings.ToLower(strings.TrimSpace(name))
	for _, spec := range specs {
		if spec.Name == key {
			return spec, true
		}
	}
	return DataPlaneSpec{}, false
}

func planeByDomain(specs []DataPlaneSpec, domain quasarha.Domain) (DataPlaneSpec, bool) {
	for _, spec := range specs {
		if spec.Domain == domain {
			return spec, true
		}
	}
	return DataPlaneSpec{}, false
}

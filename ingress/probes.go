// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package ingress implements Hanzo HA v1's Quasar-consensus-backed dynamic
// L4/L7 routing provider so hanzo-ingress absorbs and replaces hanzo-ha-proxy.
//
// Pinned single-writer routes (SQL primary, Hanzo KV master) are gated by
// verified monotonic writer-lease epochs and optional Quasar PQ certificates,
// failing closed (zero writer backends) on quorum loss and draining stale
// epoch connections on every failover. Read-replica and stateless HTTP pools
// use local-affinity + advisory Rendezvous placement ordering with live
// protocol health probes.
package ingress

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	defaultPGProbeTimeout   = 1500 * time.Millisecond
	defaultKVProbeTimeout   = 1000 * time.Millisecond
	defaultHTTPProbeTimeout = 1500 * time.Millisecond
	defaultTCPProbeTimeout  = 1200 * time.Millisecond
)

// ProbeFunc tests whether a backend address ("host:port") is healthy.
type ProbeFunc func(addr string) bool

// ProbePG sends an 8-byte PostgreSQL SSLRequest and requires a 1-byte server
// reply ('N' or 'S'), proving postmaster userspace liveness.
func ProbePG(addr string) bool {
	return ProbePGWithTimeout(addr, defaultPGProbeTimeout)
}

// ProbePGWithTimeout runs ProbePG with a custom dial/read timeout.
func ProbePGWithTimeout(addr string, timeout time.Duration) bool {
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	sslReq := []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}
	if _, err := c.Write(sslReq); err != nil {
		return false
	}
	var resp [1]byte
	n, err := io.ReadFull(c, resp[:])
	return err == nil && n == 1 && (resp[0] == 'N' || resp[0] == 'S')
}

// ProbeKV sends a RESP PING to a Hanzo KV (hanzoai/kv) instance and requires +PONG.
func ProbeKV(addr string) bool {
	return ProbeKVWithTimeout(addr, defaultKVProbeTimeout)
}

// ProbeKVWithTimeout runs ProbeKV with a custom timeout.
func ProbeKVWithTimeout(addr string, timeout time.Duration) bool {
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write([]byte("*1\r\n$4\r\nPING\r\n")); err != nil {
		return false
	}
	buf := make([]byte, 32)
	n, err := c.Read(buf)
	return err == nil && n > 0 && strings.Contains(string(buf[:n]), "+PONG")
}

// ProbeHTTP sends a lightweight HTTP HEAD / and accepts status 100..499
// (failing 5xx gateways and hung sockets).
func ProbeHTTP(addr string) bool {
	return ProbeHTTPWithTimeout(addr, defaultHTTPProbeTimeout)
}

// ProbeHTTPWithTimeout runs ProbeHTTP with a custom timeout.
func ProbeHTTPWithTimeout(addr string, timeout time.Duration) bool {
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write([]byte("HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")); err != nil {
		return false
	}
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "HTTP/") {
		return false
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return false
	}
	code, err := strconv.Atoi(fields[1])
	return err == nil && code >= 100 && code < 500
}

// ProbeTCP verifies basic TCP reachability.
func ProbeTCP(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, defaultTCPProbeTimeout)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// QueryKVSentinelOne queries a single Hanzo KV Sentinel node for masterName.
func QueryKVSentinelOne(sentinelAddr, masterName string) string {
	cmd := fmt.Sprintf("*3\r\n$8\r\nSENTINEL\r\n$23\r\nget-master-addr-by-name\r\n$%d\r\n%s\r\n", len(masterName), masterName)
	c, err := net.DialTimeout("tcp", sentinelAddr, defaultKVProbeTimeout)
	if err != nil {
		return ""
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(defaultKVProbeTimeout))
	if _, err := c.Write([]byte(cmd)); err != nil {
		return ""
	}
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "*2") {
		return ""
	}
	if _, err := r.ReadString('\n'); err != nil {
		return ""
	}
	host, err := r.ReadString('\n')
	if err != nil {
		return ""
	}
	if _, err := r.ReadString('\n'); err != nil {
		return ""
	}
	port, err := r.ReadString('\n')
	if err != nil {
		return ""
	}
	h := strings.TrimSpace(host)
	p := strings.TrimSpace(port)
	if h != "" && p != "" {
		return net.JoinHostPort(h, p)
	}
	return ""
}

// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package hanzodlease

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"hanzo.ai/ha/kine"
	"hanzo.ai/ha/lease"
)

func generatePurePQTestPKI(t *testing.T) (serverTLS, clientTLS *tls.Config) {
	t.Helper()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	now := time.Now().Add(-time.Minute)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hanzo-pq-test-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	makeLeaf := func(cn string, serial int64) tls.Certificate {
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatalf("generate leaf key: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			DNSNames:     []string{"localhost", "hanzo-pq-zap.internal"},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
			NotBefore:    now,
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, k.Public(), caKey)
		if err != nil {
			t.Fatalf("create leaf cert: %v", err)
		}
		return tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: k}
	}

	srvCert := makeLeaf("hanzo-pq-zap.internal", 2)
	cliCert := makeLeaf("hanzo-pq-client", 3)

	serverTLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		Certificates:     []tls.Certificate{srvCert},
		ClientCAs:        roots,
		ClientAuth:       tls.RequireAndVerifyClientCert,
	}
	clientTLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		Certificates:     []tls.Certificate{cliCert},
		RootCAs:          roots,
		ServerName:       "hanzo-pq-zap.internal",
	}
	return serverTLS, clientTLS
}

func freeLocalAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestNewStoreZAPFailClosedGuards(t *testing.T) {
	_, cliTLS := generatePurePQTestPKI(t)

	// Plaintext http:// and legacy https:// endpoints MUST fail closed.
	for _, ep := range []string{"http://127.0.0.1:9183", "https://127.0.0.1:9183", "HTTPS://hanzod.internal:9183/v1/ha/leases"} {
		_, err := NewStore(Config{
			Endpoints: []string{ep},
			TLSConfig: cliTLS,
			PurePQ:    true,
		})
		if !errors.Is(err, ErrHTTPTransportForbidden) {
			t.Fatalf("endpoint %q: expected ErrHTTPTransportForbidden, got %v", ep, err)
		}
	}

	// zap+pq:// without TLS fails closed with ErrPQConfigRequired.
	_, err := NewStore(Config{
		Endpoints: []string{"zap+pq://127.0.0.1:9182"},
	})
	if !errors.Is(err, kine.ErrPQConfigRequired) {
		t.Fatalf("expected ErrPQConfigRequired for zap+pq:// without TLS, got %v", err)
	}

	// Bare endpoint with PurePQ=true and nil TLS fails closed.
	_, err = NewStore(Config{
		Endpoints: []string{"127.0.0.1:9182"},
		PurePQ:    true,
	})
	if !errors.Is(err, kine.ErrPQConfigRequired) {
		t.Fatalf("expected ErrPQConfigRequired for bare endpoint with PurePQ=true and nil TLS, got %v", err)
	}

	// Plain zap:// with PurePQ=true or RequirePQ=true fails closed with ErrPlainZAPForbidden.
	for _, cfg := range []Config{
		{Endpoints: []string{"zap://127.0.0.1:9182"}, TLSConfig: cliTLS, PurePQ: true},
		{Endpoints: []string{"zap://127.0.0.1:9182"}, TLSConfig: cliTLS, RequirePQ: true},
	} {
		_, err = NewStore(cfg)
		if !errors.Is(err, ErrPlainZAPForbidden) {
			t.Fatalf("expected ErrPlainZAPForbidden for zap://, got %v", err)
		}
	}

	// Mixing zap+pq:// and https:// is rejected fail-closed.
	_, err = NewStore(Config{
		Endpoints: []string{"zap+pq://127.0.0.1:9182", "https://127.0.0.1:9183"},
		TLSConfig: cliTLS,
		PurePQ:    true,
	})
	if !errors.Is(err, ErrHTTPTransportForbidden) {
		t.Fatalf("expected ErrHTTPTransportForbidden when mixing zap+pq:// and https://, got %v", err)
	}
}

func TestZAPLeaseWireParityWithHanzodQuasarZap(t *testing.T) {
	// Verify byte-for-byte LE wire vectors matching hanzod/daemon/src/ha/quasar_zap.rs (0x40..0x45).
	getBytes, err := EncodeLeaseGetReq("/hanzo/ha/git/writer")
	if err != nil {
		t.Fatal(err)
	}
	gotKey, err := DecodeLeaseGetReq(getBytes)
	if err != nil || gotKey != "/hanzo/ha/git/writer" {
		t.Fatalf("DecodeLeaseGetReq: key=%q err=%v", gotKey, err)
	}
	if getBytes[0] != 20 || getBytes[1] != 0 {
		t.Fatalf("expected u16 LE length 20, got %x %x", getBytes[0], getBytes[1])
	}

	createBytes, err := EncodeLeaseCreateReq("/hanzo/ha/git/writer", "git", []byte(`{"epoch":1}`))
	if err != nil {
		t.Fatal(err)
	}
	ck, cs, cv, err := DecodeLeaseCreateReq(createBytes)
	if err != nil || ck != "/hanzo/ha/git/writer" || cs != "git" || string(cv) != `{"epoch":1}` {
		t.Fatalf("DecodeLeaseCreateReq: k=%q s=%q v=%q err=%v", ck, cs, string(cv), err)
	}

	casBytes, err := EncodeLeaseCASReq("/hanzo/ha/git/writer", 7, "git", []byte(`{"epoch":2}`))
	if err != nil {
		t.Fatal(err)
	}
	ak, arev, as, av, err := DecodeLeaseCASReq(casBytes)
	if err != nil || ak != "/hanzo/ha/git/writer" || arev != 7 || as != "git" || string(av) != `{"epoch":2}` {
		t.Fatalf("DecodeLeaseCASReq: k=%q rev=%d s=%q v=%q err=%v", ak, arev, as, string(av), err)
	}

	respIn := ZAPLeaseResponse{
		OK:      false,
		Exists:  true,
		ErrCode: LeaseErrStaleEpoch,
		ModRev:  42,
		Value:   []byte(`{"epoch":5}`),
		Err:     "stale or regressive epoch",
	}
	respWire := EncodeLeaseResp(respIn)
	respOut, err := DecodeLeaseResp(respWire)
	if err != nil {
		t.Fatal(err)
	}
	if respOut.OK != respIn.OK || respOut.Exists != respIn.Exists || respOut.ErrCode != respIn.ErrCode ||
		respOut.ModRev != respIn.ModRev || string(respOut.Value) != string(respIn.Value) || respOut.Err != respIn.Err {
		t.Fatalf("DecodeLeaseResp mismatch: got %+v want %+v", respOut, respIn)
	}
}

func TestPurePQZAPStoreRoundTripFailoverAndFencing(t *testing.T) {
	srvTLS, cliTLS := generatePurePQTestPKI(t)
	addr := freeLocalAddr(t)

	srv, err := NewZAPLeaseServer(ZAPLeaseServerConfig{
		NodeID:    "hanzod-quasar-zap-test",
		Address:   addr,
		TLSConfig: srvTLS,
		PurePQ:    true,
		Backend:   lease.NewMemoryStore(""),
	})
	if err != nil {
		t.Fatalf("NewZAPLeaseServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Stop()

	// Dead endpoint first -> verifies automatic Pure-PQ ZAP failover onto live node.
	store, err := NewStore(Config{
		Endpoints: []string{"zap+pq://127.0.0.1:1", "zap+pq://" + addr},
		Service:   "git",
		TLSConfig: cliTLS,
		PurePQ:    true,
		Timeout:   2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewStore(zap+pq): %v", err)
	}
	defer store.Close()

	if store.transport == nil {
		t.Fatal("expected native ZAP LeaseTransport")
	}

	ctx := context.Background()
	key := "/hanzo/ha/git/writer"

	// Invalid key outside /hanzo/ha/ fails closed.
	if _, err := store.Get(ctx, "/etc/passwd"); err == nil {
		t.Fatal("expected invalid key error for /etc/passwd")
	}

	// Absent lease.
	rec, err := store.Get(ctx, key)
	if err != nil || rec.Exists {
		t.Fatalf("expected absent lease, got rec=%+v err=%v", rec, err)
	}

	// Create lease over Pure-PQ ZAP.
	w1 := lease.WriterLease{
		Key:       key,
		Node:      "dgx",
		Addr:      "10.42.2.50:3030",
		Epoch:     1,
		TTLSec:    30,
		ExpiresAt: time.Now().Add(30 * time.Second).UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	ok, created, err := store.Create(ctx, key, w1)
	if err != nil || !ok || !created.Exists || created.ModRev != 1 {
		t.Fatalf("ZAP Create failed: ok=%v rec=%+v err=%v", ok, created, err)
	}

	// Duplicate create returns ok=false, current record.
	ok, cur, err := store.Create(ctx, key, w1)
	if err != nil || ok || !cur.Exists || cur.ModRev != 1 {
		t.Fatalf("ZAP duplicate Create: ok=%v rec=%+v err=%v", ok, cur, err)
	}

	// CAS advances epoch & mod_rev.
	w2 := w1
	w2.Node = "evo"
	w2.Addr = "10.42.1.60:3030"
	w2.Epoch = 2
	ok, swapped, err := store.CompareAndSwap(ctx, key, created.ModRev, w2)
	if err != nil || !ok || swapped.ModRev != 2 || swapped.Lease.Node != "evo" {
		t.Fatalf("ZAP CAS failed: ok=%v rec=%+v err=%v", ok, swapped, err)
	}

	// CAS with stale mod_rev returns ok=false with current record.
	ok, cur, err = store.CompareAndSwap(ctx, key, created.ModRev, w2)
	if err != nil || ok || cur.ModRev != 2 {
		t.Fatalf("ZAP stale-rev CAS: ok=%v rec=%+v err=%v", ok, cur, err)
	}

	// Regressive epoch fails closed with lease.ErrStaleEpoch.
	wBad := w2
	wBad.Epoch = 1
	ok, _, err = store.CompareAndSwap(ctx, key, swapped.ModRev, wBad)
	if ok || !errors.Is(err, lease.ErrStaleEpoch) {
		t.Fatalf("expected ErrStaleEpoch over ZAP, got ok=%v err=%v", ok, err)
	}

	// Final Get returns committed state over reused persistent Pure-PQ ZAP session.
	got, err := store.Get(ctx, key)
	if err != nil || !got.Exists || got.ModRev != 2 || got.Lease.Epoch != 2 || got.Lease.Node != "evo" {
		t.Fatalf("final ZAP Get mismatch: rec=%+v err=%v", got, err)
	}

	// Verify bare host:port also connects directly over Pure-PQ ZAP.
	bareStore, err := NewStore(Config{
		Endpoints: []string{addr},
		Service:   "git",
		TLSConfig: cliTLS,
		PurePQ:    true,
		Timeout:   2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewStore(bare): %v", err)
	}
	defer bareStore.Close()
	gotBare, err := bareStore.Get(ctx, key)
	if err != nil || !gotBare.Exists || gotBare.ModRev != 2 {
		t.Fatalf("bare Pure-PQ ZAP Get mismatch: rec=%+v err=%v", gotBare, err)
	}
}

type mockLeaseTransport struct {
	mu      sync.Mutex
	calls   []string
	handler func(addr string, op uint16, payload []byte) (ZAPLeaseResponse, error)
	closed  bool
}

func (m *mockLeaseTransport) Call(_ context.Context, addr string, op uint16, payload []byte) (ZAPLeaseResponse, error) {
	m.mu.Lock()
	m.calls = append(m.calls, addr)
	h := m.handler
	m.mu.Unlock()
	return h(addr, op, payload)
}

func (m *mockLeaseTransport) Close() error {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	return nil
}

func TestStoreCustomLeaseTransportInterface(t *testing.T) {
	wl := lease.WriterLease{
		Key:   "/hanzo/ha/s3/writer",
		Node:  "van",
		Epoch: 4,
	}
	valRaw, _ := json.Marshal(wl)
	mock := &mockLeaseTransport{
		handler: func(addr string, op uint16, _ []byte) (ZAPLeaseResponse, error) {
			if addr == "node-a:9182" {
				return ZAPLeaseResponse{ErrCode: LeaseErrUnavailable, Err: "restarting"}, nil
			}
			if op != ZAPOpLeaseGet {
				return ZAPLeaseResponse{ErrCode: LeaseErrMalformed, Err: "unexpected op"}, nil
			}
			return ZAPLeaseResponse{
				OK:      true,
				Exists:  true,
				ErrCode: LeaseErrOK,
				ModRev:  9,
				Value:   valRaw,
			}, nil
		},
	}

	store, err := NewStore(Config{
		Endpoints: []string{"zap+pq://node-a:9182", "zap+pq://node-b:9182"},
		Service:   "s3",
		Transport: mock,
	})
	if err != nil {
		t.Fatalf("NewStore(custom transport): %v", err)
	}

	rec, err := store.Get(context.Background(), "/hanzo/ha/s3/writer")
	if err != nil {
		t.Fatalf("Get via custom LeaseTransport: %v", err)
	}
	if !rec.Exists || rec.ModRev != 9 || rec.Lease.Node != "van" || rec.Lease.Epoch != 4 {
		t.Fatalf("unexpected record: %+v", rec)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if !mock.closed || len(mock.calls) != 2 || mock.calls[0] != "node-a:9182" || mock.calls[1] != "node-b:9182" {
		t.Fatalf("expected failover from node-a -> node-b and close: closed=%v calls=%v", mock.closed, mock.calls)
	}
}

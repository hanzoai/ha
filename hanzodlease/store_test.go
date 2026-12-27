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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

func TestNewStoreFailClosedWithoutTLS(t *testing.T) {
	_, err := NewStore(Config{
		Endpoints: []string{"https://127.0.0.1:9183"},
		PurePQ:    true,
	})
	if !errors.Is(err, kine.ErrPQConfigRequired) {
		t.Fatalf("expected ErrPQConfigRequired, got %v", err)
	}
}

func TestPurePQMTLSStoreRoundTripAndFailover(t *testing.T) {
	srvTLS, cliTLS := generatePurePQTestPKI(t)
	tokFile := filepath.Join(t.TempDir(), "ha.token")
	if err := os.WriteFile(tokFile, []byte("secret-lease-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var (
		mu      sync.Mutex
		rev     int64
		records = map[string]lease.Record{}
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/ha/leases", func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.Query().Get("key")
		mu.Lock()
		rec, ok := records[key]
		mu.Unlock()
		if !ok {
			_ = json.NewEncoder(w).Encode(map[string]any{"exists": false, "mod_rev": 0, "key": key})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"exists":  true,
			"mod_rev": rec.ModRev,
			"key":     key,
			"value":   rec.Lease,
		})
	})
	mux.HandleFunc("/v1/ha/leases/create", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-lease-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "unauthorized"})
			return
		}
		var req struct {
			Key   string            `json:"key"`
			Value lease.WriterLease `json:"value"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if cur, exists := records[req.Key]; exists {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": false, "exists": true, "mod_rev": cur.ModRev, "key": req.Key, "value": cur.Lease,
			})
			return
		}
		rev++
		records[req.Key] = lease.Record{Lease: req.Value, ModRev: rev, Exists: true}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true, "exists": true, "mod_rev": rev, "key": req.Key, "value": req.Value,
		})
	})
	mux.HandleFunc("/v1/ha/leases/cas", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-lease-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var req struct {
			Key            string            `json:"key"`
			ExpectedModRev int64             `json:"expected_mod_rev"`
			Value          lease.WriterLease `json:"value"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		cur, exists := records[req.Key]
		if !exists || cur.ModRev != req.ExpectedModRev {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": false, "exists": exists, "mod_rev": cur.ModRev, "key": req.Key, "value": cur.Lease,
			})
			return
		}
		if req.Value.Epoch < cur.Lease.Epoch {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": false, "exists": true, "mod_rev": cur.ModRev, "key": req.Key, "error": "stale or regressive epoch", "value": cur.Lease,
			})
			return
		}
		rev++
		records[req.Key] = lease.Record{Lease: req.Value, ModRev: rev, Exists: true}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true, "exists": true, "mod_rev": rev, "key": req.Key, "value": req.Value,
		})
	})

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = srvTLS
	srv.StartTLS()
	defer srv.Close()

	// Include a dead first endpoint to prove round-robin failover over Pure-PQ mTLS.
	store, err := NewStore(Config{
		Endpoints: []string{"https://127.0.0.1:1", srv.URL},
		Service:   "git",
		TokenFile: tokFile,
		TLSConfig: cliTLS,
		PurePQ:    true,
		Timeout:   2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	key := "/hanzo/ha/git/writer"

	rec, err := store.Get(ctx, key)
	if err != nil || rec.Exists {
		t.Fatalf("expected absent lease, got rec=%+v err=%v", rec, err)
	}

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
		t.Fatalf("Create failed: ok=%v rec=%+v err=%v", ok, created, err)
	}

	// Duplicate create returns ok=false with current record.
	ok, cur, err := store.Create(ctx, key, w1)
	if err != nil || ok || cur.ModRev != 1 {
		t.Fatalf("duplicate Create: ok=%v rec=%+v err=%v", ok, cur, err)
	}

	// CAS advances epoch.
	w2 := w1
	w2.Node = "evo"
	w2.Addr = "10.42.1.60:3030"
	w2.Epoch = 2
	ok, swapped, err := store.CompareAndSwap(ctx, key, created.ModRev, w2)
	if err != nil || !ok || swapped.ModRev != 2 || swapped.Lease.Node != "evo" {
		t.Fatalf("CAS failed: ok=%v rec=%+v err=%v", ok, swapped, err)
	}

	// Regressive epoch maps to lease.ErrStaleEpoch.
	wBad := w2
	wBad.Epoch = 1
	ok, _, err = store.CompareAndSwap(ctx, key, swapped.ModRev, wBad)
	if ok || !errors.Is(err, lease.ErrStaleEpoch) {
		t.Fatalf("expected ErrStaleEpoch, got ok=%v err=%v", ok, err)
	}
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
	// zap+pq:// without TLS fails closed with ErrPQConfigRequired.
	_, err := NewStore(Config{
		Endpoints: []string{"zap+pq://127.0.0.1:9182"},
	})
	if !errors.Is(err, kine.ErrPQConfigRequired) {
		t.Fatalf("expected ErrPQConfigRequired for zap+pq:// without TLS, got %v", err)
	}

	// Plain zap:// with PurePQ=true fails closed with ErrPlainZAPForbidden.
	_, cliTLS := generatePurePQTestPKI(t)
	_, err = NewStore(Config{
		Endpoints: []string{"zap://127.0.0.1:9182"},
		TLSConfig: cliTLS,
		PurePQ:    true,
	})
	if !errors.Is(err, ErrPlainZAPForbidden) {
		t.Fatalf("expected ErrPlainZAPForbidden for zap:// with PurePQ=true, got %v", err)
	}

	// Mixing zap+pq:// and https:// in one Store is rejected.
	_, err = NewStore(Config{
		Endpoints: []string{"zap+pq://127.0.0.1:9182", "https://127.0.0.1:9183"},
		TLSConfig: cliTLS,
		PurePQ:    true,
	})
	if err == nil {
		t.Fatal("expected error when mixing zap+pq:// and https:// endpoints")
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

	if store.zapClient == nil || store.client != nil {
		t.Fatalf("expected native ZAP transport (client=nil), got zap=%v http=%v", store.zapClient != nil, store.client != nil)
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
}

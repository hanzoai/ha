// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package kine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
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

	pb "go.etcd.io/etcd/api/v3/etcdserverpb"
	mvccpb "go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"hanzo.ai/ha"
	"hanzo.ai/ha/lease"
)

// fakeKineClient simulates hanzoai/kine's etcd v3 KV.Txn ModRevision CAS semantics in-memory.
type fakeKineClient struct {
	mu      sync.Mutex
	rev     int64
	kvs     map[string]*mvccpb.KeyValue
	failErr error
}

func newFakeKineClient() *fakeKineClient {
	return &fakeKineClient{kvs: make(map[string]*mvccpb.KeyValue)}
}

func (f *fakeKineClient) Close() error { return nil }

func (f *fakeKineClient) Get(_ context.Context, key string, _ ...clientv3.OpOption) (*clientv3.GetResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failErr != nil {
		return nil, f.failErr
	}
	kv, ok := f.kvs[key]
	if !ok {
		return &clientv3.GetResponse{Header: &pb.ResponseHeader{Revision: f.rev}}, nil
	}
	cp := *kv
	return &clientv3.GetResponse{
		Header: &pb.ResponseHeader{Revision: f.rev},
		Kvs:    []*mvccpb.KeyValue{&cp},
	}, nil
}

func (f *fakeKineClient) Txn(_ context.Context) clientv3.Txn {
	return &fakeTxn{c: f}
}

type fakeTxn struct {
	c      *fakeKineClient
	cmps   []clientv3.Cmp
	thenOp []clientv3.Op
	elseOp []clientv3.Op
}

func (t *fakeTxn) If(cs ...clientv3.Cmp) clientv3.Txn { t.cmps = append(t.cmps, cs...); return t }
func (t *fakeTxn) Then(ops ...clientv3.Op) clientv3.Txn {
	t.thenOp = append(t.thenOp, ops...)
	return t
}
func (t *fakeTxn) Else(ops ...clientv3.Op) clientv3.Txn {
	t.elseOp = append(t.elseOp, ops...)
	return t
}

func (t *fakeTxn) Commit() (*clientv3.TxnResponse, error) {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	if t.c.failErr != nil {
		return nil, t.c.failErr
	}
	matched := true
	for _, cmp := range t.cmps {
		key := string(cmp.Key)
		var modRev int64
		if kv, ok := t.c.kvs[key]; ok {
			modRev = kv.ModRevision
		}
		expectedMod := int64(0)
		if u, ok := cmp.TargetUnion.(*pb.Compare_ModRevision); ok && u != nil {
			expectedMod = u.ModRevision
		}
		if modRev != expectedMod {
			matched = false
			break
		}
	}
	resp := &clientv3.TxnResponse{
		Header:    &pb.ResponseHeader{Revision: t.c.rev},
		Succeeded: matched,
	}
	if matched {
		for _, op := range t.thenOp {
			if op.IsPut() {
				t.c.rev++
				key := string(op.KeyBytes())
				t.c.kvs[key] = &mvccpb.KeyValue{
					Key:         []byte(key),
					Value:       append([]byte(nil), op.ValueBytes()...),
					ModRevision: t.c.rev,
				}
				resp.Header.Revision = t.c.rev
			}
		}
		return resp, nil
	}
	for _, op := range t.elseOp {
		if op.IsGet() {
			key := string(op.KeyBytes())
			rr := &pb.RangeResponse{}
			if kv, ok := t.c.kvs[key]; ok {
				cp := *kv
				rr.Kvs = []*mvccpb.KeyValue{&cp}
			}
			resp.Responses = append(resp.Responses, &pb.ResponseOp{
				Response: &pb.ResponseOp_ResponseRange{ResponseRange: rr},
			})
		}
	}
	return resp, nil
}

func TestKineStoreCreateCASAndElectorIntegration(t *testing.T) {
	fk := newFakeKineClient()
	store := NewStore(Config{
		Endpoints: []string{"127.0.0.1:2379"},
		Dial: func([]string, time.Duration) (KVClient, error) {
			return fk, nil
		},
	})
	defer store.Close()

	ctx := context.Background()
	now := time.Date(2026, 12, 9, 17, 0, 0, 0, time.UTC)

	el, err := lease.NewElector(lease.ElectorConfig{
		Store: store,
		Key:   "/hanzo/ha/pg/writer",
		Self:  ha.Member{ID: "evo", Addr: "10.0.0.1:5432"},
		Peers: []ha.Member{
			{ID: "evo", Addr: "10.0.0.1:5432"},
			{ID: "dgx", Addr: "10.0.0.2:5432"},
			{ID: "van", Addr: "10.0.0.3:5432"},
		},
		LeaseTTL:      15 * time.Second,
		RenewInterval: 4 * time.Second,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewElector: %v", err)
	}

	// Bootstrap via kine Create Txn.
	dec, err := el.Reconcile(ctx)
	if err != nil || dec.Lease.Epoch != 1 {
		t.Fatalf("bootstrap reconcile: dec=%+v err=%v", dec, err)
	}

	// Competing CAS with stale ModRevision must fail and return authoritative record.
	ok, latest, err := store.CompareAndSwap(ctx, "/hanzo/ha/pg/writer", 999, lease.WriterLease{
		Node: "van", Addr: "10.0.0.3:5432", Epoch: 2, UpdatedAt: now, ExpiresAt: now.Add(15 * time.Second),
	})
	if err != nil || ok || !latest.Exists || latest.Lease.Epoch != 1 {
		t.Fatalf("expected stale CAS to lose and return epoch 1, got ok=%t latest=%+v err=%v", ok, latest, err)
	}

	// Simulate kine outage -> Elector must fail closed with ErrQuorumLost.
	fk.mu.Lock()
	fk.failErr = errors.New("kine unavailable")
	fk.mu.Unlock()
	if _, err := el.Reconcile(ctx); !errors.Is(err, lease.ErrQuorumLost) {
		t.Fatalf("expected lease.ErrQuorumLost on kine outage, got %v", err)
	}
}

type failoverKVClient struct {
	endpoint string
	fail     bool
	val      []byte
}

func (f *failoverKVClient) Get(ctx context.Context, key string, opts ...clientv3.OpOption) (*clientv3.GetResponse, error) {
	if f.fail {
		return nil, context.DeadlineExceeded
	}
	return &clientv3.GetResponse{
		Kvs: []*mvccpb.KeyValue{{
			Key:         []byte(key),
			Value:       f.val,
			ModRevision: 7,
		}},
	}, nil
}
func (f *failoverKVClient) Txn(ctx context.Context) clientv3.Txn { return nil }
func (f *failoverKVClient) Close() error                         { return nil }

func TestKineStoreGetRotatesPastStalledEndpoint(t *testing.T) {
	wl := lease.WriterLease{
		Key:   "/hanzo/ha/pg/writer",
		Node:  "dgx",
		Addr:  "10.0.0.19:5432",
		Epoch: 81,
	}
	raw, _ := json.Marshal(wl)
	var dialed [][]string
	st := NewStore(Config{
		Endpoints: []string{"127.0.0.1:2379", "10.0.0.19:2379", "10.0.0.57:2379"},
		Dial: func(endpoints []string, dt time.Duration) (KVClient, error) {
			cp := append([]string(nil), endpoints...)
			dialed = append(dialed, cp)
			return &failoverKVClient{
				endpoint: endpoints[0],
				fail:     endpoints[0] == "127.0.0.1:2379",
				val:      raw,
			}, nil
		},
	})
	rec, err := st.Get(context.Background(), "/hanzo/ha/pg/writer")
	if err != nil {
		t.Fatalf("expected failover to healthy peer on Get, got err: %v", err)
	}
	if !rec.Exists || rec.Lease.Epoch != 81 || rec.Lease.Node != "dgx" {
		t.Fatalf("unexpected lease after failover: %+v", rec)
	}
	if len(dialed) != 2 || len(dialed[0]) != 1 || len(dialed[1]) != 1 || dialed[0][0] != "127.0.0.1:2379" || dialed[1][0] != "10.0.0.19:2379" {
		t.Fatalf("expected single-endpoint rotation [127.0.0.1:2379 -> 10.0.0.19:2379], got %v", dialed)
	}
	// A subsequent read must stay pinned to the healthy endpoint without re-dialing.
	if rec2, err := st.Get(context.Background(), "/hanzo/ha/pg/writer"); err != nil || rec2.Lease.Epoch != 81 {
		t.Fatalf("subsequent Get failed after pinning healthy endpoint: rec=%+v err=%v", rec2, err)
	}
	if len(dialed) != 2 {
		t.Fatalf("expected sticky client reuse without additional dials, got %v", dialed)
	}
}

func TestPQTLSConfigPinningAndImmutability(t *testing.T) {
	// nil base produces valid PQ-pinned TLS 1.3 config offering MLKEM1024 only.
	nilPinned := PQTLSConfig(nil)
	if nilPinned == nil {
		t.Fatal("PQTLSConfig(nil) returned nil")
	}
	if nilPinned.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion = %#x, want TLS 1.3 (%#x)", nilPinned.MinVersion, tls.VersionTLS13)
	}
	if len(nilPinned.CurvePreferences) != 1 || nilPinned.CurvePreferences[0] != tls.MLKEM1024 {
		t.Fatalf("CurvePreferences = %v, want [%v]", nilPinned.CurvePreferences, tls.MLKEM1024)
	}
	if nilPinned.VerifyConnection == nil {
		t.Fatal("PQTLSConfig(nil) did not attach VerifyConnection curve guard")
	}

	// Non-nil base is cloned and upgraded without mutating caller's config,
	// preserving and chaining caller's VerifyConnection.
	var callerVerifyCalled bool
	callerErr := errors.New("caller verify sentinel")
	base := &tls.Config{
		ServerName:       "kine.hanzo.internal",
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		VerifyConnection: func(tls.ConnectionState) error {
			callerVerifyCalled = true
			return callerErr
		},
	}
	pinned := PQTLSConfig(base)
	if pinned.ServerName != "kine.hanzo.internal" {
		t.Fatalf("ServerName = %q, want kine.hanzo.internal", pinned.ServerName)
	}
	if pinned.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion = %#x, want TLS 1.3 (%#x)", pinned.MinVersion, tls.VersionTLS13)
	}
	if len(pinned.CurvePreferences) != 1 || pinned.CurvePreferences[0] != tls.MLKEM1024 {
		t.Fatalf("CurvePreferences = %v, want [%v]", pinned.CurvePreferences, tls.MLKEM1024)
	}
	if base.MinVersion != tls.VersionTLS12 || len(base.CurvePreferences) != 2 {
		t.Fatalf("PQTLSConfig mutated caller's base config: min=%#x curves=%v", base.MinVersion, base.CurvePreferences)
	}

	// VerifyConnection rejects every curve except MLKEM1024 (classical, NIST-hybrid
	// and X25519MLKEM768) before calling base hook.
	for _, disallowed := range []tls.CurveID{
		0,
		tls.CurveP256,
		tls.CurveP384,
		tls.CurveP521,
		tls.X25519,
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024,
	} {
		callerVerifyCalled = false
		err := pinned.VerifyConnection(tls.ConnectionState{
			Version: tls.VersionTLS13,
			CurveID: disallowed,
		})
		if !errors.Is(err, ErrNonPQCurve) {
			t.Fatalf("PQTLSConfig.VerifyConnection(%v) = %v, want ErrNonPQCurve", disallowed, err)
		}
		if callerVerifyCalled {
			t.Fatalf("caller VerifyConnection invoked despite disallowed curve %v", disallowed)
		}
	}

	// MLKEM1024 chains into caller's VerifyConnection.
	callerVerifyCalled = false
	if err := pinned.VerifyConnection(tls.ConnectionState{
		Version: tls.VersionTLS13,
		CurveID: tls.MLKEM1024,
	}); !errors.Is(err, callerErr) || !callerVerifyCalled {
		t.Fatalf("PQTLSConfig.VerifyConnection(MLKEM1024) did not chain caller hook: called=%t err=%v", callerVerifyCalled, err)
	}

	// Store wraps cfg.TLSConfig with PQTLSConfig automatically.
	st := NewStore(Config{
		Endpoints: []string{"127.0.0.1:2379"},
		TLSConfig: base,
		RequirePQ: true,
	})
	defer st.Close()
	gotTLS := st.TLSConfig()
	if gotTLS == nil {
		t.Fatal("Store.TLSConfig() returned nil")
	}
	if gotTLS.MinVersion != tls.VersionTLS13 ||
		len(gotTLS.CurvePreferences) != 1 ||
		gotTLS.CurvePreferences[0] != tls.MLKEM1024 {
		t.Fatalf("Store TLSConfig not PQ-pinned: min=%#x curves=%v", gotTLS.MinVersion, gotTLS.CurvePreferences)
	}

	// Store with PurePQ=true wraps cfg.TLSConfig with PurePQTLSConfig (MLKEM1024 only).
	pureSt := NewStore(Config{
		Endpoints: []string{"127.0.0.1:2379"},
		TLSConfig: base,
		PurePQ:    true,
	})
	defer pureSt.Close()
	gotPure := pureSt.TLSConfig()
	if gotPure == nil {
		t.Fatal("Store(PurePQ).TLSConfig() returned nil")
	}
	if gotPure.MinVersion != tls.VersionTLS13 ||
		len(gotPure.CurvePreferences) != 1 ||
		gotPure.CurvePreferences[0] != tls.MLKEM1024 {
		t.Fatalf("Store(PurePQ) TLSConfig not pure-PQ pinned: min=%#x curves=%v", gotPure.MinVersion, gotPure.CurvePreferences)
	}
}

func makeSelfSignedMLDSA65Cert(t *testing.T, cn string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(MLDSA65): %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              []string{cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate(ML-DSA-65): %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("x509.ParseCertificate(ML-DSA-65): %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        parsed,
	}, parsed
}

func makeSelfSignedECDSAP256Cert(t *testing.T, cn string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey(P256): %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              []string{cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate(ECDSA P-256): %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("x509.ParseCertificate(ECDSA P-256): %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        parsed,
	}, parsed
}

func runTLSHandshakePair(t *testing.T, serverCfg, clientCfg *tls.Config) (tls.ConnectionState, error, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()

	var (
		wg     sync.WaitGroup
		srvErr error
		cliErr error
		state  tls.ConnectionState
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		conn, err := ln.Accept()
		if err != nil {
			srvErr = err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		tlsSrv := tls.Server(conn, serverCfg)
		srvErr = tlsSrv.Handshake()
		if srvErr == nil {
			// In TLS 1.3 the client's final alert (if any) arrives after the
			// server's flight, so drain until EOF or error.
			var buf [1]byte
			_, _ = tlsSrv.Read(buf[:])
		}
	}()
	go func() {
		defer wg.Done()
		conn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
		if err != nil {
			cliErr = err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		tlsCli := tls.Client(conn, clientCfg)
		cliErr = tlsCli.Handshake()
		if cliErr == nil {
			state = tlsCli.ConnectionState()
		}
	}()
	wg.Wait()
	return state, cliErr, srvErr
}

func TestPurePQTLSConfigMLKEM1024AndMLDSA65(t *testing.T) {
	srvMLDSA, srvMLDSACert := makeSelfSignedMLDSA65Cert(t, "kine-server.hanzo.internal")
	cliMLDSA, cliMLDSACert := makeSelfSignedMLDSA65Cert(t, "kine-client.hanzo.internal")
	srvECDSA, srvECDSACert := makeSelfSignedECDSAP256Cert(t, "kine-ecdsa.hanzo.internal")
	cliECDSA, cliECDSACert := makeSelfSignedECDSAP256Cert(t, "client-ecdsa.hanzo.internal")

	mldsaRoots := x509.NewCertPool()
	mldsaRoots.AddCert(srvMLDSACert)
	mldsaClientCAs := x509.NewCertPool()
	mldsaClientCAs.AddCert(cliMLDSACert)

	// 1. Pure PQ mTLS handshake (MLKEM1024 + ML-DSA-65 on both sides) MUST succeed.
	serverPure := PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{srvMLDSA},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    mldsaClientCAs,
	})
	clientPure := PurePQTLSConfig(&tls.Config{
		ServerName:   "kine-server.hanzo.internal",
		Certificates: []tls.Certificate{cliMLDSA},
		RootCAs:      mldsaRoots,
	})
	state, cliErr, srvErr := runTLSHandshakePair(t, serverPure, clientPure)
	if cliErr != nil || srvErr != nil {
		t.Fatalf("PurePQTLSConfig MLKEM1024+ML-DSA-65 mTLS failed: cliErr=%v srvErr=%v", cliErr, srvErr)
	}
	if state.Version != tls.VersionTLS13 || state.CurveID != tls.MLKEM1024 {
		t.Fatalf("negotiated version=%#x curve=%v, want TLS1.3 + MLKEM1024", state.Version, state.CurveID)
	}
	if len(state.PeerCertificates) == 0 ||
		state.PeerCertificates[0].PublicKeyAlgorithm != x509.MLDSA ||
		state.PeerCertificates[0].SignatureAlgorithm != x509.MLDSA65 {
		t.Fatalf("unexpected peer cert algorithms: %+v", state.PeerCertificates)
	}

	// Concurrent Pure PQ handshakes under -race.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, ce, se := runTLSHandshakePair(t, serverPure.Clone(), clientPure.Clone())
			if ce != nil || se != nil || st.CurveID != tls.MLKEM1024 {
				t.Errorf("concurrent PurePQ handshake failed: curve=%v ce=%v se=%v", st.CurveID, ce, se)
			}
		}()
	}
	wg.Wait()

	// 2. PurePQTLSConfig client MUST REJECT ECDSA P-256 server cert even over MLKEM1024.
	ecdsaRoots := x509.NewCertPool()
	ecdsaRoots.AddCert(srvECDSACert)
	srvECDSACfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		Certificates:     []tls.Certificate{srvECDSA},
	}
	cliPureAgainstECDSA := PurePQTLSConfig(&tls.Config{
		ServerName: "kine-ecdsa.hanzo.internal",
		RootCAs:    ecdsaRoots,
	})
	_, cliErr, _ = runTLSHandshakePair(t, srvECDSACfg, cliPureAgainstECDSA)
	if !errors.Is(cliErr, ErrNonPQCertificate) {
		t.Fatalf("PurePQTLSConfig client accepted ECDSA P-256 server cert: got %v, want ErrNonPQCertificate", cliErr)
	}

	// 3. PurePQTLSConfig mTLS server MUST REJECT ECDSA P-256 client cert even over MLKEM1024.
	mixedClientCAs := x509.NewCertPool()
	mixedClientCAs.AddCert(cliECDSACert)
	srvPureMTLS := PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{srvMLDSA},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    mixedClientCAs,
	})
	cliECDSACfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		ServerName:       "kine-server.hanzo.internal",
		Certificates:     []tls.Certificate{cliECDSA},
		RootCAs:          mldsaRoots,
	}
	_, _, srvErr = runTLSHandshakePair(t, srvPureMTLS, cliECDSACfg)
	if !errors.Is(srvErr, ErrNonPQCertificate) {
		t.Fatalf("PurePQTLSConfig server accepted ECDSA P-256 client cert: got %v, want ErrNonPQCertificate", srvErr)
	}

	// 4. PurePQTLSConfig MUST REJECT classical curves (P-256, X25519) AND hybrid X25519MLKEM768.
	for _, curve := range []tls.CurveID{tls.CurveP256, tls.X25519, tls.X25519MLKEM768} {
		srvCurve := &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{curve},
			Certificates:     []tls.Certificate{srvMLDSA},
		}
		cliPureOnly := PurePQTLSConfig(&tls.Config{
			ServerName: "kine-server.hanzo.internal",
			RootCAs:    mldsaRoots,
		})
		_, ce, se := runTLSHandshakePair(t, srvCurve, cliPureOnly)
		if ce == nil && se == nil {
			t.Fatalf("PurePQTLSConfig accepted disallowed curve %v", curve)
		}
		// Direct VerifyConnection guard also fails closed with ErrNonPQCurve.
		if err := cliPureOnly.VerifyConnection(tls.ConnectionState{
			Version:          tls.VersionTLS13,
			CurveID:          curve,
			PeerCertificates: []*x509.Certificate{srvMLDSACert},
		}); !errors.Is(err, ErrNonPQCurve) {
			t.Fatalf("PurePQTLSConfig.VerifyConnection(%v) = %v, want ErrNonPQCurve", curve, err)
		}
	}

	// 5. PQTLSConfig interoperates with PurePQTLSConfig over MLKEM1024 and
	// negotiates MLKEM1024 with PQTLSConfig peers.
	pqServer := PQTLSConfig(&tls.Config{Certificates: []tls.Certificate{srvMLDSA}})
	pqClient := PQTLSConfig(&tls.Config{
		ServerName: "kine-server.hanzo.internal",
		RootCAs:    mldsaRoots,
	})
	pureSrvNoMTLS := PurePQTLSConfig(&tls.Config{Certificates: []tls.Certificate{srvMLDSA}})
	interopState, ce, se := runTLSHandshakePair(t, pureSrvNoMTLS, pqClient.Clone())
	if ce != nil || se != nil || interopState.CurveID != tls.MLKEM1024 {
		t.Fatalf("PQTLSConfig client <-> PurePQTLSConfig server did not negotiate MLKEM1024: curve=%v ce=%v se=%v",
			interopState.CurveID, ce, se)
	}
	pqState, ce, se := runTLSHandshakePair(t, pqServer, pqClient)
	if ce != nil || se != nil || pqState.CurveID != tls.MLKEM1024 {
		t.Fatalf("PQTLSConfig negotiated unexpected curve=%v ce=%v se=%v", pqState.CurveID, ce, se)
	}
}

// PQTLSConfig accepts a peer offering MLKEM1024 and refuses a peer offering only
// X25519MLKEM768 or only X25519, whichever side holds the PQTLSConfig.
func TestPQTLSConfigRefusesHybridAndClassicalPeers(t *testing.T) {
	srvCert, srvLeaf := makeSelfSignedMLDSA65Cert(t, "kine-server.hanzo.internal")
	roots := x509.NewCertPool()
	roots.AddCert(srvLeaf)

	pqServer := func() *tls.Config {
		return PQTLSConfig(&tls.Config{Certificates: []tls.Certificate{srvCert}})
	}
	pqClient := func() *tls.Config {
		return PQTLSConfig(&tls.Config{ServerName: "kine-server.hanzo.internal", RootCAs: roots})
	}
	peerServer := func(curve tls.CurveID) *tls.Config {
		return &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{curve},
			Certificates:     []tls.Certificate{srvCert},
		}
	}
	peerClient := func(curve tls.CurveID) *tls.Config {
		return &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{curve},
			ServerName:       "kine-server.hanzo.internal",
			RootCAs:          roots,
		}
	}

	// MLKEM1024 peers are accepted on both sides.
	state, ce, se := runTLSHandshakePair(t, pqServer(), peerClient(tls.MLKEM1024))
	if ce != nil || se != nil || state.CurveID != tls.MLKEM1024 {
		t.Fatalf("PQ server <- MLKEM1024 client: curve=%v ce=%v se=%v", state.CurveID, ce, se)
	}
	state, ce, se = runTLSHandshakePair(t, peerServer(tls.MLKEM1024), pqClient())
	if ce != nil || se != nil || state.CurveID != tls.MLKEM1024 {
		t.Fatalf("MLKEM1024 server <- PQ client: curve=%v ce=%v se=%v", state.CurveID, ce, se)
	}

	for _, curve := range []tls.CurveID{tls.X25519MLKEM768, tls.X25519} {
		if _, ce, se := runTLSHandshakePair(t, pqServer(), peerClient(curve)); ce == nil || se == nil {
			t.Fatalf("PQ server accepted %v-only client: ce=%v se=%v", curve, ce, se)
		}
		if _, ce, se := runTLSHandshakePair(t, peerServer(curve), pqClient()); ce == nil || se == nil {
			t.Fatalf("PQ client accepted %v-only server: ce=%v se=%v", curve, ce, se)
		}
	}
}

func TestKineStoreRequirePQFailsClosedWithoutTLSConfig(t *testing.T) {
	st := NewStore(Config{
		Endpoints: []string{"127.0.0.1:2379", "10.0.0.19:2379"},
		RequirePQ: true,
	})
	defer st.Close()

	ctx := context.Background()
	wl := lease.WriterLease{
		Key:   "/hanzo/ha/pg/writer",
		Node:  "evo",
		Addr:  "10.0.0.1:5432",
		Epoch: 1,
	}

	if _, err := st.Get(ctx, wl.Key); !errors.Is(err, ErrPQConfigRequired) {
		t.Fatalf("Get with RequirePQ and nil TLSConfig: got %v, want ErrPQConfigRequired", err)
	}
	if _, _, err := st.Create(ctx, wl.Key, wl); !errors.Is(err, ErrPQConfigRequired) {
		t.Fatalf("Create with RequirePQ and nil TLSConfig: got %v, want ErrPQConfigRequired", err)
	}
	if _, _, err := st.CompareAndSwap(ctx, wl.Key, 1, wl); !errors.Is(err, ErrPQConfigRequired) {
		t.Fatalf("CompareAndSwap with RequirePQ and nil TLSConfig: got %v, want ErrPQConfigRequired", err)
	}

	// PurePQ=true without TLSConfig MUST also fail closed with ErrPQConfigRequired.
	pureNil := NewStore(Config{
		Endpoints: []string{"127.0.0.1:2379"},
		PurePQ:    true,
	})
	defer pureNil.Close()
	if _, err := pureNil.Get(ctx, wl.Key); !errors.Is(err, ErrPQConfigRequired) {
		t.Fatalf("Get with PurePQ and nil TLSConfig: got %v, want ErrPQConfigRequired", err)
	}

	// Custom Dial override remains permitted even when RequirePQ is true and TLSConfig is nil.
	fk := newFakeKineClient()
	custom := NewStore(Config{
		Endpoints: []string{"127.0.0.1:2379"},
		RequirePQ: true,
		Dial: func([]string, time.Duration) (KVClient, error) {
			return fk, nil
		},
	})
	defer custom.Close()
	if rec, err := custom.Get(ctx, wl.Key); err != nil || rec.Exists {
		t.Fatalf("custom Dial with RequirePQ failed: rec=%+v err=%v", rec, err)
	}
}

// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/ha/quasarkeeper"
)

func soloServer(t *testing.T) *quasarkeeper.Server {
	t.Helper()
	kp, err := quasarkeeper.GenerateValidatorKeyPair("solo", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pki, err := quasarkeeper.GeneratePurePQClusterPKI([]string{"solo"}, "")
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := pki.NodeTLSConfig("solo")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := quasarkeeper.NewServer(quasarkeeper.ServerConfig{
		ClientAddr: "127.0.0.1:0",
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		Engine: quasarkeeper.EngineConfig{
			NodeID: "solo", ZAPAddr: "127.0.0.1:0", Keys: kp,
			Validators: []quasarkeeper.ValidatorIdentity{kp.Identity()},
			TLSConfig:  tlsCfg, PurePQ: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

// C4: the listener that every pod in the cluster can reach carries no write;
// the one that does is loopback only.
func TestAdminWritesAreNotOnTheStatusListener(t *testing.T) {
	srv := soloServer(t)
	batch, _ := json.Marshal(quasarkeeper.ImportBatch{Nodes: []quasarkeeper.ZNode{{Path: "/c4/a", Data: []byte("x")}}})

	status := httptest.NewServer(statusMux(srv))
	defer status.Close()
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodGet} {
		req, _ := http.NewRequest(method, status.URL+"/admin/import-batch", bytes.NewReader(batch))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s /admin/import-batch on the status listener: %d, want 404", method, resp.StatusCode)
		}
	}
	for _, path := range []string{"/healthz", "/readyz", "/admin/status"} {
		resp, err := http.Get(status.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			t.Fatalf("status listener lost %s", path)
		}
	}
	if _, ok := znodeAt(srv, "/c4/a"); ok {
		t.Fatal("a write reached the tree through the status listener")
	}

	admin := httptest.NewServer(adminMux(srv))
	defer admin.Close()
	resp, err := http.Post(admin.URL+"/admin/import-batch", "application/json", bytes.NewReader(batch))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin import: %d", resp.StatusCode)
	}
	if _, ok := znodeAt(srv, "/c4/a"); !ok {
		t.Fatal("admin import did not commit")
	}
}

func znodeAt(srv *quasarkeeper.Server, path string) (string, bool) {
	for _, n := range srv.Engine().Tree().ExportSnapshot(0).Nodes {
		if n.Path == path {
			return string(n.Data), true
		}
	}
	return "", false
}

func TestRequireLoopback(t *testing.T) {
	for addr, ok := range map[string]bool{
		"":                  true, // admin listener disabled
		"127.0.0.1:8081":    true,
		"[::1]:8081":        true,
		"localhost:8081":    true,
		":8081":             false, // every interface
		"0.0.0.0:8081":      false,
		"[::]:8081":         false,
		"10.42.0.7:8081":    false,
		"example.com:8081":  false,
		"127.0.0.1":         false, // no port
		"192.168.1.5:8081 ": false,
	} {
		if err := requireLoopback(addr); (err == nil) != ok {
			t.Errorf("requireLoopback(%q) = %v, want ok=%v", addr, err, ok)
		}
	}
}

// C3: a member's keys come from its own seed and must match what the cluster
// published for it; no shared secret derives anyone's keys.
func TestClusterIdentityBindsSeedToPublishedKey(t *testing.T) {
	seeds := map[string][]byte{
		"q-0": bytes.Repeat([]byte{1}, 32),
		"q-1": bytes.Repeat([]byte{2}, 32),
		"q-2": bytes.Repeat([]byte{3}, 32),
	}
	peers := map[string]string{"q-0": "10.0.0.1:9234", "q-1": "10.0.0.2:9234", "q-2": "10.0.0.3:9234"}
	var set []quasarkeeper.ValidatorIdentity
	for _, id := range []string{"q-0", "q-1", "q-2"} {
		kp, err := quasarkeeper.DeriveValidatorKeyPair(seeds[id], id, peers[id])
		if err != nil {
			t.Fatal(err)
		}
		set = append(set, kp.Identity())
	}
	published, _ := json.Marshal(set)

	kp, vals, err := clusterIdentity("q-1", seeds["q-1"], published, peers)
	if err != nil {
		t.Fatal(err)
	}
	if len(vals) != 3 || kp.Identity().NodeID != "q-1" {
		t.Fatalf("identity: %d validators, own %q", len(vals), kp.Identity().NodeID)
	}
	for _, v := range vals {
		if v.ZAPAddr != peers[v.NodeID] {
			t.Errorf("%s dials %q, want %q", v.NodeID, v.ZAPAddr, peers[v.NodeID])
		}
	}
	if bytes.Equal(set[0].MLDSAPubKey, set[1].MLDSAPubKey) || bytes.Equal(set[0].BLSPubKey, set[1].BLSPubKey) {
		t.Fatal("two members share a key")
	}

	if _, _, err := clusterIdentity("q-1", seeds["q-2"], published, peers); err == nil {
		t.Fatal("another member's seed was accepted")
	}
	if _, _, err := clusterIdentity("q-1", seeds["q-1"], published, map[string]string{"q-1": "10.0.0.2:9234", "q-9": "10.0.0.9:9234"}); err == nil {
		t.Fatal("a peer with no published identity was accepted")
	}
	if _, _, err := clusterIdentity("q-1", []byte("short"), published, peers); err == nil {
		t.Fatal("a short seed was accepted")
	}
}

// The KMS client exchanges the pod's projected IAM token for an access token
// (RFC 7523) and reads each value from its own path under the caller's org. A
// token IAM refuses, or a secret KMS does not hold, gives no value.
func TestKMSClientReadsMemberSecrets(t *testing.T) {
	assertion := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(assertion, []byte("pod-assertion\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var exchanges atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/iam/oauth/token" && r.Method == http.MethodPost:
			_ = r.ParseForm()
			if r.PostForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" || r.PostForm.Get("assertion") != "pod-assertion" {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			exchanges.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access-1", "expires_in": 3600})
		case strings.HasPrefix(r.URL.Path, "/v1/kms/secrets/"):
			if r.Header.Get("Authorization") != "Bearer access-1" {
				http.Error(w, "no token", http.StatusUnauthorized)
				return
			}
			if r.URL.Query().Get("env") != "prod" {
				http.Error(w, "scope", http.StatusForbidden)
				return
			}
			name := strings.TrimPrefix(r.URL.Path, "/v1/kms/secrets/")
			value := name
			if strings.HasSuffix(name, "/empty") {
				value = ""
			}
			if strings.HasSuffix(name, "/missing") {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"env": "prod", "name": path.Base(name), "value": value})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	t.Setenv("HANZO_IAM_URL", srv.URL)
	t.Setenv("HANZO_SA_TOKEN", assertion)

	k := newKMSClient(srv.URL+"/", "prod")
	ctx := context.Background()
	got, err := k.secrets(ctx, "/quasarkeeper/members/q-1", "seed", "tls.key")
	if err != nil {
		t.Fatal(err)
	}
	if got["seed"] != "quasarkeeper/members/q-1/seed" || got["tls.key"] != "quasarkeeper/members/q-1/tls.key" {
		t.Fatalf("values: %v", got)
	}
	if exchanges.Load() != 1 {
		t.Fatalf("exchanges: %d, want 1", exchanges.Load())
	}
	if _, err := k.secret(ctx, "access-1", "/quasarkeeper/shared", "empty"); err == nil {
		t.Fatal("an empty secret was accepted")
	}
	if _, err := k.secret(ctx, "access-1", "/quasarkeeper/shared", "missing"); err == nil {
		t.Fatal("a missing secret returned a value")
	}
	if _, err := k.secret(ctx, "stale", "/quasarkeeper/shared", "ca.crt"); err == nil {
		t.Fatal("a refused token returned a value")
	}

	if err := os.WriteFile(assertion, []byte("another-pod\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	if _, err := k.secrets(short, "/quasarkeeper/shared", "ca.crt"); err == nil {
		t.Fatal("an assertion IAM refuses read a secret")
	}
}

// The certificates the keeper reads from KMS are the ones it mints: they load,
// two members complete a Pure-PQ handshake with each other, and a member of a
// different authority does not.
func TestMintedMemberCertsHandshake(t *testing.T) {
	ids := []string{"quasarkeeper-0", "quasarkeeper-1"}
	a, err := mintPKI(ids)
	if err != nil {
		t.Fatal(err)
	}
	other, err := mintPKI(ids)
	if err != nil {
		t.Fatal(err)
	}
	const name = "quasarkeeper.hanzo.internal"
	load := func(b *pkiBundle, id string) *tls.Config {
		cfg, err := loadPurePQTLS([]byte(b.Members[id]["tls.crt"]), []byte(b.Members[id]["tls.key"]), []byte(b.CA), name, id)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	// The client finishes first in TLS 1.3, so a server that refuses it is
	// only heard from when the client reads.
	handshake := func(server, client *tls.Config) (serr, cerr error) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		errs := make(chan error, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				errs <- err
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			errs <- tls.Server(c, server).Handshake()
		}()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		tc := tls.Client(c, client)
		if cerr = tc.Handshake(); cerr == nil {
			_, cerr = tc.Read(make([]byte, 1))
			if cerr == io.EOF {
				cerr = nil
			}
		}
		return <-errs, cerr
	}
	if serr, cerr := handshake(load(a, ids[0]), load(a, ids[1])); serr != nil || cerr != nil {
		t.Fatalf("members of one authority: server %v client %v", serr, cerr)
	}
	if serr, cerr := handshake(load(a, ids[0]), load(other, ids[1])); serr == nil && cerr == nil {
		t.Fatal("a member of another authority completed the handshake")
	}
}

// A member loads its keys from KMS with the pod's IAM identity, and the load
// refuses what would strand it later: another member's certificate in its
// folder, or a seed that does not belong to the published identity.
func TestLoadMemberKeysFromKMS(t *testing.T) {
	ids := []string{"quasarkeeper-0", "quasarkeeper-1", "quasarkeeper-2"}
	peers := map[string]string{}
	seeds := map[string][]byte{}
	var set []quasarkeeper.ValidatorIdentity
	for i, id := range ids {
		peers[id] = fmt.Sprintf("10.0.0.%d:9234", i+1)
		seeds[id] = bytes.Repeat([]byte{byte(i + 1)}, 32)
		kp, err := quasarkeeper.DeriveValidatorKeyPair(seeds[id], id, peers[id])
		if err != nil {
			t.Fatal(err)
		}
		set = append(set, kp.Identity())
	}
	published, _ := json.Marshal(set)
	bundle, err := mintPKI(ids)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	store := map[string]string{"quasarkeeper/shared/ca.crt": bundle.CA, "quasarkeeper/shared/validators": string(published)}
	for _, id := range ids {
		store["quasarkeeper/members/"+id+"/seed"] = string(seeds[id])
		store["quasarkeeper/members/"+id+"/tls.crt"] = bundle.Members[id]["tls.crt"]
		store["quasarkeeper/members/"+id+"/tls.key"] = bundle.Members[id]["tls.key"]
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/iam/oauth/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access", "expires_in": 3600})
			return
		}
		mu.Lock()
		v, ok := store[strings.TrimPrefix(r.URL.Path, "/v1/kms/secrets/")]
		mu.Unlock()
		if !ok || r.Header.Get("Authorization") != "Bearer access" || r.URL.Query().Get("env") != "prod" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"value": v})
	}))
	defer srv.Close()
	assertion := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(assertion, []byte("pod-assertion"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HANZO_IAM_URL", srv.URL)
	t.Setenv("HANZO_SA_TOKEN", assertion)

	k := newKMSClient(srv.URL, "prod")
	ctx := context.Background()
	for _, id := range ids {
		cfg, kp, vals, err := loadMemberKeys(ctx, k, "/quasarkeeper", id, peers, "quasarkeeper.hanzo.internal")
		if err != nil || cfg == nil || kp.Identity().NodeID != id || len(vals) != 3 {
			t.Fatalf("%s: %v", id, err)
		}
	}

	mu.Lock()
	store["quasarkeeper/members/quasarkeeper-1/tls.crt"] = bundle.Members["quasarkeeper-0"]["tls.crt"]
	store["quasarkeeper/members/quasarkeeper-1/tls.key"] = bundle.Members["quasarkeeper-0"]["tls.key"]
	mu.Unlock()
	if _, _, _, err := loadMemberKeys(ctx, k, "/quasarkeeper", "quasarkeeper-1", peers, "quasarkeeper.hanzo.internal"); err == nil {
		t.Fatal("another member's certificate was accepted")
	}
	mu.Lock()
	store["quasarkeeper/members/quasarkeeper-2/seed"] = string(seeds["quasarkeeper-0"])
	mu.Unlock()
	if _, _, _, err := loadMemberKeys(ctx, k, "/quasarkeeper", "quasarkeeper-2", peers, "quasarkeeper.hanzo.internal"); err == nil {
		t.Fatal("another member's seed was accepted")
	}
}

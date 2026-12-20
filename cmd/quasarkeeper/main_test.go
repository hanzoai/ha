// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package main

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTestPQBundle(t *testing.T, dir string) (certPath, keyPath, caPath string) {
	t.Helper()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Minute)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-qk-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: defaultPQTLSServerName},
		DNSNames:     []string{defaultPQTLSServerName},
		NotBefore:    now,
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKeyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath = filepath.Join(dir, "tls.crt")
	keyPath = filepath.Join(dir, "tls.key")
	caPath = filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: leafKeyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath, caPath
}

func TestResolveTLSPaths_DefaultDirAndOverrides(t *testing.T) {
	dir := t.TempDir()
	wantCert, wantKey, wantCA := writeTestPQBundle(t, dir)

	// Zero-config: auto-loads {tls.crt, tls.key, ca.crt} from default dir when present.
	cert, key, ca := resolveTLSPaths("", "", "", dir)
	if cert != wantCert || key != wantKey || ca != wantCA {
		t.Fatalf("resolveTLSPaths(default) = (%q, %q, %q), want (%q, %q, %q)", cert, key, ca, wantCert, wantKey, wantCA)
	}

	// Explicit overrides take precedence over default dir.
	cert, key, ca = resolveTLSPaths("/a.crt", "/a.key", "/a.ca", dir)
	if cert != "/a.crt" || key != "/a.key" || ca != "/a.ca" {
		t.Fatalf("explicit override lost: (%q, %q, %q)", cert, key, ca)
	}

	// Missing directory returns empty paths cleanly (single-node ephemeral PKI fallback).
	cert, key, ca = resolveTLSPaths("", "", "", filepath.Join(dir, "nonexistent"))
	if cert != "" || key != "" || ca != "" {
		t.Fatalf("expected empty paths for missing dir, got (%q, %q, %q)", cert, key, ca)
	}

	// Loaded TLS config is unconditionally Pure-PQ mTLS 1.3 (MLKEM1024 + RequireAndVerifyClientCert).
	cfg, err := loadPurePQTLS(wantCert, wantKey, wantCA, defaultPQTLSServerName)
	if err != nil {
		t.Fatalf("loadPurePQTLS: %v", err)
	}
	if cfg.MinVersion != tls.VersionTLS13 || len(cfg.CurvePreferences) != 1 || cfg.CurvePreferences[0] != tls.MLKEM1024 {
		t.Fatalf("expected TLS 1.3 + [MLKEM1024], got min=%x curves=%v", cfg.MinVersion, cfg.CurvePreferences)
	}
	if cfg.ClientAuth != tls.RequireAndVerifyClientCert || cfg.ClientCAs == nil || cfg.RootCAs == nil {
		t.Fatalf("expected mutual TLS with ClientCAs and RootCAs")
	}
}

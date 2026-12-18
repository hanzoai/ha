// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasarkeeper

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"time"

	"hanzo.ai/ha/kine"
)

// PurePQClusterPKI holds an ephemeral or cluster-provisioned 100% post-quantum
// FIPS 204 ML-DSA-65 CA and per-node leaf certificates for Pure-PQ mTLS 1.3
// (ML-KEM-1024 + ML-DSA-65; zero P-256, zero RSA, zero ECDSA, zero X25519).
type PurePQClusterPKI struct {
	CACert  *x509.Certificate
	CAKey   *mldsa.PrivateKey
	CAPool  *x509.CertPool
	Certs   map[string]tls.Certificate
}

// GeneratePurePQClusterPKI generates a FIPS 204 ML-DSA-65 CA and ML-DSA-65
// workload leaf certificates for nodeIDs (valid for localhost, 127.0.0.1, ::1,
// and <nodeID>). Used for Pure-PQ mTLS ZAP clusters with zero classical curves.
func GeneratePurePQClusterPKI(nodeIDs []string, dnsSuffix string) (*PurePQClusterPKI, error) {
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, fmt.Errorf("quasarkeeper: generate ML-DSA-65 CA key: %w", err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "hanzo-quasarkeeper-ca",
			Organization: []string{"Hanzo AI"},
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		return nil, fmt.Errorf("quasarkeeper: create ML-DSA-65 CA cert: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, fmt.Errorf("quasarkeeper: parse ML-DSA-65 CA cert: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	pki := &PurePQClusterPKI{
		CACert: caCert,
		CAKey:  caKey,
		CAPool: pool,
		Certs:  make(map[string]tls.Certificate, len(nodeIDs)),
	}
	for i, nid := range nodeIDs {
		leafKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			return nil, fmt.Errorf("quasarkeeper: generate ML-DSA-65 key for %s: %w", nid, err)
		}
		dnsNames := []string{nid, "localhost", "quasarkeeper.hanzo.internal"}
		if dnsSuffix != "" {
			dnsNames = append(dnsNames, nid+"."+dnsSuffix)
		}
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 2)),
			Subject: pkix.Name{
				CommonName:   nid,
				Organization: []string{"Hanzo AI"},
			},
			DNSNames:    dnsNames,
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
			NotBefore:   now.Add(-time.Hour),
			NotAfter:    now.Add(365 * 24 * time.Hour),
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
		if err != nil {
			return nil, fmt.Errorf("quasarkeeper: sign ML-DSA-65 leaf for %s: %w", nid, err)
		}
		leafCert, err := x509.ParseCertificate(leafDER)
		if err != nil {
			return nil, fmt.Errorf("quasarkeeper: parse ML-DSA-65 leaf for %s: %w", nid, err)
		}
		pki.Certs[nid] = tls.Certificate{
			Certificate: [][]byte{leafDER, caDER},
			PrivateKey:  leafKey,
			Leaf:        leafCert,
		}
	}
	return pki, nil
}

// NodeTLSConfig builds a strict Pure-PQ mTLS 1.3 *tls.Config (ML-KEM-1024 +
// FIPS 204 ML-DSA-65) for nodeID backed by hanzo.ai/ha/kine.PurePQTLSConfig.
func (p *PurePQClusterPKI) NodeTLSConfig(nodeID string) (*tls.Config, error) {
	cert, ok := p.Certs[nodeID]
	if !ok {
		return nil, fmt.Errorf("quasarkeeper: unknown node %q in PKI", nodeID)
	}
	base := &tls.Config{
		ServerName:             "quasarkeeper.hanzo.internal",
		Certificates:           []tls.Certificate{cert},
		ClientCAs:              p.CAPool,
		RootCAs:                p.CAPool,
		ClientAuth:             tls.RequireAndVerifyClientCert,
		SessionTicketsDisabled: true,
	}
	return kine.PurePQTLSConfig(base), nil
}

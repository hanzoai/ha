// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package transport pins the HA transport for voters, services and clients.
package transport

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
)

var (
	ErrPQConfigRequired = errors.New("ha: verified post-quantum mutual TLS identity required")
	ErrNonPQCurve       = errors.New("ha: TLS 1.3 with ML-KEM-1024 required")
	ErrNonPQCertificate = errors.New("ha: ML-DSA-65 identity and ML-DSA certificate chain required")
)

// TLS pins the protocol and checks all certificates in every verified path.
// Mutual also checks local and remote workload identities before use.
func TLS(base *tls.Config) *tls.Config {
	cfg := &tls.Config{}
	if base != nil {
		cfg = base.Clone()
	}
	cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	cfg.CurvePreferences = []tls.CurveID{tls.MLKEM1024}
	cfg.InsecureSkipVerify = false
	cfg.KeyLogWriter = nil
	cfg.SessionTicketsDisabled = true
	cfg.ClientSessionCache = nil
	cfg.GetConfigForClient = nil
	prev := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.MLKEM1024 || cs.DidResume {
			return fmt.Errorf("%w: version=%#x curve=%v", ErrNonPQCurve, cs.Version, cs.CurveID)
		}
		if err := checkChain(cs.PeerCertificates); err != nil {
			return err
		}
		for _, chain := range cs.VerifiedChains {
			if err := checkChain(chain); err != nil {
				return err
			}
		}
		if prev != nil {
			return prev(cs)
		}
		return nil
	}
	return cfg
}

func checkChain(certs []*x509.Certificate) error {
	for _, cert := range certs {
		if cert == nil || cert.PublicKeyAlgorithm != x509.MLDSA ||
			(cert.SignatureAlgorithm != x509.MLDSA65 && cert.SignatureAlgorithm != x509.MLDSA87) {
			return ErrNonPQCertificate
		}
	}
	return nil
}

// Mutual requires a mounted identity, local trust roots and fresh peer
// authentication on every connection. The caller retains its own config.
func Mutual(base *tls.Config, server bool) (*tls.Config, error) {
	if base == nil || base.InsecureSkipVerify || base.KeyLogWriter != nil || base.RootCAs == nil || len(base.Certificates) == 0 ||
		base.GetConfigForClient != nil || base.GetCertificate != nil || base.GetClientCertificate != nil ||
		(server && base.ClientCAs == nil) || (!server && base.ServerName == "") {
		return nil, ErrPQConfigRequired
	}
	for _, pair := range base.Certificates {
		if len(pair.Certificate) == 0 || pair.PrivateKey == nil {
			return nil, ErrPQConfigRequired
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil || !validPeer(leaf) {
			return nil, ErrNonPQCertificate
		}
	}
	cfg := TLS(base)
	if server {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	check := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 || !validPeer(cs.PeerCertificates[0]) {
			return ErrNonPQCertificate
		}
		return check(cs)
	}
	return cfg, nil
}

func validPeer(cert *x509.Certificate) bool {
	key, ok := cert.PublicKey.(*mldsa.PublicKey)
	return ok && key.Parameters() == mldsa.MLDSA65() &&
		(cert.SignatureAlgorithm == x509.MLDSA65 || cert.SignatureAlgorithm == x509.MLDSA87)
}

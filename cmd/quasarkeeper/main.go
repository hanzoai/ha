// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Command quasarkeeper runs a standalone Native Go Quasar Keeper node speaking
// the ZooKeeper / ClickHouse Keeper binary protocol (:9181) backed directly by
// Lux Quasar post-quantum consensus (BLS-12-381 + ML-DSA-65 over Pure-PQ ZAP).
// Zero Raft, zero NuRaft, zero etcd-raft.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"hanzo.ai/ha/kine"
	"hanzo.ai/ha/quasarkeeper"
)

func main() {
	var (
		nodeID     = flag.String("id", envOr("QUASAR_KEEPER_NODE_ID", "keeper-0"), "unique validator node ID")
		clientAddr = flag.String("client-addr", envOr("QUASAR_KEEPER_CLIENT_ADDR", ":9181"), "ZooKeeper/ClickHouse Keeper TCP listen address")
		zapAddr    = flag.String("zap-addr", envOr("QUASAR_KEEPER_ZAP_ADDR", ":9234"), "Quasar Pure-PQ ZAP P2P listen address")
		dataDir    = flag.String("data-dir", envOr("QUASAR_KEEPER_DATA_DIR", ""), "directory for WAL and snapshot persistence")
		importFile = flag.String("import-snapshot", envOr("QUASAR_KEEPER_IMPORT_SNAPSHOT", ""), "optional JSON znode snapshot file to seed on cold start")
		certFile   = flag.String("tls-cert", envOr("QUASAR_KEEPER_TLS_CERT", ""), "ML-DSA-65 leaf cert PEM for Pure-PQ mTLS ZAP")
		keyFile    = flag.String("tls-key", envOr("QUASAR_KEEPER_TLS_KEY", ""), "ML-DSA-65 leaf key PEM for Pure-PQ mTLS ZAP")
		caFile     = flag.String("tls-ca", envOr("QUASAR_KEEPER_TLS_CA", ""), "ML-DSA-65 CA bundle PEM for Pure-PQ mTLS ZAP")
		purePQ     = flag.Bool("pure-pq", envOr("QUASAR_KEEPER_PURE_PQ", "true") != "false", "require Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA-65) on ZAP")
	)
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	keys, err := quasarkeeper.GenerateValidatorKeyPair(*nodeID, *zapAddr)
	if err != nil {
		logger.Error("generate quasar validator keys failed", "err", err)
		os.Exit(1)
	}

	var tlsCfg *tls.Config
	if *certFile != "" && *keyFile != "" && *caFile != "" {
		tlsCfg, err = loadPurePQTLS(*certFile, *keyFile, *caFile)
		if err != nil {
			logger.Error("load Pure-PQ TLS failed", "err", err)
			os.Exit(1)
		}
	} else if *purePQ {
		pki, err := quasarkeeper.GeneratePurePQClusterPKI([]string{*nodeID}, "")
		if err != nil {
			logger.Error("generate ephemeral Pure-PQ PKI failed", "err", err)
			os.Exit(1)
		}
		tlsCfg, err = pki.NodeTLSConfig(*nodeID)
		if err != nil {
			logger.Error("build Pure-PQ TLS config failed", "err", err)
			os.Exit(1)
		}
	}

	srv, err := quasarkeeper.NewServer(quasarkeeper.ServerConfig{
		ClientAddr: *clientAddr,
		Logger:     logger,
		Engine: quasarkeeper.EngineConfig{
			NodeID:     *nodeID,
			ZAPAddr:    *zapAddr,
			Keys:       keys,
			Validators: []quasarkeeper.ValidatorIdentity{keys.Identity()},
			TLSConfig:  tlsCfg,
			PurePQ:     *purePQ,
			DataDir:    *dataDir,
			Logger:     logger,
		},
	})
	if err != nil {
		logger.Error("init quasar keeper failed", "err", err)
		os.Exit(1)
	}

	if *importFile != "" {
		raw, err := os.ReadFile(*importFile)
		if err != nil {
			logger.Error("read snapshot file failed", "path", *importFile, "err", err)
			os.Exit(1)
		}
		snap, err := quasarkeeper.UnmarshalSnapshotJSON(raw)
		if err != nil {
			logger.Error("decode snapshot failed", "path", *importFile, "err", err)
			os.Exit(1)
		}
		srv.Engine().Tree().ImportSnapshot(snap)
		logger.Info("imported znode snapshot", "path", *importFile, "znodes", len(snap.Nodes), "zxid", snap.Zxid)
	}

	if err := srv.Start(); err != nil {
		logger.Error("start quasar keeper failed", "err", err)
		os.Exit(1)
	}
	logger.Info("hanzo quasar keeper listening",
		"node_id", *nodeID,
		"client_addr", srv.Addr(),
		"zap_addr", *zapAddr,
		"pure_pq", *purePQ,
		"consensus", "Quasar(BLS-12-381+ML-DSA-65)",
	)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	logger.Info("shutting down quasar keeper")
	_ = srv.Close()
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func loadPurePQTLS(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load keypair: %w", err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("no valid PEM certificates in %s", caFile)
	}
	return kine.PurePQTLSConfig(&tls.Config{
		Certificates:           []tls.Certificate{cert},
		ClientCAs:              pool,
		RootCAs:                pool,
		ClientAuth:             tls.RequireAndVerifyClientCert,
		SessionTicketsDisabled: true,
	}), nil
}

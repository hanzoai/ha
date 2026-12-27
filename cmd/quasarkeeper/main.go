// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Command quasarkeeper runs a Native Go Quasar Keeper node speaking the
// ZooKeeper / ClickHouse Keeper binary protocol (:9181) backed directly by
// Lux Quasar post-quantum consensus (BLS-12-381 + ML-DSA-65 over Pure-PQ ZAP).
// Zero Raft, zero NuRaft, zero etcd-raft.
package main

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"hanzo.ai/ha/kine"
	"hanzo.ai/ha/quasarkeeper"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "migrate":
			runMigrate(os.Args[2:])
			return
		case "probe":
			runProbe(os.Args[2:])
			return
		}
	}
	runServer(os.Args[1:])
}

const (
	defaultPQTLSPath       = "/etc/hanzo/pq-zap-tls"
	defaultPQTLSServerName = "hanzo-pq-zap.internal"
)

func runServer(args []string) {
	fs := flag.NewFlagSet("quasarkeeper", flag.ExitOnError)
	var (
		nodeID        = fs.String("id", envOr("QUASAR_KEEPER_NODE_ID", envOr("POD_NAME", "quasarkeeper-0")), "unique validator node ID")
		clientAddr    = fs.String("client-addr", envOr("QUASAR_KEEPER_CLIENT_ADDR", ":9181"), "ZooKeeper/ClickHouse Keeper TCP listen address")
		zapAddr       = fs.String("zap-addr", envOr("QUASAR_KEEPER_ZAP_ADDR", ":9234"), "Quasar Pure-PQ ZAP P2P listen address")
		httpAddr      = fs.String("http-addr", envOr("QUASAR_KEEPER_HTTP_ADDR", ":8080"), "internal health/admin HTTP listen address")
		peersSpec     = fs.String("peers", envOr("QUASAR_KEEPER_PEERS", ""), "comma-separated id=host:port list of all Quasar validators")
		dataDir       = fs.String("data-dir", envOr("QUASAR_KEEPER_DATA_DIR", ""), "directory for WAL and gzipped snapshot persistence")
		importFile    = fs.String("import-snapshot", envOr("QUASAR_KEEPER_IMPORT_SNAPSHOT", ""), "optional JSON znode snapshot file to seed on cold start")
		certFile      = fs.String("tls-cert", envOr("QUASAR_KEEPER_TLS_CERT", ""), "ML-DSA-65 leaf cert PEM for Pure-PQ mTLS ZAP (defaults to /etc/hanzo/pq-zap-tls/tls.crt when mounted)")
		keyFile       = fs.String("tls-key", envOr("QUASAR_KEEPER_TLS_KEY", ""), "ML-DSA-65 leaf key PEM for Pure-PQ mTLS ZAP (defaults to /etc/hanzo/pq-zap-tls/tls.key when mounted)")
		caFile        = fs.String("tls-ca", envOr("QUASAR_KEEPER_TLS_CA", ""), "ML-DSA-65 CA bundle PEM for Pure-PQ mTLS ZAP (defaults to /etc/hanzo/pq-zap-tls/ca.crt when mounted)")
		tlsServerName = fs.String("tls-server-name", envOr("QUASAR_KEEPER_TLS_SERVER_NAME", defaultPQTLSServerName), "TLS ServerName verified on peer ML-DSA-65 certificates")
		seedFile      = fs.String("cluster-seed-file", envOr("QUASAR_KEEPER_CLUSTER_SEED_FILE", ""), "file whose SHA-256 derives deterministic BLS+ML-DSA-65 validator keys (defaults to --tls-key)")
	)
	_ = fs.Parse(args)

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	resolvedCert, resolvedKey, resolvedCA := resolveTLSPaths(*certFile, *keyFile, *caFile, envOr("HANZO_PQ_TLS_DIR", defaultPQTLSPath))

	var (
		tlsCfg      *tls.Config
		clusterSeed []byte
		err         error
	)
	if resolvedCert != "" || resolvedKey != "" || resolvedCA != "" {
		if resolvedCert == "" || resolvedKey == "" || resolvedCA == "" {
			logger.Error("incomplete Pure-PQ TLS configuration: tls-cert, tls-key, and tls-ca are all required")
			os.Exit(1)
		}
		tlsCfg, err = loadPurePQTLS(resolvedCert, resolvedKey, resolvedCA, *tlsServerName)
		if err != nil {
			logger.Error("load Pure-PQ TLS failed", "err", err)
			os.Exit(1)
		}
		sf := *seedFile
		if sf == "" {
			sf = resolvedKey
		}
		rawSeed, rerr := os.ReadFile(sf)
		if rerr != nil {
			logger.Error("read cluster seed file failed", "path", sf, "err", rerr)
			os.Exit(1)
		}
		sum := sha256.Sum256(rawSeed)
		clusterSeed = sum[:]
	} else {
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
	if s := strings.TrimSpace(os.Getenv("QUASAR_KEEPER_CLUSTER_SEED")); s != "" {
		sum := sha256.Sum256([]byte(s))
		clusterSeed = sum[:]
	}

	peers := parsePeers(*peersSpec)
	var (
		localKeys  *quasarkeeper.ValidatorKeyPair
		validators []quasarkeeper.ValidatorIdentity
	)
	if len(peers) > 0 {
		if len(clusterSeed) == 0 {
			logger.Error("multi-node --peers requires Pure-PQ TLS key or QUASAR_KEEPER_CLUSTER_SEED for deterministic validator identity")
			os.Exit(1)
		}
		ids := make([]string, 0, len(peers))
		for id := range peers {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			kp, derr := quasarkeeper.DeriveValidatorKeyPair(clusterSeed, id, peers[id])
			if derr != nil {
				logger.Error("derive validator keys failed", "id", id, "err", derr)
				os.Exit(1)
			}
			validators = append(validators, kp.Identity())
			if id == *nodeID {
				localKeys = kp
			}
		}
		if localKeys == nil {
			logger.Error("local node ID not found in --peers", "id", *nodeID, "peers", *peersSpec)
			os.Exit(1)
		}
	} else {
		if len(clusterSeed) > 0 {
			localKeys, err = quasarkeeper.DeriveValidatorKeyPair(clusterSeed, *nodeID, *zapAddr)
		} else {
			localKeys, err = quasarkeeper.GenerateValidatorKeyPair(*nodeID, *zapAddr)
		}
		if err != nil {
			logger.Error("init validator keys failed", "err", err)
			os.Exit(1)
		}
		validators = []quasarkeeper.ValidatorIdentity{localKeys.Identity()}
	}

	srv, err := quasarkeeper.NewServer(quasarkeeper.ServerConfig{
		ClientAddr: *clientAddr,
		Logger:     logger,
		Engine: quasarkeeper.EngineConfig{
			NodeID:            *nodeID,
			ZAPAddr:           *zapAddr,
			Keys:              localKeys,
			Validators:        validators,
			TLSConfig:         tlsCfg,
			PurePQ:            true,
			DataDir:           *dataDir,
			HeartbeatInterval: 200 * time.Millisecond,
			ElectionTimeout:   1500 * time.Millisecond,
			Logger:            logger,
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
		srv.Engine().Core().RefreshStateHash()
		logger.Info("imported znode snapshot", "path", *importFile, "znodes", len(snap.Nodes), "zxid", snap.Zxid)
	}

	if err := srv.Start(); err != nil {
		logger.Error("start quasar keeper failed", "err", err)
		os.Exit(1)
	}

	var httpSrv *http.Server
	if *httpAddr != "" {
		mux := http.NewServeMux()
		statusHandler := func(w http.ResponseWriter, _ *http.Request) {
			st := srv.Engine().Status()
			znodes, ephs, approxBytes := srv.Engine().Tree().Stats()
			payload := map[string]any{
				"node_id":        st.NodeID,
				"leader_id":      st.LeaderID,
				"is_leader":      st.IsLeader,
				"epoch":          st.Epoch,
				"height":         st.Height,
				"zxid":           st.Zxid,
				"validators":     st.Validators,
				"threshold":      st.Threshold,
				"quorum_healthy": st.QuorumHealthy,
				"pure_pq":        st.PurePQ,
				"crypto":         st.Crypto,
				"znode_count":    znodes,
				"ephemerals":     ephs,
				"data_bytes":     approxBytes,
				"state_hash":     st.StateHash,
			}
			w.Header().Set("Content-Type", "application/json")
			if !st.QuorumHealthy {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
			_ = json.NewEncoder(w).Encode(payload)
		}
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
		})
		mux.HandleFunc("/readyz", statusHandler)
		mux.HandleFunc("/admin/status", statusHandler)
		mux.HandleFunc("/admin/import-batch", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var body io.Reader = r.Body
			if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
				gr, gerr := gzip.NewReader(r.Body)
				if gerr != nil {
					http.Error(w, "invalid gzip: "+gerr.Error(), http.StatusBadRequest)
					return
				}
				defer gr.Close()
				body = gr
			}
			var batch quasarkeeper.ImportBatch
			if err := json.NewDecoder(body).Decode(&batch); err != nil {
				http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
			defer cancel()
			resp, err := srv.Engine().Submit(ctx, quasarkeeper.Mutation{
				Kind:        quasarkeeper.MutImportBatch,
				ImportBatch: &batch,
			})
			if err != nil {
				http.Error(w, "quasar commit failed: "+err.Error(), http.StatusInternalServerError)
				return
			}
			znodes, _, _ := srv.Engine().Tree().Stats()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":          true,
				"zxid":        resp.Zxid,
				"znode_count": znodes,
				"imported":    len(batch.Nodes),
				"compacted":   batch.Compact,
			})
		})
		httpSrv = &http.Server{
			Addr:              *httpAddr,
			Handler:           mux,
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				logger.Error("admin http server failed", "err", err)
			}
		}()
	}

	logger.Info("hanzo quasar keeper listening",
		"node_id", *nodeID,
		"client_addr", srv.Addr(),
		"zap_addr", *zapAddr,
		"http_addr", *httpAddr,
		"validators", len(validators),
		"pure_pq", true,
		"consensus", "Quasar(BLS-12-381+ML-DSA-65)",
	)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	logger.Info("shutting down quasar keeper")
	if httpSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = httpSrv.Shutdown(ctx)
		cancel()
	}
	_ = srv.Close()
}

func runMigrate(args []string) {
	fs := flag.NewFlagSet("migrate", flag.ExitOnError)
	var (
		fromAddr      = fs.String("from", "", "source ZooKeeper/ClickHouse Keeper host:port (e.g. datastore-1.datastore-headless.hanzo.svc.cluster.local:9181)")
		toTarget      = fs.String("to", "", "target Quasar Keeper Pure-PQ ZAP endpoint (e.g. zap+pq://quasarkeeper-0.quasarkeeper-headless.hanzo.svc.cluster.local:9234) or legacy admin HTTP URL")
		verifyAddrs   = fs.String("verify-addrs", "", "comma-separated target Quasar Keeper :9181 addresses for byte-for-byte spot-check verification")
		rootPath      = fs.String("root", "/datastore", "root znode subtree to export and migrate")
		workers       = fs.Int("workers", 16, "concurrent ZooKeeper export workers")
		batchSize     = fs.Int("batch-size", 2000, "znodes per Quasar-certified commit batch")
		samples       = fs.Int("verify-samples", 100, "number of critical znodes to verify byte-for-byte per target node")
		certFile      = fs.String("tls-cert", envOr("QUASAR_KEEPER_TLS_CERT", ""), "ML-DSA-65 leaf cert PEM for Pure-PQ mTLS ZAP")
		keyFile       = fs.String("tls-key", envOr("QUASAR_KEEPER_TLS_KEY", ""), "ML-DSA-65 leaf key PEM for Pure-PQ mTLS ZAP")
		caFile        = fs.String("tls-ca", envOr("QUASAR_KEEPER_TLS_CA", ""), "ML-DSA-65 CA bundle PEM for Pure-PQ mTLS ZAP")
		tlsServerName = fs.String("tls-server-name", envOr("QUASAR_KEEPER_TLS_SERVER_NAME", defaultPQTLSServerName), "TLS ServerName verified on peer ML-DSA-65 certificates")
	)
	_ = fs.Parse(args)

	if *fromAddr == "" || *toTarget == "" {
		fmt.Fprintln(os.Stderr, "usage: quasarkeeper migrate --from host:9181 --to zap+pq://host:9234 [--verify-addrs h0:9181,h1:9181,h2:9181] [--root /datastore]")
		os.Exit(2)
	}

	ctx := context.Background()
	fmt.Printf("exporting %s from %s (%d workers)...\n", *rootPath, *fromAddr, *workers)
	nodes, stats, err := quasarkeeper.ExportSubtree(ctx, *fromAddr, *rootPath, *workers)
	if err != nil {
		fmt.Fprintf(os.Stderr, "export failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("exported persistent=%d skipped_ephemeral=%d data_bytes=%d max_zxid=%d in %s\n",
		stats.PersistentNodes, stats.SkippedEphNodes, stats.TotalDataBytes, stats.MaxZxid, stats.Duration.Round(time.Millisecond))

	importStart := time.Now()
	target := strings.TrimSpace(*toTarget)
	lowerTarget := strings.ToLower(target)
	var batches int
	if strings.HasPrefix(lowerTarget, "http://") || strings.HasPrefix(lowerTarget, "https://") {
		batches, err = quasarkeeper.ImportBatchesHTTP(ctx, target, nodes, stats.MaxZxid, *batchSize)
	} else {
		resolvedCert, resolvedKey, resolvedCA := resolveTLSPaths(*certFile, *keyFile, *caFile, envOr("HANZO_PQ_TLS_DIR", defaultPQTLSPath))
		var tlsCfg *tls.Config
		if resolvedCert != "" || resolvedKey != "" || resolvedCA != "" {
			if resolvedCert == "" || resolvedKey == "" || resolvedCA == "" {
				fmt.Fprintln(os.Stderr, "incomplete Pure-PQ TLS configuration: tls-cert, tls-key, and tls-ca are all required")
				os.Exit(1)
			}
			tlsCfg, err = loadPurePQTLS(resolvedCert, resolvedKey, resolvedCA, *tlsServerName)
			if err != nil {
				fmt.Fprintf(os.Stderr, "load Pure-PQ TLS failed: %v\n", err)
				os.Exit(1)
			}
		}
		batches, err = quasarkeeper.ImportBatchesZAP(ctx, target, tlsCfg, true, nodes, stats.MaxZxid, *batchSize)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "import failed after %d batches: %v\n", batches, err)
		os.Exit(1)
	}
	fmt.Printf("imported %d persistent znodes in %d Quasar PQ-certified batches in %s\n",
		len(nodes), batches, time.Since(importStart).Round(time.Millisecond))

	if *verifyAddrs != "" {
		for _, addr := range strings.Split(*verifyAddrs, ",") {
			addr = strings.TrimSpace(addr)
			if addr == "" {
				continue
			}
			checked, verr := quasarkeeper.VerifySpotChecks(addr, nodes, *samples)
			if verr != nil {
				fmt.Fprintf(os.Stderr, "VERIFY FAILED on %s: %v\n", addr, verr)
				os.Exit(1)
			}
			mntr, merr := quasarkeeper.QueryFourLetterWord(addr, "mntr", 5*time.Second)
			if merr != nil {
				fmt.Fprintf(os.Stderr, "4LW mntr failed on %s: %v\n", addr, merr)
				os.Exit(1)
			}
			var zc string
			for _, line := range strings.Split(mntr, "\n") {
				if strings.HasPrefix(line, "zk_znode_count\t") {
					zc = strings.TrimPrefix(line, "zk_znode_count\t")
				}
			}
			fmt.Printf("verified %s: spot_checks=%d/PASS zk_znode_count=%s\n", addr, checked, zc)
		}
	}
}

func runProbe(args []string) {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	var (
		addr = fs.String("addr", "127.0.0.1:9181", "Quasar Keeper TCP :9181 address")
		cmd  = fs.String("cmd", "mntr", "4-letter word command (ruok, mntr, isro, stat, srvr)")
	)
	_ = fs.Parse(args)
	out, err := quasarkeeper.QueryFourLetterWord(*addr, *cmd, 5*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "probe %s %s failed: %v\n", *addr, *cmd, err)
		os.Exit(1)
	}
	fmt.Print(out)
}

func parsePeers(spec string) map[string]string {
	out := make(map[string]string)
	for _, entry := range strings.Split(spec, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k != "" && v != "" {
			out[k] = v
		}
	}
	return out
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func resolveTLSPaths(certFile, keyFile, caFile, tlsDir string) (cert, key, ca string) {
	cert = strings.TrimSpace(certFile)
	key = strings.TrimSpace(keyFile)
	ca = strings.TrimSpace(caFile)
	if cert != "" || key != "" || ca != "" {
		return cert, key, ca
	}
	tlsDir = strings.TrimSpace(tlsDir)
	if tlsDir == "" {
		return "", "", ""
	}
	c := filepath.Join(tlsDir, "tls.crt")
	k := filepath.Join(tlsDir, "tls.key")
	a := filepath.Join(tlsDir, "ca.crt")
	if fileExists(c) && fileExists(k) && fileExists(a) {
		return c, k, a
	}
	return "", "", ""
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func loadPurePQTLS(certFile, keyFile, caFile, serverName string) (*tls.Config, error) {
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
		ServerName:             serverName,
		Certificates:           []tls.Certificate{cert},
		ClientCAs:              pool,
		RootCAs:                pool,
		ClientAuth:             tls.RequireAndVerifyClientCert,
		SessionTicketsDisabled: true,
	}), nil
}

// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Command quasarkeeper runs a Native Go Quasar Keeper node speaking the
// ZooKeeper / ClickHouse Keeper binary protocol (:9181) backed directly by
// Lux Quasar post-quantum consensus (ML-DSA-65 over Pure-PQ ZAP).
// Zero Raft, zero NuRaft, zero etcd-raft.
package main

import (
	"compress/gzip"
	"context"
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
	"strings"
	"syscall"
	"time"

	"hanzo.ai/ha/quasar"
	"hanzo.ai/ha/quasarkeeper"
	"hanzo.ai/ha/transport"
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

func runServer(args []string) {
	fs := flag.NewFlagSet("quasarkeeper", flag.ExitOnError)
	var (
		nodeID     = fs.String("id", "", "validator ID (defaults to hostname)")
		clientAddr = fs.String("client-addr", "127.0.0.1:9181", "local Keeper socket")
		zapAddr    = fs.String("zap-addr", ":9234", "Quasar ZAP listen address")
		httpAddr   = fs.String("http-addr", "127.0.0.1:8080", "local health socket")
		dataDir    = fs.String("data-dir", "/var/lib/hanzo/quasarkeeper", "WAL and snapshots")
		importFile = fs.String("import-snapshot", "", "initial snapshot for an empty store")
	)
	_ = fs.Parse(args)

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if *nodeID == "" {
		name, err := os.Hostname()
		if err != nil {
			logger.Error("validator name unavailable", "err", err)
			os.Exit(1)
		}
		*nodeID = name
	}
	tlsCfg, err := loadPurePQTLS("/etc/hanzo/pq-zap-tls/tls.crt", "/etc/hanzo/pq-zap-tls/tls.key", "/etc/hanzo/pq-zap-tls/ca.crt", "hanzo-pq-zap.internal")
	if err != nil {
		logger.Error("load ZAP identity", "err", err)
		os.Exit(1)
	}
	roster, err := os.ReadFile("/etc/hanzo/quasar/validators.json")
	var validators []quasar.ValidatorIdentity
	if err != nil || json.Unmarshal(roster, &validators) != nil || len(validators) < 3 {
		logger.Error("missing or invalid Quasar validator roster")
		os.Exit(1)
	}
	secret, err := os.ReadFile("/etc/hanzo/quasar/validator.key")
	if err != nil {
		logger.Error("local validator key unavailable", "err", err)
		os.Exit(1)
	}
	localKeys, err := quasar.LoadValidator(*nodeID, secret, validators)
	clear(secret)
	if err != nil {
		logger.Error("load local validator", "err", err)
		os.Exit(1)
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
		"consensus", "Quasar-v4(ML-DSA-65)",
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
		fromAddr    = fs.String("from", "", "source ZooKeeper/ClickHouse Keeper host:port (e.g. datastore-1.datastore-headless.hanzo.svc.cluster.local:9181)")
		toAdminURL  = fs.String("to", "", "target Quasar Keeper admin HTTP URL (e.g. http://quasarkeeper-0.quasarkeeper-headless.hanzo.svc.cluster.local:8080)")
		verifyAddrs = fs.String("verify-addrs", "", "comma-separated target Quasar Keeper :9181 addresses for byte-for-byte spot-check verification")
		rootPath    = fs.String("root", "/datastore", "root znode subtree to export and migrate")
		workers     = fs.Int("workers", 16, "concurrent ZooKeeper export workers")
		batchSize   = fs.Int("batch-size", 2000, "znodes per Quasar-certified commit batch")
		samples     = fs.Int("verify-samples", 100, "number of critical znodes to verify byte-for-byte per target node")
	)
	_ = fs.Parse(args)

	if *fromAddr == "" || *toAdminURL == "" {
		fmt.Fprintln(os.Stderr, "usage: quasarkeeper migrate --from host:9181 --to http://host:8080 [--verify-addrs h0:9181,h1:9181,h2:9181] [--root /datastore]")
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
	batches, err := quasarkeeper.ImportBatchesHTTP(ctx, *toAdminURL, nodes, stats.MaxZxid, *batchSize)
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
	return transport.Mutual(&tls.Config{
		ServerName:             serverName,
		Certificates:           []tls.Certificate{cert},
		ClientCAs:              pool,
		RootCAs:                pool,
		ClientAuth:             tls.RequireAndVerifyClientCert,
		SessionTicketsDisabled: true,
	}, true)
}

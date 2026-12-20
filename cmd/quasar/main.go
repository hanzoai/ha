// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Command quasar runs a Native Go Quasar node speaking the
// ZooKeeper / ClickHouse Keeper binary protocol (:9181) backed directly by
// Lux Quasar post-quantum consensus (BLS-12-381 + ML-DSA-65 over Pure-PQ ZAP).
// Zero Raft, zero NuRaft, zero etcd-raft.
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"hanzo.ai/ha/keeper"
	"hanzo.ai/ha/kine"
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
		case "identity":
			runIdentity(os.Args[2:])
			return
		case "pki":
			runPKI(os.Args[2:])
			return
		case "check":
			runCheck(os.Args[2:])
			return
		case "upgrade":
			runUpgrade(os.Args[2:])
			return
		}
	}
	runServer(os.Args[1:])
}

func runServer(args []string) {
	fs := flag.NewFlagSet("quasar", flag.ExitOnError)
	var (
		nodeID        = fs.String("id", envOr("QUASAR_NODE_ID", envOr("POD_NAME", "quasar-0")), "unique validator node ID")
		clientAddr    = fs.String("client-addr", envOr("QUASAR_CLIENT_ADDR", ":9181"), "ZooKeeper/ClickHouse Keeper TCP listen address")
		zapAddr       = fs.String("zap-addr", envOr("QUASAR_ZAP_ADDR", ":9234"), "Quasar Pure-PQ ZAP P2P listen address")
		httpAddr      = fs.String("http-addr", envOr("QUASAR_HTTP_ADDR", ":8080"), "health and read-only status HTTP listen address")
		adminAddr     = fs.String("admin-addr", envOr("QUASAR_ADMIN_ADDR", "127.0.0.1:8081"), "write-admin HTTP listen address; must be loopback")
		peersSpec     = fs.String("peers", envOr("QUASAR_PEERS", ""), "comma-separated id=host:port list of all Quasar validators")
		dataDir       = fs.String("data-dir", envOr("QUASAR_DATA_DIR", ""), "directory for WAL and gzipped snapshot persistence")
		importFile    = fs.String("import-snapshot", envOr("QUASAR_IMPORT_SNAPSHOT", ""), "optional JSON znode snapshot file to seed on cold start")
		tlsServerName = fs.String("tls-server-name", envOr("QUASAR_TLS_SERVER_NAME", "hanzo-pq-zap.internal"), "TLS ServerName verified on peer ML-DSA-65 certificates")
		purePQ        = fs.Bool("pure-pq", envOr("QUASAR_PURE_PQ", "true") != "false", "require Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA-65) on ZAP")
		kmsURL        = fs.String("kms-url", envOr("QUASAR_KMS_URL", "https://api.hanzo.ai"), "Hanzo KMS base URL; the IAM workload token comes from HANZO_SA_TOKEN and HANZO_IAM_URL")
		kmsEnv        = fs.String("kms-env", envOr("QUASAR_KMS_ENV", "prod"), "KMS environment")
		kmsPath       = fs.String("kms-path", envOr("QUASAR_KMS_PATH", "/quasar"), "KMS folder: members/<id>/{seed,tls.crt,tls.key} and shared/{ca.crt,validators}")
	)
	_ = fs.Parse(args)

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := requireLoopback(*adminAddr); err != nil {
		logger.Error("admin listener refused", "err", err)
		os.Exit(1)
	}

	var (
		tlsCfg     *tls.Config
		localKeys  *keeper.ValidatorKeyPair
		validators []keeper.ValidatorIdentity
		err        error
	)
	if peers := parsePeers(*peersSpec); len(peers) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		tlsCfg, localKeys, validators, err = loadMemberKeys(ctx, newKMSClient(*kmsURL, *kmsEnv), *kmsPath, *nodeID, peers, *tlsServerName)
		cancel()
		if err != nil {
			logger.Error("load member keys failed", "err", err)
			os.Exit(1)
		}
	} else {
		// One node, no peers, no persistent identity: a throwaway PKI and keys.
		if *purePQ {
			pki, err := keeper.GeneratePurePQClusterPKI([]string{*nodeID}, "")
			if err != nil {
				logger.Error("generate ephemeral Pure-PQ PKI failed", "err", err)
				os.Exit(1)
			}
			if tlsCfg, err = pki.NodeTLSConfig(*nodeID); err != nil {
				logger.Error("build Pure-PQ TLS config failed", "err", err)
				os.Exit(1)
			}
		}
		if localKeys, err = keeper.GenerateValidatorKeyPair(*nodeID, *zapAddr); err != nil {
			logger.Error("init validator keys failed", "err", err)
			os.Exit(1)
		}
		validators = []keeper.ValidatorIdentity{localKeys.Identity()}
	}

	srv, err := keeper.NewServer(keeper.ServerConfig{
		ClientAddr: *clientAddr,
		Logger:     logger,
		Engine: keeper.EngineConfig{
			NodeID:            *nodeID,
			ZAPAddr:           *zapAddr,
			Keys:              localKeys,
			Validators:        validators,
			TLSConfig:         tlsCfg,
			PurePQ:            *purePQ,
			DataDir:           *dataDir,
			HeartbeatInterval: 200 * time.Millisecond,
			ElectionTimeout:   1500 * time.Millisecond,
			Logger:            logger,
		},
	})
	if err != nil {
		logger.Error("init quasar failed", "err", err)
		os.Exit(1)
	}

	if *importFile != "" {
		raw, err := os.ReadFile(*importFile)
		if err != nil {
			logger.Error("read snapshot file failed", "path", *importFile, "err", err)
			os.Exit(1)
		}
		snap, err := keeper.UnmarshalSnapshotJSON(raw)
		if err != nil {
			logger.Error("decode snapshot failed", "path", *importFile, "err", err)
			os.Exit(1)
		}
		srv.Engine().Tree().ImportSnapshot(snap)
		srv.Engine().Core().RefreshStateHash()
		logger.Info("imported znode snapshot", "path", *importFile, "znodes", len(snap.Nodes), "zxid", snap.Zxid)
	}

	if err := srv.Start(); err != nil {
		logger.Error("start quasar failed", "err", err)
		os.Exit(1)
	}

	var httpSrv *http.Server
	if *httpAddr != "" {
		httpSrv = &http.Server{
			Addr:              *httpAddr,
			Handler:           statusMux(srv),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				logger.Error("http server failed", "err", err)
			}
		}()
	}

	// Writes to the tree outside the client protocol are reachable from this
	// pod only: the listener is loopback, and the migrate command runs inside it.
	var adminSrv *http.Server
	if *adminAddr != "" {
		adminSrv = &http.Server{
			Addr:              *adminAddr,
			Handler:           adminMux(srv),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			if err := adminSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				logger.Error("admin http server failed", "err", err)
			}
		}()
	}

	logger.Info("hanzo quasar listening",
		"node_id", *nodeID,
		"client_addr", srv.Addr(),
		"zap_addr", *zapAddr,
		"http_addr", *httpAddr,
		"admin_addr", *adminAddr,
		"validators", len(validators),
		"pure_pq", *purePQ,
		"consensus", "Quasar(BLS-12-381+ML-DSA-65)",
	)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	logger.Info("shutting down quasar")
	for _, s := range []*http.Server{httpSrv, adminSrv} {
		if s != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = s.Shutdown(ctx)
			cancel()
		}
	}
	_ = srv.Close()
}

func runMigrate(args []string) {
	fs := flag.NewFlagSet("migrate", flag.ExitOnError)
	var (
		fromAddr    = fs.String("from", "", "source ZooKeeper/ClickHouse Keeper host:port (e.g. datastore-1.datastore-headless.hanzo.svc.cluster.local:9181)")
		toAdminURL  = fs.String("to", "http://127.0.0.1:8081", "write-admin URL of the Quasar member this runs inside")
		verifyAddrs = fs.String("verify-addrs", "", "comma-separated target Quasar :9181 addresses for byte-for-byte spot-check verification")
		rootPath    = fs.String("root", "/datastore", "root znode subtree to export and migrate")
		workers     = fs.Int("workers", 16, "concurrent ZooKeeper export workers")
		batchSize   = fs.Int("batch-size", 2000, "znodes per Quasar-certified commit batch")
		samples     = fs.Int("verify-samples", 100, "number of critical znodes to verify byte-for-byte per target node")
	)
	_ = fs.Parse(args)

	if *fromAddr == "" {
		fmt.Fprintln(os.Stderr, "usage: quasar migrate --from host:9181 [--to http://127.0.0.1:8081] [--verify-addrs h0:9181,h1:9181,h2:9181] [--root /datastore]")
		os.Exit(2)
	}

	ctx := context.Background()
	fmt.Printf("exporting %s from %s (%d workers)...\n", *rootPath, *fromAddr, *workers)
	nodes, stats, err := keeper.ExportSubtree(ctx, *fromAddr, *rootPath, *workers)
	if err != nil {
		fmt.Fprintf(os.Stderr, "export failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("exported persistent=%d skipped_ephemeral=%d data_bytes=%d max_zxid=%d in %s\n",
		stats.PersistentNodes, stats.SkippedEphNodes, stats.TotalDataBytes, stats.MaxZxid, stats.Duration.Round(time.Millisecond))

	importStart := time.Now()
	batches, err := keeper.ImportBatchesHTTP(ctx, *toAdminURL, nodes, stats.MaxZxid, *batchSize)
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
			checked, verr := keeper.VerifySpotChecks(addr, nodes, *samples)
			if verr != nil {
				fmt.Fprintf(os.Stderr, "VERIFY FAILED on %s: %v\n", addr, verr)
				os.Exit(1)
			}
			mntr, merr := keeper.QueryFourLetterWord(addr, "mntr", 5*time.Second)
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
		addr = fs.String("addr", "127.0.0.1:9181", "Quasar TCP :9181 address")
		cmd  = fs.String("cmd", "mntr", "4-letter word command (ruok, mntr, isro, stat, srvr)")
	)
	_ = fs.Parse(args)
	out, err := keeper.QueryFourLetterWord(*addr, *cmd, 5*time.Second)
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

func loadPurePQTLS(certPEM, keyPEM, caPEM []byte, serverName, id string) (*tls.Config, error) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load keypair: %w", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	if leaf.Subject.CommonName != id {
		return nil, fmt.Errorf("certificate names %q, not member %q", leaf.Subject.CommonName, id)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("no valid PEM certificates in the CA bundle")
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

// loadMemberKeys reads one member's seed, certificate and key, and the shared CA
// and validator set, from KMS, and returns what the engine runs on.
func loadMemberKeys(ctx context.Context, kms *kmsClient, dir, id string, peers map[string]string, serverName string) (*tls.Config, *keeper.ValidatorKeyPair, []keeper.ValidatorIdentity, error) {
	mine, err := kms.secrets(ctx, dir+"/members/"+id, "seed", "tls.crt", "tls.key")
	if err != nil {
		return nil, nil, nil, err
	}
	shared, err := kms.secrets(ctx, dir+"/shared", "ca.crt", "validators")
	if err != nil {
		return nil, nil, nil, err
	}
	tlsCfg, err := loadPurePQTLS([]byte(mine["tls.crt"]), []byte(mine["tls.key"]), []byte(shared["ca.crt"]), serverName, id)
	if err != nil {
		return nil, nil, nil, err
	}
	kp, validators, err := clusterIdentity(id, []byte(mine["seed"]), []byte(shared["validators"]), peers)
	if err != nil {
		return nil, nil, nil, err
	}
	return tlsCfg, kp, validators, nil
}

// runUpgrade converts a copy of a v1.2.4 data directory exactly as the server
// does when it opens one, and prints the height and state hash the copy holds
// afterwards, to compare with what the live member reports. Run it on a copy
// only: it moves the old files aside.
func runUpgrade(args []string) {
	fs := flag.NewFlagSet("upgrade", flag.ExitOnError)
	dir := fs.String("data-dir", "", "copy of a v1.2.4 data directory")
	_ = fs.Parse(args)
	if *dir == "" {
		fmt.Fprintln(os.Stderr, "usage: quasar upgrade --data-dir <copy of a v1.2.4 data directory>")
		os.Exit(2)
	}
	height, sh, err := keeper.Upgrade(*dir, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		fmt.Fprintf(os.Stderr, "upgrade: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("height=%d state_hash=%x\n", height, sh)
}

// runCheck loads every member's keys from KMS as this pod and verifies them, so
// a missing grant, a wrong path or a key that belongs to another member shows
// before any member is stopped. It prints member names and results, no values.
func runCheck(args []string) {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	var (
		peersSpec     = fs.String("peers", envOr("QUASAR_PEERS", ""), "comma-separated id=host:port list of all Quasar validators")
		tlsServerName = fs.String("tls-server-name", envOr("QUASAR_TLS_SERVER_NAME", "hanzo-pq-zap.internal"), "TLS ServerName verified on peer ML-DSA-65 certificates")
		kmsURL        = fs.String("kms-url", envOr("QUASAR_KMS_URL", "https://api.hanzo.ai"), "Hanzo KMS base URL")
		kmsEnv        = fs.String("kms-env", envOr("QUASAR_KMS_ENV", "prod"), "KMS environment")
		kmsPath       = fs.String("kms-path", envOr("QUASAR_KMS_PATH", "/quasar"), "KMS folder")
	)
	_ = fs.Parse(args)
	peers := parsePeers(*peersSpec)
	if len(peers) == 0 {
		fmt.Fprintln(os.Stderr, "usage: quasar check --peers id=host:port,...")
		os.Exit(2)
	}
	ids := make([]string, 0, len(peers))
	for id := range peers {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	kms := newKMSClient(*kmsURL, *kmsEnv)
	failed := false
	for _, id := range ids {
		if _, _, _, err := loadMemberKeys(ctx, kms, *kmsPath, id, peers, *tlsServerName); err != nil {
			fmt.Printf("%s FAIL %v\n", id, err)
			failed = true
			continue
		}
		fmt.Printf("%s ok\n", id)
	}
	if failed {
		os.Exit(1)
	}
}

// requireLoopback refuses any admin address that is not on the loopback interface.
func requireLoopback(addr string) error {
	if addr == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("%q is not a loopback address", addr)
	}
	return nil
}

// clusterIdentity builds this member's validator keys from its seed and the
// published validator set, and refuses a seed that does not belong to the
// identity the cluster has on record for it.
func clusterIdentity(id string, seed, published []byte, peers map[string]string) (*keeper.ValidatorKeyPair, []keeper.ValidatorIdentity, error) {
	var set []keeper.ValidatorIdentity
	if err := json.Unmarshal(published, &set); err != nil {
		return nil, nil, fmt.Errorf("validators: %w", err)
	}
	byID := make(map[string]keeper.ValidatorIdentity, len(set))
	for _, v := range set {
		byID[v.NodeID] = v
	}
	var out []keeper.ValidatorIdentity
	for pid, addr := range peers {
		v, ok := byID[pid]
		if !ok {
			return nil, nil, fmt.Errorf("peer %q has no published validator identity", pid)
		}
		v.ZAPAddr = addr
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	own, ok := peers[id]
	if !ok {
		return nil, nil, fmt.Errorf("local node ID %q not found in --peers", id)
	}
	kp, err := keeper.DeriveValidatorKeyPair(seed, id, own)
	if err != nil {
		return nil, nil, err
	}
	want := byID[id]
	got := kp.Identity()
	if !bytes.Equal(got.BLSPubKey, want.BLSPubKey) || !bytes.Equal(got.MLDSAPubKey, want.MLDSAPubKey) {
		return nil, nil, fmt.Errorf("seed for %q does not match its published validator identity", id)
	}
	return kp, out, nil
}

// runIdentity prints the public validator identity for the seed on stdin.
func runIdentity(args []string) {
	fs := flag.NewFlagSet("identity", flag.ExitOnError)
	id := fs.String("id", "", "member ID")
	_ = fs.Parse(args)
	seed, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
	if err != nil || *id == "" {
		fmt.Fprintln(os.Stderr, "usage: quasar identity --id <member> < seed")
		os.Exit(2)
	}
	kp, err := keeper.DeriveValidatorKeyPair(bytes.TrimSpace(seed), *id, "")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	_ = json.NewEncoder(os.Stdout).Encode(kp.Identity())
}

// statusMux serves health and read-only status on the pod address. It has no
// route that changes state.
func statusMux(srv *keeper.Server) *http.ServeMux {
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
			"lag":            st.Lag,
			"ready":          st.Ready,
			"halted":         st.Halted,
			"empty":          st.Empty,
			"legacy_peers":   st.LegacyPeers,
			"pure_pq":        st.PurePQ,
			"crypto":         st.Crypto,
			"znode_count":    znodes,
			"ephemerals":     ephs,
			"data_bytes":     approxBytes,
			"state_hash":     st.StateHash,
		}
		w.Header().Set("Content-Type", "application/json")
		if !st.Ready {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_ = json.NewEncoder(w).Encode(payload)
	}
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		if srv.Engine().Status().Halted {
			http.Error(w, "halted", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", statusHandler)
	mux.HandleFunc("/admin/status", statusHandler)
	return mux
}

// adminMux serves the writes that bypass the client protocol. It is only ever
// bound to the loopback listener, so a request has to come from inside the pod.
func adminMux(srv *keeper.Server) *http.ServeMux {
	mux := http.NewServeMux()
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
		var batch keeper.ImportBatch
		if err := json.NewDecoder(body).Decode(&batch); err != nil {
			http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		resp, err := srv.Engine().Submit(ctx, keeper.Mutation{
			Kind:        keeper.MutImportBatch,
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
	return mux
}

// pkiBundle is a keeper-only certificate authority and one certificate per
// member, each member's common name its ID. Nothing else holds a certificate
// from this authority, so the CA alone says "member of this keeper".
type pkiBundle struct {
	CA      string                       `json:"ca.crt"`
	Members map[string]map[string]string `json:"members"`
}

func mintPKI(ids []string) (*pkiBundle, error) {
	pki, err := keeper.GeneratePurePQClusterPKI(ids, "")
	if err != nil {
		return nil, err
	}
	b := &pkiBundle{
		CA:      string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.CACert.Raw})),
		Members: make(map[string]map[string]string, len(ids)),
	}
	for _, id := range ids {
		c := pki.Certs[id]
		key, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
		if err != nil {
			return nil, err
		}
		var chain []byte
		for _, der := range c.Certificate {
			chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		}
		b.Members[id] = map[string]string{
			"tls.crt": string(chain),
			"tls.key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})),
		}
	}
	return b, nil
}

// runPKI prints a new keeper CA and member certificates as JSON on stdout. The
// output goes straight to KMS; this command writes no file.
func runPKI(args []string) {
	fs := flag.NewFlagSet("pki", flag.ExitOnError)
	ids := fs.String("ids", "", "comma-separated member IDs")
	_ = fs.Parse(args)
	list := strings.Split(*ids, ",")
	if *ids == "" {
		fmt.Fprintln(os.Stderr, "usage: quasar pki --ids quasar-0,quasar-1,quasar-2")
		os.Exit(2)
	}
	b, err := mintPKI(list)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	_ = json.NewEncoder(os.Stdout).Encode(b)
}

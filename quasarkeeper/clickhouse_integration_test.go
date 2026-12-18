// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasarkeeper

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func findDatastoreBinary() string {
	for _, cand := range []string{"datastore", "hanzo-datastore", "clickhouse"} {
		if p, err := exec.LookPath(cand); err == nil {
			return p
		}
	}
	return ""
}

func splitHostPort(t *testing.T, addr string) (string, string) {
	t.Helper()
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("splitHostPort %q: %v", addr, err)
	}
	return h, p
}

func chHTTPQuery(t *testing.T, httpAddr, query string) (string, error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://"+httpAddr+"/", bytes.NewBufferString(query))
	if err != nil {
		return "", err
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return string(body), fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return strings.TrimSpace(string(body)), nil
}

func startClickHouseReplica(t *testing.T, bin, replicaName string, keeperAddrs []string) (httpAddr string, proc *exec.Cmd, logPath string) {
	t.Helper()
	dir := t.TempDir()
	httpPort := strings.Split(reserveLoopbackPort(t), ":")[1]
	tcpPort := strings.Split(reserveLoopbackPort(t), ":")[1]
	interPort := strings.Split(reserveLoopbackPort(t), ":")[1]

	var zkNodes strings.Builder
	for _, ka := range keeperAddrs {
		h, p := splitHostPort(t, ka)
		fmt.Fprintf(&zkNodes, "        <node><host>%s</host><port>%s</port></node>\n", h, p)
	}

	usersXML := `<clickhouse>
    <profiles><default/></profiles>
    <quotas><default/></quotas>
    <users>
        <default>
            <password></password>
            <networks><ip>::/0</ip></networks>
            <profile>default</profile>
            <quota>default</quota>
            <access_management>1</access_management>
        </default>
    </users>
</clickhouse>
`
	usersPath := filepath.Join(dir, "users.xml")
	if err := os.WriteFile(usersPath, []byte(usersXML), 0o600); err != nil {
		t.Fatalf("write users.xml: %v", err)
	}

	logPath = filepath.Join(dir, "server.log")
	errLogPath := filepath.Join(dir, "server.err.log")
	// Notice: NO <keeper_server> section whatsoever — ClickHouse embedded NuRaft is 100% DISABLED!
	configXML := fmt.Sprintf(`<clickhouse>
    <logger>
        <level>information</level>
        <log>%s</log>
        <errorlog>%s</errorlog>
    </logger>
    <listen_host>127.0.0.1</listen_host>
    <http_port>%s</http_port>
    <tcp_port>%s</tcp_port>
    <interserver_http_host>127.0.0.1</interserver_http_host>
    <interserver_http_port>%s</interserver_http_port>
    <path>%s/</path>
    <tmp_path>%s/</tmp_path>
    <user_files_path>%s/</user_files_path>
    <format_schema_path>%s/</format_schema_path>
    <users_config>%s</users_config>
    <default_profile>default</default_profile>
    <default_database>default</default_database>
    <mlock_executable>false</mlock_executable>
    <macros>
        <cluster>hanzo</cluster>
        <shard>01</shard>
        <replica>%s</replica>
    </macros>
    <zookeeper>
%s        <session_timeout_ms>3000</session_timeout_ms>
        <operation_timeout_ms>10000</operation_timeout_ms>
    </zookeeper>
</clickhouse>
`,
		logPath, errLogPath, httpPort, tcpPort, interPort,
		filepath.Join(dir, "data"),
		filepath.Join(dir, "tmp"),
		filepath.Join(dir, "user_files"),
		filepath.Join(dir, "format_schemas"),
		usersPath,
		replicaName,
		zkNodes.String(),
	)
	cfgPath := filepath.Join(dir, "config.xml")
	if err := os.WriteFile(cfgPath, []byte(configXML), 0o600); err != nil {
		t.Fatalf("write config.xml: %v", err)
	}

	cmd := exec.Command(bin, "server", "--config-file="+cfgPath)
	cmd.Env = append(os.Environ(), "CLICKHOUSE_WATCHDOG_ENABLE=0", "DATASTORE_WATCHDOG_ENABLE=0")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s replica %s: %v", bin, replicaName, err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})

	httpAddr = "127.0.0.1:" + httpPort
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + httpAddr + "/ping")
		if err == nil {
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return httpAddr, cmd, errLogPath
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	errLog, _ := os.ReadFile(errLogPath)
	t.Fatalf("replica %s failed to become ready on %s; err.log:\n%s", replicaName, httpAddr, string(errLog))
	return "", nil, errLogPath
}

// TestClickHouseReplicatedMergeTreeOnThreeNodeQuasarKeeper proves a real
// 2-replica ClickHouse / Hanzo Datastore ReplicatedMergeTree cluster replicates
// data end-to-end across a 3-node Native Go Quasar Keeper (BLS-12-381 +
// ML-DSA-65 over Pure-PQ mTLS ZAP) with embedded NuRaft completely disabled.
func TestClickHouseReplicatedMergeTreeOnThreeNodeQuasarKeeper(t *testing.T) {
	bin := findDatastoreBinary()
	if bin == "" {
		t.Skip("no local clickhouse/datastore binary in PATH; skipping live ReplicatedMergeTree E2E test")
	}

	servers, _, _, _ := startThreeNodePurePQCluster(t, true)
	keeperAddrs := []string{servers[0].Addr(), servers[1].Addr(), servers[2].Addr()}

	// Start 2 real Datastore/ClickHouse replicas with ZERO embedded NuRaft keeper_server!
	r1HTTP, _, r1Log := startClickHouseReplica(t, bin, "replica-1", keeperAddrs)
	r2HTTP, _, r2Log := startClickHouseReplica(t, bin, "replica-2", keeperAddrs)

	ver, err := chHTTPQuery(t, r1HTTP, "SELECT version()")
	if err != nil {
		t.Fatalf("replica-1 SELECT version() failed: %v", err)
	}
	t.Logf("Running real 2-replica ReplicatedMergeTree E2E against %s (version=%s) on 3-node Quasar Keeper (ZERO NuRaft)", bin, ver)

	// Confirm system.zookeeper works on both replicas.
	if out, err := chHTTPQuery(t, r1HTTP, "SELECT name FROM system.zookeeper WHERE path='/' ORDER BY name"); err != nil {
		errLog, _ := os.ReadFile(r1Log)
		t.Fatalf("system.zookeeper failed on replica-1: %v\nerr.log:\n%s", err, string(errLog))
	} else {
		t.Logf("replica-1 system.zookeeper '/': %s", strings.ReplaceAll(out, "\n", ", "))
	}

	// Create ReplicatedMergeTree table on BOTH replicas backed by Quasar Keeper.
	createDDL := `CREATE TABLE default.quasar_events (
		id UInt64,
		val Int64,
		msg String
	) ENGINE = ReplicatedMergeTree('/datastore/tables/01/default/quasar_events', '{replica}')
	ORDER BY id`

	if _, err := chHTTPQuery(t, r1HTTP, createDDL); err != nil {
		errLog, _ := os.ReadFile(r1Log)
		t.Fatalf("CREATE ReplicatedMergeTree on replica-1 failed: %v\nerr.log:\n%s", err, string(errLog))
	}
	if _, err := chHTTPQuery(t, r2HTTP, createDDL); err != nil {
		errLog, _ := os.ReadFile(r2Log)
		t.Fatalf("CREATE ReplicatedMergeTree on replica-2 failed: %v\nerr.log:\n%s", err, string(errLog))
	}

	// Insert multiple batches on replica-1 and one batch on replica-2 (bi-directional replication!).
	if _, err := chHTTPQuery(t, r1HTTP, "INSERT INTO default.quasar_events VALUES (1, 100, 'alpha'), (2, 250, 'beta'), (3, 650, 'gamma')"); err != nil {
		t.Fatalf("INSERT batch 1 on replica-1 failed: %v", err)
	}
	if _, err := chHTTPQuery(t, r1HTTP, "INSERT INTO default.quasar_events VALUES (4, 1000, 'delta'), (5, 2000, 'epsilon')"); err != nil {
		t.Fatalf("INSERT batch 2 on replica-1 failed: %v", err)
	}
	if _, err := chHTTPQuery(t, r2HTTP, "INSERT INTO default.quasar_events VALUES (6, 3000, 'zeta')"); err != nil {
		t.Fatalf("INSERT batch 3 on replica-2 failed: %v", err)
	}

	// Wait for replication via Quasar Keeper watches & log entries to converge on BOTH replicas.
	want := "6\t7000\talpha,beta,delta,epsilon,gamma,zeta"
	checkSQL := "SELECT count(), sum(val), arrayStringConcat(arraySort(groupArray(msg)), ',') FROM default.quasar_events"
	deadline := time.Now().Add(20 * time.Second)
	var got1, got2 string
	for time.Now().Before(deadline) {
		got1, _ = chHTTPQuery(t, r1HTTP, checkSQL)
		got2, _ = chHTTPQuery(t, r2HTTP, checkSQL)
		if got1 == want && got2 == want {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if got1 != want || got2 != want {
		l1, _ := os.ReadFile(r1Log)
		l2, _ := os.ReadFile(r2Log)
		t.Fatalf("replication mismatch:\n  want: %q\n  r1:   %q\n  r2:   %q\nr1 err.log:\n%s\nr2 err.log:\n%s",
			want, got1, got2, string(l1), string(l2))
	}

	// Verify system.zookeeper exposes the full ReplicatedMergeTree metadata tree.
	zkTree, err := chHTTPQuery(t, r1HTTP, "SELECT name FROM system.zookeeper WHERE path='/datastore/tables/01/default/quasar_events' ORDER BY name")
	if err != nil {
		t.Fatalf("system.zookeeper table path query failed: %v", err)
	}
	for _, must := range []string{"blocks", "log", "metadata", "replicas"} {
		if !strings.Contains(zkTree, must) {
			t.Fatalf("system.zookeeper table tree missing %q:\n%s", must, zkTree)
		}
	}

	// Verify 4LW mntr on all 3 Quasar Keeper nodes shows active znodes & Pure-PQ Quasar crypto.
	for i, srv := range servers {
		mntr := sendFourLetterWord(t, srv.Addr(), "mntr")
		if !strings.Contains(mntr, "zk_quasar_pure_pq\ttrue") {
			t.Fatalf("quasar keeper %d missing pure_pq flag:\n%s", i, mntr)
		}
		if i == 0 {
			t.Logf("Quasar Keeper node 0 mntr:\n%s", mntr)
		}
	}

	// Prove Quasar Keeper failover WHILE ClickHouse is live: kill the active Keeper leader,
	// insert a new row on replica-1, and verify it replicates to replica-2 on the surviving 2/3 Quasar quorum!
	leaderIdx := -1
	for i, srv := range servers {
		if srv.Engine().Status().IsLeader {
			leaderIdx = i
			break
		}
	}
	if leaderIdx >= 0 {
		t.Logf("Killing active Quasar Keeper leader qk-%d mid-replication...", leaderIdx)
		_ = servers[leaderIdx].Close()
		servers[leaderIdx] = nil

		// Wait for surviving 2/3 Quasar quorum to elect a new proposer.
		electCtx, electCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer electCancel()
		for i, srv := range servers {
			if srv != nil {
				if _, err := srv.Engine().WaitForLeader(electCtx); err != nil {
					t.Fatalf("surviving keeper %d failed to elect new leader: %v", i, err)
				}
			}
		}

		// Insert row 7 on replica-1 (retry briefly if replica-1 reconnects its ZK session).
		var insErr error
		insDeadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(insDeadline) {
			_, insErr = chHTTPQuery(t, r1HTTP, "INSERT INTO default.quasar_events VALUES (7, 500, 'eta-post-failover')")
			if insErr == nil {
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
		if insErr != nil {
			t.Fatalf("post-failover INSERT failed: %v", insErr)
		}

		wantAfter := "7\t7500\talpha,beta,delta,epsilon,eta-post-failover,gamma,zeta"
		convDeadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(convDeadline) {
			got1, _ = chHTTPQuery(t, r1HTTP, checkSQL)
			got2, _ = chHTTPQuery(t, r2HTTP, checkSQL)
			if got1 == wantAfter && got2 == wantAfter {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
		if got1 != wantAfter || got2 != wantAfter {
			t.Fatalf("post-failover replication mismatch: want=%q r1=%q r2=%q", wantAfter, got1, got2)
		}
		t.Logf("POST-FAILOVER 2-replica ReplicatedMergeTree convergence verified byte-for-byte: %s", got2)
	}
}

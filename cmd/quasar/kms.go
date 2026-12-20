// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"hanzo.ai/iam/pkg/workload"
)

// kmsClient reads secrets from Hanzo KMS as the pod's IAM workload identity: the
// kubelet-projected token is exchanged at IAM for an access token (RFC 7523),
// and each value is read under the org that identity belongs to. Key material
// never rests in a Kubernetes Secret.
type kmsClient struct {
	url string
	env string
	hc  *http.Client
}

func newKMSClient(url, env string) *kmsClient {
	return &kmsClient{url: strings.TrimRight(url, "/"), env: env, hc: &http.Client{Timeout: 15 * time.Second}}
}

// secret returns the value stored as name in folder dir.
func (k *kmsClient) secret(ctx context.Context, token, dir, name string) (string, error) {
	parts := strings.Split(strings.Trim(dir, "/")+"/"+name, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		k.url+"/v1/kms/secrets/"+strings.Join(parts, "/")+"?env="+url.QueryEscape(k.env), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := k.hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("kms: read %s/%s: unreachable", dir, name)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("kms: read %s/%s: status %d", dir, name, resp.StatusCode)
	}
	var out struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil || out.Value == "" {
		return "", fmt.Errorf("kms: %s/%s is empty", dir, name)
	}
	return out.Value, nil
}

// secrets reads every name in dir, retrying while IAM, KMS or the network is
// unavailable at start. Each attempt exchanges the projected token afresh.
func (k *kmsClient) secrets(ctx context.Context, dir string, names ...string) (map[string]string, error) {
	var lastErr error
	for attempt := 0; attempt < 6; attempt++ {
		var tok *workload.Token
		if tok, lastErr = workload.Pod(ctx); lastErr == nil {
			out := make(map[string]string, len(names))
			for _, n := range names {
				v, err := k.secret(ctx, tok.AccessToken, dir, n)
				if err != nil {
					lastErr = err
					break
				}
				out[n] = v
			}
			if lastErr == nil {
				return out, nil
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(attempt+1) * time.Second):
		}
	}
	return nil, lastErr
}

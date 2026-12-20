// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// kmsClient reads secrets from Hanzo KMS as the pod's machine identity: it
// exchanges the pod's IAM-issued workload token for a short-lived KMS access
// token, then reads each value by path. Key material never rests in a
// Kubernetes Secret.
type kmsClient struct {
	url      string
	identity string
	jwtFile  string
	project  string
	env      string
	hc       *http.Client
	token    string
}

func newKMSClient(url, identity, jwtFile, project, env string) *kmsClient {
	return &kmsClient{
		url:      strings.TrimRight(url, "/"),
		identity: identity,
		jwtFile:  jwtFile,
		project:  project,
		env:      env,
		hc:       &http.Client{Timeout: 15 * time.Second},
	}
}

func (k *kmsClient) login(ctx context.Context) error {
	jwt, err := os.ReadFile(k.jwtFile)
	if err != nil {
		return fmt.Errorf("kms: read workload token: %w", err)
	}
	body, _ := json.Marshal(map[string]string{"identityId": k.identity, "jwt": strings.TrimSpace(string(jwt))})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, k.url+"/v1/auth/kubernetes-auth/login", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	var out struct {
		AccessToken string `json:"accessToken"`
	}
	if err := k.do(req, &out); err != nil {
		return fmt.Errorf("kms: login: %w", err)
	}
	if out.AccessToken == "" {
		return errors.New("kms: login returned no access token")
	}
	k.token = out.AccessToken
	return nil
}

// secret returns the value stored under name in folder dir.
func (k *kmsClient) secret(ctx context.Context, dir, name string) (string, error) {
	if k.token == "" {
		if err := k.login(ctx); err != nil {
			return "", err
		}
	}
	q := url.Values{"workspaceSlug": {k.project}, "environment": {k.env}, "secretPath": {dir}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.url+"/v3/secrets/raw/"+url.PathEscape(name)+"?"+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+k.token)
	var out struct {
		Secret struct {
			Value string `json:"secretValue"`
		} `json:"secret"`
	}
	if err := k.do(req, &out); err != nil {
		k.token = "" // an expired token is replaced by the next call
		return "", fmt.Errorf("kms: read %s/%s: %w", dir, name, err)
	}
	if out.Secret.Value == "" {
		return "", fmt.Errorf("kms: %s/%s is empty", dir, name)
	}
	return out.Secret.Value, nil
}

// secrets reads every name in dir, retrying while KMS or the network is
// unavailable at start.
func (k *kmsClient) secrets(ctx context.Context, dir string, names ...string) (map[string]string, error) {
	var lastErr error
	for attempt := 0; attempt < 6; attempt++ {
		out := make(map[string]string, len(names))
		lastErr = nil
		for _, n := range names {
			v, err := k.secret(ctx, dir, n)
			if err != nil {
				lastErr = err
				break
			}
			out[n] = v
		}
		if lastErr == nil {
			return out, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(attempt+1) * time.Second):
		}
	}
	return nil, lastErr
}

func (k *kmsClient) do(req *http.Request, out any) error {
	resp, err := k.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return json.Unmarshal(raw, out)
}

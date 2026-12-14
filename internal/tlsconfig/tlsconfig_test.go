// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Last State contributors

package tlsconfig

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestClientConfigPosture(t *testing.T) {
	cfg := ClientConfig("relay.example.test", false)
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion = %#x, want TLS 1.2", cfg.MinVersion)
	}
	if cfg.InsecureSkipVerify {
		t.Fatal("certificate verification must be on by default")
	}
	if len(cfg.CurvePreferences) == 0 || cfg.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatalf("hybrid group must be preferred, got %v", cfg.CurvePreferences)
	}
	if cfg.ServerName != "relay.example.test" {
		t.Fatalf("ServerName = %q", cfg.ServerName)
	}
}

func TestClientConfigLabInsecureOnlyWhenAsked(t *testing.T) {
	if !ClientConfig("", true).InsecureSkipVerify {
		t.Fatal("explicit lab flag must be honored")
	}
}

func TestHandshakeVerifiesCertificate(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	verify := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: ClientConfig("127.0.0.1", false)},
	}
	if _, err := verify.Get(server.URL); err == nil {
		t.Fatal("self-signed test certificate must be rejected with verification on")
	}

	lab := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: ClientConfig("127.0.0.1", true)},
	}
	resp, err := lab.Get(server.URL)
	if err != nil {
		t.Fatalf("lab client handshake: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if resp.TLS == nil || resp.TLS.Version < tls.VersionTLS12 {
		t.Fatal("expected a TLS 1.2+ connection")
	}
}

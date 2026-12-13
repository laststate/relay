// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Last State contributors

package lep_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/laststate/relay/internal/lep"
)

func v3VectorKeys(t *testing.T) *lep.V3Keys {
	t.Helper()
	repeat := func(b byte, n int) []byte {
		out := make([]byte, n)
		for i := range out {
			out[i] = b
		}
		return out
	}
	keys, err := lep.V3KeysFromSeeds(
		repeat(0x11, lep.V3X25519PrivateSize),
		repeat(0x22, lep.V3KEMSeedSize),
		repeat(0x33, ed25519.SeedSize),
		repeat(0x44, 32),
	)
	if err != nil {
		t.Fatal(err)
	}
	keys.KeyID = 7
	return keys
}

func TestV3GoldenVectorFromProtocol(t *testing.T) {
	root := protocolVectorsRoot()
	if root == "" {
		t.Fatal("protocol test-vectors not found")
	}
	raw, err := os.ReadFile(filepath.Join(root, "crypto", "hybrid-v3.hex"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' {
			return r
		}
		return -1
	}, string(raw))
	sealed, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := lep.OpenWithPolicy(sealed, nil, v3VectorKeys(t), lep.StrictV3)
	if err != nil {
		t.Fatalf("Relay could not open the v3 golden vector: %v", err)
	}
	env, err := lep.Validate(opened)
	if err != nil {
		t.Fatal(err)
	}
	if env.Version != lep.Version3 {
		t.Fatalf("got version %d", env.Version)
	}
}

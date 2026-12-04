// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Last State contributors

package lep

import "testing"

// FuzzValidate ensures LEP envelope validation never panics on arbitrary
// wire bytes (bad magic, bad CRC, truncated header, oversized lengths, ...).
func FuzzValidate(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("LSTP"))
	f.Add([]byte("LSTP\x00\x00\x00\x00\x00\x00\x00\x00"))
	f.Add([]byte("not-a-lep-envelope"))
	f.Add([]byte{0x4c, 0x53, 0x54, 0x50, 0x01, 0x00, 0xff, 0xff})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Validate(data) // must not panic; errors are acceptable
	})
}

// FuzzTLVs ensures TLV extraction never panics on arbitrary wire bytes.
func FuzzTLVs(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("LSTP\x00\x00\x00\x00\x00\x00\x00\x00"))
	f.Add([]byte("LSTP\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"))

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = TLVs(data) // must not panic; errors are acceptable
	})
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Last State contributors

package framing

import (
	"bytes"
	"testing"
)

// FuzzCOBSDecode ensures Decode never panics on arbitrary input.
func FuzzCOBSDecode(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x01})
	f.Add([]byte{0x01, 0x00})
	f.Add([]byte{0xff})
	f.Add([]byte("hello\x00world"))
	f.Add([]byte{0x02, 0xaa, 0xbb, 0xff})

	f.Fuzz(func(t *testing.T, encoded []byte) {
		_, _ = Decode(encoded) // must not panic; errors are acceptable
	})
}

// FuzzCOBSRoundtrip verifies Encode/Decode round-trips arbitrary byte strings.
func FuzzCOBSRoundtrip(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x00})
	f.Add([]byte{0x00, 0x00, 0x00})
	f.Add(bytes.Repeat([]byte{0xff}, 300))
	f.Add([]byte("the quick brown fox\x00jumps"))
	f.Add([]byte{0x01, 0x02, 0x03, 0x00, 0x04, 0x05})

	f.Fuzz(func(t *testing.T, data []byte) {
		encoded := Encode(data)
		// Encode appends a 0x00 frame delimiter; strip it before Decode.
		body := encoded[:len(encoded)-1]
		decoded, err := Decode(body)
		if err != nil {
			t.Fatalf("Decode(Encode(%v)) error: %v", data, err)
		}
		if !bytes.Equal(decoded, data) {
			t.Fatalf("roundtrip mismatch: got %v want %v", decoded, data)
		}
	})
}

// FuzzCOBSPush ensures streaming Push never panics on arbitrary chunking.
func FuzzCOBSPush(f *testing.F) {
	f.Add([]byte{0x01, 0x00})
	f.Add([]byte{0x00})
	f.Add([]byte("LS\x01\x00"))
	f.Add([]byte{0x02, 0xaa, 0x00, 0x01, 0x00})

	f.Fuzz(func(t *testing.T, data []byte) {
		framer := NewCOBS(1 << 20)
		_, _ = framer.Push(data) // must not panic; errors are acceptable
		framer.Reset()
		_ = framer.Buffered()
	})
}

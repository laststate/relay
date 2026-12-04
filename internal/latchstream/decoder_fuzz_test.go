// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Last State contributors

package latchstream

import "testing"

// FuzzDecoderPush ensures the Latch stream decoder never panics on arbitrary
// byte streams, including truncated headers, bad magic, bad CRC and
// resynchronization cases.
func FuzzDecoderPush(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("LS"))
	f.Add([]byte("LS\x01\x00"))
	f.Add([]byte("LS\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"))
	f.Add([]byte("garbageLS\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"))
	f.Add([]byte{0x4c, 0x53, 0x01, 0x00, 0xff, 0xff, 0xff, 0xff})

	f.Fuzz(func(t *testing.T, data []byte) {
		decoder := NewDecoder(MaxFrame)
		// Feed in a single chunk.
		_, _ = decoder.Push(data) // must not panic; errors are acceptable
		_ = decoder.Buffered()

		// Feed byte-by-byte to exercise streaming resynchronization.
		stream := NewDecoder(MaxFrame)
		for i := 0; i < len(data); i++ {
			_, _ = stream.Push(data[i : i+1])
		}
		stream.Reset()
	})
}

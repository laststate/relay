// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Last State contributors

// Package tlsconfig centralizes the TLS posture for Relay clients: TLS 1.2
// minimum and the X25519MLKEM768 hybrid post-quantum group preferred for
// TLS 1.3 key agreement. The default Go preferences already include the
// hybrid group; setting them explicitly keeps the posture stable if a
// caller later sets CurvePreferences for another reason.
package tlsconfig

import "crypto/tls"

// CurvePreferences lists the hybrid PQ group first, then classical groups.
var CurvePreferences = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.X25519,
	tls.CurveP256,
}

// ClientConfig returns a client configuration with certificate verification
// enabled. insecure must only be true for explicit lab setups; production
// callers pass false.
func ClientConfig(serverName string, insecure bool) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		CurvePreferences:   CurvePreferences,
		ServerName:         serverName,
		InsecureSkipVerify: insecure, //nolint:gosec // caller-gated lab setting
	}
}

// Copyright 2025-2026 real-cis GmbH
// SPDX-License-Identifier: MIT

package crypto

import "crypto/tls"

// Hybrid post-quantum key exchanges, with no classical fallback.
var PQGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024}

// Prefer hybrid PQ key exchange, with X25519 as fallback for clients without ML-KEM.
var PublicGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519}

// Enforces TLS 1.3 and restricts key exchange to the given groups.
func HardenTLS(cfg *tls.Config, groups []tls.CurveID) *tls.Config {
	cfg.MinVersion = tls.VersionTLS13
	cfg.CurvePreferences = groups
	cfg.CipherSuites = nil
	return cfg
}

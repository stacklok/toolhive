// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

// DisableCapabilityCache makes New serve every request from a fresh backend
// sweep, so a test that changes credentials sees the change in the next view.
func DisableCapabilityCache(cfg *Config) { cfg.capabilityCacheTTL = -1 }

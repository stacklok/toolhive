// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package oauthproto

import "github.com/stacklok/toolhive/pkg/networking/loopback"

// IsLoopbackHost calls loopback.IsHost.
func IsLoopbackHost(host string) bool {
	return loopback.IsHost(host)
}

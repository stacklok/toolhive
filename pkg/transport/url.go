// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package transport provides utilities for MCP transport operations
package transport

import "github.com/stacklok/toolhive/pkg/transport/types"

// GenerateMCPServerURL calls types.GenerateMCPServerURL.
func GenerateMCPServerURL(transportType string, proxyMode string, host string, port int, containerName, remoteURL string) string {
	return types.GenerateMCPServerURL(transportType, proxyMode, host, port, containerName, remoteURL)
}

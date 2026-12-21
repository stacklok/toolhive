// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package vmcp

import "context"

// StatusReporter provides a platform-agnostic interface for vMCP runtime to report status.
//
// Implementations:
//   - status.K8sReporter: Updates VirtualMCPServer.Status in Kubernetes cluster (requires RBAC)
//   - status.LoggingReporter: Logs status at debug level for CLI mode (no persistent status)
//
// The reporter is designed to be called by vMCP runtime during:
//   - Backend discovery (report discovered backends)
//   - Health checks (update backend health status)
//   - Lifecycle events (server starting, ready, degraded, failed)
type StatusReporter interface {
	// ReportStatus updates the complete status atomically.
	// This is the primary method for status reporting.
	ReportStatus(ctx context.Context, status *Status) error

	// Start initializes the reporter.
	//
	// Returns:
	//   - shutdown: Function to stop the reporter and cleanup resources.
	//               Call this when shutting down (e.g., in server.Stop()).
	//               Blocks until all pending status updates are flushed.
	//               Safe to call multiple times (idempotent).
	//   - err:      Non-nil if initialization fails.
	//               When err != nil, shutdown will be nil.
	Start(ctx context.Context) (shutdown func(context.Context) error, err error)
}

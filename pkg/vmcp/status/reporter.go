// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package status provides platform-agnostic status reporting for vMCP servers.
//
// The StatusReporter abstraction enables vMCP runtime to report operational status
// back to the control plane (Kubernetes operator or CLI state manager). This allows
// the runtime to autonomously update backend discovery results, health status, and
// operational state without relying on the controller to infer it through polling.
//
// This abstraction supports removing operator discovery in dynamic mode by allowing
// vMCP runtime to discover backends and report the results back.
package status

import vmcptypes "github.com/stacklok/toolhive/pkg/vmcp"

// Reporter is an alias of vmcp.StatusReporter.
type Reporter = vmcptypes.StatusReporter

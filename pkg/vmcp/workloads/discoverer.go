// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package workloads provides the Kubernetes implementation of discovery.Discoverer.
package workloads

import "github.com/stacklok/toolhive/pkg/vmcp/discovery"

// WorkloadType is an alias of discovery.WorkloadType.
type WorkloadType = discovery.WorkloadType

// Workload types, aliased from discovery.
const (
	WorkloadTypeMCPServer      = discovery.WorkloadTypeMCPServer
	WorkloadTypeMCPRemoteProxy = discovery.WorkloadTypeMCPRemoteProxy
	WorkloadTypeMCPServerEntry = discovery.WorkloadTypeMCPServerEntry
)

// TypedWorkload is an alias of discovery.TypedWorkload.
type TypedWorkload = discovery.TypedWorkload

// Discoverer is an alias of discovery.Discoverer.
//
//go:generate mockgen -destination=mocks/mock_discoverer.go -package=mocks github.com/stacklok/toolhive/pkg/vmcp/workloads Discoverer
type Discoverer = discovery.Discoverer

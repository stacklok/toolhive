// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package environment registers the discovery.Discoverer that matches the
// runtime environment: Kubernetes workloads or the local workload manager.
package environment

import (
	"context"
	"fmt"

	rt "github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/vmcp/discovery"
	vmcpworkloads "github.com/stacklok/toolhive/pkg/vmcp/workloads"
	"github.com/stacklok/toolhive/pkg/workloads"
)

func init() {
	discovery.RegisterRuntimeDiscovererFactory(newDiscoverer)
}

func newDiscoverer(ctx context.Context) (discovery.Discoverer, error) {
	if rt.IsKubernetesRuntime() {
		k8sDiscoverer, err := vmcpworkloads.NewK8SDiscoverer() // Uses detected namespace for CLI usage
		if err != nil {
			return nil, fmt.Errorf("failed to create Kubernetes workload discoverer: %w", err)
		}
		return k8sDiscoverer, nil
	}
	manager, err := workloads.NewManager(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to create workload manager: %w", err)
	}
	// Wrap CLI manager with adapter to implement Discoverer interface
	return workloads.NewDiscovererAdapter(manager), nil
}

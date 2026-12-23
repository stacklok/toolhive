// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package images handles container image management operations.
package images

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/stacklok/toolhive/pkg/container/docker/sdk"
	"github.com/stacklok/toolhive/pkg/container/runtime"
)

// ImageManager defines the interface for managing container images.
// It has been extracted from the runtime interface as part of
// ongoing refactoring. It may be merged into a more general container
// management interface in future.
type ImageManager interface {
	// ImageExists checks if an image exists locally
	ImageExists(ctx context.Context, image string) (bool, error)

	// PullImage pulls an image from a registry
	PullImage(ctx context.Context, image string) error

	// BuildImage builds a Docker image from a Dockerfile in the specified context directory
	BuildImage(ctx context.Context, contextDir, imageName string) error
}

// NewImageManager creates an instance of ImageManager appropriate
// for the current environment, aligned with TOOLHIVE_RUNTIME and
// priority-ordered runtime auto-detection.
func NewImageManager(ctx context.Context) ImageManager {
	runtimeName := strings.TrimSpace(os.Getenv("TOOLHIVE_RUNTIME"))
	return NewImageManagerFromRegistry(ctx, DefaultManagerRegistry, runtimeName)
}

// NewImageManagerFromRegistry resolves an ImageManager from the supplied registry.
// When runtimeName is non-empty, only that runtime is considered (preventing
// split-brain between runtimes when multiple are installed); if it is not
// registered, unavailable, or fails to initialize, every operation on the
// returned manager returns that error instead of silently succeeding.
// When runtimeName is empty on a populated registry outside Kubernetes, registered
// managers are tried in priority order and, if none are available or initialize,
// every operation returns an error (rather than silently succeeding as a no-op).
// Kubernetes intentionally uses NoopImageManager because cluster workloads rely
// on kubelet image pulls. When the registry has no entries (for example in
// isolated tests that do not import pkg/container/builtin), it falls back to
// direct Kubernetes / Docker detection while still enforcing explicit
// runtimeName errors.
func NewImageManagerFromRegistry(ctx context.Context, reg *ManagerRegistry, runtimeName string) ImageManager {
	if reg != nil {
		registered := reg.ByPriority()
		if len(registered) > 0 {
			return resolveFromRegistry(ctx, reg, registered, runtimeName)
		}
	}

	// Fallback when no runtime packages have registered (e.g. isolated package tests).
	if runtimeName == string(runtime.TypeKubernetes) || (runtimeName == "" && runtime.IsKubernetesRuntime()) {
		slog.Debug("running in Kubernetes environment, using no-op image manager")
		return &NoopImageManager{}
	}
	if runtimeName != "" && runtimeName != string(runtime.TypeDocker) {
		err := fmt.Errorf("requested container runtime %q is not registered", runtimeName)
		//nolint:gosec // G706: runtime name from TOOLHIVE_RUNTIME env var
		slog.Warn("requested image manager runtime not registered", "runtime", runtimeName)
		return &errorImageManager{err: err}
	}

	dockerClient, _, _, err := sdk.NewDockerClient(ctx)
	if err != nil {
		if runtimeName != "" {
			resolveErr := fmt.Errorf("requested container runtime %q is not available: %w", runtimeName, err)
			//nolint:gosec // G706: runtime name from TOOLHIVE_RUNTIME env var
			slog.Warn("requested image manager runtime not available", "runtime", runtimeName, "error", err)
			return &errorImageManager{err: resolveErr}
		}
		slog.Debug("no docker runtime found, using no-op image manager")
		return &NoopImageManager{}
	}

	return NewRegistryImageManager(dockerClient)
}

func resolveFromRegistry(
	ctx context.Context,
	reg *ManagerRegistry,
	ordered []*ManagerInfo,
	runtimeName string,
) ImageManager {
	if runtimeName != "" {
		info := reg.Get(runtimeName)
		if info == nil {
			err := fmt.Errorf("requested container runtime %q is not registered", runtimeName)
			//nolint:gosec // G706: runtime name from TOOLHIVE_RUNTIME env var
			slog.Warn("requested image manager runtime not registered", "runtime", runtimeName)
			return &errorImageManager{err: err}
		}
		if info.AutoDetector != nil && !info.AutoDetector() {
			err := fmt.Errorf("requested container runtime %q is not available on this system", runtimeName)
			//nolint:gosec // G706: runtime name from TOOLHIVE_RUNTIME env var
			slog.Warn("requested image manager runtime not available", "runtime", runtimeName)
			return &errorImageManager{err: err}
		}
		mgr, err := info.Initializer(ctx)
		if err != nil {
			initErr := fmt.Errorf("failed to initialize image manager for runtime %q: %w", runtimeName, err)
			//nolint:gosec // G706: runtime name from TOOLHIVE_RUNTIME env var
			slog.Warn("failed to initialize requested image manager", "runtime", runtimeName, "error", err)
			return &errorImageManager{err: initErr}
		}
		return mgr
	}

	// Preserved in-cluster compatibility shortcut: when TOOLHIVE_RUNTIME is unset
	// and KUBERNETES_SERVICE_HOST is present, return the Kubernetes no-op image
	// manager immediately without probing local container sockets. Unlike
	// pkg/container.Factory.autoDetectRuntime (which evaluates runtimes in
	// priority order), image operations inside a cluster never build or pull
	// images on a host daemon unless the caller explicitly pins TOOLHIVE_RUNTIME.
	if runtime.IsKubernetesRuntime() {
		if info := reg.Get(string(runtime.TypeKubernetes)); info != nil {
			if mgr, err := info.Initializer(ctx); err == nil {
				return mgr
			}
		}
		slog.Debug("running in Kubernetes environment, using no-op image manager")
		return &NoopImageManager{}
	}

	for _, info := range ordered {
		if info.AutoDetector != nil && !info.AutoDetector() {
			continue
		}
		mgr, err := info.Initializer(ctx)
		if err != nil {
			slog.Debug("failed to initialize image manager candidate", "runtime", info.Name, "error", err)
			continue
		}
		return mgr
	}

	slog.Debug("no available image manager found")
	return &errorImageManager{err: fmt.Errorf("no available container runtime found for image operations")}
}

// errorImageManager returns a stored resolution error from every ImageManager
// operation so callers (such as `thv build`) fail loudly instead of reporting
// false success when a runtime is unavailable or fails to initialize.
type errorImageManager struct {
	err error
}

func (e *errorImageManager) ImageExists(_ context.Context, _ string) (bool, error) {
	return false, e.err
}

func (e *errorImageManager) PullImage(_ context.Context, _ string) error {
	return e.err
}

func (e *errorImageManager) BuildImage(_ context.Context, _, _ string) error {
	return e.err
}

// NoopImageManager is a no-op implementation of ImageManager.
type NoopImageManager struct{}

// ImageExists always returns false for the no-op implementation.
func (*NoopImageManager) ImageExists(_ context.Context, _ string) (bool, error) {
	return false, nil
}

// PullImage does nothing for the no-op implementation.
func (*NoopImageManager) PullImage(_ context.Context, _ string) error {
	return nil
}

// BuildImage does nothing for the no-op implementation.
func (*NoopImageManager) BuildImage(_ context.Context, _, _ string) error {
	return nil
}

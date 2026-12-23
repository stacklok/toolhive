// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package builtin registers the Docker, Apple (macOS), and Kubernetes container runtimes.
package builtin

import (
	_ "github.com/stacklok/toolhive/pkg/container/apple"      // registers Apple container (macOS only)
	_ "github.com/stacklok/toolhive/pkg/container/docker"     // registers Docker
	_ "github.com/stacklok/toolhive/pkg/container/kubernetes" // registers Kubernetes
)

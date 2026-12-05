// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package main is the entry point for the ToolHive ProxyRunner.
package main

import (
	"github.com/stacklok/toolhive/cmd/thv-proxyrunner/app"
	_ "github.com/stacklok/toolhive/pkg/authserver/storage/redisstore" // registers Redis auth server storage
	_ "github.com/stacklok/toolhive/pkg/container/builtin"             // registers runtimes
	_ "github.com/stacklok/toolhive/pkg/secrets/clients"               // registers 1Password
	_ "github.com/stacklok/toolhive/pkg/vmcp/optimizer/sqlitestore"    // registers the optimizer tool store
)

func main() { app.Run() }

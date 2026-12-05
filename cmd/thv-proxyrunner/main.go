// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package main is the entry point for the ToolHive ProxyRunner.
package main

import (
	"github.com/stacklok/toolhive/cmd/thv-proxyrunner/app"
	_ "github.com/stacklok/toolhive/pkg/secrets/clients" // registers 1Password
)

func main() { app.Run() }

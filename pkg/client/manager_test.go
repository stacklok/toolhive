// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/core"
)

// TestUnregisterClientsMissingConfigFile covers a client registered before
// its config path moved (e.g. Antigravity from ~/.gemini/antigravity to
// ~/.gemini/config): with no file at the current path, unregistering must
// succeed instead of aborting "thv client remove".
//
// Not parallel: FindClientConfig resolves the home directory from $HOME.
func TestUnregisterClientsMissingConfigFile(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	m := &defaultManager{}
	workloads := []core.Workload{{Name: "fetch"}, {Name: "github"}}

	err := m.UnregisterClients(context.Background(), []Client{{Name: Antigravity}}, workloads)
	require.NoError(t, err)
}

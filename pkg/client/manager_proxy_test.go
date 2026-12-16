// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/config"
	configmocks "github.com/stacklok/toolhive/pkg/config/mocks"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

//nolint:paralleltest // HOME and client overrides are process-global.
func TestAddServerToClientsUsesProxyMode(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("PI_CODING_AGENT_DIR", filepath.Join(home, "pi"))

	provider := configmocks.NewMockProvider(gomock.NewController(t))
	provider.EXPECT().GetConfig().Return(&config.Config{
		Clients: config.Clients{RegisteredClients: []string{string(Pi), string(Antigravity), string(Cursor)}},
	})
	manager := &defaultManager{configProvider: provider}
	require.NoError(t, manager.AddServerToClients(
		t.Context(), "stdio-sse", "http://127.0.0.1:41002/sse#stdio-sse",
		types.TransportTypeStdio.String(), types.ProxyModeSSE, "",
	))
	for _, app := range []ClientApp{Pi, Antigravity} {
		_, err := FindClientConfig(app)
		require.ErrorIs(t, err, ErrConfigFileNotFound)
	}
	_, err := FindClientConfig(Cursor)
	require.NoError(t, err)
}

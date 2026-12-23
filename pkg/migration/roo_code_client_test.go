// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package migration

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/config"
	"github.com/stacklok/toolhive/pkg/groups"
	groupmocks "github.com/stacklok/toolhive/pkg/groups/mocks"
)

func TestRemoveRooCodeRegistrations(t *testing.T) {
	t.Parallel()

	errList := errors.New("list failed")
	errUnregister := errors.New("unregister failed")

	tests := []struct {
		name string
		// setupMock sets the expected group manager calls. Any call it does
		// not expect fails the test.
		setupMock func(m *groupmocks.MockManager)
		wantErr   error
	}{
		{
			name: "removes client from affected groups and config",
			setupMock: func(m *groupmocks.MockManager) {
				m.EXPECT().List(gomock.Any()).Return([]*groups.Group{
					{Name: "default", RegisteredClients: []string{"cursor", rooCodeClientName}},
					{Name: "unaffected", RegisteredClients: []string{"cursor"}},
					{Name: "roo-only", RegisteredClients: []string{rooCodeClientName}},
				}, nil)
				m.EXPECT().UnregisterClients(
					gomock.Any(), []string{"default", "roo-only"}, []string{rooCodeClientName},
				).Return(nil)
			},
		},
		{
			name: "removes client from config when no group has it",
			setupMock: func(m *groupmocks.MockManager) {
				m.EXPECT().List(gomock.Any()).Return([]*groups.Group{
					{Name: "default", RegisteredClients: []string{"cursor"}},
				}, nil)
			},
		},
		{
			name: "leaves config untouched when listing groups fails",
			setupMock: func(m *groupmocks.MockManager) {
				m.EXPECT().List(gomock.Any()).Return(nil, errList)
			},
			wantErr: errList,
		},
		{
			name: "leaves config untouched when unregistering from groups fails",
			setupMock: func(m *groupmocks.MockManager) {
				m.EXPECT().List(gomock.Any()).Return([]*groups.Group{
					{Name: "default", RegisteredClients: []string{rooCodeClientName}},
				}, nil)
				m.EXPECT().UnregisterClients(
					gomock.Any(), []string{"default"}, []string{rooCodeClientName},
				).Return(errUnregister)
			},
			wantErr: errUnregister,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			configPath := filepath.Join(t.TempDir(), "config.yaml")
			provider := config.NewPathProvider(configPath)
			require.NoError(t, provider.UpdateConfig(func(c *config.Config) error {
				c.Clients.RegisteredClients = []string{"cursor", rooCodeClientName, "claude-code"}
				return nil
			}))
			before, err := os.ReadFile(configPath)
			require.NoError(t, err)

			manager := groupmocks.NewMockManager(gomock.NewController(t))
			tt.setupMock(manager)

			err = removeRooCodeRegistrations(t.Context(), manager, provider)

			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				after, readErr := os.ReadFile(configPath)
				require.NoError(t, readErr)
				assert.Equal(t, string(before), string(after), "config file must not change")
			}

			got, loadErr := provider.LoadOrCreateConfig()
			require.NoError(t, loadErr)
			if tt.wantErr != nil {
				assert.False(t, got.RooCodeClientMigration, "flag must stay unset so the migration is retried")
				assert.Contains(t, got.Clients.RegisteredClients, rooCodeClientName)
				return
			}

			require.NoError(t, err)
			assert.True(t, got.RooCodeClientMigration)
			assert.Equal(t, []string{"cursor", "claude-code"}, got.Clients.RegisteredClients)
		})
	}
}

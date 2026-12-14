// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package backend

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/vmcp"
)

// TestHTTPConnector_BackendSessionIDLength verifies the connector keeps a
// backend-assigned Mcp-Session-Id up to vmcp.MaxBackendSessionIDLength and fails to
// connect a backend that assigns a longer one.
func TestHTTPConnector_BackendSessionIDLength(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		sessionID string
		wantErr   bool
	}{
		{name: "typical session ID", sessionID: "3f1c9a52-6b7e-4d0a-9c1e-2a8b5f7d4e10"},
		{name: "exactly at the limit", sessionID: strings.Repeat("a", vmcp.MaxBackendSessionIDLength)},
		{name: "one byte over the limit", sessionID: strings.Repeat("a", vmcp.MaxBackendSessionIDLength+1), wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			url := newFakeBackend(t, &fakeBackend{sessionID: tt.sessionID})
			target := &vmcp.BackendTarget{
				WorkloadID:    "backend-1",
				WorkloadName:  "backend-1",
				BaseURL:       url,
				TransportType: "streamable-http",
			}

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			t.Cleanup(cancel)

			sess, _, err := NewHTTPConnector(newTestRegistry(t))(ctx, target, nil, "", nil)
			if sess != nil {
				t.Cleanup(func() { _ = sess.Close() })
			}
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "Mcp-Session-Id")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.sessionID, sess.SessionID())
		})
	}
}

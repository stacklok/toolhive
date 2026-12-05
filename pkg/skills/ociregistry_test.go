// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skills

import (
	"net/http"
	"testing"

	nameref "github.com/google/go-containerregistry/pkg/name"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/httperr"
)

func TestValidateOCIRegistryHost(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		ref      string
		wantCode int
		wantErr  string
	}{
		{
			name:     "localhost registry rejected",
			ref:      "localhost:5000/org/artifact:v1",
			wantCode: http.StatusBadRequest,
			wantErr:  "localhost is rejected for SSRF prevention",
		},
		{
			name:     "loopback IP registry rejected",
			ref:      "127.0.0.1:5000/org/artifact:v1",
			wantCode: http.StatusBadRequest,
			wantErr:  "rejected for SSRF prevention",
		},
		{
			name:     "private IP registry rejected",
			ref:      "10.0.0.5/org/artifact:v1",
			wantCode: http.StatusBadRequest,
			wantErr:  "private/loopback IPs are rejected for SSRF prevention",
		},
		{
			name:     "bracketed IPv6 private registry without port rejected",
			ref:      "[fd00::1]/org/artifact:v1",
			wantCode: http.StatusBadRequest,
			wantErr:  "private/loopback IPs are rejected for SSRF prevention",
		},
		{
			name:     "bracketed IPv6 loopback registry with port rejected",
			ref:      "[::1]:5000/org/artifact:v1",
			wantCode: http.StatusBadRequest,
			wantErr:  "rejected for SSRF prevention",
		},
		{
			name:     "decimal-encoded loopback registry rejected",
			ref:      "2130706433:5000/org/artifact:v1",
			wantCode: http.StatusBadRequest,
			wantErr:  "numeric host names are rejected for SSRF prevention",
		},
		{
			name:     "short-form loopback registry rejected",
			ref:      "127.1/org/artifact:v1",
			wantCode: http.StatusBadRequest,
			wantErr:  "numeric host names are rejected for SSRF prevention",
		},
		{
			name:     "hex-encoded loopback registry rejected",
			ref:      "0x7f.1:5000/org/artifact:v1",
			wantCode: http.StatusBadRequest,
			wantErr:  "numeric host names are rejected for SSRF prevention",
		},
		{
			name: "public registry allowed",
			ref:  "ghcr.io/org/artifact:v1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ref, err := nameref.ParseReference(tt.ref)
			require.NoError(t, err)

			err = ValidateOCIRegistryHost(ref)
			if tt.wantCode == 0 {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Equal(t, tt.wantCode, httperr.Code(err))
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

// Dev mode relaxes the SSRF check so E2E tests can use a local registry.
// Not parallel: mutates the process environment.
func TestValidateOCIRegistryHostDevMode(t *testing.T) {
	t.Setenv("TOOLHIVE_DEV", "true")

	ref, err := nameref.ParseReference("localhost:5000/org/artifact:v1")
	require.NoError(t, err)
	assert.NoError(t, ValidateOCIRegistryHost(ref))
}

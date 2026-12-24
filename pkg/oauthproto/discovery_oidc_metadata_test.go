// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package oauthproto

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAuthorizationServerMetadataPreservesOIDCAlgorithms(t *testing.T) {
	t.Parallel()
	body := []byte(`{"issuer":"https://issuer.example.com","id_token_signing_alg_values_supported":["ES256"]}`)
	var metadata AuthorizationServerMetadata
	require.NoError(t, json.Unmarshal(body, &metadata))
	require.Equal(t, []string{"ES256"}, metadata.IDTokenSigningAlgsSupported)
	var legacy OIDCDiscoveryDocument
	require.NoError(t, json.Unmarshal(body, &legacy))
	require.Equal(t, []string{"ES256"}, legacy.IDTokenSigningAlgValuesSupported)
	legacy.IDTokenSigningAlgsSupported = []string{"RS256"}
	encoded, err := json.Marshal(legacy)
	require.NoError(t, err)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(encoded, &decoded))
	require.Equal(t, []any{"ES256"}, decoded["id_token_signing_alg_values_supported"], "existing OIDC field must retain JSON precedence")
}

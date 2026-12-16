// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/oauthproto/cimd"
)

func TestBuildOAuth2Client_CopiesRedirectURIs(t *testing.T) {
	t.Parallel()

	uris := make([]string, 1, 64)
	uris[0] = "http://127.0.0.1/callback"
	client := buildOAuth2Client(oauth2ClientParams{
		doc: &cimd.ClientMetadataDocument{ClientID: "https://client.example/metadata.json", RedirectURIs: uris},
	})

	got := client.GetRedirectURIs()
	require.Equal(t, uris, got)
	assert.Equal(t, 1, cap(got), "the stored client must not keep the document's backing array")
}

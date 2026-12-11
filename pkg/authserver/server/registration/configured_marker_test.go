// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package registration

import (
	"testing"

	"authelia.com/provider/oauth2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// otherClient embeds *oauth2.DefaultClient but is not one of the concrete
// types MarkConfigured accepts.
type otherClient struct {
	*oauth2.DefaultClient
}

func TestMarkConfigured(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		client oauth2.Client
		wantOK bool
	}{
		{name: "default client", client: &oauth2.DefaultClient{ID: "c"}, wantOK: true},
		{
			name: "jar client",
			client: &oauth2.DefaultJARClient{
				DefaultClient:           &oauth2.DefaultClient{ID: "c"},
				TokenEndpointAuthMethod: "client_secret_basic",
			},
			wantOK: true,
		},
		{name: "unknown concrete type", client: otherClient{DefaultClient: &oauth2.DefaultClient{ID: "c"}}},
		{name: "nil", client: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			marked, ok := MarkConfigured(tt.client)
			require.Equal(t, tt.wantOK, ok)
			if !tt.wantOK {
				assert.Nil(t, marked)
				return
			}
			assert.True(t, IsConfigured(marked))
			assert.False(t, DCRIssued(marked), "a configured client must not satisfy DCRIssued")
			assert.Equal(t, tt.client.GetID(), marked.GetID())
			assert.False(t, IsConfigured(tt.client), "the input must not be mutated")
		})
	}
}

// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package registration

import (
	"context"
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSHA256ClientSecret(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	secret := []byte("dGhpcyBpcyBhIDMyLWJ5dGUgY2xpZW50IHNlY3JldCE") // 43-char base64url shape

	cs := NewSHA256ClientSecretFromPlaintext(secret)
	require.NotNil(t, cs)
	require.True(t, cs.Valid())
	require.False(t, cs.IsPlainText())
	_, err := cs.GetPlainTextValue()
	require.Error(t, err)
	require.Len(t, cs.Hash(), sha256.Size)
	assert.Equal(t, cs.Hash(), ClientSecretHash(cs))

	tests := []struct {
		name    string
		data    []byte
		wantErr bool
	}{
		{"correct secret", secret, false},
		{"wrong secret", []byte("dGhpcyBpcyBhIDMyLWJ5dGUgY2xpZW50IHNlY3JldmE"), true},
		{"truncated secret", secret[:20], true},
		{"empty secret", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := cs.Compare(ctx, tt.data)
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}

	t.Run("rejects truncated hash", func(t *testing.T) {
		t.Parallel()
		truncated := NewSHA256ClientSecret(cs.Hash()[:sha256.Size-1])
		assert.False(t, truncated.Valid())
		assert.Error(t, truncated.Compare(ctx, secret))
	})

	t.Run("nil on empty hash", func(t *testing.T) {
		t.Parallel()
		empty := NewSHA256ClientSecret(nil)
		assert.Nil(t, empty)
		assert.True(t, empty == nil, "empty hash must return an untyped nil oauth2.ClientSecret")
		assert.Nil(t, ClientSecretHash(nil))
	})
}

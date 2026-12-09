// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package storagetest

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/oauthproto/dcrkey"
)

// DCRFixtureKey returns a populated DCRKey for use in DCR tests.
func DCRFixtureKey() dcrkey.Key {
	return dcrkey.Key{
		Issuer:      "https://thv.example.com",
		UpstreamID:  "https://idp.example.com",
		RedirectURI: "https://thv.example.com/oauth/callback",
		ScopesHash:  dcrkey.ScopesHash([]string{"openid", "profile"}),
	}
}

// DCRCASFixture returns a valid DCRCredentials at key whose ClientSecret is
// secret, for the UpdateDCRCredentialsIfUnchanged tests on every backend.
func DCRCASFixture(key dcrkey.Key, secret string) *storage.DCRCredentials {
	return &storage.DCRCredentials{
		Key:                   key,
		ClientID:              "client-" + secret,
		ClientSecret:          secret,
		AuthorizationEndpoint: "https://idp.example.com/auth",
		TokenEndpoint:         "https://idp.example.com/token",
	}
}

// dcrCASFieldMutations mutates exactly one persisted field of a
// DCRCredentials each, keyed by field name. Key is excluded: a mismatched key
// is rejected as invalid input before any compare. Time fields move by a full
// second so the change survives the Redis backend's one-second precision.
var dcrCASFieldMutations = map[string]func(*storage.DCRCredentials){
	"ProviderName":            func(c *storage.DCRCredentials) { c.ProviderName += "-changed" },
	"ClientID":                func(c *storage.DCRCredentials) { c.ClientID += "-changed" },
	"ClientSecret":            func(c *storage.DCRCredentials) { c.ClientSecret += "-changed" },
	"TokenEndpointAuthMethod": func(c *storage.DCRCredentials) { c.TokenEndpointAuthMethod += "-changed" },
	"RegistrationAccessToken": func(c *storage.DCRCredentials) { c.RegistrationAccessToken += "-changed" },
	"RegistrationClientURI":   func(c *storage.DCRCredentials) { c.RegistrationClientURI += "-changed" },
	"AuthorizationEndpoint":   func(c *storage.DCRCredentials) { c.AuthorizationEndpoint += "-changed" },
	"TokenEndpoint":           func(c *storage.DCRCredentials) { c.TokenEndpoint += "-changed" },
	"CreatedAt":               func(c *storage.DCRCredentials) { c.CreatedAt = c.CreatedAt.Add(time.Second) },
	"ClientSecretExpiresAt":   func(c *storage.DCRCredentials) { c.ClientSecretExpiresAt = c.ClientSecretExpiresAt.Add(time.Second) },
}

// fullDCRCASFixture returns a DCRCredentials at key with every field
// populated, so each mutation in dcrCASFieldMutations changes a non-zero value.
func fullDCRCASFixture(key dcrkey.Key) *storage.DCRCredentials {
	c := DCRCASFixture(key, "original")
	c.ProviderName = "provider"
	c.TokenEndpointAuthMethod = "client_secret_basic"
	c.RegistrationAccessToken = "rat"
	c.RegistrationClientURI = "https://idp.example.com/register/client-original"
	c.CreatedAt = time.Unix(1_700_000_000, 0)
	c.ClientSecretExpiresAt = time.Now().Add(24 * time.Hour).Truncate(time.Second)
	return c
}

// RunDCRCASPerFieldTest pins that every persisted field takes part in the
// UpdateDCRCredentialsIfUnchanged comparison: for each field, an expected that
// differs from the stored row in only that field is refused with
// ErrDCRCredentialsChanged and the row is left intact. newStore returns a
// fresh, empty store per subtest.
func RunDCRCASPerFieldTest(t *testing.T, newStore func(t *testing.T) storage.DCRCredentialStore) {
	t.Helper()

	// Every DCRCredentials field except Key must have a mutation, so a field
	// added later cannot silently escape the comparison.
	typ := reflect.TypeFor[storage.DCRCredentials]()
	for i := range typ.NumField() {
		name := typ.Field(i).Name
		if name == "Key" {
			continue
		}
		require.Containsf(t, dcrCASFieldMutations, name,
			"DCRCredentials.%s has no entry in dcrCASFieldMutations", name)
	}

	for name, mutate := range dcrCASFieldMutations {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			s := newStore(t)
			key := DCRFixtureKey()
			stored := fullDCRCASFixture(key)
			_, err := s.StoreDCRCredentialsIfAbsent(ctx, stored)
			require.NoError(t, err)

			before, err := s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)
			expected := storage.CloneDCRCredentials(before)
			mutate(expected)

			_, err = s.UpdateDCRCredentialsIfUnchanged(ctx, DCRCASFixture(key, "replacement"), expected)
			require.ErrorIs(t, err, storage.ErrDCRCredentialsChanged)

			after, err := s.GetDCRCredentials(ctx, key)
			require.NoError(t, err)
			assert.Equal(t, *before, *after, "a refused compare-and-set must not write")
		})
	}
}

// RequireSingleDCRCASWinner asserts that of a set of racing
// UpdateDCRCredentialsIfUnchanged calls made against the same expected value,
// exactly one succeeded and every other one was refused with
// ErrDCRCredentialsChanged.
func RequireSingleDCRCASWinner(t *testing.T, errs []error) {
	t.Helper()
	winners := 0
	for gid, e := range errs {
		if e == nil {
			winners++
			continue
		}
		require.ErrorIsf(t, e, storage.ErrDCRCredentialsChanged,
			"a losing writer must be refused as changed (goroutine %d)", gid)
	}
	require.Equal(t, 1, winners, "exactly one racing compare-and-set must win")
}

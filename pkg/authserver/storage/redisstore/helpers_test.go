// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package redisstore

import (
	"slices"
	"testing"
	"time"

	"github.com/ory/fosite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/authserver/internal/spiffetest"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	authsession "github.com/stacklok/toolhive/pkg/authserver/server/session"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/storage/internal/storagetest"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

type manualClock = storagetest.ManualClock

func newManualClock() *manualClock {
	return storagetest.NewManualClock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
}

type mockClient struct {
	id            string
	secret        []byte
	redirectURIs  []string
	grantTypes    []string
	responseTypes []string
	scopes        []string
	public        bool
}

func (c *mockClient) GetID() string                      { return c.id }
func (c *mockClient) GetHashedSecret() []byte            { return c.secret }
func (c *mockClient) GetRedirectURIs() []string          { return c.redirectURIs }
func (c *mockClient) GetGrantTypes() fosite.Arguments    { return c.grantTypes }
func (c *mockClient) GetResponseTypes() fosite.Arguments { return c.responseTypes }
func (c *mockClient) GetScopes() fosite.Arguments        { return c.scopes }
func (c *mockClient) IsPublic() bool                     { return c.public }
func (*mockClient) GetAudience() fosite.Arguments        { return nil }

func testClient() *mockClient { return &mockClient{id: "test-client"} }

var testVerifiedUpstream = authsession.UpstreamSubject{
	Issuer:      "https://idp.example.com",
	Subject:     "upstream-sub",
	StableClaim: "oid",
	StableValue: "upstream-oid",
}

func requireNotFoundError(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	assert.ErrorIs(t, err, storage.ErrNotFound, "should match storage.ErrNotFound")
	assert.ErrorIs(t, err, fosite.ErrNotFound, "should match fosite.ErrNotFound")
}

const reconcileTestClientID = "client-1"

func testDelegateClient(t *testing.T, id string, scopes, audience []string) fosite.Client {
	t.Helper()
	client, err := registration.NewStaticDelegateClient(registration.Config{
		ID: id, Secret: "s", GrantTypes: []string{oauthproto.GrantTypeTokenExchange},
		Scopes: scopes, Audience: audience,
	})
	require.NoError(t, err)
	return client
}

func testPlaceholder(t *testing.T, id, identity string, scopes, resources []string) fosite.Client {
	t.Helper()
	spiffe := spiffetest.Client(t,
		spiffetest.WithID(id),
		spiffetest.WithScopes(scopes...),
		spiffetest.WithResources(resources...),
	)
	return storage.NewInertPlaceholderClient(&fosite.DefaultClient{
		ID:       spiffe.GetID(),
		Scopes:   spiffe.GetScopes(),
		Audience: spiffe.GetAudience(),
	}, spiffe.Resources(), identity)
}

func fingerprintsEqual(f, o storage.ClientFingerprint) bool {
	same := func(a, b []string) bool {
		norm := func(v []string) []string { return slices.Compact(slices.Sorted(slices.Values(v))) }
		return slices.Equal(norm(a), norm(b))
	}
	return same(f.Scopes, o.Scopes) &&
		same(f.Audience, o.Audience) &&
		same(f.GrantTypes, o.GrantTypes) &&
		same(f.ResponseTypes, o.ResponseTypes) &&
		same(f.Resources, o.Resources) &&
		same(f.RedirectURIs, o.RedirectURIs) &&
		f.TokenEndpointAuthMethod == o.TokenEndpointAuthMethod &&
		f.IdentityFingerprint == o.IdentityFingerprint &&
		f.Public == o.Public &&
		f.Reserved == o.Reserved
}

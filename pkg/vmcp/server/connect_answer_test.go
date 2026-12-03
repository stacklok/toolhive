// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/authserver"
	asrunner "github.com/stacklok/toolhive/pkg/authserver/runner"
	"github.com/stacklok/toolhive/pkg/vmcp"
)

type fakeLinker struct {
	issuer string
	url    string
	err    error
	calls  int
}

func (f *fakeLinker) ConnectURL(string) (string, error) {
	f.calls++
	return f.url, f.err
}

func (f *fakeLinker) Issuer() string { return f.issuer }

const (
	defaultLinkIssuer = "https://as.example"
	defaultLinkURL    = "https://as.example/connect/github"
)

func connectReq(claims map[string]any) vmcp.ConnectRequest {
	return vmcp.ConnectRequest{
		Identity:  &auth.Identity{Claims: claims},
		Provider:  "github",
		BackendID: "gh-backend",
		ToolName:  "list_repos",
	}
}

func TestDefaultConnectAnswererBuildsElicitation(t *testing.T) {
	t.Parallel()

	linker := &fakeLinker{issuer: defaultLinkIssuer, url: defaultLinkURL}
	answer := defaultConnectAnswerer(linker)
	req := connectReq(map[string]any{"iss": defaultLinkIssuer})

	first, err := answer(context.Background(), req)
	require.NoError(t, err)
	require.NotNil(t, first)
	second, err := answer(context.Background(), req)
	require.NoError(t, err)
	require.NotNil(t, second)

	require.Len(t, first.Elicitations(), 1)
	e := first.Elicitations()[0]
	assert.Equal(t, defaultLinkURL, e.URL())
	assert.Equal(t, "Connect your github account to use the gh-backend server.", e.Message())
	text, ok := first.MissingCapabilityFallback()
	assert.True(t, ok, "the default answer carries a fallback for clients without URL mode")
	assert.Equal(t, text, first.LegacyFallback())
	assert.NotContains(t, text, defaultLinkURL, "the fallback never carries the link")
	assert.Contains(t, e.ElicitationID(), "connect-github-")
	assert.Len(t, e.ElicitationID(), len("connect-github-")+connectIDRandomLen)
	assert.NotEqual(t, e.ElicitationID(), second.Elicitations()[0].ElicitationID())
}

func TestDefaultConnectAnswererSkipsUnownedIdentity(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		req  vmcp.ConnectRequest
	}{
		{"foreign iss", connectReq(map[string]any{"iss": "https://other.example"})},
		{"missing iss", connectReq(map[string]any{})},
		{"non-string iss", connectReq(map[string]any{"iss": 42})},
		{"nil claims", connectReq(nil)},
		{"nil identity", vmcp.ConnectRequest{Provider: "github", BackendID: "b"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			linker := &fakeLinker{issuer: defaultLinkIssuer, url: defaultLinkURL}
			got, err := defaultConnectAnswerer(linker)(context.Background(), tt.req)
			assert.NoError(t, err)
			assert.Nil(t, got)
			assert.Zero(t, linker.calls)
		})
	}
}

func TestDefaultConnectAnswererLinkerFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		linker  *fakeLinker
		wantErr bool
	}{
		{"unavailable is no answer", &fakeLinker{err: authserver.ErrConnectUnavailable}, false},
		{"wrapped unavailable is no answer", &fakeLinker{err: fmt.Errorf("wrapped: %w", authserver.ErrConnectUnavailable)}, false},
		{"other linker error", &fakeLinker{err: errors.New("boom")}, true},
		{"invalid URL, not echoed in the error", &fakeLinker{url: "not a url"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.linker.issuer = defaultLinkIssuer
			got, err := defaultConnectAnswerer(tt.linker)(context.Background(), connectReq(map[string]any{"iss": defaultLinkIssuer}))
			assert.Nil(t, got)
			assert.Equal(t, 1, tt.linker.calls)
			if !tt.wantErr {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "not a url")
		})
	}
}

func TestConnectAnswererFor(t *testing.T) {
	t.Parallel()

	t.Run("no auth server and no answerer", func(t *testing.T) {
		t.Parallel()
		assert.Nil(t, connectAnswererFor(&Config{}))
	})
	t.Run("auth server installs the default", func(t *testing.T) {
		t.Parallel()
		assert.NotNil(t, connectAnswererFor(&Config{AuthServer: &asrunner.EmbeddedAuthServer{}}))
	})
	t.Run("explicit answerer wins", func(t *testing.T) {
		t.Parallel()
		explicitCalled := false
		cfg := &Config{
			AuthServer: &asrunner.EmbeddedAuthServer{},
			ConnectAnswerer: func(context.Context, vmcp.ConnectRequest) (*vmcp.URLElicitationRequiredError, error) {
				explicitCalled = true
				return nil, nil
			},
		}
		got := connectAnswererFor(cfg)
		require.NotNil(t, got)
		_, _ = got(context.Background(), vmcp.ConnectRequest{})
		assert.True(t, explicitCalled)
	})
}

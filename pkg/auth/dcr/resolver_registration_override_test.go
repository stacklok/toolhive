// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package dcr

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/networking"
	"github.com/stacklok/toolhive/pkg/oauthproto"
	"github.com/stacklok/toolhive/pkg/oauthproto/dcrkey"
)

// Paths served by newOverrideUpstream. configuredRegisterPath is the
// registration endpoint the request configures; docRegisterPath is the one
// the discovery document names by default; "/register" is what the resolver
// would synthesise from the issuer.
const (
	configuredRegisterPath = "/configured-register"
	docRegisterPath        = "/doc-register"
	synthRegisterPath      = "/register"
	overrideDiscoveryPath  = "/.well-known/openid-configuration"
)

// overrideUpstream is an OIDC upstream that counts the requests on each path
// and registers clients only at configuredRegisterPath.
type overrideUpstream struct {
	*httptest.Server
	mu   sync.Mutex
	hits map[string]int
}

func (u *overrideUpstream) count(path string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.hits[path]
}

// newOverrideUpstream serves a discovery document built by doc from the
// server's base URL. A nil doc answers the discovery request with 503, and a
// non-empty redirectTo answers it with a redirect there.
func newOverrideUpstream(t *testing.T, doc func(base string) map[string]any, redirectTo string) *overrideUpstream {
	t.Helper()
	u := &overrideUpstream{hits: map[string]int{}}
	mux := http.NewServeMux()
	mux.HandleFunc(overrideDiscoveryPath, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case redirectTo != "":
			http.Redirect(w, r, redirectTo, http.StatusFound)
		case doc == nil:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(doc(u.URL))
		}
	})
	mux.HandleFunc(configuredRegisterPath, func(w http.ResponseWriter, r *http.Request) {
		var req oauthproto.DynamicClientRegistrationRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(oauthproto.DynamicClientRegistrationResponse{
			ClientID: "configured-client", ClientSecret: "configured-secret",
			TokenEndpointAuthMethod: req.TokenEndpointAuthMethod,
		})
	})
	for _, p := range []string{docRegisterPath, synthRegisterPath} {
		mux.HandleFunc(p, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		})
	}
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.hits[r.URL.Path]++
		u.mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(u.Close)
	return u
}

// overrideDoc is a valid OIDC discovery document for base that names
// docRegisterPath and advertises only client_secret_post, so a registration
// made with client_secret_post shows the document's capabilities were read.
func overrideDoc(base string) map[string]any {
	return map[string]any{
		"issuer":                                base,
		"authorization_endpoint":                base + "/authorize",
		"token_endpoint":                        base + "/token",
		"jwks_uri":                              base + "/jwks",
		"registration_endpoint":                 base + docRegisterPath,
		"token_endpoint_auth_methods_supported": []string{oauthproto.TokenEndpointAuthMethodClientSecretPost},
		"code_challenge_methods_supported":      []string{oauthproto.PKCEMethodS256},
	}
}

// overrideDocWith returns overrideDoc with mutate applied.
func overrideDocWith(mutate func(doc map[string]any, base string)) func(string) map[string]any {
	return func(base string) map[string]any {
		doc := overrideDoc(base)
		mutate(doc, base)
		return doc
	}
}

// TestResolveCredentials_RegistrationEndpointOverridesDiscovery covers a
// Request that sets both DiscoveryURL and RegistrationEndpoint: the document
// supplies the authorization and token endpoints and the capabilities, the
// configured registration endpoint wins over the document's, the cache row is
// keyed as for a RegistrationEndpoint-only request, and a document that fails
// any check (or the discovery network policy) stops resolution before the
// registration POST.
func TestResolveCredentials_RegistrationEndpointOverridesDiscovery(t *testing.T) {
	t.Parallel()

	const issuer = "https://authserver.example.test"

	tests := []struct {
		name string
		doc  func(base string) map[string]any
		// redirectDoc answers the discovery request with a redirect to
		// another host.
		redirectDoc     bool
		serverSupplied  bool
		allowPrivateIPs bool
		// configured replaces the registration endpoint the request
		// configures, which defaults to the upstream's configuredRegisterPath.
		configured string
		// configuredElsewhere serves the configured registration endpoint
		// from a second server, so its authority differs from the issuer's.
		configuredElsewhere bool
		// wantErr is empty for a successful registration; otherwise the
		// resolution must fail at the metadata step with an error containing it.
		wantErr string
	}{
		{
			name: "document names another registration endpoint",
			doc:  overrideDoc,
		},
		{
			name: "document names the configured registration endpoint",
			doc: overrideDocWith(func(doc map[string]any, base string) {
				doc["registration_endpoint"] = base + configuredRegisterPath
			}),
		},
		{
			// The document's endpoint would fail validation on its own, so a
			// success shows it is neither validated nor used once a configured
			// endpoint wins.
			name: "document names an http registration endpoint on a non-loopback host",
			doc: overrideDocWith(func(doc map[string]any, _ string) {
				doc["registration_endpoint"] = "http://other.example.test/register"
			}),
		},
		{
			name: "document names no registration endpoint",
			doc: overrideDocWith(func(doc map[string]any, _ string) {
				delete(doc, "registration_endpoint")
			}),
		},
		{
			name:    "document unreachable",
			wantErr: "HTTP 503",
		},
		{
			name: "document names another issuer",
			doc: overrideDocWith(func(doc map[string]any, _ string) {
				doc["issuer"] = "https://other-idp.example.test"
			}),
			wantErr: "issuer mismatch",
		},
		{
			name: "document lacks authorization_endpoint",
			doc: overrideDocWith(func(doc map[string]any, _ string) {
				delete(doc, "authorization_endpoint")
			}),
			wantErr: "authorization_endpoint",
		},
		{
			name: "document lacks token_endpoint",
			doc: overrideDocWith(func(doc map[string]any, _ string) {
				delete(doc, "token_endpoint")
			}),
			wantErr: "token_endpoint",
		},
		{
			name: "document names an http endpoint on a non-loopback host",
			doc: overrideDocWith(func(doc map[string]any, _ string) {
				doc["token_endpoint"] = "http://idp.example.test/token"
			}),
			wantErr: "must use https",
		},
		{
			name:           "strict policy refuses a loopback document without AllowPrivateIPs",
			doc:            overrideDoc,
			serverSupplied: true,
			wantErr:        networking.ErrPrivateIpAddress,
		},
		{
			name:            "strict policy fetches a loopback document with AllowPrivateIPs",
			doc:             overrideDoc,
			serverSupplied:  true,
			allowPrivateIPs: true,
		},
		{
			// The configured endpoint is validated before the fetch, so a bad
			// one costs no network call; the assertions below check the
			// discovery path received no request.
			name:       "configured http registration endpoint on a non-loopback host is refused before the fetch",
			doc:        overrideDoc,
			configured: "http://idp.example.test/register",
			wantErr:    `registration_endpoint "http://idp.example.test/register" must use https`,
		},
		{
			// A registration endpoint the document named on another
			// authority would get the strict policy and be refused on
			// loopback. The operator configured this one, so it keeps the
			// host-scoped policy and registers.
			name:                "configured endpoint on another authority keeps the host-scoped policy",
			doc:                 overrideDoc,
			configuredElsewhere: true,
		},
		{
			name:        "redirect from the document to another host is refused",
			redirectDoc: true,
			wantErr:     "redirect",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			t.Cleanup(cancel)

			var foreign *overrideUpstream
			redirectTo := ""
			if tc.redirectDoc {
				foreign = newOverrideUpstream(t, overrideDoc, "")
				redirectTo = foreign.URL + overrideDiscoveryPath
			}
			up := newOverrideUpstream(t, tc.doc, redirectTo)
			store := newMemoryDCRStore(t)
			registrar := up
			if tc.configuredElsewhere {
				registrar = newOverrideUpstream(t, nil, "")
			}
			configured := registrar.URL + configuredRegisterPath
			if tc.configured != "" {
				configured = tc.configured
			}

			res, err := ResolveCredentials(ctx, &Request{
				Issuer:                  issuer,
				Scopes:                  []string{"openid"},
				DiscoveryURL:            up.URL + overrideDiscoveryPath,
				RegistrationEndpoint:    configured,
				ServerSuppliedEndpoints: tc.serverSupplied,
				AllowPrivateIPs:         tc.allowPrivateIPs,
			}, store)

			assert.Zero(t, up.count(docRegisterPath), "the document's registration endpoint must receive no request")
			assert.Zero(t, up.count(synthRegisterPath), "{issuer}/register must receive no request")
			if foreign != nil {
				assert.Zero(t, foreign.count(overrideDiscoveryPath), "the redirect to another host must not be followed")
			}

			if tc.wantErr != "" {
				require.Error(t, err)
				var stepErr *dcrStepError
				require.True(t, errors.As(err, &stepErr), "want a dcrStepError, got %T", err)
				assert.Equal(t, dcrStepMetadata, stepErr.Step)
				assert.ErrorContains(t, err, tc.wantErr)
				assert.Zero(t, up.count(configuredRegisterPath), "a failed discovery must not reach the registration endpoint")
				if tc.configured != "" {
					assert.Zero(t, up.count(overrideDiscoveryPath), "a bad configured endpoint must fail before the discovery fetch")
				}
				return
			}

			require.NoError(t, err)
			assert.Equal(t, 1, up.count(overrideDiscoveryPath))
			assert.Equal(t, 1, registrar.count(configuredRegisterPath), "the client registers once, at the configured endpoint")
			assert.Equal(t, "configured-client", res.ClientID)
			assert.Equal(t, up.URL+"/authorize", res.AuthorizationEndpoint)
			assert.Equal(t, up.URL+"/token", res.TokenEndpoint)
			assert.Equal(t, oauthproto.TokenEndpointAuthMethodClientSecretPost, res.TokenEndpointAuthMethod,
				"the auth method is picked from the document's advertised methods")

			// The row is keyed exactly as a RegistrationEndpoint-only request
			// for the same endpoint would key it.
			upstreamID, err := resolveUpstreamKeyIdentity(&Request{RegistrationEndpoint: configured})
			require.NoError(t, err)
			stored, ok, err := store.Get(ctx, Key{
				Issuer:      issuer,
				UpstreamID:  upstreamID,
				RedirectURI: issuer + "/oauth/callback",
				ScopesHash:  dcrkey.ScopesHash([]string{"openid"}),
			})
			require.NoError(t, err)
			require.True(t, ok, "the resolution must be stored under the registration endpoint's key")
			assert.Equal(t, "configured-client", stored.ClientID)
		})
	}
}

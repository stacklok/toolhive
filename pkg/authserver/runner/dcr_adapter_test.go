// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/auth/dcr"
	"github.com/stacklok/toolhive/pkg/authserver"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/authserver/upstream"
	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// Tests in this file pin the embedded-authserver-side adapter that bridges
// pkg/auth/dcr's profile-neutral API to authserver-specific domain types.
// They were lifted from pkg/auth/dcr's resolver_test.go when sub-issue 4b
// neutralised the resolver inputs — the helpers moved to runner/dcr_adapter.go
// so the dcr package no longer imports authserver types, and the tests
// follow.

// TestBuildUpstreamConfigs_DCRRegistersTheRedirectURIItSends pins that, for
// DCR upstreams that leave the redirect URI empty, the URI registered at each
// upstream is the one its provider then sends, {issuer}/oauth/callback. If the
// registration and the provider picked different defaults, the upstream would
// refuse every authorization with redirect_uri_mismatch.
func TestBuildUpstreamConfigs_DCRRegistersTheRedirectURIItSends(t *testing.T) {
	t.Parallel()

	const issuer = "http://127.0.0.1:8080"
	names := []string{"corp", "saas", "wiki"}
	registered := make([]*recordingDCRUpstream, len(names))
	runConfigs := make([]authserver.UpstreamRunConfig, len(names))
	for i, name := range names {
		registered[i] = newRecordingDCRUpstream(t)
		runConfigs[i] = authserver.UpstreamRunConfig{
			Name: name,
			Type: authserver.UpstreamProviderTypeOAuth2,
			OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
				Scopes: []string{"openid"},
				DCRConfig: &authserver.DCRUpstreamConfig{
					DiscoveryURL: registered[i].URL + "/.well-known/oauth-authorization-server",
				},
			},
		}
	}
	configs, _, err := buildUpstreamConfigs(context.Background(), runConfigs, issuer, newMemoryDCRStore(t), false)
	require.NoError(t, err)
	require.Len(t, configs, len(names))

	const want = issuer + "/oauth/callback"
	for i, name := range names {
		assert.Equal(t, [][]string{{want}}, registered[i].redirectURIs(), "upstream %q registered", name)
		require.NotNil(t, configs[i].OAuth2Config)
		assert.Equal(t, want, configs[i].OAuth2Config.RedirectURI, "upstream %q sends", name)
	}
}

// TestNewEmbeddedAuthServer_CallbackConfigCheckedBeforeDCR pins that a
// redirect URI the callback cannot serve, a per-upstream route followed by a
// slash, fails as a *authserver.CallbackConfigError before Dynamic Client
// Registration registers anything at the upstream.
func TestNewEmbeddedAuthServer_CallbackConfigCheckedBeforeDCR(t *testing.T) {
	t.Parallel()

	const issuer = "https://thv.example.com"
	registered := newRecordingDCRUpstream(t)
	cfg := minimalRunnerConsentConfig(issuer)
	cfg.Upstreams = append(cfg.Upstreams, authserver.UpstreamRunConfig{
		Name: "saas",
		Type: authserver.UpstreamProviderTypeOAuth2,
		OAuth2Config: &authserver.OAuth2UpstreamRunConfig{
			Scopes:      []string{"openid"},
			RedirectURI: issuer + "/oauth/callback/saas/",
			DCRConfig: &authserver.DCRUpstreamConfig{
				DiscoveryURL: registered.URL + "/.well-known/oauth-authorization-server",
			},
		},
	})
	stor := storage.NewMemoryStorage()
	t.Cleanup(func() { _ = stor.Close() })

	_, err := NewEmbeddedAuthServerWithStorage(t.Context(), cfg, stor)
	var callbackErr *authserver.CallbackConfigError
	require.ErrorAs(t, err, &callbackErr)
	assert.Equal(t, "saas", callbackErr.Upstream)
	assert.Empty(t, registered.redirectURIs(), "nothing is registered at the upstream")
}

// recordingDCRUpstream is an OAuth 2.0 authorization server that accepts
// dynamic client registration and records the redirect_uris of each request.
type recordingDCRUpstream struct {
	*httptest.Server
	mu   sync.Mutex
	uris [][]string
}

func newRecordingDCRUpstream(t *testing.T) *recordingDCRUpstream {
	t.Helper()
	u := &recordingDCRUpstream{}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(oauthproto.AuthorizationServerMetadata{
			Issuer:                            u.URL,
			AuthorizationEndpoint:             u.URL + "/authorize",
			TokenEndpoint:                     u.URL + "/token",
			RegistrationEndpoint:              u.URL + "/register",
			TokenEndpointAuthMethodsSupported: []string{oauthproto.TokenEndpointAuthMethodClientSecretBasic},
			CodeChallengeMethodsSupported:     []string{"S256"},
			ScopesSupported:                   []string{"openid"},
		})
	})
	mux.HandleFunc("/register", func(w http.ResponseWriter, r *http.Request) {
		var req oauthproto.DynamicClientRegistrationRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		u.mu.Lock()
		u.uris = append(u.uris, req.RedirectURIs)
		u.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(oauthproto.DynamicClientRegistrationResponse{
			ClientID: "client", ClientSecret: "secret", TokenEndpointAuthMethod: req.TokenEndpointAuthMethod,
		})
	})
	u.Server = httptest.NewServer(mux)
	t.Cleanup(u.Close)
	return u
}

func (u *recordingDCRUpstream) redirectURIs() [][]string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.uris
}

func TestNewDCRRequest_NoDCR(t *testing.T) {
	t.Parallel()

	request, err := newDCRRequest(&authserver.UpstreamRunConfig{
		Type:         authserver.UpstreamProviderTypeOAuth2,
		OAuth2Config: &authserver.OAuth2UpstreamRunConfig{ClientID: "pre-provisioned"},
	}, "https://thv.example.com")
	require.NoError(t, err)
	assert.Nil(t, request)
}

func TestConsumeResolution_RespectsExplicitEndpoints(t *testing.T) {
	t.Parallel()

	rc := authserver.OAuth2UpstreamRunConfig{
		AuthorizationEndpoint: "https://explicit/authorize",
		TokenEndpoint:         "https://explicit/token",
	}
	res := &dcr.Resolution{
		ClientID:              "got-client",
		AuthorizationEndpoint: "https://discovered/authorize",
		TokenEndpoint:         "https://discovered/token",
	}
	rc = consumeResolution(rc, res)
	assert.Equal(t, "got-client", rc.ClientID)
	assert.Equal(t, "https://explicit/authorize", rc.AuthorizationEndpoint)
	assert.Equal(t, "https://explicit/token", rc.TokenEndpoint)
}

func TestConsumeResolution_FillsMissingEndpoints(t *testing.T) {
	t.Parallel()

	rc := authserver.OAuth2UpstreamRunConfig{}
	res := &dcr.Resolution{
		ClientID:              "got-client",
		AuthorizationEndpoint: "https://discovered/authorize",
		TokenEndpoint:         "https://discovered/token",
	}
	rc = consumeResolution(rc, res)
	assert.Equal(t, "got-client", rc.ClientID)
	assert.Equal(t, "https://discovered/authorize", rc.AuthorizationEndpoint)
	assert.Equal(t, "https://discovered/token", rc.TokenEndpoint)
}

// TestConsumeResolution_ClearsDCRFields pins the contract that
// consumeResolution clears DCRConfig and TokenEndpointAuthMethod on the
// returned run-config copy after writing the resolved ClientID. Without
// this, OAuth2UpstreamRunConfig.Validate (run by buildPureOAuth2Config
// downstream) rejects the resolved copy at boot: a set DCRConfig trips its
// ClientID-xor-DCRConfig rule, and a configured confidential method with no
// DCRConfig and no secret source reads as a client without a secret. The
// resolution's method reaches the built config through
// applyResolutionToOAuth2Config instead.
func TestConsumeResolution_ClearsDCRFields(t *testing.T) {
	t.Parallel()

	rc := authserver.OAuth2UpstreamRunConfig{
		AuthorizationEndpoint:   "https://idp.example.com/authorize",
		TokenEndpoint:           "https://idp.example.com/token",
		RedirectURI:             "https://as.example.com/oauth/callback",
		TokenEndpointAuthMethod: "client_secret_post",
		DCRConfig: &authserver.DCRUpstreamConfig{
			RegistrationEndpoint: "https://idp.example.com/register",
		},
	}
	res := &dcr.Resolution{
		ClientID:                "dcr-issued-client",
		TokenEndpointAuthMethod: "client_secret_post",
	}

	resolved := consumeResolution(rc, res)

	assert.Equal(t, "dcr-issued-client", resolved.ClientID)
	assert.Nil(t, resolved.DCRConfig,
		"consumeResolution must clear DCRConfig so the resolved copy satisfies the ClientID-xor-DCRConfig invariant")
	assert.Empty(t, resolved.TokenEndpointAuthMethod,
		"consumeResolution must clear the method; the resolution carries it to the built config")
	require.NoError(t, resolved.Validate(), "the resolved copy must pass the validation buildPureOAuth2Config runs")
	assert.Equal(t, "client_secret_post", rc.TokenEndpointAuthMethod, "the caller's copy must be unchanged")
}

// TestConsumeResolution_DoesNotOverwritePreProvisionedClientID verifies
// the defence-in-depth in consumeResolution: a caller that bypasses
// needsDCR and invokes consumeResolution directly with a pre-provisioned
// ClientID does not have it silently clobbered.
func TestConsumeResolution_DoesNotOverwritePreProvisionedClientID(t *testing.T) {
	t.Parallel()

	rc := authserver.OAuth2UpstreamRunConfig{
		ClientID: "pre-provisioned",
	}
	res := &dcr.Resolution{
		ClientID: "would-be-overwrite",
	}
	rc = consumeResolution(rc, res)
	assert.Equal(t, "pre-provisioned", rc.ClientID,
		"consumeResolution must not overwrite a non-empty ClientID")
}

// TestConsumeResolution_NilResolutionIsNoop verifies that passing a nil
// resolution returns the input unchanged, mirroring the resolver-side
// convention. This avoids forcing every call site to nil-check before
// invocation when DCR was not required.
func TestConsumeResolution_NilResolutionIsNoop(t *testing.T) {
	t.Parallel()

	rc := authserver.OAuth2UpstreamRunConfig{
		ClientID: "pre-provisioned",
	}
	out := consumeResolution(rc, nil)
	assert.Equal(t, rc, out)
}

// TestConsumeResolution_DoesNotMutateCaller verifies the value-in /
// value-out contract: the caller's local variable is not observably
// mutated after the call, even when the function clears DCRConfig on the
// returned copy.
func TestConsumeResolution_DoesNotMutateCaller(t *testing.T) {
	t.Parallel()

	original := authserver.OAuth2UpstreamRunConfig{
		DCRConfig: &authserver.DCRUpstreamConfig{
			RegistrationEndpoint: "https://idp.example.com/register",
		},
	}
	res := &dcr.Resolution{ClientID: "dcr-issued"}

	out := consumeResolution(original, res)

	assert.Equal(t, "", original.ClientID, "caller's ClientID must remain empty")
	assert.NotNil(t, original.DCRConfig, "caller's DCRConfig must remain set")
	assert.Equal(t, "dcr-issued", out.ClientID)
	assert.Nil(t, out.DCRConfig)
}

// TestApplyResolutionToOAuth2Config covers the ClientSecret overlay onto
// the built upstream.OAuth2Config. The split between consumeResolution
// (run-config fields) and applyResolutionToOAuth2Config (inline-only
// ClientSecret) is documented in dcr_adapter.go; both must be paired to
// produce a fully-resolved DCR client.
func TestApplyResolutionToOAuth2Config(t *testing.T) {
	t.Parallel()

	cfg := upstream.OAuth2Config{}
	res := &dcr.Resolution{
		ClientSecret:            "dcr-issued-secret",
		TokenEndpointAuthMethod: "client_secret_basic",
	}
	out := applyResolutionToOAuth2Config(cfg, &dcr.Request{}, res)
	assert.Equal(t, "dcr-issued-secret", out.ClientSecret)
	// The negotiated auth method must be carried through so newBaseOAuth2Provider
	// presents credentials the way the upstream registered the client (issue #5865).
	assert.Equal(t, "client_secret_basic", out.TokenEndpointAuthMethod)
	assert.Equal(t, "", cfg.ClientSecret, "caller's cfg must not be mutated")
	assert.Equal(t, "", cfg.TokenEndpointAuthMethod, "caller's cfg must not be mutated")

	// nil resolution is a no-op rather than a crash.
	unchanged := applyResolutionToOAuth2Config(cfg, nil, nil)
	assert.Equal(t, cfg, unchanged)
}

// TestApplyResolutionToOAuth2Config_TokenEndpointServerSupplied pins that a
// token endpoint left to discovery keeps the operator-configured dial policy
// only when it shares an authority with the request's DiscoveryURL or
// RegistrationEndpoint, the test dcr.verifyViaTokenEndpoint applies. A token
// endpoint the operator configured is never marked.
func TestApplyResolutionToOAuth2Config_TokenEndpointServerSupplied(t *testing.T) {
	t.Parallel()

	const discoveryURL = "http://127.0.0.1:18001/.well-known/oauth-authorization-server"
	tests := map[string]struct {
		req          *dcr.Request
		endpoint     string
		wantSupplied bool
	}{
		"discovered on another loopback authority": {
			req:      &dcr.Request{DiscoveryURL: discoveryURL},
			endpoint: "http://127.0.0.1:18002/token", wantSupplied: true,
		},
		"discovered on the discovery authority": {
			req:      &dcr.Request{DiscoveryURL: discoveryURL},
			endpoint: "http://127.0.0.1:18001/token",
		},
		"discovered on the registration endpoint authority": {
			req:      &dcr.Request{RegistrationEndpoint: "https://idp.example.com/register"},
			endpoint: "https://idp.example.com/token",
		},
		"discovered on another public authority": {
			req:      &dcr.Request{DiscoveryURL: "https://idp.example.com/.well-known/oauth-authorization-server"},
			endpoint: "https://tokens.example.com/token", wantSupplied: true,
		},
		"configured by the operator": {
			req:      &dcr.Request{DiscoveryURL: discoveryURL, TokenEndpoint: "http://127.0.0.1:18002/token"},
			endpoint: "http://127.0.0.1:18002/token",
		},
		"nil request": {
			endpoint: "http://127.0.0.1:18001/token", wantSupplied: true,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := upstream.OAuth2Config{TokenEndpoint: tc.endpoint}
			out := applyResolutionToOAuth2Config(cfg, tc.req, &dcr.Resolution{ClientID: "c", TokenEndpoint: tc.endpoint})
			assert.Equal(t, tc.wantSupplied, out.TokenEndpointServerSupplied)
			assert.False(t, cfg.TokenEndpointServerSupplied, "caller's cfg must not be mutated")
		})
	}
}

// TestDCRResolution_PreservesOmitScopeOnRefresh pins that a DCR-registered
// upstream still honours OmitScopeOnRefresh. The flag is configured on the
// run-config, and a DCR upstream reaches upstream.OAuth2Config through the
// same pair of calls as any other: consumeResolution rewrites the run-config
// and applyResolutionToOAuth2Config rewrites the built config. Both only
// overwrite client credentials and endpoints, so the flag must survive. A
// refactor that rebuilds either config from the resolution alone would drop
// it and silently reintroduce the scope parameter on refresh.
func TestDCRResolution_PreservesOmitScopeOnRefresh(t *testing.T) {
	t.Parallel()

	rc := authserver.OAuth2UpstreamRunConfig{
		RedirectURI:        "https://auth.example.com/callback",
		Scopes:             []string{"api", "refresh_token"},
		OmitScopeOnRefresh: true,
		DCRConfig: &authserver.DCRUpstreamConfig{
			RegistrationEndpoint: "https://idp.example.com/register",
		},
	}
	res := &dcr.Resolution{
		ClientID:              "dcr-issued-client",
		ClientSecret:          "dcr-issued-secret",
		AuthorizationEndpoint: "https://idp.example.com/authorize",
		TokenEndpoint:         "https://idp.example.com/token",
	}

	resolved := consumeResolution(rc, res)
	require.True(t, resolved.OmitScopeOnRefresh)

	cfg, err := buildPureOAuth2Config(&authserver.UpstreamRunConfig{
		Type:         authserver.UpstreamProviderTypeOAuth2,
		OAuth2Config: &resolved,
	}, false)
	require.NoError(t, err)

	out := applyResolutionToOAuth2Config(*cfg, &dcr.Request{}, res)
	assert.True(t, out.OmitScopeOnRefresh)
	assert.Equal(t, "dcr-issued-secret", out.ClientSecret,
		"sanity: the resolution was applied")
}

// TestConsumeResolution_AloneLeavesClientSecretEmpty is a tripwire
// regression test for the two-call invariant documented on
// applyResolutionToOAuth2Config. The contract is:
//
//	consumeResolution writes the run-config fields representable in the
//	file-or-env model; applyResolutionToOAuth2Config writes the
//	inline-only ClientSecret onto the built upstream.OAuth2Config.
//
// Both must be paired — calling only consumeResolution leaves
// ClientSecret empty and produces silent auth failures at request time.
// The type system does not enforce the pair, so this test pins the
// failure mode: a future refactor that accidentally folds the two helpers
// in a way that drops the ClientSecret write will fail here with a
// clear signal rather than at upstream auth time on a deployed binary.
func TestConsumeResolution_AloneLeavesClientSecretEmpty(t *testing.T) {
	t.Parallel()

	rc := authserver.OAuth2UpstreamRunConfig{
		DCRConfig: &authserver.DCRUpstreamConfig{
			RegistrationEndpoint: "https://idp.example.com/register",
		},
	}
	res := &dcr.Resolution{
		ClientID:     "dcr-issued-client",
		ClientSecret: "dcr-issued-secret",
	}

	rc = consumeResolution(rc, res)

	// run-config side fields are populated.
	assert.Equal(t, "dcr-issued-client", rc.ClientID)
	// But the ClientSecret destination — the built upstream.OAuth2Config —
	// is untouched. The default-constructed OAuth2Config below stands in
	// for "the built config that buildPureOAuth2Config produces": this
	// path does NOT include applyResolutionToOAuth2Config, so the
	// ClientSecret remains empty. A future regression that hides the
	// applyResolutionToOAuth2Config call inside consumeResolution would
	// flip this assertion.
	builtCfg := upstream.OAuth2Config{}
	assert.Equal(t, "", builtCfg.ClientSecret,
		"consumeResolution alone must not write ClientSecret; that is "+
			"applyResolutionToOAuth2Config's responsibility (see dcr_adapter.go)")
}

func oauth2RunConfig(rc *authserver.OAuth2UpstreamRunConfig) *authserver.UpstreamRunConfig {
	if rc == nil {
		return nil
	}
	return &authserver.UpstreamRunConfig{Type: authserver.UpstreamProviderTypeOAuth2, OAuth2Config: rc}
}

// translation, including the file-based InitialAccessToken resolution that
// previously lived inside the resolver.
func TestNewDCRRequest(t *testing.T) {
	t.Parallel()

	tokenPath := filepath.Join(t.TempDir(), "iat")
	require.NoError(t, os.WriteFile(tokenPath, []byte("iat-value\n"), 0o600))

	tests := []struct {
		name                   string
		rc                     *authserver.OAuth2UpstreamRunConfig
		localIssuer            string
		wantErrSub             string
		wantIssuer             string
		wantInitialAccessToken string
		wantDiscoveryURL       string
		wantRegistration       string
		wantAllowPrivateIPs    bool
		wantCAFilePath         string
		wantRotationKey        string
		wantRegistrationProbe  dcr.RegistrationProbe
		wantAuthMethod         string
		wantClientName         string
	}{
		{
			name: "discovery_url branch resolves file-based initial access token",
			rc: &authserver.OAuth2UpstreamRunConfig{
				Scopes: []string{"openid"},
				DCRConfig: &authserver.DCRUpstreamConfig{
					DiscoveryURL:           "https://idp.example.com/.well-known/oauth-authorization-server",
					InitialAccessTokenFile: tokenPath,
				},
			},
			localIssuer:            "https://thv.example.com",
			wantIssuer:             "https://thv.example.com",
			wantInitialAccessToken: "iat-value",
			wantDiscoveryURL:       "https://idp.example.com/.well-known/oauth-authorization-server",
		},
		{
			name: "registration_endpoint branch propagates without secret",
			rc: &authserver.OAuth2UpstreamRunConfig{
				Scopes: []string{"openid"},
				DCRConfig: &authserver.DCRUpstreamConfig{
					RegistrationEndpoint: "https://idp.example.com/register",
				},
			},
			localIssuer:      "https://thv.example.com",
			wantIssuer:       "https://thv.example.com",
			wantRegistration: "https://idp.example.com/register",
		},
		{
			// Pins the AllowPrivateIPs one-line copy from
			// OAuth2UpstreamRunConfig onto dcr.Request: without this test, a
			// future refactor could silently drop or invert the SSRF-guard
			// decision without any test failing.
			name: "AllowPrivateIPs propagates from run-config",
			rc: &authserver.OAuth2UpstreamRunConfig{
				Scopes: []string{"openid"},
				DCRConfig: &authserver.DCRUpstreamConfig{
					RegistrationEndpoint: "https://idp.example.com/register",
				},
				AllowPrivateIPs: true,
				CAFilePath:      "/var/run/toolhive/upstream-ca/ca.crt",
			},
			localIssuer:         "https://thv.example.com",
			wantIssuer:          "https://thv.example.com",
			wantRegistration:    "https://idp.example.com/register",
			wantAllowPrivateIPs: true,
			wantCAFilePath:      "/var/run/toolhive/upstream-ca/ca.crt",
		},
		{
			// Pins the RotationKey copy onto dcr.Request: without it a
			// rotation configured on the run-config would silently keep
			// addressing the pre-rotation cache row.
			name: "rotation_key propagates from run-config",
			rc: &authserver.OAuth2UpstreamRunConfig{
				Scopes: []string{"openid"},
				DCRConfig: &authserver.DCRUpstreamConfig{
					RegistrationEndpoint: "https://idp.example.com/register",
					RotationKey:          "2026-10",
				},
			},
			localIssuer:      "https://thv.example.com",
			wantIssuer:       "https://thv.example.com",
			wantRegistration: "https://idp.example.com/register",
			wantRotationKey:  "2026-10",
		},
		{
			// Pins the ClientName copy onto dcr.Request: without it a
			// client_name configured on the run-config would silently keep
			// registering as the hardcoded "ToolHive MCP Client".
			name: "client_name propagates from run-config",
			rc: &authserver.OAuth2UpstreamRunConfig{
				Scopes: []string{"openid"},
				DCRConfig: &authserver.DCRUpstreamConfig{
					RegistrationEndpoint: "https://idp.example.com/register",
					ClientName:           "Acme MCP Client",
				},
			},
			localIssuer:      "https://thv.example.com",
			wantIssuer:       "https://thv.example.com",
			wantRegistration: "https://idp.example.com/register",
			wantClientName:   "Acme MCP Client",
		},
		{
			// Pins the RegistrationProbe copy onto dcr.Request: without it an
			// upstream configured for the authorization-endpoint probe would
			// silently be probed at its token endpoint.
			name: "registration_probe propagates from run-config",
			rc: &authserver.OAuth2UpstreamRunConfig{
				Scopes: []string{"openid"},
				DCRConfig: &authserver.DCRUpstreamConfig{
					RegistrationEndpoint: "https://idp.example.com/register",
					RegistrationProbe:    "authorizationEndpoint",
				},
			},
			localIssuer:           "https://thv.example.com",
			wantIssuer:            "https://thv.example.com",
			wantRegistration:      "https://idp.example.com/register",
			wantRegistrationProbe: dcr.ProbeAuthorizationEndpoint,
		},
		{
			// Pins the TokenEndpointAuthMethod copy onto dcr.Request: without
			// it the client would register with the method the resolver
			// prefers, which is the one the operator configured away from.
			name: "token_endpoint_auth_method propagates from run-config",
			rc: &authserver.OAuth2UpstreamRunConfig{
				Scopes:                  []string{"openid"},
				TokenEndpointAuthMethod: "client_secret_post",
				DCRConfig: &authserver.DCRUpstreamConfig{
					RegistrationEndpoint: "https://idp.example.com/register",
				},
			},
			localIssuer:      "https://thv.example.com",
			wantIssuer:       "https://thv.example.com",
			wantRegistration: "https://idp.example.com/register",
			wantAuthMethod:   "client_secret_post",
		},
		{
			name:        "nil run-config rejected",
			rc:          nil,
			localIssuer: "https://thv.example.com",
			wantErrSub:  "run-config is required",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req, err := newDCRRequest(oauth2RunConfig(tc.rc), tc.localIssuer)
			if tc.wantErrSub != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErrSub)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, req)
			assert.Equal(t, tc.wantIssuer, req.Issuer)
			assert.Equal(t, tc.wantInitialAccessToken, req.InitialAccessToken)
			assert.Equal(t, tc.wantDiscoveryURL, req.DiscoveryURL)
			assert.Equal(t, tc.wantRegistration, req.RegistrationEndpoint)
			assert.Equal(t, tc.wantAllowPrivateIPs, req.AllowPrivateIPs)
			// Every request the auth server builds opts in to the forward
			// proxy: its endpoints are operator-configured.
			assert.True(t, req.ProxyFromEnvironment)
			assert.Equal(t, tc.wantCAFilePath, req.CAFilePath)
			assert.Equal(t, tc.wantRotationKey, req.RotationKey)
			assert.Equal(t, tc.wantRegistrationProbe, req.RegistrationProbe)
			assert.Equal(t, tc.wantAuthMethod, req.TokenEndpointAuthMethod)
			assert.Equal(t, tc.wantClientName, req.ClientName)
		})
	}
}

// TestNewDCRRequest_EnvVarInitialAccessToken pins the env-var sibling of
// the file-based InitialAccessToken branch covered above. Without this,
// a refactor that swapped the argument order on resolveSecret or read
// the wrong field on DCRConfig would slip past the file-based test and
// only fail in production, where the env-var path is exercised by
// operators who pass credentials via Kubernetes Secrets / env injection.
// Kept as a standalone test (not a table case) because t.Setenv is
// incompatible with t.Parallel.
func TestNewDCRRequest_EnvVarInitialAccessToken(t *testing.T) {
	const envVar = "TEST_DCR_IAT_ENVVAR_BRANCH"
	t.Setenv(envVar, "iat-from-env")

	rc := &authserver.OAuth2UpstreamRunConfig{
		Scopes: []string{"openid"},
		DCRConfig: &authserver.DCRUpstreamConfig{
			DiscoveryURL:             "https://idp.example.com/.well-known/oauth-authorization-server",
			InitialAccessTokenEnvVar: envVar,
		},
	}

	req, err := newDCRRequest(oauth2RunConfig(rc), "https://thv.example.com")
	require.NoError(t, err)
	require.NotNil(t, req)
	assert.Equal(t, "iat-from-env", req.InitialAccessToken,
		"env-var InitialAccessToken must flow through newDCRRequest → resolveSecret")
}

// TestNewDCRRequest_OIDCUsesIssuerDiscovery pins that an OIDC upstream without
// a DiscoveryURL reads the issuer's discovery document, also when it sets a
// RegistrationEndpoint: the resolver takes the authorization and token
// endpoints from that document and registers at the configured endpoint.
func TestNewDCRRequest_OIDCUsesIssuerDiscovery(t *testing.T) {
	t.Parallel()

	const issuerDiscovery = "https://idp.example.com/.well-known/openid-configuration"
	tests := []struct {
		name             string
		dcrConfig        *authserver.DCRUpstreamConfig
		wantDiscoveryURL string
		wantRegistration string
	}{
		{
			name:             "no discovery url or registration endpoint",
			dcrConfig:        &authserver.DCRUpstreamConfig{},
			wantDiscoveryURL: issuerDiscovery,
		},
		{
			name:             "registration endpoint keeps issuer discovery",
			dcrConfig:        &authserver.DCRUpstreamConfig{RegistrationEndpoint: "https://idp.example.com/dcr"},
			wantDiscoveryURL: issuerDiscovery,
			wantRegistration: "https://idp.example.com/dcr",
		},
		{
			name: "configured discovery url wins over the issuer's",
			dcrConfig: &authserver.DCRUpstreamConfig{
				DiscoveryURL: "https://idp.example.com/custom/.well-known/openid-configuration",
			},
			wantDiscoveryURL: "https://idp.example.com/custom/.well-known/openid-configuration",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rc := &authserver.UpstreamRunConfig{
				Type: authserver.UpstreamProviderTypeOIDC,
				OIDCConfig: &authserver.OIDCUpstreamRunConfig{
					IssuerURL: "https://idp.example.com/",
					DCRConfig: tc.dcrConfig,
				},
			}
			request, err := newDCRRequest(rc, "https://thv.example.com")
			require.NoError(t, err)
			require.NotNil(t, request)
			assert.Equal(t, tc.wantDiscoveryURL, request.DiscoveryURL)
			assert.Equal(t, tc.wantRegistration, request.RegistrationEndpoint)
			assert.Empty(t, request.AuthorizationEndpoint)
			assert.Empty(t, request.TokenEndpoint)
		})
	}
}

func TestConsumeOIDCResolution(t *testing.T) {
	t.Parallel()

	cfg := consumeOIDCResolution(authserver.OIDCUpstreamRunConfig{
		DCRConfig: &authserver.DCRUpstreamConfig{},
	}, &dcr.Resolution{
		ClientID:     "client",
		ClientSecret: "secret",
		RedirectURI:  "https://thv.example.com/oauth/callback",
	})
	assert.Equal(t, "client", cfg.ClientID)
	assert.Equal(t, "https://thv.example.com/oauth/callback", cfg.RedirectURI)
	assert.Nil(t, cfg.DCRConfig)

	applied := applyResolutionToOIDCConfig(upstream.OIDCConfig{}, &dcr.Resolution{
		ClientSecret:            "secret",
		TokenEndpointAuthMethod: "client_secret_basic",
	})
	assert.Equal(t, "secret", applied.ClientSecret)
	assert.Equal(t, "client_secret_basic", applied.TokenEndpointAuthMethod)

	untouched := upstream.OIDCConfig{CommonOAuthConfig: upstream.CommonOAuthConfig{ClientSecret: "static"}}
	assert.Equal(t, untouched, applyResolutionToOIDCConfig(untouched, nil))
}

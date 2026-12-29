// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package authserver_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corejose "github.com/stacklok/toolhive-core/jose"
	"github.com/stacklok/toolhive/pkg/authserver"
	authserverrunner "github.com/stacklok/toolhive/pkg/authserver/runner"
	servercrypto "github.com/stacklok/toolhive/pkg/authserver/server/crypto"
	"github.com/stacklok/toolhive/pkg/authserver/server/tokenexchange"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	storageredis "github.com/stacklok/toolhive/pkg/authserver/storage/redisstore"
	"github.com/stacklok/toolhive/pkg/oauthproto"
	"github.com/stacklok/toolhive/test/integration/authserver/helpers"
)

const (
	cfgAudienceA     = delegateAudience
	cfgRedirectURI   = "https://broker.example.com/callback"
	cfgIDJAGIssuer   = "https://idp.example.com"
	cfgSubject       = "testuser@example.com"
	cfgClientSecret  = "configured-client-secret-well-above-minimum-length"
	cfgBrokerID      = "configured-broker"
	cfgNoCodeID      = "configured-no-code"
	cfgExchangeOnly  = "configured-exchange-only"
	cfgLegacyID      = "legacy-delegate"
	cfgAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

// pinSigningKeys makes the server keep the same signing key and HMAC secret
// across restarts, which the default ephemeral ones do not.
func pinSigningKeys(t *testing.T) func(cfg *authserver.RunConfig) {
	t.Helper()
	keyDir := t.TempDir()
	signingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	encoded, err := x509.MarshalECPrivateKey(signingKey)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(keyDir, "signing-key.pem"),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: encoded}), 0o600))
	hmacFile := writeSecretFile(t, "stable-hmac-secret-value-longer-than-32-bytes")
	return func(cfg *authserver.RunConfig) {
		cfg.SigningKeyConfig = &authserver.SigningKeyRunConfig{KeyDir: keyDir, SigningKeyFile: "signing-key.pem"}
		cfg.HMACSecretFiles = []string{hmacFile}
	}
}

type assertionKey struct {
	private *ecdsa.PrivateKey
	keyID   string
}

func newAssertionKey(t *testing.T, keyID string) assertionKey {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return assertionKey{private: private, keyID: keyID}
}

// writeJWKS writes the public half of keys to path as a JWKS document, each
// key carrying alg ES256.
func writeJWKS(t *testing.T, path string, keys ...assertionKey) {
	t.Helper()
	writeJWKSWithAlg(t, path, "ES256", keys...)
}

// writeJWKSWithoutAlg is writeJWKS with no alg member on the keys.
func writeJWKSWithoutAlg(t *testing.T, path string, keys ...assertionKey) {
	t.Helper()
	writeJWKSWithAlg(t, path, "", keys...)
}

// writeJWKSWithAlg writes the public half of keys to path, setting alg on each
// key, or omitting it when alg is empty.
func writeJWKSWithAlg(t *testing.T, path, alg string, keys ...assertionKey) {
	t.Helper()
	set := jose.JSONWebKeySet{}
	for _, k := range keys {
		set.Keys = append(set.Keys, jose.JSONWebKey{
			Key: &k.private.PublicKey, KeyID: k.keyID, Use: "sig", Algorithm: alg,
		})
	}
	data, err := json.Marshal(set)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data, 0o600))
}

func writeSecretFile(t *testing.T, secret string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(path, []byte(secret), 0o600))
	return path
}

// clientAuth authenticates a token request with a secret (HTTP Basic) or a
// private_key_jwt assertion.
type clientAuth struct {
	clientID string
	secret   string
	key      *assertionKey
	// emptyBasic sends HTTP Basic with an empty secret.
	emptyBasic bool
}

type tokenResult struct {
	status int
	header http.Header
	body   map[string]any
	raw    []byte // the response body as received
}

// details returns the raw bytes of the response body's authorization_details
// member, nil when the member is absent.
func (r tokenResult) details(t *testing.T) json.RawMessage {
	t.Helper()
	var members map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(r.raw, &members), string(r.raw))
	return members["authorization_details"]
}

func (r tokenResult) str(t *testing.T, key string) string {
	t.Helper()
	value, ok := r.body[key].(string)
	require.True(t, ok, "%s missing in %v", key, r.body)
	return value
}

// newIsolatedHTTPClient returns an HTTP client backed by a dedicated
// transport with keep-alive disabled so parallel httptest.Server.Close calls
// (which drain http.DefaultTransport) cannot break requests in this package.
func newIsolatedHTTPClient(checkRedirect func(*http.Request, []*http.Request) error) *http.Client {
	return &http.Client{
		Timeout:       10 * time.Second,
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: checkRedirect,
	}
}

func postToken(t *testing.T, serverURL string, auth clientAuth, values url.Values) tokenResult {
	t.Helper()
	return postTokenWithHeader(t, serverURL, auth, values, nil)
}

// postTokenWithHeader is postToken with extra request headers.
func postTokenWithHeader(t *testing.T, serverURL string, auth clientAuth, values url.Values, header http.Header) tokenResult {
	t.Helper()
	form := url.Values{}
	for k, v := range values {
		form[k] = append([]string(nil), v...)
	}
	if auth.key != nil {
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: auth.key.private},
			(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", auth.key.keyID))
		require.NoError(t, err)
		now := time.Now()
		assertion, err := jwt.Signed(signer).Claims(jwt.Claims{
			Issuer: auth.clientID, Subject: auth.clientID, Audience: jwt.Audience{serverURL},
			ID: fmt.Sprintf("jti-%d", time.Now().UnixNano()), IssuedAt: jwt.NewNumericDate(now),
			Expiry: jwt.NewNumericDate(now.Add(time.Minute)),
		}).Serialize()
		require.NoError(t, err)
		form.Set("client_id", auth.clientID)
		form.Set("client_assertion_type", cfgAssertionType)
		form.Set("client_assertion", assertion)
	}
	request, err := http.NewRequest(http.MethodPost, serverURL+"/oauth/token", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for name, values := range header {
		for _, value := range values {
			request.Header.Add(name, value)
		}
	}
	if auth.secret != "" || auth.emptyBasic {
		request.SetBasicAuth(auth.clientID, auth.secret)
	}
	response, err := newIsolatedHTTPClient(nil).Do(request)
	require.NoError(t, err)
	defer func() {
		_, _ = io.Copy(io.Discard, response.Body)
		require.NoError(t, response.Body.Close())
	}()
	raw, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	var body map[string]any
	require.NoError(t, json.Unmarshal(raw, &body), string(raw))
	return tokenResult{status: response.StatusCode, header: response.Header, body: body, raw: raw}
}

// authorizeProbe sends an authorization request without following redirects and
// returns the status and the "error" the server reports, if any.
func authorizeProbe(t *testing.T, serverURL, clientID string) (int, string) {
	t.Helper()
	query := url.Values{
		"client_id": {clientID}, "redirect_uri": {cfgRedirectURI}, "response_type": {"code"},
		"scope": {"openid profile"}, "state": {"probe-state"}, "resource": {cfgAudienceA},
		"code_challenge":        {servercrypto.ComputePKCEChallenge(servercrypto.GeneratePKCEVerifier())},
		"code_challenge_method": {"S256"},
	}
	response, err := newIsolatedHTTPClient(func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}).Get(serverURL + "/oauth/authorize?" + query.Encode())
	require.NoError(t, err)
	defer func() {
		_, _ = io.Copy(io.Discard, response.Body)
		require.NoError(t, response.Body.Close())
	}()
	if response.StatusCode >= http.StatusMultipleChoices && response.StatusCode < http.StatusBadRequest {
		location, err := response.Location()
		require.NoError(t, err)
		return response.StatusCode, location.Query().Get("error")
	}
	var body map[string]any
	if json.NewDecoder(response.Body).Decode(&body) == nil {
		code, _ := body["error"].(string)
		return response.StatusCode, code
	}
	return response.StatusCode, ""
}

func newRedisStorage(t *testing.T, mr *miniredis.Miniredis) storage.Storage {
	t.Helper()
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return storageredis.NewRedisStorageWithClient(client, "cfgclient:{test}:")
}

func newStorageForBackend(t *testing.T, backend string) storage.Storage {
	t.Helper()
	if backend == "redis" {
		return newRedisStorage(t, miniredis.RunT(t))
	}
	stor := storage.NewMemoryStorage()
	t.Cleanup(func() { _ = stor.Close() })
	return stor
}

// configuredClients configures the scopes, the one allowed audience and the
// given delegate clients.
func configuredClients(clients ...authserver.DelegateClientRunConfig) func(*authserver.RunConfig) {
	return func(cfg *authserver.RunConfig) {
		cfg.ScopesSupported = []string{"openid", "profile", "offline_access"}
		cfg.AllowedAudiences = []string{cfgAudienceA}
		cfg.InboundGrants = &authserver.InboundGrantsRunConfig{
			TokenExchange: &authserver.TokenExchangeInboundGrantRunConfig{DelegateClients: clients},
		}
	}
}

func brokerClient(jwksFile string) authserver.DelegateClientRunConfig {
	return authserver.DelegateClientRunConfig{
		ClientID:                    cfgBrokerID,
		TokenEndpointAuthMethod:     oauthproto.TokenEndpointAuthMethodPrivateKeyJWT,
		JWKSFile:                    jwksFile,
		TokenEndpointAuthSigningAlg: "ES256",
		GrantTypes: []string{
			oauthproto.GrantTypeAuthorizationCode, oauthproto.GrantTypeRefreshToken, oauthproto.GrantTypeTokenExchange,
		},
		RedirectURIs:  []string{cfgRedirectURI},
		Scopes:        []string{"openid", "profile", "offline_access"},
		Audiences:     []string{cfgAudienceA},
		TokenExchange: anySelfIssuedSubjectTokens(),
	}
}

// secretClient builds a client-secret delegate client. A client with grants
// must declare its trust mode, so it gets an explicit any, which keeps the
// blanket trust these tests were written against.
func secretClient(t *testing.T, id string, grants []string) authserver.DelegateClientRunConfig {
	t.Helper()
	client := authserver.DelegateClientRunConfig{
		ClientID: id, ClientSecretFile: writeSecretFile(t, cfgClientSecret), GrantTypes: grants,
		Scopes: []string{"openid", "profile"}, Audiences: []string{cfgAudienceA},
	}
	if len(grants) > 0 {
		client.TokenExchange = anySelfIssuedSubjectTokens()
	}
	return client
}

func anySelfIssuedSubjectTokens() *authserver.DelegateClientTokenExchange {
	return &authserver.DelegateClientTokenExchange{
		SelfIssuedSubjectTokens: authserver.SelfIssuedSubjectTokensAny,
	}
}

// login logs clientID in with the broker's redirect URI, audience and scopes.
func login(t *testing.T, serverURL, clientID string) (string, string) {
	t.Helper()
	return loginWith(t, serverURL, clientID, cfgRedirectURI, cfgAudienceA, "openid profile offline_access")
}

// loginWith drives authorize, consent and the upstream callback for the given
// client, and returns the authorization code with the PKCE verifier that
// redeems it. The mock upstream is not visited: its code is fixed, so the
// callback is driven directly.
func loginWith(t *testing.T, serverURL, clientID, redirectURI, resource, scope string) (string, string) {
	t.Helper()
	locationOf := func(response *http.Response) *url.URL {
		t.Helper()
		defer func() { require.NoError(t, response.Body.Close()) }()
		require.Equal(t, http.StatusSeeOther, response.StatusCode)
		location, err := response.Location()
		require.NoError(t, err)
		return location
	}

	browser := helpers.NewOAuthClient(serverURL)
	verifier := servercrypto.GeneratePKCEVerifier()
	page, err := browser.StartAuthorization(url.Values{
		"client_id": {clientID}, "redirect_uri": {redirectURI}, "response_type": {"code"},
		"scope": {scope}, "state": {"login-state"}, "resource": {resource},
		"code_challenge":        {servercrypto.ComputePKCEChallenge(verifier)},
		"code_challenge_method": {"S256"},
	})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, page.StatusCode)
	approved, err := browser.ApproveConsent(page, serverURL)
	require.NoError(t, err)
	require.NoError(t, page.Body.Close())
	upstreamState := locationOf(approved).Query().Get("state")

	callback, err := browser.Callback("/oauth/callback", "mock-auth-code", upstreamState)
	require.NoError(t, err)
	done := locationOf(callback)
	require.Equal(t, "login-state", done.Query().Get("state"))
	code := done.Query().Get("code")
	require.NotEmpty(t, code)
	return code, verifier
}

func TestConfiguredClientsThroughEmbeddedAuthServer(t *testing.T) {
	t.Parallel()

	for _, backend := range []string{"memory", "redis"} {
		t.Run(backend, func(t *testing.T) {
			t.Parallel()
			runConfiguredClientFlows(t, backend)
		})
	}
}

// TestKeyOnlyDelegateAdvertisesOnlyPrivateKeyJWT pins that a deployment whose
// only configured client authenticates with private_key_jwt does not advertise
// the client_secret_* methods, because no client can use them.
func TestKeyOnlyDelegateAdvertisesOnlyPrivateKeyJWT(t *testing.T) {
	t.Parallel()

	jwksFile := filepath.Join(t.TempDir(), "broker.jwks")
	writeJWKS(t, jwksFile, newAssertionKey(t, "broker-key"))
	srv, _, _, _ := startEmbeddedAuthServer(t, func(cfg *authserver.RunConfig, _ string) {
		configuredClients(brokerClient(jwksFile))(cfg)
	}, newStorageForBackend(t, "memory"))

	for _, path := range []string{"/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"} {
		metadata := fetchDiscoveryAt(t, srv.URL+path)
		assert.Equal(t, []string{
			oauthproto.TokenEndpointAuthMethodNone,
			oauthproto.TokenEndpointAuthMethodPrivateKeyJWT,
		}, metadata.TokenEndpointAuthMethodsSupported, path)
		assert.Contains(t, metadata.TokenEndpointAuthSigningAlgValuesSupported, "ES256", path)
	}
}

// fetchDiscovery returns the authorization server metadata served by serverURL.
func fetchDiscovery(t *testing.T, serverURL string) oauthproto.AuthorizationServerMetadata {
	t.Helper()
	return fetchDiscoveryAt(t, serverURL+"/.well-known/oauth-authorization-server")
}

func fetchDiscoveryAt(t *testing.T, discoveryURL string) oauthproto.AuthorizationServerMetadata {
	t.Helper()
	response, err := newIsolatedHTTPClient(nil).Get(discoveryURL)
	require.NoError(t, err)
	defer func() { require.NoError(t, response.Body.Close()) }()
	require.Equal(t, http.StatusOK, response.StatusCode)
	var metadata oauthproto.AuthorizationServerMetadata
	require.NoError(t, json.NewDecoder(response.Body).Decode(&metadata))
	return metadata
}

func runConfiguredClientFlows(t *testing.T, backend string) {
	t.Helper()
	brokerKey := newAssertionKey(t, "broker-key")
	jwksFile := filepath.Join(t.TempDir(), "broker.jwks")
	writeJWKS(t, jwksFile, brokerKey)

	idpKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwksServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key: &idpKey.PublicKey, KeyID: "idp-key", Use: "sig", Algorithm: string(jose.RS256),
		}}})
	}))
	t.Cleanup(jwksServer.Close)

	clients := configuredClients(
		brokerClient(jwksFile),
		secretClient(t, cfgNoCodeID, []string{oauthproto.GrantTypeTokenExchange, oauthproto.GrantTypeJWTBearer}),
		secretClient(t, cfgExchangeOnly, []string{oauthproto.GrantTypeTokenExchange}),
		secretClient(t, cfgLegacyID, nil),
	)
	srv, issuer, embedded, _ := startEmbeddedAuthServer(t, func(cfg *authserver.RunConfig, issuer string) {
		clients(cfg)
		cfg.InboundGrants.JWTBearer = &authserver.JWTBearerInboundGrantRunConfig{
			IssuerPolicies: []authserver.JWTBearerIssuerPolicyRunConfig{{
				IssuerRef: "mock-idp", MaxAssertionAge: "5m",
				SubjectBindings: []tokenexchange.JWTBearerSubjectBinding{{
					Subject: cfgSubject, AllowedResources: []string{cfgAudienceA},
				}},
				AcceptedAudiences: []string{issuer + "/oauth/token"},
			}},
		}
		cfg.TrustedIssuers = []tokenexchange.TrustedIssuer{{
			Name: "mock-idp", IssuerURL: cfgIDJAGIssuer, JWKSURL: jwksServer.URL,
			InsecureAllowHTTP: true, AllowPrivateIPs: true,
		}}
	}, newStorageForBackend(t, backend))

	t.Run("discovery advertises secret and private_key_jwt methods", func(t *testing.T) {
		metadata := fetchDiscovery(t, srv.URL)
		assert.Equal(t, []string{
			oauthproto.TokenEndpointAuthMethodNone,
			oauthproto.TokenEndpointAuthMethodClientSecretBasic,
			oauthproto.TokenEndpointAuthMethodClientSecretPost,
			oauthproto.TokenEndpointAuthMethodPrivateKeyJWT,
		}, metadata.TokenEndpointAuthMethodsSupported)
		assert.Contains(t, metadata.TokenEndpointAuthSigningAlgValuesSupported, "ES256")
	})

	t.Run("discovery advertises ID-JAG grant profile on both endpoints", func(t *testing.T) {
		for _, path := range []string{oauthproto.WellKnownOAuthServerPath, oauthproto.WellKnownOIDCPath} {
			metadata := fetchDiscoveryAt(t, srv.URL+path)
			assert.Contains(t, metadata.GrantTypesSupported, oauthproto.GrantTypeJWTBearer, path)
			assert.Equal(t, []string{oauthproto.GrantProfileIDJAG}, metadata.AuthorizationGrantProfilesSupported, path)
		}
	})

	t.Run("authorize fails before upstream login without authorization_code", func(t *testing.T) {
		for _, clientID := range []string{cfgNoCodeID, cfgExchangeOnly} {
			status, code := authorizeProbe(t, srv.URL, clientID)
			assert.Equal(t, http.StatusUnauthorized, status, clientID)
			assert.Equal(t, "invalid_client", code, clientID)
		}
	})

	t.Run("private_key_jwt client logs in and refreshes", func(t *testing.T) {
		code, verifier := login(t, srv.URL, cfgBrokerID)
		auth := clientAuth{clientID: cfgBrokerID, key: &brokerKey}
		tokens := postToken(t, srv.URL, auth, url.Values{
			"grant_type": {oauthproto.GrantTypeAuthorizationCode}, "code": {code},
			"redirect_uri": {cfgRedirectURI}, "code_verifier": {verifier},
		})
		require.Equal(t, http.StatusOK, tokens.status, tokens.body)
		assert.Equal(t, []any{cfgAudienceA}, accessTokenClaims(t, embedded, tokens.str(t, "access_token"))["aud"])

		refreshed := postToken(t, srv.URL, auth, url.Values{
			"grant_type": {oauthproto.GrantTypeRefreshToken}, "refresh_token": {tokens.str(t, "refresh_token")},
		})
		require.Equal(t, http.StatusOK, refreshed.status, refreshed.body)
		assert.Equal(t, []any{cfgAudienceA}, accessTokenClaims(t, embedded, refreshed.str(t, "access_token"))["aud"])
	})

	t.Run("ID-JAG honors explicit grants only", func(t *testing.T) {
		redeem := func(clientID, jti string) tokenResult {
			assertion := signIDJAGAssertion(t, idpKey, issuer, clientID, jti)
			return postToken(t, srv.URL, clientAuth{clientID: clientID, secret: cfgClientSecret}, url.Values{
				"grant_type": {oauthproto.GrantTypeJWTBearer}, "assertion": {assertion}, "resource": {cfgAudienceA},
			})
		}
		refused := redeem(cfgExchangeOnly, "jti-exchange-only")
		assert.Equal(t, http.StatusBadRequest, refused.status, refused.body)
		assert.Equal(t, "unauthorized_client", refused.body["error"])

		explicit := redeem(cfgNoCodeID, "jti-explicit")
		assert.Equal(t, http.StatusOK, explicit.status, explicit.body)

		legacy := redeem(cfgLegacyID, "jti-legacy")
		assert.Equal(t, http.StatusOK, legacy.status, legacy.body)
	})

	t.Run("private_key_jwt client cannot authenticate without its assertion", func(t *testing.T) {
		for name, auth := range map[string]clientAuth{
			"client_id only":          {clientID: cfgBrokerID},
			"basic with empty secret": {clientID: cfgBrokerID, emptyBasic: true},
		} {
			result := postToken(t, srv.URL, auth, url.Values{
				"grant_type":         {oauthproto.GrantTypeTokenExchange},
				"client_id":          {cfgBrokerID},
				"subject_token":      {signedSubjectTokenWithScopes(t, embedded, issuer, cfgBrokerID, "openid profile")},
				"subject_token_type": {oauthproto.TokenTypeAccessToken},
				"scope":              {"openid profile"}, "audience": {cfgAudienceA},
			})
			assert.Equal(t, http.StatusUnauthorized, result.status, "%s: %v", name, result.body)
			assert.Equal(t, "invalid_client", result.body["error"], name)
		}
	})
}

func TestConfiguredLoginClientConsentExemptStartsOnBothBackends(t *testing.T) {
	t.Parallel()

	for _, backend := range []string{"memory", "redis"} {
		t.Run(backend, func(t *testing.T) {
			t.Parallel()
			jwksFile := filepath.Join(t.TempDir(), "broker.jwks")
			writeJWKS(t, jwksFile, newAssertionKey(t, "broker-key"))

			clients := configuredClients(brokerClient(jwksFile))
			srv, _, _, _ := startEmbeddedAuthServer(t, func(cfg *authserver.RunConfig, _ string) {
				clients(cfg)
				// Consent exemption requires an HTTPS issuer.
				cfg.Issuer = "https://auth.example.com"
				cfg.Upstreams[0].OAuth2Config.RedirectURI = cfg.Issuer + "/oauth/callback"
			}, newStorageForBackend(t, backend),
				authserverrunner.WithConsentExemptClientIDs([]string{cfgBrokerID}))

			status, code := authorizeProbe(t, srv.URL, cfgBrokerID)
			assert.Contains(t, []int{http.StatusFound, http.StatusSeeOther}, status,
				"an exempt client is redirected to upstream login instead of seeing the consent page")
			assert.Empty(t, code)
		})
	}
}

// TestConfiguredPrivateKeyJWTClientKeepsIDAcrossKeyRotation covers rotating the
// JWKS file between restarts over shared storage: old key only, then the
// overlap where both keys are accepted, then new key only, where the old key is
// refused.
func TestConfiguredPrivateKeyJWTClientKeepsIDAcrossKeyRotation(t *testing.T) {
	t.Parallel()

	pin := pinSigningKeys(t)
	mr := miniredis.RunT(t)
	oldKey, newKey := newAssertionKey(t, "old-key"), newAssertionKey(t, "new-key")
	jwksFile := filepath.Join(t.TempDir(), "broker.jwks")

	type running struct {
		url      string
		issuer   string
		embedded *authserverrunner.EmbeddedAuthServer
		stop     func()
	}
	start := func() running {
		clients := configuredClients(brokerClient(jwksFile))
		srv, issuer, embedded, stop := startEmbeddedAuthServer(t, func(cfg *authserver.RunConfig, _ string) {
			clients(cfg)
			pin(cfg)
		}, newRedisStorage(t, mr))
		return running{url: srv.URL, issuer: issuer, embedded: embedded, stop: stop}
	}
	exchange := func(srv running, key assertionKey) tokenResult {
		return postToken(t, srv.url, clientAuth{clientID: cfgBrokerID, key: &key}, url.Values{
			"grant_type":         {oauthproto.GrantTypeTokenExchange},
			"subject_token":      {signedSubjectTokenWithScopes(t, srv.embedded, srv.issuer, cfgBrokerID, "openid profile")},
			"subject_token_type": {oauthproto.TokenTypeAccessToken},
			"scope":              {"openid profile"}, "audience": {cfgAudienceA},
		})
	}

	writeJWKS(t, jwksFile, oldKey)
	srv := start()
	require.Equal(t, http.StatusOK, exchange(srv, oldKey).status)
	srv.stop()

	writeJWKS(t, jwksFile, oldKey, newKey)
	srv = start()
	assert.Equal(t, http.StatusOK, exchange(srv, oldKey).status, "old key is accepted during the overlap")
	assert.Equal(t, http.StatusOK, exchange(srv, newKey).status, "new key is accepted during the overlap")
	srv.stop()

	writeJWKS(t, jwksFile, newKey)
	srv = start()
	assert.Equal(t, http.StatusOK, exchange(srv, newKey).status, "new key is accepted under the same client_id")
	refused := exchange(srv, oldKey)
	assert.Equal(t, http.StatusUnauthorized, refused.status, refused.body)
	assert.Equal(t, "invalid_client", refused.body["error"])
}

// TestConfiguredPrivateKeyJWTClientDerivesAlgorithmFromKey pins that a
// private_key_jwt client with no token_endpoint_auth_signing_alg, whose JWKS
// key carries no alg, authenticates with ES256, the algorithm its P-256 key
// implies.
func TestConfiguredPrivateKeyJWTClientDerivesAlgorithmFromKey(t *testing.T) {
	t.Parallel()

	brokerKey := newAssertionKey(t, "broker-key")
	jwksFile := filepath.Join(t.TempDir(), "broker.jwks")
	writeJWKSWithoutAlg(t, jwksFile, brokerKey)

	client := brokerClient(jwksFile)
	client.TokenEndpointAuthSigningAlg = ""
	srv, issuer, embedded, _ := startEmbeddedAuthServer(t, func(cfg *authserver.RunConfig, _ string) {
		configuredClients(client)(cfg)
	}, newStorageForBackend(t, "memory"))

	result := postToken(t, srv.URL, clientAuth{clientID: cfgBrokerID, key: &brokerKey}, url.Values{
		"grant_type":         {oauthproto.GrantTypeTokenExchange},
		"subject_token":      {signedSubjectTokenWithScopes(t, embedded, issuer, cfgBrokerID, "openid profile")},
		"subject_token_type": {oauthproto.TokenTypeAccessToken},
		"scope":              {"openid profile"}, "audience": {cfgAudienceA},
	})
	require.Equal(t, http.StatusOK, result.status, result.body)
}

// TestConfiguredLoginClientRefreshTokenSurvivesRemovalAndReAdd pins that a
// refresh token issued to a configured login client is refused while the
// client is absent from the config and works again once the same ID is added
// back, because the token lives in shared storage keyed by client ID.
func TestConfiguredLoginClientRefreshTokenSurvivesRemovalAndReAdd(t *testing.T) {
	t.Parallel()

	pin := pinSigningKeys(t)
	mr := miniredis.RunT(t)
	brokerKey := newAssertionKey(t, "broker-key")
	jwksFile := filepath.Join(t.TempDir(), "broker.jwks")
	writeJWKS(t, jwksFile, brokerKey)
	auth := clientAuth{clientID: cfgBrokerID, key: &brokerKey}

	start := func(clients ...authserver.DelegateClientRunConfig) (string, func()) {
		configure := configuredClients(clients...)
		srv, _, _, stop := startEmbeddedAuthServer(t, func(cfg *authserver.RunConfig, _ string) {
			configure(cfg)
			pin(cfg)
		}, newRedisStorage(t, mr))
		return srv.URL, stop
	}
	refresh := func(serverURL, token string) tokenResult {
		return postToken(t, serverURL, auth, url.Values{
			"grant_type": {oauthproto.GrantTypeRefreshToken}, "refresh_token": {token},
		})
	}

	serverURL, stop := start(brokerClient(jwksFile))
	code, verifier := login(t, serverURL, cfgBrokerID)
	tokens := postToken(t, serverURL, auth, url.Values{
		"grant_type": {oauthproto.GrantTypeAuthorizationCode}, "code": {code},
		"redirect_uri": {cfgRedirectURI}, "code_verifier": {verifier},
	})
	require.Equal(t, http.StatusOK, tokens.status, tokens.body)
	refreshToken := tokens.str(t, "refresh_token")
	stop()

	serverURL, stop = start()
	removed := refresh(serverURL, refreshToken)
	assert.Equal(t, http.StatusUnauthorized, removed.status, removed.body)
	assert.Equal(t, "invalid_client", removed.body["error"])
	stop()

	serverURL, _ = start(brokerClient(jwksFile))
	afterReAdd := refresh(serverURL, refreshToken)
	assert.Equal(t, http.StatusOK, afterReAdd.status, afterReAdd.body)
}

func accessTokenClaims(t *testing.T, embedded *authserverrunner.EmbeddedAuthServer, raw string) map[string]any {
	t.Helper()
	signingKey, err := embedded.KeyProvider().SigningKey(t.Context())
	require.NoError(t, err)
	parsed, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(signingKey.Algorithm)})
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, parsed.Claims(signingKey.Key.Public(), &claims))
	return claims
}

func signIDJAGAssertion(t *testing.T, key *rsa.PrivateKey, issuer, clientID, jti string) string {
	t.Helper()
	return signAssertionOfType(t, key, corejose.JWTTypeIDJAG, issuer, clientID, jti)
}

// signAssertionOfType signs a trusted-issuer assertion with the given JOSE typ:
// oauth-id-jag+jwt for an ID-JAG, JWT for a plain RFC 7523 assertion.
func signAssertionOfType(t *testing.T, key *rsa.PrivateKey, typ, issuer, clientID, jti string) string {
	t.Helper()
	return signAssertionClaims(t, key, typ, jwt.Claims{
		Issuer: cfgIDJAGIssuer, Audience: jwt.Audience{issuer + "/oauth/token"}, ID: jti,
	}, map[string]any{"client_id": clientID})
}

// signAssertionClaims signs an assertion with the given JOSE typ, registered
// claims and extra claims. It fills in sub (cfgSubject) when empty, and iat
// and a two-minute exp.
func signAssertionClaims(
	t *testing.T, key *rsa.PrivateKey, typ string, claims jwt.Claims, extra map[string]any,
) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", "idp-key"))
	require.NoError(t, err)
	now := time.Now()
	if claims.Subject == "" {
		claims.Subject = cfgSubject
	}
	claims.IssuedAt = jwt.NewNumericDate(now)
	claims.Expiry = jwt.NewNumericDate(now.Add(2 * time.Minute))
	assertion, err := jwt.Signed(signer).Claims(claims).Claims(extra).Serialize()
	require.NoError(t, err)
	return assertion
}

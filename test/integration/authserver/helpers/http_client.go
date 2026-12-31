// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package helpers

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// OAuthClient provides helper methods for testing OAuth flows.
type OAuthClient struct {
	httpClient *http.Client
	baseURL    string
	// bindingCookies holds the cookies the auth server set on its redirects to
	// an upstream. /oauth/callback only completes a leg for the browser that
	// started it, so this client plays that browser: it remembers every cookie
	// from StartAuthorization and Callback and sends them on the next Callback.
	// Cookies are kept by name rather than in a cookie jar so an https-issuer
	// Secure cookie still travels to a plain http test server.
	bindingCookies map[string]*http.Cookie
}

// NewOAuthClient creates an HTTP client configured for OAuth testing.
// The client does NOT follow redirects automatically, allowing tests to
// verify redirect behavior.
func NewOAuthClient(baseURL string) *OAuthClient {
	return &OAuthClient{
		baseURL: baseURL,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
			// A dedicated transport with keep-alive disabled avoids sharing
			// http.DefaultTransport: every httptest.Server.Close in parallel
			// tests calls CloseIdleConnections on http.DefaultTransport, which
			// can break a pooled connection this client reuses across OAuth
			// legs. Disabling keep-alive also avoids leaking idle connections
			// without requiring callers to close the client.
			Transport: &http.Transport{DisableKeepAlives: true},
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				// Don't follow redirects - we want to inspect them
				return http.ErrUseLastResponse
			},
		},
		bindingCookies: make(map[string]*http.Cookie),
	}
}

// GetJWKS fetches the JWKS endpoint and returns the parsed response.
func (c *OAuthClient) GetJWKS() (map[string]interface{}, int, error) {
	resp, err := c.httpClient.Get(c.baseURL + "/.well-known/jwks.json")
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}

	var result map[string]interface{}
	if resp.StatusCode == http.StatusOK {
		if err = json.Unmarshal(body, &result); err != nil {
			return nil, resp.StatusCode, err
		}
	}

	return result, resp.StatusCode, nil
}

// GetOAuthDiscovery fetches the OAuth Authorization Server Metadata endpoint.
func (c *OAuthClient) GetOAuthDiscovery() (map[string]interface{}, int, error) {
	resp, err := c.httpClient.Get(c.baseURL + "/.well-known/oauth-authorization-server")
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}

	var result map[string]interface{}
	if resp.StatusCode == http.StatusOK {
		if err = json.Unmarshal(body, &result); err != nil {
			return nil, resp.StatusCode, err
		}
	}

	return result, resp.StatusCode, nil
}

// GetOIDCDiscovery fetches the OIDC Discovery endpoint.
func (c *OAuthClient) GetOIDCDiscovery() (map[string]interface{}, int, error) {
	resp, err := c.httpClient.Get(c.baseURL + "/.well-known/openid-configuration")
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}

	var result map[string]interface{}
	if resp.StatusCode == http.StatusOK {
		if err = json.Unmarshal(body, &result); err != nil {
			return nil, resp.StatusCode, err
		}
	}

	return result, resp.StatusCode, nil
}

// StartAuthorization initiates the OAuth authorization flow.
// Returns the HTTP response including the redirect location.
func (c *OAuthClient) StartAuthorization(params url.Values) (*http.Response, error) {
	authURL := c.baseURL + "/oauth/authorize?" + params.Encode()
	resp, err := c.httpClient.Get(authURL)
	if err != nil {
		return nil, err
	}
	c.rememberCookies(resp)
	return resp, nil
}

// ApproveConsent submits the consent page using the browser-binding cookies
// from the authorization response, then remembers the upstream binding cookie.
func (c *OAuthClient) ApproveConsent(page *http.Response, origin string) (*http.Response, error) {
	body, err := io.ReadAll(page.Body)
	if err != nil {
		return nil, err
	}
	_, rest, ok := strings.Cut(string(body), `name="handle" value="`)
	if !ok {
		return nil, errors.New("consent handle missing")
	}
	handle, _, ok := strings.Cut(rest, `"`)
	if !ok || handle == "" {
		return nil, errors.New("consent handle missing")
	}
	form := url.Values{"handle": {handle}, "decision": {"approve"}}
	req, err := http.NewRequest(http.MethodPost, c.baseURL+"/oauth/consent", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", origin)
	for _, cookie := range page.Cookies() {
		req.AddCookie(cookie)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	c.rememberCookies(resp)
	return resp, nil
}

// Callback drives the upstream callback leg: GET route (the callback route of
// the upstream that answers, /oauth/callback or /oauth/callback/{name}) with
// the given code and internal state, carrying the browser-binding cookies remembered from
// the earlier legs. The client does not follow redirects, so the returned
// response exposes what the server issues — an onward redirect to the next
// upstream, or a redirect back to the client with an authorization code.
func (c *OAuthClient) Callback(route, code, state string) (*http.Response, error) {
	params := url.Values{"code": {code}, "state": {state}}
	req, err := http.NewRequest(http.MethodGet, c.baseURL+route+"?"+params.Encode(), nil)
	if err != nil {
		return nil, err
	}
	for _, cookie := range c.bindingCookies {
		req.AddCookie(cookie)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	c.rememberCookies(resp)
	return resp, nil
}

// ReturnFromUpstream drives the upstream callback leg the way an honest
// upstream answers authorizeURL, the authorization request the auth server
// sent it: it returns the browser to the path of that request's redirect_uri,
// on this client's base URL, with code and the request's state. Following the
// redirect_uri the auth server actually sent, rather than an expected route,
// catches a redirect URI that points at a route the auth server does not serve
// for that upstream. See Callback for the response.
func (c *OAuthClient) ReturnFromUpstream(authorizeURL, code string) (*http.Response, error) {
	authorize, err := url.Parse(authorizeURL)
	if err != nil {
		return nil, err
	}
	redirect, err := url.Parse(authorize.Query().Get("redirect_uri"))
	if err != nil {
		return nil, err
	}
	if redirect.Path == "" {
		return nil, fmt.Errorf("authorization request %s carries no redirect_uri", authorizeURL)
	}
	return c.Callback(redirect.Path, code, authorize.Query().Get("state"))
}

// rememberCookies records the cookies set on resp by name.
func (c *OAuthClient) rememberCookies(resp *http.Response) {
	for _, cookie := range resp.Cookies() {
		c.bindingCookies[cookie.Name] = cookie
	}
}

// ExchangeToken performs a token exchange at the token endpoint.
func (c *OAuthClient) ExchangeToken(params url.Values) (map[string]interface{}, int, error) {
	resp, err := c.httpClient.PostForm(c.baseURL+"/oauth/token", params)
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}

	var result map[string]interface{}
	if len(body) > 0 {
		if err = json.Unmarshal(body, &result); err != nil {
			return nil, resp.StatusCode, err
		}
	}

	return result, resp.StatusCode, nil
}

// RegisterClient performs dynamic client registration.
func (c *OAuthClient) RegisterClient(clientMetadata map[string]interface{}) (map[string]interface{}, int, error) {
	body, err := json.Marshal(clientMetadata)
	if err != nil {
		return nil, 0, err
	}

	resp, err := c.httpClient.Post(
		c.baseURL+"/oauth/register",
		"application/json",
		bytes.NewReader(body),
	)
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}

	var result map[string]interface{}
	if len(respBody) > 0 {
		if err = json.Unmarshal(respBody, &result); err != nil {
			return nil, resp.StatusCode, err
		}
	}

	return result, resp.StatusCode, nil
}

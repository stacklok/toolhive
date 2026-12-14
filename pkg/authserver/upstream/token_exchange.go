// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package upstream

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/tidwall/gjson"
)

// tokenResponseRewriter is an http.RoundTripper that normalizes non-standard
// OAuth token responses before the golang.org/x/oauth2 library parses them,
// and optionally extracts user identity claims from the raw response body.
//
// Some providers (e.g., GovSlack) nest token fields under non-standard paths
// like "authed_user.access_token" instead of the top-level "access_token".
// This RoundTripper intercepts the response, extracts fields using gjson
// dot-notation paths, and rewrites the response body with standard top-level
// field names so the oauth2 library can parse them normally.
//
// When identityCfg is set, identity extraction runs on the RAW pre-rewrite
// body before any field relocation occurs. The extracted identity is stored
// in extractedIdentity and consumed by the caller after Exchange returns.
// If extraction fails, extractionErr holds the cause so callers can surface
// operator-actionable diagnostics (path names, type descriptions) without
// re-reading the response body.
//
// When strictMapping is set, the response must be a 200 JSON body with an
// access token at mapping.AccessTokenPath (or a top-level "error" member);
// anything else fails the round trip. The authorization code exchange sets it;
// refresh leaves it unset.
//
// Single-use contract: each instance handles exactly one token exchange and
// must not be shared across goroutines or reused for multiple exchanges. The
// caller reads extractedIdentity and extractionErr after Exchange returns —
// that return is the synchronization edge, so no mutex is needed for this
// one-shot usage pattern.
type tokenResponseRewriter struct {
	base              http.RoundTripper
	mapping           *TokenResponseMapping
	identityCfg       *IdentityFromTokenConfig
	tokenURL          string
	extractedIdentity *partialIdentity
	extractionErr     error

	strictMapping bool
}

// RoundTrip intercepts HTTP responses from the token endpoint and rewrites
// the JSON body to place mapped fields at the top level. Non-token-endpoint
// requests (e.g., userInfo) pass through unchanged.
//
// When identityCfg is set, identity is extracted from the raw response body
// BEFORE the rewrite step so that identity paths are resolved against the
// original provider response, not the normalized form.
func (t *tokenResponseRewriter) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return resp, err
	}

	// Only rewrite responses from the token endpoint
	if req.URL.String() != t.tokenURL {
		return resp, nil
	}

	// A mapped code exchange reads tokens only from a 200 JSON body; any other
	// success status could only carry a top-level token.
	if t.strictMapping && resp.StatusCode != http.StatusOK && resp.StatusCode/100 == 2 {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("token response has unexpected status %d; expected 200", resp.StatusCode)
	}

	// Only rewrite successful responses (errors should pass through for proper error handling)
	if resp.StatusCode != http.StatusOK {
		return resp, nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}

	// Extract from the raw body before rewriteTokenResponse runs. The rewrite
	// never touches identity-shaped fields today, but extracting first makes
	// the ordering invariant independent of that assumption.
	if t.identityCfg != nil {
		result, extractErr := extractIdentityFromTokenResponse(body, t.identityCfg)
		if extractErr != nil {
			// WARN so an operator misconfiguration (e.g., wrong subjectPath) is
			// visible without enabling DEBUG. The error is safe to log: it
			// contains operator-supplied paths and type descriptions, never
			// any portion of the response body.
			slog.Warn("identity extraction from token response failed", "error", extractErr)
			t.extractionErr = extractErr
		} else {
			t.extractedIdentity = &result
		}
	}

	// Only run the field-rewrite step when a mapping is configured.
	// When mapping is nil (e.g. only identityCfg is set), pass the body through unchanged.
	rewritten := body
	if t.mapping != nil {
		rewritten, err = rewriteTokenResponse(body, t.mapping, t.strictMapping)
		if err != nil {
			return nil, err
		}
	}

	resp.Body = io.NopCloser(bytes.NewReader(rewritten))
	resp.ContentLength = int64(len(rewritten))
	resp.Header.Del("Content-Length")
	return resp, nil
}

// rewriteTokenResponse extracts fields from the raw JSON using gjson paths
// and produces a new JSON object with standard OAuth 2.0 top-level field names.
// Fields that already exist at the top level and aren't overridden by the
// mapping are preserved. A body with a top-level "error" member is returned
// unchanged so the oauth2 library reports the provider's error.
//
// An unset refresh token, expiry or scope path defaults to the field next to
// the access token (see mappedFieldPath).
//
// The shape is decided by the access token. When it is found at
// mapping.AccessTokenPath, the refresh token comes only from its mapped path
// and is left unset when nothing is there: a provider such as Slack puts a
// different credential at the top level (the app's bot token and its refresh
// token) next to the mapped one (the user's). When the access token is not
// found, strict returns an error; otherwise the top-level access and refresh
// tokens are used as they are. Expiry and scope fall back to their top-level
// fields when their paths do not resolve. When strict is true, a body that is
// not a JSON object is an error.
func rewriteTokenResponse(body []byte, mapping *TokenResponseMapping, strict bool) ([]byte, error) {
	// Start with the original response to preserve any extra fields
	var original map[string]any
	if err := json.Unmarshal(body, &original); err != nil {
		if strict {
			return nil, fmt.Errorf("token response is not a JSON object; cannot read the configured path %q",
				mapping.AccessTokenPath)
		}
		// If we can't parse, return as-is and let oauth2 library handle the error
		return body, nil
	}

	// Same check as the oauth2 library, which turns a non-empty "error" into a
	// RetrieveError carrying the provider's error code.
	if errCode, _ := original["error"].(string); errCode != "" {
		return body, nil
	}

	// Extract and set mapped fields at the top level
	if v := gjson.GetBytes(body, mapping.AccessTokenPath); v.Exists() {
		original["access_token"] = v.String()
		delete(original, "refresh_token")
		refreshPath := mappedFieldPath(mapping.RefreshTokenPath, mapping.AccessTokenPath, "refresh_token")
		if v := gjson.GetBytes(body, refreshPath); v.Exists() {
			original["refresh_token"] = v.String()
		}
	} else if strict {
		return nil, fmt.Errorf("token response has no access token at the configured path %q", mapping.AccessTokenPath)
	}

	// Always set token_type to "Bearer" for the oauth2 library.
	// Non-standard providers may use different values (e.g., GovSlack uses "user")
	// that the oauth2 library rejects. Since we're already using a custom mapping,
	// the original token_type value is not meaningful for standard validation.
	original["token_type"] = "Bearer"

	expiresPath := mappedFieldPath(mapping.ExpiresInPath, mapping.AccessTokenPath, "expires_in")
	if v := gjson.GetBytes(body, expiresPath); v.Exists() && v.Int() > 0 {
		original["expires_in"] = v.Int()
	}

	scopePath := mappedFieldPath(mapping.ScopePath, mapping.AccessTokenPath, "scope")
	if v := gjson.GetBytes(body, scopePath); v.Exists() {
		original["scope"] = v.String()
	}

	rewritten, err := json.Marshal(original)
	if err != nil {
		return body, nil
	}
	return rewritten, nil
}

// wrapHTTPClientForTokenExchange wraps an HTTP client's transport with a
// tokenResponseRewriter when either a TokenResponseMapping or an
// IdentityFromTokenConfig is configured (or both). Returns the original client
// and nil rewriter when both are nil, so the standard oauth2 library path is
// used. The returned rewriter (when non-nil) can be read after Exchange returns
// to retrieve any identity extracted during the token round-trip.
func wrapHTTPClientForTokenExchange(
	client *http.Client,
	mapping *TokenResponseMapping,
	identityCfg *IdentityFromTokenConfig,
	tokenURL string,
) (*http.Client, *tokenResponseRewriter) {
	if mapping == nil && identityCfg == nil {
		return client, nil
	}

	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}

	rewriter := &tokenResponseRewriter{
		base:        base,
		mapping:     mapping,
		identityCfg: identityCfg,
		tokenURL:    tokenURL,
	}

	// Create a shallow copy to avoid mutating the original client
	wrapped := *client
	wrapped.Transport = rewriter
	return &wrapped, rewriter
}

// mappedFieldPath returns the configured path for field, or its default:
// the field next to the access token when accessTokenPath is a plain nested
// path (authed_user.access_token gives authed_user.refresh_token), else the
// top-level field name. Paths with gjson modifiers, wildcards or escapes get
// the top-level default.
func mappedFieldPath(path, accessTokenPath, field string) string {
	if path != "" {
		return path
	}
	i := strings.LastIndex(accessTokenPath, ".")
	if i <= 0 || strings.ContainsAny(accessTokenPath, `\|@#*?!`) {
		return field
	}
	return accessTokenPath[:i+1] + field
}

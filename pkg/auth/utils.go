// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package auth provides authentication and authorization utilities.
package auth

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/textproto"
	"os/user"
	"strings"
)

// bearerTokenType defines the expected token type for Bearer authentication.
const bearerTokenType = "Bearer"

// Common Bearer token extraction errors
var (
	ErrAuthHeaderMissing       = errors.New("authorization header required")
	ErrInvalidAuthHeaderFormat = errors.New("invalid authorization header format, expected 'Bearer <token>'")
	ErrEmptyBearerToken        = errors.New("empty token in authorization header")
	ErrTokenHeaderMissing      = errors.New("token header required")
)

// IsAuthorizationHeader reports whether name is empty or names the standard
// Authorization header (compared case-insensitively). Either means tokens are
// read from "Authorization: Bearer <token>".
func IsAuthorizationHeader(name string) bool {
	return name == "" || textproto.CanonicalMIMEHeaderKey(name) == "Authorization"
}

// ExtractTokenFromHeader returns the token a request carries in the named header.
// For an empty name or "Authorization" it behaves exactly like ExtractBearerToken.
// For any other header, such as Cf-Access-Jwt-Assertion set by an
// identity-aware proxy, the whole header value is the token, with no "Bearer "
// prefix. The token is not validated here: callers must validate it exactly as
// they would a bearer token.
func ExtractTokenFromHeader(r *http.Request, name string) (string, error) {
	if IsAuthorizationHeader(name) {
		return ExtractBearerToken(r)
	}
	token := strings.TrimSpace(r.Header.Get(name))
	if token == "" {
		return "", ErrTokenHeaderMissing
	}
	return token, nil
}

// ExtractBearerToken extracts and validates a Bearer token from the Authorization header.
// It performs the following validations:
//  1. Verifies the Authorization header is present
//  2. Checks for the "Bearer " prefix (case-sensitive per RFC 6750)
//  3. Ensures the token is not empty after removing the prefix
//
// The function returns the token string (without "Bearer " prefix) and any validation error.
// Callers are responsible for further token validation (JWT parsing, introspection, etc.)
// and for converting errors to appropriate HTTP responses.
//
// This function implements RFC 6750 Section 2.1 (Bearer Token Authorization Header).
// See: https://datatracker.ietf.org/doc/html/rfc6750#section-2.1
func ExtractBearerToken(r *http.Request) (string, error) {
	// Get the Authorization header
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		return "", ErrAuthHeaderMissing
	}

	// Check for the Bearer prefix (case-sensitive per RFC 6750)
	bearerPrefix := bearerTokenType + " "
	if !strings.HasPrefix(authHeader, bearerPrefix) {
		return "", ErrInvalidAuthHeaderFormat
	}

	// Extract the token
	tokenString := strings.TrimPrefix(authHeader, bearerPrefix)

	// Check for empty token (handles "Bearer " with no token or only whitespace)
	if strings.TrimSpace(tokenString) == "" {
		return "", ErrEmptyBearerToken
	}

	return tokenString, nil
}

// GetAuthenticationMiddleware returns the appropriate authentication middleware based on the configuration.
// If OIDC config is provided, it returns JWT validation middleware. Otherwise it returns local-user
// middleware and logs a WARNING: with no OIDC config, the proxy accepts every request and forwards it
// under a synthetic local-user identity with no token or credential check. This unauthenticated fallback
// is intended for local/development use; configure an OIDC provider to enforce authentication per request.
func GetAuthenticationMiddleware(ctx context.Context, oidcConfig *TokenValidatorConfig, opts ...TokenValidatorOption,
) (func(http.Handler) http.Handler, http.Handler, error) {
	if oidcConfig != nil {
		slog.Debug("oidc validation enabled")

		// Create JWT validator
		jwtValidator, err := NewTokenValidator(ctx, *oidcConfig, opts...)
		if err != nil {
			return nil, nil, err
		}

		// With a proxy token header the proxy owns the sign-in, so ToolHive
		// serves no protected resource metadata that would start a second one.
		if oidcConfig.usesProxyTokenHeader() {
			slog.Info("reading tokens from a proxy header; protected resource metadata is disabled",
				"header", oidcConfig.TokenHeader)
			return jwtValidator.Middleware, nil, nil
		}

		authInfoHandler := NewAuthInfoHandler(oidcConfig.Issuer, oidcConfig.ResourceURL, oidcConfig.Scopes)
		return jwtValidator.Middleware, authInfoHandler, nil
	}

	slog.Warn("no authentication configured: the proxy will accept every request unauthenticated and " +
		"assign each a synthetic local-user identity with no token or credential check; " +
		"configure an OIDC provider to enforce authentication per request")

	// Get current OS user
	currentUser, err := user.Current()
	if err != nil {
		slog.Warn("failed to get current user, using 'local' as default", "error", err)
		return LocalUserMiddleware("local"), nil, nil
	}

	slog.Debug("using local user authentication", "user", currentUser.Username)
	return LocalUserMiddleware(currentUser.Username), nil, nil
}

// EscapeQuotes escapes quotes in a string for use in a quoted-string context.
func EscapeQuotes(s string) string {
	// Simple escape of backslashes and quotes is sufficient for quoted-string.
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, `"`, `\"`)
}

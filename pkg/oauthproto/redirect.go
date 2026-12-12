// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package oauthproto

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/asaskevich/govalidator"
)

// MaxRedirectURILength is the maximum allowed length for a single redirect URI.
// This limit provides DoS protection during URI parsing per RFC 3986 practical constraints.
const MaxRedirectURILength = 2048

// RedirectURIPolicy controls which URI schemes are accepted during redirect URI validation.
type RedirectURIPolicy int

const (
	// RedirectURIPolicyStrict allows only https and http-loopback schemes.
	// This follows RFC 8252 Section 8.4 strict security recommendations and
	// is appropriate for dynamically registered clients where scheme hijacking
	// is a concern.
	RedirectURIPolicyStrict RedirectURIPolicy = iota

	// RedirectURIPolicyAllowPrivateSchemes also allows private-use URI schemes
	// (e.g., cursor://, vscode://) per RFC 8252 Section 7.1.
	// This is appropriate for pre-registered/static clients where the administrator
	// explicitly configures trusted redirect URIs for native applications.
	RedirectURIPolicyAllowPrivateSchemes

	// RedirectURIPolicyAllowHTTP allows http:// for any host, bypassing the
	// loopback-only restriction. Intended for in-cluster Kubernetes deployments
	// where the OAuth callback runs over HTTP on a trusted internal network.
	RedirectURIPolicyAllowHTTP
)

// ValidateRedirectURI validates a redirect URI per RFC 6749 Section 3.1.2 and RFC 8252.
// The policy parameter controls whether private-use URI schemes are accepted.
//
// Validation rules applied:
//   - URI must not exceed MaxRedirectURILength (DoS protection)
//   - URI must be an absolute URI with a scheme (RFC 6749 Section 3.1.2)
//   - URI must not contain a fragment component (RFC 6749 Section 3.1.2)
//   - Scheme security per policy:
//   - Strict: only https or http-loopback (RFC 8252 Section 8.4)
//   - AllowPrivateSchemes: also allows private-use schemes (RFC 8252 Section 7.1)
func ValidateRedirectURI(uri string, policy RedirectURIPolicy) error {
	if len(uri) > MaxRedirectURILength {
		return fmt.Errorf("redirect_uri too long (maximum %d characters)", MaxRedirectURILength)
	}

	parsed, err := url.Parse(uri)
	if err != nil {
		return fmt.Errorf("invalid redirect_uri format: %w", err)
	}

	// RFC 6749 Section 3.1.2: must be absolute URI without fragment
	if !isValidRedirectURI(parsed) {
		return fmt.Errorf("redirect_uri must be an absolute URI without a fragment")
	}

	// Apply scheme security policy
	switch policy {
	case RedirectURIPolicyStrict:
		// RFC 8252 Section 8.4: only https or http for loopback
		if !isRedirectURISecureStrict(parsed) {
			return fmt.Errorf("redirect_uri must use http (for loopback) or https scheme")
		}
	case RedirectURIPolicyAllowPrivateSchemes:
		// RFC 8252 Section 7.1: also allow private-use URI schemes
		if !isRedirectURISecure(parsed) {
			return fmt.Errorf("redirect_uri must use a secure scheme (https, http for loopback, or a private-use scheme)")
		}
	case RedirectURIPolicyAllowHTTP:
		// In-cluster mode: any http or https URI is accepted; only the basic
		// absolute-URI-without-fragment requirement from RFC 6749 Section 3.1.2 is enforced.
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return fmt.Errorf("redirect_uri must use http or https scheme")
		}
	default:
		return fmt.Errorf("unknown redirect URI policy: %d", policy)
	}

	return nil
}

// Copies of authelia.com/provider/oauth2's redirect predicates, so this package
// does not link the OAuth2 provider; redirect_parity_test.go keeps them in step.

func isValidRedirectURI(u *url.URL) bool {
	return govalidator.IsRequestURL(u.String()) && u.Fragment == ""
}

func isRedirectURISecure(u *url.URL) bool {
	return u.Scheme != "http" || isLocalhostRedirect(u)
}

func isRedirectURISecureStrict(u *url.URL) bool {
	return u.Scheme == "https" || (u.Scheme == "http" && isLocalhostRedirect(u))
}

func isLocalhostRedirect(u *url.URL) bool {
	hn := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	return strings.HasSuffix(hn, ".localhost") || net.ParseIP(hn).IsLoopback() || hn == "localhost"
}

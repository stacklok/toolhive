// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package oauth2jose bridges ToolHive's go-jose v4 types with the
// authelia.com/provider/jose types exposed by authelia.com/provider/oauth2, and
// provides defense-in-depth pre-parse screening for untrusted JWS inputs.
//
// Key conversions copy already-parsed keys field by field so key material is
// never re-parsed across JOSE libraries.
//
// IsUnsafeJWS screens untrusted compact JWS inputs (client assertions and OIDC
// request objects) before the OAuth2 provider parses them: it refuses JSON
// serializations, embedded "jwk" headers, deeply nested JSON past
// encoding/json's limit, and protected headers exceeding
// oauthproto.MaxJWSHeaderLength.
package oauth2jose

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"unicode"

	providerjose "authelia.com/provider/jose"
	"github.com/go-jose/go-jose/v4"

	"github.com/stacklok/toolhive/pkg/oauthproto"
)

// ToProviderKey copies key into the authelia.com/provider/jose type the OAuth2
// provider expects.
func ToProviderKey(key *jose.JSONWebKey) *providerjose.JSONWebKey {
	if key == nil {
		return nil
	}
	return &providerjose.JSONWebKey{
		Key:                         key.Key,
		KeyID:                       key.KeyID,
		Algorithm:                   key.Algorithm,
		Use:                         key.Use,
		Certificates:                key.Certificates,
		CertificatesURL:             key.CertificatesURL,
		CertificateThumbprintSHA1:   key.CertificateThumbprintSHA1,
		CertificateThumbprintSHA256: key.CertificateThumbprintSHA256,
	}
}

// ToProviderKeySet copies jwks into the authelia.com/provider/jose type the
// OAuth2 provider expects.
func ToProviderKeySet(jwks *jose.JSONWebKeySet) *providerjose.JSONWebKeySet {
	if jwks == nil {
		return nil
	}
	keys := make([]providerjose.JSONWebKey, 0, len(jwks.Keys))
	for i := range jwks.Keys {
		keys = append(keys, *ToProviderKey(&jwks.Keys[i]))
	}
	return &providerjose.JSONWebKeySet{Keys: keys}
}

// FromProviderKeySet copies a key set read from an OAuth2 provider client into
// ToolHive's go-jose v4 type.
func FromProviderKeySet(jwks *providerjose.JSONWebKeySet) *jose.JSONWebKeySet {
	if jwks == nil {
		return nil
	}
	keys := make([]jose.JSONWebKey, 0, len(jwks.Keys))
	for _, k := range jwks.Keys {
		keys = append(keys, jose.JSONWebKey{
			Key:                         k.Key,
			KeyID:                       k.KeyID,
			Algorithm:                   k.Algorithm,
			Use:                         k.Use,
			Certificates:                k.Certificates,
			CertificatesURL:             k.CertificatesURL,
			CertificateThumbprintSHA1:   k.CertificateThumbprintSHA1,
			CertificateThumbprintSHA256: k.CertificateThumbprintSHA256,
		})
	}
	return &jose.JSONWebKeySet{Keys: keys}
}

// IsUnsafeJWS reports whether token must be refused before the OAuth2 provider
// parses it.
//
// It acts as defense-in-depth on unauthenticated client_assertion and request
// object entry points:
//   - Refuses JWS JSON serialization (only compact JWS is accepted).
//   - Refuses embedded "jwk" header parameters (clients must use registered keys).
//   - Refuses deeply nested header or payload JSON beyond encoding/json's limit.
//   - Refuses protected headers longer than oauthproto.MaxJWSHeaderLength to
//     bound x5c certificate amplification.
func IsUnsafeJWS(token string) bool {
	token = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, token)
	if strings.HasPrefix(token, "{") || strings.Count(token, ".") != 2 || oauthproto.JWSHeaderTooLong(token) {
		return true
	}
	rawHeader, rest, _ := strings.Cut(token, ".")
	rawPayload, _, _ := strings.Cut(rest, ".")
	headerJSON, err := decodeSegment(rawHeader)
	if err != nil {
		return true
	}
	// Unmarshal also enforces encoding/json's nesting limit on the header.
	var header map[string]json.RawMessage
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return true
	}
	for name := range header {
		if strings.EqualFold(name, "jwk") {
			return true
		}
	}
	payloadJSON, err := decodeSegment(rawPayload)
	if err != nil {
		return true
	}
	return !json.Valid(payloadJSON)
}

// decodeSegment decodes a compact JWS segment as base64url with any trailing
// padding removed.
func decodeSegment(segment string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(segment, "="))
}

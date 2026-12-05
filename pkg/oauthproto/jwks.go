// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package oauthproto

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/go-jose/go-jose/v4"
)

// paddedJWKMembers are the JWK members that go-jose v3 stripped trailing "="
// from before base64url-decoding: the byte-buffer members of rawJSONWebKey and
// the x5t thumbprints. go-jose v4 rejects padded values, so UnmarshalJWKS
// restores that leniency. x5c is standard base64, where padding is legitimate,
// and is deliberately absent.
var paddedJWKMembers = []string{
	"k", "x", "y", "n", "e", "d", "p", "q", "dp", "dq", "qi", "x5t", "x5t#S256",
}

// privateJWKMembers are the JWK members that carry private or symmetric key
// material: RFC 7518 §6.2.2, §6.3.2 and §6.4.1, and "priv" for the AKP keys
// (RFC 9964) go-jose v4 also decodes. A JWKS that UnmarshalJWKS parses
// identifies public keys, so these members are never legitimate in it.
var privateJWKMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"}

// ErrPrivateJWKMember is returned by UnmarshalJWKS for a key that carries
// private or symmetric key material.
var ErrPrivateJWKMember = errors.New("jwks must contain only public keys")

// UnmarshalJWKS parses a JSON Web Key Set of public keys. It rejects a key
// that carries private or symmetric key material with ErrPrivateJWKMember
// before go-jose sees it: go-jose validates and precomputes a private RSA key
// while decoding, which costs far more than parsing a public key, and every
// caller rejects non-public keys anyway.
//
// It parses with go-jose v4 after stripping
// trailing "=" padding from the base64url members that go-jose v3 used to
// accept padded. Clients and operators that produced padded JWKS for a
// v3-based release keep working. Members that carry no padding, and every
// other member, are passed through unchanged.
func UnmarshalJWKS(data []byte) (*jose.JSONWebKeySet, error) {
	var raw struct {
		Keys []map[string]json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	for _, key := range raw.Keys {
		for _, name := range privateJWKMembers {
			if value, ok := key[name]; ok && !bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return nil, fmt.Errorf("%w: member %q is not allowed", ErrPrivateJWKMember, name)
			}
		}
		for name, value := range key {
			if !isPaddedJWKMember(name) {
				continue
			}
			var s string
			if err := json.Unmarshal(value, &s); err != nil {
				continue // not a string; go-jose reports the type error
			}
			t := strings.TrimRight(s, "=")
			if t == s {
				// Also skips JSON null, which unmarshals to "" without error
				// and would otherwise become a non-nil empty byte buffer.
				continue
			}
			trimmed, err := json.Marshal(t)
			if err != nil {
				return nil, fmt.Errorf("re-encode jwk member %q: %w", name, err)
			}
			key[name] = trimmed
		}
	}
	normalized, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("re-encode jwks: %w", err)
	}
	var jwks jose.JSONWebKeySet
	if err := json.Unmarshal(normalized, &jwks); err != nil {
		return nil, err
	}
	return &jwks, nil
}

// isPaddedJWKMember matches names exactly: go-jose v4 decodes members with a
// case-sensitive JSON fork, so "N" is not the modulus.
func isPaddedJWKMember(name string) bool {
	return slices.Contains(paddedJWKMembers, name)
}

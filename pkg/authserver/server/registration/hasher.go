// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package registration

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"slices"

	"authelia.com/provider/oauth2"
)

var errClientSecretNotPlainText = errors.New("sha256 client secret does not support plaintext")

// SHA256ClientSecret implements oauth2.ClientSecret using plain SHA-256.
//
// Client secrets issued by this server are 32 bytes of crypto/rand output,
// base64url-encoded, and are never client-chosen (the DCR request struct has
// no client_secret field). At 256 bits of CSPRNG entropy there is nothing for
// a password-stretching KDF to protect: brute force is infeasible regardless
// of hash cost. What a slow KDF *would* do is give an unauthenticated caller
// a CPU-amplification lever — one bcrypt verify per wrong-secret attempt
// against /oauth/token, in the same process as the proxy data path — so the
// work factor protects the attacker, not the secret.
type SHA256ClientSecret struct {
	hash []byte
}

var _ oauth2.ClientSecret = (*SHA256ClientSecret)(nil)

// NewSHA256ClientSecret wraps a persisted raw SHA-256 client secret hash.
// Returns an untyped nil oauth2.ClientSecret when hash is empty so callers
// comparing client.GetClientSecret() == nil do not encounter a typed nil.
func NewSHA256ClientSecret(hash []byte) oauth2.ClientSecret {
	if len(hash) == 0 {
		return nil
	}
	return &SHA256ClientSecret{hash: slices.Clone(hash)}
}

// NewSHA256ClientSecretFromPlaintext hashes a plaintext client secret with
// SHA-256 and returns a SHA256ClientSecret holding the digest.
func NewSHA256ClientSecretFromPlaintext(secret []byte) *SHA256ClientSecret {
	return &SHA256ClientSecret{hash: HashClientSecret(secret)}
}

// HashClientSecret returns the raw 32-byte SHA-256 digest of secret.
func HashClientSecret(secret []byte) []byte {
	sum := sha256.Sum256(secret)
	return sum[:]
}

// ClientSecretHash extracts the persisted raw hash bytes from secret if it
// exposes Hash() []byte (such as *SHA256ClientSecret), or returns nil.
func ClientSecretHash(secret oauth2.ClientSecret) []byte {
	if secret == nil {
		return nil
	}
	if h, ok := secret.(interface{ Hash() []byte }); ok {
		return h.Hash()
	}
	return nil
}

// Hash returns a copy of the stored hash bytes.
func (s *SHA256ClientSecret) Hash() []byte {
	if s == nil {
		return nil
	}
	return slices.Clone(s.hash)
}

// Compare compares the stored SHA-256 hash with the plaintext secret in
// constant time.
func (s *SHA256ClientSecret) Compare(_ context.Context, secret []byte) error {
	if !s.Valid() {
		return errors.New("client secret mismatch")
	}
	dataHash := sha256.Sum256(secret)
	if subtle.ConstantTimeCompare(s.hash, dataHash[:]) != 1 {
		return errors.New("client secret mismatch")
	}
	return nil
}

// IsPlainText returns false because SHA256ClientSecret stores a one-way digest.
func (*SHA256ClientSecret) IsPlainText() bool {
	return false
}

// GetPlainTextValue returns an error because SHA256ClientSecret stores a hash,
// not plaintext.
func (*SHA256ClientSecret) GetPlainTextValue() ([]byte, error) {
	return nil, errClientSecretNotPlainText
}

// Valid reports whether the secret holds a full 32-byte SHA-256 digest.
func (s *SHA256ClientSecret) Valid() bool {
	return s != nil && len(s.hash) == sha256.Size
}

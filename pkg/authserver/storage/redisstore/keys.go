// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package redisstore

import (
	"crypto/sha256"
	"fmt"

	"github.com/stacklok/toolhive/pkg/authserver/storage"
	"github.com/stacklok/toolhive/pkg/oauthproto/dcrkey"
)

// redisKey generates a Redis key with the given prefix, type, and ID.
// The resulting format is "{prefix}{keyType}:{id}". This assumes the id does not
// contain colons; callers that need colon-safe keys should use redisProviderKey
// which uses a length-prefixed format. In practice, IDs passed here are UUIDs,
// opaque token signatures, or system-generated identifiers that do not contain colons.
func redisKey(prefix, keyType, id string) string {
	return fmt.Sprintf("%s%s:%s", prefix, keyType, id)
}

// redisAssertionJWTKey returns the namespaced replay key for an assertion JWT.
// The tuple is length-prefixed before hashing, so arbitrary purpose, issuer, and
// JTI values cannot create ambiguous encodings or inject Redis key segments. The
// digest also avoids exposing assertion identifiers in Redis key names.
func redisAssertionJWTKey(prefix, purpose, issuer, jti string) string {
	tuple := fmt.Sprintf("%d:%s%d:%s%d:%s", len(purpose), purpose, len(issuer), issuer, len(jti), jti)
	digest := sha256.Sum256([]byte(tuple))
	return fmt.Sprintf("%s%s:%x", prefix, storage.KeyTypeAssertionJWT, digest)
}

// redisClientAssertionJWTKey returns the client-scoped replay key for a
// private_key_jwt client assertion JTI (RFC 7519 §4.1.7, RFC 7521 §5.2).
func redisClientAssertionJWTKey(prefix, clientID, jti string) string {
	tuple := fmt.Sprintf("%d:%s%d:%s", len(clientID), clientID, len(jti), jti)
	digest := sha256.Sum256([]byte(tuple))
	return fmt.Sprintf("%s%s:%x", prefix, storage.KeyTypeJWT, digest)
}

// redisPKCEChallengeKey returns the client-scoped replay key for a PKCE
// code_challenge (RFC 9700 §2.1.1).
func redisPKCEChallengeKey(prefix, clientID, challenge string) string {
	tuple := fmt.Sprintf("%d:%s%d:%s", len(clientID), clientID, len(challenge), challenge)
	digest := sha256.Sum256([]byte(tuple))
	return fmt.Sprintf("%s%s:%x", prefix, storage.KeyTypePKCEChallenge, digest)
}

// redisProviderKey generates a Redis key for provider identities.
// Uses length-prefixed format to handle colons in provider IDs/subjects.
func redisProviderKey(prefix, providerID, providerSubject string) string {
	return fmt.Sprintf("%s%s:%d:%s:%s", prefix, storage.KeyTypeProvider, len(providerID), providerID, providerSubject)
}

// redisDCRKey generates a Redis key for a DCR credential entry, identifying the
// (Issuer, UpstreamID, RedirectURI, ScopesHash) tuple that dcrkey.Key canonicalises.
//
// Format: "{prefix}dcr:<len(issuer)>:<issuer>:<len(upstream_id)>:<upstream_id>:<len(redirect_uri)>:<redirect_uri>:<scopes_hash>"
//
// When dcrkey.Key.RotationKey is non-empty a length-prefixed
// ":<len(rotation_key)>:<rotation_key>" segment follows the scopes hash. An
// empty RotationKey yields exactly the format above, so rows written before
// the field existed keep resolving; the hex scopes hash contains no colon, so
// the two shapes cannot be confused.
//
// The first three segments are length-prefixed to handle colons in UpstreamID
// and RedirectURI (and, for symmetry, Issuer) without ambiguity, mirroring
// redisProviderKey. ScopesHash is expected to be a SHA-256 hex digest produced
// by dcrkey.ScopesHash — only [0-9a-f] and never colon-bearing — so it is
// appended without a length prefix. The format is robust for that domain;
// ValidateDCRCredentialsForStore (called by every Store path) already
// rejects an empty ScopesHash, and callers are required to compute the hash
// via dcrkey.ScopesHash. Length-prefix collision-safety is preserved on
// the leading segments either way.
//
// The UpstreamID segment (issue #5823) means two upstreams that share the
// consumer's Issuer and RedirectURI but differ only by their authorization
// server no longer map to the same Redis key. Adding it changes the key
// format, so entries written by an older binary (without the segment) will
// miss on lookup and be harmlessly re-registered under the new key. Orphaned
// old rows self-evict only when the upstream asserted an RFC 7591 §3.2.1
// client_secret_expires_at (StoreDCRCredentialsIfAbsent sets a matching Redis TTL for
// those); entries for non-expiring secrets — the common §3.2.1 "never" case —
// carry no TTL and persist indefinitely, so they require manual cleanup.
// There is no automated one-shot migration for this key-format change today.
//
// The public-vs-confidential client distinction is intentionally NOT
// encoded here — see dcrkey.Key's doc for the rationale. Today's two consumers
// register on disjoint RedirectURI address spaces (AS-origin vs RFC 8252
// loopback) so the persisted key cannot collide across profiles. A future
// consumer that defaults its RedirectURI into either space would need to
// add the distinguishing component back to the key format alongside an
// explicit migration story for existing Redis-cached entries.
func redisDCRKey(prefix string, key dcrkey.Key) string {
	base := fmt.Sprintf("%s%s:%d:%s:%d:%s:%d:%s:%s",
		prefix, storage.KeyTypeDCR,
		len(key.Issuer), key.Issuer,
		len(key.UpstreamID), key.UpstreamID,
		len(key.RedirectURI), key.RedirectURI,
		key.ScopesHash)
	if key.RotationKey == "" {
		return base
	}
	return fmt.Sprintf("%s:%d:%s", base, len(key.RotationKey), key.RotationKey)
}

// redisUpstreamKey generates a Redis key for a per-provider upstream token entry.
// Format: "{prefix}upstream:{sessionID}:{providerName}"
// This enables storing tokens from multiple upstream providers per session.
func redisUpstreamKey(prefix, sessionID, providerName string) string {
	return fmt.Sprintf("%s%s:%s:%s", prefix, storage.KeyTypeUpstream, sessionID, providerName)
}

// redisSetKey generates a Redis key for a set that tracks multiple items.
// Used for secondary indexes like request ID -> token signature mappings.
// Same colon assumption as redisKey: the id must not contain colons.
func redisSetKey(prefix, keyType, id string) string {
	return fmt.Sprintf("%s%s:%s", prefix, keyType, id)
}

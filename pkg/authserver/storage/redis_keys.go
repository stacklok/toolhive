// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"fmt"
)

// Key type constants for Redis storage.
// These define the different types of data stored in Redis.
const (
	// KeyTypeAccess is the key type for access tokens.
	KeyTypeAccess = "access"

	// KeyTypeRefresh is the key type for refresh tokens.
	KeyTypeRefresh = "refresh"

	// KeyTypeRotatedRefresh is the key type for the tombstone left behind when
	// a refresh token is rotated. It holds the request ID, client ID and
	// rotation time, and expires with the rotated token's row. Presenting the
	// token again is refresh token reuse.
	KeyTypeRotatedRefresh = "rotated_refresh"

	// KeyTypeRevokedGrant is the key type for the marker that records reuse
	// was detected on a grant, keyed by request ID. A live refresh token of a
	// marked grant is refused on first use. The marker outlives every refresh
	// token the grant can still have (see RevokedGrantTTL).
	KeyTypeRevokedGrant = "revoked_grant"

	// KeyTypeAuthCode is the key type for authorization codes.
	KeyTypeAuthCode = "authcode"

	// KeyTypePKCE is the key type for PKCE requests.
	KeyTypePKCE = "pkce"

	// KeyTypePKCEChallenge is the key type for PKCE code_challenge replay markers (RFC 9700 §2.1.1).
	KeyTypePKCEChallenge = "pkce:challenge"

	// KeyTypeClient is the key type for OAuth clients.
	KeyTypeClient = "client"

	// KeyTypeUser is the key type for users.
	KeyTypeUser = "user"

	// KeyTypeProvider is the key type for provider identities.
	KeyTypeProvider = "provider"

	// KeyTypeUpstream is the key type for upstream tokens.
	KeyTypeUpstream = "upstream"

	// KeyTypePending is the key type for pending authorizations.
	KeyTypePending        = "pending"
	KeyTypeConsentSession = "consent:session"
	KeyTypeClientApproval = "consent:approval"

	// KeyTypeDeviceCode is the key type for RFC 8628 device authorization
	// requests, keyed by device_code.
	KeyTypeDeviceCode = "device"

	// KeyTypeDeviceUserCode is the key type for the user_code -> device_code
	// secondary index used by the verification page.
	KeyTypeDeviceUserCode = "device:usercode"

	// KeyTypePendingDeviceLogin is the key type for pending device-flow
	// verification-page logins awaiting the upstream IDP callback.
	KeyTypePendingDeviceLogin = "pending:device"

	// KeyTypePendingDeviceConfirmation is the key type for resolved
	// device-flow logins awaiting an explicit Approve/Deny decision at the
	// verification page.
	KeyTypePendingDeviceConfirmation = "pending:device:confirm"

	// KeyTypeInvalidated is the key type for invalidated authorization codes.
	KeyTypeInvalidated = "invalidated"

	// KeyTypeJWT is the key type for client assertion JWTs.
	KeyTypeJWT = "jwt"

	// KeyTypeAssertionJWT is the key type for consumed assertion JWTs.
	KeyTypeAssertionJWT = "assertion-jwt"

	// KeyTypeReqIDAccess is the key type for request ID to access token mappings.
	KeyTypeReqIDAccess = "reqid:access"

	// KeyTypeReqIDRefresh is the key type for request ID to refresh token mappings.
	KeyTypeReqIDRefresh = "reqid:refresh"

	// KeyTypeUpstreamIdx is the key type for the session index set — a Redis SET that
	// tracks all per-provider token keys (upstream:{sid}:{provider}) belonging to a session.
	// This enables O(1) enumeration via SMEMBERS without scanning the keyspace.
	// Used by GetAllUpstreamTokens (bulk read) and DeleteUpstreamTokens (bulk delete).
	KeyTypeUpstreamIdx = "upstream:idx"

	// KeyTypeUserUpstream is the key type for user to upstream token reverse lookups.
	KeyTypeUserUpstream = "user:upstream"

	// KeyTypeUserProviders is the key type for user to provider identity reverse lookups.
	KeyTypeUserProviders = "user:providers"

	// KeyTypeDCRClientIdx is the key type for the sorted set of client IDs
	// counted against the DCR client cap, each scored by its expiry in Unix
	// milliseconds. It is a single key per prefix, so it shares the client
	// rows' hash slot and one Lua script can update both on Redis Cluster.
	// The name deliberately does not match the "client:*" scan pattern.
	KeyTypeDCRClientIdx = "client-idx"

	// KeyTypeDCR is the key type for RFC 7591 Dynamic Client Registration credentials
	// persisted by an authserver upstream-DCR resolver. Distinct from KeyTypeClient,
	// which holds the authserver's *own* OAuth clients — DCR entries are credentials
	// that *this* authserver registered against an *upstream* authorization server.
	KeyTypeDCR = "dcr"

	// KeyTypeExchangeGrant is the key type for the HASH holding the server-side
	// record behind a refresh token issued through token exchange, keyed by the
	// token's HMAC signature.
	KeyTypeExchangeGrant = "xgrant"
)

// DeriveKeyPrefix creates the key prefix from the Kubernetes namespace and MCP server name.
// The format is "thv:auth:{ns:name}:" where {ns:name} is a Redis hash tag.
//
// Note: The hash tag format {ns:name} intentionally combines namespace and name
// into a single tag. In Redis Cluster, only the first hash tag determines slot
// assignment. Using {ns}:{name} would only hash on namespace, potentially
// spreading a single server's keys across multiple slots. The combined format
// ensures all keys for a specific server (namespace+name pair) are placed in
// the same slot, enabling atomic multi-key operations like token revocation.
func DeriveKeyPrefix(namespace, name string) string {
	return fmt.Sprintf("thv:auth:{%s:%s}:", namespace, name)
}

// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package sessionbinding binds sessions to the validated issuer and subject, plus
// the client and optional outermost actor for delegated identities. Direct
// identities require an admitted provider but bind only issuer and subject.
// It never binds to a bearer token. Authentication must run before ownership
// enforcement.
package sessionbinding

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/transport/session"
)

const clientIDClaimKey = "client_id"

// MetadataKey is shared with persisted vMCP sessions for compatibility.
const MetadataKey = session.MetadataKeyIdentityBinding

// UnauthenticatedSentinel is reserved for an actually absent identity.
const UnauthenticatedSentinel = "unauthenticated"

var (
	// ErrInvalidBinding denotes an identity that cannot be bound to a session.
	ErrInvalidBinding = errors.New("invalid identity binding")
	// ErrNotFound deliberately conceals missing, unowned and foreign sessions.
	ErrNotFound = session.ErrSessionNotFound
)

// Format encodes a nonempty issuer and subject separated by exactly one NUL.
func Format(iss, sub string) (string, error) {
	return formatBinding(parsedBinding{iss: iss, sub: sub})
}

// Parse rejects malformed bindings and the unauthenticated sentinel. For a
// delegated binding it returns only the issuer and subject prefix. Use Validate
// to compare full bindings; passing the parsed fields to Format loses ownership data.
func Parse(value string) (iss, sub string, ok bool) {
	b, ok := parseBinding(value)
	return b.iss, b.sub, ok
}

// FromIdentity accepts nil only for auth-disabled deployments. A synthetic
// anonymous/local identity with valid claims binds normally; malformed non-nil
// identities must never downgrade to the unauthenticated sentinel.
//
// The binding depends on the admission route. Interactive and unspecified
// identities, including sessionless grants without the delegated-access marker,
// bind two fields: issuer and subject. Direct identities deliberately share the
// same two-field iss/sub binding (same principal, avoiding a new parseBinding
// shape) while returning ErrInvalidBinding if DirectProvider does not report a
// provider; outgoing auth resolves per request from the current identity rather
// than from the session, and the vMCP discovery cache key frames direct status
// and provider separately, so resuming a session across routes still applies the
// current route's rules. A delegated identity binds four fields (issuer,
// subject, route, client_id), or six when it carries an actor (plus the
// outermost act issuer and subject). A missing or invalid client_id or a
// malformed, incomplete or explicitly null act returns ErrInvalidBinding for
// delegated identities. An absent act is not an error. An unknown admission
// route always returns ErrInvalidBinding.
func FromIdentity(identity *auth.Identity) (string, error) {
	if identity == nil {
		return UnauthenticatedSentinel, nil
	}
	iss, _ := identity.Claims["iss"].(string)
	sub, _ := identity.Claims["sub"].(string)
	b := parsedBinding{iss: iss, sub: sub}
	switch identity.AdmissionRoute {
	case auth.AdmissionRouteUnspecified, auth.AdmissionRouteInteractive:
		return formatBinding(b)
	case auth.AdmissionRouteDirect:
		if _, ok := identity.DirectProvider(); !ok {
			return "", fmt.Errorf("%w: direct identity missing provider", ErrInvalidBinding)
		}
		return formatBinding(b)
	case auth.AdmissionRouteDelegated:
		b.route = string(auth.AdmissionRouteDelegated)
		b.clientID, _ = identity.Claims[clientIDClaimKey].(string)
		if rawAct, present := identity.Claims["act"]; present && rawAct == nil {
			return "", fmt.Errorf("%w: null act claim", ErrInvalidBinding)
		}
		chain := func() *audit.DelegationChain {
			if rawAct := identity.Claims["act"]; identity.DelegationChain.IsZero() && rawAct != nil {
				return audit.ParseDelegationChain(rawAct, auth.DefaultMaxDelegationDepth)
			}
			return identity.DelegationChain
		}()
		if !chain.IsZero() {
			// An empty actor issuer is invalid here because issuedAct fills an
			// omitted act.iss and actor.Effective refuses a present-but-empty
			// act.iss. Revisit this if issuance drops the fill or adds a SourceClient route.
			if chain.Malformed || len(chain.Chain) == 0 || chain.Chain[0].Issuer == "" || chain.Chain[0].Subject == "" {
				return "", fmt.Errorf("%w: malformed delegation chain", ErrInvalidBinding)
			}
			b.actIss, b.actSub = chain.Chain[0].Issuer, chain.Chain[0].Subject
		}
		return formatBinding(b)
	default:
		return "", fmt.Errorf("%w: unsupported admission route", ErrInvalidBinding)
	}
}

// Validate fails closed for legacy records without an owner. Refreshed tokens
// are accepted when the full binding matches. It never mutates session state.
func Validate(stored string, identity *auth.Identity) error {
	if stored != UnauthenticatedSentinel {
		if _, _, ok := Parse(stored); !ok {
			return ErrNotFound
		}
	}
	current, err := FromIdentity(identity)
	if err != nil || subtle.ConstantTimeCompare([]byte(stored), []byte(current)) != 1 {
		return ErrNotFound
	}
	return nil
}

// RequestID reads protocol session carriers, rejecting duplicate or conflicting
// values before a backend can interpret them differently. queryKey may be empty.
func RequestID(r *http.Request, queryKey string) (string, error) {
	headers := r.Header.Values("Mcp-Session-Id")
	if len(headers) > 1 {
		return "", ErrNotFound
	}
	id := r.Header.Get("Mcp-Session-Id")
	if queryKey == "" {
		return id, nil
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return "", ErrNotFound
	}
	values := query[queryKey]
	if len(values) > 1 {
		return "", ErrNotFound
	}
	if len(values) == 1 {
		if values[0] == "" || (id != "" && id != values[0]) {
			return "", ErrNotFound
		}
		id = values[0]
	}
	return id, nil
}

// queryKeys are the query parameter names an MCP SSE server may use to carry the
// session id in its endpoint event. The proxy does not get to choose the name, and
// the spellings in the wild genuinely differ:
//
//   - "sessionId"  the TypeScript SDK and mcp-go
//   - "sessionid"  mark3labs/mcp-go servers such as the yardstick test server,
//     whose endpoint event reads `data: /sse?sessionid=...`
//   - "session_id" ToolHive's own SSE proxy (pkg/transport/proxy/httpsse)
//
// Every site that reads, enforces or rewrites a session carrier must use this same
// list. A carrier bound under one spelling and checked under another is how a
// request gets authorized as one session and executed as another.
var queryKeys = []string{"sessionId", "sessionid", "session_id"}

// QueryKeys returns the query parameter names that carry an MCP session id, in a
// new slice the caller may keep.
func QueryKeys() []string {
	return slices.Clone(queryKeys)
}

// ResolveRequestID resolves a request's session id from the Mcp-Session-Id header
// or any query spelling in QueryKeys.
//
// Two carriers with different values are refused with ErrNotFound rather than
// resolved to one of them: a proxy and the backend could pick differently, and a
// disagreement there is a session-confusion bug. A query key that is not a known
// spelling, but that a backend's query parser may still read as one (see
// mayNameSession), is refused the same way. An empty id is not an error; it means
// the request names no session, which callers handle separately.
func ResolveRequestID(r *http.Request) (string, error) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return "", ErrNotFound
	}
	for key := range query {
		if !slices.Contains(queryKeys, key) && mayNameSession(key) {
			slog.Debug("query parameter may name a session; treating the session as unknown",
				"parameter", truncateKey(key))
			return "", ErrNotFound
		}
	}
	var found string
	for _, key := range queryKeys {
		id, err := RequestID(r, key)
		if err != nil {
			return "", err
		}
		if id == "" {
			continue
		}
		if found != "" && found != id {
			return "", ErrNotFound
		}
		found = id
	}
	return found, nil
}

// mayNameSession reports whether a backend's query parser may read key as one of
// queryKeys. Query parsers disagree on what a name is:
//
//   - some match names regardless of case (SessionId), or ignore "_" and "-";
//   - some read brackets as arrays or nesting and keep the leading name
//     (sessionId[], sessionId[0], [sessionId]), or do the same with dots
//     (sessionId.x);
//   - some cut a name at NUL or trim the spaces around it;
//   - PHP turns ".", " " and an unmatched "[" into "_" (session.id, session+id
//     and session[id all read as session_id);
//   - some fold case through Unicode upper or lower case, where the dotless
//     "ı" and the dotted "İ" match "i";
//   - Go reads "=sessionId=V" as an empty name with the value "sessionId=V",
//     which another parser may read as sessionId=V.
//
// An empty name has no legitimate use, so it is always reported.
func mayNameSession(key string) bool {
	if key == "" {
		return true
	}
	name := strings.TrimLeft(key, "[ ")
	if i := strings.IndexAny(name, "[].\x00"); i >= 0 {
		name = name[:i]
	}
	name = strings.TrimSpace(name)
	return reducesToSessionID(sessionNameSeparators.Replace(name)) ||
		reducesToSessionID(phpNameSeparators.Replace(key))
}

var (
	sessionNameSeparators = strings.NewReplacer("_", "", "-", "")
	phpNameSeparators     = strings.NewReplacer("_", "", "-", "", ".", "", " ", "", "[", "")
)

// reducesToSessionID compares name with "sessionid" under every case rule a
// backend's parser may use.
func reducesToSessionID(name string) bool {
	return strings.EqualFold(name, "sessionid") ||
		strings.ToUpper(name) == "SESSIONID" ||
		strings.ToLower(name) == "sessionid"
}

// truncateKey bounds a client-supplied query key for logging.
func truncateKey(key string) string {
	const maxLen = 64
	if len(key) <= maxLen {
		return key
	}
	return key[:maxLen] + "..."
}

// Lookup reads authoritative owner metadata only, without restoring SDK sessions
// or connecting to backends. Return ErrNotFound for absent records, and propagate
// storage errors. Shared storage does not provide live-stream affinity.
type Lookup func(context.Context, string) (string, error)

// Check validates a session-bearing request using its authenticated context.
// Empty IDs are sessionless; callers enforce any protocol-required ID separately.
func Check(r *http.Request, id string, lookup Lookup) error {
	if id == "" {
		return nil
	}
	owner, err := lookup(r.Context(), id)
	if err != nil {
		return err
	}
	identity, _ := auth.IdentityFromContext(r.Context())
	return Validate(owner, identity)
}

// NewMiddleware constructs ownership enforcement. extract must classify requests
// without consuming their bodies and return an empty ID only for truly sessionless
// requests. reject must conceal ErrNotFound (404) and map storage failures to 503.
// Install inside authentication and outside stateful handlers/restoration.
func NewMiddleware(extract func(*http.Request) (string, error), lookup Lookup,
	reject func(http.ResponseWriter, *http.Request, error)) (func(http.Handler) http.Handler, error) {
	if extract == nil || lookup == nil || reject == nil {
		return nil, errors.New("session ownership middleware requires extractor, lookup and rejection handler")
	}
	return func(next http.Handler) http.Handler {
		if next == nil {
			panic("session ownership middleware requires a handler")
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, err := extract(r)
			if err == nil {
				err = Check(r, id, lookup)
			}
			if err != nil {
				reject(w, r, err)
				return
			}
			next.ServeHTTP(w, r)
		})
	}, nil
}

type parsedBinding struct {
	iss, sub, route, clientID, actIss, actSub string
}

func parseBinding(value string) (parsedBinding, bool) {
	iss, rest, ok := strings.Cut(value, "\x00")
	if !ok || iss == "" {
		return parsedBinding{}, false
	}
	sub, rest, extended := strings.Cut(rest, "\x00")
	if sub == "" {
		return parsedBinding{}, false
	}
	b := parsedBinding{iss: iss, sub: sub}
	if !extended {
		return b, true
	}

	route, rest, ok := strings.Cut(rest, "\x00")
	if !ok {
		return parsedBinding{}, false
	}
	b.route = route
	switch route {
	case string(auth.AdmissionRouteDelegated):
		clientID, rest, hasActor := strings.Cut(rest, "\x00")
		if clientID == "" {
			return parsedBinding{}, false
		}
		b.clientID = clientID
		if hasActor {
			actIss, actSub, ok := strings.Cut(rest, "\x00")
			if !ok || actIss == "" || actSub == "" || strings.ContainsRune(actSub, '\x00') {
				return parsedBinding{}, false
			}
			b.actIss, b.actSub = actIss, actSub
		}
		return b, true
	default:
		return parsedBinding{}, false
	}
}

func formatBinding(b parsedBinding) (string, error) {
	if b.iss == "" || b.sub == "" {
		return "", fmt.Errorf("%w: missing issuer or subject", ErrInvalidBinding)
	}
	for _, field := range [...]string{b.iss, b.sub, b.route, b.clientID, b.actIss, b.actSub} {
		if strings.ContainsRune(field, '\x00') {
			return "", fmt.Errorf("%w: NUL in binding field", ErrInvalidBinding)
		}
	}
	switch b.route {
	case "":
		if b.clientID != "" || b.actIss != "" || b.actSub != "" {
			return "", fmt.Errorf("%w: unexpected delegated fields", ErrInvalidBinding)
		}
		return b.iss + "\x00" + b.sub, nil
	case string(auth.AdmissionRouteDelegated):
		if b.clientID == "" {
			return "", fmt.Errorf("%w: missing client ID", ErrInvalidBinding)
		}
		if (b.actIss == "") != (b.actSub == "") {
			return "", fmt.Errorf("%w: incomplete actor", ErrInvalidBinding)
		}
		if b.actIss == "" {
			return b.iss + "\x00" + b.sub + "\x00" + b.route + "\x00" + b.clientID, nil
		}
		return b.iss + "\x00" + b.sub + "\x00" + b.route + "\x00" + b.clientID + "\x00" + b.actIss + "\x00" + b.actSub, nil
	default:
		return "", fmt.Errorf("%w: unsupported binding route", ErrInvalidBinding)
	}
}

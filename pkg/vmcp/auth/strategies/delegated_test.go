// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package strategies

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/upstreamtoken"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
)

func TestUpstreamCredentialsNilIdentity(t *testing.T) {
	t.Parallel()

	creds := upstreamCredentials{reader: unexpectedCredentialReader(t)}
	token, err := creds.accessToken(t.Context(), nil, "github")
	require.Empty(t, token)
	require.ErrorContains(t, err, "no identity")

	token, err = creds.idToken(t.Context(), nil, "github")
	require.Empty(t, token)
	require.ErrorContains(t, err, "no identity")
}

//nolint:paralleltest // Captures the process-wide default logger.
func TestUpstreamCredentialsDelegatedGuards(t *testing.T) {
	//nolint:paralleltest // Captures the process-wide default logger.
	for _, tt := range []struct {
		name      string
		userID    string
		provider  string
		noReader  bool
		wantLog   string
		wantLevel string
	}{
		{name: "empty provider", userID: "user", wantLog: "provider is empty", wantLevel: "DEBUG"},
		{
			name: "nil reader", userID: "user", provider: "github", noReader: true,
			wantLog: "reader is not configured", wantLevel: "WARN",
		},
		{
			name: "empty platform user ID", provider: "github",
			wantLog: "missing platform user ID", wantLevel: "ERROR",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			logs := captureCredentialLogs(t)
			creds := upstreamCredentials{}
			if !tt.noReader {
				creds.reader = unexpectedCredentialReader(t)
			}
			identity := &auth.Identity{
				PrincipalInfo:    auth.PrincipalInfo{Subject: "not-the-platform-user", PlatformUserID: tt.userID},
				AdmissionRoute:   auth.AdmissionRouteDelegated,
				UpstreamTokens:   map[string]string{tt.provider: "must-not-use"},
				UpstreamIDTokens: map[string]string{tt.provider: "must-not-use"},
			}

			token, err := creds.accessToken(t.Context(), identity, tt.provider)
			require.Empty(t, token)
			require.Same(t, authtypes.ErrDelegatedCredentialUnavailable, err)
			require.Contains(t, logs.String(), `"level":"`+tt.wantLevel+`"`)
			require.Contains(t, logs.String(), tt.wantLog)
			token, err = creds.idToken(t.Context(), identity, tt.provider)
			require.Empty(t, token)
			require.Same(t, authtypes.ErrDelegatedCredentialUnavailable, err)
			if tt.noReader {
				require.Equal(t, 1, strings.Count(logs.String(), `"level":"WARN"`))
				require.Contains(t, logs.String(), `"level":"DEBUG"`)
			}
		})
	}
}

//nolint:paralleltest // Captures the process-wide default logger.
func TestUpstreamCredentialsDelegatedReaderResult(t *testing.T) {
	const userID, provider, accessToken = "platform-user", "github", "delegated-access-token"
	identity := &auth.Identity{
		PrincipalInfo:  auth.PrincipalInfo{Subject: "different-subject", PlatformUserID: userID},
		AdmissionRoute: auth.AdmissionRouteDelegated,
		UpstreamTokens: map[string]string{provider: "must-not-use"},
	}
	unavailable := authtypes.ErrDelegatedCredentialUnavailable
	readerCause := &oauth2.RetrieveError{ErrorCode: "invalid_grant"}
	needsAuth := fmt.Errorf("lookup failed: %w: %w", upstreamtoken.ErrNeedsAuthorization, readerCause)
	storageFailure := errors.New("storage unavailable: secret-provider-detail")

	//nolint:paralleltest // Captures the process-wide default logger.
	for _, tt := range []struct {
		name      string
		cred      *upstreamtoken.UpstreamCredential
		readerErr error
		callerErr error
		wantErr   error
		wantLevel string
		wantCause string
	}{
		{name: "valid credential", cred: &upstreamtoken.UpstreamCredential{AccessToken: accessToken}},
		{name: "caller canceled", callerErr: context.Canceled, readerErr: needsAuth, wantErr: context.Canceled},
		{name: "caller deadline exceeded", callerErr: context.DeadlineExceeded, wantErr: context.DeadlineExceeded},
		{
			name: "reader timeout with live caller", readerErr: context.DeadlineExceeded,
			wantErr: unavailable, wantLevel: "WARN", wantCause: "storage_or_infrastructure",
		},
		{name: "needs authorization", readerErr: needsAuth, wantErr: upstreamtoken.ErrNeedsAuthorization},
		{
			name: "invalid binding", readerErr: fmt.Errorf("lookup failed: %w", upstreamtoken.ErrInvalidBinding),
			wantErr: unavailable, wantLevel: "ERROR",
		},
		{
			name: "storage failure", readerErr: storageFailure, wantErr: unavailable,
			wantLevel: "WARN", wantCause: "storage_or_infrastructure",
		},
		{
			name: "refresh failed", readerErr: fmt.Errorf("detail: %w", upstreamtoken.ErrRefreshFailed),
			wantErr: unavailable, wantLevel: "WARN", wantCause: "refresh_failed",
		},
		{
			name: "no refresh token", readerErr: fmt.Errorf("detail: %w", upstreamtoken.ErrNoRefreshToken),
			wantErr: unavailable, wantLevel: "DEBUG", wantCause: "no_refresh_token",
		},
		{
			name: "user not found", readerErr: fmt.Errorf("detail: %w", upstreamtoken.ErrSessionNotFound),
			wantErr: unavailable, wantLevel: "DEBUG", wantCause: "user_not_found",
		},
		{
			name: "no canonical user", readerErr: fmt.Errorf("detail: %w", upstreamtoken.ErrNoCanonicalUser),
			wantErr: unavailable, wantLevel: "DEBUG", wantCause: "no_canonical_user",
		},
		{
			name: "nil credential", wantErr: unavailable, wantLevel: "WARN", wantCause: "no_credential_returned",
		},
		{
			name: "empty access token", cred: &upstreamtoken.UpstreamCredential{},
			wantErr: unavailable, wantLevel: "WARN", wantCause: "empty_access_token",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			logs := captureCredentialLogs(t)
			ctx := t.Context()
			switch tt.callerErr {
			case context.Canceled:
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = canceled
			case context.DeadlineExceeded:
				expired, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
				t.Cleanup(cancel)
				ctx = expired
			}
			calls := 0
			creds := upstreamCredentials{reader: delegatedReaderFunc(func(
				gotCtx context.Context, gotUser, gotProvider string,
			) (*upstreamtoken.UpstreamCredential, error) {
				calls++
				require.Equal(t, ctx, gotCtx)
				require.Equal(t, userID, gotUser)
				require.Equal(t, provider, gotProvider)
				return tt.cred, tt.readerErr
			})}

			token, err := creds.accessToken(ctx, identity, provider)
			require.Equal(t, 1, calls)
			if tt.wantErr == nil {
				require.NoError(t, err)
				require.Equal(t, accessToken, token)
				return
			}
			require.Empty(t, token)
			if tt.wantErr == upstreamtoken.ErrNeedsAuthorization {
				var authRequired *authtypes.DelegatedAuthRequiredError
				require.ErrorAs(t, err, &authRequired)
				require.Equal(t, provider, authRequired.Provider)
				require.True(t, errors.Unwrap(err) == upstreamtoken.ErrNeedsAuthorization, "expected bare authorization sentinel")
				require.NotErrorIs(t, err, readerCause)
				var retrieveErr *oauth2.RetrieveError
				require.NotErrorAs(t, err, &retrieveErr)
				require.ErrorContains(t, err, provider)
				require.NotContains(t, err.Error(), tt.readerErr.Error())
			} else {
				require.True(t, err == tt.wantErr, "expected bare sentinel %v, got %v", tt.wantErr, err)
			}
			if tt.wantLevel != "" {
				require.Contains(t, logs.String(), `"level":"`+tt.wantLevel+`"`)
				require.Contains(t, logs.String(), `"provider":"github"`)
				if tt.wantCause != "" {
					require.Contains(t, logs.String(), `"reason":"`+tt.wantCause+`"`)
				}
				if tt.readerErr != nil {
					require.NotContains(t, logs.String(), tt.readerErr.Error())
					require.NotContains(t, logs.String(), `"error"`)
				}
			}

			// Both token lookups share reader errors, but an empty access token
			// is specific to accessToken and is not a reader error.
			if tt.cred == nil {
				idToken, idErr := creds.idToken(ctx, identity, provider)
				require.Equal(t, 2, calls)
				require.Empty(t, idToken)
				require.Equal(t, err, idErr)
			}
		})
	}
}

//nolint:paralleltest // Captures the process-wide default logger for every refusal.
func TestUpstreamCredentialRouteMatrix(t *testing.T) {
	const inbound = "private-direct-bearer"
	const own, other = "own", "other"
	missing := authtypes.ErrUpstreamTokenNotFound
	blocked := authtypes.ErrDirectCredentialNotForwardable
	unavailable := authtypes.ErrDelegatedCredentialUnavailable

	type result struct {
		token string
		err   error
	}
	// Each row lists the expected access, subject and ID credentials, in that order.
	type row struct {
		provider string
		want     [3]result
	}
	mapRows := []row{
		{own, [3]result{{token: "own-access"}, {token: "own-access"}, {token: "own-id"}}},
		{other, [3]result{{token: "other-access"}, {token: "other-access"}, {token: "other-id"}}},
		{"", [3]result{{err: missing}, {token: inbound}, {err: missing}}},
		{"missing", [3]result{{err: missing}, {err: missing}, {err: missing}}},
	}
	validIDToken := signXAATestIDToken(t, jwt.MapClaims{"exp": time.Now().Add(time.Hour).Unix()})
	stored := [3]result{{token: "stored-access"}, {token: "stored-access"}, {token: validIDToken}}
	//nolint:paralleltest // The subtests share the process-wide log destination.
	for _, tc := range []struct {
		name, refusal string
		route         auth.AdmissionRoute
		admit         bool
		rows          []row
	}{
		{name: "unspecified", rows: mapRows},
		{name: "interactive", route: auth.AdmissionRouteInteractive, rows: mapRows},
		{name: "delegated", route: auth.AdmissionRouteDelegated, rows: []row{
			{own, stored}, {other, stored},
			{"", [3]result{{err: unavailable}, {token: inbound}, {err: unavailable}}},
		}},
		{name: "admitted direct", admit: true, rows: []row{
			{own, [3]result{{err: blocked}, {token: inbound}, {err: blocked}}},
			mapRows[1], mapRows[2], mapRows[3],
		}},
		{name: "hand-set direct", route: auth.AdmissionRouteDirect, rows: mapRows, refusal: "no admitted provider"},
		{name: "unknown route", route: "future", rows: mapRows, refusal: "unsupported admission route"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureCredentialLogs(t)
			id := &auth.Identity{Token: inbound, AdmissionRoute: tc.route}
			id.PlatformUserID = "platform-user"
			if tc.admit {
				require.NoError(t, id.AdmitDirect(own))
			}
			// Populate after admission to verify that own-provider entries can't override it.
			id.UpstreamTokens = map[string]string{own: "own-access", other: "other-access"}
			id.UpstreamIDTokens = map[string]string{own: "own-id", other: "other-id"}
			creds := upstreamCredentials{reader: unexpectedCredentialReader(t)}
			if tc.route == auth.AdmissionRouteDelegated {
				creds.reader = delegatedReaderFunc(func(_ context.Context, user, provider string) (*upstreamtoken.UpstreamCredential, error) {
					require.Equal(t, "platform-user", user)
					require.Contains(t, []string{own, other}, provider)
					return &upstreamtoken.UpstreamCredential{AccessToken: "stored-access", IDToken: validIDToken}, nil
				})
			}
			uses := []struct {
				name string
				call func(context.Context, *auth.Identity, string) (string, error)
			}{
				{"access", creds.accessToken}, {"subject", creds.subjectToken}, {"ID", creds.idToken},
			}
			for _, r := range tc.rows {
				for i, use := range uses {
					label := fmt.Sprintf("%s credential for provider %q", use.name, r.provider)
					got, err := use.call(t.Context(), id, r.provider)
					want := r.want[i]
					switch {
					case tc.refusal != "":
						require.ErrorContains(t, err, tc.refusal, label)
						require.Empty(t, got, label)
					case want.err != nil:
						require.ErrorIs(t, err, want.err, label)
						require.Empty(t, got, label)
					default:
						require.NoError(t, err, label)
						require.Equal(t, want.token, got, label)
					}
					if err != nil {
						require.NotContains(t, err.Error(), inbound, label)
					}
					if errors.Is(err, blocked) {
						require.NoError(t, authtypes.DelegatedCredentialError(err))
					}
				}
			}
			require.NotContains(t, logs.String(), inbound)
		})
	}
}

func TestUpstreamCredentialsDelegatedIDToken(t *testing.T) {
	t.Parallel()

	const provider, userID = "github", "platform-user"
	for _, tt := range []struct {
		name   string
		claims jwt.MapClaims
		raw    string
		usable bool
	}{
		{name: "valid", claims: jwt.MapClaims{"exp": time.Now().Add(time.Hour).Unix()}, usable: true},
		{name: "empty"},
		{name: "malformed", raw: "not-a-jwt"},
		{name: "missing expiration", claims: jwt.MapClaims{}},
		{name: "non-numeric expiration", claims: jwt.MapClaims{"exp": "invalid"}},
		{name: "expired", claims: jwt.MapClaims{"exp": time.Now().Add(-time.Second).Unix()}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			stored := tt.raw
			if tt.claims != nil {
				stored = signXAATestIDToken(t, tt.claims)
			}
			identity := &auth.Identity{
				PrincipalInfo:  auth.PrincipalInfo{Subject: "different-subject", PlatformUserID: userID},
				AdmissionRoute: auth.AdmissionRouteDelegated,
			}
			// Only IDToken matters; no access token is needed here.
			var creds upstreamCredentials
			creds.apply(WithUserCredentialReader(delegatedReaderFunc(func(
				ctx context.Context, user, gotProvider string,
			) (*upstreamtoken.UpstreamCredential, error) {
				require.Equal(t, t.Context(), ctx)
				require.Equal(t, userID, user)
				require.Equal(t, provider, gotProvider)
				return &upstreamtoken.UpstreamCredential{IDToken: stored}, nil
			})))

			token, err := creds.idToken(t.Context(), identity, provider)
			if tt.usable {
				require.NoError(t, err)
				require.Equal(t, stored, token)
				return
			}
			require.Empty(t, token)
			var authRequired *authtypes.DelegatedAuthRequiredError
			require.ErrorAs(t, err, &authRequired)
			require.Equal(t, provider, authRequired.Provider)
			require.Same(t, upstreamtoken.ErrNeedsAuthorization, authRequired.Unwrap())
		})
	}
}

func TestIsUsableDelegatedIDToken_ExpiryBoundary(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_800_000_000, 0)
	for _, tt := range []struct {
		name   string
		offset time.Duration
		usable bool
	}{
		{name: "just expired", offset: -time.Second},
		{name: "expires at now"},
		{name: "expires within refresh skew", offset: time.Second, usable: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			idToken := signXAATestIDToken(t, jwt.MapClaims{"exp": now.Add(tt.offset).Unix()})
			require.Equal(t, tt.usable, isUsableDelegatedIDToken(idToken, now))
		})
	}
}

func TestUpstreamCredentialsSubjectToken(t *testing.T) {
	t.Parallel()

	for _, tt := range subjectTokenRouteCases() {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx, reader := tt.setup(t)
			identity, ok := auth.IdentityFromContext(ctx)
			require.True(t, ok)
			creds := upstreamCredentials{reader: reader}
			token, err := creds.subjectToken(ctx, identity, tt.provider())
			tt.checkError(t, err)
			require.Equal(t, tt.wantToken, token)
		})
	}

	t.Run("nil identity and missing inbound token", func(t *testing.T) {
		t.Parallel()

		creds := upstreamCredentials{reader: unexpectedCredentialReader(t)}
		for _, provider := range []string{"", "upstream-provider"} {
			token, err := creds.subjectToken(t.Context(), nil, provider)
			require.ErrorContains(t, err, "no identity")
			require.Empty(t, token)
		}
		token, err := creds.subjectToken(t.Context(), &auth.Identity{
			AdmissionRoute: auth.AdmissionRouteDelegated,
		}, "")
		require.ErrorContains(t, err, "identity has no token")
		require.Empty(t, token)
	})
}

func TestUpstreamCredentialsClearedDirectToken(t *testing.T) {
	t.Parallel()

	const provider = "okta"
	id := createTestIdentity("caller-subject", directSubjectBearer)
	require.NoError(t, id.AdmitDirect(provider))
	id.Token = ""
	id.UpstreamTokens = map[string]string{provider: "map-access-token"}
	id.UpstreamIDTokens = map[string]string{provider: "map-id-token"}

	ctx := t.Context()
	creds := upstreamCredentials{reader: unexpectedCredentialReader(t)}
	for _, subjectProvider := range []string{provider, ""} {
		token, err := creds.subjectToken(ctx, id, subjectProvider)
		require.ErrorContains(t, err, "identity has no token")
		require.Empty(t, token)
	}
	token, err := creds.accessToken(ctx, id, provider)
	require.ErrorIs(t, err, authtypes.ErrDirectCredentialNotForwardable)
	require.Empty(t, token)
	token, err = creds.idToken(ctx, id, provider)
	require.ErrorIs(t, err, authtypes.ErrDirectCredentialNotForwardable)
	require.Empty(t, token)
}

// The resolver and all three strategies enforce the same subject selection contract.
type subjectTokenRouteCase struct {
	name            string
	route           auth.AdmissionRoute
	noProvider      bool
	noReader        bool
	noUserID        bool
	noMapToken      bool
	read            bool
	cred            *upstreamtoken.UpstreamCredential
	readerErr       error
	wantToken       string
	wantErr         error
	wantErrContains string
	admitDirect     bool
	otherProvider   bool
}

func subjectTokenRouteCases() []subjectTokenRouteCase {
	const delegated = auth.AdmissionRouteDelegated
	unavailable := authtypes.ErrDelegatedCredentialUnavailable
	needsAuthorization := upstreamtoken.ErrNeedsAuthorization
	return []subjectTokenRouteCase{
		{name: "delegated-reader-token", route: delegated, read: true, wantToken: "reader-access-token",
			cred: &upstreamtoken.UpstreamCredential{AccessToken: "reader-access-token", IDToken: "reader-id-token"}},
		{name: "delegated-no-provider", route: delegated, noProvider: true, wantToken: "identity-token"},
		{name: "delegated-no-reader", route: delegated, noReader: true, wantErr: unavailable},
		{name: "delegated-needs-authorization", route: delegated, read: true, readerErr: needsAuthorization, wantErr: needsAuthorization},
		{name: "delegated-empty-access-token", route: delegated, read: true, wantErr: unavailable,
			cred: &upstreamtoken.UpstreamCredential{IDToken: "reader-id-token"}},
		{name: "delegated-invalid-binding", route: delegated, read: true, readerErr: upstreamtoken.ErrInvalidBinding, wantErr: unavailable},
		{name: "delegated-no-canonical-user", route: delegated, read: true, readerErr: upstreamtoken.ErrNoCanonicalUser, wantErr: unavailable},
		{name: "delegated-empty-platform-user-id", route: delegated, noUserID: true, wantErr: unavailable},
		{name: "delegated-session-not-found", route: delegated, read: true, readerErr: upstreamtoken.ErrSessionNotFound, wantErr: unavailable},
		{name: "delegated-storage-error", route: delegated, read: true, readerErr: errors.New("storage failure"), wantErr: unavailable},
		{name: "delegated-reader-canceled", route: delegated, read: true, readerErr: context.Canceled, wantErr: unavailable},
		{name: "delegated-reader-timed-out", route: delegated, read: true, readerErr: context.DeadlineExceeded, wantErr: unavailable},
		{name: "delegated-nil-credential", route: delegated, read: true, wantErr: unavailable},
		{name: "interactive-no-provider", route: auth.AdmissionRouteInteractive, noProvider: true, wantToken: "identity-token"},
		{name: "interactive-map-token", route: auth.AdmissionRouteInteractive, wantToken: "map-token"},
		{name: "unspecified-map-token", route: auth.AdmissionRouteUnspecified, wantToken: "map-token"},
		{name: "interactive-zero-options", route: auth.AdmissionRouteInteractive, noReader: true, wantToken: "map-token"},
		{name: "unspecified-zero-options", route: auth.AdmissionRouteUnspecified, noReader: true, wantToken: "map-token"},
		{name: "interactive-missing-map-token", route: auth.AdmissionRouteInteractive, noMapToken: true,
			wantErr: authtypes.ErrUpstreamTokenNotFound},
		// Callers rely on this sentinel mapping to ErrAuthenticationFailed.
		{name: "unspecified-missing-map-token", route: auth.AdmissionRouteUnspecified, noMapToken: true,
			wantErr: authtypes.ErrUpstreamTokenNotFound},
	}
}

func backendSubjectTokenRouteCases() []subjectTokenRouteCase {
	return append(subjectTokenRouteCases(),
		subjectTokenRouteCase{name: "direct-own-provider", admitDirect: true, wantToken: directSubjectBearer},
		subjectTokenRouteCase{name: "direct-unnamed-provider", admitDirect: true, noProvider: true, wantToken: directSubjectBearer},
		subjectTokenRouteCase{name: "direct-other-provider", admitDirect: true, otherProvider: true, wantToken: "other-provider-token"},
		subjectTokenRouteCase{name: "hand-set-direct", route: auth.AdmissionRouteDirect, wantErrContains: "no admitted provider"},
		subjectTokenRouteCase{name: "hand-set-direct-no-provider", route: auth.AdmissionRouteDirect, noProvider: true, wantErrContains: "no admitted provider"},
		subjectTokenRouteCase{name: "unknown-route", route: "future", wantErrContains: "unsupported admission route"},
		subjectTokenRouteCase{name: "unknown-route-no-provider", route: "future", noProvider: true, wantErrContains: "unsupported admission route"},
	)
}

// Exercise characters that must survive form encoding and decoding unchanged.
const directSubjectBearer = "private-direct+subject/%2B="

func (tt subjectTokenRouteCase) provider() string {
	if tt.noProvider {
		return ""
	}
	if tt.otherProvider {
		return "other-provider"
	}
	return "upstream-provider"
}

func (tt subjectTokenRouteCase) setup(t *testing.T) (context.Context, upstreamtoken.UserCredentialReader) {
	t.Helper()

	const userID = "canonical-user"
	identity := createTestIdentity("caller-subject", "identity-token")
	identity.AdmissionRoute = tt.route
	identity.Claims = map[string]any{"sub": identity.Subject, "session_name": tt.name}
	if tt.route == auth.AdmissionRouteDelegated {
		identity.Claims["act"] = map[string]any{"sub": "agent-subject"}
	}
	if tt.admitDirect {
		identity.Token = directSubjectBearer
		require.NoError(t, identity.AdmitDirect("upstream-provider"))
	}
	if !tt.noMapToken {
		identity.UpstreamTokens = map[string]string{"upstream-provider": "map-token", "other-provider": "other-provider-token"}
	}
	if !tt.noUserID {
		identity.PlatformUserID = userID
	}
	ctx := auth.WithIdentity(t.Context(), identity)
	if tt.noReader {
		return ctx, nil
	}

	calls := 0
	t.Cleanup(func() {
		if tt.read {
			require.Equal(t, 1, calls, "reader calls")
		} else {
			require.Zero(t, calls, "reader calls")
		}
	})
	return ctx, delegatedReaderFunc(func(_ context.Context, gotUserID, gotProvider string) (*upstreamtoken.UpstreamCredential, error) {
		calls++
		require.Equal(t, userID, gotUserID)
		require.Equal(t, tt.provider(), gotProvider)
		return tt.cred, tt.readerErr
	})
}

func (tt subjectTokenRouteCase) refused() bool {
	return tt.wantErr != nil || tt.wantErrContains != ""
}

func (tt subjectTokenRouteCase) checkError(t *testing.T, err error) {
	t.Helper()
	if tt.wantErrContains != "" {
		require.ErrorContains(t, err, tt.wantErrContains)
		return
	}
	if tt.wantErr == nil {
		require.NoError(t, err)
		return
	}
	require.ErrorIs(t, err, tt.wantErr)
	if tt.wantErr == upstreamtoken.ErrNeedsAuthorization {
		var authErr *authtypes.DelegatedAuthRequiredError
		require.ErrorAs(t, err, &authErr)
		require.Equal(t, tt.provider(), authErr.Provider)
	}
}

func captureCredentialLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &output
}

func unexpectedCredentialReader(t *testing.T) delegatedReaderFunc {
	t.Helper()
	return func(context.Context, string, string) (*upstreamtoken.UpstreamCredential, error) {
		t.Error("unexpected delegated credential read")
		return nil, upstreamtoken.ErrNeedsAuthorization
	}
}

type delegatedReaderFunc func(context.Context, string, string) (*upstreamtoken.UpstreamCredential, error)

func (f delegatedReaderFunc) GetValidTokensForUser(ctx context.Context, userID, provider string) (*upstreamtoken.UpstreamCredential, error) {
	return f(ctx, userID, provider)
}

type userKeyedFakeReader struct {
	userKeyed bool
	calls     int
}

func (r *userKeyedFakeReader) GetValidTokensForUser(context.Context, string, string) (*upstreamtoken.UpstreamCredential, error) {
	r.calls++
	return &upstreamtoken.UpstreamCredential{AccessToken: "user-keyed-token"}, nil
}

func (r *userKeyedFakeReader) UserKeyed() bool { return r.userKeyed }

func delegatedIdentity() *auth.Identity {
	return &auth.Identity{
		PrincipalInfo:  auth.PrincipalInfo{PlatformUserID: "platform-user"},
		AdmissionRoute: auth.AdmissionRouteDelegated,
	}
}

//nolint:paralleltest // Captures the process-wide default logger.
func TestWithUserCredentialReaderRefusesNonUserKeyed(t *testing.T) {
	logs := captureCredentialLogs(t)
	reader := &userKeyedFakeReader{userKeyed: false}
	var creds upstreamCredentials
	creds.apply(WithUserCredentialReader(reader))

	for range 2 {
		token, err := creds.accessToken(t.Context(), delegatedIdentity(), "github")
		require.Empty(t, token)
		require.Same(t, authtypes.ErrDelegatedCredentialUnavailable, err)
	}
	require.Zero(t, reader.calls)
	require.Equal(t, 1, strings.Count(logs.String(), `"level":"WARN"`))
	require.Contains(t, logs.String(), "does not read user-keyed storage; failing closed")
	require.Equal(t, 1, strings.Count(logs.String(), `"level":"DEBUG"`))
}

func TestWithUserCredentialReaderAcceptsUserKeyed(t *testing.T) {
	t.Parallel()

	reader := &userKeyedFakeReader{userKeyed: true}
	var creds upstreamCredentials
	creds.apply(WithUserCredentialReader(reader))

	token, err := creds.accessToken(t.Context(), delegatedIdentity(), "github")
	require.NoError(t, err)
	require.Equal(t, "user-keyed-token", token)
	require.Equal(t, 1, reader.calls)
}

func TestWithUserCredentialReaderSessionKeyedService(t *testing.T) {
	t.Parallel()

	stor := storage.NewMemoryStorage()
	t.Cleanup(func() { _ = stor.Close() })
	var creds upstreamCredentials
	creds.apply(WithUserCredentialReader(upstreamtoken.NewInProcessService(stor, nil)))

	token, err := creds.accessToken(t.Context(), delegatedIdentity(), "github")
	require.Empty(t, token)
	require.Same(t, authtypes.ErrDelegatedCredentialUnavailable, err)
}

func TestWithUserCredentialReaderLastOptionWins(t *testing.T) {
	t.Parallel()

	good := &userKeyedFakeReader{userKeyed: true}
	var creds upstreamCredentials
	creds.apply(
		WithUserCredentialReader(&userKeyedFakeReader{}),
		WithUserCredentialReader(good),
		nil,
	)
	token, err := creds.accessToken(t.Context(), delegatedIdentity(), "github")
	require.NoError(t, err)
	require.Equal(t, "user-keyed-token", token)
}

func TestWithUserCredentialReaderNilAndValueReaders(t *testing.T) {
	t.Parallel()

	var typedNil *userKeyedFakeReader
	var creds upstreamCredentials
	creds.apply(WithUserCredentialReader(nil), WithUserCredentialReader(typedNil))
	require.Nil(t, creds.reader)
	require.False(t, creds.readerNotUserKeyed)

	valueReader := delegatedReaderFunc(func(context.Context, string, string) (*upstreamtoken.UpstreamCredential, error) {
		return &upstreamtoken.UpstreamCredential{AccessToken: "value-token"}, nil
	})
	var withValue upstreamCredentials
	withValue.apply(WithUserCredentialReader(valueReader))
	token, err := withValue.accessToken(t.Context(), delegatedIdentity(), "github")
	require.NoError(t, err)
	require.Equal(t, "value-token", token)

	structReader := valueStructReader{}
	var withStruct upstreamCredentials
	withStruct.apply(WithUserCredentialReader(structReader))
	require.NotNil(t, withStruct.reader)
}

type valueStructReader struct{}

func (valueStructReader) GetValidTokensForUser(context.Context, string, string) (*upstreamtoken.UpstreamCredential, error) {
	return nil, upstreamtoken.ErrNeedsAuthorization
}

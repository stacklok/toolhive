// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/auth/upstreamtoken"
	upstreamtokenmocks "github.com/stacklok/toolhive/pkg/auth/upstreamtoken/mocks"
	"github.com/stacklok/toolhive/pkg/authserver/claimnames"
)

func TestLoadUpstreamTokens_Outcomes(t *testing.T) {
	t.Parallel()

	const tsid = "session-abc"
	require.NotEmpty(t, ErrUpstreamReauthRequired.Error())
	require.NotEqual(t, upstreamReauthRequired, ErrUpstreamReauthRequired.Error())

	bound := AdmissionPolicy{EmbeddedIssuer: admissionIssuer, Audience: admissionAudience}
	github := upstreamtoken.UpstreamCredential{AccessToken: "gh-token", IDToken: "gh-id"}
	timeout := fmt.Errorf("%w: %w", upstreamtoken.ErrRefreshFailed, context.DeadlineExceeded)

	tests := []struct {
		name            string
		creds           map[string]upstreamtoken.UpstreamCredential
		failed          map[string]error
		readerErr       error
		wantStorage     bool
		wantReauth      bool
		wantUnavailable bool
		wantFailed      []string
		wantStored      []string
		wantTokens      map[string]string
		wantIDTokens    map[string]string
	}{
		{
			name:         "credentials are projected",
			creds:        map[string]upstreamtoken.UpstreamCredential{"github": github, "atlassian": {AccessToken: "atl"}},
			wantTokens:   map[string]string{"github": "gh-token", "atlassian": "atl"},
			wantIDTokens: map[string]string{"github": "gh-id"},
		},
		{
			name:         "access-only provider leaves a non-nil empty ID token map",
			creds:        map[string]upstreamtoken.UpstreamCredential{"atlassian": {AccessToken: "atl"}},
			wantTokens:   map[string]string{"atlassian": "atl"},
			wantIDTokens: map[string]string{},
		},
		{
			name:       "failed providers are reported sorted",
			creds:      map[string]upstreamtoken.UpstreamCredential{"github": github},
			failed:     map[string]error{"zeta": upstreamtoken.ErrRefreshFailed, "alpha": upstreamtoken.ErrRefreshFailed},
			wantReauth: true,
			wantFailed: []string{"alpha", "zeta"},
		},
		{
			name:            "transient refresh failures keep the session and report the providers sorted",
			creds:           map[string]upstreamtoken.UpstreamCredential{"github": github},
			failed:          map[string]error{"zeta": timeout, "alpha": timeout},
			wantUnavailable: true,
			wantFailed:      []string{"alpha", "zeta"},
		},
		{
			name:       "one other failure beside a transient one is a reauth",
			failed:     map[string]error{"zeta": timeout, "alpha": upstreamtoken.ErrRefreshFailed},
			wantReauth: true,
			wantFailed: []string{"alpha", "zeta"},
		},
		{
			name:       "no usable access token reports the stored providers",
			creds:      map[string]upstreamtoken.UpstreamCredential{"b": {IDToken: "id"}, "a": {}},
			wantReauth: true,
			wantStored: []string{"a", "b"},
		},
		{
			name:       "empty credentials map is a reauth with no stored providers",
			creds:      map[string]upstreamtoken.UpstreamCredential{},
			wantReauth: true,
		},
		{
			name:        "reader failure wraps the storage sentinel",
			readerErr:   errors.New("redis down"),
			wantStorage: true,
		},
		{name: "nil credentials load nothing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			reader := upstreamtokenmocks.NewMockTokenReader(gomock.NewController(t))
			reader.EXPECT().GetAllUpstreamCredentials(gomock.Any(), tsid).Return(tt.creds, tt.failed, tt.readerErr)
			identity := &Identity{
				PrincipalInfo:    PrincipalInfo{Subject: "alice", PlatformUserID: "alice"},
				AdmissionRoute:   AdmissionRouteInteractive,
				SessionlessGrant: true,
			}
			token := VerifiedToken{Claims: map[string]any{"sub": "alice", claimnames.TokenSessionIDKey: tsid}}

			err := bound.LoadUpstreamTokens(context.Background(), reader, token, identity)

			var reauth *UpstreamReauthRequiredError
			var unavailable *UpstreamRefreshUnavailableError
			switch {
			case tt.wantStorage:
				require.ErrorIs(t, err, ErrUpstreamStorageUnavailable)
				require.ErrorIs(t, err, tt.readerErr)
				require.NotContains(t, err.Error(), tsid)
			case tt.wantUnavailable:
				require.ErrorIs(t, err, ErrUpstreamRefreshUnavailable)
				require.NotErrorIs(t, err, ErrUpstreamReauthRequired)
				require.NotErrorIs(t, err, ErrUpstreamStorageUnavailable)
				require.ErrorAs(t, err, &unavailable)
				require.Equal(t, tt.wantFailed, unavailable.FailedProviders)
				require.NotContains(t, err.Error(), tsid)
			case tt.wantReauth:
				require.NotErrorIs(t, err, ErrUpstreamRefreshUnavailable)
				require.ErrorIs(t, err, ErrUpstreamReauthRequired)
				require.ErrorAs(t, err, &reauth)
				require.Equal(t, tt.wantFailed, reauth.FailedProviders)
				require.Equal(t, tt.wantStored, reauth.StoredProviders)
				require.NotContains(t, err.Error(), tsid)
			default:
				require.NoError(t, err)
			}
			require.Equal(t, tt.wantTokens, identity.UpstreamTokens)
			require.Equal(t, tt.wantIDTokens, identity.UpstreamIDTokens)
			require.False(t, identity.SessionlessGrant, "final whatever the outcome")
		})
	}
}

func TestLoadUpstreamTokens_SkipsAndSessionlessGrant(t *testing.T) {
	t.Parallel()

	expired := time.Now().Add(-time.Hour).Truncate(time.Second)
	tests := []struct {
		name       string
		nilReader  bool
		tsid       any // nil means absent
		admittedAt time.Time
		// identityAdmittedAt is set on the identity, not on the token.
		identityAdmittedAt time.Time
		nilIdentity        bool
		wantErr            error
		wantRead           bool
		wantGrant          bool
		wantTokens         bool
	}{
		{name: "nil reader changes nothing", nilReader: true, tsid: "t", wantGrant: true},
		{name: "nil reader with nil identity does nothing", nilReader: true, nilIdentity: true, tsid: "t"},
		{name: "reader with nil identity is an error and reads nothing", nilIdentity: true, tsid: "t", wantErr: ErrNilIdentity},
		{name: "no tsid reads nothing and keeps the grant", wantGrant: true},
		{name: "empty tsid reads nothing and keeps the grant", tsid: "", wantGrant: true},
		{name: "non-string tsid reads nothing and keeps the grant", tsid: 42, wantGrant: true},
		{name: "usable tsid loads and clears the grant", tsid: "t", wantRead: true, wantTokens: true},
		{name: "expired admission skips the load but still clears the grant", tsid: "t", admittedAt: expired},
		{
			name: "expired admission on the identity alone skips the load and clears the grant",
			tsid: "t", identityAdmittedAt: expired,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			claims := jwt.MapClaims{"sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}
			if !tt.admittedAt.IsZero() {
				claims["exp"] = expired.Unix()
			}
			if tt.tsid != nil {
				claims[claimnames.TokenSessionIDKey] = tt.tsid
			}
			identity := &Identity{
				PrincipalInfo:       PrincipalInfo{Subject: "alice", PlatformUserID: "alice"},
				SessionlessGrant:    true,
				AdmittedAfterExpiry: tt.identityAdmittedAt,
			}
			if tt.nilIdentity {
				identity = nil
			}
			var reader upstreamtoken.TokenReader
			if !tt.nilReader {
				mock := upstreamtokenmocks.NewMockTokenReader(gomock.NewController(t))
				if tt.wantRead {
					mock.EXPECT().GetAllUpstreamCredentials(gomock.Any(), "t").
						Return(map[string]upstreamtoken.UpstreamCredential{"github": {AccessToken: "x"}}, nil, nil)
				}
				reader = mock
			}

			err := AdmissionPolicy{}.LoadUpstreamTokens(context.Background(), reader,
				VerifiedToken{Claims: claims, AdmittedAfterExpiry: tt.admittedAt}, identity)

			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			if identity == nil {
				return
			}
			require.Equal(t, tt.wantGrant, identity.SessionlessGrant)
			require.Equal(t, tt.wantTokens, identity.UpstreamTokens != nil)
		})
	}
}

func TestLoadUpstreamTokens_SubjectMismatch(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		sub       any // nil means absent
		subject   string
		nilReader bool
	}{
		{name: "different subject", sub: "bob", subject: "alice"},
		{name: "missing sub", subject: "alice"},
		{name: "empty sub is rejected even if it matches", sub: "", subject: ""},
		{name: "non-string sub", sub: 42, subject: "alice"},
		{name: "nil reader ignores a different subject", sub: "bob", subject: "alice", nilReader: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			claims := map[string]any{claimnames.TokenSessionIDKey: "session-abc"}
			if tt.sub != nil {
				claims["sub"] = tt.sub
			}
			identity := &Identity{
				PrincipalInfo:    PrincipalInfo{Subject: tt.subject},
				UpstreamTokens:   map[string]string{"github": "existing-token"},
				SessionlessGrant: true,
			}
			var reader upstreamtoken.TokenReader
			if !tt.nilReader {
				reader = upstreamtokenmocks.NewMockTokenReader(gomock.NewController(t))
			}

			err := AdmissionPolicy{}.LoadUpstreamTokens(context.Background(), reader, VerifiedToken{Claims: claims}, identity)

			if tt.nilReader {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrTokenIdentityMismatch)
				require.NotErrorIs(t, err, ErrUpstreamStorageUnavailable)
			}
			require.True(t, identity.SessionlessGrant)
			require.Equal(t, map[string]string{"github": "existing-token"}, identity.UpstreamTokens)
		})
	}
}

func TestLoadUpstreamTokens_ReadsTSIDFromRawClaims(t *testing.T) {
	t.Parallel()

	policy := AdmissionPolicy{EmbeddedIssuer: admissionIssuer, Audience: admissionAudience}
	token := VerifiedToken{
		Raw: "token",
		Claims: map[string]any{
			"sub": "alice", "iss": admissionIssuer, "aud": admissionAudience,
			claimnames.TokenSessionIDKey: "raw-tsid", claimnames.NoUpstreamSessionKey: true,
		},
		KeySource: KeySourceEmbedded,
	}
	identity, err := policy.Identity(token)
	require.NoError(t, err)
	require.NotContains(t, identity.Claims, claimnames.TokenSessionIDKey)
	require.False(t, identity.SessionlessGrant, "Identity withholds the grant for a raw tsid")
	identity.SessionlessGrant = true // a caller-built grant that the load must clear

	reader := upstreamtokenmocks.NewMockTokenReader(gomock.NewController(t))
	reader.EXPECT().GetAllUpstreamCredentials(gomock.Any(), "raw-tsid").
		Return(map[string]upstreamtoken.UpstreamCredential{"github": {AccessToken: "x"}}, nil, nil)

	require.NoError(t, policy.LoadUpstreamTokens(context.Background(), reader, token, identity))
	require.Equal(t, map[string]string{"github": "x"}, identity.UpstreamTokens)
	require.False(t, identity.SessionlessGrant)
}

func TestLoadUpstreamTokens_PrefilledUpstreamTokensClearGrant(t *testing.T) {
	t.Parallel()

	identity := &Identity{
		PrincipalInfo:    PrincipalInfo{Subject: "alice", PlatformUserID: "alice"},
		UpstreamTokens:   map[string]string{"github": "x"},
		SessionlessGrant: true,
	}
	reader := upstreamtokenmocks.NewMockTokenReader(gomock.NewController(t))

	require.NoError(t, AdmissionPolicy{}.LoadUpstreamTokens(context.Background(), reader,
		VerifiedToken{Claims: map[string]any{"sub": "alice"}}, identity))
	require.False(t, identity.SessionlessGrant)
}

func TestLoadUpstreamTokens_PlatformUserOnContext(t *testing.T) {
	t.Parallel()

	const tsid = "session-abc"
	bound := AdmissionPolicy{EmbeddedIssuer: admissionIssuer, Audience: admissionAudience}
	unbound := AdmissionPolicy{}
	blankIssuer := AdmissionPolicy{EmbeddedIssuer: "  \t", Audience: admissionAudience}
	token := VerifiedToken{Claims: map[string]any{"sub": "alice", claimnames.TokenSessionIDKey: tsid}}

	tests := []struct {
		name       string
		policy     AdmissionPolicy
		route      AdmissionRoute
		userID     string
		wantErr    error
		wantReader string
	}{
		{
			name: "empty user fails closed despite inherited user", policy: bound,
			route: AdmissionRouteInteractive, wantErr: ErrNoPlatformUser,
		},
		{
			name: "whitespace user is read as given", policy: bound,
			route: AdmissionRouteInteractive, userID: "  ", wantReader: "  ",
		},
		{
			name: "bound non-interactive accepts an empty PlatformUserID and shadows the inherited user", policy: bound,
			route: AdmissionRouteUnspecified, userID: "", wantReader: "",
		},
		{
			name: "empty user on an unbound interactive route leaves the context alone", policy: unbound,
			route: AdmissionRouteInteractive, wantReader: "bob",
		},
		{
			name: "unbound policy keeps the inherited user over the mapped user", policy: unbound,
			route: AdmissionRouteInteractive, userID: "platform-alice", wantReader: "bob",
		},
		{
			name: "whitespace-only issuer is unbound and keeps the inherited user", policy: blankIssuer,
			route: AdmissionRouteInteractive, userID: "platform-alice", wantReader: "bob",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			reader := upstreamtokenmocks.NewMockTokenReader(gomock.NewController(t))
			if tt.wantErr == nil {
				reader.EXPECT().GetAllUpstreamCredentials(gomock.Any(), tsid).DoAndReturn(
					func(ctx context.Context, _ string) (map[string]upstreamtoken.UpstreamCredential, map[string]error, error) {
						user, ok := PlatformUserFromContext(ctx)
						require.True(t, ok)
						require.Equal(t, tt.wantReader, user)
						canonical, ok := CanonicalUserFromContext(ctx)
						require.True(t, ok)
						require.Equal(t, tt.wantReader, canonical)
						return nil, nil, nil
					})
			}
			identity := &Identity{
				PrincipalInfo:    PrincipalInfo{Subject: "alice", PlatformUserID: tt.userID},
				AdmissionRoute:   tt.route,
				SessionlessGrant: true,
			}
			ctx := WithPlatformUser(context.Background(), "bob")

			err := tt.policy.LoadUpstreamTokens(ctx, reader, token, identity)

			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				require.NotErrorIs(t, err, ErrUpstreamStorageUnavailable)
			} else {
				require.NoError(t, err)
			}
			require.Nil(t, identity.UpstreamTokens)
			require.Nil(t, identity.UpstreamIDTokens)
			require.False(t, identity.SessionlessGrant, "cleared for a usable tsid, also on error")
		})
	}
}

func TestLoadUpstreamTokens_DoesNotPublishToAuditHolder(t *testing.T) {
	t.Parallel()

	const tsid = "session-abc"
	original := &Identity{PrincipalInfo: PrincipalInfo{Subject: "original"}}
	holder := &IdentityHolder{Identity: original}
	ctx := WithIdentityHolder(context.Background(), holder)
	identity := &Identity{
		PrincipalInfo:  PrincipalInfo{Subject: "alice", PlatformUserID: "alice"},
		AdmissionRoute: AdmissionRouteInteractive,
	}
	reader := upstreamtokenmocks.NewMockTokenReader(gomock.NewController(t))
	reader.EXPECT().GetAllUpstreamCredentials(gomock.Any(), tsid).DoAndReturn(
		func(ctx context.Context, _ string) (map[string]upstreamtoken.UpstreamCredential, map[string]error, error) {
			got, ok := IdentityFromContext(ctx)
			require.True(t, ok)
			require.Same(t, identity, got)
			return nil, nil, errors.New("redis down")
		})
	bound := AdmissionPolicy{EmbeddedIssuer: admissionIssuer, Audience: admissionAudience}

	err := bound.LoadUpstreamTokens(ctx, reader,
		VerifiedToken{Claims: map[string]any{"sub": "alice", claimnames.TokenSessionIDKey: tsid}}, identity)

	require.ErrorIs(t, err, ErrUpstreamStorageUnavailable)
	require.Same(t, original, holder.Identity)
}

func TestLoadUpstreamTokens_RejectsDirectIdentity(t *testing.T) {
	t.Parallel()

	const tsid = "session-abc"
	bound := AdmissionPolicy{EmbeddedIssuer: admissionIssuer, Audience: admissionAudience}
	token := VerifiedToken{Claims: map[string]any{"sub": "alice", claimnames.TokenSessionIDKey: tsid}}

	tests := []struct {
		name  string
		build func(t *testing.T) *Identity
	}{
		{
			name: "admitted direct identity",
			build: func(t *testing.T) *Identity {
				t.Helper()
				id := &Identity{
					PrincipalInfo: PrincipalInfo{Subject: "alice", PlatformUserID: "alice"},
					Token:         "direct-access-token",
				}
				require.NoError(t, id.AdmitDirect("entra"))
				return id
			},
		},
		{
			name: "hand-set direct route",
			build: func(t *testing.T) *Identity {
				t.Helper()
				return &Identity{
					PrincipalInfo:  PrincipalInfo{Subject: "alice", PlatformUserID: "alice"},
					Token:          "direct-access-token",
					AdmissionRoute: AdmissionRouteDirect,
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			identity := tt.build(t)
			// Mock expects zero calls: LoadUpstreamTokens must refuse before calling the reader.
			reader := upstreamtokenmocks.NewMockTokenReader(gomock.NewController(t))

			err := bound.LoadUpstreamTokens(context.Background(), reader, token, identity)

			require.ErrorContains(t, err, "direct identity")
			require.NotErrorIs(t, err, ErrUpstreamStorageUnavailable)
			require.Nil(t, identity.UpstreamTokens)
			require.Nil(t, identity.UpstreamIDTokens)
		})
	}
}

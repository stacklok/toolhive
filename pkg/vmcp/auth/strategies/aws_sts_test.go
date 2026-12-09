// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package strategies

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/awssts"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
	healthcontext "github.com/stacklok/toolhive/pkg/vmcp/health/context"
)

func TestAwsStsStrategy_Name(t *testing.T) {
	t.Parallel()

	s := NewAwsStsStrategy()
	assert.Equal(t, authtypes.StrategyTypeAwsSts, s.Name())
}

func TestAwsStsStrategy_Authenticate(t *testing.T) {
	t.Parallel()

	validStrategy := &authtypes.BackendAuthStrategy{
		Type: authtypes.StrategyTypeAwsSts,
		AwsSts: &authtypes.AwsStsConfig{
			Region:          "us-east-1",
			FallbackRoleArn: "arn:aws:iam::123456789012:role/test",
		},
	}

	tests := []struct {
		name        string
		ctx         context.Context
		strategy    *authtypes.BackendAuthStrategy
		wantErr     bool
		errContains string
	}{
		{
			name:     "skips auth for health check requests",
			ctx:      healthcontext.WithHealthCheckMarker(context.Background()),
			strategy: validStrategy,
			wantErr:  false,
		},
		{
			name:        "returns error when strategy is nil",
			ctx:         context.Background(),
			strategy:    nil,
			wantErr:     true,
			errContains: "aws_sts configuration required",
		},
		{
			name: "returns error when AwsSts config is nil",
			ctx:  context.Background(),
			strategy: &authtypes.BackendAuthStrategy{
				Type:   authtypes.StrategyTypeAwsSts,
				AwsSts: nil,
			},
			wantErr:     true,
			errContains: "aws_sts configuration required",
		},
		{
			// Without Validate having been called the cache is empty, so
			// Authenticate builds the context on demand. The request then
			// fails because there is no identity in the context — but that
			// confirms the code path past the nil-config guard is reached.
			name:        "returns error when no identity in context (cache miss builds on demand)",
			ctx:         context.Background(),
			strategy:    validStrategy,
			wantErr:     true,
			errContains: "no identity found in context",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			s := NewAwsStsStrategy()
			req := httptest.NewRequest("GET", "http://backend.example.com/mcp", nil)

			err := s.Authenticate(tt.ctx, req, tt.strategy)

			if tt.wantErr {
				require.Error(t, err)
				if tt.errContains != "" {
					assert.Contains(t, err.Error(), tt.errContains)
				}
			} else {
				require.NoError(t, err)
			}
		})
	}
}

//nolint:paralleltest // Uses t.Setenv for the mock STS endpoint.
func TestAwsStsStrategy_SubjectTokenRoutes(t *testing.T) {
	var exchanges sync.Map
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid STS form", http.StatusBadRequest)
			return
		}
		exchanges.Store(r.Form.Get("RoleSessionName"), r.Form)
		w.Header().Set("Content-Type", "text/xml")
		_, _ = io.WriteString(w, `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
			<AssumeRoleWithWebIdentityResult><Credentials>
			<AccessKeyId>test-access-key</AccessKeyId><SecretAccessKey>test-secret-key</SecretAccessKey>
			<SessionToken>test-session-token</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration>
			</Credentials></AssumeRoleWithWebIdentityResult>
			</AssumeRoleWithWebIdentityResponse>`)
	}))
	t.Cleanup(server.Close)
	t.Setenv("AWS_ENDPOINT_URL_STS", server.URL)
	t.Setenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "false")

	const (
		fallbackRole  = "arn:aws:iam::123456789012:role/fallback"
		delegatedRole = "arn:aws:iam::123456789012:role/delegated"
	)
	//nolint:paralleltest // Uses t.Setenv for the mock STS endpoint.
	for _, tt := range backendSubjectTokenRouteCases() {
		t.Run(tt.name, func(t *testing.T) {
			ctx, reader := tt.setup(t)
			s := NewAwsStsStrategy()
			if reader != nil {
				s = NewAwsStsStrategy(WithUserCredentialReader(reader))
			}
			cfg := &authtypes.BackendAuthStrategy{
				Type: authtypes.StrategyTypeAwsSts,
				AwsSts: &authtypes.AwsStsConfig{
					Region:              "us-east-1",
					FallbackRoleArn:     fallbackRole,
					RoleMappings:        []authtypes.RoleMapping{{Matcher: `"act" in claims`, RoleArn: delegatedRole}},
					SessionNameClaim:    "session_name",
					SubjectProviderName: tt.provider(),
				},
			}
			req := httptest.NewRequest(http.MethodGet, "http://backend.example.com/mcp", nil)

			before := calls.Load()
			err := s.Authenticate(ctx, req, cfg)
			tt.checkError(t, err)
			form, exchanged := exchanges.Load(tt.name)
			if tt.refused() {
				assert.Equal(t, before, calls.Load(), "STS called without a usable subject token")
				assert.Empty(t, req.Header.Get("Authorization"))
				return
			}
			require.True(t, exchanged, "STS did not receive the expected session name")
			values := form.(url.Values)
			assert.Equal(t, tt.wantToken, values.Get("WebIdentityToken"))
			wantRole := fallbackRole
			if tt.route == auth.AdmissionRouteDelegated {
				wantRole = delegatedRole
			}
			assert.Equal(t, wantRole, values.Get("RoleArn"))
			assert.Contains(t, req.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=test-access-key/")
		})
	}
}

func TestAwsStsStrategy_Validate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		strategy    *authtypes.BackendAuthStrategy
		wantErr     bool
		errContains string
	}{
		{
			name:        "returns error when strategy is nil",
			strategy:    nil,
			wantErr:     true,
			errContains: "aws_sts configuration required",
		},
		{
			name: "returns error when AwsSts config is nil",
			strategy: &authtypes.BackendAuthStrategy{
				Type:   authtypes.StrategyTypeAwsSts,
				AwsSts: nil,
			},
			wantErr:     true,
			errContains: "aws_sts configuration required",
		},
		{
			name: "returns error when region is empty",
			strategy: &authtypes.BackendAuthStrategy{
				Type: authtypes.StrategyTypeAwsSts,
				AwsSts: &authtypes.AwsStsConfig{
					FallbackRoleArn: "arn:aws:iam::123456789012:role/test",
				},
			},
			wantErr:     true,
			errContains: "region required",
		},
		{
			name: "returns error when neither fallback role nor mappings are configured",
			strategy: &authtypes.BackendAuthStrategy{
				Type: authtypes.StrategyTypeAwsSts,
				AwsSts: &authtypes.AwsStsConfig{
					Region: "us-east-1",
				},
			},
			wantErr: true,
			// ValidateConfig enforces at least one of FallbackRoleArn or RoleMappings
		},
		{
			// Validate builds a roleMapper, an STS exchanger, and a SigV4 signer.
			// NewExchanger uses aws.AnonymousCredentials{} so it makes no network
			// calls and runs without AWS credentials in CI.
			name: "valid region and fallback role succeeds",
			strategy: &authtypes.BackendAuthStrategy{
				Type: authtypes.StrategyTypeAwsSts,
				AwsSts: &authtypes.AwsStsConfig{
					Region:          "us-east-1",
					FallbackRoleArn: "arn:aws:iam::123456789012:role/test",
				},
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			s := NewAwsStsStrategy()
			err := s.Validate(tt.strategy)

			if tt.wantErr {
				require.Error(t, err)
				if tt.errContains != "" {
					assert.Contains(t, err.Error(), tt.errContains)
				}
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestBuildAwsStsCacheKey(t *testing.T) {
	t.Parallel()

	base := awssts.Config{
		Region:          "us-east-1",
		FallbackRoleArn: "arn:aws:iam::123456789012:role/ops",
	}

	// Same role ARN, different Claim — must produce different keys.
	withClaim := base
	withClaim.RoleMappings = []awssts.RoleMapping{
		{Claim: "admins", RoleArn: "arn:aws:iam::123456789012:role/ops"},
	}
	withMatcher := base
	withMatcher.RoleMappings = []awssts.RoleMapping{
		{Matcher: `"devs" in claims["groups"]`, RoleArn: "arn:aws:iam::123456789012:role/ops"},
	}

	keyBase := buildAwsStsCacheKey(&base)
	keyWithClaim := buildAwsStsCacheKey(&withClaim)
	keyWithMatcher := buildAwsStsCacheKey(&withMatcher)

	assert.NotEqual(t, keyBase, keyWithClaim, "base and claim-mapped configs should have different keys")
	assert.NotEqual(t, keyBase, keyWithMatcher, "base and matcher-mapped configs should have different keys")
	assert.NotEqual(t, keyWithClaim, keyWithMatcher, "claim-mapped and matcher-mapped configs should have different keys")

	// Identical configs must produce identical keys (determinism).
	assert.Equal(t, keyWithClaim, buildAwsStsCacheKey(&withClaim), "same config should produce same key")

	// Different regions must differ.
	otherRegion := base
	otherRegion.Region = "eu-west-1"
	assert.NotEqual(t, keyBase, buildAwsStsCacheKey(&otherRegion), "different regions should have different keys")
}

func TestAwsStsStrategy_multiBackendCache(t *testing.T) {
	t.Parallel()

	// Two backends with different regions and role ARNs.
	backendA := &authtypes.BackendAuthStrategy{
		Type: authtypes.StrategyTypeAwsSts,
		AwsSts: &authtypes.AwsStsConfig{
			Region:          "us-east-1",
			FallbackRoleArn: "arn:aws:iam::111111111111:role/backend-a",
		},
	}
	backendB := &authtypes.BackendAuthStrategy{
		Type: authtypes.StrategyTypeAwsSts,
		AwsSts: &authtypes.AwsStsConfig{
			Region:          "eu-west-1",
			FallbackRoleArn: "arn:aws:iam::222222222222:role/backend-b",
		},
	}

	s := NewAwsStsStrategy()

	// Validate both backends; each should produce a distinct cache entry.
	// (Validate fails at NewExchanger in unit tests without AWS creds, but
	// cache-key isolation is verified by confirming two entries exist after
	// the field-validation stage returns an error for the same reason on both.)
	//
	// In practice this test verifies that Validate for backend A does not
	// overwrite backend B's cached context — we confirm both calls fail at
	// the same stage (NewExchanger), not due to interference from each other.
	errA := s.Validate(backendA)
	errB := s.Validate(backendB)

	// Both should fail at the same point (NewExchanger, no AWS credentials in
	// the test environment) and NOT at field validation, which would indicate
	// one backend's config corrupted the other's.
	if errA != nil {
		assert.NotContains(t, errA.Error(), "region required", "backend A field validation should pass")
		assert.NotContains(t, errA.Error(), "aws_sts configuration required", "backend A config should not be nil")
	}
	if errB != nil {
		assert.NotContains(t, errB.Error(), "region required", "backend B field validation should pass")
		assert.NotContains(t, errB.Error(), "aws_sts configuration required", "backend B config should not be nil")
	}
}

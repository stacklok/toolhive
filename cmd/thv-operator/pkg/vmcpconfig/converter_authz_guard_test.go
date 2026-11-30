// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package vmcpconfig

import (
	"reflect"
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/stacklok/toolhive/pkg/authz/authorizers/cedar"
	vmcpconfig "github.com/stacklok/toolhive/pkg/vmcp/config"
)

// excludedCedarOptionFields lists cedar.ConfigOptions fields the converter
// deliberately does NOT copy from the authz payload. PrimaryUpstreamProvider
// is an auth-server (control-plane) property resolved from
// spec.authServerConfig by resolvePrimaryUpstreamProvider; a data-plane
// config author must never pick the trusted upstream.
var excludedCedarOptionFields = map[string]bool{
	"PrimaryUpstreamProvider": true,
}

// fullCedarOptions returns a valid Cedar payload with every cedar.ConfigOptions
// field set, and fails if any field is left zero. A zero field would match a
// dropped (zero) value on the converted side and let the guard pass for the
// wrong reason, so a new option must be given a value here before the guard
// can pass.
func fullCedarOptions(t *testing.T) cedar.ConfigOptions {
	t.Helper()

	opts := cedar.ConfigOptions{
		Policies: []string{
			`permit(principal in ClaimGroup::"engineering", action == Action::"call_tool", resource);`,
		},
		EntitiesJSON:            `[{"uid":{"type":"ClaimGroup","id":"engineering"}}]`,
		PrimaryUpstreamProvider: "google",
		GroupClaimName:          "groups",
		RoleClaimName:           "roles",
		GroupEntityType:         "ClaimGroup",
		MultiValuedClaims:       []string{"scope"},
	}

	val := reflect.ValueOf(opts)
	for i := range val.NumField() {
		require.False(t, val.Field(i).IsZero(),
			"set cedar.ConfigOptions.%s to a non-zero value in fullCedarOptions", val.Type().Field(i).Name)
	}
	return opts
}

// assertEveryCedarOptionCarried matches cedar.ConfigOptions fields to
// vmcpconfig.AuthzConfig fields by name and checks every value came through
// the converter, except the deliberate exclusions, which must stay empty.
func assertEveryCedarOptionCarried(t *testing.T, want cedar.ConfigOptions, got *vmcpconfig.AuthzConfig) {
	t.Helper()

	wantVal := reflect.ValueOf(want)
	gotVal := reflect.ValueOf(got).Elem()
	for i := range wantVal.NumField() {
		name := wantVal.Type().Field(i).Name
		dst := gotVal.FieldByName(name)
		require.True(t, dst.IsValid(),
			"vmcpconfig.AuthzConfig has no field %q to carry cedar.ConfigOptions.%s; add it and plumb it "+
				"through resolveAuthzConfigRef/convertAuthzConfig, or list it in excludedCedarOptionFields "+
				"with a comment explaining why", name, name)

		if excludedCedarOptionFields[name] {
			assert.True(t, dst.IsZero(),
				"cedar.ConfigOptions.%s is excluded and must not be copied from the payload (got %v)",
				name, dst.Interface())
			continue
		}
		assert.Equal(t, wantVal.Field(i).Interface(), dst.Interface(),
			"cedar.ConfigOptions.%s was not carried through to vmcpconfig.AuthzConfig", name)
	}
}

// TestConvertAuthzConfig_MapsEveryCedarOption is the guard test for #6737.
// Both authz sources (MCPAuthzConfig reference and ConfigMap) are fed a
// payload built from fullCedarOptions, and the converted config must carry
// every field through, matched by name, so the next option cannot be silently
// dropped the way multi_valued_claims was.
func TestConvertAuthzConfig_MapsEveryCedarOption(t *testing.T) {
	t.Parallel()

	opts := fullCedarOptions(t)

	t.Run("MCPAuthzConfig ref path", func(t *testing.T) {
		t.Parallel()

		authzCfg := newMCPAuthzConfig("shared-authz", "cedarv1", mustJSON(opts), true)
		vmcp := newAuthzVmcpForRef("shared-authz")

		ctx := log.IntoContext(t.Context(), logr.Discard())
		converter := converterWithObjects(t, authzCfg)

		cfg, _, err := converter.Convert(ctx, vmcp, nil)
		require.NoError(t, err)
		require.NotNil(t, cfg.IncomingAuth)
		require.NotNil(t, cfg.IncomingAuth.Authz)

		assertEveryCedarOptionCarried(t, opts, cfg.IncomingAuth.Authz)
	})

	t.Run("ConfigMap path", func(t *testing.T) {
		t.Parallel()

		payload := newCedarV1Payload(func(m map[string]any) {
			m["cedar"] = opts
		})
		cm := newAuthzConfigMap("authz-cm", "default", "authz.json", payload)
		vmcp := newAuthzVmcpForConfigMap("authz-cm", "authz.json", authServerCfg{}, nil)

		ctx := log.IntoContext(t.Context(), logr.Discard())
		converter := converterWithObjects(t, cm)

		cfg, _, err := converter.Convert(ctx, vmcp, nil)
		require.NoError(t, err)
		require.NotNil(t, cfg.IncomingAuth)
		require.NotNil(t, cfg.IncomingAuth.Authz)

		assertEveryCedarOptionCarried(t, opts, cfg.IncomingAuth.Authz)
	})
}

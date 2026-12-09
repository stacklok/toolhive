// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package controllerutil provides utility functions for the ToolHive Kubernetes operator controllers.
package controllerutil

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/kubernetes/configmaps"
	"github.com/stacklok/toolhive/pkg/authz"
	"github.com/stacklok/toolhive/pkg/authz/authorizers/cedar"
	"github.com/stacklok/toolhive/pkg/runner"
	"github.com/stacklok/toolhive/pkg/yamlutil"
)

const (
	// DefaultAuthzKey is the default key for authorization policies in ConfigMaps
	DefaultAuthzKey = "authz.json"

	// AuthzConfigVersion is the version stamped onto authz configs written or
	// constructed by the operator. Kept consistent across `EnsureAuthzConfigMap`
	// and `BuildInlineCedarAuthzConfig` so a future version enum on
	// `authz.Config.Validate()` does not see two divergent values from the same
	// pipeline. The rest of `pkg/authz/` uses the same literal.
	AuthzConfigVersion = "1.0"
)

// GenerateAuthzVolumeConfig generates volume mount and volume for authorization policies
func GenerateAuthzVolumeConfig(
	authzConfig *mcpv1beta1.AuthzConfigRef,
	resourceName string,
) (*corev1.VolumeMount, *corev1.Volume) {
	if authzConfig == nil {
		return nil, nil
	}

	switch authzConfig.Type {
	case mcpv1beta1.AuthzConfigTypeConfigMap:
		if authzConfig.ConfigMap == nil {
			return nil, nil
		}

		volumeMount := &corev1.VolumeMount{
			Name:      "authz-config",
			MountPath: "/etc/toolhive/authz",
			ReadOnly:  true,
		}

		volume := &corev1.Volume{
			Name: "authz-config",
			VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{
						Name: authzConfig.ConfigMap.Name,
					},
					Items: []corev1.KeyToPath{
						{
							Key: func() string {
								if authzConfig.ConfigMap.Key != "" {
									return authzConfig.ConfigMap.Key
								}
								return DefaultAuthzKey
							}(),
							Path: DefaultAuthzKey,
						},
					},
				},
			},
		}

		return volumeMount, volume

	case mcpv1beta1.AuthzConfigTypeInline:
		if authzConfig.Inline == nil {
			return nil, nil
		}

		volumeMount := &corev1.VolumeMount{
			Name:      "authz-config",
			MountPath: "/etc/toolhive/authz",
			ReadOnly:  true,
		}

		volume := &corev1.Volume{
			Name: "authz-config",
			VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{
						Name: fmt.Sprintf("%s-authz-inline", resourceName),
					},
					Items: []corev1.KeyToPath{
						{
							Key:  DefaultAuthzKey,
							Path: DefaultAuthzKey,
						},
					},
				},
			},
		}

		return volumeMount, volume

	default:
		return nil, nil
	}
}

// EnsureAuthzConfigMap ensures the authorization ConfigMap exists for inline configuration
func EnsureAuthzConfigMap(
	ctx context.Context,
	c client.Client,
	scheme *runtime.Scheme,
	owner client.Object,
	namespace string,
	resourceName string,
	authzConfig *mcpv1beta1.AuthzConfigRef,
	labels map[string]string,
) error {
	if authzConfig == nil || authzConfig.Type != mcpv1beta1.AuthzConfigTypeInline ||
		authzConfig.Inline == nil {
		return nil
	}

	configMapName := fmt.Sprintf("%s-authz-inline", resourceName)

	authzConfigData := map[string]interface{}{
		"version": AuthzConfigVersion,
		"type":    "cedarv1",
		"cedar": map[string]interface{}{
			"policies": authzConfig.Inline.Policies,
			"entities_json": func() string {
				if authzConfig.Inline.EntitiesJSON != "" {
					return authzConfig.Inline.EntitiesJSON
				}
				return "[]"
			}(),
		},
	}

	authzConfigJSON, err := json.Marshal(authzConfigData)
	if err != nil {
		return fmt.Errorf("failed to marshal inline authz config: %w", err)
	}

	configMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      configMapName,
			Namespace: namespace,
			Labels:    labels,
		},
		Data: map[string]string{
			DefaultAuthzKey: string(authzConfigJSON),
		},
	}

	// Use the kubernetes configmaps client for upsert operations
	configMapsClient := configmaps.NewClient(c, scheme)
	if _, err := configMapsClient.UpsertWithOwnerReference(ctx, configMap, owner); err != nil {
		return fmt.Errorf("failed to upsert authorization ConfigMap: %w", err)
	}

	return nil
}

// BuildInlineCedarAuthzConfig constructs an *authz.Config from the inline
// section of an AuthzConfigRef, threading the JWT-claim mapping fields on the
// parent AuthzConfigRef (GroupClaimName, RoleClaimName, GroupEntityType,
// MultiValuedClaims) into cedar.ConfigOptions via
// ApplyClaimMappingOverridesToOptions. The returned config maintains backwards
// compatibility with the v1.0 Cedar schema.
//
// This helper is exposed so callers and tests can inspect the resulting
// *authz.Config without going through the runner builder.
func BuildInlineCedarAuthzConfig(authzRef *mcpv1beta1.AuthzConfigRef) (*authz.Config, error) {
	if authzRef == nil || authzRef.Inline == nil {
		return nil, fmt.Errorf("inline authz config type specified but inline config is nil")
	}
	opts := ApplyClaimMappingOverridesToOptions(&cedar.ConfigOptions{
		Policies:     authzRef.Inline.Policies,
		EntitiesJSON: authzRef.Inline.EntitiesJSON,
	}, authzRef)
	authzCfg, err := authz.NewConfig(cedar.Config{
		Version: AuthzConfigVersion,
		Type:    cedar.ConfigType,
		Options: opts,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create authz config: %w", err)
	}
	return authzCfg, nil
}

func addAuthzInlineConfigOptions(
	authzRef *mcpv1beta1.AuthzConfigRef,
	options *[]runner.RunConfigBuilderOption,
) error {
	authzCfg, err := BuildInlineCedarAuthzConfig(authzRef)
	if err != nil {
		return err
	}
	*options = append(*options, runner.WithAuthzConfig(authzCfg))
	return nil
}

// LoadAuthzConfigFromConfigMap fetches the ConfigMap referenced by authzRef, parses its
// payload as an authz.Config (YAML or JSON), and validates the result. It is the shared
// resolver used by both the MCPServer/MCPRemoteProxy runner path (via AddAuthzConfigOptions)
// and the VirtualMCPServer converter.
//
// Failure modes (all returned as errors, never silently succeed):
//   - authzRef nil or not of type "configMap"
//   - ConfigMap reference missing name
//   - kubernetes client not configured
//   - ConfigMap not found, missing key, empty value, or malformed payload
//   - authz.Config fails validation
//
// The returned *authz.Config is safe to embed directly into RunConfig (via
// runner.WithAuthzConfig) or to read field-by-field for the vMCP converter.
func LoadAuthzConfigFromConfigMap(
	ctx context.Context,
	c client.Client,
	namespace string,
	authzRef *mcpv1beta1.AuthzConfigRef,
) (*authz.Config, error) {
	if authzRef == nil || authzRef.Type != mcpv1beta1.AuthzConfigTypeConfigMap {
		return nil, fmt.Errorf("authzRef is not of type %q", mcpv1beta1.AuthzConfigTypeConfigMap)
	}
	if authzRef.ConfigMap == nil || authzRef.ConfigMap.Name == "" {
		return nil, fmt.Errorf("configMap authz config type specified but reference is missing name")
	}
	if c == nil {
		return nil, fmt.Errorf("kubernetes client is not configured for ConfigMap authz resolution")
	}

	key := authzRef.ConfigMap.Key
	if key == "" {
		key = DefaultAuthzKey
	}

	var cm corev1.ConfigMap
	if err := c.Get(ctx, types.NamespacedName{
		Namespace: namespace,
		Name:      authzRef.ConfigMap.Name,
	}, &cm); err != nil {
		return nil, fmt.Errorf("failed to get Authz ConfigMap %s/%s: %w", namespace, authzRef.ConfigMap.Name, err)
	}

	raw, ok := cm.Data[key]
	if !ok {
		return nil, fmt.Errorf("authz ConfigMap %s/%s is missing key %q", namespace, authzRef.ConfigMap.Name, key)
	}
	if len(strings.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("authz ConfigMap %s/%s key %q is empty", namespace, authzRef.ConfigMap.Name, key)
	}

	// YAML unmarshal also handles JSON; the explicit JSON fallback gives a clearer error
	// message when both parsers reject the payload.
	var cfg authz.Config
	if err := unmarshalAuthzYAML([]byte(raw), &cfg); err != nil {
		if err2 := json.Unmarshal([]byte(raw), &cfg); err2 != nil {
			return nil, fmt.Errorf("failed to parse authz config from ConfigMap %s/%s key %q: %w; json fallback error: %w",
				namespace, authzRef.ConfigMap.Name, key, err, err2)
		}
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid authz config from ConfigMap %s/%s key %q: %w",
			namespace, authzRef.ConfigMap.Name, key, err)
	}

	return &cfg, nil
}

// ExtractCedarAuthzOptions unwraps the Cedar-specific options embedded in an
// authz.Config. Returns an error when cfg is nil or is not a Cedar config
// (e.g. a future HTTP authorizer); callers that need to handle non-Cedar
// configs gracefully should treat the error as "not Cedar, pass through".
//
// The return type is *cedar.ConfigOptions, so any caller that reads fields off
// the result still imports pkg/authz/authorizers/cedar. Packages like
// vmcpconfig avoid the import by copying the fields they need into a local
// struct, which this wrapper does not do for them.
func ExtractCedarAuthzOptions(cfg *authz.Config) (*cedar.ConfigOptions, error) {
	if cfg == nil {
		return nil, fmt.Errorf("authz config is nil")
	}
	cedarCfg, err := cedar.ExtractConfig(cfg)
	if err != nil {
		return nil, err
	}
	return cedarCfg.Options, nil
}

// ApplyClaimMappingOverridesToOptions is the single home of the
// spec-over-source precedence rules for the JWT-claim mapping fields on
// AuthzConfigRef (GroupClaimName, RoleClaimName, GroupEntityType,
// MultiValuedClaims). It returns a new *cedar.ConfigOptions holding a shallow
// copy of base with every non-empty spec-level field from authzRef applied on
// top; slices not overridden by the spec are shared with base.
// Empty spec-level fields (an empty string, or a nil or empty
// MultiValuedClaims list) do not override base, so a ConfigMap-supplied value
// cannot be cleared from the spec.
//
// A nil base yields fresh options carrying only the spec-level fields, which
// is what inline sources use. A nil authzRef applies no overrides. Neither
// input is modified.
//
// Both the MCPServer/MCPRemoteProxy runner path (BuildInlineCedarAuthzConfig,
// ApplyClaimMappingOverrides) and the VirtualMCPServer converter call this,
// so the two paths cannot drift on which fields the spec overrides.
func ApplyClaimMappingOverridesToOptions(
	base *cedar.ConfigOptions,
	authzRef *mcpv1beta1.AuthzConfigRef,
) *cedar.ConfigOptions {
	out := &cedar.ConfigOptions{}
	if base != nil {
		*out = *base
	}
	if authzRef == nil {
		return out
	}
	if authzRef.GroupClaimName != "" {
		out.GroupClaimName = authzRef.GroupClaimName
	}
	if authzRef.RoleClaimName != "" {
		out.RoleClaimName = authzRef.RoleClaimName
	}
	if authzRef.GroupEntityType != "" {
		out.GroupEntityType = authzRef.GroupEntityType
	}
	if len(authzRef.MultiValuedClaims) > 0 {
		out.MultiValuedClaims = slices.Clone(authzRef.MultiValuedClaims)
	}
	return out
}

// ApplyClaimMappingOverrides returns a new *authz.Config with the spec-level
// JWT-claim mapping fields (GroupClaimName, RoleClaimName, GroupEntityType,
// MultiValuedClaims) from authzRef applied on top of the Cedar options inside
// cfg, using the precedence rules of ApplyClaimMappingOverridesToOptions.
// Empty spec-level fields do not override the ConfigMap-supplied values, so
// the ConfigMap remains the data-plane source for these knobs when the spec
// is silent.
//
// When cfg is not a Cedar config, or authzRef has no overrides set, cfg is
// returned unchanged. This makes the helper safe to call unconditionally on
// the runner path after LoadAuthzConfigFromConfigMap.
func ApplyClaimMappingOverrides(cfg *authz.Config, authzRef *mcpv1beta1.AuthzConfigRef) (*authz.Config, error) {
	if cfg == nil || !hasClaimMappingOverrides(authzRef) {
		return cfg, nil
	}
	cedarCfg, err := cedar.ExtractConfig(cfg)
	if err != nil {
		// Non-Cedar configs have nothing to override; pass through.
		return cfg, nil
	}
	cedarCfg.Options = ApplyClaimMappingOverridesToOptions(cedarCfg.Options, authzRef)
	return authz.NewConfig(*cedarCfg)
}

// AddAuthzConfigOptions adds authorization configuration options to builder options
func AddAuthzConfigOptions(
	ctx context.Context,
	c client.Client,
	namespace string,
	authzRef *mcpv1beta1.AuthzConfigRef,
	options *[]runner.RunConfigBuilderOption,
) error {
	if authzRef == nil {
		return nil
	}

	switch authzRef.Type {
	case mcpv1beta1.AuthzConfigTypeInline:
		return addAuthzInlineConfigOptions(authzRef, options)

	case mcpv1beta1.AuthzConfigTypeConfigMap:
		cfg, err := LoadAuthzConfigFromConfigMap(ctx, c, namespace, authzRef)
		if err != nil {
			return err
		}
		// Apply spec-over-ConfigMap precedence for JWT-claim mapping fields so
		// MCPServer / MCPRemoteProxy users get the same override semantics the
		// CRD docstring on AuthzConfigRef promises.
		cfg, err = ApplyClaimMappingOverrides(cfg, authzRef)
		if err != nil {
			return fmt.Errorf("failed to apply claim mapping overrides: %w", err)
		}
		*options = append(*options, runner.WithAuthzConfig(cfg))
		return nil

	default:
		return fmt.Errorf("unknown authz config type: %s", authzRef.Type)
	}
}

// hasClaimMappingOverrides reports whether authzRef sets any of the spec-level
// JWT-claim mapping fields that ApplyClaimMappingOverridesToOptions applies.
func hasClaimMappingOverrides(authzRef *mcpv1beta1.AuthzConfigRef) bool {
	return authzRef != nil && (authzRef.GroupClaimName != "" ||
		authzRef.RoleClaimName != "" ||
		authzRef.GroupEntityType != "" ||
		len(authzRef.MultiValuedClaims) > 0)
}

// maxAuthzConfigExpandedSize bounds the weight (see yamlutil.CheckExpandedSize)
// of a ConfigMap-sourced authz config with its YAML aliases expanded. The
// operator writes the decoded config into a ConfigMap of its own, which the API
// server limits to 1 MiB, and the JSON or YAML it writes is usually larger than
// the weight, so in practice a config this bound rejects could not have been
// stored anyway.
const maxAuthzConfigExpandedSize = 1 << 20

// unmarshalAuthzYAML decodes a tenant-supplied authz config with yaml.Unmarshal,
// after rejecting a document that would expand past maxAuthzConfigExpandedSize.
// yaml.Unmarshal converts YAML to JSON and writes out a full copy of the
// anchored node for every alias, so without the bound a ConfigMap of about
// 100 KiB expands to hundreds of megabytes inside the cluster-wide operator.
func unmarshalAuthzYAML(data []byte, cfg *authz.Config) error {
	if err := yamlutil.CheckExpandedSize(data, maxAuthzConfigExpandedSize); err != nil {
		return err
	}
	return yaml.Unmarshal(data, cfg)
}

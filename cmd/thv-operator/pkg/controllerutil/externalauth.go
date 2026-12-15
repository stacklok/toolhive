// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package controllerutil provides utility functions for Kubernetes controllers.
package controllerutil

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	authtypes "github.com/stacklok/toolhive/pkg/vmcp/auth/types"
)

var (
	envVarSanitizer = regexp.MustCompile(`[^A-Z0-9_]`)
)

// GenerateUniqueTokenExchangeEnvVarName generates a unique environment variable name for token exchange
// client secrets, incorporating the ExternalAuthConfig name to ensure uniqueness.
// This function is used by both the converter and deployment controller to ensure consistent
// environment variable naming across the system.
//
// Example: For an ExternalAuthConfig named "my-auth-config", this returns:
// "TOOLHIVE_TOKEN_EXCHANGE_CLIENT_SECRET_MY_AUTH_CONFIG"
func GenerateUniqueTokenExchangeEnvVarName(configName string) string {
	// Sanitize config name for use in env var (uppercase, replace invalid chars with underscore)
	sanitized := strings.ToUpper(strings.ReplaceAll(configName, "-", "_"))
	// Remove any remaining invalid characters (keep only alphanumeric and underscore)
	sanitized = envVarSanitizer.ReplaceAllString(sanitized, "_")
	return fmt.Sprintf("TOOLHIVE_TOKEN_EXCHANGE_CLIENT_SECRET_%s", sanitized)
}

// GenerateUniqueHeaderInjectionEnvVarName generates a unique environment variable name for header injection
// values, incorporating the ExternalAuthConfig name to ensure uniqueness.
// This function is used by both the converter and deployment controller to ensure consistent
// environment variable naming across the system.
//
// Example: For an ExternalAuthConfig named "my-auth-config", this returns:
// "TOOLHIVE_HEADER_INJECTION_VALUE_MY_AUTH_CONFIG"
func GenerateUniqueHeaderInjectionEnvVarName(configName string) string {
	// Sanitize config name for use in env var (uppercase, replace invalid chars with underscore)
	sanitized := strings.ToUpper(strings.ReplaceAll(configName, "-", "_"))
	// Remove any remaining invalid characters (keep only alphanumeric and underscore)
	sanitized = envVarSanitizer.ReplaceAllString(sanitized, "_")
	return fmt.Sprintf("TOOLHIVE_HEADER_INJECTION_VALUE_%s", sanitized)
}

// GenerateUniqueXAAIDPSecretEnvVarName generates a unique environment variable name for XAA
// IdP client secrets, incorporating the ExternalAuthConfig name to ensure uniqueness across
// multiple configs. Used by both the converter and deployment controller for consistent naming.
//
// Example: For an ExternalAuthConfig named "my-auth-config", this returns:
// "TOOLHIVE_XAA_IDP_CLIENT_SECRET_MY_AUTH_CONFIG"
func GenerateUniqueXAAIDPSecretEnvVarName(configName string) string {
	sanitized := strings.ToUpper(strings.ReplaceAll(configName, "-", "_"))
	sanitized = envVarSanitizer.ReplaceAllString(sanitized, "_")
	return fmt.Sprintf("TOOLHIVE_XAA_IDP_CLIENT_SECRET_%s", sanitized)
}

// GenerateUniqueXAATargetSecretEnvVarName generates a unique environment variable name for XAA
// target AS client secrets, incorporating the ExternalAuthConfig name to ensure uniqueness across
// multiple configs. Used by both the converter and deployment controller for consistent naming.
//
// Example: For an ExternalAuthConfig named "my-auth-config", this returns:
// "TOOLHIVE_XAA_TARGET_CLIENT_SECRET_MY_AUTH_CONFIG"
func GenerateUniqueXAATargetSecretEnvVarName(configName string) string {
	sanitized := strings.ToUpper(strings.ReplaceAll(configName, "-", "_"))
	sanitized = envVarSanitizer.ReplaceAllString(sanitized, "_")
	return fmt.Sprintf("TOOLHIVE_XAA_TARGET_CLIENT_SECRET_%s", sanitized)
}

// GenerateUniqueOBOSecretEnvVarName generates a unique environment variable name for
// an OBO client secret mounted into the vMCP pod, incorporating the
// ExternalAuthConfig name so several OBO backends in one vMCP never collide.
// Used by both the converter enrichment and the deployment controller for
// consistent naming. (The proxyrunner pod carries at most one OBO config and
// uses the fixed obo.ClientSecretEnvVar.)
//
// The sanitized, upper-cased name keeps the env var readable, but sanitizing
// is lossy ("my-cfg" and "my.cfg" both become MY_CFG), so the first 8 hex
// characters (upper-cased) of the SHA-256 of the raw name are appended to keep
// distinct config names on distinct env vars.
//
// Example: For an ExternalAuthConfig named "my-auth-config", this returns:
// "TOOLHIVE_OBO_CLIENT_SECRET_MY_AUTH_CONFIG_EB7C1742"
func GenerateUniqueOBOSecretEnvVarName(configName string) string {
	sanitized := strings.ToUpper(strings.ReplaceAll(configName, "-", "_"))
	sanitized = envVarSanitizer.ReplaceAllString(sanitized, "_")
	sum := sha256.Sum256([]byte(configName))
	suffix := strings.ToUpper(hex.EncodeToString(sum[:4]))
	return fmt.Sprintf("TOOLHIVE_OBO_CLIENT_SECRET_%s_%s", sanitized, suffix)
}

// Header-forward env-var helpers (constants + name generators + the shared
// header-name normalizer) moved to pkg/vmcp/headerforward/wirefmt so the
// runtime can consume them without inverting Go layering. Operator code
// imports them from there.

// SetUniqueSecretEnvNames points each secret-bearing field of a vMCP outgoing
// auth strategy at the env var name the VirtualMCPServer Deployment mounts that
// secret under. The names incorporate the ExternalAuthConfig name so several
// configs of one type never collide. Both the reconciler and the vmcp config
// converter call it, so a strategy written to the ConfigMap always names an env
// var the Deployment actually mounts.
func SetUniqueSecretEnvNames(
	strategy *authtypes.BackendAuthStrategy,
	externalAuthConfig *mcpv1beta1.MCPExternalAuthConfig,
) {
	if strategy == nil || externalAuthConfig == nil {
		return
	}
	spec := externalAuthConfig.Spec
	if strategy.TokenExchange != nil && spec.TokenExchange != nil && spec.TokenExchange.ClientSecretRef != nil {
		strategy.TokenExchange.ClientSecretEnv = GenerateUniqueTokenExchangeEnvVarName(externalAuthConfig.Name)
	}
	if strategy.HeaderInjection != nil && spec.HeaderInjection != nil && spec.HeaderInjection.ValueSecretRef != nil {
		strategy.HeaderInjection.HeaderValueEnv = GenerateUniqueHeaderInjectionEnvVarName(externalAuthConfig.Name)
	}
	if strategy.OBO != nil && spec.OBO != nil && spec.OBO.ClientSecretRef != nil {
		strategy.OBO.ClientSecretEnv = GenerateUniqueOBOSecretEnvVarName(externalAuthConfig.Name)
	}
	if strategy.XAA != nil && spec.XAA != nil {
		setXAASecretEnvNames(strategy.XAA, spec.XAA, externalAuthConfig.Name)
	}
}

// setXAASecretEnvNames is the xaa part of SetUniqueSecretEnvNames: XAA carries
// two independent client secrets, each mounted under its own env var.
func setXAASecretEnvNames(xaa *authtypes.XAAConfig, spec *mcpv1beta1.XAASpec, configName string) {
	if spec.IDPClientSecretRef != nil {
		xaa.IDPClientSecretEnv = GenerateUniqueXAAIDPSecretEnvVarName(configName)
	}
	if spec.TargetClientSecretRef != nil {
		xaa.TargetClientSecretEnv = GenerateUniqueXAATargetSecretEnvVarName(configName)
	}
}

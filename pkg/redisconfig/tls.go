// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package redisconfig provides serializable Redis connection settings.
//
// +groupName=toolhive.stacklok.dev
// +versionName=redisconfig
package redisconfig

// TLSConfig configures TLS for a Redis connection. Presence enables TLS;
// an empty configuration verifies the server certificate using system roots.
// +kubebuilder:object:generate=true
// +gendoc
type TLSConfig struct {
	// InsecureSkipVerify skips server certificate and hostname verification.
	// +optional
	InsecureSkipVerify bool `json:"insecureSkipVerify,omitempty" yaml:"insecureSkipVerify,omitempty"`

	// CACertFile is the path to a PEM-encoded CA bundle. When configured, this
	// bundle replaces the system roots used to verify the Redis server.
	// +optional
	CACertFile string `json:"caCertFile,omitempty" yaml:"caCertFile,omitempty"`
}

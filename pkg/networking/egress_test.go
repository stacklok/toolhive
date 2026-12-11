// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package networking

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/stacklok/toolhive-core/permissions"
)

func TestAllowsAnyHost(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		outbound *permissions.OutboundNetworkPermissions
		nilPerm  bool
		want     bool
	}{
		{name: "nil profile is left to the backend", nilPerm: true},
		{name: "nil outbound section"},
		{name: "empty outbound section denies everything", outbound: &permissions.OutboundNetworkPermissions{}},
		{name: "insecure_allow_all", outbound: &permissions.OutboundNetworkPermissions{InsecureAllowAll: true}, want: true},
		{name: "insecure_allow_all with hosts", outbound: &permissions.OutboundNetworkPermissions{
			InsecureAllowAll: true, AllowHost: []string{"example.com"}}, want: true},
		{name: "ports without hosts", outbound: &permissions.OutboundNetworkPermissions{AllowPort: []int{443}}, want: true},
		{name: "hosts without ports", outbound: &permissions.OutboundNetworkPermissions{AllowHost: []string{"example.com"}}},
		{name: "hosts and ports", outbound: &permissions.OutboundNetworkPermissions{
			AllowHost: []string{"example.com"}, AllowPort: []int{443}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var network *permissions.NetworkPermissions
			if !tt.nilPerm {
				network = &permissions.NetworkPermissions{Outbound: tt.outbound}
			}
			assert.Equal(t, tt.want, AllowsAnyHost(network))
		})
	}
}

func TestIsWildcardHost(t *testing.T) {
	t.Parallel()

	for host, want := range map[string]bool{
		".corp.example.com": true,
		"*.ngrok.app":       true,
		"db.lan":            false,
		"10.1.2.3":          false,
		"example.com":       false,
	} {
		assert.Equal(t, want, IsWildcardHost(host), host)
	}
}

// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package docker

import "github.com/stacklok/toolhive/pkg/container/internal/netproxy"

func newIngressToken() string {
	return netproxy.NewIngressToken()
}

func validateIngressToken(token string) error {
	return netproxy.ValidateIngressToken(token)
}

func writeProxyFile(name, content string) (string, error) {
	return netproxy.WriteProxyFile(name, content)
}

func removeProxyFile(path string) {
	netproxy.RemoveProxyFile(path)
}

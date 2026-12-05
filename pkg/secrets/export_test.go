// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package secrets

// NewOnePasswordManagerWithClient creates an OnePasswordManager backed by the
// provided 1Password client, for tests that inject a mock client.
func NewOnePasswordManagerWithClient(client OnePasswordService) *OnePasswordManager {
	return &OnePasswordManager{
		client: client,
	}
}

// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubOnePasswordService struct {
	OnePasswordService
}

//nolint:paralleltest // mutates the process-wide factory and environment
func TestNewOnePasswordManagerFactory(t *testing.T) {
	onePasswordFactoryMu.RLock()
	original := onePasswordFactory
	onePasswordFactoryMu.RUnlock()
	t.Cleanup(func() { RegisterOnePasswordServiceFactory(original) })
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "test-token")

	RegisterOnePasswordServiceFactory(nil)
	_, err := NewOnePasswordManager()
	require.ErrorContains(t, err, "1Password support is not linked in")

	stub := stubOnePasswordService{}
	RegisterOnePasswordServiceFactory(func(_ context.Context, token string) (OnePasswordService, error) {
		assert.Equal(t, "test-token", token)
		return stub, nil
	})
	provider, err := NewOnePasswordManager()
	require.NoError(t, err)
	assert.Equal(t, stub, provider.(*OnePasswordManager).client)

	RegisterOnePasswordServiceFactory(func(context.Context, string) (OnePasswordService, error) {
		return nil, errors.New("boom")
	})
	_, err = NewOnePasswordManager()
	require.EqualError(t, err, "error creating 1Password client: boom")

	RegisterOnePasswordServiceFactory(func(context.Context, string) (OnePasswordService, error) {
		return nil, nil
	})
	_, err = NewOnePasswordManager()
	require.EqualError(t, err, "error creating 1Password client: factory returned a nil client")
}

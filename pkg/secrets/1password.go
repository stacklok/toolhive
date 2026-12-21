// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

//go:generate mockgen -destination=mocks/mock_onepassword.go -package=mocks -source=1password.go OnePasswordService

// Err1PasswordReadOnly indicates that the 1Password secrets manager is read-only.
// Is it returned by operations which attempt to change values in 1Password.
var Err1PasswordReadOnly = fmt.Errorf("1Password secrets manager is read-only, write operations are not supported")

// OnePasswordService is the 1Password API subset OnePasswordManager uses.
type OnePasswordService interface {
	Resolve(ctx context.Context, secretReference string) (string, error)
	ListVaults(ctx context.Context) ([]OnePasswordVault, error)
	ListItems(ctx context.Context, vaultID string) ([]OnePasswordItem, error)
	GetItemFields(ctx context.Context, vaultID, itemID string) ([]OnePasswordField, error)
}

// OnePasswordVault is a 1Password vault.
type OnePasswordVault struct {
	ID    string
	Title string
}

// OnePasswordItem is a 1Password item.
type OnePasswordItem struct {
	ID      string
	VaultID string
	Title   string
}

// OnePasswordField is a 1Password item field.
type OnePasswordField struct {
	ID    string
	Title string
}

// OnePasswordServiceFactory creates a OnePasswordService from a service account token.
type OnePasswordServiceFactory func(ctx context.Context, token string) (OnePasswordService, error)

var (
	onePasswordFactoryMu sync.RWMutex
	onePasswordFactory   OnePasswordServiceFactory
)

// RegisterOnePasswordServiceFactory sets the factory NewOnePasswordManager
// uses. Importing pkg/secrets/clients registers the 1Password SDK.
func RegisterOnePasswordServiceFactory(factory OnePasswordServiceFactory) {
	onePasswordFactoryMu.Lock()
	defer onePasswordFactoryMu.Unlock()
	onePasswordFactory = factory
}

// OnePasswordManager manages secrets in 1Password.
type OnePasswordManager struct {
	client OnePasswordService
}

var timeout = 5 * time.Second

// GetSecret retrieves a secret from 1Password.
func (o *OnePasswordManager) GetSecret(ctx context.Context, path string) (string, error) {
	if !strings.Contains(path, "op://") {
		return "", fmt.Errorf("invalid secret path: %s", path)
	}

	secret, err := o.client.Resolve(ctx, path)
	if err != nil {
		return "", fmt.Errorf("error resolving secret: %w", err)
	}

	return secret, nil
}

// SetSecret is not supported for 1Password unless there is
// demand for it.
func (*OnePasswordManager) SetSecret(_ context.Context, _, _ string) error {
	return Err1PasswordReadOnly
}

// DeleteSecret is not supported for 1Password unless there is
// demand for it.
func (*OnePasswordManager) DeleteSecret(_ context.Context, _ string) error {
	return Err1PasswordReadOnly
}

// ListSecrets lists the paths to the secrets in 1Password.
// 1Password has a hierarchy of vaults, items, and fields.
// Each secret is represented as a path in the format:
// op://<vault>/<item>/<field>
func (o *OnePasswordManager) ListSecrets(ctx context.Context) ([]SecretDescription, error) {
	// First, grab the list of vaults we have access to.
	vaults, err := o.client.ListVaults(ctx)
	if err != nil {
		return nil, fmt.Errorf("error retrieving vaults from 1password API: %w", err)
	}

	var secrets []SecretDescription
	// For each vault...
	for _, vault := range vaults {
		items, err := o.client.ListItems(ctx, vault.ID)
		if err != nil {
			return nil, fmt.Errorf("error retrieving secrets from 1password API: %w", err)
		}

		// For each item in the vault...
		for _, item := range items {
			fields, err := o.client.GetItemFields(ctx, vault.ID, item.ID)
			if err != nil {
				return nil, fmt.Errorf("error retrieving item details from 1password API: %w", err)
			}
			// For each field in the item...
			for _, field := range fields {
				// Create a path and human-readable name for each field.
				description := SecretDescription{
					Key:         fmt.Sprintf("op://%s/%s/%s", item.VaultID, item.ID, field.ID),
					Description: fmt.Sprintf("%s :: %s :: %s", vault.Title, item.Title, field.Title),
				}
				secrets = append(secrets, description)
			}
		}
	}

	return secrets, nil
}

// DeleteSecrets is a no-op for the 1Password provider (read-only).
func (*OnePasswordManager) DeleteSecrets(_ context.Context, _ []string) error {
	return nil
}

// Cleanup is not needed for 1Password.
func (*OnePasswordManager) Cleanup() error {
	return nil
}

// Capabilities returns the capabilities of the 1Password provider.
// Read-only provider with listing support.
func (*OnePasswordManager) Capabilities() ProviderCapabilities {
	return ProviderCapabilities{
		CanRead:    true,
		CanWrite:   false, // 1Password is read-only for now
		CanDelete:  false, // 1Password is read-only for now
		CanList:    true,  // Listing is now supported
		CanCleanup: false, // Not applicable for 1Password
	}
}

// NewOnePasswordManager creates an instance of OnePasswordManager.
func NewOnePasswordManager() (Provider, error) {
	token := os.Getenv("OP_SERVICE_ACCOUNT_TOKEN")
	if token == "" {
		return nil, fmt.Errorf("OP_SERVICE_ACCOUNT_TOKEN is not set")
	}

	onePasswordFactoryMu.RLock()
	factory := onePasswordFactory
	onePasswordFactoryMu.RUnlock()
	if factory == nil {
		return nil, fmt.Errorf("1Password support is not linked in: import github.com/stacklok/toolhive/pkg/secrets/clients")
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	client, err := factory(ctx, token)
	if err != nil {
		return nil, fmt.Errorf("error creating 1Password client: %w", err)
	}
	if client == nil {
		return nil, fmt.Errorf("error creating 1Password client: factory returned a nil client")
	}

	return &OnePasswordManager{
		client: client,
	}, nil
}

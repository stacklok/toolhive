// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package clients

import (
	"context"

	"github.com/stacklok/toolhive/pkg/secrets"
)

func init() {
	secrets.RegisterOnePasswordServiceFactory(func(ctx context.Context, token string) (secrets.OnePasswordService, error) {
		client, err := NewOnePasswordClient(ctx, token)
		if err != nil {
			return nil, err
		}
		return AsOnePasswordService(client), nil
	})
}

// AsOnePasswordService adapts a OnePasswordClient to secrets.OnePasswordService.
func AsOnePasswordService(client OnePasswordClient) secrets.OnePasswordService {
	return onePasswordService{client: client}
}

type onePasswordService struct {
	client OnePasswordClient
}

func (s onePasswordService) Resolve(ctx context.Context, secretReference string) (string, error) {
	return s.client.Resolve(ctx, secretReference)
}

func (s onePasswordService) ListVaults(ctx context.Context) ([]secrets.OnePasswordVault, error) {
	vaults, err := s.client.ListVaults(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]secrets.OnePasswordVault, 0, len(vaults))
	for _, v := range vaults {
		out = append(out, secrets.OnePasswordVault{ID: v.ID, Title: v.Title})
	}
	return out, nil
}

func (s onePasswordService) ListItems(ctx context.Context, vaultID string) ([]secrets.OnePasswordItem, error) {
	items, err := s.client.ListItems(ctx, vaultID)
	if err != nil {
		return nil, err
	}
	out := make([]secrets.OnePasswordItem, 0, len(items))
	for _, item := range items {
		out = append(out, secrets.OnePasswordItem{ID: item.ID, VaultID: item.VaultID, Title: item.Title})
	}
	return out, nil
}

func (s onePasswordService) GetItemFields(ctx context.Context, vaultID, itemID string) ([]secrets.OnePasswordField, error) {
	item, err := s.client.GetItem(ctx, vaultID, itemID)
	if err != nil {
		return nil, err
	}
	out := make([]secrets.OnePasswordField, 0, len(item.Fields))
	for _, f := range item.Fields {
		out = append(out, secrets.OnePasswordField{ID: f.ID, Title: f.Title})
	}
	return out, nil
}

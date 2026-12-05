// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package storage

import "context"

// LegacyDataMigrator is implemented by backends that carry one-shot data
// migrations run at startup, today the Redis backend.
type LegacyDataMigrator interface {
	// BackfillDCRClientIndex indexes DCR clients written before the DCR
	// client cap existed.
	BackfillDCRClientIndex(ctx context.Context) error
	// MigrateLegacyUpstreamData rewrites upstream data keyed by
	// legacyProviderID under providerName.
	MigrateLegacyUpstreamData(ctx context.Context, providerName, legacyProviderID string) error
}

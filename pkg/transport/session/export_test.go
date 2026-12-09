// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package session

var RunDataStorageTests = runDataStorageTests

var StoreAged = storeAged

func NewStorageOnlyManager(storage Storage) *Manager { return &Manager{storage: storage} }

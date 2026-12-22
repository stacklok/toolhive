// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package groups

import "github.com/stacklok/toolhive/pkg/groups/types"

var (
	// ErrGroupAlreadyExists is returned when a group already exists
	ErrGroupAlreadyExists = types.ErrGroupAlreadyExists

	// ErrGroupNotFound is returned when a group is not found
	ErrGroupNotFound = types.ErrGroupNotFound

	// ErrInvalidGroupName is returned when an invalid argument is provided
	ErrInvalidGroupName = types.ErrInvalidGroupName
)

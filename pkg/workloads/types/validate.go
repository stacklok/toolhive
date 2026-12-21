// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package types contains types and validation functions for workloads in ToolHive.
// This is separated to avoid circular dependencies with the core package.
package types

import "github.com/stacklok/toolhive/pkg/workloads/naming"

// ErrInvalidWorkloadName is naming.ErrInvalidWorkloadName.
var ErrInvalidWorkloadName = naming.ErrInvalidWorkloadName

// WorkloadNameIssue is naming.WorkloadNameIssue.
type WorkloadNameIssue = naming.WorkloadNameIssue

// ValidateWorkloadName calls naming.ValidateWorkloadName.
func ValidateWorkloadName(name string) error {
	return naming.ValidateWorkloadName(name)
}

// SanitizeWorkloadName calls naming.SanitizeWorkloadName.
func SanitizeWorkloadName(name string) (string, bool) {
	return naming.SanitizeWorkloadName(name)
}

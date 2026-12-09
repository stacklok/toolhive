// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package workloads

import (
	"github.com/stacklok/toolhive/pkg/core"
	"github.com/stacklok/toolhive/pkg/workloads/lister"
)

// FilterByGroups filters workloads to only include those in the specified groups
func FilterByGroups(workloadList []core.Workload, groupNames []string) ([]core.Workload, error) {
	return lister.FilterByGroups(workloadList, groupNames)
}

// FilterByGroup filters workloads to only include those in the specified group
func FilterByGroup(workloadList []core.Workload, groupName string) ([]core.Workload, error) {
	return lister.FilterByGroup(workloadList, groupName)
}

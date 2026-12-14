// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package workloads

import (
	"cmp"
	"slices"
)

// kindPrecedence is the fixed order in which workload kinds claim a backend name
// when objects of different kinds in one group share it. Backend IDs are the bare
// object name, so only one of them can be a backend; the first kind listed here
// wins and the others are skipped.
var kindPrecedence = []WorkloadType{
	WorkloadTypeMCPServer,
	WorkloadTypeMCPRemoteProxy,
	WorkloadTypeMCPServerEntry,
}

// NameConflict describes a workload that was skipped because a workload of a
// higher-precedence kind in the same group has the same name.
type NameConflict struct {
	// Name is the shared object name, which is also the backend ID.
	Name string
	// Kept is the kind that became the backend.
	Kept WorkloadType
	// Skipped is the kind that was left out.
	Skipped WorkloadType
}

// ResolveNameConflicts keeps one workload per name: the one whose kind comes
// first in the order MCPServer, MCPRemoteProxy, MCPServerEntry. Every other
// workload with that name is returned as a NameConflict and must not become a
// backend, because it would otherwise share the kept workload's backend ID, and
// with it any per-backend configuration (such as outgoingAuth.backends.<name>)
// that was written for the kept workload.
//
// Kept workloads are returned in their input order. Conflicts are sorted by name
// and then by kind precedence so callers can report them deterministically. The
// input slice is not modified.
func ResolveNameConflicts(in []TypedWorkload) (kept []TypedWorkload, conflicts []NameConflict) {
	winner := make(map[string]WorkloadType, len(in))
	for _, w := range in {
		current, seen := winner[w.Name]
		if !seen || precedence(w.Type) < precedence(current) {
			winner[w.Name] = w.Type
		}
	}

	kept = make([]TypedWorkload, 0, len(winner))
	for _, w := range in {
		if winner[w.Name] == w.Type {
			kept = append(kept, w)
			continue
		}
		conflicts = append(conflicts, NameConflict{Name: w.Name, Kept: winner[w.Name], Skipped: w.Type})
	}

	slices.SortFunc(conflicts, func(a, b NameConflict) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(precedence(a.Skipped), precedence(b.Skipped)))
	})
	return kept, conflicts
}

// precedence returns the position of t in kindPrecedence. Unknown kinds sort
// last, after every known kind.
func precedence(t WorkloadType) int {
	if i := slices.Index(kindPrecedence, t); i >= 0 {
		return i
	}
	return len(kindPrecedence)
}

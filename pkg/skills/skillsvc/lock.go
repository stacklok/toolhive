// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skillsvc

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/stacklok/toolhive/pkg/oci"
	"github.com/stacklok/toolhive/pkg/skills"
	"github.com/stacklok/toolhive/pkg/skills/gitresolver"
	"github.com/stacklok/toolhive/pkg/skills/lockfile"
)

// errLockWrite marks failures to write the project lock file, so
// classifySyncFailure can map exactly these — and not every HTTP 500 — to
// the lock-write-failed reason automation keys on.
var errLockWrite = errors.New("lock file write failed")

// recordLockState updates opts.ProjectRoot's lock file to reflect a
// just-completed project-scope install: an entry for sk, with its embedded
// dependencies when it is in embedded mode, or else recursively materialized
// entries for any toolhive.requires dependencies declared in its SKILL.md;
// a skill in embedded mode releases its former sibling dependencies. It also
// marks sk as lock-managed in the store. Callers must
// only invoke this for project-scope installs with the lock file feature
// enabled — sk is returned updated so the
// caller can reflect the Managed flag back to its own result.
func (s *service) recordLockState(
	ctx context.Context,
	opts skills.InstallOptions,
	originalName string,
	sk skills.InstalledSkill,
	deps *depState,
	expected *lockfile.Entry,
) (skills.InstalledSkill, error) {
	// Read before the entry is rewritten: a skill leaving embedded mode hands
	// the signers its embedded entries recorded to the siblings replacing them.
	formerlyEmbedded, err := embeddedEntries(sk.ProjectRoot, sk.Metadata.Name)
	if err != nil {
		return sk, err
	}
	embedded, err := s.embedIfRequested(ctx, opts, sk, deps, formerlyEmbedded)
	if err != nil {
		return sk, err
	}

	// Computed after embedding: the recorded digest covers the whole skill
	// directory, embedded dependencies included, which is what sync checks.
	contentDigest, err := computeContentDigest(s.pathResolver, sk)
	if err != nil {
		return sk, fmt.Errorf("computing content digest: %w", err)
	}

	source := opts.LockSource
	if source == "" {
		source = originalName
	}
	resolvedReference := opts.LockResolvedReference
	if resolvedReference == "" {
		resolvedReference = lockableResolvedReference(sk.Reference)
	}
	if err := recordLockEntry(sk.ProjectRoot, lockEntryInput{
		Name:              sk.Metadata.Name,
		Version:           sk.Metadata.Version,
		Source:            source,
		ResolvedReference: resolvedReference,
		Digest:            sk.Digest,
		ContentDigest:     contentDigest,
		Provenance:        provenanceInfoToLock(opts.Provenance),
		Unsigned:          opts.Unsigned,
		RequiredByParent:  opts.RequiredByParent,
		PreserveExplicit:  opts.SyncRestore,
		Expected:          expected,
		Embedded:          embedded,
	}); err != nil {
		return sk, fmt.Errorf("writing lock entry: %w", errors.Join(errLockWrite, err))
	}

	if !sk.Managed {
		sk.Managed = true
		if err := s.store.Update(ctx, sk); err != nil {
			return sk, fmt.Errorf("marking skill as lock-managed: %w", err)
		}
	}

	return sk, s.settleSiblingDependencies(ctx, opts, sk, deps, formerlyEmbedded)
}

// embedIfRequested embeds sk's dependencies when it is in embedded mode. A
// sync restores what the lock records: an entry written without embedded
// dependencies — by a release that installed them as siblings — is restored
// that way, never re-resolved and embedded behind the user's back; switching
// it to embedded mode takes an explicit install.
func (s *service) embedIfRequested(
	ctx context.Context,
	opts skills.InstallOptions,
	sk skills.InstalledSkill,
	deps *depState,
	formerlyEmbedded []lockfile.EmbeddedEntry,
) ([]lockfile.EmbeddedEntry, error) {
	if opts.RequiresMode != skills.RequiresModeEmbedded || (opts.SyncRestore && len(formerlyEmbedded) == 0) {
		return nil, nil
	}
	parsed, err := readSkillMD(s.pathResolver, sk)
	if err != nil {
		return nil, err
	}
	embedded, err := s.embedForProject(ctx, opts, sk, parsed, deps)
	if err != nil {
		return nil, fmt.Errorf("embedding dependencies: %w", err)
	}
	return embedded, nil
}

// settleSiblingDependencies brings sk's sibling dependencies in line with its
// mode after its lock entry is written. A sync restore reinstalls exactly
// what the lock file already pins: every dependency has its own entry that
// the sync loop restores directly, so re-materializing toolhive.requires here
// would re-resolve each dependency from its mutable source string — silently
// upgrading and re-pinning it, the opposite of a deterministic restore.
func (s *service) settleSiblingDependencies(
	ctx context.Context,
	opts skills.InstallOptions,
	sk skills.InstalledSkill,
	deps *depState,
	formerlyEmbedded []lockfile.EmbeddedEntry,
) error {
	switch {
	case opts.SyncRestore:
		return nil
	case opts.RequiresMode == skills.RequiresModeEmbedded:
		if err := s.releaseSiblingDependencies(ctx, sk); err != nil {
			return fmt.Errorf("releasing sibling dependencies: %w", err)
		}
		return nil
	}
	if err := s.materializeDependencies(ctx, opts, sk, deps, formerlyEmbedded); err != nil {
		return fmt.Errorf("materializing dependencies: %w", err)
	}
	return nil
}

// releaseSiblingDependencies drops sk, a skill in embedded mode, from the
// requiredBy list of every sibling dependency and removes the siblings left
// without a parent, the way uninstall does, so a skill that switches to
// embedded mode does not keep its former dependencies as separate skills.
// An orphan that was never installed in this checkout has only its lock
// entry, which is removed too. If the removal fails, sk is put back in every
// requiredBy it was dropped from, so a retry still finds the signer each
// sibling pinned. Assumes the project transaction is held.
func (s *service) releaseSiblingDependencies(ctx context.Context, sk skills.InstalledSkill) error {
	root, err := lockfile.OpenRoot(sk.ProjectRoot)
	if err != nil {
		return err
	}
	name := sk.Metadata.Name
	// The common case — nothing lists sk in requiredBy — needs no rewrite.
	current, err := lockfile.Load(root)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(current.Skills, func(e lockfile.Entry) bool { return slices.Contains(e.RequiredBy, name) }) {
		return nil
	}
	var released, orphans []string
	if err := lockfile.Update(root, func(lf *lockfile.Lockfile) error {
		for _, entry := range lf.Skills {
			if slices.Contains(entry.RequiredBy, name) {
				released = append(released, entry.Name)
			}
		}
		orphans = lf.RemoveParentFromRequiredBy(name)
		return nil
	}); err != nil {
		return err
	}
	visited := map[string]struct{}{name: {}}
	if err := s.cascadeUninstall(ctx, orphans, visited, sk.ProjectRoot, sk.Scope); err != nil {
		return errors.Join(err, restoreRequiredBy(root, name, released))
	}
	if len(orphans) == 0 {
		return nil
	}
	return lockfile.Update(root, func(lf *lockfile.Lockfile) error {
		for _, orphan := range orphans {
			if entry, ok := lf.Get(orphan); ok && len(entry.RequiredBy) == 0 && !entry.Explicit {
				lf.Remove(orphan)
			}
		}
		return nil
	})
}

// restoreRequiredBy puts parent back in the requiredBy list of each named
// entry that still exists.
func restoreRequiredBy(root lockfile.Root, parent string, names []string) error {
	return lockfile.Update(root, func(lf *lockfile.Lockfile) error {
		for _, n := range names {
			if entry, ok := lf.Get(n); ok {
				entry.RequiredBy = appendUnique(entry.RequiredBy, parent)
				lf.Upsert(entry)
			}
		}
		return nil
	})
}

// embedForProject embeds sk's dependencies for a project-scope install.
// Embedded dependencies follow the requiring skill's release: while the lock
// pins the same release (a sync restore, or a reinstall or upgrade that found
// nothing new), they are fetched at their pinned digests and an intact copy
// is kept as it is. A new release re-resolves the references its SKILL.md
// declares, each checked against the signer the lock recorded for it.
func (s *service) embedForProject(
	ctx context.Context,
	opts skills.InstallOptions,
	sk skills.InstalledSkill,
	parsed *skills.ParseResult,
	deps *depState,
) ([]lockfile.EmbeddedEntry, error) {
	root, err := lockfile.OpenRoot(sk.ProjectRoot)
	if err != nil {
		return nil, err
	}
	lf, err := lockfile.Load(root)
	if err != nil {
		return nil, err
	}
	entry, pinned := lf.Get(sk.Metadata.Name)
	previous := entry.Embedded
	pinned = pinned && len(previous) > 0 && (opts.SyncRestore || entry.Digest == sk.Digest)

	reqs := embedRequestsFromSkill(parsed)
	if pinned {
		reqs, err = embedRequestsFromLock(previous)
		if err != nil {
			return nil, err
		}
	}
	// Charged once the requests are chosen, so the budget counts what is
	// actually embedded rather than what SKILL.md declares.
	if err := deps.countEmbedded(sk.Metadata.Name, len(reqs)); err != nil {
		return nil, err
	}
	return s.embedDependencies(ctx, opts, sk, reqs, lf)
}

// embeddedEntries returns the embedded entries the lock records for name.
func embeddedEntries(projectRoot, name string) ([]lockfile.EmbeddedEntry, error) {
	root, err := lockfile.OpenRoot(projectRoot)
	if err != nil {
		return nil, err
	}
	lf, err := lockfile.Load(root)
	if err != nil {
		return nil, err
	}
	entry, _ := lf.Get(name)
	return entry.Embedded, nil
}

// embedForUser embeds sk's dependencies for a user-scope install, which has
// no lock state: references are resolved as SKILL.md declares them and
// nothing is verified, like every other user-scope install.
func (s *service) embedForUser(ctx context.Context, opts skills.InstallOptions, sk skills.InstalledSkill) error {
	parsed, err := readSkillMD(s.pathResolver, sk)
	if err != nil {
		return err
	}
	_, err = s.embedDependencies(ctx, opts, sk, embedRequestsFromSkill(parsed), nil)
	return err
}

// skippedSiblingDependencies returns the toolhive.requires references declared
// in sk's SKILL.md when a user-scope install skips them in sibling mode.
// Errors reading or parsing SKILL.md are ignored so the warning never fails an
// otherwise successful install.
func skippedSiblingDependencies(pr skills.PathResolver, sk skills.InstalledSkill) []string {
	parsed, err := readSkillMD(pr, sk)
	if err != nil || len(parsed.Requires) == 0 {
		return nil
	}
	refs := make([]string, 0, len(parsed.Requires))
	for _, dep := range parsed.Requires {
		refs = append(refs, dep.Reference)
	}
	return refs
}

// materializeDependencies installs every toolhive.requires dependency
// declared by sk's SKILL.md, recursively (a dependency may itself declare
// further dependencies). deps tracks active and completed canonical skill
// names after source resolution so alias cycles are rejected and diamond
// RequiredBy edges merge without reacquiring locks. skills.MaxDependencies
// bounds the total number of unique canonical skills materialized across
// the whole tree.
//
// A dependency that sk previously embedded (formerlyEmbedded, matched by name
// once resolved) must keep the signer its embedded entry recorded.
//
// Callers must already hold the project transaction. Dependencies are
// installed via installLocked — never the public Install entry.
func (s *service) materializeDependencies(
	ctx context.Context,
	opts skills.InstallOptions,
	sk skills.InstalledSkill,
	deps *depState,
	formerlyEmbedded []lockfile.EmbeddedEntry,
) error {
	parsed, err := readSkillMD(s.pathResolver, sk)
	if err != nil {
		return err
	}
	if len(parsed.Requires) == 0 {
		return nil
	}

	if deps == nil {
		deps = newDepState()
	}

	for _, dep := range parsed.Requires {
		if deps.size() >= skills.MaxDependencies {
			return fmt.Errorf("dependency tree for %q exceeds maximum of %d skills",
				sk.Metadata.Name, skills.MaxDependencies)
		}

		depOpts := skills.InstallOptions{
			Name:             dep.Reference,
			Scope:            sk.Scope,
			ProjectRoot:      sk.ProjectRoot,
			Clients:          sk.Clients,
			Group:            opts.Group, // deps join the parent's group, not the default one
			RequiredByParent: sk.Metadata.Name,
		}
		for _, emb := range formerlyEmbedded {
			depOpts.FormerEmbedded = append(depOpts.FormerEmbedded, skills.EmbeddedTrust{
				Name: emb.Name, Provenance: provenanceInfoFromLock(emb.Provenance), Unsigned: emb.Unsigned,
			})
		}
		if _, err := s.installLocked(ctx, depOpts, dep.Reference, sk.Scope, deps, nil); err != nil {
			return fmt.Errorf("installing dependency %q (required by %q): %w", dep.Reference, sk.Metadata.Name, err)
		}
	}
	return nil
}

// lockEntryInput carries the fields recordLockEntry needs to upsert a lock
// entry, decoupled from skillsvc's own InstallOptions/InstalledSkill shapes.
type lockEntryInput struct {
	Name              string
	Version           string
	Source            string
	ResolvedReference string
	Digest            string
	ContentDigest     string
	// RequiredByParent names the parent skill when this entry is a
	// transitively materialized dependency. Empty means the entry is
	// explicit (a direct, user-requested install).
	RequiredByParent string
	// Provenance is the verified signer identity to record, nil for
	// unsigned or unverified entries.
	Provenance *lockfile.Provenance
	// Unsigned records the explicit unsigned-install exception.
	Unsigned bool
	// PreserveExplicit keeps the existing entry's Explicit flag verbatim
	// instead of deriving it from RequiredByParent. Set by sync restores: a
	// restore is not a user install, so it must not promote a non-explicit
	// dependency to explicit — that would permanently exempt it from
	// cascade removal.
	PreserveExplicit bool
	// Expected makes the upsert conditional on the complete current entry.
	// Upgrade supplies the snapshot it planned against so an external edit
	// cannot be overwritten between verification and persistence.
	Expected *lockfile.Entry
	// Embedded is the entry's embedded dependencies, as installed.
	Embedded []lockfile.EmbeddedEntry
}

// recordLockEntry upserts a single entry into projectRoot's lock file. When
// an entry for the same name already exists, its RequiredBy list is merged
// (not overwritten) so a dependency shared by multiple parents keeps every
// parent, and Explicit is sticky once true.
func recordLockEntry(projectRoot string, in lockEntryInput) error {
	root, err := lockfile.OpenRoot(projectRoot)
	if err != nil {
		return err
	}
	if in.Expected != nil {
		replacement := newLockEntry(in, *in.Expected, true)
		return lockfile.CompareAndSwapEntry(root, *in.Expected, replacement)
	}
	return lockfile.Update(root, func(lf *lockfile.Lockfile) error {
		existing, exists := lf.Get(in.Name)
		entry := newLockEntry(in, existing, exists)
		lf.Upsert(entry)
		return nil
	})
}

func newLockEntry(in lockEntryInput, existing lockfile.Entry, exists bool) lockfile.Entry {
	entry := lockfile.Entry{
		Name:              in.Name,
		Version:           in.Version,
		Source:            in.Source,
		ResolvedReference: in.ResolvedReference,
		Digest:            in.Digest,
		ContentDigest:     in.ContentDigest,
		Provenance:        in.Provenance,
		Unsigned:          in.Unsigned,
		Explicit:          in.RequiredByParent == "",
		Embedded:          in.Embedded,
	}
	if exists {
		entry.RequiredBy = existing.RequiredBy
		entry.Explicit = entry.Explicit || existing.Explicit
	}
	if in.PreserveExplicit {
		entry.Explicit = exists && existing.Explicit
	}
	if in.RequiredByParent != "" {
		entry.RequiredBy = appendUnique(entry.RequiredBy, in.RequiredByParent)
	}
	return entry
}

func appendUnique(list []string, value string) []string {
	if slices.Contains(list, value) {
		return list
	}
	return append(list, value)
}

// lockableResolvedReference returns ref when it is a valid git:// or
// registry-qualified OCI reference suitable for a lock entry's
// resolvedReference, and empty otherwise. Local-only build tags (bare tags,
// name:tag, org/name:tag) cannot be pulled on another machine and stay empty
// so sync restores them as local-store pins by digest.
func lockableResolvedReference(ref string) string {
	if gitresolver.IsGitReference(ref) {
		if _, err := gitresolver.ParseGitReference(ref); err == nil {
			return ref
		}
		return ""
	}
	if oci.IsRegistryReference(ref) {
		return ref
	}
	return ""
}

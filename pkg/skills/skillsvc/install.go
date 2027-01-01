// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skillsvc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/stacklok/toolhive-core/httperr"
	"github.com/stacklok/toolhive/pkg/groups"
	"github.com/stacklok/toolhive/pkg/oci"
	"github.com/stacklok/toolhive/pkg/skills"
	"github.com/stacklok/toolhive/pkg/skills/gitresolver"
	"github.com/stacklok/toolhive/pkg/skills/lockfile"
)

// installRollbackTimeout bounds context-aware compensation after an install fails.
const installRollbackTimeout = 5 * time.Second

// Install installs a skill. When the Name field contains an OCI reference
// (detected by the presence of '/', ':', or '@'), the artifact is pulled from
// the registry and extracted. When LayerData is provided, the skill is extracted
// to disk and a full installation record is created. Without LayerData, a
// pending record is created.
//
// Project-scope installs acquire the project transaction for opts.ProjectRoot
// before any resolve/mutate work and hold it through bookkeeping,
// dependencies, and compensation. User-scope installs acquire a per-skill
// lock after the canonical name is known (inside git/OCI/by-name backends).
func (s *service) Install(ctx context.Context, opts skills.InstallOptions) (*skills.InstallResult, error) {
	// Captured before any internal resolution (version splicing, registry
	// lookup, git/OCI dispatch) mutates a *local* copy of opts.Name in the
	// functions below. This is the RFC THV-0080 lock entry "source": exactly
	// what the caller asked for, preserved verbatim so upgrade can re-resolve
	// the same input later.
	originalName := opts.Name

	scope, projectRoot, err := normalizeProjectRoot(opts.Scope, opts.ProjectRoot)
	if err != nil {
		return nil, err
	}
	scope = defaultScope(scope)
	// Canonicalize the project root so that equivalent paths produce
	// the same lock key and DB record.
	opts.ProjectRoot = projectRoot

	// Checked here, before any resolve or fetch work: this is the only entry
	// point a caller-supplied public key arrives through, and rejecting it now
	// means a key that could never be used is reported as bad input rather
	// than as a verification failure after the artifact has been pulled.
	if err := validateInstallPublicKey(opts, scope); err != nil {
		return nil, err
	}

	// When the caller supplies `version` separately and the name is a tag-less
	// OCI-like reference (contains '/'), splice the version in as the tag.
	// Without this, oci.ParseRef would default the reference to ":latest" and
	// silently drop opts.Version. An explicit tag or digest in the name still
	// wins (we only splice when none is set). Git references are unaffected.
	if opts.Version != "" &&
		!gitresolver.IsGitReference(opts.Name) &&
		strings.ContainsRune(opts.Name, '/') {
		if parsed, parseErr := oci.ParseRef(opts.Name); parseErr == nil && !parsed.HasExplicitTag && !parsed.IsDigest() {
			opts.Name = opts.Name + ":" + opts.Version
		}
	}

	if scope == skills.ScopeProject {
		var result *skills.InstallResult
		err := s.projectTx.run(ctx, opts.ProjectRoot, func() error {
			var installErr error
			result, installErr = s.installLocked(ctx, opts, originalName, scope, newDepState(), nil)
			return installErr
		})
		return result, err
	}
	return s.installLocked(ctx, opts, originalName, scope, nil, nil)
}

// installConstraints carries upgrade-only state through the normal install
// pipeline without exposing lockfile implementation types on InstallOptions.
type installConstraints struct {
	preverifiedOCI    *preverifiedOCITrust
	expectedLockEntry *lockfile.Entry
}

// installLocked performs Install assuming the appropriate lock is already
// held: the project transaction for ScopeProject, or nothing yet for
// ScopeUser (backends acquire the per-skill lock after resolving the
// canonical name). Sync, Upgrade, and dependency materialization call this
// directly so they never reacquire.
func (s *service) installLocked(
	ctx context.Context,
	opts skills.InstallOptions,
	originalName string,
	scope skills.Scope,
	deps *depState,
	constraints *installConstraints,
) (*skills.InstallResult, error) {
	alreadyLocked := scope == skills.ScopeProject
	return dispatchSource(ctx, s, opts.Name, sourceOps[*skills.InstallResult]{
		git: func(ctx context.Context, _ string) (*skills.InstallResult, error) {
			return s.installFromGit(ctx, &opts, scope, originalName, "", deps, alreadyLocked, constraints)
		},
		local: func(ctx context.Context, ref oci.Reference) (*skills.InstallResult, error) {
			return s.installFromLocalRef(
				ctx, &opts, scope, originalName, deps, alreadyLocked, ref, constraints,
			)
		},
		oci: func(ctx context.Context, ref oci.Reference) (*skills.InstallResult, error) {
			result, err := s.installFromOCI(
				ctx, &opts, scope, originalName, deps, alreadyLocked, ref, constraints,
			)
			if err != nil {
				slog.Debug("OCI pull failed, registry fallback may apply", "name", opts.Name, "error", err)
				return nil, err
			}
			return result, nil
		},
		registry: func(ctx context.Context, resolved *registryResolveResult) (*skills.InstallResult, error) {
			return s.installFromResolvedRegistry(
				ctx, opts, originalName, scope, resolved, deps, alreadyLocked, constraints,
			)
		},
		plainName: func(ctx context.Context, _ string) (*skills.InstallResult, error) {
			return s.installByName(ctx, opts, originalName, scope, deps, alreadyLocked, constraints)
		},
	})
}

// installByName handles installation for a validated plain skill name. It
// checks the local OCI store and registry before falling back to an error.
func (s *service) installByName(
	ctx context.Context,
	opts skills.InstallOptions,
	originalName string,
	scope skills.Scope,
	deps *depState,
	alreadyLocked bool,
	constraints *installConstraints,
) (*skills.InstallResult, error) {
	if !alreadyLocked {
		unlock := s.locks.lock(opts.Name, scope, opts.ProjectRoot)
		defer unlock()
		alreadyLocked = true
	}

	// Without layer data, check the local OCI store for a matching tag,
	// then the registry/index, before returning an error. Registry/git/OCI
	// backends enter depState after resolving the canonical name — do not
	// enter here or a registry-resolved install would re-enter itself.
	if len(opts.LayerData) == 0 {
		resolved := false
		if s.ociStore != nil {
			var resolveErr error
			// Pass pointer to hydrate opts with layer data, digest, and version.
			resolved, resolveErr = s.resolveFromLocalStore(ctx, &opts)
			if resolveErr != nil {
				return nil, resolveErr
			}
		}
		if !resolved {
			return s.installFromRegistryLookup(
				ctx, opts, originalName, scope, deps, alreadyLocked, constraints,
			)
		}
		// resolved: opts hydrated, fall through to installWithExtraction
	}

	if deps != nil {
		if deps.alreadyDone(opts.Name) {
			return s.mergeRequiredByOnly(ctx, opts, opts.Name, scope)
		}
		if err := deps.enter(opts.Name); err != nil {
			return nil, err
		}
		defer deps.leave(opts.Name)
	}

	if err := validateExpectedCanonicalName(opts); err != nil {
		return nil, err
	}

	// Local-store artifacts and raw layer data carry no registry signature
	// to verify — installing them project-scoped is an unsigned trust
	// decision that must be explicit.
	if shouldVerifyInstall(opts, scope) {
		decision, verifyErr := verifyLocalInstall(opts, opts.Name)
		if verifyErr != nil {
			return nil, verifyErr
		}
		applyDecisionToOpts(&opts, decision)
	}
	hydrateLayerRequires(&opts)

	result, err := s.installWithExtraction(ctx, opts, scope)
	if err != nil {
		return nil, err
	}
	return s.installAndRegister(
		ctx, opts, originalName, result, opts.Group, opts.Name, scope, deps, constraints,
	)
}

// installFromRegistryLookup resolves a plain skill name via the registry and
// dispatches to the appropriate installer (OCI or git).
func (s *service) installFromRegistryLookup(
	ctx context.Context,
	opts skills.InstallOptions,
	originalName string,
	scope skills.Scope,
	deps *depState,
	alreadyLocked bool,
	constraints *installConstraints,
) (*skills.InstallResult, error) {
	resolved, regErr := s.resolveFromRegistry(opts.Name)
	if regErr != nil {
		return nil, regErr
	}
	if resolved != nil {
		return s.installFromResolvedRegistry(
			ctx, opts, originalName, scope, resolved, deps, alreadyLocked, constraints,
		)
	}

	return nil, httperr.WithCode(
		fmt.Errorf("skill %q not found in local store or registry;"+
			" install by OCI reference:\n  thv skill install ghcr.io/<namespace>/%s:<version>",
			opts.Name, opts.Name),
		http.StatusNotFound,
	)
}

// installFromResolvedRegistry dispatches an install to the appropriate
// backend (OCI or git) based on the result of a registry lookup.
func (s *service) installFromResolvedRegistry(
	ctx context.Context,
	opts skills.InstallOptions,
	originalName string,
	scope skills.Scope,
	resolved *registryResolveResult,
	deps *depState,
	alreadyLocked bool,
	constraints *installConstraints,
) (*skills.InstallResult, error) {
	// Carry catalog constraints to the verification boundary unchanged.
	// Validation is deliberately deferred until the resolved canonical skill
	// name can be checked against the lock: existing lock entries take
	// precedence, and user-scope installs do not apply project trust policy.
	opts.CatalogProvenance = resolved.Provenance

	switch {
	case resolved.OCIRef != nil:
		slog.Info("resolved skill from registry (OCI)", "name", opts.Name, "oci_reference", resolved.OCIRef.String())
		opts.Name = resolved.OCIRef.String()
		return s.installFromOCI(
			ctx, &opts, scope, originalName, deps, alreadyLocked, *resolved.OCIRef, constraints,
		)
	case resolved.GitURL != "":
		slog.Info("resolved skill from registry (git)", "name", opts.Name, "git_url", resolved.GitURL)
		opts.Name = resolved.GitURL
		return s.installFromGit(ctx, &opts, scope, originalName, resolved.Name, deps, alreadyLocked, constraints)
	}
	return nil, httperr.WithCode(
		fmt.Errorf("skill %q resolved from registry but has no installable package", opts.Name),
		http.StatusUnprocessableEntity,
	)
}

func resolvedGroupName(groupName string) string {
	if groupName == "" {
		return groups.DefaultGroup
	}
	return groupName
}

// registerSkillInGroup adds the skill to the requested group when a group
// manager is configured. When groupName is empty it defaults to the
// "default" group, matching workload behavior. The bool reports whether this
// call inserted the name, so rollback can remove it only then.
func (s *service) registerSkillInGroup(ctx context.Context, groupName string, skillName string) (bool, error) {
	if s.groupManager == nil {
		return false, nil
	}
	if groupName == "" {
		groupName = groups.DefaultGroup
	}
	return groups.AddSkillToGroup(ctx, s.groupManager, groupName, skillName)
}

// validateExpectedCanonicalName rejects installs whose resolved manifest
// name does not match a caller-supplied ExpectedCanonicalName (sync/upgrade
// pins). Call after opts.Name has been hydrated from the artifact/manifest.
func validateExpectedCanonicalName(opts skills.InstallOptions) error {
	if opts.ExpectedCanonicalName == "" || opts.Name == opts.ExpectedCanonicalName {
		return nil
	}
	return httperr.WithCode(
		fmt.Errorf("skill name %q does not match expected canonical name %q",
			opts.Name, opts.ExpectedCanonicalName),
		http.StatusUnprocessableEntity,
	)
}

// checkReplaceSource rejects installing over an installed skill from a
// different source unless the caller set Force. A digest change counts as
// an upgrade only when it comes from the source the skill was installed
// from; otherwise any install that resolves to the same skill name — another
// git repository, another OCI repository, a dependency — would overwrite
// that skill's files in every client directory. The check applies when the
// digest is unchanged too: forks share commits and registries share
// manifests, and accepting the same content from another source would
// re-point the recorded source, so a later install from it would count as
// an upgrade. Lock-driven
// installs (sync, upgrade) are exempt: the lock entry, not the store record,
// decides where their content comes from, and upgrade applies its own
// repository-change check. Returns a 409 httperr on a source change.
func (s *service) checkReplaceSource(
	ctx context.Context, existing skills.InstalledSkill, opts skills.InstallOptions,
) error {
	if opts.Force || lockDrivenInstall(opts) || s.sameInstallSource(ctx, existing.Reference, opts.Reference) {
		return nil
	}
	if opts.RequiredByParent != "" {
		// Force on the parent install does not carry over to its
		// dependencies, so point at installing the dependency on its own.
		return httperr.WithCode(
			fmt.Errorf("dependency %q of %q is already installed from %q; to replace it, "+
				"install %q on its own with force, then retry",
				opts.Name, opts.RequiredByParent, existing.Reference, opts.Reference),
			http.StatusConflict,
		)
	}
	return httperr.WithCode(
		fmt.Errorf("skill %q is already installed from %q; use force to replace it with %q",
			opts.Name, existing.Reference, opts.Reference),
		http.StatusConflict,
	)
}

// forcedSourceChange reports whether force accepted content from a source
// other than the one the existing skill was installed from. Such an install
// must rewrite the skill even when the digest is unchanged, or the old
// source would stay recorded.
func (s *service) forcedSourceChange(
	ctx context.Context, existing skills.InstalledSkill, opts skills.InstallOptions,
) bool {
	return opts.Force && !s.sameInstallSource(ctx, existing.Reference, opts.Reference)
}

// sameInstallSource reports whether two install references name the same
// source: the same repository and path for git references, and the same
// registry and repository for registry-qualified OCI references (tags and
// digests differ between versions). A new reference that names the local OCI
// store — registry-less, or a tag the store marks as a local build, which may
// be registry-qualified so it can be pushed — counts as the same source as
// any installed OCI skill, since its content is the user's own build. The
// installed record is classified by its reference alone, because the store's
// local-build markers change after install (a build is deleted, or a tag is
// pulled or rebuilt over): a registry-less installed reference is a local
// build, and only a local build replaces it. An empty reference — a record
// written before references were stored, or content supplied directly by the
// caller — matches anything, as there is no source to compare.
func (s *service) sameInstallSource(ctx context.Context, existingRef, newRef string) bool {
	return sameInstallSourceWith(existingRef, newRef, func(ref string) bool { return s.isLocalOCIRef(ctx, ref) })
}

// sameInstallSourceWith is sameInstallSource with the local-store test for the
// new OCI reference supplied by the caller.
func sameInstallSourceWith(existingRef, newRef string, isLocalNew func(string) bool) bool {
	if existingRef == "" || newRef == "" || existingRef == newRef {
		return true
	}
	existingGit, newGit := gitresolver.IsGitReference(existingRef), gitresolver.IsGitReference(newRef)
	if existingGit || newGit {
		return existingGit && newGit && sameGitSource(existingRef, newRef)
	}
	if isLocalNew(newRef) {
		return true
	}
	if !oci.IsRegistryReference(existingRef) {
		return false
	}
	return !repositoryMoved(existingRef, newRef)
}

// sameGitSource reports whether two git references point at the same
// repository and path, ignoring the branch, tag, or commit.
func sameGitSource(a, b string) bool {
	refA, errA := gitresolver.ParseGitReference(a)
	refB, errB := gitresolver.ParseGitReference(b)
	if errA != nil || errB != nil {
		return false
	}
	return normalizeGitURL(refA.URL) == normalizeGitURL(refB.URL) &&
		path.Clean(refA.Path) == path.Clean(refB.Path)
}

// normalizeGitURL reduces a clone URL to the form used to compare
// repositories: no userinfo, a lowercase host that keeps a non-default port,
// no trailing slash or ".git" suffix, and, on hosts known to treat owner and
// repository names case-insensitively, a lowercase path. Other hosts keep the
// path's case.
func normalizeGitURL(raw string) string {
	trimmed := strings.TrimSuffix(strings.TrimRight(raw, "/"), ".git")
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return trimmed
	}
	hostname := strings.ToLower(u.Hostname())
	host := hostname
	if port := u.Port(); port != "" && (u.Scheme != "https" || port != "443") && (u.Scheme != "http" || port != "80") {
		host += ":" + port
	}
	repoPath := strings.TrimRight(u.Path, "/")
	switch hostname {
	case "github.com", "gitlab.com", "bitbucket.org":
		repoPath = strings.ToLower(repoPath)
	}
	return u.Scheme + "://" + host + repoPath
}

// isLocalOCIRef reports whether an OCI reference names the local store: a
// registry-less reference, or a tag the store marks as a local build. A local
// build may carry a registry-qualified tag so it can be pushed, so the
// spelling alone does not tell a local build from a pulled remote artifact.
func (s *service) isLocalOCIRef(ctx context.Context, ref string) bool {
	if !oci.IsRegistryReference(ref) {
		return true
	}
	if s.ociStore == nil {
		return false
	}
	local, err := oci.IsLocalBuild(ctx, s.ociStore, ref)
	return err == nil && local
}

// mergeRequiredByOnly updates the lock entry so RequiredBy includes the
// current parent without re-extracting an already-materialized dependency
// (diamond / shared-dep within one traversal).
func (s *service) mergeRequiredByOnly(
	ctx context.Context,
	opts skills.InstallOptions,
	skillName string,
	scope skills.Scope,
) (*skills.InstallResult, error) {
	existing, err := s.store.Get(ctx, skillName, scope, opts.ProjectRoot)
	if err != nil {
		return nil, err
	}
	// Another parent in this traversal may require the same name from a
	// different source; only the first source is installed, so refuse rather
	// than record the second requirement as satisfied.
	if err := s.checkReplaceSource(ctx, existing, opts); err != nil {
		return nil, err
	}
	if opts.RequiredByParent == "" || scope != skills.ScopeProject {
		return &skills.InstallResult{Skill: existing}, nil
	}
	root, rootErr := lockfile.OpenRoot(opts.ProjectRoot)
	if rootErr != nil {
		return nil, rootErr
	}
	lf, loadErr := lockfile.Load(root)
	if loadErr != nil {
		return nil, loadErr
	}
	e, ok := lf.Get(skillName)
	if !ok {
		return &skills.InstallResult{Skill: existing}, nil
	}
	if err := recordLockEntry(opts.ProjectRoot, lockEntryInput{
		Name:              e.Name,
		Version:           e.Version,
		Source:            e.Source,
		ResolvedReference: e.ResolvedReference,
		Digest:            e.Digest,
		ContentDigest:     e.ContentDigest,
		Provenance:        e.Provenance,
		Unsigned:          e.Unsigned,
		RequiredByParent:  opts.RequiredByParent,
		PreserveExplicit:  true,
		Embedded:          e.Embedded,
	}); err != nil {
		return nil, fmt.Errorf("merging RequiredBy for shared dependency %q: %w", skillName, err)
	}
	return &skills.InstallResult{Skill: existing}, nil
}

// hydrateLayerRequires reads the toolhive.requires dependencies and
// toolhive.requires-mode declared by the layer's SKILL.md, so a user-scope
// install can report skipped dependencies without re-reading SKILL.md from
// disk. A layer it cannot read or parse keeps the default sibling mode and no
// declared dependencies.
func hydrateLayerRequires(opts *skills.InstallOptions) {
	parsed, err := skills.ParseLayerSkillMD(opts.LayerData)
	if err != nil {
		opts.RequiresMode = skills.RequiresModeSibling
		return
	}
	opts.RequiresMode = parsed.RequiresMode
	opts.Requires = parsed.Requires
}

// finishUserScopeRequires completes a user-scoped install's dependency
// handling: embedded-mode installs embed the dependencies, while sibling-mode
// installs cannot track them and record which ones were skipped.
func (s *service) finishUserScopeRequires(
	ctx context.Context,
	opts skills.InstallOptions,
	result *skills.InstallResult,
) error {
	if opts.RequiresMode == skills.RequiresModeEmbedded {
		return s.embedForUser(ctx, opts, result.Skill)
	}
	if len(opts.Requires) == 0 {
		return nil
	}
	refs := make([]string, 0, len(opts.Requires))
	for _, dep := range opts.Requires {
		refs = append(refs, dep.Reference)
	}
	result.SkippedDependencies = refs
	return nil
}

// installAndRegister registers the just-installed skill in the target group
// and, for project-scope installs, records it — and any toolhive.requires
// dependencies — in the project's toolhive.lock.yaml. If group registration
// or the lock write fails, the DB record and lock entry are rolled back to
// their pre-install state: restored when this call updated a pre-existing
// record (a --force reinstall must not be destroyed by a transient failure),
// deleted — with a dependency cascade cleaning up any freshly materialized
// orphans — when this call created them.
func (s *service) installAndRegister(
	ctx context.Context,
	opts skills.InstallOptions,
	originalName string,
	result *skills.InstallResult,
	groupName string,
	skillName string,
	scope skills.Scope,
	deps *depState,
	constraints *installConstraints,
) (*skills.InstallResult, error) {
	lockScoped := scope == skills.ScopeProject
	// Surface the verification decision on the result so callers can show
	// what trust state this install recorded.
	result.Provenance = opts.Provenance
	result.Unsigned = opts.Unsigned

	// Snapshot the prior lock entry before anything below can write one, so
	// rollback can reinstate it (RequiredBy links from other parents
	// included) rather than blindly deleting it. OpenRoot/Load failures are
	// fatal: treating them as "no previous pin" would delete a pre-existing
	// entry on compensation.
	var prevEntry *lockfile.Entry
	if lockScoped {
		root, rootErr := lockfile.OpenRoot(opts.ProjectRoot)
		if rootErr != nil {
			return nil, errors.Join(
				fmt.Errorf("opening lock file root: %w", rootErr),
				s.rollbackInstall(ctx, opts, result, skillName, scope, false, nil, false, ""),
			)
		}
		lf, loadErr := lockfile.Load(root)
		if loadErr != nil {
			return nil, errors.Join(
				fmt.Errorf("loading lock file: %w", loadErr),
				s.rollbackInstall(ctx, opts, result, skillName, scope, false, nil, false, ""),
			)
		}
		if e, ok := lf.Get(skillName); ok {
			prevEntry = &e
		}
	}

	resolvedGroup := resolvedGroupName(groupName)
	var addedToGroup bool
	rollback := func(restoreLock bool) error {
		return s.rollbackInstall(ctx, opts, result, skillName, scope, restoreLock, prevEntry, addedToGroup, resolvedGroup)
	}

	added, err := s.registerSkillInGroup(ctx, groupName, skillName)
	if err != nil {
		// Rollback restores files from the pre-write snapshot and removes
		// freshly created trees; its errors join the trigger error so a
		// partial restore is never reported as clean.
		return nil, errors.Join(fmt.Errorf("registering skill in group: %w", err), rollback(false))
	}
	addedToGroup = added

	if !lockScoped {
		if err := s.finishUserScopeRequires(ctx, opts, result); err != nil {
			return nil, errors.Join(fmt.Errorf("embedding dependencies: %w", err), rollback(false))
		}
	}

	if lockScoped {
		var expected *lockfile.Entry
		if constraints != nil {
			expected = constraints.expectedLockEntry
		}
		updated, err := s.recordLockState(ctx, opts, originalName, result.Skill, deps, expected)
		if err != nil {
			// Preserve a specific code already attached deeper in the chain
			// — dependency materialization runs inside recordLockState, so a
			// dep's 502 (git resolve) or 404 (registry miss) must reach the
			// API boundary as itself, not masked to 500. Only a code-less
			// failure (e.g. an actual lock write error) defaults to 500.
			wrapped := fmt.Errorf("recording skill in project lock file: %w", err)
			var coded *httperr.CodedError
			switch {
			case errors.Is(err, lockfile.ErrEntryChanged):
				wrapped = httperr.WithCode(wrapped, http.StatusConflict)
			case !errors.As(err, &coded):
				wrapped = httperr.WithCode(wrapped, http.StatusInternalServerError)
			}
			restoreLock := !errors.Is(err, lockfile.ErrEntryChanged)
			return nil, errors.Join(wrapped, rollback(restoreLock))
		}
		result.Skill = updated
	}

	return result, nil
}

// rollbackInstall undoes installAndRegister's side effects after a failure,
// best-effort. The DB record is restored to its pre-install snapshot when
// one exists (result.PreExisting) and deleted otherwise; overwritten files
// are restored when result.RestoreFiles is set; group membership added by
// this call is removed; the lock entry is likewise reinstated from prevEntry
// or removed. When this call created the entry, removal runs the same
// dependency cascade as uninstall so that freshly materialized dependencies
// — installed, marked managed, and required only by the now-rolled-back
// skill — do not leak as orphans, while pre-existing dependencies with other
// parents (or explicit installs) survive with this skill stripped from their
// RequiredBy.
func (s *service) rollbackInstall(
	ctx context.Context,
	opts skills.InstallOptions,
	result *skills.InstallResult,
	skillName string,
	scope skills.Scope,
	lockScoped bool,
	prevEntry *lockfile.Entry,
	addedToGroup bool,
	groupName string,
) error {
	rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), installRollbackTimeout)
	defer cancel()

	var errs []error
	if result.PreExisting != nil {
		if err := s.store.Update(rollbackCtx, *result.PreExisting); err != nil {
			errs = append(errs, fmt.Errorf("restoring pre-existing DB record: %w", err))
		}
	} else {
		if err := s.store.Delete(rollbackCtx, skillName, scope, opts.ProjectRoot); err != nil {
			errs = append(errs, fmt.Errorf("deleting rolled-back DB record: %w", err))
		}
	}

	if result.RestoreFiles != nil {
		if err := result.RestoreFiles(); err != nil {
			errs = append(errs, err)
		}
	}

	if addedToGroup && s.groupManager != nil {
		if err := groups.RemoveSkillFromGroup(rollbackCtx, s.groupManager, groupName, skillName); err != nil {
			errs = append(errs, fmt.Errorf("removing skill from group: %w", err))
		}
	}

	if !lockScoped {
		return errors.Join(errs...)
	}
	if prevEntry != nil {
		if root, err := lockfile.OpenRoot(opts.ProjectRoot); err == nil {
			if err := lockfile.UpsertEntry(root, *prevEntry); err != nil {
				errs = append(errs, fmt.Errorf("restoring lock entry: %w", err))
			}
		} else {
			errs = append(errs, fmt.Errorf("reopening lock file: %w", err))
		}
		return errors.Join(errs...)
	}
	uninstallOpts := skills.UninstallOptions{Name: skillName, Scope: scope, ProjectRoot: opts.ProjectRoot}
	candidates, err := removeLockEntry(uninstallOpts)
	if err != nil {
		errs = append(errs, err)
		return errors.Join(errs...)
	}
	visited := map[string]struct{}{skillName: {}}
	if err := s.cascadeUninstall(rollbackCtx, candidates, visited, opts.ProjectRoot, scope); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skillsvc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/stacklok/toolhive-core/httperr"
	"github.com/stacklok/toolhive/pkg/skills"
	"github.com/stacklok/toolhive/pkg/skills/gitresolver"
	"github.com/stacklok/toolhive/pkg/storage"
)

// installFromGit clones a git repository, extracts the skill, writes files to
// disk, creates a DB record, and completes group/lock bookkeeping while the
// caller-held lock remains held. The digest is the git commit hash, enabling
// same-commit no-op and upgrade detection.
//
// When alreadyLocked is false (user-scope), the per-skill lock is acquired
// after the canonical name is known and held through installAndRegister.
// When alreadyLocked is true (project transaction), no per-skill lock is
// taken — the project tx is the serialization boundary.
//
// catalogName is the skill name a registry catalog entry declares when the
// git reference came from the registry, and empty for a direct git reference.
//
//nolint:gocyclo // resolve/hydrate/lock/persist form one transactional path
func (s *service) installFromGit(
	ctx context.Context,
	opts *skills.InstallOptions,
	scope skills.Scope,
	originalName string,
	catalogName string,
	deps *depState,
	alreadyLocked bool,
	constraints *installConstraints,
) (*skills.InstallResult, error) {
	if s.gitResolver == nil {
		return nil, httperr.WithCode(
			errors.New("git resolver is not configured"),
			http.StatusInternalServerError,
		)
	}
	if s.pathResolver == nil {
		return nil, httperr.WithCode(
			errors.New("path resolver is required for git installs"),
			http.StatusInternalServerError,
		)
	}

	// Parse the git:// reference.
	gitRef, err := gitresolver.ParseGitReference(opts.Name)
	if err != nil {
		return nil, httperr.WithCode(
			fmt.Errorf("invalid git reference: %w", err),
			http.StatusBadRequest,
		)
	}

	// Preserve the original git:// URL for provenance tracking.
	gitURL := opts.Name

	// Clone, read SKILL.md, collect files.
	resolved, err := s.gitResolver.Resolve(ctx, gitRef)
	if err != nil {
		return nil, httperr.WithCode(
			fmt.Errorf("resolving git skill: %w", err),
			http.StatusBadGateway,
		)
	}

	if err := skills.ValidateSkillName(resolved.SkillConfig.Name); err != nil {
		return nil, httperr.WithCode(
			fmt.Errorf("skill contains invalid name: %w", err),
			http.StatusUnprocessableEntity,
		)
	}
	// Checked only when replacing a skill record (see applyGitInstall), so a
	// repository whose SKILL.md name differs from its own name still installs.
	nameErr := validateGitSkillName(resolved.SkillConfig.Name, gitRef, catalogName, *opts)

	// Hydrate install options from the git result.
	opts.Name = resolved.SkillConfig.Name
	opts.Reference = gitURL
	opts.Digest = resolved.CommitHash
	opts.RequiresMode = resolved.SkillConfig.RequiresMode
	opts.Requires = resolved.SkillConfig.Requires

	if opts.Version == "" && resolved.SkillConfig.Version != "" {
		opts.Version = resolved.SkillConfig.Version
	}

	if err := validateExpectedCanonicalName(*opts); err != nil {
		return nil, err
	}

	if deps != nil {
		if deps.alreadyDone(opts.Name) {
			return s.mergeRequiredByOnly(ctx, *opts, opts.Name, scope)
		}
		if err := deps.enter(opts.Name); err != nil {
			return nil, err
		}
		defer deps.leave(opts.Name)
	}

	if !alreadyLocked {
		unlock := s.locks.lock(opts.Name, scope, opts.ProjectRoot)
		defer unlock()
	}

	// Verify the commit signature before anything is written or recorded.
	// This runs under the held lock so concurrent first installs cannot
	// both read an absent lock entry and race their TOFU anchors.
	if shouldVerifyInstall(*opts, scope) {
		decision, verifyErr := s.verifyGitInstall(
			ctx, *opts, resolved.SkillConfig.Name, resolved.CommitPayload, resolved.CommitSignature,
		)
		if verifyErr != nil {
			return nil, verifyErr
		}
		applyDecisionToOpts(opts, decision)
	}

	clientTypes, clientDirs, err := s.resolveAndValidateClients(*opts, opts.Name, scope, opts.ProjectRoot)
	if err != nil {
		return nil, err
	}

	result, err := s.applyGitInstall(ctx, *opts, scope, clientTypes, clientDirs, resolved.Files, nameErr)
	if err != nil {
		return nil, err
	}
	return s.installAndRegister(
		ctx, *opts, originalName, result, opts.Group, result.Skill.Metadata.Name, scope, deps, constraints,
	)
}

// applyGitInstall handles the create/upgrade/no-op logic for a git-based skill
// install. It checks the store for an existing record, writes files, and
// persists the result. nameErr is the result of validateGitSkillName; it is
// returned only when the install would replace a record that has no recorded
// source, since checkReplaceSource has no source to compare such a record
// against and accepts any reference for it.
func (s *service) applyGitInstall(
	ctx context.Context,
	opts skills.InstallOptions,
	scope skills.Scope,
	clientTypes []string,
	clientDirs map[string]string,
	files []gitresolver.FileEntry,
	nameErr error,
) (*skills.InstallResult, error) {
	existing, storeErr := s.store.Get(ctx, opts.Name, scope, opts.ProjectRoot)
	isNotFound := errors.Is(storeErr, storage.ErrNotFound)
	if storeErr != nil && !isNotFound {
		return nil, fmt.Errorf("checking existing skill: %w", storeErr)
	}
	if !isNotFound {
		if nameErr != nil && existing.Reference == "" && !opts.Force {
			return nil, nameErr
		}
		result, err := s.applyGitInstallExisting(ctx, opts, scope, existing, clientTypes, clientDirs, files)
		if err == nil {
			// Preserve the pre-install record so a later rollback (e.g. a
			// failed dependency materialization) can restore it rather than
			// delete it.
			pre := existing
			result.PreExisting = &pre
		}
		return result, err
	}
	return s.applyGitInstallFresh(ctx, opts, scope, clientTypes, clientDirs, files)
}

func (s *service) applyGitInstallExisting(
	ctx context.Context,
	opts skills.InstallOptions,
	scope skills.Scope,
	existing skills.InstalledSkill,
	clientTypes []string,
	clientDirs map[string]string,
	files []gitresolver.FileEntry,
) (*skills.InstallResult, error) {
	// Checked before every branch, not only on a commit change: a fork shares
	// the original's commits, so the same commit from another repository
	// would otherwise re-point the record's source while adding clients or
	// refreshing metadata.
	if err := s.checkReplaceSource(ctx, existing, opts); err != nil {
		return nil, err
	}
	if s.gitRewriteAll(ctx, existing, opts) {
		return s.applyGitInstallUpgrade(ctx, opts, scope, existing, clientTypes, clientDirs, files)
	}
	clientsExplicit := len(opts.Clients) > 0
	if clientsContainAll(existing.Clients, clientTypes) ||
		(len(existing.Clients) == 0 && len(clientTypes) <= 1 && !clientsExplicit) {
		if opts.RefreshMetadata {
			updated := buildInstalledSkill(opts, scope, clientTypes, existing.Clients)
			updated.Managed = existing.Managed
			if err := s.store.Update(ctx, updated); err != nil {
				return nil, err
			}
			return &skills.InstallResult{Skill: updated}, nil
		}
		return &skills.InstallResult{Skill: existing}, nil
	}
	existing.Clients = s.dropUnsupportedClients(existing.Clients, clientDirs, opts.Name, scope, opts.ProjectRoot)
	toWrite := missingClients(existing.Clients, clientTypes)
	if len(toWrite) == 0 {
		return &skills.InstallResult{Skill: existing}, nil
	}
	// Deduplicate and skip directories already owned by existing clients.
	dirsToWrite := uniqueDirClients(toWrite, clientDirs, existingClientDirs(existing.Clients, clientDirs))
	if len(dirsToWrite) == 0 {
		return s.gitWriteMultiAndPersist(ctx, opts, scope, clientTypes, clientDirs, files,
			nil, existing.Clients, true, false)
	}
	for _, ct := range dirsToWrite {
		dir := filepath.Clean(clientDirs[ct])
		if _, statErr := os.Stat(dir); statErr == nil && !opts.Force { // lgtm[go/path-injection]
			return nil, httperr.WithCode(
				fmt.Errorf("directory %q exists but is not managed by ToolHive; use force to overwrite", dir),
				http.StatusConflict,
			)
		}
	}
	return s.gitWriteMultiAndPersist(ctx, opts, scope, clientTypes, clientDirs, files,
		dirsToWrite, existing.Clients, true, false)
}

// gitRewriteAll reports whether an existing git skill must be rewritten in
// every client directory rather than take the no-op or add-clients paths:
// on a commit change; on SyncRestore, which repairs on-disk drift that
// happened without the pinned commit changing; and when force accepted a
// different source, so the record and every client directory move to the
// new source even at the same commit.
func (s *service) gitRewriteAll(
	ctx context.Context, existing skills.InstalledSkill, opts skills.InstallOptions,
) bool {
	return existing.Digest != opts.Digest || opts.SyncRestore || s.forcedSourceChange(ctx, existing, opts)
}

// applyGitInstallUpgrade rewrites an existing git skill in every client
// directory it is installed in plus the requested ones. The caller has
// already checked that the content comes from the skill's install source,
// or that force accepted a different one.
func (s *service) applyGitInstallUpgrade(
	ctx context.Context,
	opts skills.InstallOptions,
	scope skills.Scope,
	existing skills.InstalledSkill,
	clientTypes []string,
	clientDirs map[string]string,
	files []gitresolver.FileEntry,
) (*skills.InstallResult, error) {
	allClients, allDirs, err := s.expandToExistingClients(
		existing.Clients, clientTypes, clientDirs, opts.Name, scope, opts.ProjectRoot)
	if err != nil {
		return nil, err
	}
	// Deduplicate so clients sharing the same directory don't conflict.
	dirsToWrite := uniqueDirClients(allClients, allDirs, nil)
	return s.gitWriteMultiAndPersist(ctx, opts, scope, allClients, allDirs, files,
		dirsToWrite, nil, true, true)
}

func (s *service) applyGitInstallFresh(
	ctx context.Context,
	opts skills.InstallOptions,
	scope skills.Scope,
	clientTypes []string,
	clientDirs map[string]string,
	files []gitresolver.FileEntry,
) (*skills.InstallResult, error) {
	// Deduplicate so clients sharing the same directory don't conflict.
	dirsToCheck := uniqueDirClients(clientTypes, clientDirs, nil)
	for _, ct := range dirsToCheck {
		dir := filepath.Clean(clientDirs[ct])
		if _, statErr := os.Stat(dir); statErr == nil && !opts.Force { // lgtm[go/path-injection]
			return nil, httperr.WithCode(
				fmt.Errorf("directory %q exists but is not managed by ToolHive; use force to overwrite", dir),
				http.StatusConflict,
			)
		}
	}
	return s.gitWriteMultiAndPersist(ctx, opts, scope, clientTypes, clientDirs, files,
		dirsToCheck, nil, false, false)
}

// gitWriteMultiAndPersist writes git files to the given client directories,
// verifies each tree, then creates or updates the store record. Every target
// is snapshotted first (recording whether it existed) so any failure — and
// any later installAndRegister rollback — restores prior content and removes
// freshly created trees, with all compensation errors joined into the result.
func (s *service) gitWriteMultiAndPersist(
	ctx context.Context,
	opts skills.InstallOptions,
	scope skills.Scope,
	allRequested []string,
	clientDirs map[string]string,
	files []gitresolver.FileEntry,
	dirsToWrite []string,
	existingClients []string,
	isUpgrade, writeAggressive bool,
) (*skills.InstallResult, error) {
	backups, snapErr := snapshotTargets(cleanedDirs(dirsToWrite, clientDirs))
	if snapErr != nil {
		return nil, fmt.Errorf("snapshotting skill trees before write: %w", snapErr)
	}
	restore := func() error { return restoreTargets(backups) }

	for _, ct := range dirsToWrite {
		dir := filepath.Clean(clientDirs[ct])
		writeMode := opts.Force
		if writeAggressive {
			writeMode = true
		}
		if writeErr := gitresolver.WriteFiles(files, dir, writeMode); writeErr != nil {
			return nil, errors.Join(fmt.Errorf("writing git skill: %w", writeErr), restore())
		}
		if checkErr := skills.CheckFilesystem(dir); checkErr != nil {
			return nil, errors.Join(fmt.Errorf("post-extraction verification failed: %w", checkErr), restore())
		}
	}

	sk := buildInstalledSkill(opts, scope, allRequested, existingClients)
	var persistErr error
	if isUpgrade {
		persistErr = s.store.Update(ctx, sk)
	} else {
		persistErr = s.store.Create(ctx, sk)
	}
	if persistErr != nil {
		return nil, errors.Join(persistErr, restore())
	}
	return &skills.InstallResult{Skill: sk, RestoreFiles: restore}, nil
}

// validateGitSkillName reports whether the SKILL.md name matches the name the
// git install was requested under: the catalog entry's name for a
// registry-resolved install (its repository may be named differently), else
// the name implied by the git reference — the last segment of #path when
// present, otherwise the repository name — compared case-insensitively, as
// SKILL.md names are lowercase. A lock-driven install (sync, upgrade) is
// checked against its lock entry's name by validateExpectedCanonicalName
// instead, because its pinned reference may come from a catalog entry.
// Returns a 422 httperr on mismatch.
func validateGitSkillName(
	skillName string, gitRef *gitresolver.GitReference, catalogName string, opts skills.InstallOptions,
) error {
	if opts.ExpectedCanonicalName != "" {
		return nil
	}
	expected, source := catalogName, "registry entry"
	if expected == "" {
		expected, source = strings.ToLower(gitRef.SkillName()), "git reference"
	}
	if skillName == expected {
		return nil
	}
	return httperr.WithCode(
		fmt.Errorf("skill name %q in SKILL.md does not match %s name %q", skillName, source, expected),
		http.StatusUnprocessableEntity,
	)
}

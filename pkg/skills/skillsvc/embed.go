// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skillsvc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/stacklok/toolhive-core/httperr"
	"github.com/stacklok/toolhive/pkg/oci"
	"github.com/stacklok/toolhive/pkg/skills"
	"github.com/stacklok/toolhive/pkg/skills/gitresolver"
	"github.com/stacklok/toolhive/pkg/skills/lockfile"
	"github.com/stacklok/toolhive/pkg/skills/verifier"
)

// embedRequest is one toolhive.requires dependency to install inside the
// requiring skill. source is what the lock records; fetch is what is pulled:
// the declared reference, or a digest-pinned one when the lock already pins
// the dependency. previous is that pinned state, whose name, resolved
// reference and signer the fetch must match.
type embedRequest struct {
	source   string
	fetch    string
	previous *lockfile.EmbeddedEntry
}

// fetchedEmbed is a dependency fetched but not yet verified or written.
type fetchedEmbed struct {
	name        string
	resolvedRef string
	digest      string
	// readRequires returns what the dependency's own SKILL.md declares. It is
	// called after verification and before anything is written, so neither
	// unverified content is parsed nor a dependency that cannot be embedded
	// leaves files behind.
	readRequires func() ([]skills.Dependency, error)
	write        func(dir string) error
	verify       func(ctx context.Context, expected *verifier.ProvenanceExpectation) (*verifier.Result, error)
}

// embedRequestsFromSkill builds the requests for a first install or a new
// release of the requiring skill: every reference its SKILL.md declares,
// checked by name against the signer the lock recorded for it, if any.
func embedRequestsFromSkill(parsed *skills.ParseResult) []embedRequest {
	reqs := make([]embedRequest, 0, len(parsed.Requires))
	for _, dep := range parsed.Requires {
		reqs = append(reqs, embedRequest{source: dep.Reference, fetch: dep.Reference})
	}
	return reqs
}

// embedRequestsFromLock builds the requests for a requiring skill whose
// release the lock already pins: each embedded entry fetched at its pinned
// digest, so neither a sync nor a reinstall moves a dependency the requiring
// skill's release did not move.
func embedRequestsFromLock(previous []lockfile.EmbeddedEntry) ([]embedRequest, error) {
	reqs := make([]embedRequest, 0, len(previous))
	for i := range previous {
		prev := previous[i]
		pinned, err := buildPinnedReference(lockfile.Entry{
			ResolvedReference: prev.ResolvedReference,
			Digest:            prev.Digest,
		})
		if err != nil {
			return nil, fmt.Errorf("pinning embedded %q: %w", prev.Name, err)
		}
		reqs = append(reqs, embedRequest{source: prev.Source, fetch: pinned, previous: &prev})
	}
	return reqs, nil
}

// embedDependencies installs each request inside every client directory of
// sk, under a subdirectory named after the dependency, with its SKILL.md
// renamed to skills.EmbeddedSkillMDFileName. Project-scoped installs verify
// each dependency against its own signer — the requiring skill's signature
// never covers it. A pinned dependency whose copies are already intact is
// kept as recorded. On any failure every dependency directory this call
// wrote is restored to its state before the call. lf is the project's lock,
// nil for a user-scoped install.
func (s *service) embedDependencies(
	ctx context.Context,
	opts skills.InstallOptions,
	sk skills.InstalledSkill,
	reqs []embedRequest,
	lf *lockfile.Lockfile,
) (_ []lockfile.EmbeddedEntry, err error) {
	parentDirs, err := s.embedParentDirs(sk)
	if err != nil {
		return nil, err
	}
	var previous []lockfile.EmbeddedEntry
	if lf != nil {
		if entry, ok := lf.Get(sk.Metadata.Name); ok {
			previous = entry.Embedded
		}
	}
	backups := make(map[string]dirBackup)
	defer func() {
		if err != nil {
			err = errors.Join(err, restoreTargets(backups))
		}
	}()

	entries := make([]lockfile.EmbeddedEntry, 0, len(reqs))
	seen := make(map[string]struct{}, len(reqs))
	for _, req := range reqs {
		if req.previous != nil && embeddedCopiesIntact(parentDirs, *req.previous) {
			seen[req.previous.Name] = struct{}{}
			entries = append(entries, *req.previous)
			continue
		}
		entry, err := s.embedOne(ctx, opts, sk, parentDirs, req, previous, lf, seen, backups)
		if err != nil {
			return nil, err
		}
		seen[entry.Name] = struct{}{}
		entries = append(entries, entry)
	}
	return entries, nil
}

// embedOne fetches, checks, verifies and writes a single dependency.
func (s *service) embedOne(
	ctx context.Context,
	opts skills.InstallOptions,
	sk skills.InstalledSkill,
	parentDirs []string,
	req embedRequest,
	previous []lockfile.EmbeddedEntry,
	lf *lockfile.Lockfile,
	seen map[string]struct{},
	backups map[string]dirBackup,
) (lockfile.EmbeddedEntry, error) {
	fetched, err := s.fetchEmbedded(ctx, req)
	if err != nil {
		return lockfile.EmbeddedEntry{}, fmt.Errorf("fetching embedded dependency %q (required by %q): %w",
			req.source, sk.Metadata.Name, err)
	}
	if err := checkEmbeddable(sk.Metadata.Name, req, fetched, seen); err != nil {
		return lockfile.EmbeddedEntry{}, err
	}

	prev := req.previous
	if prev == nil {
		prev = findEmbedded(previous, fetched.name)
	}
	decision, err := verifyEmbedded(ctx, opts, sk, fetched, trustAnchor(prev, lf, sk.Metadata.Name, fetched.name))
	if err != nil {
		return lockfile.EmbeddedEntry{}, err
	}
	if err := checkNoNestedRequires(fetched); err != nil {
		return lockfile.EmbeddedEntry{}, err
	}

	// A project-scoped install knows from the lock which subdirectories are
	// earlier embedded copies; a user-scoped one has only the marker file.
	replaceable := prev != nil || sk.Scope != skills.ScopeProject
	if err := prepareEmbeddedTargets(parentDirs, fetched.name, replaceable, backups); err != nil {
		return lockfile.EmbeddedEntry{}, err
	}
	contentDigest, err := writeEmbedded(parentDirs, fetched, replaceable)
	if err != nil {
		return lockfile.EmbeddedEntry{}, err
	}

	resolvedRef := fetched.resolvedRef
	if req.previous != nil && req.previous.ResolvedReference != "" {
		resolvedRef = req.previous.ResolvedReference
	}
	entry := lockfile.EmbeddedEntry{
		Name:              fetched.name,
		Path:              fetched.name,
		Source:            req.source,
		ResolvedReference: resolvedRef,
		Digest:            fetched.digest,
		ContentDigest:     contentDigest,
	}
	if decision != nil {
		entry.Provenance = provenanceInfoToLock(decision.provenance)
		entry.Unsigned = decision.unsigned
	}
	return entry, nil
}

// checkEmbeddable rejects a fetched dependency that cannot be embedded: a
// name the lock pinned under another name (a pinned fetch must bring back
// exactly what was recorded), the requiring skill's own name, or a name
// already embedded by this skill.
func checkEmbeddable(skillName string, req embedRequest, fetched *fetchedEmbed, seen map[string]struct{}) error {
	name := fetched.name
	var problem string
	switch {
	case req.previous != nil && name != req.previous.Name:
		problem = fmt.Sprintf("embedded %q pinned by the lock resolves to a skill named %q", req.previous.Name, name)
	case name == skillName:
		problem = fmt.Sprintf("skill %q cannot embed itself", skillName)
	}
	if _, dup := seen[name]; problem == "" && dup {
		problem = fmt.Sprintf("skill %q embeds %q more than once", skillName, name)
	}
	if problem != "" {
		return httperr.WithCode(errors.New(problem), http.StatusUnprocessableEntity)
	}
	return nil
}

// prepareEmbeddedTargets checks every copy of name before anything is
// snapshotted or written, so a refused collision leaves the requiring skill's
// own files untouched, then snapshots each target into backups for rollback.
func prepareEmbeddedTargets(parentDirs []string, name string, replaceable bool, backups map[string]dirBackup) error {
	for _, parent := range parentDirs {
		if err := checkReplaceableIn(parent, name, replaceable); err != nil {
			return err
		}
	}
	for _, parent := range parentDirs {
		target := filepath.Join(parent, name)
		if _, done := backups[target]; done {
			continue
		}
		backup, err := snapshotTargets([]string{target})
		if err != nil {
			return fmt.Errorf("snapshotting embedded %q before writing: %w", name, err)
		}
		backups[target] = backup[target]
	}
	return nil
}

// checkReplaceableIn runs ensureReplaceableEmbedded inside parent.
func checkReplaceableIn(parent, name string, replaceable bool) error {
	root, err := os.OpenRoot(parent)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("opening skill directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	return ensureReplaceableEmbedded(root, name, replaceable)
}

// checkNoNestedRequires refuses a dependency that declares toolhive.requires
// of its own: embedding a dependency tree is not supported.
func checkNoNestedRequires(fetched *fetchedEmbed) error {
	requires, err := fetched.readRequires()
	if err != nil {
		return httperr.WithCode(fmt.Errorf("embedded dependency %q: %w", fetched.name, err), http.StatusUnprocessableEntity)
	}
	if len(requires) > 0 {
		return httperr.WithCode(
			fmt.Errorf("embedded dependency %q declares toolhive.requires; an embedded dependency cannot have its own",
				fetched.name),
			http.StatusUnprocessableEntity)
	}
	return nil
}

// embedParentDirs returns the distinct directories sk is installed in, one
// per client that does not share a directory with another.
func (s *service) embedParentDirs(sk skills.InstalledSkill) ([]string, error) {
	if len(sk.Clients) == 0 {
		return nil, fmt.Errorf("skill %q has no installed clients", sk.Metadata.Name)
	}
	dirs := make([]string, 0, len(sk.Clients))
	for _, client := range sk.Clients {
		dir, err := s.pathResolver.GetSkillPath(client, sk.Metadata.Name, sk.Scope, sk.ProjectRoot)
		if err != nil {
			return nil, fmt.Errorf("resolving skill path for client %q: %w", client, err)
		}
		dir = filepath.Clean(dir)
		if !slices.Contains(dirs, dir) {
			dirs = append(dirs, dir)
		}
	}
	return dirs, nil
}

// embeddedCopiesIntact reports whether every client directory already holds
// the copy entry pins, so it can be kept without fetching it again.
func embeddedCopiesIntact(parentDirs []string, entry lockfile.EmbeddedEntry) bool {
	if entry.ContentDigest == "" {
		return false
	}
	for _, parent := range parentDirs {
		digest, err := lockfile.ContentDigestFromDir(filepath.Join(parent, entry.Name))
		if err != nil || digest != entry.ContentDigest {
			return false
		}
	}
	return true
}

// fetchEmbedded resolves a dependency reference without installing it as a
// skill: an OCI artifact is pulled into the local store, a git reference is
// resolved to its files and commit.
func (s *service) fetchEmbedded(ctx context.Context, req embedRequest) (*fetchedEmbed, error) {
	if gitresolver.IsGitReference(req.fetch) {
		return s.fetchEmbeddedGit(ctx, req.fetch)
	}
	// A bare name would resolve to Docker Hub rather than through the
	// registry, so an embedded dependency must name its artifact.
	if !strings.Contains(req.fetch, "/") {
		return nil, httperr.WithCode(
			fmt.Errorf("embedded dependency %q must be an OCI reference or a git:// URL", req.fetch),
			http.StatusUnprocessableEntity)
	}
	return s.fetchEmbeddedOCI(ctx, req.fetch)
}

func (s *service) fetchEmbeddedOCI(ctx context.Context, reference string) (*fetchedEmbed, error) {
	if s.registry == nil || s.ociStore == nil {
		return nil, httperr.WithCode(errors.New("OCI registry is not configured"), http.StatusInternalServerError)
	}
	ref, err := oci.ParseRef(reference)
	if err != nil {
		return nil, httperr.WithCode(fmt.Errorf("invalid OCI reference: %w", err), http.StatusBadRequest)
	}
	if !ref.HasRegistry() {
		return nil, httperr.WithCode(
			fmt.Errorf("embedded dependency %q must be a registry-qualified OCI reference or a git:// URL", reference),
			http.StatusUnprocessableEntity,
		)
	}
	// Same SSRF defense as a regular OCI install: a toolhive.requires entry
	// must not make the server pull from localhost or a private address.
	if err := skills.ValidateOCIRegistryHost(ref.NameRef()); err != nil {
		return nil, err
	}
	ociRef := ref.String()

	pullCtx, cancel := context.WithTimeout(ctx, ociPullTimeout)
	defer cancel()
	pulledDigest, err := s.registry.Pull(pullCtx, s.ociStore, ociRef)
	if err != nil {
		return nil, httperr.WithCode(fmt.Errorf("pulling OCI artifact %q: %w", ociRef, err), classifyPullError(err))
	}
	layerData, skillConfig, err := s.extractOCIContent(ctx, pulledDigest)
	if err != nil {
		return nil, err
	}
	if err := skills.ValidateSkillName(skillConfig.Name); err != nil {
		return nil, httperr.WithCode(fmt.Errorf("skill artifact contains invalid name: %w", err),
			http.StatusUnprocessableEntity)
	}
	// Same supply chain defense as a regular OCI install: the declared name
	// must match the repository it was pulled from.
	repo := ref.RepoBasename()
	if repo != skillConfig.Name {
		return nil, httperr.WithCode(
			fmt.Errorf("skill name %q in artifact does not match OCI reference repository %q", skillConfig.Name, repo),
			http.StatusUnprocessableEntity)
	}
	digest := pulledDigest.String()
	return &fetchedEmbed{
		name:        skillConfig.Name,
		resolvedRef: ociRef,
		digest:      digest,
		readRequires: func() ([]skills.Dependency, error) {
			parsed, err := skills.ParseLayerSkillMD(layerData)
			if err != nil {
				return nil, err
			}
			return parsed.Requires, nil
		},
		write: func(dir string) error {
			_, err := s.installer.Extract(layerData, dir, true)
			return err
		},
		verify: func(ctx context.Context, expected *verifier.ProvenanceExpectation) (*verifier.Result, error) {
			return s.artifactVerifier().VerifyOCI(ctx, ociRef, digest, expected)
		},
	}, nil
}

func (s *service) fetchEmbeddedGit(ctx context.Context, reference string) (*fetchedEmbed, error) {
	if s.gitResolver == nil {
		return nil, httperr.WithCode(errors.New("git resolver is not configured"), http.StatusInternalServerError)
	}
	gitRef, err := gitresolver.ParseGitReference(reference)
	if err != nil {
		return nil, httperr.WithCode(fmt.Errorf("invalid git reference: %w", err), http.StatusBadRequest)
	}
	resolved, err := s.gitResolver.Resolve(ctx, gitRef)
	if err != nil {
		return nil, httperr.WithCode(fmt.Errorf("resolving git skill: %w", err), http.StatusBadGateway)
	}
	if err := skills.ValidateSkillName(resolved.SkillConfig.Name); err != nil {
		return nil, httperr.WithCode(fmt.Errorf("skill contains invalid name: %w", err),
			http.StatusUnprocessableEntity)
	}
	files := resolved.Files
	return &fetchedEmbed{
		name:        resolved.SkillConfig.Name,
		resolvedRef: reference,
		digest:      resolved.CommitHash,
		readRequires: func() ([]skills.Dependency, error) {
			return resolved.SkillConfig.Requires, nil
		},
		// Staged in a temporary directory and moved into place: the git
		// writer keeps a <dir>.lock file beside its target, which must not
		// land among the requiring skill's own files.
		write: func(dir string) error {
			tmp, err := os.MkdirTemp(filepath.Dir(dir), ".embed-")
			if err != nil {
				return err
			}
			defer func() { _ = os.RemoveAll(tmp) }()
			staged := filepath.Join(tmp, filepath.Base(dir))
			if err := gitresolver.WriteFiles(files, staged, true); err != nil {
				return err
			}
			if err := skills.CheckFilesystem(staged); err != nil {
				return err
			}
			return os.Rename(staged, dir)
		},
		verify: func(ctx context.Context, expected *verifier.ProvenanceExpectation) (*verifier.Result, error) {
			return s.artifactVerifier().VerifyGit(ctx, resolved.CommitPayload, []byte(resolved.CommitSignature), expected)
		},
	}, nil
}

// verifyEmbedded applies the project-scope trust rules to one dependency:
// the identity its previous lock state recorded is enforced, and a first
// fetch is trust on first use. The requiring skill's --allow-unsigned and
// --allow-signer-change do not extend to its dependencies, exactly as for
// sibling dependencies: only a sync restore may honor an unsigned state the
// lock already records. User-scoped installs verify nothing, like every
// other user-scoped install.
func verifyEmbedded(
	ctx context.Context,
	opts skills.InstallOptions,
	sk skills.InstalledSkill,
	fetched *fetchedEmbed,
	prev *lockfile.EmbeddedEntry,
) (*provenanceDecision, error) {
	if sk.Scope != skills.ScopeProject {
		return nil, nil
	}
	// Lock-driven only when the lock already records this dependency and
	// the operation restores it: an upgrade re-pins the requiring skill, but
	// a dependency it newly requires is a fresh trust decision.
	depOpts := skills.InstallOptions{
		ProjectRoot: sk.ProjectRoot,
		SyncRestore: opts.SyncRestore && prev != nil,
	}
	var expected *lockfile.Provenance
	if prev != nil {
		expected = prev.Provenance
		if prev.Unsigned {
			return unsignedLockedDecision(depOpts, fetched.name)
		}
	}
	result, err := fetched.verify(ctx, verifier.NewLockExpectation(expected))
	if err != nil {
		if isAllowedUnsigned(err, depOpts, expected) {
			return &provenanceDecision{unsigned: true}, nil
		}
		return nil, classifyInstallVerifyError(err, fetched.name, expected)
	}
	return &provenanceDecision{provenance: provenanceInfoFromResult(result), bundle: result.Bundle}, nil
}

// writeEmbedded writes the dependency into <dir>/<name> for every parent
// directory and returns the content digest of the first copy. An existing
// path of that name is replaced only when it is an earlier embedded copy;
// anything else belongs to the requiring skill itself. Every operation on
// <name> goes through an os.Root anchored at the parent directory, so it
// cannot reach outside the requiring skill.
func writeEmbedded(parentDirs []string, fetched *fetchedEmbed, replaceable bool) (string, error) {
	var contentDigest string
	for i, parent := range parentDirs {
		if err := writeEmbeddedCopy(parent, fetched, replaceable); err != nil {
			return "", err
		}
		if i == 0 {
			digest, err := lockfile.ContentDigestFromDir(filepath.Join(parent, fetched.name))
			if err != nil {
				return "", fmt.Errorf("computing content digest of embedded %q: %w", fetched.name, err)
			}
			contentDigest = digest
		}
	}
	return contentDigest, nil
}

// writeEmbeddedCopy replaces <parent>/<name> with the dependency and renames
// its SKILL.md.
func writeEmbeddedCopy(parent string, fetched *fetchedEmbed, replaceable bool) error {
	root, err := os.OpenRoot(parent)
	if err != nil {
		return fmt.Errorf("opening skill directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	if err := ensureReplaceableEmbedded(root, fetched.name, replaceable); err != nil {
		return err
	}
	if err := root.RemoveAll(fetched.name); err != nil {
		return fmt.Errorf("removing previous embedded copy of %q: %w", fetched.name, err)
	}
	if err := fetched.write(filepath.Join(parent, fetched.name)); err != nil {
		return fmt.Errorf("writing embedded dependency %q: %w", fetched.name, err)
	}
	if err := root.Rename(path.Join(fetched.name, skillMDFileName),
		path.Join(fetched.name, skills.EmbeddedSkillMDFileName)); err != nil {
		return fmt.Errorf("renaming %s of embedded %q: %w", skillMDFileName, fetched.name, err)
	}
	return nil
}

// ensureReplaceableEmbedded refuses to replace a path that is not an earlier
// embedded copy: the requiring skill may ship a file or directory with the
// same name as its dependency. The path must carry the marker file an
// embedded copy has; a project-scoped install additionally needs the lock to
// record the dependency as embedded (replaceable), so a new release that
// ships its own directory of that name is never overwritten. A user-scoped
// install, which has no lock, relies on the marker alone. root is the
// requiring skill's directory.
func ensureReplaceableEmbedded(root *os.Root, name string, replaceable bool) error {
	if _, err := root.Lstat(name); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("checking embedded target %q: %w", name, err)
	}
	if replaceable {
		if _, err := root.Stat(path.Join(name, skills.EmbeddedSkillMDFileName)); err == nil {
			return nil
		}
	}
	return httperr.WithCode(
		fmt.Errorf("the requiring skill already contains %q; an embedded dependency cannot replace it", name),
		http.StatusConflict)
}

// trustAnchor returns the lock state whose signer a dependency must match:
// its previous embedded entry, or else the top-level entry of the sibling it
// replaces — a same-named entry this requiring skill required, which is what
// it pinned before switching to embedded mode. An unrelated top-level skill
// of the same name is not an anchor. A user-scoped install has no lock.
func trustAnchor(prev *lockfile.EmbeddedEntry, lf *lockfile.Lockfile, skillName, depName string) *lockfile.EmbeddedEntry {
	if prev != nil || lf == nil || depName == skillName {
		return prev
	}
	entry, ok := lf.Get(depName)
	if !ok || !slices.Contains(entry.RequiredBy, skillName) {
		return nil
	}
	return &lockfile.EmbeddedEntry{Name: entry.Name, Provenance: entry.Provenance, Unsigned: entry.Unsigned}
}

func findEmbedded(entries []lockfile.EmbeddedEntry, name string) *lockfile.EmbeddedEntry {
	for i := range entries {
		if entries[i].Name == name {
			return &entries[i]
		}
	}
	return nil
}

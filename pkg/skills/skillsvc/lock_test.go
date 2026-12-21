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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive-core/httperr"
	"github.com/stacklok/toolhive/pkg/groups"
	groupmocks "github.com/stacklok/toolhive/pkg/groups/mocks"
	"github.com/stacklok/toolhive/pkg/skills"
	"github.com/stacklok/toolhive/pkg/skills/gitresolver"
	gitmocks "github.com/stacklok/toolhive/pkg/skills/gitresolver/mocks"
	"github.com/stacklok/toolhive/pkg/skills/lockfile"
	skillsmocks "github.com/stacklok/toolhive/pkg/skills/mocks"
	verifiermocks "github.com/stacklok/toolhive/pkg/skills/verifier/mocks"
	"github.com/stacklok/toolhive/pkg/storage"
	"github.com/stacklok/toolhive/pkg/storage/sqlite"
	"github.com/stacklok/toolhive/test/testkit/osperm"
)

// newLockTestService builds a service backed by a real (temp-file) SQLite
// store and the real default Installer, so extracted files and lock file
// state can be inspected on disk exactly as they would be in production.
// Only the git resolver and path resolver are test doubles.
func newLockTestService(t *testing.T, gr *gitmocks.MockResolver, extra ...Option) (skills.SkillService, string) {
	t.Helper()

	dbPath := filepath.Join(t.TempDir(), "test.db")
	db, err := sqlite.Open(t.Context(), dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	store := sqlite.NewSkillStore(db)

	projectRoot := makeProjectRoot(t)
	installBase := filepath.Join(projectRoot, ".claude", "skills")

	ctrl := gomock.NewController(t)
	pr := skillsmocks.NewMockPathResolver(ctrl)
	pr.EXPECT().GetSkillPath(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(_, skillName string, _ skills.Scope, _ string) (string, error) {
			return filepath.Join(installBase, skillName), nil
		})
	// Only reached when a caller omits --clients with no prior DB record to
	// fall back on (e.g. sync restoring an entry missing from a fresh
	// clone) — the RFC's client-agnostic design expands that to every
	// skill-supporting client detected on the host. Deliberately returns
	// more than one client so tests can distinguish "preserved the skill's
	// existing (narrower) client list" from "fell through to every detected
	// client" (see TestUpgrade_PreservesExistingClients and
	// TestSync_DefaultExpandsToNewlyDetectedClients).
	pr.EXPECT().ListSkillSupportingClients().AnyTimes().Return([]string{"claude-code", "cursor"})

	// Default verifier: everything verifies as signed by a fixed test
	// identity, so tests exercising lock mechanics don't trip install-time
	// verification. Tests about verification pass their own WithVerifier
	// via extra (later options win).
	mv := verifiermocks.NewMockOCISnapshotVerifier(ctrl)
	snapshot := verifiermocks.NewMockOCISnapshot(ctrl)
	mv.EXPECT().VerifyGit(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		AnyTimes().Return(signedResult(), nil)
	mv.EXPECT().VerifyOCI(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		AnyTimes().Return(signedResult(), nil)
	mv.EXPECT().RetrieveOCISnapshot(gomock.Any(), gomock.Any(), gomock.Any()).
		AnyTimes().Return(snapshot, nil)
	snapshot.EXPECT().VerifyKeyless(gomock.Any()).AnyTimes().Return(signedResult(), nil)
	snapshot.EXPECT().VerifyWithKey(gomock.Any()).AnyTimes().Return(signedResult(), nil)
	mv.EXPECT().VerifyBundleOffline(gomock.Any(), gomock.Any(), gomock.Any()).
		AnyTimes().Return(nil)
	mv.EXPECT().ResultFromBundle(gomock.Any(), gomock.Any()).
		AnyTimes().Return(signedResult(), nil)

	opts := append([]Option{WithPathResolver(pr), WithGitResolver(gr), WithVerifier(mv)}, extra...)
	svc := New(store, opts...)
	return svc, projectRoot
}

// gitSkillVersion builds SKILL.md content for a git-resolved test fixture
// with a distinct version ("2.0.0"), for tests simulating newer content
// published at the same source (e.g. an upgrade scenario). It never
// declares requires.
func gitSkillVersion(name string) []byte {
	fm := fmt.Sprintf("---\nname: %s\ndescription: test skill\nversion: 2.0.0\n---\n# %s\n", name, name)
	return []byte(fm)
}

// gitSkill builds SKILL.md content for a git-resolved test fixture,
// optionally declaring toolhive.requires dependencies.
func gitSkill(name string, requires ...string) []byte {
	fm := fmt.Sprintf("---\nname: %s\ndescription: test skill\n", name)
	if len(requires) > 0 {
		fm += "toolhive.requires:\n"
		for _, r := range requires {
			fm += "  - " + r + "\n"
		}
	}
	fm += "---\n# " + name + "\n"
	return []byte(fm)
}

// gitRef builds the git:// reference and matching *gitresolver.GitReference
// for a fake repo named after the skill it resolves to. ParseGitReference
// picks "http://" instead of "https://" only when TOOLHIVE_DEV=true (see
// gitresolver.isDevMode); this mirrors that so the fixture URL matches
// whatever ParseGitReference actually produces in the environment the test
// runs in, rather than hardcoding one scheme.
func gitRef(name string) (string, string) {
	scheme := "https"
	if strings.EqualFold(os.Getenv("TOOLHIVE_DEV"), "true") {
		scheme = "http"
	}
	return "git://github.com/test/" + name, scheme + "://github.com/test/" + name
}

// gitFixture is a single registered skill: its SKILL.md content and the
// parsed name/version installFromGit reads from SkillConfig (it trusts the
// resolver's parse rather than re-parsing Files itself).
type gitFixture struct {
	name    string
	content []byte
}

// fakeGitFixtures dispatches a MockResolver's Resolve calls by matching the
// reference URL against a fixed set of registered skills, each getting its
// own commit hash so digests differ. Like a real repository, it keeps every
// registered revision: resolving a reference pinned to a full commit hash
// returns that revision's content, while an unpinned reference returns the
// latest — so sync's pinned restores behave the way real git checkouts do.
type fakeGitFixtures struct {
	skills  map[string]gitFixture            // latest content, keyed by URL
	history map[string]map[string]gitFixture // URL -> commit hash -> content
}

// fixtureCommitHash derives the deterministic per-revision commit hash the
// fake resolver reports for a registered fixture.
func fixtureCommitHash(url string, content []byte) string {
	return fmt.Sprintf("%040x", len(content)+len(url))
}

func newGitResolverMock(t *testing.T) (*gitmocks.MockResolver, *fakeGitFixtures) {
	t.Helper()
	fx := &fakeGitFixtures{
		skills:  make(map[string]gitFixture),
		history: make(map[string]map[string]gitFixture),
	}
	gr := gitmocks.NewMockResolver(gomock.NewController(t))
	gr.EXPECT().Resolve(gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(_ context.Context, ref *gitresolver.GitReference) (*gitresolver.ResolveResult, error) {
			fixture, ok := fx.skills[ref.URL]
			if !ok {
				return nil, fmt.Errorf("no fixture registered for %q", ref.URL)
			}
			if pinned, isPinned := fx.history[ref.URL][ref.Ref]; isPinned {
				fixture = pinned
			}
			return &gitresolver.ResolveResult{
				SkillConfig: &skills.ParseResult{Name: fixture.name},
				Files:       []gitresolver.FileEntry{{Path: "SKILL.md", Content: fixture.content, Mode: 0644}},
				CommitHash:  fixtureCommitHash(ref.URL, fixture.content),
			}, nil
		})
	return gr, fx
}

func (f *fakeGitFixtures) register(name string, content []byte) {
	_, url := gitRef(name)
	fixture := gitFixture{name: name, content: content}
	f.skills[url] = fixture
	if f.history[url] == nil {
		f.history[url] = make(map[string]gitFixture)
	}
	f.history[url][fixtureCommitHash(url, content)] = fixture
}

func mustOpenRoot(t *testing.T, projectRoot string) lockfile.Root {
	t.Helper()
	root, err := lockfile.OpenRoot(projectRoot)
	require.NoError(t, err)
	return root
}

func readLockfile(t *testing.T, projectRoot string) *lockfile.Lockfile {
	t.Helper()
	lf, err := lockfile.Load(mustOpenRoot(t, projectRoot))
	require.NoError(t, err)
	return lf
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_RecordsExplicitEntry(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	fx.register("my-skill", gitSkill("my-skill"))
	svc, projectRoot := newLockTestService(t, gr)

	ref, _ := gitRef("my-skill")
	result, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)
	assert.True(t, result.Skill.Managed, "project-scope install must be marked lock-managed")

	lf := readLockfile(t, projectRoot)
	entry, ok := lf.Get("my-skill")
	require.True(t, ok, "expected a lock entry for my-skill")
	assert.Equal(t, ref, entry.Source, "source must be exactly what the caller requested")
	// For a direct git install, ResolvedReference is the same git:// URL: the
	// package preserves it verbatim as the artifact's provenance reference,
	// distinct from a registry-resolved install where Source (registry name)
	// and ResolvedReference (the concrete git:// URL it resolved to) differ.
	assert.Equal(t, ref, entry.ResolvedReference)
	assert.NotEmpty(t, entry.Digest)
	assert.NotEmpty(t, entry.ContentDigest, "contentDigest must be computed for a project-scope install")
	assert.True(t, entry.Explicit)
	assert.Empty(t, entry.RequiredBy)
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_MaterializesDependency(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	depRef, _ := gitRef("shared-dep")
	fx.register("parent-skill", gitSkill("parent-skill", depRef))
	fx.register("shared-dep", gitSkill("shared-dep"))
	svc, projectRoot := newLockTestService(t, gr)

	parentRef, _ := gitRef("parent-skill")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: parentRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)

	lf := readLockfile(t, projectRoot)
	parent, ok := lf.Get("parent-skill")
	require.True(t, ok)
	assert.True(t, parent.Explicit)

	dep, ok := lf.Get("shared-dep")
	require.True(t, ok, "dependency must be materialized and recorded")
	assert.False(t, dep.Explicit)
	assert.Equal(t, []string{"parent-skill"}, dep.RequiredBy)
	assert.NotEmpty(t, dep.ContentDigest)
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_SharedDependencyMergesRequiredBy(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	depRef, _ := gitRef("shared-dep")
	fx.register("parent-a", gitSkill("parent-a", depRef))
	fx.register("parent-b", gitSkill("parent-b", depRef))
	fx.register("shared-dep", gitSkill("shared-dep"))
	svc, projectRoot := newLockTestService(t, gr)

	refA, _ := gitRef("parent-a")
	refB, _ := gitRef("parent-b")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: refA, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)
	_, err = svc.Install(t.Context(), skills.InstallOptions{
		Name: refB, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)

	lf := readLockfile(t, projectRoot)
	dep, ok := lf.Get("shared-dep")
	require.True(t, ok)
	assert.ElementsMatch(t, []string{"parent-a", "parent-b"}, dep.RequiredBy,
		"a dependency shared by two parents must keep both, not overwrite on the second install")
}

// TestInstallProjectScope_DependencySourceChange covers a dependency whose
// name is already installed. New content from the repository it was
// installed from upgrades it; content from another repository is refused
// instead of replacing the installed skill, since dependency installs never
// carry force.
//
//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_DependencySourceChange(t *testing.T) {
	tests := []struct {
		name     string
		depOwner string // owner of the shared-dep repository the parent requires
		wantCode int
	}{
		{name: "new commit from the same repository upgrades the dependency", depOwner: "test"},
		{name: "commit from another repository conflicts", depOwner: "other", wantCode: http.StatusConflict},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gr, fx := newGitResolverMock(t)
			fx.register("shared-dep", gitSkill("shared-dep"))
			svc, projectRoot := newLockTestService(t, gr)

			installedRef, installedURL := gitRef("shared-dep")
			_, err := svc.Install(t.Context(), skills.InstallOptions{
				Name: installedRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
			})
			require.NoError(t, err)
			installed, ok := readLockfile(t, projectRoot).Get("shared-dep")
			require.True(t, ok)

			// Publish new shared-dep content at the repository the parent requires.
			depRef := strings.Replace(installedRef, "/test/", "/"+tt.depOwner+"/", 1)
			depURL := strings.Replace(installedURL, "/test/", "/"+tt.depOwner+"/", 1)
			fx.skills[depURL] = gitFixture{name: "shared-dep", content: gitSkillVersion("shared-dep")}
			fx.register("parent-skill", gitSkill("parent-skill", depRef))

			parentRef, _ := gitRef("parent-skill")
			_, err = svc.Install(t.Context(), skills.InstallOptions{
				Name: parentRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
			})

			dep, ok := readLockfile(t, projectRoot).Get("shared-dep")
			require.True(t, ok)
			onDisk, readErr := os.ReadFile(filepath.Join(projectRoot, ".claude", "skills", "shared-dep", "SKILL.md"))
			require.NoError(t, readErr)
			if tt.wantCode != 0 {
				require.Error(t, err)
				assert.Equal(t, tt.wantCode, httperr.Code(err))
				// Force on the parent does not reach the dependency, so the
				// message points at installing the dependency on its own.
				assert.Contains(t, err.Error(), `dependency "shared-dep" of "parent-skill"`)
				assert.Contains(t, err.Error(), "install \""+depRef+"\" on its own with force")
				assert.Equal(t, installed.Digest, dep.Digest, "the installed dependency must keep its pin")
				assert.Equal(t, installedRef, dep.ResolvedReference)
				assert.Equal(t, gitSkill("shared-dep"), onDisk, "the installed files must not be replaced")
				return
			}
			require.NoError(t, err)
			assert.NotEqual(t, installed.Digest, dep.Digest)
			assert.Contains(t, dep.RequiredBy, "parent-skill")
			assert.Equal(t, gitSkillVersion("shared-dep"), onDisk)
		})
	}
}

// TestInstallProjectScope_SharedDependencyFromAnotherSource covers two
// parents in one traversal that require the same skill name from different
// repositories: only the first is installed, so the second must conflict
// rather than be recorded as satisfied.
//
//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_SharedDependencyFromAnotherSource(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	depRef, depURL := gitRef("shared-dep")
	otherDepRef := strings.Replace(depRef, "/test/", "/other/", 1)
	fx.register("shared-dep", gitSkill("shared-dep"))
	fx.skills[strings.Replace(depURL, "/test/", "/other/", 1)] = gitFixture{name: "shared-dep", content: gitSkill("shared-dep")}
	fx.register("parent-a", gitSkill("parent-a", depRef))
	fx.register("parent-b", gitSkill("parent-b", otherDepRef))
	parentA, _ := gitRef("parent-a")
	parentB, _ := gitRef("parent-b")
	fx.register("root-skill", gitSkill("root-skill", parentA, parentB))
	svc, projectRoot := newLockTestService(t, gr)

	rootRef, _ := gitRef("root-skill")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: rootRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))
	assert.Contains(t, err.Error(), `dependency "shared-dep" of "parent-b" is already installed from "`+depRef+`"`)
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestMaterializeDependencies_RejectsTreeExceedingMaxDependencies(t *testing.T) {
	gr, _ := newGitResolverMock(t)
	svc, projectRoot := newLockTestService(t, gr)
	svcImpl := svc.(*service) //nolint:forcetypeassert // white-box test in the same package

	depRef, _ := gitRef("one-more-dep")
	sk := skills.InstalledSkill{
		Metadata:    skills.SkillMetadata{Name: "root-skill"},
		Scope:       skills.ScopeProject,
		ProjectRoot: projectRoot,
		Clients:     []string{"claude-code"},
	}
	skillDir := filepath.Join(projectRoot, ".claude", "skills", sk.Metadata.Name)
	require.NoError(t, os.MkdirAll(skillDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(skillDir, "SKILL.md"), gitSkill("root-skill", depRef), 0o644))

	// Pre-fill the budget to the cap, as if this were deep in an
	// already-large dependency tree; the next never-seen dependency must trip
	// the limit rather than silently keep expanding. Embedded copies an
	// earlier skill in the tree fetched count the same as sibling skills.
	fillers := map[string]func(*depState){
		"sibling skills": func(d *depState) {
			for i := range skills.MaxDependencies {
				d.completed[fmt.Sprintf("seen-%d", i)] = struct{}{}
			}
		},
		"embedded copies": func(d *depState) { d.embedded = skills.MaxDependencies },
		"mixed": func(d *depState) {
			for i := range skills.MaxDependencies / 2 {
				d.completed[fmt.Sprintf("seen-%d", i)] = struct{}{}
			}
			d.embedded = skills.MaxDependencies - skills.MaxDependencies/2
		},
	}
	for name, fill := range fillers {
		t.Run(name, func(t *testing.T) {
			deps := newDepState()
			fill(deps)
			err := svcImpl.materializeDependencies(t.Context(), skills.InstallOptions{}, sk, deps, nil)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "exceeds maximum")
		})
	}
}

func TestDepState_CountEmbeddedSharesTheBudget(t *testing.T) {
	t.Parallel()

	deps := newDepState()
	for i := range skills.MaxDependencies - 2 {
		deps.completed[fmt.Sprintf("seen-%d", i)] = struct{}{}
	}
	require.NoError(t, deps.countEmbedded("root-skill", 2), "filling the budget exactly is allowed")
	err := deps.countEmbedded("root-skill", 1)
	require.Error(t, err)
	assert.Equal(t, http.StatusUnprocessableEntity, httperr.Code(err))

	var none *depState
	assert.NoError(t, none.countEmbedded("root-skill", skills.MaxDependencies+1),
		"a call outside a dependency traversal has no budget")
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_DependencyCycleRejected(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	refA, _ := gitRef("skill-a")
	refB, _ := gitRef("skill-b")
	fx.register("skill-a", gitSkill("skill-a", refB))
	fx.register("skill-b", gitSkill("skill-b", refA)) // cycle: a -> b -> a
	svc, projectRoot := newLockTestService(t, gr)

	done := make(chan error, 1)
	go func() {
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name: refA, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
		})
		done <- err
	}()
	select {
	case err := <-done:
		require.Error(t, err, "canonical dependency cycles must be rejected, not soft-skipped")
		assert.Contains(t, err.Error(), "dependency cycle")
	case <-time.After(10 * time.Second):
		t.Fatal("timeout: dependency cycle did not terminate")
	}
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_LockWriteFailureRollsBackInstall(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	fx.register("my-skill", gitSkill("my-skill"))
	svc, projectRoot := newLockTestService(t, gr)

	// Replace the lock file location with a directory so writes to it fail.
	require.NoError(t, os.MkdirAll(filepath.Join(projectRoot, lockfile.FileName), 0o755))

	ref, _ := gitRef("my-skill")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.Error(t, err, "install must fail when the lock file cannot be written")
	assert.Equal(t, http.StatusInternalServerError, httperr.Code(err),
		"a code-less lock-write failure still defaults to 500")

	_, err = svc.Info(t.Context(), skills.InfoOptions{Name: "my-skill", Scope: skills.ScopeProject, ProjectRoot: projectRoot})
	require.Error(t, err, "the DB record must be rolled back so a retry starts fresh")

	assert.NoDirExists(t, filepath.Join(projectRoot, ".claude", "skills", "my-skill"),
		"a fresh install rolled back by a lock-write failure must not leave its tree on disk")
}

// perClientPathResolver returns a PathResolver whose skill dirs differ per
// client, so add-client installs write a genuinely new directory.
func perClientPathResolver(t *testing.T) *skillsmocks.MockPathResolver {
	t.Helper()
	ctrl := gomock.NewController(t)
	pr := skillsmocks.NewMockPathResolver(ctrl)
	pr.EXPECT().GetSkillPath(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(client, skillName string, _ skills.Scope, projectRoot string) (string, error) {
			return filepath.Join(projectRoot, "."+client, "skills", skillName), nil
		})
	pr.EXPECT().ListSkillSupportingClients().AnyTimes().Return([]string{"claude-code", "cursor"})
	return pr
}

// A lock-write failure on a same-digest add-client install must remove the
// newly written client tree and leave the original install untouched.
//
//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_LockWriteFailureRemovesAddedClientTree(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	fx.register("my-skill", gitSkill("my-skill"))
	svc, projectRoot := newLockTestService(t, gr, WithPathResolver(perClientPathResolver(t)))

	ref, _ := gitRef("my-skill")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)
	claudeTree := filepath.Join(projectRoot, ".claude-code", "skills", "my-skill")
	require.DirExists(t, claudeTree)

	// Break lock writes for the add-client attempt.
	lockPath := filepath.Join(projectRoot, lockfile.FileName)
	require.NoError(t, os.Remove(lockPath))
	require.NoError(t, os.MkdirAll(lockPath, 0o755))

	_, err = svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"cursor"},
	})
	require.Error(t, err, "the add-client install must fail when the lock cannot be written")

	assert.NoDirExists(t, filepath.Join(projectRoot, ".cursor", "skills", "my-skill"),
		"the freshly written cursor tree must be removed on rollback")
	assert.DirExists(t, claudeTree, "the original claude-code tree must survive")

	info, err := svc.Info(t.Context(), skills.InfoOptions{
		Name: "my-skill", Scope: skills.ScopeProject, ProjectRoot: projectRoot,
	})
	require.NoError(t, err, "the pre-existing DB record must be restored, not deleted")
	assert.Equal(t, []string{"claude-code"}, info.InstalledSkill.Clients,
		"the restored record must not list the rolled-back client")
}

// hookSkillStore lets tests inject storage failures into specific operations.
type hookSkillStore struct {
	storage.SkillStore
	deleteErr          error
	updateErr          error
	afterUpdate        func()
	afterUpdateContext func(context.Context)
	afterCreate        func()
}

func (s *hookSkillStore) Delete(ctx context.Context, name string, scope skills.Scope, projectRoot string) error {
	if s.deleteErr != nil {
		return s.deleteErr
	}
	return s.SkillStore.Delete(ctx, name, scope, projectRoot)
}

func (s *hookSkillStore) Update(ctx context.Context, sk skills.InstalledSkill) error {
	if s.updateErr != nil {
		return s.updateErr
	}
	if err := s.SkillStore.Update(ctx, sk); err != nil {
		return err
	}
	if s.afterUpdate != nil {
		s.afterUpdate()
	}
	if s.afterUpdateContext != nil {
		s.afterUpdateContext(ctx)
	}
	return nil
}

func (s *hookSkillStore) Create(ctx context.Context, sk skills.InstalledSkill) error {
	if err := s.SkillStore.Create(ctx, sk); err != nil {
		return err
	}
	if s.afterCreate != nil {
		s.afterCreate()
	}
	return nil
}

// A rollback whose own storage compensation fails must surface that failure
// joined with the original error, not report only the trigger.
//
//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_RollbackStorageFailureIsJoined(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	fx.register("my-skill", gitSkill("my-skill"))

	// Group registration fails after extraction+DB create, triggering the
	// rollback whose DB delete then also fails.
	ctrl := gomock.NewController(t)
	gm := groupmocks.NewMockManager(ctrl)
	gm.EXPECT().Get(gomock.Any(), gomock.Any()).Return(nil, errors.New("group backend down")).AnyTimes()

	svc, projectRoot := newLockTestService(t, gr, WithGroupManager(gm))
	inner := svc.(*service) //nolint:forcetypeassert
	inner.store = &hookSkillStore{
		SkillStore: inner.store,
		deleteErr:  errors.New("db delete unavailable"),
	}

	ref, _ := gitRef("my-skill")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "registering skill in group",
		"the original group registration failure must be reported")
	assert.Contains(t, err.Error(), "db delete unavailable",
		"the failed rollback deletion must be joined into the returned error")
}

// A failed force reinstall over a lock-managed skill must restore the prior
// lock entry rather than delete it.
//
//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_GroupFailureRestoresPriorLockEntry(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	fx.register("my-skill", gitSkill("my-skill"))

	// The group manager succeeds for the first install and fails afterwards.
	ctrl := gomock.NewController(t)
	gm := groupmocks.NewMockManager(ctrl)
	calls := 0
	gm.EXPECT().Get(gomock.Any(), gomock.Any()).AnyTimes().DoAndReturn(
		func(_ context.Context, name string) (*groups.Group, error) {
			calls++
			if calls > 1 {
				return nil, errors.New("group backend down")
			}
			return &groups.Group{Name: name}, nil
		},
	)
	gm.EXPECT().Update(gomock.Any(), gomock.Any()).AnyTimes().Return(nil)

	svc, projectRoot := newLockTestService(t, gr, WithGroupManager(gm))

	ref, _ := gitRef("my-skill")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)
	prevEntry, ok := readLockfile(t, projectRoot).Get("my-skill")
	require.True(t, ok)

	_, err = svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot,
		Clients: []string{"claude-code"}, Force: true,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "registering skill in group")

	after, ok := readLockfile(t, projectRoot).Get("my-skill")
	require.True(t, ok, "the prior lock entry must be restored, not deleted")
	assert.Equal(t, prevEntry.Digest, after.Digest)

	info, err := svc.Info(t.Context(), skills.InfoOptions{
		Name: "my-skill", Scope: skills.ScopeProject, ProjectRoot: projectRoot,
	})
	require.NoError(t, err, "the pre-existing DB record must be restored")
	require.NotNil(t, info.InstalledSkill)
}

// A rollback that fails to restore the pre-existing DB record must join
// that failure with the trigger error.
//
//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_RollbackUpdateFailureIsJoined(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	fx.register("my-skill", gitSkill("my-skill"))

	ctrl := gomock.NewController(t)
	gm := groupmocks.NewMockManager(ctrl)
	calls := 0
	gm.EXPECT().Get(gomock.Any(), gomock.Any()).AnyTimes().DoAndReturn(
		func(_ context.Context, name string) (*groups.Group, error) {
			calls++
			if calls > 1 {
				return nil, errors.New("group backend down")
			}
			return &groups.Group{Name: name}, nil
		},
	)
	gm.EXPECT().Update(gomock.Any(), gomock.Any()).AnyTimes().Return(nil)

	svc, projectRoot := newLockTestService(t, gr, WithGroupManager(gm))
	inner := svc.(*service) //nolint:forcetypeassert

	ref, _ := gitRef("my-skill")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)

	// Restoring the pre-existing DB record during rollback now fails.
	inner.store = &hookSkillStore{
		SkillStore: inner.store,
		updateErr:  errors.New("db update unavailable"),
	}

	_, err = svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot,
		Clients: []string{"claude-code"}, Force: true,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "registering skill in group")
	assert.Contains(t, err.Error(), "db update unavailable",
		"the failed pre-existing record restore must be joined into the returned error")
}

// A lock file that becomes unreadable between extraction and bookkeeping
// must fail closed: the fresh install is rolled back and the load error is
// joined with the compensation result.
//
//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_LockSnapshotFailureRollsBackFreshInstall(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	fx.register("my-skill", gitSkill("my-skill"))
	svc, projectRoot := newLockTestService(t, gr)
	inner := svc.(*service) //nolint:forcetypeassert

	// Corrupt the lock file only after the DB row exists, so the prior-entry
	// snapshot inside installAndRegister is what fails.
	inner.store = &hookSkillStore{
		SkillStore: inner.store,
		afterCreate: func() {
			lockPath := filepath.Join(projectRoot, lockfile.FileName)
			_ = os.Remove(lockPath)
			_ = os.MkdirAll(lockPath, 0o755)
		},
	}

	ref, _ := gitRef("my-skill")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "loading lock file")

	_, err = svc.Info(t.Context(), skills.InfoOptions{
		Name: "my-skill", Scope: skills.ScopeProject, ProjectRoot: projectRoot,
	})
	require.Error(t, err, "the DB record must be rolled back when the lock snapshot fails")
	assert.NoDirExists(t, filepath.Join(projectRoot, ".claude", "skills", "my-skill"),
		"the freshly extracted tree must be removed")
}

// TestInstallProjectScope_DependencyFailureRollsBackParentLockEntry covers a
// failure that happens after the parent's own lock entry was already
// written: recordLockEntry succeeds for the parent, then
// materializeDependencies fails on an unresolvable toolhive.requires
// dependency. The parent's lock entry (and DB record) must be rolled back
// too, not just the DB record — otherwise toolhive.lock.yaml claims the
// parent is pinned while Info() reports it doesn't exist.
//
//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_DependencyFailureRollsBackParentLockEntry(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	missingDepRef, _ := gitRef("missing-dep") // never registered — Resolve fails for it
	fx.register("parent-skill", gitSkill("parent-skill", missingDepRef))
	svc, projectRoot := newLockTestService(t, gr)

	ref, _ := gitRef("parent-skill")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.Error(t, err, "install must fail when a declared dependency cannot be resolved")

	lf := readLockfile(t, projectRoot)
	_, ok := lf.Get("parent-skill")
	assert.False(t, ok, "parent's lock entry must be rolled back when a dependency fails to materialize")

	_, err = svc.Info(t.Context(), skills.InfoOptions{Name: "parent-skill", Scope: skills.ScopeProject, ProjectRoot: projectRoot})
	require.Error(t, err, "the DB record must be rolled back so a retry starts fresh")

	// Retrying (with Force, since the first attempt's extracted files are
	// left on disk per this rollback's documented contract) must succeed
	// once the dependency is fixed, not hit a stale, permanently-broken state.
	fx.register("missing-dep", gitSkill("missing-dep"))
	_, err = svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"}, Force: true,
	})
	require.NoError(t, err, "retry after fixing the dependency must succeed")
}

// TestInstallProjectScope_SiblingDependencyRolledBackWithParent covers the
// partial-success case: the first declared dependency installs cleanly, then
// a later sibling fails. Rolling back only the parent would leak the
// succeeded sibling as an orphan — installed, managed, and pinned with a
// RequiredBy pointing at a parent that no longer exists.
//
//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_SiblingDependencyRolledBackWithParent(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	okDepRef, _ := gitRef("ok-dep")
	missingDepRef, _ := gitRef("missing-dep") // never registered — Resolve fails
	fx.register("ok-dep", gitSkill("ok-dep"))
	fx.register("parent-skill", gitSkill("parent-skill", okDepRef, missingDepRef))
	svc, projectRoot := newLockTestService(t, gr)

	ref, _ := gitRef("parent-skill")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.Error(t, err, "install must fail when a later dependency cannot be resolved")

	lf := readLockfile(t, projectRoot)
	_, ok := lf.Get("parent-skill")
	assert.False(t, ok, "parent's lock entry must be rolled back")
	_, ok = lf.Get("ok-dep")
	assert.False(t, ok, "the succeeded sibling's lock entry must be rolled back too, not leaked as an orphan")

	_, err = svc.Info(t.Context(), skills.InfoOptions{Name: "ok-dep", Scope: skills.ScopeProject, ProjectRoot: projectRoot})
	require.Error(t, err, "the succeeded sibling's DB record must be rolled back too")
}

// TestInstallProjectScope_RollbackRestoresPreExistingState covers the
// destructive-rollback hazard: a --force reinstall of an already-installed,
// lock-managed skill that fails partway (here: on a newly-declared
// dependency) must restore the previously-valid DB record and lock entry —
// including RequiredBy links other parents merged onto it — not delete them.
//
//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_RollbackRestoresPreExistingState(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	sharedRef, _ := gitRef("shared-skill")
	fx.register("shared-skill", gitSkill("shared-skill"))
	fx.register("other-parent", gitSkill("other-parent", sharedRef))
	svc, projectRoot := newLockTestService(t, gr)

	// shared-skill is installed both explicitly and as other-parent's
	// dependency, so its entry carries Explicit=true and RequiredBy.
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: sharedRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)
	otherRef, _ := gitRef("other-parent")
	_, err = svc.Install(t.Context(), skills.InstallOptions{
		Name: otherRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)

	before, ok := readLockfile(t, projectRoot).Get("shared-skill")
	require.True(t, ok)
	require.Equal(t, []string{"other-parent"}, before.RequiredBy)

	// Republish shared-skill with a new, unresolvable dependency and force-
	// reinstall it: the install fails after the DB record and lock entry
	// were already rewritten.
	missingDepRef, _ := gitRef("missing-dep")
	fx.register("shared-skill", gitSkill("shared-skill", missingDepRef))
	_, err = svc.Install(t.Context(), skills.InstallOptions{
		Name: sharedRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"}, Force: true,
	})
	require.Error(t, err, "reinstall must fail on the unresolvable dependency")

	after, ok := readLockfile(t, projectRoot).Get("shared-skill")
	require.True(t, ok, "a transient failure must not destroy the pre-existing lock entry")
	assert.Equal(t, before.Digest, after.Digest, "the previous pin must be restored")
	assert.Equal(t, before.RequiredBy, after.RequiredBy, "RequiredBy links from other parents must survive")
	assert.True(t, after.Explicit)

	info, err := svc.Info(t.Context(), skills.InfoOptions{Name: "shared-skill", Scope: skills.ScopeProject, ProjectRoot: projectRoot})
	require.NoError(t, err, "the pre-existing DB record must survive")
	assert.Equal(t, before.Digest, info.InstalledSkill.Digest, "the DB record must be restored to its previous state")
}

// TestInstallProjectScope_DependencyJoinsParentGroup asserts a transitively
// materialized dependency is registered in the same group the parent was
// installed into, rather than silently falling back to the default group.
//
//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_DependencyJoinsParentGroup(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	depRef, _ := gitRef("grouped-dep")
	fx.register("grouped-dep", gitSkill("grouped-dep"))
	fx.register("grouped-parent", gitSkill("grouped-parent", depRef))
	svc, projectRoot := newLockTestService(t, gr)

	// Track which group each skill lands in via a stub manager.
	skillGroups := make(map[string]string)
	gm := groupmocks.NewMockManager(gomock.NewController(t))
	gm.EXPECT().Get(gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(_ context.Context, name string) (*groups.Group, error) {
			return &groups.Group{Name: name}, nil
		})
	gm.EXPECT().Update(gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(_ context.Context, g *groups.Group) error {
			for _, sk := range g.Skills {
				skillGroups[sk] = g.Name
			}
			return nil
		})
	svcImpl := svc.(*service) //nolint:forcetypeassert // white-box test in the same package
	svcImpl.groupManager = gm

	ref, _ := gitRef("grouped-parent")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot,
		Clients: []string{"claude-code"}, Group: "custom-group",
	})
	require.NoError(t, err)

	assert.Equal(t, "custom-group", skillGroups["grouped-parent"])
	assert.Equal(t, "custom-group", skillGroups["grouped-dep"],
		"a materialized dependency must join the parent's group, not the default one")
}

// TestUninstall_LockWriteFailureAbortsBeforeDestruction guards the uninstall
// ordering: the lock entry is removed first, and if that fails the
// uninstall aborts with everything intact. The reverse order left a stale
// lock entry for a gone skill, which the next sync silently reinstalled.
//
//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUninstall_LockWriteFailureAbortsBeforeDestruction(t *testing.T) {
	osperm.SkipIfRoot(t)
	gr, fx := newGitResolverMock(t)
	fx.register("my-skill", gitSkill("my-skill"))
	svc, projectRoot := newLockTestService(t, gr)

	ref, _ := gitRef("my-skill")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)

	// Make the lock file unwritable: read-only project root blocks the
	// temp-file write inside lockfile.Update.
	require.NoError(t, os.Chmod(projectRoot, 0o555))
	t.Cleanup(func() { _ = os.Chmod(projectRoot, 0o755) })

	err = svc.Uninstall(t.Context(), skills.UninstallOptions{
		Name: "my-skill", Scope: skills.ScopeProject, ProjectRoot: projectRoot,
	})
	require.Error(t, err, "uninstall must fail when the lock entry cannot be removed")

	require.NoError(t, os.Chmod(projectRoot, 0o755))
	info, err := svc.Info(t.Context(), skills.InfoOptions{Name: "my-skill", Scope: skills.ScopeProject, ProjectRoot: projectRoot})
	require.NoError(t, err, "the skill must remain fully installed — nothing may be destroyed before the lock update")
	assert.NotNil(t, info.InstalledSkill)
	_, ok := readLockfile(t, projectRoot).Get("my-skill")
	assert.True(t, ok, "the lock entry must be untouched")

	skillMD := filepath.Join(projectRoot, ".claude", "skills", "my-skill", "SKILL.md")
	_, statErr := os.Stat(skillMD)
	require.NoError(t, statErr, "on-disk files must be untouched")
}

// TestInstallProjectScope_DependencyFailureCodePreserved: a dependency's
// specific failure code must reach the API boundary as itself. Dependency
// materialization runs inside recordLockState, whose failures used to be
// blanket-wrapped as 500 — masking a git resolver's 502 (and turning the
// typed sync failure reason into "unknown" instead of
// "registry-unreachable").
//
//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_DependencyFailureCodePreserved(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	missingDepRef, _ := gitRef("missing-dep") // never registered — Resolve fails with 502
	fx.register("parent-skill", gitSkill("parent-skill", missingDepRef))
	svc, projectRoot := newLockTestService(t, gr)

	ref, _ := gitRef("parent-skill")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.Error(t, err)
	assert.Equal(t, http.StatusBadGateway, httperr.Code(err),
		"the dependency's 502 must not be masked to 500 by the lock-state wrap")
}

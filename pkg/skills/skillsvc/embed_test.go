// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skillsvc

import (
	"context"
	"crypto/sha1" //nolint:gosec // fixture commit hashes only need the 40-hex shape of a git SHA-1
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	godigest "github.com/opencontainers/go-digest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive-core/httperr"
	ociskills "github.com/stacklok/toolhive-core/oci/skills"
	ocimocks "github.com/stacklok/toolhive-core/oci/skills/mocks"
	"github.com/stacklok/toolhive/pkg/oci"
	"github.com/stacklok/toolhive/pkg/skills"
	"github.com/stacklok/toolhive/pkg/skills/gitresolver"
	gitmocks "github.com/stacklok/toolhive/pkg/skills/gitresolver/mocks"
	"github.com/stacklok/toolhive/pkg/skills/lockfile"
	"github.com/stacklok/toolhive/pkg/skills/verifier"
	verifiermocks "github.com/stacklok/toolhive/pkg/skills/verifier/mocks"
)

// embedFixtures is a fake git host whose Resolve parses each fixture's
// SKILL.md, as the real resolver does, so toolhive.requires-mode reaches the
// installer. It keeps every registered revision: a reference pinned to a
// commit returns that revision, an unpinned one the latest.
type embedFixtures struct {
	latest  map[string][]gitresolver.FileEntry
	history map[string]map[string][]gitresolver.FileEntry
}

func newEmbedGitResolver(t *testing.T) (*gitmocks.MockResolver, *embedFixtures) {
	t.Helper()
	fx := &embedFixtures{
		latest:  make(map[string][]gitresolver.FileEntry),
		history: make(map[string]map[string][]gitresolver.FileEntry),
	}
	gr := gitmocks.NewMockResolver(gomock.NewController(t))
	gr.EXPECT().Resolve(gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(_ context.Context, ref *gitresolver.GitReference) (*gitresolver.ResolveResult, error) {
			files, ok := fx.latest[ref.URL]
			if !ok {
				return nil, fmt.Errorf("no fixture registered for %q", ref.URL)
			}
			if pinned, isPinned := fx.history[ref.URL][ref.Ref]; isPinned {
				files = pinned
			}
			var parsed *skills.ParseResult
			for _, f := range files {
				if f.Path == "SKILL.md" {
					p, err := skills.ParseSkillMD(f.Content)
					if err != nil {
						return nil, err
					}
					parsed = p
				}
			}
			return &gitresolver.ResolveResult{
				SkillConfig:   parsed,
				Files:         files,
				CommitHash:    commitOf(files),
				CommitPayload: []byte(parsed.Name),
			}, nil
		})
	return gr, fx
}

func commitOf(files []gitresolver.FileEntry) string {
	h := sha1.New() //nolint:gosec // see import
	for _, f := range files {
		_, _ = h.Write([]byte(f.Path))
		_, _ = h.Write(f.Content)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (f *embedFixtures) register(name string, files ...gitresolver.FileEntry) {
	_, url := gitRef(name)
	f.registerAt(url, files...)
}

// registerAt serves files at an arbitrary repository URL, for a skill whose
// name differs from the repository it lives in.
func (f *embedFixtures) registerAt(url string, files ...gitresolver.FileEntry) {
	f.latest[url] = files
	if f.history[url] == nil {
		f.history[url] = make(map[string][]gitresolver.FileEntry)
	}
	f.history[url][commitOf(files)] = files
}

func skillFile(content []byte) gitresolver.FileEntry {
	return gitresolver.FileEntry{Path: "SKILL.md", Content: content, Mode: 0o644}
}

// embeddingSkill builds the SKILL.md of team-overrides, which embeds its
// toolhive.requires.
func embeddingSkill(requires ...string) []byte {
	return embeddingSkillRelease("1.0.0", requires...)
}

// embeddingSkillRelease is embeddingSkill at a given version, for tests that
// publish a new release of the requiring skill.
func embeddingSkillRelease(version string, requires ...string) []byte {
	fm := "---\nname: team-overrides\ndescription: test skill\nversion: " + version +
		"\ntoolhive.requires-mode: embedded\n"
	fm += "toolhive.requires:\n"
	for _, r := range requires {
		fm += "  - " + r + "\n"
	}
	return []byte(fm + "---\n# team-overrides\n")
}

func skillDir(projectRoot, name string) string {
	return filepath.Join(projectRoot, ".claude", "skills", name)
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_EmbedsDependency(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")),
		gitresolver.FileEntry{Path: "scripts/run.sh", Content: []byte("echo base\n"), Mode: 0o755})
	svc, projectRoot := newLockTestService(t, gr)

	parentRef, _ := gitRef("team-overrides")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: parentRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)

	parentDir := skillDir(projectRoot, "team-overrides")
	assert.FileExists(t, filepath.Join(parentDir, "base-skill", skills.EmbeddedSkillMDFileName))
	assert.FileExists(t, filepath.Join(parentDir, "base-skill", "scripts", "run.sh"))
	assert.NoFileExists(t, filepath.Join(parentDir, "base-skill", "SKILL.md"),
		"an embedded SKILL.md must be renamed so no client discovers it as a skill")
	assert.NoDirExists(t, skillDir(projectRoot, "base-skill"), "an embedded dependency is not a sibling skill")

	lf := readLockfile(t, projectRoot)
	assert.Equal(t, lockfile.EmbeddedVersion, lf.Version, "a lock file with embedded dependencies is written at version 2")
	_, siblingEntry := lf.Get("base-skill")
	assert.False(t, siblingEntry, "an embedded dependency has no lock entry of its own")
	entry, ok := lf.Get("team-overrides")
	require.True(t, ok)
	require.Len(t, entry.Embedded, 1)
	emb := entry.Embedded[0]
	assert.Equal(t, "base-skill", emb.Name)
	assert.Equal(t, "base-skill", emb.Path)
	assert.Equal(t, depRef, emb.Source)
	assert.Equal(t, depRef, emb.ResolvedReference)
	assert.NotEmpty(t, emb.Digest)
	require.NotNil(t, emb.Provenance, "the dependency is verified against its own signer")
	assert.Equal(t, testSignerIdentity, emb.Provenance.SignerIdentity)

	wantEmbedded, err := lockfile.ContentDigestFromDir(filepath.Join(parentDir, "base-skill"))
	require.NoError(t, err)
	assert.Equal(t, wantEmbedded, emb.ContentDigest)
	wantWhole, err := lockfile.ContentDigestFromDir(parentDir)
	require.NoError(t, err)
	assert.Equal(t, wantWhole, entry.ContentDigest, "the entry digest covers the embedded copy too")
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallUserScope_EmbedsDependency(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	svc, projectRoot := newLockTestService(t, gr)

	parentRef, _ := gitRef("team-overrides")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: parentRef, Scope: skills.ScopeUser, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)

	assert.FileExists(t, filepath.Join(skillDir(projectRoot, "team-overrides"), "base-skill",
		skills.EmbeddedSkillMDFileName))
	assert.NoDirExists(t, skillDir(projectRoot, "base-skill"))
	assert.NoFileExists(t, filepath.Join(projectRoot, lockfile.FileName), "user scope writes no lock file")
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_EmbeddedNameCollisionRefused(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)),
		gitresolver.FileEntry{Path: "base-skill/notes.md", Content: []byte("own file\n"), Mode: 0o644})
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	svc, projectRoot := newLockTestService(t, gr)

	parentRef, _ := gitRef("team-overrides")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: parentRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))

	_, recorded := readLockfile(t, projectRoot).Get("team-overrides")
	assert.False(t, recorded, "a failed embed rolls the install back")
	assert.NoDirExists(t, skillDir(projectRoot, "team-overrides"))
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_EmbeddedDependencyWithRequiresRefused(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	deeperRef, _ := gitRef("deeper-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill", deeperRef)))
	svc, projectRoot := newLockTestService(t, gr)

	parentRef, _ := gitRef("team-overrides")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: parentRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.Error(t, err)
	assert.Equal(t, http.StatusUnprocessableEntity, httperr.Code(err))
	assert.Contains(t, err.Error(), "cannot have its own")
	assert.NoDirExists(t, skillDir(projectRoot, "team-overrides"),
		"a refused dependency is never written, so no stray SKILL.md is left behind")
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUninstall_RemovesEmbeddedWithSkill(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	svc, projectRoot := newLockTestService(t, gr)

	parentRef, _ := gitRef("team-overrides")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: parentRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)

	require.NoError(t, svc.Uninstall(t.Context(), skills.UninstallOptions{
		Name: "team-overrides", Scope: skills.ScopeProject, ProjectRoot: projectRoot,
	}))
	assert.NoDirExists(t, skillDir(projectRoot, "team-overrides"))
	lf := readLockfile(t, projectRoot)
	assert.Empty(t, lf.Skills)
	assert.Equal(t, lockfile.CurrentVersion, lf.Version, "with nothing embedded the file goes back to version 1")
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestSync_RestoresEmbeddedAtPinnedDigest(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	pinnedContent := gitSkill("base-skill")
	fx.register("base-skill", skillFile(pinnedContent))
	svc, projectRoot := newLockTestService(t, gr)

	parentRef, _ := gitRef("team-overrides")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: parentRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)
	before, ok := readLockfile(t, projectRoot).Get("team-overrides")
	require.True(t, ok)

	// Upstream moves on, and the embedded copy is deleted on disk.
	fx.register("base-skill", skillFile(gitSkillVersion("base-skill")))
	embeddedDir := filepath.Join(skillDir(projectRoot, "team-overrides"), "base-skill")
	require.NoError(t, os.RemoveAll(embeddedDir))

	syncer := svc.(*service) //nolint:forcetypeassert
	result, err := syncer.Sync(t.Context(), skills.SyncOptions{ProjectRoot: projectRoot, Clients: []string{"claude-code"}})
	require.NoError(t, err)
	assert.Contains(t, result.Drifted, "team-overrides")
	assert.Empty(t, result.Failed)

	restored, err := os.ReadFile(filepath.Join(embeddedDir, skills.EmbeddedSkillMDFileName))
	require.NoError(t, err)
	assert.Equal(t, pinnedContent, restored, "sync restores the pinned revision, not the latest")

	after, ok := readLockfile(t, projectRoot).Get("team-overrides")
	require.True(t, ok)
	assert.Equal(t, before.Embedded, after.Embedded)
	assert.Equal(t, before.ContentDigest, after.ContentDigest)
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_SiblingModeKeepsSeparateSkills(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	sibling := []byte(fmt.Sprintf(
		"---\nname: team-overrides\ndescription: test skill\ntoolhive.requires-mode: sibling\n"+
			"toolhive.requires:\n  - %s\n---\n# team-overrides\n", depRef))
	fx.register("team-overrides", skillFile(sibling))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	svc, projectRoot := newLockTestService(t, gr)

	parentRef, _ := gitRef("team-overrides")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: parentRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)

	assert.DirExists(t, skillDir(projectRoot, "base-skill"))
	lf := readLockfile(t, projectRoot)
	dep, ok := lf.Get("base-skill")
	require.True(t, ok)
	assert.Equal(t, []string{"team-overrides"}, dep.RequiredBy)
	parent, ok := lf.Get("team-overrides")
	require.True(t, ok)
	assert.Empty(t, parent.Embedded)
	assert.Equal(t, lockfile.CurrentVersion, lf.Version, "sibling dependencies keep the version 1 schema")
}

// recordingVerifier signs everything as the fixed test identity and records
// the expectation each git verification ran with, keyed by skill name (the
// fixture resolver puts the name in the commit payload). Once failPinned is
// set, a pinned verification of that skill fails — standing in for a
// dependency republished by a different signer.
type recordingVerifier struct {
	expectations map[string][]*verifier.ProvenanceExpectation
	failPinned   string
	unsigned     string
}

func (r *recordingVerifier) mock(t *testing.T) *verifiermocks.MockOCISnapshotVerifier {
	t.Helper()
	r.expectations = make(map[string][]*verifier.ProvenanceExpectation)
	ctrl := gomock.NewController(t)
	mv := verifiermocks.NewMockOCISnapshotVerifier(ctrl)
	mv.EXPECT().VerifyGit(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(_ context.Context, payload, _ []byte, expected *verifier.ProvenanceExpectation) (*verifier.Result, error) {
			name := string(payload)
			r.expectations[name] = append(r.expectations[name], expected)
			if name == r.failPinned && expected != nil {
				return nil, errors.New("certificate identity does not match the pinned signer")
			}
			if name == r.unsigned {
				return nil, fmt.Errorf("%w: commit is not signed", verifier.ErrUnsigned)
			}
			return signedResult(), nil
		})
	mv.EXPECT().VerifyOCI(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(_ context.Context, ref, _ string, expected *verifier.ProvenanceExpectation) (*verifier.Result, error) {
			name := ref[strings.LastIndex(ref, "/")+1:]
			name = strings.SplitN(strings.SplitN(name, "@", 2)[0], ":", 2)[0]
			r.expectations[name] = append(r.expectations[name], expected)
			if name == r.failPinned && expected != nil {
				return nil, errors.New("certificate identity does not match the pinned signer")
			}
			return signedResult(), nil
		})
	mv.EXPECT().RetrieveOCISnapshot(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().Return(nil, errors.New("not used"))
	mv.EXPECT().VerifyBundleOffline(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().Return(nil)
	mv.EXPECT().ResultFromBundle(gomock.Any(), gomock.Any()).AnyTimes().Return(signedResult(), nil)
	return mv
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_EmbeddedSignerIsPinned(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	rv := &recordingVerifier{}
	svc, projectRoot := newLockTestService(t, gr, WithVerifier(rv.mock(t)))

	parentRef, _ := gitRef("team-overrides")
	install := func() error {
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name: parentRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
		})
		return err
	}
	require.NoError(t, install())
	require.Len(t, rv.expectations["base-skill"], 1, "the embedded dependency is verified on its own")
	assert.Nil(t, rv.expectations["base-skill"][0], "the first fetch of a dependency is trust on first use")
	before, ok := readLockfile(t, projectRoot).Get("team-overrides")
	require.True(t, ok)

	// A new release of the requiring skill still requires the dependency,
	// which now verifies only without its pinned signer.
	fx.register("team-overrides", skillFile(embeddingSkillRelease("2.0.0", depRef)))
	rv.failPinned = "base-skill"
	err := install()
	require.Error(t, err)
	assert.Equal(t, http.StatusForbidden, httperr.Code(err))
	assert.Contains(t, err.Error(), "base-skill")
	require.Len(t, rv.expectations["base-skill"], 2)
	assert.NotNil(t, rv.expectations["base-skill"][1],
		"a reinstall checks the dependency against the signer its embedded entry recorded")

	after, ok := readLockfile(t, projectRoot).Get("team-overrides")
	require.True(t, ok)
	assert.Equal(t, before, after, "a refused dependency leaves the lock entry as it was")
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_AllowUnsignedDoesNotExtendToEmbedded(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	rv := &recordingVerifier{unsigned: "base-skill"}
	svc, projectRoot := newLockTestService(t, gr, WithVerifier(rv.mock(t)))

	parentRef, _ := gitRef("team-overrides")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: parentRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot,
		Clients: []string{"claude-code"}, AllowUnsigned: true,
	})
	require.Error(t, err, "the requiring skill's --allow-unsigned must not accept an unsigned dependency")
	assert.Equal(t, http.StatusForbidden, httperr.Code(err))
	_, recorded := readLockfile(t, projectRoot).Get("team-overrides")
	assert.False(t, recorded)
	assert.NoDirExists(t, skillDir(projectRoot, "team-overrides"))
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_AllowSignerChangeDoesNotExtendToEmbedded(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	rv := &recordingVerifier{}
	svc, projectRoot := newLockTestService(t, gr, WithVerifier(rv.mock(t)))

	parentRef, _ := gitRef("team-overrides")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: parentRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)

	fx.register("team-overrides", skillFile(embeddingSkillRelease("2.0.0", depRef)))
	rv.failPinned = "base-skill"
	_, err = svc.Install(t.Context(), skills.InstallOptions{
		Name: parentRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot,
		Clients: []string{"claude-code"}, AllowSignerChange: true,
	})
	require.Error(t, err, "the requiring skill's --allow-signer-change must not re-anchor its dependency")
	assert.Equal(t, http.StatusForbidden, httperr.Code(err))
	assert.NotNil(t, rv.expectations["base-skill"][1])
}

func teamOverridesOutcome(t *testing.T, result *skills.UpgradeResult) skills.UpgradeOutcome {
	t.Helper()
	for _, o := range result.Outcomes {
		if o.Name == "team-overrides" {
			return o
		}
	}
	t.Fatalf("no upgrade outcome for team-overrides in %+v", result.Outcomes)
	return skills.UpgradeOutcome{}
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_FollowsChangedEmbeddedRequires(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	baseRef, _ := gitRef("base-skill")
	otherRef, _ := gitRef("other-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(baseRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	fx.register("other-skill", skillFile(gitSkill("other-skill")))
	svc, projectRoot := newLockTestService(t, gr)

	parentRef, _ := gitRef("team-overrides")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: parentRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)

	// The next release of the requiring skill swaps its dependency.
	fx.register("team-overrides", skillFile(embeddingSkill(otherRef)))
	result, err := svc.(*service).Upgrade(t.Context(), skills.UpgradeOptions{ProjectRoot: projectRoot}) //nolint:forcetypeassert
	require.NoError(t, err)
	assert.Equal(t, skills.UpgradeStatusUpgraded, teamOverridesOutcome(t, result).Status)

	parentDir := skillDir(projectRoot, "team-overrides")
	assert.FileExists(t, filepath.Join(parentDir, "other-skill", skills.EmbeddedSkillMDFileName))
	assert.NoDirExists(t, filepath.Join(parentDir, "base-skill"), "a dependency no longer required is removed")
	entry, ok := readLockfile(t, projectRoot).Get("team-overrides")
	require.True(t, ok)
	require.Len(t, entry.Embedded, 1)
	assert.Equal(t, "other-skill", entry.Embedded[0].Name)
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_NewUnsignedEmbeddedDependencyRefused(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	baseRef, _ := gitRef("base-skill")
	extraRef, _ := gitRef("extra-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(baseRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	fx.register("extra-skill", skillFile(gitSkill("extra-skill")))
	rv := &recordingVerifier{unsigned: "extra-skill"}
	svc, projectRoot := newLockTestService(t, gr, WithVerifier(rv.mock(t)))

	parentRef, _ := gitRef("team-overrides")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: parentRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)
	before, ok := readLockfile(t, projectRoot).Get("team-overrides")
	require.True(t, ok)

	// The next release adds a dependency that is not signed. An upgrade
	// re-pins the requiring skill, but the new dependency is a fresh trust
	// decision and must be refused, as a sibling dependency would be.
	fx.register("team-overrides", skillFile(embeddingSkill(baseRef, extraRef)))
	result, err := svc.(*service).Upgrade(t.Context(), skills.UpgradeOptions{ProjectRoot: projectRoot}) //nolint:forcetypeassert
	require.NoError(t, err)
	assert.Equal(t, skills.UpgradeStatusFailed, teamOverridesOutcome(t, result).Status)

	after, ok := readLockfile(t, projectRoot).Get("team-overrides")
	require.True(t, ok)
	assert.Equal(t, before, after, "a refused upgrade leaves the lock entry as it was")
	assert.NoDirExists(t, filepath.Join(skillDir(projectRoot, "team-overrides"), "extra-skill"))
}

// installTeamOverrides installs the requiring skill at its latest registered
// release.
func installTeamOverrides(t *testing.T, svc skills.SkillService, projectRoot string, clients ...string) error {
	t.Helper()
	if len(clients) == 0 {
		clients = []string{"claude-code"}
	}
	parentRef, _ := gitRef("team-overrides")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: parentRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: clients,
	})
	return err
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_ReinstallKeepsEmbeddedPinned(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	rv := &recordingVerifier{}
	svc, projectRoot := newLockTestService(t, gr, WithVerifier(rv.mock(t)))
	require.NoError(t, installTeamOverrides(t, svc, projectRoot))
	before, _ := readLockfile(t, projectRoot).Get("team-overrides")

	// The dependency moves upstream; the requiring skill's release does not.
	fx.register("base-skill", skillFile(gitSkillVersion("base-skill")))
	require.NoError(t, installTeamOverrides(t, svc, projectRoot))

	after, _ := readLockfile(t, projectRoot).Get("team-overrides")
	assert.Equal(t, before.Embedded, after.Embedded, "embedded dependencies follow the requiring skill's release")
	assert.Len(t, rv.expectations["base-skill"], 1, "an intact pinned copy is kept without fetching it again")
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_KeepsEmbeddedPinnedWhileRequiringSkillUnchanged(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	svc, projectRoot := newLockTestService(t, gr)
	require.NoError(t, installTeamOverrides(t, svc, projectRoot))
	before, _ := readLockfile(t, projectRoot).Get("team-overrides")

	fx.register("base-skill", skillFile(gitSkillVersion("base-skill")))
	result, err := svc.(*service).Upgrade(t.Context(), skills.UpgradeOptions{ProjectRoot: projectRoot}) //nolint:forcetypeassert
	require.NoError(t, err)
	assert.Equal(t, skills.UpgradeStatusUpToDate, teamOverridesOutcome(t, result).Status)
	after, _ := readLockfile(t, projectRoot).Get("team-overrides")
	assert.Equal(t, before.Embedded, after.Embedded)
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_FailedEmbedRestoresPreviousRelease(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	baseRef, _ := gitRef("base-skill")
	extraRef, _ := gitRef("extra-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(baseRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	fx.register("extra-skill", skillFile(gitSkill("extra-skill")))
	rv := &recordingVerifier{unsigned: "extra-skill"}
	svc, projectRoot := newLockTestService(t, gr, WithVerifier(rv.mock(t)))
	require.NoError(t, installTeamOverrides(t, svc, projectRoot))
	before, _ := readLockfile(t, projectRoot).Get("team-overrides")

	// The next release moves base-skill and adds an unsigned dependency: the
	// first embeds, the second is refused, and everything must roll back.
	fx.register("base-skill", skillFile(gitSkillVersion("base-skill")))
	fx.register("team-overrides", skillFile(embeddingSkillRelease("2.0.0", baseRef, extraRef)))
	require.Error(t, installTeamOverrides(t, svc, projectRoot))

	after, _ := readLockfile(t, projectRoot).Get("team-overrides")
	assert.Equal(t, before, after)
	onDisk, err := lockfile.ContentDigestFromDir(skillDir(projectRoot, "team-overrides"))
	require.NoError(t, err)
	assert.Equal(t, before.ContentDigest, onDisk, "the skill directory is back to the pinned release")
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_EmbedsIntoEveryClientDirectory(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	svc, projectRoot := newLockTestService(t, gr, WithPathResolver(perClientPathResolver(t)))
	require.NoError(t, installTeamOverrides(t, svc, projectRoot, "claude-code", "cursor"))

	for _, client := range []string{"claude-code", "cursor"} {
		assert.FileExists(t, filepath.Join(projectRoot, "."+client, "skills", "team-overrides", "base-skill",
			skills.EmbeddedSkillMDFileName), client)
	}
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestEmbeddedRecordedUnsigned_HonoredOnlyBySync(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	rv := &recordingVerifier{}
	svc, projectRoot := newLockTestService(t, gr, WithVerifier(rv.mock(t)))
	require.NoError(t, installTeamOverrides(t, svc, projectRoot))

	// A reviewed lock edit records the dependency as an unsigned exception.
	require.NoError(t, lockfile.Update(mustOpenRoot(t, projectRoot), func(lf *lockfile.Lockfile) error {
		entry, _ := lf.Get("team-overrides")
		entry.Embedded[0].Provenance = nil
		entry.Embedded[0].Unsigned = true
		lf.Upsert(entry)
		return nil
	}))
	embeddedDir := filepath.Join(skillDir(projectRoot, "team-overrides"), "base-skill")
	require.NoError(t, os.RemoveAll(embeddedDir))

	err := installTeamOverrides(t, svc, projectRoot)
	require.Error(t, err, "a user install must repeat the unsigned exception, which it cannot for a dependency")
	assert.Equal(t, http.StatusForbidden, httperr.Code(err))

	verifiedBefore := len(rv.expectations["base-skill"])
	result, err := svc.(*service).Sync(t.Context(), skills.SyncOptions{ //nolint:forcetypeassert
		ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)
	assert.Empty(t, result.Failed)
	assert.FileExists(t, filepath.Join(embeddedDir, skills.EmbeddedSkillMDFileName))
	assert.Len(t, rv.expectations["base-skill"], verifiedBefore, "sync restores the recorded unsigned state")
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_SiblingToEmbeddedRemovesSibling(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	sibling := []byte(fmt.Sprintf("---\nname: team-overrides\ndescription: test skill\n"+
		"toolhive.requires:\n  - %s\n---\n# team-overrides\n", depRef))
	fx.register("team-overrides", skillFile(sibling))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	svc, projectRoot := newLockTestService(t, gr)
	require.NoError(t, installTeamOverrides(t, svc, projectRoot))
	require.DirExists(t, skillDir(projectRoot, "base-skill"))

	fx.register("team-overrides", skillFile(embeddingSkillRelease("2.0.0", depRef)))
	result, err := svc.(*service).Upgrade(t.Context(), skills.UpgradeOptions{ProjectRoot: projectRoot}) //nolint:forcetypeassert
	require.NoError(t, err)
	assert.Equal(t, skills.UpgradeStatusUpgraded, teamOverridesOutcome(t, result).Status)

	assert.NoDirExists(t, skillDir(projectRoot, "base-skill"), "the old sibling skill is removed")
	lf := readLockfile(t, projectRoot)
	_, siblingEntry := lf.Get("base-skill")
	assert.False(t, siblingEntry)
	entry, _ := lf.Get("team-overrides")
	require.Len(t, entry.Embedded, 1)
	assert.FileExists(t, filepath.Join(skillDir(projectRoot, "team-overrides"), "base-skill",
		skills.EmbeddedSkillMDFileName))
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_ShippedMarkerDoesNotMakeAPathReplaceable(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)), gitresolver.FileEntry{
		Path: "base-skill/" + skills.EmbeddedSkillMDFileName, Content: []byte("own\n"), Mode: 0o644,
	})
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	svc, projectRoot := newLockTestService(t, gr)

	err := installTeamOverrides(t, svc, projectRoot)
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))
}

// buildSkillArtifact packages a skill with the given SKILL.md into store and
// returns its index digest, as a registry pull would leave it.
func buildSkillArtifact(t *testing.T, store *ociskills.Store, name string, skillMD []byte) godigest.Digest {
	t.Helper()
	dir := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.MkdirAll(dir, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "SKILL.md"), skillMD, 0o600))
	result, err := ociskills.NewPackager(store).Package(t.Context(), dir, ociskills.DefaultPackageOptions())
	require.NoError(t, err)
	return result.IndexDigest
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_EmbedsOCIDependency(t *testing.T) {
	const depRef = "ghcr.io/org/base-skill:1.0.0"
	store, err := ociskills.NewStore(t.TempDir())
	require.NoError(t, err)
	digest := buildSkillArtifact(t, store, "base-skill", gitSkill("base-skill"))
	reg := ocimocks.NewMockRegistryClient(gomock.NewController(t))
	reg.EXPECT().Pull(gomock.Any(), store, depRef).AnyTimes().Return(digest, nil)

	gr, fx := newEmbedGitResolver(t)
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	svc, projectRoot := newLockTestService(t, gr, WithOCIStore(store), WithRegistryClient(reg))
	require.NoError(t, installTeamOverrides(t, svc, projectRoot))

	assert.FileExists(t, filepath.Join(skillDir(projectRoot, "team-overrides"), "base-skill",
		skills.EmbeddedSkillMDFileName))
	entry, _ := readLockfile(t, projectRoot).Get("team-overrides")
	require.Len(t, entry.Embedded, 1)
	assert.Equal(t, depRef, entry.Embedded[0].ResolvedReference)
	assert.Equal(t, digest.String(), entry.Embedded[0].Digest)
	require.NotNil(t, entry.Embedded[0].Provenance)
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_OCIDependencyNameMustMatchRepository(t *testing.T) {
	const depRef = "ghcr.io/org/trusted-name:1.0.0"
	store, err := ociskills.NewStore(t.TempDir())
	require.NoError(t, err)
	digest := buildSkillArtifact(t, store, "base-skill", gitSkill("base-skill"))
	reg := ocimocks.NewMockRegistryClient(gomock.NewController(t))
	reg.EXPECT().Pull(gomock.Any(), store, depRef).AnyTimes().Return(digest, nil)

	gr, fx := newEmbedGitResolver(t)
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	svc, projectRoot := newLockTestService(t, gr, WithOCIStore(store), WithRegistryClient(reg))

	err = installTeamOverrides(t, svc, projectRoot)
	require.Error(t, err)
	assert.Equal(t, http.StatusUnprocessableEntity, httperr.Code(err))
	assert.NoDirExists(t, skillDir(projectRoot, "team-overrides"))
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_FailedRepairRestoresSkillDirectory(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	aRef, _ := gitRef("dep-a")
	bRef, _ := gitRef("dep-b")
	fx.register("team-overrides", skillFile(embeddingSkill(aRef, bRef)))
	fx.register("dep-a", skillFile(gitSkill("dep-a")))
	fx.register("dep-b", skillFile(gitSkill("dep-b")))
	rv := &recordingVerifier{}
	svc, projectRoot := newLockTestService(t, gr, WithVerifier(rv.mock(t)))
	require.NoError(t, installTeamOverrides(t, svc, projectRoot))

	// Both copies are damaged; repairing them refetches dep-a, then dep-b
	// fails its pinned signer. The same release is reinstalled, so only the
	// embedding step can put the directory back.
	parentDir := skillDir(projectRoot, "team-overrides")
	require.NoError(t, os.RemoveAll(filepath.Join(parentDir, "dep-a")))
	require.NoError(t, os.RemoveAll(filepath.Join(parentDir, "dep-b")))
	damaged, err := lockfile.ContentDigestFromDir(parentDir)
	require.NoError(t, err)

	rv.failPinned = "dep-b"
	require.Error(t, installTeamOverrides(t, svc, projectRoot))
	after, err := lockfile.ContentDigestFromDir(parentDir)
	require.NoError(t, err)
	assert.Equal(t, damaged, after, "a failed repair leaves the directory exactly as it found it")
	assert.NoDirExists(t, filepath.Join(parentDir, "dep-a"))
}

// siblingSkill builds a sibling-mode SKILL.md for team-overrides at a version.
func siblingSkill(version string, requires ...string) []byte {
	fm := "---\nname: team-overrides\ndescription: test skill\nversion: " + version + "\ntoolhive.requires:\n"
	for _, r := range requires {
		fm += "  - " + r + "\n"
	}
	return []byte(fm + "---\n# team-overrides\n")
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_SiblingToEmbeddedKeepsSignerPin(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("team-overrides", skillFile(siblingSkill("1.0.0", depRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	rv := &recordingVerifier{}
	svc, projectRoot := newLockTestService(t, gr, WithVerifier(rv.mock(t)))
	require.NoError(t, installTeamOverrides(t, svc, projectRoot))

	fx.register("team-overrides", skillFile(embeddingSkillRelease("2.0.0", depRef)))
	rv.failPinned = "base-skill"
	result, err := svc.(*service).Upgrade(t.Context(), skills.UpgradeOptions{ProjectRoot: projectRoot}) //nolint:forcetypeassert
	require.NoError(t, err)
	assert.Equal(t, skills.UpgradeStatusFailed, teamOverridesOutcome(t, result).Status,
		"embedding checks the dependency against the signer its sibling entry pinned")
	assert.DirExists(t, skillDir(projectRoot, "base-skill"), "the refused upgrade keeps the sibling")
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_EmbeddedToSiblingKeepsSignerPin(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	rv := &recordingVerifier{}
	svc, projectRoot := newLockTestService(t, gr, WithVerifier(rv.mock(t)))
	require.NoError(t, installTeamOverrides(t, svc, projectRoot))

	fx.register("team-overrides", skillFile(siblingSkill("2.0.0", depRef)))
	rv.failPinned = "base-skill"
	result, err := svc.(*service).Upgrade(t.Context(), skills.UpgradeOptions{ProjectRoot: projectRoot}) //nolint:forcetypeassert
	require.NoError(t, err)
	assert.Equal(t, skills.UpgradeStatusFailed, teamOverridesOutcome(t, result).Status,
		"the sibling is checked against the signer its embedded entry pinned")
	assert.NoDirExists(t, skillDir(projectRoot, "base-skill"))
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_OCIRequiringSkillEmbeds(t *testing.T) {
	const parentRef = "ghcr.io/org/team-overrides:1.0.0"
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	store, err := ociskills.NewStore(t.TempDir())
	require.NoError(t, err)
	digest := buildSkillArtifact(t, store, "team-overrides", embeddingSkill(depRef))
	reg := ocimocks.NewMockRegistryClient(gomock.NewController(t))
	reg.EXPECT().Pull(gomock.Any(), store, parentRef).AnyTimes().Return(digest, nil)
	svc, projectRoot := newLockTestService(t, gr, WithOCIStore(store), WithRegistryClient(reg))

	_, err = svc.Install(t.Context(), skills.InstallOptions{
		Name: parentRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)
	assert.FileExists(t, filepath.Join(skillDir(projectRoot, "team-overrides"), "base-skill",
		skills.EmbeddedSkillMDFileName), "the mode is read from the pulled layer")
	assert.NoDirExists(t, skillDir(projectRoot, "base-skill"))
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_SharedEmbeddingSkillKeepsEmbedded(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	baseRef, _ := gitRef("base-skill")
	midRef, _ := gitRef("mid-skill")
	aRef, _ := gitRef("parent-a")
	bRef, _ := gitRef("parent-b")
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	fx.register("mid-skill", skillFile([]byte("---\nname: mid-skill\ndescription: test skill\n"+
		"toolhive.requires-mode: embedded\ntoolhive.requires:\n  - "+baseRef+"\n---\n# mid\n")))
	fx.register("parent-a", skillFile(gitSkill("parent-a", midRef)))
	fx.register("parent-b", skillFile(gitSkill("parent-b", midRef)))
	fx.register("root-skill", skillFile(gitSkill("root-skill", aRef, bRef)))
	svc, projectRoot := newLockTestService(t, gr)

	rootRef, _ := gitRef("root-skill")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: rootRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)
	mid, ok := readLockfile(t, projectRoot).Get("mid-skill")
	require.True(t, ok)
	assert.ElementsMatch(t, []string{"parent-a", "parent-b"}, mid.RequiredBy)
	require.Len(t, mid.Embedded, 1, "merging a second parent keeps the shared skill's embedded entries")
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_EmbedNameChecks(t *testing.T) {
	tests := []struct {
		name    string
		mirror  string // skill name served at a second URL
		wantErr string
	}{
		{name: "same dependency twice", mirror: "base-skill", wantErr: "more than once"},
		{name: "embeds itself", mirror: "team-overrides", wantErr: "cannot embed itself"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gr, fx := newEmbedGitResolver(t)
			baseRef, _ := gitRef("base-skill")
			mirrorRef, mirrorURL := gitRef("mirror")
			fx.register("base-skill", skillFile(gitSkill("base-skill")))
			fx.registerAt(mirrorURL, skillFile(gitSkill(tt.mirror)))
			fx.register("team-overrides", skillFile(embeddingSkill(baseRef, mirrorRef)))
			svc, projectRoot := newLockTestService(t, gr)

			err := installTeamOverrides(t, svc, projectRoot)
			require.Error(t, err)
			assert.Equal(t, http.StatusUnprocessableEntity, httperr.Code(err))
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestSync_PinnedReferenceMustResolveToRecordedName(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	otherRef, _ := gitRef("other-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	fx.register("other-skill", skillFile(gitSkill("other-skill")))
	svc, projectRoot := newLockTestService(t, gr)
	require.NoError(t, installTeamOverrides(t, svc, projectRoot))

	// A lock edit points the pinned reference at a different skill.
	require.NoError(t, lockfile.Update(mustOpenRoot(t, projectRoot), func(lf *lockfile.Lockfile) error {
		entry, _ := lf.Get("team-overrides")
		entry.Embedded[0].ResolvedReference = otherRef
		lf.Upsert(entry)
		return nil
	}))
	require.NoError(t, os.RemoveAll(filepath.Join(skillDir(projectRoot, "team-overrides"), "base-skill")))

	result, err := svc.(*service).Sync(t.Context(), skills.SyncOptions{ //nolint:forcetypeassert
		ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)
	assert.NotEmpty(t, result.Failed, "a restore refuses content recorded under another name")
	assert.NoDirExists(t, filepath.Join(skillDir(projectRoot, "team-overrides"), "other-skill"))
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallUserScope_ReplacesOnlyMarkedCopies(t *testing.T) {
	tests := []struct {
		name    string
		shipped string
		wantErr bool
	}{
		{name: "unmarked directory is the skill's own", shipped: "base-skill/notes.md", wantErr: true},
		{name: "marked directory is an earlier copy", shipped: "base-skill/" + skills.EmbeddedSkillMDFileName},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gr, fx := newEmbedGitResolver(t)
			depRef, _ := gitRef("base-skill")
			fx.register("team-overrides", skillFile(embeddingSkill(depRef)),
				gitresolver.FileEntry{Path: tt.shipped, Content: []byte("x\n"), Mode: 0o644})
			fx.register("base-skill", skillFile(gitSkill("base-skill")))
			svc, projectRoot := newLockTestService(t, gr)

			parentRef, _ := gitRef("team-overrides")
			_, err := svc.Install(t.Context(), skills.InstallOptions{
				Name: parentRef, Scope: skills.ScopeUser, Clients: []string{"claude-code"},
			})
			if tt.wantErr {
				require.Error(t, err)
				assert.Equal(t, http.StatusConflict, httperr.Code(err))
				return
			}
			require.NoError(t, err)
			content, readErr := os.ReadFile(filepath.Join(skillDir(projectRoot, "team-overrides"), "base-skill",
				skills.EmbeddedSkillMDFileName))
			require.NoError(t, readErr)
			assert.Equal(t, gitSkill("base-skill"), content)
		})
	}
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestSyncCheck_IntactEmbeddedIsCurrent(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	svc, projectRoot := newLockTestService(t, gr)
	require.NoError(t, installTeamOverrides(t, svc, projectRoot))

	result, err := svc.(*service).Sync(t.Context(), skills.SyncOptions{ //nolint:forcetypeassert
		ProjectRoot: projectRoot, Clients: []string{"claude-code"}, Check: true,
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"team-overrides"}, result.AlreadyCurrent)
	assert.Empty(t, result.Drifted)
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_AddedClientGetsEmbeddedCopy(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	svc, projectRoot := newLockTestService(t, gr, WithPathResolver(perClientPathResolver(t)))
	require.NoError(t, installTeamOverrides(t, svc, projectRoot, "claude-code"))
	require.NoError(t, installTeamOverrides(t, svc, projectRoot, "claude-code", "cursor"))

	assert.FileExists(t, filepath.Join(projectRoot, ".cursor", "skills", "team-overrides", "base-skill",
		skills.EmbeddedSkillMDFileName))
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_EmbeddedToSiblingWithNewReferenceKeepsSignerPin(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	mirrorRef, mirrorURL := gitRef("base-skill-v2")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	fx.registerAt(mirrorURL, skillFile(gitSkillVersion("base-skill")))
	rv := &recordingVerifier{}
	svc, projectRoot := newLockTestService(t, gr, WithVerifier(rv.mock(t)))
	require.NoError(t, installTeamOverrides(t, svc, projectRoot))

	// The next release leaves embedded mode and points at another reference
	// for the same skill, which is now signed by someone else.
	fx.register("team-overrides", skillFile(siblingSkill("2.0.0", mirrorRef)))
	rv.failPinned = "base-skill"
	result, err := svc.(*service).Upgrade(t.Context(), skills.UpgradeOptions{ProjectRoot: projectRoot}) //nolint:forcetypeassert
	require.NoError(t, err)
	assert.Equal(t, skills.UpgradeStatusFailed, teamOverridesOutcome(t, result).Status,
		"the signer pin follows the dependency by name, not by reference")
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_EmbeddedToSiblingOCIKeepsSignerPin(t *testing.T) {
	const depRef = "ghcr.io/org/base-skill:1.0.0"
	store, err := ociskills.NewStore(t.TempDir())
	require.NoError(t, err)
	digest := buildSkillArtifact(t, store, "base-skill", gitSkill("base-skill"))
	reg := ocimocks.NewMockRegistryClient(gomock.NewController(t))
	reg.EXPECT().Pull(gomock.Any(), store, depRef).AnyTimes().Return(digest, nil)
	gr, fx := newEmbedGitResolver(t)
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	rv := &recordingVerifier{}
	svc, projectRoot := newLockTestService(t, gr, WithOCIStore(store), WithRegistryClient(reg), WithVerifier(rv.mock(t)))
	require.NoError(t, installTeamOverrides(t, svc, projectRoot))

	fx.register("team-overrides", skillFile(siblingSkill("2.0.0", depRef)))
	rv.failPinned = "base-skill"
	result, err := svc.(*service).Upgrade(t.Context(), skills.UpgradeOptions{ProjectRoot: projectRoot}) //nolint:forcetypeassert
	require.NoError(t, err)
	assert.Equal(t, skills.UpgradeStatusFailed, teamOverridesOutcome(t, result).Status)
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_EmbeddedToSiblingKeepsUnsignedRefusal(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	svc, projectRoot := newLockTestService(t, gr)
	require.NoError(t, installTeamOverrides(t, svc, projectRoot))
	require.NoError(t, lockfile.Update(mustOpenRoot(t, projectRoot), func(lf *lockfile.Lockfile) error {
		entry, _ := lf.Get("team-overrides")
		entry.Embedded[0].Provenance = nil
		entry.Embedded[0].Unsigned = true
		lf.Upsert(entry)
		return nil
	}))

	fx.register("team-overrides", skillFile(siblingSkill("2.0.0", depRef)))
	result, err := svc.(*service).Upgrade(t.Context(), skills.UpgradeOptions{ProjectRoot: projectRoot}) //nolint:forcetypeassert
	require.NoError(t, err)
	assert.Equal(t, skills.UpgradeStatusFailed, teamOverridesOutcome(t, result).Status,
		"a recorded unsigned exception needs --allow-unsigned again, which a dependency cannot get")
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_UnrelatedSameNameSkillIsNotAnAnchor(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	baseRef, _ := gitRef("base-skill")
	otherRef, otherURL := gitRef("other-publisher")
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	fx.registerAt(otherURL, skillFile(gitSkillVersion("base-skill")))
	fx.register("team-overrides", skillFile(embeddingSkill(otherRef)))
	rv := &recordingVerifier{}
	svc, projectRoot := newLockTestService(t, gr, WithVerifier(rv.mock(t)))

	// The user installed a base-skill of their own, from another source.
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: baseRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)

	rv.failPinned = "base-skill"
	require.NoError(t, installTeamOverrides(t, svc, projectRoot),
		"an embedded copy neither satisfies nor conflicts with an unrelated top-level install")
	last := rv.expectations["base-skill"][len(rv.expectations["base-skill"])-1]
	assert.Nil(t, last, "the embedded dependency is trust on first use, not pinned to the unrelated entry")
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_ClientsSharingADirectoryGetOneCopy(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	svc, projectRoot := newLockTestService(t, gr) // every client resolves to the same directory

	require.NoError(t, installTeamOverrides(t, svc, projectRoot, "claude-code", "cursor"))
	assert.FileExists(t, filepath.Join(skillDir(projectRoot, "team-overrides"), "base-skill",
		skills.EmbeddedSkillMDFileName))
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallUserScope_LocalBuildEmbeds(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	store, err := ociskills.NewStore(t.TempDir())
	require.NoError(t, err)
	digest := buildSkillArtifact(t, store, "team-overrides", embeddingSkill(depRef))
	require.NoError(t, oci.TagAsLocalBuild(t.Context(), store, digest, "team-overrides:latest"))
	svc, projectRoot := newLockTestService(t, gr, WithOCIStore(store))

	_, err = svc.Install(t.Context(), skills.InstallOptions{
		Name: "team-overrides", Scope: skills.ScopeUser, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)
	assert.FileExists(t, filepath.Join(skillDir(projectRoot, "team-overrides"), "base-skill",
		skills.EmbeddedSkillMDFileName), "a local build reads its mode from the stored layer")
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallUserScope_VerifiesNothingAndRollsBack(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	deeperRef, _ := gitRef("deeper-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	rv := &recordingVerifier{unsigned: "base-skill"}
	svc, projectRoot := newLockTestService(t, gr, WithVerifier(rv.mock(t)))
	parentRef, _ := gitRef("team-overrides")
	userInstall := func() error {
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name: parentRef, Scope: skills.ScopeUser, Clients: []string{"claude-code"},
		})
		return err
	}

	require.NoError(t, userInstall(), "user scope verifies nothing, like every user-scoped install")
	assert.Empty(t, rv.expectations["base-skill"])

	require.NoError(t, svc.Uninstall(t.Context(), skills.UninstallOptions{Name: "team-overrides", Scope: skills.ScopeUser}))
	fx.register("base-skill", skillFile(gitSkill("base-skill", deeperRef)))
	require.Error(t, userInstall())
	assert.NoDirExists(t, skillDir(projectRoot, "team-overrides"), "a failed user-scope embed rolls the install back")
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_BareNameDependencyRefused(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	fx.register("team-overrides", skillFile(embeddingSkill("base-skill")))
	svc, projectRoot := newLockTestService(t, gr)

	err := installTeamOverrides(t, svc, projectRoot)
	require.Error(t, err)
	assert.Equal(t, http.StatusUnprocessableEntity, httperr.Code(err))
	assert.Contains(t, err.Error(), "must be an OCI reference or a git:// URL")
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestSync_EntryWithoutEmbeddedIsNotEmbedded(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	svc, projectRoot := newLockTestService(t, gr)
	require.NoError(t, installTeamOverrides(t, svc, projectRoot))

	// The entry as a release without embedded mode records it: no embedded
	// list, so version 1. The skill directory is then lost and upstream moves.
	require.NoError(t, lockfile.Update(mustOpenRoot(t, projectRoot), func(lf *lockfile.Lockfile) error {
		entry, _ := lf.Get("team-overrides")
		entry.Embedded = nil
		lf.Upsert(entry)
		return nil
	}))
	require.NoError(t, os.RemoveAll(skillDir(projectRoot, "team-overrides")))
	fx.register("base-skill", skillFile(gitSkillVersion("base-skill")))

	result, err := svc.(*service).Sync(t.Context(), skills.SyncOptions{ //nolint:forcetypeassert
		ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)
	assert.Empty(t, result.Failed)
	assert.FileExists(t, filepath.Join(skillDir(projectRoot, "team-overrides"), "SKILL.md"))
	assert.NoDirExists(t, filepath.Join(skillDir(projectRoot, "team-overrides"), "base-skill"),
		"sync restores what the lock records and does not embed behind the user's back")
	lf := readLockfile(t, projectRoot)
	assert.Equal(t, lockfile.CurrentVersion, lf.Version, "the lock stays readable by releases without embedded mode")
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_EmbeddedToSiblingOCIKeepsUnsignedRefusal(t *testing.T) {
	const depRef = "ghcr.io/org/base-skill:1.0.0"
	store, err := ociskills.NewStore(t.TempDir())
	require.NoError(t, err)
	digest := buildSkillArtifact(t, store, "base-skill", gitSkill("base-skill"))
	reg := ocimocks.NewMockRegistryClient(gomock.NewController(t))
	reg.EXPECT().Pull(gomock.Any(), store, depRef).AnyTimes().Return(digest, nil)
	gr, fx := newEmbedGitResolver(t)
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)))
	svc, projectRoot := newLockTestService(t, gr, WithOCIStore(store), WithRegistryClient(reg))
	require.NoError(t, installTeamOverrides(t, svc, projectRoot))
	require.NoError(t, lockfile.Update(mustOpenRoot(t, projectRoot), func(lf *lockfile.Lockfile) error {
		entry, _ := lf.Get("team-overrides")
		entry.Embedded[0].Provenance = nil
		entry.Embedded[0].Unsigned = true
		lf.Upsert(entry)
		return nil
	}))

	fx.register("team-overrides", skillFile(siblingSkill("2.0.0", depRef)))
	result, err := svc.(*service).Upgrade(t.Context(), skills.UpgradeOptions{ProjectRoot: projectRoot}) //nolint:forcetypeassert
	require.NoError(t, err)
	assert.Equal(t, skills.UpgradeStatusFailed, teamOverridesOutcome(t, result).Status)
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallUserScope_RefusedCollisionKeepsTheSkillsFile(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	own := []byte("the requiring skill's notes\n")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)),
		gitresolver.FileEntry{Path: "notes", Content: own, Mode: 0o644})
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	svc, projectRoot := newLockTestService(t, gr)
	parentRef, _ := gitRef("team-overrides")
	userInstall := func() error {
		_, err := svc.Install(t.Context(), skills.InstallOptions{
			Name: parentRef, Scope: skills.ScopeUser, Clients: []string{"claude-code"},
		})
		return err
	}
	require.NoError(t, userInstall())

	// The dependency's publisher renames it to collide with the skill's file.
	fx.register("base-skill", skillFile(gitSkill("notes")))
	err := userInstall()
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, httperr.Code(err))
	content, readErr := os.ReadFile(filepath.Join(skillDir(projectRoot, "team-overrides"), "notes"))
	require.NoError(t, readErr, "a refused collision must not delete the skill's own file")
	assert.Equal(t, own, content)
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstallProjectScope_GitEmbedKeepsSkillsLockNamedFile(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	own := []byte("kept\n")
	fx.register("team-overrides", skillFile(embeddingSkill(depRef)),
		gitresolver.FileEntry{Path: "base-skill.lock", Content: own, Mode: 0o644})
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	svc, projectRoot := newLockTestService(t, gr)
	require.NoError(t, installTeamOverrides(t, svc, projectRoot))

	content, err := os.ReadFile(filepath.Join(skillDir(projectRoot, "team-overrides"), "base-skill.lock"))
	require.NoError(t, err, "writing a git dependency must not touch the skill's own files")
	assert.Equal(t, own, content)
	entries, err := os.ReadDir(skillDir(projectRoot, "team-overrides"))
	require.NoError(t, err)
	for _, e := range entries {
		assert.False(t, strings.HasPrefix(e.Name(), ".embed-"), "no staging directory is left behind")
	}
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_SiblingToEmbeddedDropsNeverInstalledSibling(t *testing.T) {
	gr, fx := newEmbedGitResolver(t)
	depRef, _ := gitRef("base-skill")
	fx.register("team-overrides", skillFile(siblingSkill("1.0.0", depRef)))
	fx.register("base-skill", skillFile(gitSkill("base-skill")))
	svc, projectRoot := newLockTestService(t, gr)
	require.NoError(t, installTeamOverrides(t, svc, projectRoot))

	// A teammate's checkout: the lock pins the sibling, but it was never
	// installed here.
	inner := svc.(*service) //nolint:forcetypeassert
	require.NoError(t, inner.store.Delete(t.Context(), "base-skill", skills.ScopeProject, projectRoot))
	require.NoError(t, os.RemoveAll(skillDir(projectRoot, "base-skill")))

	fx.register("team-overrides", skillFile(embeddingSkillRelease("2.0.0", depRef)))
	result, err := inner.Upgrade(t.Context(), skills.UpgradeOptions{ProjectRoot: projectRoot})
	require.NoError(t, err)
	assert.Equal(t, skills.UpgradeStatusUpgraded, teamOverridesOutcome(t, result).Status)

	_, orphan := readLockfile(t, projectRoot).Get("base-skill")
	assert.False(t, orphan, "an orphaned sibling with no install is removed from the lock")
	synced, err := inner.Sync(t.Context(), skills.SyncOptions{ProjectRoot: projectRoot, Clients: []string{"claude-code"}})
	require.NoError(t, err)
	assert.NotContains(t, synced.Installed, "base-skill", "sync does not bring the sibling back")
}

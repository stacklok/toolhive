// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skillsvc

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive-core/httperr"
	ociskills "github.com/stacklok/toolhive-core/oci/skills"
	"github.com/stacklok/toolhive/pkg/client"
	"github.com/stacklok/toolhive/pkg/oci"
	"github.com/stacklok/toolhive/pkg/skills"
	"github.com/stacklok/toolhive/pkg/skills/lockfile"
	skillsmocks "github.com/stacklok/toolhive/pkg/skills/mocks"
)

// Upgrade must fail up front on an invalid project root or an unreadable
// lock file.
//
//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_InvalidInputsFail(t *testing.T) {
	gr, _ := newGitResolverMock(t)
	svc, projectRoot := newLockTestService(t, gr)
	inner := svc.(*service) //nolint:forcetypeassert

	_, err := inner.Upgrade(t.Context(), skills.UpgradeOptions{ProjectRoot: filepath.Join(projectRoot, "does-not-exist")})
	require.Error(t, err, "a nonexistent project root must fail")

	lockPath := filepath.Join(projectRoot, lockfile.FileName)
	require.NoError(t, os.MkdirAll(lockPath, 0o755))
	_, err = inner.Upgrade(t.Context(), skills.UpgradeOptions{ProjectRoot: projectRoot})
	require.Error(t, err, "an unreadable lock file must fail")
}

func TestValidateUpgradePublicKey(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		opts    skills.UpgradeOptions
		wantErr bool
	}{
		{name: "no key"},
		{
			name: "valid replacement key",
			opts: skills.UpgradeOptions{AllowSignerChange: true, PublicKey: testPublicKeyB64},
		},
		{name: "key without signer change", opts: skills.UpgradeOptions{PublicKey: testPublicKeyB64}, wantErr: true},
		{
			name:    "malformed key",
			opts:    skills.UpgradeOptions{AllowSignerChange: true, PublicKey: "not-a-key"},
			wantErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := validateUpgradePublicKey(tc.opts)
			if !tc.wantErr {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Equal(t, http.StatusBadRequest, httperr.Code(err))
		})
	}
}

// upgradeOne must report a failed outcome when the lock file becomes
// unreadable under the held transaction.
//
//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgradeOne_UnreadableLockReportsFailure(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	fx.register("my-skill", gitSkill("my-skill"))
	svc, projectRoot := newLockTestService(t, gr)

	ref, _ := gitRef("my-skill")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)

	lockPath := filepath.Join(projectRoot, lockfile.FileName)
	require.NoError(t, os.Remove(lockPath))
	require.NoError(t, os.MkdirAll(lockPath, 0o755))

	inner := svc.(*service) //nolint:forcetypeassert
	outcome := inner.upgradeOne(t.Context(), skills.UpgradeOptions{ProjectRoot: projectRoot}, "my-skill")
	assert.Equal(t, skills.UpgradeStatusFailed, outcome.Status)
	assert.Equal(t, "my-skill", outcome.Name)
	assert.NotEmpty(t, outcome.Error)
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_ReportsUpToDateWhenSourceUnchanged(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	fx.register("my-skill", gitSkill("my-skill"))
	svc, projectRoot := newLockTestService(t, gr)

	ref, _ := gitRef("my-skill")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)

	result, err := svc.(*service).Upgrade(t.Context(), skills.UpgradeOptions{ProjectRoot: projectRoot}) //nolint:forcetypeassert
	require.NoError(t, err)
	require.Len(t, result.Outcomes, 1)
	assert.Equal(t, skills.UpgradeStatusUpToDate, result.Outcomes[0].Status)
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_InstallsNewerContent(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	fx.register("my-skill", gitSkill("my-skill"))
	svc, projectRoot := newLockTestService(t, gr)

	ref, _ := gitRef("my-skill")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)

	before := readLockfile(t, projectRoot)
	beforeEntry, _ := before.Get("my-skill")

	// Republish newer content at the same fixture URL — same source, new commit.
	fx.register("my-skill", gitSkillVersion("my-skill"))

	result, err := svc.(*service).Upgrade(t.Context(), skills.UpgradeOptions{ProjectRoot: projectRoot}) //nolint:forcetypeassert
	require.NoError(t, err)
	require.Len(t, result.Outcomes, 1)
	outcome := result.Outcomes[0]
	assert.Equal(t, skills.UpgradeStatusUpgraded, outcome.Status)
	assert.Equal(t, beforeEntry.Digest, outcome.OldDigest)
	assert.NotEqual(t, outcome.OldDigest, outcome.NewDigest)

	after := readLockfile(t, projectRoot)
	afterEntry, ok := after.Get("my-skill")
	require.True(t, ok)
	assert.Equal(t, outcome.NewDigest, afterEntry.Digest)
	assert.Equal(t, beforeEntry.Source, afterEntry.Source, "Source must never be rewritten by upgrade")
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_PreviewDoesNotInstall(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	fx.register("my-skill", gitSkill("my-skill"))
	svc, projectRoot := newLockTestService(t, gr)

	ref, _ := gitRef("my-skill")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)

	before := readLockfile(t, projectRoot)
	beforeEntry, _ := before.Get("my-skill")

	fx.register("my-skill", gitSkillVersion("my-skill"))

	result, err := svc.(*service).Upgrade(t.Context(), skills.UpgradeOptions{ //nolint:forcetypeassert
		ProjectRoot: projectRoot, Preview: true,
	})
	require.NoError(t, err)
	require.Len(t, result.Outcomes, 1)
	assert.Equal(t, skills.UpgradeStatusUpgraded, result.Outcomes[0].Status, "preview still reports what would happen")

	after := readLockfile(t, projectRoot)
	afterEntry, ok := after.Get("my-skill")
	require.True(t, ok)
	assert.Equal(t, beforeEntry.Digest, afterEntry.Digest, "preview must not rewrite the lock file")
}

// TestUpgrade_PreservesExistingClients guards against Upgrade silently
// expanding a skill to every detected client. Install without an explicit
// InstallOptions.Clients falls back to whatever the caller passed (here,
// a single client); Upgrade must default to that skill's already-installed
// Clients when opts.Clients is empty — not fall through to Install's
// "no clients means every detected client" default. Sync is the opposite:
// a default sync expands to newly detected clients.
//
//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_PreservesExistingClients(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	fx.register("my-skill", gitSkill("my-skill"))
	svc, projectRoot := newLockTestService(t, gr)

	ref, _ := gitRef("my-skill")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)

	fx.register("my-skill", gitSkillVersion("my-skill"))

	result, err := svc.(*service).Upgrade(t.Context(), skills.UpgradeOptions{ProjectRoot: projectRoot}) //nolint:forcetypeassert
	require.NoError(t, err)
	require.Len(t, result.Outcomes, 1)
	assert.Equal(t, skills.UpgradeStatusUpgraded, result.Outcomes[0].Status)

	info, err := svc.Info(t.Context(), skills.InfoOptions{Name: "my-skill", Scope: skills.ScopeProject, ProjectRoot: projectRoot})
	require.NoError(t, err)
	assert.Equal(t, []string{"claude-code"}, info.InstalledSkill.Clients,
		"upgrade must preserve the skill's existing clients, not expand to every detected client")
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_NotUpgradableForImmutableSource(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	fx.register("my-skill", gitSkill("my-skill"))
	svc, projectRoot := newLockTestService(t, gr)

	ref, _ := gitRef("my-skill")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)

	// Hand-edit the lock entry to pin an immutable (full commit hash) source,
	// as if the user had originally installed with an explicit @<sha>.
	lf := readLockfile(t, projectRoot)
	entry, ok := lf.Get("my-skill")
	require.True(t, ok)
	entry.Source = ref + "@" + entry.Digest
	lf.Upsert(entry)
	require.NoError(t, lf.Save(mustOpenRoot(t, projectRoot)))

	result, err := svc.(*service).Upgrade(t.Context(), skills.UpgradeOptions{ProjectRoot: projectRoot}) //nolint:forcetypeassert
	require.NoError(t, err)
	require.Len(t, result.Outcomes, 1)
	assert.Equal(t, skills.UpgradeStatusNotUpgradable, result.Outcomes[0].Status)
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_UnknownNameReturnsNotFound(t *testing.T) {
	gr, _ := newGitResolverMock(t)
	svc, projectRoot := newLockTestService(t, gr)

	_, err := svc.(*service).Upgrade(t.Context(), skills.UpgradeOptions{ //nolint:forcetypeassert
		ProjectRoot: projectRoot, Names: []string{"does-not-exist"},
	})
	require.Error(t, err)
	assert.Equal(t, http.StatusNotFound, httperr.Code(err))
}

// TestUpgrade_FailOnChangesReportsOutcomesWithoutError: the gate returns
// the full outcome set with a 200 rather than an error — callers (and the
// CLI's exit-code mapping) derive the freshness verdict from the outcomes,
// which also distinguishes "would change" from a genuine resolution
// failure and names the stale skills.
//
//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_FailOnChangesReportsOutcomesWithoutError(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	fx.register("my-skill", gitSkill("my-skill"))
	svc, projectRoot := newLockTestService(t, gr)

	ref, _ := gitRef("my-skill")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)

	fx.register("my-skill", gitSkillVersion("my-skill"))

	result, err := svc.(*service).Upgrade(t.Context(), skills.UpgradeOptions{ //nolint:forcetypeassert
		ProjectRoot: projectRoot, FailOnChanges: true,
	})
	require.NoError(t, err, "fail-on-changes reports outcomes, it does not error")
	require.Len(t, result.Outcomes, 1)
	assert.Equal(t, skills.UpgradeStatusUpgraded, result.Outcomes[0].Status,
		"the outcome reports what would change so callers can name the stale skill")
}

// TestUpgrade_FailOnChangesWithoutPreviewDoesNotMutateAnyEntry covers the
// core fix: --fail-on-changes must behave as a read-only CI gate even
// without --preview. Before the fix, Upgrade installed each target in
// sequence and only checked FailOnChanges after each one, so a multi-entry
// lock file with one changed skill would install that skill for real before
// reporting the conflict — a partial mutation the gate is supposed to
// prevent entirely.
//
//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_FailOnChangesWithoutPreviewDoesNotMutateAnyEntry(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	fx.register("changed-skill", gitSkill("changed-skill"))
	fx.register("stable-skill", gitSkill("stable-skill"))
	svc, projectRoot := newLockTestService(t, gr)

	changedRef, _ := gitRef("changed-skill")
	stableRef, _ := gitRef("stable-skill")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: changedRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)
	_, err = svc.Install(t.Context(), skills.InstallOptions{
		Name: stableRef, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)

	before := readLockfile(t, projectRoot)
	changedBefore, _ := before.Get("changed-skill")
	stableBefore, _ := before.Get("stable-skill")

	// Republish newer content for only one of the two skills.
	fx.register("changed-skill", gitSkillVersion("changed-skill"))

	result, err := svc.(*service).Upgrade(t.Context(), skills.UpgradeOptions{ //nolint:forcetypeassert
		ProjectRoot: projectRoot, FailOnChanges: true,
	})
	require.NoError(t, err)
	require.Len(t, result.Outcomes, 2)

	after := readLockfile(t, projectRoot)
	changedAfter, ok := after.Get("changed-skill")
	require.True(t, ok)
	assert.Equal(t, changedBefore.Digest, changedAfter.Digest,
		"the changed skill must not be installed for real before --fail-on-changes reports the conflict")
	stableAfter, ok := after.Get("stable-skill")
	require.True(t, ok)
	assert.Equal(t, stableBefore.Digest, stableAfter.Digest)
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_DoesNotResurrectRemovedLockEntry(t *testing.T) {
	gr, fx := newGitResolverMock(t)
	fx.register("my-skill", gitSkill("my-skill"))
	svc, projectRoot := newLockTestService(t, gr)

	ref, _ := gitRef("my-skill")
	_, err := svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"claude-code"},
	})
	require.NoError(t, err)

	require.NoError(t, lockfile.RemoveEntry(mustOpenRoot(t, projectRoot), "my-skill"))

	inner := svc.(*service) //nolint:forcetypeassert
	outcome := inner.upgradeOne(t.Context(), skills.UpgradeOptions{ProjectRoot: projectRoot}, "my-skill")
	assert.Equal(t, skills.UpgradeStatusFailed, outcome.Status)
	assert.Contains(t, outcome.Error, "no longer in the lock file")

	_, ok := readLockfile(t, projectRoot).Get("my-skill")
	assert.False(t, ok, "upgrade must not rewrite a lock entry that was removed")
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_LocalRefPicksUpRebuildAndKeepsLocalPin(t *testing.T) {
	ociStore, err := ociskills.NewStore(t.TempDir())
	require.NoError(t, err)
	gr, _ := newGitResolverMock(t)
	svc, projectRoot := newLockTestService(t, gr, WithOCIStore(ociStore))

	v1 := buildTestArtifact(t, ociStore, "my-skill", "0.1.0")
	require.NoError(t, oci.TagAsLocalBuild(t.Context(), ociStore, v1, "my-skill:v0.1.0"))

	_, err = svc.Install(t.Context(), skills.InstallOptions{
		Name:          "my-skill:v0.1.0",
		Scope:         skills.ScopeProject,
		ProjectRoot:   projectRoot,
		Clients:       []string{"claude-code"},
		AllowUnsigned: true,
	})
	require.NoError(t, err)

	// Unchanged local build reports up-to-date.
	inner := svc.(*service) //nolint:forcetypeassert
	res, err := inner.Upgrade(t.Context(), skills.UpgradeOptions{ProjectRoot: projectRoot})
	require.NoError(t, err)
	require.Len(t, res.Outcomes, 1)
	assert.Equal(t, skills.UpgradeStatusUpToDate, res.Outcomes[0].Status)

	// Rebuild under the same local ref with new content.
	v2 := buildTestArtifact(t, ociStore, "my-skill", "0.2.0")
	require.NoError(t, oci.TagAsLocalBuild(t.Context(), ociStore, v2, "my-skill:v0.1.0"))

	res, err = inner.Upgrade(t.Context(), skills.UpgradeOptions{ProjectRoot: projectRoot})
	require.NoError(t, err)
	require.Len(t, res.Outcomes, 1)
	assert.Equal(t, skills.UpgradeStatusUpgraded, res.Outcomes[0].Status)
	assert.Equal(t, v1.String(), res.Outcomes[0].OldDigest)
	assert.Equal(t, v2.String(), res.Outcomes[0].NewDigest)

	entry, ok := readLockfile(t, projectRoot).Get("my-skill")
	require.True(t, ok)
	assert.Equal(t, "my-skill:v0.1.0", entry.Source)
	assert.Empty(t, entry.ResolvedReference, "local-store pin must keep ResolvedReference empty so sync restores by digest")
	assert.Equal(t, v2.String(), entry.Digest)
	assert.True(t, entry.Unsigned)

	// Public-key re-anchoring is rejected for local-store entries.
	res, err = inner.Upgrade(t.Context(), skills.UpgradeOptions{
		ProjectRoot:       projectRoot,
		AllowSignerChange: true,
		PublicKey:         testPublicKeyB64,
	})
	require.NoError(t, err)
	require.Len(t, res.Outcomes, 1)
	assert.Equal(t, skills.UpgradeStatusFailed, res.Outcomes[0].Status)
	assert.Equal(t, skills.FailureReasonValidationRejected, res.Outcomes[0].Reason)
}

//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_PlainNameLocalBuildPicksUpRebuild(t *testing.T) {
	ociStore, err := ociskills.NewStore(t.TempDir())
	require.NoError(t, err)
	gr, _ := newGitResolverMock(t)
	svc, projectRoot := newLockTestService(t, gr, WithOCIStore(ociStore))

	v1 := buildTestArtifact(t, ociStore, "my-skill", "0.1.0")
	require.NoError(t, oci.TagAsLocalBuild(t.Context(), ociStore, v1, "my-skill:latest"))

	_, err = svc.Install(t.Context(), skills.InstallOptions{
		Name:          "my-skill",
		Scope:         skills.ScopeProject,
		ProjectRoot:   projectRoot,
		Clients:       []string{"claude-code"},
		AllowUnsigned: true,
	})
	require.NoError(t, err)

	v2 := buildTestArtifact(t, ociStore, "my-skill", "0.2.0")
	require.NoError(t, oci.TagAsLocalBuild(t.Context(), ociStore, v2, "my-skill:latest"))

	res, err := svc.(*service).Upgrade(t.Context(), skills.UpgradeOptions{ProjectRoot: projectRoot}) //nolint:forcetypeassert
	require.NoError(t, err)
	require.Len(t, res.Outcomes, 1)
	assert.Equal(t, skills.UpgradeStatusUpgraded, res.Outcomes[0].Status)
	assert.Equal(t, v2.String(), res.Outcomes[0].NewDigest)

	entry, ok := readLockfile(t, projectRoot).Get("my-skill")
	require.True(t, ok)
	assert.Equal(t, "my-skill", entry.Source)
	assert.Empty(t, entry.ResolvedReference)
	assert.Equal(t, v2.String(), entry.Digest)
}

// installForRetiredClient installs a lock-managed skill for a single client and
// then makes ToolHive stop supporting that client. It returns the service, the
// project root, the directory holding one subdirectory per client, the skill's
// reference, and a function that publishes a newer version at that reference.
func installForRetiredClient(t *testing.T) (
	svc skills.SkillService, projectRoot, clientsDir, ref string, publishNewer func(),
) {
	t.Helper()
	gr, fx := newGitResolverMock(t)
	fx.register("my-skill", gitSkill("my-skill"))

	// The installer refuses to extract through symlinks such as macOS's /var.
	clientsDir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	retired := false
	pr := skillsmocks.NewMockPathResolver(gomock.NewController(t))
	pr.EXPECT().ListSkillSupportingClients().AnyTimes().Return([]string{"claude-code", "cursor"})
	pr.EXPECT().GetSkillPath(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(clientType, skillName string, _ skills.Scope, _ string) (string, error) {
			if retired && clientType == "retired-client" {
				return "", fmt.Errorf("%w: %s", client.ErrUnsupportedClientType, clientType)
			}
			return filepath.Join(clientsDir, clientType, skillName), nil
		})
	svc, projectRoot = newLockTestService(t, gr, WithPathResolver(pr))

	ref, _ = gitRef("my-skill")
	_, err = svc.Install(t.Context(), skills.InstallOptions{
		Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"retired-client"},
	})
	require.NoError(t, err)
	retired = true
	return svc, projectRoot, clientsDir, ref, func() { fx.register("my-skill", gitSkillVersion("my-skill")) }
}

// A lock-managed skill whose only client ToolHive no longer supports must fail
// to upgrade instead of spreading to every detected client, and must still
// uninstall cleanly, including its lock entry.
//
//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestUpgrade_OnlyClientNoLongerSupported(t *testing.T) {
	svc, projectRoot, clientsDir, _, publishNewer := installForRetiredClient(t)
	publishNewer()

	result, err := svc.(*service).Upgrade(t.Context(), skills.UpgradeOptions{ProjectRoot: projectRoot}) //nolint:forcetypeassert
	require.NoError(t, err)
	require.Len(t, result.Outcomes, 1)
	assert.Equal(t, skills.UpgradeStatusFailed, result.Outcomes[0].Status)
	assert.Contains(t, result.Outcomes[0].Error, `invalid client "retired-client"`)
	assert.NoDirExists(t, filepath.Join(clientsDir, "claude-code"))
	assert.NoDirExists(t, filepath.Join(clientsDir, "cursor"))

	require.NoError(t, svc.Uninstall(t.Context(), skills.UninstallOptions{
		Name: "my-skill", Scope: skills.ScopeProject, ProjectRoot: projectRoot,
	}))
	_, ok := readLockfile(t, projectRoot).Get("my-skill")
	assert.False(t, ok, "uninstall must remove the lock entry")
	_, err = svc.Info(t.Context(), skills.InfoOptions{Name: "my-skill", Scope: skills.ScopeProject, ProjectRoot: projectRoot})
	require.Error(t, err, "uninstall must remove the DB record")
}

// Sync restores a skill for the clients detected on the host, so it must
// replace a client ToolHive no longer supports instead of failing every time.
//
//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestSync_OnlyClientNoLongerSupported(t *testing.T) {
	svc, projectRoot, _, _, _ := installForRetiredClient(t)

	result, err := svc.(*service).Sync(t.Context(), skills.SyncOptions{ProjectRoot: projectRoot}) //nolint:forcetypeassert
	require.NoError(t, err)
	assert.Empty(t, result.Failed)
	assert.Equal(t, []string{"my-skill"}, result.Installed)

	info, err := svc.Info(t.Context(), skills.InfoOptions{Name: "my-skill", Scope: skills.ScopeProject, ProjectRoot: projectRoot})
	require.NoError(t, err)
	assert.Equal(t, []string{"claude-code", "cursor"}, info.InstalledSkill.Clients)

	result, err = svc.(*service).Sync(t.Context(), skills.SyncOptions{ProjectRoot: projectRoot}) //nolint:forcetypeassert
	require.NoError(t, err)
	assert.Equal(t, []string{"my-skill"}, result.AlreadyCurrent)
}

// Installing for another client, at the same or a newer version, must replace
// a client ToolHive no longer supports.
//
//nolint:paralleltest // uses t.Setenv via newLockTestService, incompatible with t.Parallel
func TestInstall_ReplacesClientNoLongerSupported(t *testing.T) {
	for _, newer := range []bool{false, true} {
		t.Run(fmt.Sprintf("newer=%t", newer), func(t *testing.T) {
			svc, projectRoot, clientsDir, ref, publishNewer := installForRetiredClient(t)
			if newer {
				publishNewer()
			}

			result, err := svc.Install(t.Context(), skills.InstallOptions{
				Name: ref, Scope: skills.ScopeProject, ProjectRoot: projectRoot, Clients: []string{"cursor"},
			})
			require.NoError(t, err)
			assert.Equal(t, []string{"cursor"}, result.Skill.Clients)
			assert.DirExists(t, filepath.Join(clientsDir, "cursor", "my-skill"))
			assert.NoDirExists(t, filepath.Join(clientsDir, "claude-code"))
		})
	}
}

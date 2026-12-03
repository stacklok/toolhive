// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package e2e_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/google/go-containerregistry/pkg/crane"
	"github.com/google/go-containerregistry/pkg/registry"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/stacklok/toolhive/pkg/skills/lockfile"
	"github.com/stacklok/toolhive/test/e2e"
)

const (
	embedBaseSkill   = "e2e-embed-base"
	embedParentSkill = "e2e-embed-parent"
	// embedBaseDescription is the first revision's description, which tells
	// it apart from a later revision pushed to the same tag.
	embedBaseDescription = "A base skill that is embedded"
)

// createEmbeddingSkillDir creates a skill directory whose SKILL.md embeds
// each of requires (toolhive.requires-mode: embedded).
func createEmbeddingSkillDir(skillName, description string, requires ...string) string {
	GinkgoHelper()
	skillDir := filepath.Join(GinkgoT().TempDir(), skillName)
	Expect(os.MkdirAll(skillDir, 0o755)).To(Succeed())

	skillMD := fmt.Sprintf("---\nname: %s\ndescription: %s\nversion: 0.1.0\n"+
		"toolhive.requires-mode: embedded\ntoolhive.requires:\n", skillName, description)
	for _, ref := range requires {
		skillMD += fmt.Sprintf("  - %s\n", ref)
	}
	skillMD += fmt.Sprintf("---\n\n# %s\n\nLayers rules on top of the embedded dependency.\n", skillName)

	Expect(os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(skillMD), 0o644)).To(Succeed())
	return skillDir
}

// pushEmbeddingSkill builds a skill that embeds depRef and pushes it to
// ociRegistry, returning its OCI reference.
func pushEmbeddingSkill(server *e2e.Server, ociRegistry *httptest.Server, skillName, depRef string) string {
	GinkgoHelper()
	ociRef := fmt.Sprintf("%s/e2e-test/%s:v0.1.0", ociRegistry.Listener.Addr().String(), skillName)

	skillDir := createEmbeddingSkillDir(skillName, "A skill that embeds its dependency", depRef)
	buildResp := buildSkill(server, skillDir, ociRef)
	defer buildResp.Body.Close()
	Expect(buildResp.StatusCode).To(Equal(http.StatusOK))

	pushResp := pushSkill(server, ociRef)
	defer pushResp.Body.Close()
	Expect(pushResp.StatusCode).To(Equal(http.StatusNoContent))

	return ociRef
}

// pushEmbeddedPair pushes the base skill and a skill embedding it to a fresh
// in-process registry, returning the registry and their OCI references.
func pushEmbeddedPair(server *e2e.Server) (ociRegistry *httptest.Server, baseRef, parentRef string) {
	GinkgoHelper()
	ociRegistry = httptest.NewServer(registry.New())
	DeferCleanup(ociRegistry.Close)
	baseRef = buildAndPushSkill(server, ociRegistry, embedBaseSkill, embedBaseDescription)
	parentRef = pushEmbeddingSkill(server, ociRegistry, embedParentSkill, baseRef)
	return ociRegistry, baseRef, parentRef
}

// loadProjectLock loads projectRoot's lock file through the same validation
// thv applies.
func loadProjectLock(projectRoot string) *lockfile.Lockfile {
	GinkgoHelper()
	root, err := lockfile.OpenRoot(projectRoot)
	Expect(err).ToNot(HaveOccurred())
	lf, err := lockfile.Load(root)
	Expect(err).ToNot(HaveOccurred())
	return lf
}

// expectEmbeddedCopy asserts that skillsDir/parent holds an embedded copy of
// dep: its SKILL.md renamed so clients do not discover it as a skill, and no
// sibling install next to the requiring skill.
func expectEmbeddedCopy(skillsDir, parent, dep string) {
	GinkgoHelper()
	embeddedDir := filepath.Join(skillsDir, parent, dep)
	Expect(filepath.Join(skillsDir, parent, "SKILL.md")).To(BeARegularFile())
	Expect(filepath.Join(embeddedDir, "SKILL.embedded.md")).To(BeARegularFile())
	Expect(filepath.Join(embeddedDir, "SKILL.md")).ToNot(BeAnExistingFile(),
		"an embedded dependency must not keep a SKILL.md clients would discover")
	Expect(filepath.Join(skillsDir, dep)).ToNot(BeAnExistingFile(),
		"an embedded dependency must not also be installed as a sibling")
}

var _ = Describe("Skills embedded dependencies",
	Label("api", "api-registry", "cli", "skills", "skills-lock", "skills-embedded", "e2e"), func() {
		var apiServer *e2e.Server

		BeforeEach(func() {
			apiServer = e2e.StartServer(e2e.NewServerConfig())
		})

		thvSkillCmd := func(args ...string) *e2e.THVCommand {
			// The CLI only talks to the API server, but it still reads its own
			// config: point it at the suite's isolated home, as the server is.
			return e2e.NewTHVCommand(e2e.NewTestConfig(), append([]string{"skill"}, args...)...).WithEnv(
				"TOOLHIVE_API_URL="+apiServer.BaseURL(),
				"TOOLHIVE_SKIP_DESKTOP_CHECK=true",
				"HOME="+sharedConfigDir,
				"XDG_CONFIG_HOME="+sharedConfigDir,
			)
		}

		exitCodeOf := func(err error) int {
			GinkgoHelper()
			var exitErr *exec.ExitError
			Expect(errors.As(err, &exitErr)).To(BeTrue(), "expected an *exec.ExitError, got %T: %v", err, err)
			return exitErr.ExitCode()
		}

		It("embeds a dependency inside a user-scoped skill and removes it on uninstall", func() {
			// The API server runs with HOME set to the suite's shared config
			// directory, so user-scoped claude-code skills land under it.
			Expect(sharedConfigDir).ToNot(BeEmpty())
			userSkillsDir := filepath.Join(sharedConfigDir, ".claude", "skills")

			By("Pushing a base skill and a skill that embeds it")
			_, _, parentRef := pushEmbeddedPair(apiServer)

			By("Installing the requiring skill in user scope")
			installResp := installSkill(apiServer, installSkillRequest{Name: parentRef})
			defer installResp.Body.Close()
			body, err := io.ReadAll(installResp.Body)
			Expect(err).ToNot(HaveOccurred())
			Expect(installResp.StatusCode).To(Equal(http.StatusCreated), "body: %s", body)
			DeferCleanup(func() {
				// Best effort: the spec uninstalls it itself on success.
				resp := uninstallSkill(apiServer, embedParentSkill)
				_ = resp.Body.Close()
			})

			By("Verifying the dependency is embedded, not installed next to it")
			expectEmbeddedCopy(userSkillsDir, embedParentSkill, embedBaseSkill)

			listResp := listSkills(apiServer)
			defer listResp.Body.Close()
			Expect(listResp.StatusCode).To(Equal(http.StatusOK))
			var list skillListResponse
			Expect(json.NewDecoder(listResp.Body).Decode(&list)).To(Succeed())
			names := make([]string, 0, len(list.Skills))
			for _, sk := range list.Skills {
				names = append(names, sk.Metadata.Name)
			}
			Expect(names).To(ContainElement(embedParentSkill))
			Expect(names).ToNot(ContainElement(embedBaseSkill), "an embedded dependency is not a separate skill")

			By("Uninstalling the requiring skill")
			uninstallResp := uninstallSkill(apiServer, embedParentSkill)
			defer uninstallResp.Body.Close()
			Expect(uninstallResp.StatusCode).To(Equal(http.StatusNoContent))
			Expect(filepath.Join(userSkillsDir, embedParentSkill)).ToNot(BeAnExistingFile(),
				"uninstall must remove the embedded copy with the requiring skill")
		})

		It("refuses an unsigned embedded dependency in project scope despite allow_unsigned", func() {
			projectRoot := makeE2EProjectRoot()
			projectSkillsDir := filepath.Join(projectRoot, ".claude", "skills")

			By("Pushing a base skill and a skill that embeds it, both unsigned")
			_, _, parentRef := pushEmbeddedPair(apiServer)

			By("Installing the requiring skill with allow_unsigned and expecting a 403")
			// allow_unsigned covers the requiring skill only: each embedded
			// dependency is verified on its own.
			installResp := installSkill(apiServer, installSkillRequest{
				Name: parentRef, Scope: "project", ProjectRoot: projectRoot, AllowUnsigned: true,
			})
			defer installResp.Body.Close()
			body, err := io.ReadAll(installResp.Body)
			Expect(err).ToNot(HaveOccurred())
			Expect(installResp.StatusCode).To(Equal(http.StatusForbidden), "body: %s", body)
			Expect(string(body)).To(ContainSubstring(embedBaseSkill))

			By("Verifying nothing was embedded or recorded")
			Expect(filepath.Join(projectSkillsDir, embedParentSkill)).ToNot(BeAnExistingFile(),
				"a rejected install must roll back the requiring skill, embedded copy included")
			Expect(filepath.Join(projectSkillsDir, embedBaseSkill)).ToNot(BeAnExistingFile())
			lf := loadProjectLock(projectRoot)
			Expect(lf.Version).To(Equal(lockfile.CurrentVersion), "a failed embed must not leave a version 2 lock")
			_, ok := lf.Get(embedParentSkill)
			Expect(ok).To(BeFalse(), "a rejected install must not write a lock entry")
			_, ok = lf.Get(embedBaseSkill)
			Expect(ok).To(BeFalse(), "a rejected embed must not fall back to a sibling entry")
		})

		It("restores an embedded dependency the lock records as unsigned via sync", func() {
			projectRoot := makeE2EProjectRoot()
			projectSkillsDir := filepath.Join(projectRoot, ".claude", "skills")

			By("Pushing a base skill and a skill that embeds it")
			ociRegistry, baseRef, parentRef := pushEmbeddedPair(apiServer)
			baseDigest, err := crane.Digest(baseRef, crane.Insecure)
			Expect(err).ToNot(HaveOccurred())
			parentDigest, err := crane.Digest(parentRef, crane.Insecure)
			Expect(err).ToNot(HaveOccurred())

			By("Committing a version 2 lock that records both skills as unsigned")
			// E2E cannot produce keyless signatures, and an install never
			// records an unsigned embedded dependency, so the lock a project
			// would commit is written directly. Save applies the same
			// validation thv applies on load.
			root, err := lockfile.OpenRoot(projectRoot)
			Expect(err).ToNot(HaveOccurred())
			committed := &lockfile.Lockfile{
				Version: lockfile.EmbeddedVersion,
				Skills: []lockfile.Entry{{
					Name:              embedParentSkill,
					Version:           "0.1.0",
					Source:            parentRef,
					ResolvedReference: parentRef,
					Digest:            parentDigest,
					Unsigned:          true,
					Explicit:          true,
					Embedded: []lockfile.EmbeddedEntry{{
						Name:              embedBaseSkill,
						Path:              embedBaseSkill,
						Source:            baseRef,
						ResolvedReference: baseRef,
						Digest:            baseDigest,
						Unsigned:          true,
					}},
				}},
			}
			Expect(committed.Save(root)).To(Succeed())
			Expect(loadProjectLock(projectRoot).Version).To(Equal(lockfile.EmbeddedVersion))

			By("Checking the fresh checkout: nothing is installed yet")
			_, _, err = thvSkillCmd("sync", "--check", "--project-root", projectRoot).Run()
			Expect(err).To(HaveOccurred(), "the CI gate must not green-light a checkout with nothing installed")
			Expect(exitCodeOf(err)).To(Equal(2))

			By("Moving the base skill's tag to a new revision")
			// The registry keeps the first revision addressable by digest, so
			// only a sync that fetches the pinned digest restores it.
			Expect(buildAndPushSkill(apiServer, ociRegistry, embedBaseSkill,
				"A later revision of the base skill")).To(Equal(baseRef))
			movedDigest, err := crane.Digest(baseRef, crane.Insecure)
			Expect(err).ToNot(HaveOccurred())
			Expect(movedDigest).ToNot(Equal(baseDigest), "the tag must now point at a different manifest")

			By("Syncing the project")
			stdout, stderr, err := thvSkillCmd("sync", "--yes", "--project-root", projectRoot).Run()
			Expect(err).ToNot(HaveOccurred(), "stdout: %s\nstderr: %s", stdout, stderr)

			By("Verifying the dependency was restored inside the requiring skill")
			expectEmbeddedCopy(projectSkillsDir, embedParentSkill, embedBaseSkill)
			embeddedSkillMD := filepath.Join(projectSkillsDir, embedParentSkill, embedBaseSkill, "SKILL.embedded.md")
			restored, err := os.ReadFile(embeddedSkillMD)
			Expect(err).ToNot(HaveOccurred())
			Expect(string(restored)).To(ContainSubstring(embedBaseDescription),
				"sync must restore the pinned revision, not the one the tag moved to")

			lf := loadProjectLock(projectRoot)
			Expect(lf.Version).To(Equal(lockfile.EmbeddedVersion))
			entry, ok := lf.Get(embedParentSkill)
			Expect(ok).To(BeTrue())
			Expect(entry.Digest).To(Equal(parentDigest))
			Expect(entry.Unsigned).To(BeTrue())
			Expect(entry.ContentDigest).ToNot(BeEmpty())
			Expect(entry.Embedded).To(HaveLen(1))
			Expect(entry.Embedded[0].Name).To(Equal(embedBaseSkill))
			Expect(entry.Embedded[0].Digest).To(Equal(baseDigest), "sync must restore the pinned digest")
			Expect(entry.Embedded[0].Unsigned).To(BeTrue(), "sync must keep the recorded unsigned state")
			Expect(entry.Embedded[0].ContentDigest).ToNot(BeEmpty())
			_, ok = lf.Get(embedBaseSkill)
			Expect(ok).To(BeFalse(), "an embedded dependency has no top-level entry")

			By("Checking the project is now up to date")
			stdout, _ = thvSkillCmd("sync", "--check", "--project-root", projectRoot).ExpectSuccess()
			Expect(stdout).To(ContainSubstring(embedParentSkill))

			By("Deleting only the embedded copy, keeping the requiring skill's files")
			Expect(os.RemoveAll(filepath.Join(projectSkillsDir, embedParentSkill, embedBaseSkill))).To(Succeed())
			Expect(filepath.Join(projectSkillsDir, embedParentSkill, "SKILL.md")).To(BeARegularFile())
			_, _, err = thvSkillCmd("sync", "--check", "--project-root", projectRoot).Run()
			Expect(err).To(HaveOccurred(), "a missing embedded copy is drift")
			Expect(exitCodeOf(err)).To(Equal(2))

			By("Repairing the embedded copy with sync")
			stdout, stderr, err = thvSkillCmd("sync", "--yes", "--project-root", projectRoot).Run()
			Expect(err).ToNot(HaveOccurred(), "stdout: %s\nstderr: %s", stdout, stderr)
			expectEmbeddedCopy(projectSkillsDir, embedParentSkill, embedBaseSkill)
			restored, err = os.ReadFile(embeddedSkillMD)
			Expect(err).ToNot(HaveOccurred())
			Expect(string(restored)).To(ContainSubstring(embedBaseDescription))
			thvSkillCmd("sync", "--check", "--project-root", projectRoot).ExpectSuccess()

			By("Uninstalling the requiring skill")
			uninstallResp := uninstallScopedSkill(apiServer, embedParentSkill, projectRoot)
			defer uninstallResp.Body.Close()
			Expect(uninstallResp.StatusCode).To(Equal(http.StatusNoContent))
			Expect(filepath.Join(projectSkillsDir, embedParentSkill)).ToNot(BeAnExistingFile())

			lf = loadProjectLock(projectRoot)
			Expect(lf.Version).To(Equal(lockfile.CurrentVersion), "a project that embeds nothing goes back to version 1")
			Expect(lf.Skills).To(BeEmpty())
		})
	})

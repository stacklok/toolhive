// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package conventions

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

// alwaysLoadedBudget caps the bytes of agent instructions loaded into every
// session: CLAUDE.md plus every .claude/rules file without a paths: scope.
// Text in that set costs context on every task, so it must stay limited to
// what no test, lint, or type can check. Raise the budget only with evidence
// that the new text changes outcomes.
const alwaysLoadedBudget = 4096

// agentTextFiles lists the instruction files agents load: CLAUDE.md and every
// markdown file under .claude/.
func agentTextFiles(t *testing.T, root string) []string {
	t.Helper()
	files := []string{"CLAUDE.md"}
	err := filepath.WalkDir(filepath.Join(root, ".claude"), func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		// .claude/worktrees holds gitignored checkouts of other branches.
		if d.IsDir() && path == filepath.Join(root, ".claude", "worktrees") {
			return filepath.SkipDir
		}
		if !d.IsDir() && strings.HasSuffix(path, ".md") {
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			files = append(files, rel)
		}
		return nil
	})
	require.NoError(t, err)
	return files
}

var (
	backticked   = regexp.MustCompile("`([^`\\s]+)`")
	mdLinkTarget = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	repoPathLike = regexp.MustCompile(
		`^(\.claude|\.github|cmd|pkg|docs|deploy|test|hack|examples|skills|config|containers)/[A-Za-z0-9_./-]+$` +
			`|^[A-Za-z0-9_-]+\.(md|ya?ml|json|go)$`)
	declaration    = `(?m)^(func( \([^)]*\))? %[1]s\b|type %[1]s\b|\t?%[1]s\s*=|(var|const) %[1]s\b)`
	taskInvocation = regexp.MustCompile("`task (-d (\\S+) )?([a-z][a-z0-9-]*)")
	pkgSymbol      = regexp.MustCompile(`^(.+)\.([A-Z][A-Za-z0-9_]*)$`)
)

// TestAgentTextReferencesExist fails when instructions name a repository
// path or Task target that does not exist, which is how prose about code
// drifts from the code.
func TestAgentTextReferencesExist(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)

	tasks := map[string]map[string]bool{
		".":                taskNames(t, root, "Taskfile.yml"),
		"cmd/thv-operator": taskNames(t, root, "cmd/thv-operator/Taskfile.yml"),
	}
	basenames := map[string]bool{}
	for _, f := range trackedFiles(t, root) {
		basenames[filepath.Base(f)] = true
	}

	for _, file := range agentTextFiles(t, root) {
		data, err := os.ReadFile(filepath.Join(root, file))
		require.NoError(t, err)
		text := string(data)

		var refs []string
		for _, m := range backticked.FindAllStringSubmatch(text, -1) {
			refs = append(refs, m[1])
		}
		for _, m := range mdLinkTarget.FindAllStringSubmatch(text, -1) {
			target := m[1]
			if strings.Contains(target, "://") || strings.HasPrefix(target, "#") || !strings.ContainsAny(target, "./") {
				continue
			}
			resolved, err := filepath.Rel(root, filepath.Join(root, filepath.Dir(file), target))
			require.NoError(t, err)
			refs = append(refs, resolved)
		}
		for _, ref := range refs {
			path := normalizeRef(ref)
			switch {
			case path == "":
			case !strings.Contains(path, "/"):
				assert.True(t, basenames[path], "%s names file %q, which no tracked file is called", file, ref)
			case pkgSymbol.MatchString(path) && !strings.HasSuffix(path, ".go"):
				m := pkgSymbol.FindStringSubmatch(path)
				assert.True(t, declares(t, filepath.Join(root, m[1]), m[2]),
					"%s names %q, but package %s does not declare %s", file, ref, m[1], m[2])
			default:
				_, err := os.Stat(filepath.Join(root, path))
				assert.NoError(t, err, "%s names %q, which does not exist", file, ref)
			}
		}

		for _, m := range taskInvocation.FindAllStringSubmatch(text, -1) {
			dir := m[2]
			if dir == "" {
				dir = "."
			}
			names, ok := tasks[dir]
			if !assert.True(t, ok, "%s runs a task in unknown directory %q", file, dir) {
				continue
			}
			assert.True(t, names[m[3]], "%s names task %q, which %s/Taskfile.yml does not define", file, m[3], dir)
		}
	}
}

// normalizeRef returns the repository path a reference names, or "" when it
// is not a concrete path (globs, placeholders, URLs).
func normalizeRef(ref string) string {
	ref = strings.TrimRight(ref, ".,;:)")
	if i := strings.IndexByte(ref, '#'); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.IndexByte(ref, ':'); i >= 0 {
		ref = ref[:i]
	}
	if strings.ContainsAny(ref, "*<>{}$") || strings.Contains(ref, "...") || strings.HasPrefix(ref, "_") {
		return ""
	}
	if !repoPathLike.MatchString(ref) {
		return ""
	}
	return strings.TrimSuffix(ref, "/")
}

// taskNames lists the tasks a Taskfile defines, including those of flattened
// includes.
func taskNames(t *testing.T, root, taskfile string) map[string]bool {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, taskfile))
	require.NoError(t, err)
	var parsed struct {
		Includes map[string]struct {
			Taskfile string `yaml:"taskfile"`
			Flatten  bool   `yaml:"flatten"`
		} `yaml:"includes"`
		Tasks map[string]any `yaml:"tasks"`
	}
	require.NoError(t, yaml.Unmarshal(data, &parsed))
	names := make(map[string]bool, len(parsed.Tasks))
	for name := range parsed.Tasks {
		names[name] = true
	}
	for prefix, inc := range parsed.Includes {
		included := filepath.Join(filepath.Dir(taskfile), inc.Taskfile)
		for name := range taskNames(t, root, included) {
			if inc.Flatten {
				names[name] = true
			} else {
				names[prefix+":"+name] = true
			}
		}
	}
	return names
}

// declares reports whether the Go package in dir declares name.
func declares(t *testing.T, dir, name string) bool {
	t.Helper()
	re := regexp.MustCompile(fmt.Sprintf(declaration, regexp.QuoteMeta(name)))
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	require.NoError(t, err)
	for _, f := range files {
		data, err := os.ReadFile(f)
		require.NoError(t, err)
		if re.Match(data) {
			return true
		}
	}
	return false
}

// TestRuleScopesMatchFiles fails when a path-scoped rule's globs match no
// tracked file, which silently stops the rule from ever loading.
func TestRuleScopesMatchFiles(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	tracked := trackedFiles(t, root)

	rules, err := filepath.Glob(filepath.Join(root, ".claude/rules/*.md"))
	require.NoError(t, err)
	for _, rule := range rules {
		fm, _ := frontmatter(t, rule)
		paths, _ := fm["paths"].([]any)
		for _, p := range paths {
			glob, _ := p.(string)
			re := globRegexp(glob)
			matched := false
			for _, f := range tracked {
				if re.MatchString(f) {
					matched = true
					break
				}
			}
			assert.True(t, matched, "%s: paths glob %q matches no tracked file", filepath.Base(rule), glob)
		}
	}
}

// TestSkillAndAgentFrontmatter pins the metadata Claude Code needs to list a
// skill or subagent: a name matching its location and a description.
func TestSkillAndAgentFrontmatter(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)

	skills, err := filepath.Glob(filepath.Join(root, ".claude/skills/*/SKILL.md"))
	require.NoError(t, err)
	for _, skill := range skills {
		fm, _ := frontmatter(t, skill)
		dir := filepath.Base(filepath.Dir(skill))
		assert.Equal(t, dir, fm["name"], "%s: name must match its directory", skill)
		desc, _ := fm["description"].(string)
		assert.NotEmpty(t, desc, "%s: no description", skill)
		assert.LessOrEqual(t, len(desc), 1024, "%s: description over 1024 characters", skill)
	}

	agents, err := filepath.Glob(filepath.Join(root, ".claude/agents/*.md"))
	require.NoError(t, err)
	for _, agent := range agents {
		fm, _ := frontmatter(t, agent)
		assert.Equal(t, strings.TrimSuffix(filepath.Base(agent), ".md"), fm["name"], "%s: name must match its file", agent)
		desc, _ := fm["description"].(string)
		assert.NotEmpty(t, desc, "%s: no description", agent)
	}
}

// TestAlwaysLoadedTextBudget keeps the instructions loaded into every session
// within alwaysLoadedBudget.
func TestAlwaysLoadedTextBudget(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)

	info, err := os.Stat(filepath.Join(root, "CLAUDE.md"))
	require.NoError(t, err)
	total := int(info.Size())
	loaded := []string{"CLAUDE.md"}

	rules, err := filepath.Glob(filepath.Join(root, ".claude/rules/*.md"))
	require.NoError(t, err)
	for _, rule := range rules {
		fm, body := frontmatter(t, rule)
		if _, scoped := fm["paths"]; scoped {
			continue
		}
		total += len(body)
		loaded = append(loaded, filepath.Base(rule))
	}
	assert.LessOrEqual(t, total, alwaysLoadedBudget,
		"always-loaded agent instructions (%s) are %d bytes; move checkable rules into lints or tests",
		strings.Join(loaded, ", "), total)
}

func frontmatter(t *testing.T, path string) (map[string]any, []byte) {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	fm := map[string]any{}
	if !bytes.HasPrefix(data, []byte("---\n")) {
		return fm, data
	}
	end := bytes.Index(data[4:], []byte("\n---"))
	require.GreaterOrEqual(t, end, 0, "%s: unterminated frontmatter", path)
	require.NoError(t, yaml.Unmarshal(data[4:4+end], &fm), path)
	return fm, data[4+end+4:]
}

func trackedFiles(t *testing.T, root string) []string {
	t.Helper()
	cmd := exec.Command("git", "ls-files")
	cmd.Dir = root
	out, err := cmd.Output()
	require.NoError(t, err)
	return strings.Split(strings.TrimSpace(string(out)), "\n")
}

// globRegexp translates the gitignore-style globs Claude Code accepts in
// paths: (with ** spanning directories) into an anchored regexp.
func globRegexp(glob string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	if !strings.Contains(glob, "/") {
		// Like gitignore, a pattern without a slash matches at any depth.
		b.WriteString("(.*/)?")
	}
	for i := 0; i < len(glob); i++ {
		switch c := glob[i]; {
		case strings.HasPrefix(glob[i:], "**/"):
			b.WriteString("(.*/)?")
			i += 2
		case strings.HasPrefix(glob[i:], "**"):
			b.WriteString(".*")
			i++
		case c == '*':
			b.WriteString("[^/]*")
		case c == '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}

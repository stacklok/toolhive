// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package conventions

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

// alwaysLoadedBudget caps the bytes of agent instructions loaded into every
// session: CLAUDE.md, every .claude/rules file without a paths: scope, and
// the descriptions of subagents and model-invocable skills, which Claude Code
// lists up front. Text in that set costs context on every task, so it must
// stay limited to what no test, lint, or type can check. Raise the budget only
// with evidence that the new text changes outcomes.
const alwaysLoadedBudget = 4096

// agentTextFiles lists the instruction files agents load, as slash-separated
// repository paths: CLAUDE.md and every markdown file under .claude/. It asks
// git, so ignored trees such as Claude Code worktrees (.claude/worktrees/) are
// skipped while new, untracked files are still checked.
func agentTextFiles(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	for _, f := range gitFiles(t, root, "--cached", "--others", "--exclude-standard", "--", "CLAUDE.md", ".claude") {
		// An unstaged delete stays in the index; skip what is gone from disk.
		if strings.HasSuffix(f, ".md") && exists(root, f) {
			files = append(files, f)
		}
	}
	return files
}

var (
	backticked   = regexp.MustCompile("`([^`\\s]+)`")
	mdLinkTarget = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	repoPathLike = regexp.MustCompile(
		`^(\.claude|\.github|cmd|pkg|docs|deploy|test|hack|examples|skills|config|containers)/[A-Za-z0-9_./-]+$` +
			`|^[A-Za-z0-9_-]+\.(md|ya?ml|json|go)$`)
	declaration    = `(?m)^(func( \([^)]*\))? %[1]s\b|type %[1]s\b|\t?%[1]s\s*=|(var|const) %[1]s\b)`
	taskInvocation = regexp.MustCompile("`task (-d (\\S+) )?([a-z][a-z0-9:-]*[a-z0-9])")
	pkgSymbol      = regexp.MustCompile(`^(.+)\.([A-Z][A-Za-z0-9_]*)$`)
	// agentMention matches a backticked name next to the word agent or
	// subagent, or a subagent_type value: the ways text names a subagent.
	agentMention = regexp.MustCompile(
		"`([a-z][a-z0-9-]*)` (?:sub)?agent\\b|\\b(?:sub)?agent `([a-z][a-z0-9-]*)`|subagent_type\\W+([a-z][a-z0-9-]*)")
)

// builtinAgents are the subagent types Claude Code provides without a file
// under .claude/agents/.
var builtinAgents = map[string]bool{"general-purpose": true, "Explore": true, "Plan": true}

// TestAgentTextReferencesExist fails when instructions name a repository
// path, Task target, or subagent that does not exist, which is how prose about
// code drifts from the code.
func TestAgentTextReferencesExist(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)

	tasks := map[string]map[string]bool{
		".":                taskNames(t, root, "Taskfile.yml"),
		"cmd/thv-operator": taskNames(t, root, "cmd/thv-operator/Taskfile.yml"),
	}
	basenames := map[string]bool{}
	for _, f := range trackedFiles(t, root) {
		basenames[path.Base(f)] = true
	}
	agents := map[string]bool{}
	for _, f := range agentFiles(t, root) {
		agents[strings.TrimSuffix(filepath.Base(f), ".md")] = true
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
			refs = append(refs, path.Join(path.Dir(file), target))
		}
		for _, ref := range refs {
			target := normalizeRef(ref)
			switch {
			case target == "":
			case !strings.Contains(target, "/"):
				assert.True(t, basenames[target], "%s names file %q, which no tracked file is called", file, ref)
			case exists(root, target):
			case pkgSymbol.MatchString(target) && !strings.HasSuffix(target, ".go"):
				m := pkgSymbol.FindStringSubmatch(target)
				assert.True(t, declares(t, filepath.Join(root, m[1]), m[2]),
					"%s names %q, but package %s does not declare %s", file, ref, m[1], m[2])
			default:
				assert.Fail(t, "missing reference", "%s names %q, which does not exist", file, ref)
			}
		}

		for _, m := range agentMention.FindAllStringSubmatch(text, -1) {
			name := m[1] + m[2] + m[3]
			assert.True(t, agents[name] || builtinAgents[name],
				"%s names subagent %q, which is neither built in nor defined under .claude/agents/", file, name)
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
// tracked file, which silently stops the rule from ever loading. There are no
// rules today; it guards any rule added later.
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

	// Claude Code lists every subagent, and every skill Claude may invoke
	// itself, by name and description in each session.
	agents, err := filepath.Glob(filepath.Join(root, ".claude/agents/*.md"))
	require.NoError(t, err)
	skills, err := filepath.Glob(filepath.Join(root, ".claude/skills/*/SKILL.md"))
	require.NoError(t, err)
	for _, file := range append(agents, skills...) {
		fm, _ := frontmatter(t, file)
		if userOnly, _ := fm["disable-model-invocation"].(bool); userOnly {
			continue
		}
		name, _ := fm["name"].(string)
		desc, _ := fm["description"].(string)
		total += len(name) + len(desc)
		loaded = append(loaded, name)
	}
	assert.LessOrEqual(t, total, alwaysLoadedBudget,
		"always-loaded agent instructions (%s) are %d bytes; move checkable rules into lints or tests",
		strings.Join(loaded, ", "), total)
}

func frontmatter(t *testing.T, file string) (map[string]any, []byte) {
	t.Helper()
	data, err := os.ReadFile(file)
	require.NoError(t, err)
	data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	fm := map[string]any{}
	if !bytes.HasPrefix(data, []byte("---\n")) {
		return fm, data
	}
	end := bytes.Index(data[4:], []byte("\n---"))
	require.GreaterOrEqual(t, end, 0, "%s: unterminated frontmatter", file)
	require.NoError(t, yaml.Unmarshal(data[4:4+end], &fm), file)
	return fm, data[4+end+4:]
}

func trackedFiles(t *testing.T, root string) []string {
	t.Helper()
	return gitFiles(t, root)
}

// agentFiles lists the subagent definitions under .claude/agents/.
func agentFiles(t *testing.T, root string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(root, ".claude", "agents", "*.md"))
	require.NoError(t, err)
	return files
}

// gitFiles runs git ls-files with args and returns slash-separated paths.
func gitFiles(t *testing.T, root string, args ...string) []string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"ls-files"}, args...)...)
	cmd.Dir = root
	out, err := cmd.Output()
	require.NoError(t, err)
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

// exists reports whether the slash-separated repository path exists.
func exists(root, rel string) bool {
	_, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel)))
	return err == nil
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

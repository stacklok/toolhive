# Skills System

The skills system lets ToolHive discover, build, distribute, install, and manage **Agent Skills** for AI coding assistants like Claude Code. Skills are not MCP servers -- they are markdown-based instructions (SKILL.md files) that extend an AI assistant's capabilities, packaged and distributed as OCI artifacts through the same registry infrastructure that serves MCP servers.

## Why This Exists

MCP servers provide tools and resources that AI assistants can call. Skills fill a different gap: they provide **instructions and knowledge** that shape how an AI assistant approaches tasks. A skill might teach Claude Code how to review PRs in your organization's style, how to run your test suite, or how to follow your team's coding conventions.

Without ToolHive's skill system, teams would need to manually copy SKILL.md files between machines, track versions by hand, and have no central catalog for discovery. ToolHive brings the same managed lifecycle to skills that it already provides for MCP servers: a registry for discovery, OCI for distribution, scoped installation, and multi-client support.

**Key design decision:** Skills and MCP servers are separate systems that share infrastructure (registry, groups, OCI distribution) but have distinct purposes, formats, and lifecycles.

| Aspect | Skills | MCP Servers |
|--------|--------|-------------|
| **Purpose** | Agent instructions and knowledge | Remote tools and resources |
| **Protocol** | Agent Skills spec (SKILL.md) | Model Context Protocol (JSON-RPC) |
| **Format** | Markdown with YAML frontmatter | Container images or remote endpoints |
| **Runtime** | Read by AI client at prompt time | Executed as running processes |
| **Distribution** | OCI artifacts (tar.gz layers) | Container images |

## Architecture

```mermaid
graph TB
    subgraph "Skill Sources"
        OCI[OCI Registry<br/>ghcr.io, Docker Hub]
        Git[Git Repository<br/>git://github.com/org/repo]
        Local[Local Directory<br/>SKILL.md + files]
        RegistryAPI[Registry API<br/>Skill Catalog]
    end

    subgraph "ToolHive Skills Service"
        SVC[SkillService<br/>pkg/skills/skillsvc]
        Lookup[SkillLookup<br/>Registry name resolution]
        GitRes[GitResolver<br/>Git clone + extract]
        OCIClient[OCI Registry Client<br/>Pull/push artifacts]
        Packager[SkillPackager<br/>Build OCI artifacts]
        Installer[Installer<br/>Extract + validate]
        Store[SkillStore<br/>SQLite persistence]
    end

    subgraph "Client Filesystem"
        UserSkills["~/.claude/skills/<br/>(user scope)"]
        ProjectSkills[".claude/skills/<br/>(project scope)"]
    end

    subgraph "Access Layer"
        CLI[thv skill CLI]
        API[REST API<br/>/api/v1beta/skills]
        HTTPClient[Skills HTTP Client]
    end

    OCI --> OCIClient
    Git --> GitRes
    RegistryAPI --> Lookup
    Local --> Packager

    CLI --> SVC
    API --> SVC
    HTTPClient --> API

    SVC --> Lookup
    SVC --> GitRes
    SVC --> OCIClient
    SVC --> Packager
    SVC --> Installer
    SVC --> Store

    Installer --> UserSkills
    Installer --> ProjectSkills

    style SVC fill:#90caf9,stroke:#1565c0,stroke-width:2px
    style Store fill:#e3f2fd
    style UserSkills fill:#c8e6c9,stroke:#2e7d32,stroke-width:2px
    style ProjectSkills fill:#c8e6c9,stroke:#2e7d32,stroke-width:2px
    style CLI fill:#fff9c4
    style API fill:#fff9c4
```

## Core Concepts

### SKILL.md Format

A skill is defined by a `SKILL.md` file with YAML frontmatter and a markdown body:

```markdown
---
name: code-review
description: Reviews code for best practices and security patterns
version: 1.0.0
allowed-tools: Read Glob Grep
toolhive.requires: ghcr.io/org/base-skill:v1
license: Apache-2.0
compatibility: claude-code >= 1.0
metadata:
  author: team-name
---

# Code Review Skill

Instructions for how the AI assistant should perform code reviews...
```

**Frontmatter fields:**

| Field | Required | Description |
|-------|----------|-------------|
| `name` | Yes | 2-64 chars; lowercase alphanumeric and hyphens; must start and end with alphanumeric; no consecutive hyphens |
| `description` | Yes | Human-readable description (max 1024 chars) |
| `version` | No | Semantic version |
| `allowed-tools` | No | Space or comma-delimited tool names |
| `toolhive.requires` | No | OCI references for skill dependencies |
| `toolhive.requires-mode` | No | How `toolhive.requires` dependencies are installed: `sibling` (default) or `embedded`; see [Embedded dependencies](#embedded-dependencies) |
| `license` | No | SPDX license identifier |
| `compatibility` | No | Client compatibility string (max 500 chars) |
| `metadata` | No | Arbitrary string-keyed, string-valued metadata |

**Implementation:** `pkg/skills/types.go` (SkillFrontmatter), `pkg/skills/parser.go`, `pkg/skills/validator.go`

### Installation Scopes

Skills install to one of two scopes:

**User scope** (`~/.claude/skills/<skill-name>/SKILL.md`):
- Available across all projects for the current user
- Default scope when no `--scope` flag is provided
- Useful for general-purpose skills (code review, testing, etc.)

**Project scope** (`<project-root>/.claude/skills/<skill-name>/SKILL.md`):
- Available only within a specific project
- Requires `--project-root` or auto-detected git root
- Useful for project-specific conventions and workflows

**Implementation:** `pkg/skills/types.go` (Scope, PathResolver)

### Multi-Client Support

Skills can be installed for multiple AI clients simultaneously. Each client has its own skill directory structure, so installing a skill for `claude-code` places files differently than for `cursor`.

```bash
# Install for all skill-supporting clients (default)
thv skill install code-review

# Install for specific clients
thv skill install code-review --clients claude-code
```

The `PathResolver` interface maps (client, skill-name, scope, project-root) to the correct filesystem path for each client.

**Implementation:** `pkg/skills/types.go` (PathResolver), `pkg/client/`

## Skill Lifecycle

### 1. Discovery

Skills are discovered through the registry system:

- **Registry API**: The `SkillsClient` queries the ToolHive Registry API at `/v0.1/x/dev.toolhive/skills` with pagination and search support.
- **Browsing API**: The `GET /registry/{name}/v0.1/x/dev.toolhive/skills` endpoint on the local API server exposes skills from the configured registry provider.
- **Local catalog**: The embedded registry includes curated skills.

**Implementation:** `pkg/registry/api/skills_client.go` (SkillsClient), `pkg/api/v1/registry_v01_skills.go`

### 2. Building

Build a local skill directory into an OCI artifact:

```bash
thv skill build ./my-skill/                                     # Stored as my-skill:latest
thv skill build ./my-skill/ --tag v1.0.0                        # Bare tag scoped to my-skill:v1.0.0
thv skill build ./my-skill/ --tag my-skill:v1.0.0               # Local name:tag reference
thv skill build ./my-skill/ --tag org/my-skill:v1.0.0           # Local org/name:tag reference
thv skill build ./my-skill/ --tag ghcr.io/org/my-skill:v1.0.0   # Registry-qualified reference
```

**Build process:**
1. Validate the local path and `--tag` syntax fail-fast via `pkg/oci` (digest references are rejected on build)
2. Load and parse `SKILL.md` from the directory and validate the skill definition (name, frontmatter, filesystem safety)
3. Package all files into a tar.gz OCI layer
4. Resolve the target tag via `pkg/oci`: omitted `--tag` defaults to `<skill-name>:latest`, bare tags scope to `<skill-name>:<tag>`, and tag-less references with `/` default to `:latest`
5. Guard against cross-skill collisions: retagging the same skill overwrites silently (including over an unmarked pull-cache entry at a registry-qualified reference), while overwriting a tag belonging to a different skill, an unknown/non-skill artifact, or an unmarked non-registry tag fails with HTTP `409 Conflict` unless `--force` is passed
6. Store in the local OCI store stamped with `dev.stacklok.toolhive.local-build`

> **Legacy bare-tag migration note:** Previously, bare tags (such as `--tag v1.0.0` or an omitted `--tag`) were stored unscoped as `v1.0.0` or `my-skill` in the shared local store. Existing legacy bare-tagged builds remain listable in `thv skill builds`, removable via `thv skill builds remove`, and resolvable via fallback lookup during plain-name `thv skill install`; all new builds are written in the scoped `<name>:<tag>` format.

**Implementation:** `pkg/oci` (`ref.go`, `local_build.go`), `pkg/skills/skillsvc/build.go` (Build), `toolhive-core/oci/skills` (SkillPackager)

### 3. Publishing

Push a locally-built artifact to a remote OCI registry:

```bash
thv skill push ghcr.io/org/my-skill:v1.0.0
```

`push` requires a registry-qualified reference (with an explicit registry host); bare tags and registry-less local references (`my-skill:v1.0.0`, `org/my-skill:v1.0.0`) are rejected with HTTP `400` rather than implicitly targeting Docker Hub.

**Implementation:** `pkg/skills/skillsvc/build.go` (Push), `toolhive-core/oci/skills` (RegistryClient)

**Signing:** Every push is signed by default — the RFC THV-0080 trust model
has no unsigned publish path. `thv skill push` requires exactly one of three
mutually exclusive choices:

- `--key <path>`: sign with a cosign private key (`COSIGN_PASSWORD`
  decrypts encrypted keys, read server-side by `thv serve`, which performs
  the signing). This is accepted only through automatic local server
  discovery: the owner-protected discovery file supplies a separate random
  capability that the CLI sends with the key-bearing request. Loopback or IPC
  transport alone is not authorization, because a public reverse proxy can
  make an untrusted caller appear local. Remote and manually configured API
  URLs must use keyless signing instead.
- `--identity-token <token-or-path>`: sign keylessly. The CLI acquires an
  OIDC identity token and forwards it in the push request; the server
  exchanges it with Fulcio for a short-lived certificate, signs, and records
  a Rekor transparency-log entry (`toolhive-core/container/signer`). The
  server never handles long-lived credentials — only the already-acquired,
  short-lived token.
- `--no-sign`: push unsigned. Consumers installing project-scoped need an
  explicit unsigned exception.

When none of the three is given, `pkg/skills/identitytoken` runs an
acquisition ladder before the push request is made, so a failure here never
leaves an unsigned artifact published:

1. A GitHub Actions ambient OIDC token, when the job has
   `permissions: id-token: write` (`ACTIONS_ID_TOKEN_REQUEST_URL` /
   `_TOKEN`, scoped to the `sigstore` audience).
2. Otherwise, on an interactive terminal only: a y/N prompt, then a browser
   sign-in against the public-good Sigstore OAuth instance
   (`oauth2.sigstore.dev`).
3. If neither yields a token (non-interactive with no ambient token, or the
   prompt declined): the push fails with an actionable error naming all
   three signing choices, never silently unsigned.

`--key` and `--identity-token` are mutually exclusive; the identity token,
once resolved, is always forwarded even alongside `--key` so the server
reports the conflict rather than the client silently picking one.

**Push happens before signing.** `skillsvc.Push` uploads the artifact to the
registry first, then signs it and attaches the signature manifest. A signing
failure therefore returns an error *after* the artifact is already published,
leaving it live and unsigned in the registry — the acquisition ladder above
narrows the window (a missing credential fails before anything is pushed) but
does not close it, since Fulcio and Rekor can still fail once the upload has
happened. Recovering means re-running the push, which re-signs the same
digest. This ordering predates keyless signing and is unchanged by it;
consumers are protected by the install-side requirement for a valid
signature, not by the publisher's ordering.

**In CI:** both skills workflows call the `skills-publish` action from
[StacklokLabs/toolhive-actions](https://github.com/StacklokLabs/toolhive-actions),
pinned by commit, with a `thv` built from the checkout. The action finds every
directory under `skills/` with a `SKILL.md`. A directory without one is
skipped with a warning annotation rather than failing the job, so a skill whose
`SKILL.md` is missing or misnamed goes unpublished while the job stays green.
The action validates each skill it finds (an error stops the job before
anything is built), builds it once per tag, and with `push: 'true'` pushes and
signs one tag at a time across all skills, so `latest` moves only after the
release tag is published for every skill. Release pushes
(`.github/workflows/skills-publish.yml`, called only from `releaser.yml`) pass
no signing flags at all, so the ambient rung of the ladder signs them with the
job's OIDC token. That needs `id-token: write` on both the reusable
workflow's job *and* the calling job — GitHub caps a reusable workflow's
permissions at what its caller declares, so granting it in only one place
silently yields no token, and the action fails before building anything.

The signer identity is the path of that reusable workflow, not of the action
it calls, so the file must keep its name and location. The action also refuses
to push unless `thv version` reports v0.48.0 or later; a plain `go build`
reports a development version, so the publish workflow stamps the release tag
into the binary with `-ldflags`, as the Taskfile and goreleaser do.

Building is a separate workflow (`skills-build.yml`, called from
`run-on-pr.yml` and `run-on-main.yml`) that runs the same action with
`push: 'false'`, publishes nothing, and holds neither `packages: write` nor
`id-token: write`. The split is the reason those permissions exist in one
place only: the build executes repository code — `thv serve`,
`thv skill validate` and `thv skill build` — which on a pull request is code
from the pull request itself, and GitHub validates a called workflow's
permissions against its caller's statically, so a single workflow behind a
`push:` input would have forced every caller to grant the union regardless.

Interoperability with the wider Sigstore ecosystem is covered separately by
`.github/workflows/skills-keyless-signing-e2e.yml`, which signs a throwaway
skill against Sigstore's *staging* Fulcio and Rekor (via the
`TOOLHIVE_SIGSTORE_FULCIO_URL` / `TOOLHIVE_SIGSTORE_REKOR_URL` overrides read
by `thv serve`) and then verifies it with stock `cosign verify` rather than
ToolHive's own verifier — so a signature that only ToolHive can read fails
the job. It runs post-merge on `main` only, and is non-blocking: staging
carries no SLO guarantee and re-signs its TUF metadata every few days, so its
outages are reported without gating anything.

It is deliberately not wired into `run-on-pr.yml`. Minting the ambient OIDC
token needs `id-token: write`, and the job builds and runs repository code to
use it — which on a pull request is code from the pull request. That code
could not impersonate the release signer (a different workflow path yields a
different certificate SAN, and lock provenance pins the path), but it could
mint a token for any *other* audience from the request variables in its
environment. Running it only on merged code keeps that capability out of
reach; to exercise it on a branch, dispatch the "Main build" workflow there.

### 4. Installation

```bash
thv skill install code-review                                   # By name (local store, then registry)
thv skill install my-skill:v1.0.0                               # Local build by name:tag
thv skill install org/my-skill:v1.0.0                           # Local build by org/name:tag
thv skill install ghcr.io/org/skill:v1.0.0                      # By registry-qualified OCI reference
thv skill install git://github.com/org/repo@v1#skills/my-skill  # From git
```

**Installation flow:**

```mermaid
flowchart TD
    A[Install Request] --> B{Reference Type?}
    B -->|git://| C[Git Resolver]
    B -->|Local ref| I[Use local artifact]
    B -->|Registry OCI ref| D[OCI Pull]
    B -->|Plain name| E[Local Store / Registry Lookup]

    C --> F[Clone repo with timeout]
    F --> G[Extract skill files]

    E --> H{Found in local store?}
    H -->|Yes| I
    H -->|No| J[Query registry/index]
    J --> D

    D --> K[Pull from registry]
    K --> L[Decompress + extract tar.gz]
    G --> L

    I --> L

    L --> M[Validate: no symlinks, path traversal]
    M --> N[Sanitize permissions]
    N --> O[Write to client skill directory]
    O --> P[Create DB record]
    P --> Q{Group specified?}
    Q -->|Yes| R[Add to group]
    Q -->|No| S[Done]
    R --> S

    style A fill:#e3f2fd
    style S fill:#c8e6c9
    style M fill:#fff3e0
    style N fill:#fff3e0
```

**Key details:**

1. **Reference parsing (`pkg/oci`)**: The service classifies the source string into four forms:
   - Starts with `git://` -> git resolver
   - Registry-less OCI reference (`name:tag`, `org/name[:tag]`, first `/`-segment has no `.` or `:` and is not `localhost`) -> local OCI store only (returns `404` on miss; tag-less `org/name` falls back to the registry catalog when absent locally)
   - Registry-qualified OCI reference (`ghcr.io/org/skill:v1`, `localhost:5000/skill:v1`, `@sha256:...`) -> remote OCI pull (never shadowed by local builds)
   - Plain name -> local OCI store (`<name>:latest`, legacy bare `<name>`, or local-build scan), then registry catalog lookup

   > **Explicit registry host requirement:** References without an explicit registry host (such as `org/skill:v1`) are no longer expanded implicitly to Docker Hub (`index.docker.io`). To pull from Docker Hub, specify the host explicitly (`docker.io/org/skill:v1` or `index.docker.io/org/skill:v1`). Registry catalog entries whose OCI package identifier omits a registry host are rejected with HTTP `422`. Pre-existing lockfile entries with an unqualified `resolvedReference` still restore via `sync`, while `upgrade` re-resolves unqualified `source` values locally instead of pulling from Docker Hub.

2. **Mutation locking**: User-scoped operations use a per-skill mutex.
   Project-scoped `install`, `uninstall`, `sync`, and `upgrade` operations share
   a transaction keyed by the canonical project root. Bounded mutex stripes
   coordinate service instances within a process, and a stable advisory lock
   file in the ToolHive state directory coordinates processes that share that
   state. The transaction covers resolution, extraction, persistence,
   dependency changes, and compensation.

3. **Supply chain validation**: For OCI installs, the skill name in the artifact must match the repository name in the reference. Git installs have no such check for a new skill, so a repository may declare a `SKILL.md` name that differs from its own name. When a git install would replace an installed skill whose record has no recorded source (so the source rule below has nothing to compare), the `name` in `SKILL.md` must match the last segment of the `#path` fragment, or the repository name when there is no fragment, compared case-insensitively; a skill resolved from the registry catalog must instead match the catalog entry's name. A mismatch fails with HTTP `422` unless `--force` is set.

4. **Replacing an installed skill**: Installing a skill that is already installed with different content is an upgrade only when the new content comes from the source the skill was installed from: the same git repository and path (any branch, tag, or commit), the same OCI registry and repository (any tag or digest), or the local OCI store. A local build (a registry-less tag, or a registry-qualified tag the store marks as a local build) may replace any skill installed from OCI, since it is the user's own build; a skill installed from a registry-less local tag is replaced only by another local build. Content from any other source, including a `toolhive.requires` dependency, fails with HTTP `409 Conflict` and leaves the installed skill untouched; pass `--force` to replace it. This holds even when the content is identical (the same git commit or OCI digest, as a fork or mirror would serve), so adding clients or reinstalling cannot change the source a skill was installed from. A forced replacement rewrites the skill in every client directory and records the new source, even when the content is identical. `--force` on a parent does not apply to its dependencies: a dependency installed from another source must be replaced by installing it on its own with `--force`, and two skills in one install that require the same dependency name from different sources also fail with `409`. `sync` and `upgrade` follow the lock file instead, and `upgrade` applies its own repository-change check (`--allow-ref-change`).

5. **Client targeting**: When no `--clients` flag is provided, all skill-supporting clients detected on the host are targeted by default. Specify `--clients claude-code` to target a particular client.

**Implementation:** `pkg/skills/skillsvc/install.go` (Install)

### 5. Uninstallation

```bash
thv skill uninstall code-review
```

Removes the skill files from the filesystem, deletes the database record, and removes the skill from all groups.

**Implementation:** `pkg/skills/skillsvc/uninstall.go` (Uninstall), `pkg/groups/skills.go` (RemoveSkillFromAllGroups)

## Git-Based Skill Resolution

Skills can be installed directly from git repositories using the `git://` scheme:

```
git://github.com/org/repo                    # Repo root, default branch
git://github.com/org/repo@v1.0.0             # Specific tag
git://github.com/org/repo#skills/my-skill    # Subdirectory
git://github.com/org/repo@main#skills/my-skill  # Branch + subdirectory
```

**Resolution process:**
1. Parse the git reference (host, repo, ref, path)
2. Resolve authentication (`GITHUB_TOKEN` for github.com, `GITLAB_TOKEN` for gitlab.com — both host-scoped to prevent credential exfiltration; otherwise `GIT_TOKEN`, scoped by `GIT_TOKEN_HOSTS` — see [Git token scoping](#git-token-scoping))
3. Clone the repository (2-minute timeout; shallow clone when a branch or tag is specified)
4. Extract the skill directory files
5. Validate and install as normal

**Security:** The resolver validates hosts against SSRF (no localhost, no private IPs, no numeric host names such as `127.1` or `2130706433`, unless in dev mode), validates refs against shell injection, and rejects path traversal.

#### Git token scoping

ToolHive picks the first token that applies to the clone's host: `GITHUB_TOKEN`
for github.com, `GITLAB_TOKEN` for gitlab.com, then `GIT_TOKEN`. `GIT_TOKEN`
is therefore also used for github.com or gitlab.com when `GITHUB_TOKEN` or
`GITLAB_TOKEN` is unset.

Set `GIT_TOKEN_HOSTS` to the comma-separated hostnames it belongs to (for
example `GIT_TOKEN_HOSTS=git.example.com,gitea.internal`): the token is then
sent only to those hosts, matched exactly and case-insensitively on the
hostname, never as a suffix. A port in an entry is ignored. A value with no usable entry (such as `,`) sends
the token to no host.

When `GIT_TOKEN_HOSTS` is unset, `GIT_TOKEN` is still sent to every host a
clone contacts, as it always has been, and ToolHive logs a WARN the first time
it sends the token to each host, naming the host and asking for
`GIT_TOKEN_HOSTS`. A future release will stop sending `GIT_TOKEN` when
`GIT_TOKEN_HOSTS` is unset.

If you rely on `GIT_TOKEN` for github.com or gitlab.com, include that host in
`GIT_TOKEN_HOSTS` (for example `GIT_TOKEN_HOSTS=github.com,git.example.com`),
or set `GITHUB_TOKEN` or `GITLAB_TOKEN` instead; otherwise clones from it run
without authentication. `GITHUB_TOKEN` and `GITLAB_TOKEN` are unaffected by
`GIT_TOKEN_HOSTS`.

**Implementation:** `pkg/skills/gitresolver/`

## Storage

Skill installation records are persisted in SQLite across four tables. The `entries` table is a shared parent for all entry types (skills share it with future entry kinds); `installed_skills` holds skill-specific columns and references `entries` via a foreign key; `oci_tags` is reserved for caching OCI reference-to-digest mappings but is not currently populated:

```
entries table
├── id             (INTEGER PRIMARY KEY)
├── entry_type     (TEXT, e.g. "skill")
├── name           (TEXT, skill name)
├── created_at     (TEXT, ISO 8601)
├── updated_at     (TEXT, ISO 8601)
└── UNIQUE(entry_type, name)

installed_skills table
├── id             (INTEGER PRIMARY KEY)
├── entry_id       (FK → entries.id, CASCADE delete)
├── scope          (user | project)
├── project_root   (path, empty for user scope)
├── reference      (OCI ref or git URL)
├── tag            (OCI tag)
├── digest         (OCI digest for upgrade detection)
├── version        (semantic version)
├── description    (TEXT)
├── author         (TEXT)
├── tags           (BLOB, JSONB-encoded []string)
├── client_apps    (BLOB, JSONB-encoded []string)
├── status         (installed | pending | failed)
├── installed_at   (TEXT, ISO 8601)
├── managed        (INTEGER, 0/1 — tracked in the project's toolhive.lock.yaml; see below)
└── UNIQUE(entry_id, scope, project_root)

skill_dependencies table
├── installed_skill_id  (FK → installed_skills.id, CASCADE delete)
├── dep_name            (TEXT)
├── dep_reference       (OCI ref)
├── dep_digest          (TEXT)
└── PRIMARY KEY(installed_skill_id, dep_reference)

oci_tags table (reserved; not currently populated)
├── reference  (TEXT, PRIMARY KEY — OCI reference string)
└── digest     (TEXT NOT NULL — content digest)
```

**Implementation:** `pkg/storage/sqlite/skill_store.go`, `pkg/storage/interfaces.go` (SkillStore), `pkg/storage/sqlite/migrations/001_create_entries_and_skills.sql`, `003_add_managed_flag.sql`

## Project Lock File

RFC [THV-0080](https://github.com/stacklok/toolhive-rfcs/blob/main/toolhive/THV-0080-skills-lock-file.md) adds a project-level `toolhive.lock.yaml`, committed at the project root, that pins the exact content of every project-scoped skill install — the same guarantee `package-lock.json`, `Cargo.lock`, and `go.sum` provide elsewhere. Two teammates (or a CI runner) cloning the same repo restore identical skill content via `thv skill sync`, rather than whatever the source currently resolves to.

**Trust model, stated plainly:** project-scoped installs are verified against Sigstore signatures, and the lock file records the trust decisions those verifications produce. On first install of a signed skill the observed signer identity is recorded (trust on first use) as the entry's `provenance:` block and **displayed to the user**; every later install, sync, and upgrade enforces that identity *inside* the Sigstore verification policy — OCI artifacts through their attached signature bundles, git commits through gitsign signature-and-chain verification (currently `provisional: true`: the transparency-log proof of signing time is not yet validated, so the replay window is unbounded until that lands). Sync additionally re-verifies each entry's stored signature bundle offline (embedded trust root, no network) before counting it current, and upgrade refuses to move to an artifact signed by a different identity without an explicit `--allow-signer-change`. An unsigned candidate is not a signer change but a failure (`unsigned-rejected`): upgrade has no unsigned-consent flag, and `--allow-signer-change` re-verifies from scratch, which an unsigned artifact still fails, so the failure names the project-scoped reinstall with `--allow-unsigned` that records the exception explicitly.

**First install need not be blind.** When a skill resolves through the registry/catalog (a plain name like `thv skill install code-review`, not a direct OCI or git reference) and that catalog entry declares an expected `provenance` (`toolhive-core`'s `registry.Skill.Provenance`, RFC THV-0080 follow-up [#6310](https://github.com/stacklok/toolhive/issues/6310)), the very first project-scoped install is checked against it instead of unconditionally trusting whatever the artifact's signature says. Each non-empty supported field constrains independently; an empty or absent catalog provenance preserves ordinary trust on first use. For multi-signed OCI artifacts, every cryptographically valid signature is considered until one satisfies all declared constraints. A lock entry, including a legacy entry with no recorded trust state, always takes precedence over the catalog — the catalog only fills the gap before any trust decision has been recorded. User-scoped installs do not use project lock-file verification and therefore do not apply catalog provenance.

Catalog constraints the skill verifier cannot enforce are refused rather than silently skipped. Attestations are not yet compared, and `sigstore_url` selects trust material in the registry schema while the skill verifier currently uses its embedded public-good trust root. A non-empty `sigstore_url` or any declared `attestation` therefore fails a true first project install; existing lock entries remain authoritative.

The Sigstore policy alone is not the whole guarantee: its SAN match deliberately leaves the signing workflow's git ref unpinned (`(@.*)?$`), so identity alone is satisfied by "the right workflow, on any branch." Two additional certificate fields — the git ref the signing workflow ran on and the runner class it executed in (`repositoryRef:`/`runnerEnvironment:` in `provenance:`) — are enforced separately, after the Sigstore policy succeeds, against the certificate's Fulcio extensions. An entry recorded before these fields existed, or a certificate that carries neither (a signer outside CI), is unconstrained on that field — never a wildcard match once something IS recorded. Install, sync, and upgrade all require the recorded ref and runner class to match exactly, with no automatic allowance for any kind of change, ref rotation included: an earlier version of this guard let a recorded tag ref rotate to any other tag ref automatically, reasoning that a release workflow signs each version on its own tag, but review found that this let a candidate signed from an attacker's own tag on the same repository (e.g. `refs/tags/attacker-release`) replace a pinned tag just as easily, since nothing tied the candidate's tag to the version actually being upgraded to. A ref or runner-class change of any shape is now blocked exactly like a genuine signer-identity change, and needs the same explicit `--allow-signer-change` to proceed and re-record it.

A `provenance:` block records exactly one trust anchor. Keyless entries record a certificate identity (`signerIdentity:` plus `certIssuer:`, optionally narrowed by the certificate-derived fields above). Key-pair entries record `publicKey:` instead — the base64 DER SPKI form of the cosign public key — and must leave every certificate field empty, since a key-pair signature carries none. The two are mutually exclusive: they are checked by different policies against different trust roots, so an entry carrying both would not say which applies.

The full key is stored rather than a digest of it because the key is recoverable from neither the artifact nor the stored bundle — cosign's signature manifest defines no annotation carrying it — so a digest would have nothing to hash at verification time. That also makes the field safe to add without a schema version bump: a build predating it sees an entry with no `signerIdentity`, reports it as required, and fails the whole lock file closed rather than treating the entry as unpinned.

What is still trusted on faith, deliberately and visibly:

- **Unsigned skills** install only with an explicit `--allow-unsigned`, recorded as `unsigned: true` in the lock entry. That entry is a standing exception: lock-driven operations (sync restores, upgrade re-pins) honor it without re-asking.
- **The lock file itself** remains a repository-editable policy document. A diff converting a `provenance:` block to `unsigned: true` is a trust downgrade that sync will honor — it cannot happen without a lock file edit, which is exactly what lock-file review must catch. Reviewing `provenance`, `unsigned`, `digest`, and `resolvedReference` changes carries the same weight as reviewing the AI-executed skill content itself.
- **First use** anchors trust to whatever identity signed the artifact at that moment; verify the printed identity is the publisher you expect.

Publishing is signed by default: `thv skill push` requires `--key` (a cosign private key), an OIDC identity token for keyless signing (supplied with `--identity-token` or acquired automatically), or an explicit `--no-sign`. Either signing path attaches the signature manifest next to the artifact, and the bundle is retrievable at install. See [Publishing](#3-publishing) for the full ladder.

### Trust tiers

Prefer keyless signing when an OIDC identity is available. A keyless signature
contains a Fulcio certificate and a Rekor transparency-log entry, so ToolHive
can determine who signed the artifact and when. That evidence supports
catalog-declared provenance, identity-based signer-change detection, and
signing-time or revocation policies.

Key-pair signing is a lower-assurance trust tier. `--key` creates a detached
signature with no certificate or Rekor entry. ToolHive can determine only
whether the pinned public key verifies the artifact; it cannot identify the
signer or signing time, distinguish a wrong key from a damaged signature,
enforce catalog-declared provenance or identity-based signer changes, or
consult a revocation signal. A key-pinned entry has no signing timestamp, so a
future transparency-log policy cannot narrow its replay window. If the private
key is compromised, each project must explicitly re-anchor the skill to a new
trusted public key.

Both paths produce an installable artifact, but they differ in what the consumer must supply. A cosign key pair carries no certificate to chain to the keyless (Fulcio) trust root, and the signing public key is recoverable neither from the artifact nor from the attached bundle — the cosign manifest defines no annotation for it. So the key has to arrive from outside the artifact: a project-scoped install of a `--key`-signed skill requires `--public-key` on first use, which verifies the signature and pins that key in the lock entry as `publicKey:`. Later installs read it back from the lock and need no flag.

`--allow-unsigned` does **not** substitute for the key in either direction. The
artifact is signed, so it never produces the unsigned verdict that exception
applies to. To re-anchor an installed skill, pass the new key to `upgrade` with
`--allow-signer-change --public-key <PUBLIC_KEY_PATH>`. ToolHive verifies the
candidate against that key before it replaces the recorded anchor. A public
key without `--allow-signer-change` is rejected, and
`--allow-signer-change` alone never records a key.

Dispatch between the two paths is decided by the **lock entry, never the artifact**: a `publicKey:` pin selects the key path, a certificate pin the keyless one. Letting the artifact choose would let a republished key-signed artifact walk out of the identity its entry is pinned to. Outside an upgrade with explicit signer-change consent, a supplied key that disagrees with what the entry pins is refused rather than silently ignored.

Verifying a key-pair signature binds it to the artifact explicitly. The signature covers cosign's simple-signing payload, and signature manifests are discovered by a tag derived from the digest being verified — so attachment proves nothing about which artifact a signature describes. The payload digest is reconstructed from the requested reference and each candidate must sign exactly those bytes, which is what stops one artifact's signature from being replayed onto another by copying its signature layer into that artifact's `.sig` manifest (`bundleSignsPayload`).

Once an entry is pinned, the key does its job on the lock-driven operations too, because the anchor is read from the entry rather than supplied again:

- **`sync`** re-verifies the stored bundle against the pinned key offline. This has to be a distinct path — the keyless verifier refuses a key-pinned entry, and sync reads a refusal as drift it can heal by reinstalling, so a key-pinned skill would report as modified on every run and `--check` would fail permanently on a project that is in fact intact.
- **`upgrade`** evaluates a candidate against one complete signature snapshot.
  A key-pinned entry tries its recorded key first, and that key remains the
  anchor whenever it verifies. After a conclusive mismatch,
  `--allow-signer-change --public-key <PUBLIC_KEY_PATH>` can verify and record a
  replacement key. If the replacement key does not apply, the existing
  keyless signer-change policy still decides the entry. Registry, transport,
  and context errors leave the decision unresolved and preserve the old
  anchor. The permission is narrowed per entry, so one replacement key does
  not unpin other skills in a project. Upgrade also evaluates signatures when
  the content digest is unchanged, because OCI signature attachments can
  change independently. A successful trust-only update refreshes the stored
  signature bundle and, when the selected anchor differs, the lock trust state
  without reinstalling content.
- **`sync --adopt`** accepts `--public-key <PUBLIC_KEY_PATH>` for key-pair-signed
  installs. ToolHive verifies the stored bundle against that key and the
  installed digest before recording the key as the anchor. Keyless installs
  continue to adopt their certificate identity, and unsigned installs still
  require `--allow-unsigned`.

Plugins carry the same trust model over the same lock file: project-scoped plugin installs are recorded under the file's `plugins:` key, verified on the same TOFU/`allow_unsigned`/`allow_signer_change` terms, and published signed-by-default through `thv ai-plugin push`. See [Trust Model](14-plugins-system.md#trust-model) in the plugins document for what differs.

### Schema

```yaml
version: 1
skills:
  - name: code-review
    version: "1.0.0"
    source: code-review                          # exactly what the user/registry resolver requested; never rewritten
    resolvedReference: ghcr.io/org/code-review:1.0.0
    digest: sha256:9f2b1e...                      # the pin: OCI manifest digest or git commit hash
    contentDigest: sha256:a1b2c3d4...              # deterministic dirhash of the materialized files, for on-disk integrity
    requiredBy: [parent-skill]                    # present only for transitively materialized toolhive.requires deps
    explicit: true                                 # false for a dependency that was never directly installed by name
```

`version` is the schema version: `1`, or `2` when any entry lists `embedded` dependencies (see [Embedded dependencies](#embedded-dependencies)). A file is always written at the lowest version that can hold it, and a release refuses a version it does not know rather than half-reading it. Entries, and the `embedded` list of each entry, are sorted by name for stable diffs. `source` is never rewritten by `sync` or `upgrade` — only `upgrade` re-resolves it, and only to decide whether newer content exists.

**Implementation:** `pkg/skills/lockfile/` (schema, load/save, atomic writes via `os.Root`, `contentDigest` dirhash algorithm)

### Embedded dependencies

By default each `toolhive.requires` dependency is installed as a separate skill next to the one that requires it (`toolhive.requires-mode: sibling`, also used for any value this release does not recognize, which `thv skill validate` reports). With `toolhive.requires-mode: embedded`, each dependency is installed inside the requiring skill instead, so a client discovers only the requiring skill. This suits a skill that layers rules or scripts on top of another skill: the base keeps its own source, pin and signature, and the agent sees one skill.

- **Location.** A dependency named `base-skill` is written to `<skill-dir>/base-skill/`, and its `SKILL.md` is renamed to `SKILL.embedded.md`. Some clients discover a `SKILL.md` at any depth below their skills directory; the rename keeps the dependency a resource of the requiring skill. The requiring skill's own instructions point the agent at `base-skill/SKILL.embedded.md`.
- **Lock.** The requiring skill's entry lists its dependencies under `embedded`, each with its own `source`, `resolvedReference`, `digest`, `contentDigest` and trust state (`provenance` or `unsigned`). An embedded dependency has no top-level entry. The entry's `contentDigest` covers the whole directory, embedded copies included.

  ```yaml
  - name: team-overrides
    source: ghcr.io/org/team-overrides:1.0.0
    digest: sha256:…
    contentDigest: sha256:…                      # whole directory, embedded copies included
    provenance: { … }                             # signer of team-overrides only
    embedded:
      - name: base-skill
        path: base-skill                          # always equal to name
        source: ghcr.io/org/base-skill:1.2.0
        resolvedReference: ghcr.io/org/base-skill:1.2.0
        digest: sha256:…
        contentDigest: sha256:…
        provenance: { … }                         # signer of base-skill, verified on its own
  ```
- **Trust.** A project-scoped install verifies each embedded dependency against its own signer; the requiring skill's signature never covers it. The identity recorded for a dependency is enforced on later installs. As for sibling dependencies, the requiring skill's `--allow-unsigned` and `--allow-signer-change` do not extend to its dependencies: an unsigned or re-signed dependency is refused, except that a sync restore honors an unsigned state the lock already records. A dependency that an upgrade newly requires is a fresh trust decision, except that a skill switching between sibling and embedded mode carries each dependency's recorded signer across, matched by name: the first embed is checked against the sibling entry the requiring skill required, and a sibling that replaces an embedded copy against the embedded entry. An unrelated top-level skill with the same name is not an anchor. User-scoped installs embed without verification, like every user-scoped install.
- **Known gaps.** `sync` checks an intact embedded copy by `contentDigest` only; unlike a top-level OCI entry, no signature bundle is stored for it to re-verify offline. A dependency republished by a new signer cannot be accepted with `--allow-signer-change`, which applies to the requiring skill alone; it needs a fresh install of the requiring skill. A dependency signed with a cosign key pair cannot be embedded. Reinstalling or upgrading a requiring skill snapshots its directory in memory, embedded copies included. If releasing the former sibling dependencies of a skill that switches to embedded mode fails midway, the siblings already removed are not reinstalled, though every surviving sibling keeps the skill in its `requiredBy` and so its signer pin. An embedded dependency must be a full OCI reference or a `git://` URL; a bare registry name is refused.
- **Versions follow the requiring skill.** In project scope, embedded dependencies move only with a new release of the requiring skill: a reinstall or upgrade that finds the same release keeps them at the digests the lock pins, and an intact copy is not fetched again, so `upgrade` reports a skill up to date even when a dependency's source has newer content. A new release re-resolves the references its `SKILL.md` declares, and a skill that pins its dependencies by version or digest gets reproducible content. A user-scoped install has no lock to pin them in, so it re-resolves them on every install.
- **Sync, uninstall, failures.** `sync` restores embedded dependencies at their pinned digests, and restores an entry recorded without `embedded` (by a release that installed the dependencies as siblings) as it is recorded: it never embeds behind the user's back, and the lock stays at version 1. Switching such a project to embedded mode takes an explicit install; an intact copy is checked by `contentDigest`, and a restored one is verified against its recorded signer as it is fetched. Uninstalling the requiring skill removes its embedded copies with it. A failed embed restores the dependency directories it wrote; a later failure on a reinstall of the same release (writing the lock entry, releasing siblings) leaves the new copies in place, which `sync` reports and repairs. A skill that moves from sibling to embedded mode releases its former sibling dependencies, which are removed when nothing else requires them.
- **Limits.** An embedded dependency may not itself declare `toolhive.requires`, and embedded dependencies count against the same `skills.MaxDependencies` budget as the rest of the install's dependency tree. Embedded copies are never shared: two skills that embed the same dependency each get their own copy, and an embedded copy neither satisfies nor conflicts with a sibling install of the same skill. A dependency whose name matches a file or directory the requiring skill already ships is refused. Only an earlier embedded copy is replaced: it must carry the `SKILL.embedded.md` marker, and a project-scoped install also requires the lock to record the dependency as embedded, so a new release that ships its own directory of that name is not overwritten. A user-scoped install relies on the marker alone. Because of the marker check, a project-scoped reinstall of the same release whose embedded copy lost its `SKILL.embedded.md` is refused with a conflict; `thv skill sync` repairs it.
- **Compatibility.** A ToolHive release without this mode ignores the `SKILL.md` key and installs the dependencies as siblings. A lock file with `embedded` entries is written at schema version 2, which such a release refuses to load: ignoring the list would report the skill as modified on every sync and drop the list on its next write. A project that embeds nothing keeps version 1. Such a release also leaves the requiring skill's links to `<dep>/SKILL.embedded.md` unresolved, since the dependency is installed next to it with its own `SKILL.md`: a skill author who relies on embedded mode needs every consumer on a release that supports it. In a source repository, before install, the embedded copies do not exist yet, so `thv skill validate` does not report a missing link target inside a dependency's directory while that directory is absent from the source tree; it cannot be checked offline. The directory name is the last segment of an OCI reference's repository, or for a `git://` reference the last segment of the in-repo skill path, else the repository name. A link to `<dep>/SKILL.md` is still reported as `ref-unresolved`, naming `<dep>/SKILL.embedded.md` as the fix, because install renames that file. A skill bundled in a plugin gets no such allowance, since a plugin install does not embed dependencies.

**Implementation:** `pkg/skills/skillsvc/embed.go`, `pkg/skills/skillsvc/lock.go` (`embedForProject`, `embedForUser`), `pkg/skills/lockfile/lockfile.go` (`EmbeddedEntry`)

### Install and Uninstall Hooks

For project-scope installs, `skillsvc.Install`'s single existing choke point (`installAndRegister` — every dispatch path, OCI or git, direct or registry-resolved, converges there) additionally:

1. For `toolhive.requires-mode: embedded`, writes each dependency inside the skill (see [Embedded dependencies](#embedded-dependencies)).
2. Computes `contentDigest` from the files on disk, embedded copies included.
3. Upserts the lock entry.
4. Otherwise materializes `toolhive.requires` dependencies recursively — reading `SKILL.md` back from disk (not from the resolver's own parse, so this works uniformly across OCI and git sources), with a `Visited` set guarding cycles and `skills.MaxDependencies` bounding the whole tree.
   Each materialized dependency's entry merges `requiredBy` when it is shared by multiple parents. A skill in embedded mode instead releases its former sibling dependencies.

**A lock-write failure fails the entire install** (rolling back the DB record, matching the existing group-registration failure/rollback pattern) — RFC THV-0080 treats "installed but unpinned" as worse than "not installed."

`Uninstall` mirrors this: for a lock-managed skill, it removes the skill's own lock entry and cascades to any dependency that consequently loses its last requiring parent (and is not itself `explicit`), via `Lockfile.RemoveParentFromRequiredBy` — itself cycle-safe.

**Implementation:** `pkg/skills/skillsvc/lock.go`, `pkg/skills/skillsvc/install.go`, `pkg/skills/skillsvc/uninstall.go`

### Sync

`thv skill sync` reconciles installed skills against the lock file:

| Lock file vs. installed state | Outcome |
|---|---|
| Digest and contentDigest both match | Reported as up to date |
| DB record exists but digest or contentDigest differs | Drifted — reinstalled at the pinned reference (`--check`: reported only, nothing written) |
| No DB record for a locked entry | Missing — installed fresh at the pinned reference |
| Installed, `managed`, but no lock entry | Removed from lock — reported (`--prune`: uninstalled) |
| Installed, not `managed`, no lock entry | Never managed — reported (`--adopt`: lock entry written from current state) |

Reinstalling *at the pinned reference* (never re-resolving `source`) uses `buildPinnedReference` (`pkg/skills/skillsvc/pin.go`) to rewrite the entry's `resolvedReference` with its pinned digest substituted in (an OCI digest reference, or a git reference with the commit hash spliced in as the ref). A subtlety this surfaced: reinstalling at an *unchanged* digest — the normal case when repairing on-disk drift — would otherwise hit the install path's "same digest means content is already correct" fast path and silently skip re-extraction. An internal `InstallOptions.SyncRestore` flag bypasses that fast path specifically for this case.

**Implementation:** `pkg/skills/skillsvc/sync.go`, `pkg/skills/skillsvc/pin.go`

### Upgrade

`thv skill upgrade [name...]` re-resolves each targeted mutable entry's `source`
through the same git, OCI, and registry dispatch order that `Install` uses. It
installs newer content when the resolved digest changes. A Git source pinned to
a full commit hash is not upgradable. An OCI digest reference has immutable
content, but upgrade can still evaluate its separately attached signatures and
apply a trust-only re-anchor when you pass
`--allow-signer-change --public-key <PUBLIC_KEY_PATH>`.
`--preview` reports content and trust changes without persisting them. An OCI
content preview still pulls the artifact into the local store because there is
no lighter digest-only operation.
`--allow-ref-change` permits the resolved repository to change.
`--allow-signer-change --public-key <PUBLIC_KEY_PATH>` proposes a replacement key,
and `--fail-on-changes` treats content and trust-only updates as changes while
leaving the installation untouched.

**Implementation:** `pkg/skills/skillsvc/upgrade.go`

### CLI Confirmation and Exit Codes

Because skill content is a set of AI-followed instructions, `sync` and `upgrade` gate real installs behind a confirmation prompt (skipped by `--check`/`--preview`/`--fail-on-changes`, which never write to the lock file or extracted skill directories — an OCI `--preview` still pulls the artifact to compare digests, but persists nothing). The prompt is printed to stderr together with a summary of the lock entries being acted on (name, source, short digest) so the human gate has something concrete to judge, and everything echoed into it is stripped of non-graphic characters so a hostile directory or entry name cannot repaint the prompt with terminal escapes. On a non-interactive terminal without `--yes`, the command refuses outright rather than silently proceeding. This confirmation is an intentional review point in addition to the signature and lock-file trust controls above.

Exit codes follow a CI-oriented contract distinct from the generic `1` used elsewhere in the CLI:

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Generic/unclassified error (cobra's default) |
| `2` | Check/freshness failure — `sync --check` found drifted or missing installs, or `upgrade --fail-on-changes` found available changes |
| `3` | Partial failure — some, but not all, targeted skills failed |
| `4` | Policy rejection — the confirmation gate declined a non-interactive run, or `--allow-ref-change` blocked a reference change |

**Implementation:** `cmd/thv/app/exitcode.go`, `cmd/thv/app/skill_confirm.go`, `cmd/thv/app/skill_sync.go`, `cmd/thv/app/skill_upgrade.go`

## API

### REST Endpoints

**Skill management** (mounted at `/api/v1beta/skills`):

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/` | List installed skills (filter by scope, client, project_root, group) |
| `POST` | `/` | Install a skill |
| `GET` | `/{name}` | Get skill info |
| `DELETE` | `/{name}` | Uninstall a skill |
| `POST` | `/validate` | Validate a SKILL.md (result format: [skills-validation.md](../skills-validation.md)) |
| `POST` | `/build` | Build skill to OCI artifact |
| `POST` | `/push` | Push built skill to registry |
| `GET` | `/builds` | List local builds |
| `DELETE` | `/builds/{tag}` | Delete a local build |
| `GET` | `/content` | Get a skill's SKILL.md body and file listing for a reference |
| `POST` | `/sync` | Restore project skills to match the lock file ([Project Lock File](#project-lock-file), RFC THV-0080) |
| `POST` | `/upgrade` | Re-resolve project skills and install newer pinned content ([Project Lock File](#project-lock-file), RFC THV-0080) |

`/sync` and `/upgrade` are served only when the configured `SkillService` also implements `skills.SkillLockService` (as `skillsvc.New`'s does) — otherwise they return `501 Not Implemented`.

`GET /content` (and the plugin service's `GET /api/v1beta/plugins/content`)
starts an outbound pull or clone of the caller's reference, so it refuses
browser requests from other sites: a request whose `Sec-Fetch-Site` header is
anything other than `same-origin` or `none` gets `403 Forbidden` and a WARN
log. A cross-site `<img>` load or link carries no `Origin` header, so the API's
Origin check alone cannot stop it. Clients that send no `Sec-Fetch-Site` — the
CLI, ToolHive Studio's main process, curl, SDKs — are unaffected. Browsers too
old to send fetch metadata (Safari before 16.4, Firefox before 90) are not
covered by this check.

**Implementation:** `pkg/api/v1/skills.go`

**Skill browsing** (mounted at `/registry/{name}/v0.1/x/dev.toolhive/skills`):

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/` | List available skills from registry (search, pagination) |
| `GET` | `/{namespace}/{skillName}` | Get a specific skill from registry |

**Implementation:** `pkg/api/v1/registry_v01_skills.go`

### CLI Commands

```
thv skill
├── install [name]       Install a skill from registry, OCI, or git
├── uninstall [name]     Remove an installed skill
├── list                 List installed skills (text or JSON output)
├── info [name]          Show detailed skill information
├── validate [path]      Validate a SKILL.md file
├── build [path]         Build skill to OCI artifact
├── push [reference]     Push built skill to registry
├── builds               List locally-built OCI artifacts
├── builds remove [tag]  Delete a locally-built artifact
├── sync                 Restore project skills to match the lock file
└── upgrade [name...]    Re-resolve project skills and install newer pinned content
```

**Implementation:** `cmd/thv/app/skill*.go`

### HTTP Client

The `pkg/skills/client/` package provides an HTTP client that implements the `SkillService` interface, allowing remote skill management through the REST API. It auto-discovers the API server via `TOOLHIVE_API_URL` or a local discovery file.

## Group Integration

Skills can be organized into groups alongside MCP servers:

```bash
thv skill install code-review --group dev-tools
thv skill list --group dev-tools
```

- `AddSkillToGroup()` adds a skill name to a group's Skills slice (deduplicated)
- `RemoveSkillFromAllGroups()` cleans up group references on uninstall

Groups provide a shared organizational model for both skills and workloads.

**Implementation:** `pkg/groups/skills.go`

## Security Model

The skills system applies defense-in-depth across multiple layers:

### Archive Extraction Safety
- **Size limits**: 500MB total decompressed, 100MB per file, 1000 files max
- **Symlink rejection**: Archives containing symlinks or hardlinks are rejected
- **Path traversal prevention**: No `..` components, no absolute paths in archives
- **Permission sanitization**: Strips setuid/setgid/sticky bits, caps at 0644
- **Pre-extraction validation**: Walks parent path components checking for symlinks before writing
- **Post-extraction verification**: Scans the extracted directory for filesystem anomalies

### Dangerous Path Protection
- Refuses to remove filesystem roots, home directories, or shallow paths (< 4 components)
- Uses `Lstat` (not `Stat`) to detect symlinks without following them
- Resolves symlinks in parent components before applying depth checks

### Supply Chain
- OCI artifact skill name must match the last path component of the OCI repository
- Replacing a skill record that has no recorded source from git requires the `SKILL.md` name to match the git reference (path or repository name), or the catalog entry name for a registry-resolved install
- An install from a different source than the installed skill's fails with `409 Conflict` unless `--force` is set, even when the content is identical
- Git authentication is host-scoped (GitHub token only sent to github.com; `GIT_TOKEN` scoped by `GIT_TOKEN_HOSTS`)
- SSRF prevention: rejects localhost, literal private IPs and numeric host names (`127.1`, `0x7f.1`, `2130706433`, which system resolvers read as IPv4 addresses) in git references and in OCI registry hosts (install, content preview and upgrade), shared with the plugin service through `skills.ValidateOCIRegistryHost`
- Content preview refuses cross-site browser requests (`Sec-Fetch-Site`)
- Push signing is keyless by default; see "3. Publishing" above for the
  credential ladder and the CLI-acquires / server-signs split
  (`pkg/skills/identitytoken`, `toolhive-core/container/signer`)

### Input Validation
- Skill names: 2-64 chars, lowercase alphanumeric + hyphens, no consecutive hyphens
- Frontmatter size limit: 64KB
- Dependency limit: 100 per skill
- Git refs validated against shell injection characters

**Implementation:** `pkg/skills/installer.go`, `pkg/skills/validator.go`, `pkg/skills/ociregistry.go`, `pkg/skills/gitresolver/reference.go`, `pkg/skills/gitresolver/auth.go`, `pkg/api/v1/fetchmetadata.go`

## Dependency on toolhive-core

The skills system depends on `github.com/stacklok/toolhive-core` for shared primitives:

| Package | Purpose |
|---------|---------|
| `oci/skills.Store` | Local OCI artifact storage |
| `oci/skills.SkillPackager` | Building OCI artifacts from skill files |
| `oci/skills.RegistryClient` | Push/pull artifacts to/from OCI registries |
| `oci/skills.DecompressWithLimit` | Safe gzip decompression with size bounds |
| `oci/skills.ExtractTarWithLimit` | Safe tar extraction rejecting symlinks/traversal |
| `registry/types.Skill` | Canonical skill type for registry discovery |

ToolHive owns the installation lifecycle, scoping model, CLI/API interfaces, and group integration. toolhive-core owns the OCI artifact format, registry protocol types, and low-level extraction utilities.

## Key Files

| Responsibility | Files |
|---|---|
| Type definitions | `pkg/skills/types.go` |
| Service interface | `pkg/skills/service.go` |
| Service implementation | `pkg/skills/skillsvc/` |
| Options / DTOs | `pkg/skills/options.go` |
| Validation | `pkg/skills/validator.go` |
| Parsing | `pkg/skills/parser.go` |
| Extraction | `pkg/skills/installer.go` |
| Git resolution | `pkg/skills/gitresolver/` |
| Storage interface | `pkg/storage/interfaces.go` |
| SQLite backend | `pkg/storage/sqlite/skill_store.go` |
| REST API | `pkg/api/v1/skills.go` |
| Registry browsing API | `pkg/api/v1/registry_v01_skills.go` |
| HTTP client | `pkg/skills/client/` |
| CLI commands | `cmd/thv/app/skill*.go` |
| Group integration | `pkg/groups/skills.go` |
| Lock file schema | `pkg/skills/lockfile/` |
| Install/uninstall lock hooks | `pkg/skills/skillsvc/lock.go` |
| Sync | `pkg/skills/skillsvc/sync.go`, `pkg/skills/skillsvc/pin.go` |
| Upgrade | `pkg/skills/skillsvc/upgrade.go` |
| CLI exit codes / confirmation | `cmd/thv/app/exitcode.go`, `cmd/thv/app/skill_confirm.go` |

## Related Documentation

- [Core Concepts](02-core-concepts.md) - Platform nouns and verbs
- [Registry System](06-registry-system.md) - Registry architecture shared by skills and servers
- [Groups](07-groups.md) - Group concept used to organize skills and workloads
- [Architecture Overview](00-overview.md) - Platform overview
- [Plugins System](14-plugins-system.md) - Sibling distribution system (OCI artifacts, multi-client install)

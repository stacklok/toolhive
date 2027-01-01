// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package aggregator

import (
	"log/slog"
	"maps"
	"slices"
	"sort"

	"github.com/stacklok/toolhive/pkg/vmcp"
)

// This file resolves cross-backend identity conflicts for the list
// capabilities NOT covered by the ConflictResolver strategies: resources
// (identity: URI), resource templates (identity: URITemplate) and prompts
// (identity: Name). Tools are resolved separately through
// ConflictResolver.ResolveToolConflicts.
//
// ResolveConflicts is the ENFORCEMENT POINT for these policies: after it
// runs, every identity is unique within its list. The first-wins guards in
// the merge helpers (mergeResources/mergeResourceTemplates/mergePrompts in
// default_aggregator.go) re-check the same invariant, but only as defence in
// depth for direct MergeCapabilities callers — in the aggregation pipeline
// they can never fire. Policy changes belong here, not there.
//
// The policies deliberately differ per type:
//
//   - Resource URIs and template strings are LOCATORS, not names. Under the
//     prefix strategy they are still namespaced (see resolveResourceConflicts);
//     the dedupe below applies to priority and manual. The client
//     passes them back verbatim (resources/read, resources/subscribe,
//     completion refs), backends emit them in notifications and embedded
//     resource contents, and a template-matched read forwards the client's
//     concrete URI untranslated (see MergeCapabilities). Rewriting them would
//     break those round trips, so a duplicated URI is instead advertised
//     ONCE: the backend earliest in sorted-backend-ID order wins and later
//     duplicates are dropped with a warning naming the URI and both backends.
//     Reads strictly improve — the routing table keys by URI, so at most one
//     backend was ever served per URI, previously a nondeterministically-
//     chosen one, now a stable one. Listing does regress from N
//     indistinguishable entries to one, but the protocol gives a client no
//     way to address the other N-1, so the extra entries promised reads that
//     could never be honoured.
//
//   - Prompt names are NAMES, like tool names: prompts/get is translated back
//     to the backend's own name via BackendTarget.GetBackendCapabilityName,
//     so renaming is lossless. By DEFAULT every prompt is renamed to its
//     backend-prefixed form — the configured prefixFormat applied to the
//     backend ID (default "{workload}_") — mirroring what
//     PrefixConflictResolver does for every tool. Under the PRIORITY strategy
//     (the same escape hatch tools have for clients that pin names), backends
//     listed in priorityOrder keep their bare prompt names, a bare-name
//     collision among listed backends resolves to the highest-priority one,
//     and unlisted backends stay ALWAYS prefixed — deliberately stricter
//     than the tool priority resolver, which lets a conflict-free unlisted
//     tool keep its bare name.
//
//     Under priority the losing prompt is DROPPED, never re-prefixed. That is
//     deliberate and must stay that way: re-prefixing the loser to "save" it
//     would re-advertise the same prompt under a name no policy mentions, so
//     a forbid written against the bare name would stop matching it — a
//     fail-open. Do not "improve" this by prefixing the loser instead of
//     dropping it.
//
//     The invariant both modes preserve, scoped precisely: the advertised
//     name of a given (backendID, prompt name) PAIR is a pure function of the
//     aggregation config and that pair — it NEVER shifts because an unrelated
//     backend joined or left the group. That stability is a security property,
//     not cosmetics: the advertised name is what authorization matches on
//     (Cedar builds Prompt::"<advertised name>" entities — see
//     pkg/vmcp/core/admission.go), so a membership-dependent rename would
//     silently detach permit AND forbid policies from the prompt they were
//     written for, the forbid case failing open. Names move only on an
//     explicit config edit — the moment an operator reviews policy anyway.
//
//     What the invariant does NOT promise is that a given advertised STRING
//     keeps naming the same prompt. Under priority two listed backends can
//     claim the same bare name, and the higher-ranked one takes it: a
//     permit(... resource == Prompt::"review") written while b1 owned "review"
//     silently begins authorizing b2's DIFFERENT prompt once a higher-ranked
//     b2 advertising that name deploys, with no config edit. Cedar's resource
//     identity is Prompt::<advertised name> and nothing else — it carries no
//     backend attribute — so whoever wins a shared name inherits every policy
//     written for it. forbid still fails closed, because the loser is dropped
//     rather than aliased; it is permit that gets redirected. Operators who
//     write name-scoped permits must therefore review priorityOrder and their
//     policy set together.
//
//     A name no single backend can own is advertised by NOBODY. When two
//     distinct (backendID, name) pairs compose to the same advertised string
//     (backend "b1" prompt "x_y" and backend "b1_x" prompt "y" both compose to
//     "b1_x_y"), EVERY colliding prompt is dropped and the collision is logged
//     at ERROR. Failing the aggregation instead would take out tools/list,
//     resources/list, resource-templates/list, prompts/list, Discover's
//     presence flags and backend visibility for the whole group over one
//     ambiguous prompt name — and that name needs no conflict-resolution
//     config to reach, just an unlucky combination of operator-chosen workload
//     names and backend-chosen prompt names. Dropping every claimant is the
//     safe outcome rather than the convenient one: keeping a survivor would
//     hand it the ambiguous name and with it any policy written for the other
//     prompt, whereas an unadvertised name makes every permit and forbid on it
//     vacuous, so nothing is reachable under an ambiguous identity and the
//     rest of the group keeps serving.
//
//     Prompt-set changes on a live backend propagate to connected sessions
//     through the list_changed resync path
//     (pkg/vmcp/server/serve_list_changed.go), but that path is add-only for
//     prompts, so a removed prompt stays advertised on already-registered
//     sessions until they reconnect (stacklok/toolhive-core#184). A backend
//     joining or leaving the group emits no push signal today, so staleness
//     there is bounded by the aggregator cache TTL for routing and by the
//     client's next prompts/list for listing.
//
// All functions iterate backends in the caller-supplied deterministic order
// and return key-sorted slices, so the aggregated view (and therefore the
// routing table built from it) is stable run to run.

// resolveResourceConflicts de-duplicates resources by URI across backends.
// backendIDs supplies the deterministic (sorted) iteration order.
//
// Under the prefix strategy, namespace is true: each URI is rewritten to name
// its workload, so backends that share a URI both stay reachable. Other
// strategies keep the locator dedupe described in the file header.
func resolveResourceConflicts(
	backendIDs []string,
	capabilities map[string]*BackendCapabilities,
	namespace bool,
) []vmcp.Resource {
	if namespace {
		return namespaceResources(backendIDs, capabilities)
	}
	return dedupeByKey(backendIDs, capabilities, "resource",
		func(caps *BackendCapabilities) []vmcp.Resource { return caps.Resources },
		func(resource vmcp.Resource) string { return resource.URI })
}

// namespaceResources advertises every resource under a URI that names its
// backend. An exact duplicate within one backend is dropped: both copies would
// advertise and route identically.
func namespaceResources(
	backendIDs []string,
	capabilities map[string]*BackendCapabilities,
) []vmcp.Resource {
	seen := make(map[string]struct{})
	var out []vmcp.Resource
	for _, backendID := range backendIDs {
		for _, resource := range capabilities[backendID].Resources {
			advertised := resource
			advertised.URI = vmcp.NamespaceResourceURI(backendID, resource.URI)
			if _, duplicate := seen[advertised.URI]; duplicate {
				slog.Warn("backend advertises the same resource URI twice, dropping later duplicate",
					"backend", backendID, "uri", resource.URI)
				continue
			}
			seen[advertised.URI] = struct{}{}
			out = append(out, advertised)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].URI < out[j].URI })
	return out
}

// resolveResourceTemplateConflicts de-duplicates resource templates by URI
// template string across backends. backendIDs supplies the deterministic
// (sorted) iteration order.
func resolveResourceTemplateConflicts(
	backendIDs []string,
	capabilities map[string]*BackendCapabilities,
	namespace bool,
) []vmcp.ResourceTemplate {
	if namespace {
		return namespaceResourceTemplates(backendIDs, capabilities)
	}
	return dedupeByKey(backendIDs, capabilities, "resource_template",
		func(caps *BackendCapabilities) []vmcp.ResourceTemplate { return caps.ResourceTemplates },
		func(template vmcp.ResourceTemplate) string { return template.URITemplate })
}

// namespaceResourceTemplates is namespaceResources for URI templates. The
// wrapper is literal text in front of the template, so RFC 6570 expressions
// stay in place and an expanded read matches the namespaced template.
func namespaceResourceTemplates(
	backendIDs []string,
	capabilities map[string]*BackendCapabilities,
) []vmcp.ResourceTemplate {
	seen := make(map[string]struct{})
	var out []vmcp.ResourceTemplate
	for _, backendID := range backendIDs {
		for _, template := range capabilities[backendID].ResourceTemplates {
			advertised := template
			advertised.URITemplate = vmcp.NamespaceResourceURI(backendID, template.URITemplate)
			if _, duplicate := seen[advertised.URITemplate]; duplicate {
				slog.Warn("backend advertises the same resource template twice, dropping later duplicate",
					"backend", backendID, "uri_template", template.URITemplate)
				continue
			}
			seen[advertised.URITemplate] = struct{}{}
			out = append(out, advertised)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].URITemplate < out[j].URITemplate })
	return out
}

// resolvePromptConflicts forms every prompt's advertised name per the naming
// config: backends listed in naming.priorityRank keep their bare name, all
// others get the backend-prefixed form (prefixFormat applied to the backend
// ID, see applyPrefixFormat). With no priority configuration every prompt is
// prefixed. Either way the advertised name never depends on what else is
// deployed; see the file header for why that matters to authorization.
//
// An exact duplicate within one backend (same backend advertises a name
// twice) is dropped with a warning — both entries would advertise and route
// identically, so nothing reachable is lost. A bare-name collision among
// priority-listed backends resolves to the highest-priority one (lowest
// rank), dropping the others with a warning, mirroring the tool priority
// strategy. Any other collision — two advertised names composing to the same
// string (backend "b1" prompt "x_y" vs backend "b1_x" prompt "y"), or a
// prefixed name hitting a listed backend's literal bare name — has no defined
// owner, so EVERY prompt claiming that name is dropped and the collision is
// logged at ERROR. This never fails: the group keeps serving the prompts it
// can name unambiguously, and the ambiguous name is advertised by nobody. See
// the file header for why dropping all claimants beats both erroring and
// keeping a survivor. backendIDs supplies the deterministic (sorted) iteration
// order; the result is sorted by resolved name.
func resolvePromptConflicts(
	naming promptNaming,
	backendIDs []string,
	capabilities map[string]*BackendCapabilities,
) []ResolvedPrompt {
	// candidate is one backend's claim on an advertised prompt name.
	type candidate struct {
		prompt    vmcp.Prompt
		backendID string
		rank      int // priority rank (lower wins); meaningful only when listed
		listed    bool
	}

	byName := make(map[string][]candidate)
	for _, backendID := range backendIDs {
		rank, listed := naming.priorityRank[backendID]
		for _, prompt := range capabilities[backendID].Prompts {
			resolvedName := prompt.Name
			if !listed {
				resolvedName = applyPrefixFormat(naming.prefixFormat, backendID, prompt.Name)
			}
			// The advertised name is injective per backend (bare, or a fixed
			// prefix plus the name), so a same-backend claim on this name can
			// only be an exact duplicate of the same prompt.
			duplicate := slices.ContainsFunc(byName[resolvedName], func(c candidate) bool {
				return c.backendID == backendID
			})
			if duplicate {
				slog.Warn("backend advertises the same prompt name twice, dropping later duplicate",
					"backend", backendID, "prompt", prompt.Name)
				continue
			}
			byName[resolvedName] = append(byName[resolvedName], candidate{
				prompt: prompt, backendID: backendID, rank: rank, listed: listed,
			})
		}
	}

	resolved := make([]ResolvedPrompt, 0, len(byName))
	for _, resolvedName := range slices.Sorted(maps.Keys(byName)) {
		candidates := byName[resolvedName]

		// Distinct backends claiming one advertised name is resolvable only
		// when every claimant is priority-listed: then all claims are the same
		// bare name and rank decides. Anything else — prefix composition
		// ambiguity, or a prefixed name hitting a listed backend's literal
		// name — has no defined owner, so no claimant may keep the name.
		// Promoting one would give it whatever policy was written for the
		// others, since Cedar authorizes on the advertised name alone.
		if len(candidates) > 1 && slices.ContainsFunc(candidates, func(c candidate) bool { return !c.listed }) {
			// Index-aligned with droppedPrompts: entry i names the backend that
			// claimed original prompt name i.
			droppedBackends := make([]string, 0, len(candidates))
			droppedPrompts := make([]string, 0, len(candidates))
			for _, c := range candidates {
				droppedBackends = append(droppedBackends, c.backendID)
				droppedPrompts = append(droppedPrompts, c.prompt.Name)
			}
			slog.Error("advertised prompt name is ambiguous between backends, dropping every colliding prompt; "+
				"rename one of them to make the name reachable again",
				"prompt", resolvedName,
				"dropped_backends", droppedBackends,
				"dropped_prompts", droppedPrompts)
			continue
		}

		winner := candidates[0]
		for _, contender := range candidates[1:] {
			loser := contender
			if contender.rank < winner.rank {
				loser, winner = winner, contender
			}
			// The loser is dropped, not re-prefixed; see the file header for
			// why re-prefixing it would fail policy open.
			slog.Warn("prompt name advertised by multiple priority-listed backends, keeping highest priority",
				"prompt", resolvedName, "kept_backend", winner.backendID, "dropped_backend", loser.backendID)
		}

		resolvedPrompt := ResolvedPrompt{Prompt: winner.prompt, OriginalName: winner.prompt.Name}
		resolvedPrompt.Name = resolvedName
		resolved = append(resolved, resolvedPrompt)
	}
	return resolved
}

// dedupeByKey collects items of one capability kind across backends in the
// given deterministic order, keeping the first item seen for each key and
// dropping later duplicates with a warning. The result is sorted by key.
func dedupeByKey[T any](
	backendIDs []string,
	capabilities map[string]*BackendCapabilities,
	kind string,
	itemsOf func(*BackendCapabilities) []T,
	keyOf func(T) string,
) []T {
	seen := make(map[string]string) // key -> winning backend ID
	var deduped []T
	for _, backendID := range backendIDs {
		for _, item := range itemsOf(capabilities[backendID]) {
			key := keyOf(item)
			if winner, duplicate := seen[key]; duplicate {
				slog.Warn("duplicate capability identity across backends, keeping first in sorted backend order",
					"capability", kind, "key", key, "kept_backend", winner, "dropped_backend", backendID)
				continue
			}
			seen[key] = backendID
			deduped = append(deduped, item)
		}
	}

	sort.Slice(deduped, func(i, j int) bool { return keyOf(deduped[i]) < keyOf(deduped[j]) })
	return deduped
}

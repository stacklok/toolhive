// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package gitresolver

import (
	"log/slog"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/go-git/go-git/v5/plumbing/transport"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
)

// unscopedTokenWarnHosts bounds the hosts remembered for the unscoped
// GIT_TOKEN warning.
const unscopedTokenWarnHosts = 256

// tokenMapping maps environment variable names to the git hosts they are scoped to.
// Tokens are only sent to their matching host to prevent credential exfiltration.
var tokenMapping = []struct {
	envVar string
	hosts  []string // empty means the host list comes from GIT_TOKEN_HOSTS
}{
	{envVar: "GITHUB_TOKEN", hosts: []string{"github.com"}},
	{envVar: "GITLAB_TOKEN", hosts: []string{"gitlab.com"}},
	{envVar: "GIT_TOKEN", hosts: nil}, // scoped by GIT_TOKEN_HOSTS (comma-separated hostnames)
}

// unscopedWarner remembers which hosts have already been warned about an
// unscoped GIT_TOKEN, so the warning appears once per host rather than on
// every clone.
var unscopedWarner = newUnscopedTokenWarner(unscopedTokenWarnHosts)

// EnvFunc is a function that looks up an environment variable.
// The default is os.Getenv; tests can inject a custom implementation.
type EnvFunc func(string) string

// ResolveAuth attempts to find authentication credentials from the environment
// scoped to the given clone URL. Returns nil if no credentials match.
//
// Security: tokens are only sent to their designated hosts. GITHUB_TOKEN is
// only sent to github.com, GITLAB_TOKEN only to gitlab.com. GIT_TOKEN is sent
// only to the hosts listed in GIT_TOKEN_HOSTS; when GIT_TOKEN_HOSTS is unset
// it is still sent to any host, with a WARN logged once per host.
func ResolveAuth(cloneURL string) transport.AuthMethod {
	return ResolveAuthWith(os.Getenv, cloneURL)
}

// ResolveAuthWith is like ResolveAuth but uses the provided function to look up
// environment variables, making it testable without modifying process state.
func ResolveAuthWith(getenv EnvFunc, cloneURL string) transport.AuthMethod {
	host := extractHost(cloneURL)

	for _, mapping := range tokenMapping {
		token := getenv(mapping.envVar)
		if token == "" {
			continue
		}
		hosts := mapping.hosts
		if len(hosts) == 0 {
			scoped, ok := scopedHosts(getenv("GIT_TOKEN_HOSTS"))
			if ok {
				hosts = scoped
			} else if unscopedWarner.firstUse(host) {
				slog.Warn("Sending GIT_TOKEN to a git host because GIT_TOKEN_HOSTS is not set; "+
					"set GIT_TOKEN_HOSTS to the comma-separated hosts this token is for. "+
					"A future release will stop sending GIT_TOKEN when GIT_TOKEN_HOSTS is unset.",
					"host", host)
			}
		}
		// If hosts are specified, only send the token to matching hosts.
		// A GIT_TOKEN_HOSTS with no usable entry yields an empty non-nil
		// list, which matches nothing.
		if hosts != nil && !hostMatches(host, hosts) {
			continue
		}
		slog.Debug("Using git authentication from environment", "env_var", mapping.envVar, "host", host)
		return &githttp.BasicAuth{
			Username: "x-access-token",
			Password: token,
		}
	}

	return nil
}

// scopedHosts parses GIT_TOKEN_HOSTS. It returns ok=false when the variable
// is unset, and otherwise the trimmed, non-empty entries (which may be none,
// so a value such as "," scopes the token to no host rather than all of them).
// A port or IPv6 brackets in an entry are dropped, since clone URLs are
// matched on their hostname alone.
func scopedHosts(raw string) (hosts []string, ok bool) {
	if raw == "" {
		return nil, false
	}
	hosts = []string{}
	for _, h := range strings.Split(raw, ",") {
		h = strings.TrimSpace(h)
		if hostOnly, _, err := net.SplitHostPort(h); err == nil {
			h = hostOnly
		} else {
			h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
		}
		if h != "" {
			hosts = append(hosts, h)
		}
	}
	return hosts, true
}

// extractHost returns the lowercase hostname from a URL, or empty string on failure.
func extractHost(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Hostname())
}

// hostMatches checks if host matches any of the allowed hosts (case-insensitive).
func hostMatches(host string, allowed []string) bool {
	for _, h := range allowed {
		if strings.EqualFold(host, h) {
			return true
		}
	}
	return false
}

// unscopedTokenWarner records the hosts an unscoped GIT_TOKEN has been sent
// to. The set holds at most limit hosts; when it is full it is cleared, so a
// long-running server cannot grow it without bound, at the cost of warning
// again about a host seen before the reset.
type unscopedTokenWarner struct {
	mu    sync.Mutex
	limit int
	seen  map[string]struct{}
}

func newUnscopedTokenWarner(limit int) *unscopedTokenWarner {
	return &unscopedTokenWarner{limit: limit, seen: make(map[string]struct{})}
}

// firstUse reports whether host has not been seen since the last reset, and
// records it.
func (w *unscopedTokenWarner) firstUse(host string) bool {
	host = strings.ToLower(host)
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.seen[host]; ok {
		return false
	}
	if len(w.seen) >= w.limit {
		clear(w.seen)
	}
	w.seen[host] = struct{}{}
	return true
}

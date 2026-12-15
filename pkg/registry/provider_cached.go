// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	v0 "github.com/modelcontextprotocol/registry/pkg/api/v0"

	types "github.com/stacklok/toolhive-core/registry/types"
	"github.com/stacklok/toolhive/pkg/registry/api"
	"github.com/stacklok/toolhive/pkg/registry/auth"
)

const (
	// Cache configuration (hardcoded to avoid config pollution)
	defaultCacheTTL       = 1 * time.Hour
	maxCacheFileSize      = 10 * 1024 * 1024   // 10MB per cache file
	maxCacheAge           = 7 * 24 * time.Hour // Delete caches older than 7 days
	maxTotalCacheSize     = 50 * 1024 * 1024   // 50MB total cache directory
	persistentCacheSubdir = auth.PersistentCacheSubdir
)

// CachedAPIRegistryProvider wraps APIRegistryProvider with caching support.
// Provides both in-memory and optional persistent file caching.
// Works for both CLI (with persistent cache) and API server (memory only).
type CachedAPIRegistryProvider struct {
	*APIRegistryProvider

	// In-memory cache
	cacheMu    sync.RWMutex
	cachedData *types.Registry
	cacheTime  time.Time

	// Skills cache
	skillsMu       sync.RWMutex
	cachedSkills   []types.Skill
	skillsCacheSet bool
	skillsTime     time.Time

	// Plugins cache
	pluginsMu       sync.RWMutex
	cachedPlugins   []types.Plugin
	pluginsCacheSet bool
	pluginsTime     time.Time

	// Cache configuration
	cacheTTL      time.Duration
	usePersistent bool
	cacheFile     string
}

// NewCachedAPIRegistryProvider creates a new cached API registry provider.
// If usePersistent is true, it will use a file cache in ~/.toolhive/cache/
// The validation happens in NewAPIRegistryProvider by actually trying to use the API.
// If tokenSource is non-nil, all API requests will include authentication.
func NewCachedAPIRegistryProvider(
	apiURL string, allowPrivateIp bool, usePersistent bool, tokenSource auth.TokenSource,
) (*CachedAPIRegistryProvider, error) {
	base, err := NewAPIRegistryProvider(apiURL, allowPrivateIp, tokenSource)
	if err != nil {
		return nil, err
	}

	cached := &CachedAPIRegistryProvider{
		APIRegistryProvider: base,
		cacheTTL:            defaultCacheTTL,
		usePersistent:       usePersistent,
	}

	// CRITICAL: Override the BaseProvider's GetRegistryFunc to use our cached version
	// Without this, BaseProvider.ListServers() will call the uncached APIRegistryProvider.GetRegistry()
	// which hits the API and does expensive conversion on every call
	cached.GetRegistryFunc = cached.GetRegistry

	if usePersistent {
		// Generate cache file path based on API URL hash
		cacheFile, err := auth.RegistryCacheFilePath(apiURL)
		if err != nil {
			return nil, fmt.Errorf("failed to get cache file path: %w", err)
		}
		cached.cacheFile = cacheFile

		// Clean up old caches
		cached.cleanupOldCaches()

		// Try to load from disk
		if err := cached.loadFromDisk(); err != nil {
			// Not a fatal error, just means we'll fetch from API
			_ = err
		}
	}

	return cached, nil
}

// GetRegistry returns the registry data, using cache if valid.
// Falls back to stale cache if API is unavailable.
func (p *CachedAPIRegistryProvider) GetRegistry() (*types.Registry, error) {
	p.cacheMu.RLock()

	// Check if cache is valid (not expired)
	if p.cachedData != nil && time.Since(p.cacheTime) < p.cacheTTL {
		defer p.cacheMu.RUnlock()
		return p.cachedData, nil
	}
	p.cacheMu.RUnlock()

	// Cache expired or missing, fetch fresh data
	return p.refreshCache()
}

// refreshCache fetches fresh data from the API and updates the cache.
// Auth errors (ErrRegistryAuthRequired, ErrRegistryUnauthorized) are always
// propagated — stale cache must never mask a changed authentication state.
// For transient failures (network blip, 5xx) stale cache is returned if available.
func (p *CachedAPIRegistryProvider) refreshCache() (*types.Registry, error) {
	p.cacheMu.Lock()
	defer p.cacheMu.Unlock()

	// Fetch from API
	registry, err := p.APIRegistryProvider.GetRegistry()
	if err != nil {
		// Auth errors must propagate — stale cache must not mask a changed auth state.
		if errors.Is(err, auth.ErrRegistryAuthRequired) || errors.Is(err, api.ErrRegistryUnauthorized) {
			return nil, err
		}
		// Transient failures (network blip, 5xx): degrade gracefully to stale cache.
		if p.cachedData != nil {
			return p.cachedData, nil
		}
		return nil, err
	}

	// Update in-memory cache
	p.cachedData = registry
	p.cacheTime = time.Now()

	// Persist to disk if enabled
	if p.usePersistent {
		if err := p.saveToDisk(registry); err != nil {
			// Log error but don't fail - cache save is non-critical
			_ = err
		}
	}

	return registry, nil
}

// ForceRefresh forces a cache refresh, ignoring TTL. It also invalidates the
// skills and plugins caches so the next ListAvailableSkills/ListAvailablePlugins
// call re-fetches from the API rather than serving stale data until its own
// TTL expires.
func (p *CachedAPIRegistryProvider) ForceRefresh() error {
	// Invalidate the skills and plugins caches so the next access refetches.
	// Without this, ForceRefresh would only refresh the servers cache while
	// skills/plugins kept serving stale data for up to cacheTTL after the
	// refresh — a confusing inconsistency for callers who expect "force" to
	// mean "everything is refreshed".
	p.skillsMu.Lock()
	p.skillsCacheSet = false
	p.skillsMu.Unlock()

	p.pluginsMu.Lock()
	p.pluginsCacheSet = false
	p.pluginsMu.Unlock()

	_, err := p.refreshCache()
	return err
}

// GetServer returns a specific server by name (overrides base to use cache).
// Ensures the cache is loaded, then delegates to BaseProvider.GetServer which
// handles both exact and short-name resolution.
func (p *CachedAPIRegistryProvider) GetServer(name string) (types.ServerMetadata, error) {
	// Ensure cache is loaded
	if _, err := p.GetRegistry(); err != nil {
		return nil, err
	}

	// Use BaseProvider.GetServer which includes short-name resolution
	server, err := p.BaseProvider.GetServer(name)
	if err == nil {
		return server, nil
	}

	// Fall back to API lookup (might be a newly added server)
	return p.APIRegistryProvider.GetServer(name)
}

// SearchServers searches for servers, using cached data.
func (p *CachedAPIRegistryProvider) SearchServers(query string) ([]types.ServerMetadata, error) {
	// Ensure cache is loaded first
	_, err := p.GetRegistry()
	if err != nil {
		return nil, err
	}

	// Use base provider's SearchServers which will use our GetRegistry
	return p.BaseProvider.SearchServers(query)
}

// ListServers returns all servers from cache.
func (p *CachedAPIRegistryProvider) ListServers() ([]types.ServerMetadata, error) {
	// Ensure cache is loaded first
	_, err := p.GetRegistry()
	if err != nil {
		return nil, err
	}

	// Use base provider's ListServers which will use our GetRegistry
	return p.BaseProvider.ListServers()
}

// loadFromDisk loads cached data from disk if available and valid.
func (p *CachedAPIRegistryProvider) loadFromDisk() error {
	if p.cacheFile == "" {
		return fmt.Errorf("no cache file configured")
	}

	// Check if file exists
	info, err := os.Stat(p.cacheFile)
	if err != nil {
		return err
	}

	// Check cache age
	if time.Since(info.ModTime()) > maxCacheAge {
		// Cache too old, delete it
		_ = os.Remove(p.cacheFile)
		return fmt.Errorf("cache too old, deleted")
	}

	// Check file size
	if info.Size() > maxCacheFileSize {
		// Cache file too large, delete it
		_ = os.Remove(p.cacheFile)
		return fmt.Errorf("cache file too large, deleted")
	}

	// Read file
	data, err := os.ReadFile(p.cacheFile)
	if err != nil {
		return err
	}

	// Parse JSON
	var registry types.Registry
	if err := json.Unmarshal(data, &registry); err != nil {
		// Corrupted cache, delete it
		_ = os.Remove(p.cacheFile)
		return fmt.Errorf("corrupted cache, deleted: %w", err)
	}

	// Load into memory
	p.cacheMu.Lock()
	p.cachedData = &registry
	p.cacheTime = info.ModTime()
	p.cacheMu.Unlock()

	return nil
}

// saveToDisk saves the current cache to disk.
func (p *CachedAPIRegistryProvider) saveToDisk(registry *types.Registry) error {
	if p.cacheFile == "" {
		return fmt.Errorf("no cache file configured")
	}

	// Marshal to JSON
	data, err := json.MarshalIndent(registry, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal cache: %w", err)
	}

	// Check size before writing
	if len(data) > maxCacheFileSize {
		return fmt.Errorf("cache data too large: %d bytes", len(data))
	}

	// Write atomically using temp file + rename
	tmpFile := p.cacheFile + ".tmp"
	if err := os.WriteFile(tmpFile, data, 0o600); err != nil {
		return fmt.Errorf("failed to write cache: %w", err)
	}

	if err := os.Rename(tmpFile, p.cacheFile); err != nil {
		_ = os.Remove(tmpFile)
		return fmt.Errorf("failed to rename cache: %w", err)
	}

	return nil
}

// cleanupOldCaches removes old cache files to prevent unbounded growth.
//
//nolint:gocyclo // Cache cleanup logic naturally has complexity due to multiple passes
func (p *CachedAPIRegistryProvider) cleanupOldCaches() {
	if p.cacheFile == "" {
		return
	}

	cacheDir := filepath.Dir(p.cacheFile)

	// Get all cache files
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		return
	}

	now := time.Now()
	var totalSize int64

	// First pass: delete old files and calculate total size
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		path := filepath.Join(cacheDir, entry.Name())
		info, err := entry.Info()
		if err != nil {
			continue
		}

		// Delete files older than maxCacheAge
		if now.Sub(info.ModTime()) > maxCacheAge {
			_ = os.Remove(path)
			continue
		}

		totalSize += info.Size()
	}

	// If total size exceeds limit, delete oldest files
	if totalSize > maxTotalCacheSize {
		// Re-read directory after deletions
		entries, err := os.ReadDir(cacheDir)
		if err != nil {
			return
		}

		// Sort by modification time (oldest first)
		type fileInfo struct {
			path    string
			modTime time.Time
			size    int64
		}

		var files []fileInfo
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}

			path := filepath.Join(cacheDir, entry.Name())
			info, err := entry.Info()
			if err != nil {
				continue
			}

			files = append(files, fileInfo{
				path:    path,
				modTime: info.ModTime(),
				size:    info.Size(),
			})
		}

		// Sort by modification time
		for i := 0; i < len(files); i++ {
			for j := i + 1; j < len(files); j++ {
				if files[i].modTime.After(files[j].modTime) {
					files[i], files[j] = files[j], files[i]
				}
			}
		}

		// Delete oldest files until under limit
		for _, f := range files {
			if totalSize <= maxTotalCacheSize {
				break
			}

			if err := os.Remove(f.path); err == nil {
				totalSize -= f.size
			}
		}
	}
}

// Ensure CachedAPIRegistryProvider implements Provider interface
var _ Provider = (*CachedAPIRegistryProvider)(nil)

// GetRemoteServer returns a specific remote server by name (uses cache).
func (p *CachedAPIRegistryProvider) GetRemoteServer(name string) (*types.RemoteServerMetadata, error) {
	server, err := p.GetServer(name)
	if err != nil {
		return nil, err
	}

	if remote, ok := server.(*types.RemoteServerMetadata); ok {
		return remote, nil
	}

	return nil, fmt.Errorf("server %s is not a remote server", name)
}

// ListAvailableSkills returns skills from the registry API, with caching.
// Creates a SkillsClient on demand and fetches all skills with auto-pagination.
//
// Error semantics mirror ListAvailablePlugins' contract for the plugins cache:
//   - authentication failures (401/403, surfaced as api.RegistryHTTPError that
//     unwraps to api.ErrRegistryUnauthorized) are always propagated — stale
//     cache must never mask a changed authentication state, or a revoked token
//     would silently serve stale skills and hide the need to re-auth;
//   - other failures (network blip, 5xx) degrade gracefully to stale cache
//     when one is present;
//   - a missing skills endpoint (a 404 on the first page of the list, because
//     the registry predates skills) is treated as an empty list, matching the
//     pre-skills behavior; a 404 on a later page is a real failure;
//   - with no stale cache, any other error is returned (never nil,nil), so
//     the v0.1 registry route surfaces a real failure instead of an empty 200.
func (p *CachedAPIRegistryProvider) ListAvailableSkills() ([]types.Skill, error) {
	// Check cache
	p.skillsMu.RLock()
	if p.skillsCacheSet && time.Since(p.skillsTime) < p.cacheTTL {
		skills := p.cachedSkills
		p.skillsMu.RUnlock()
		return skills, nil
	}
	p.skillsMu.RUnlock()

	// Fetch from API
	skillsClient, err := api.NewSkillsClient(p.apiURL, p.allowPrivateIp, p.tokenSource)
	if err != nil {
		// Return cached data if available
		p.skillsMu.RLock()
		defer p.skillsMu.RUnlock()
		if p.skillsCacheSet {
			return p.cachedSkills, nil
		}
		return nil, fmt.Errorf("failed to create skills client: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// ListSkills auto-paginates internally, returning all skills in one call
	result, err := skillsClient.ListSkills(ctx, nil)
	if err != nil {
		// Auth failures must propagate — never mask with stale cache.
		var httpErr *api.RegistryHTTPError
		if errors.As(err, &httpErr) && (httpErr.StatusCode == http.StatusUnauthorized || httpErr.StatusCode == http.StatusForbidden) {
			return nil, err
		}
		// Token acquisition failures carry auth.ErrRegistryAuthRequired rather
		// than a registry HTTP status; they are auth failures too and must
		// propagate like a 401/403, exactly as refreshCache() treats them.
		if errors.Is(err, auth.ErrRegistryAuthRequired) {
			return nil, err
		}
		// A registry that does not serve the skills endpoint (a 404 on the first
		// page of the list) simply has no skills: preserve the servers-only
		// behavior of an empty list rather than surfacing the probe as a
		// route-level 500. A 404 on a later page means the endpoint answered and
		// then broke, which is a real failure and is handled below.
		if errors.Is(err, api.ErrSkillsEndpointNotServed) {
			return nil, nil
		}
		// Transient failures: degrade to stale cache if available.
		p.skillsMu.RLock()
		defer p.skillsMu.RUnlock()
		if p.skillsCacheSet {
			return p.cachedSkills, nil
		}
		// No stale cache: surface the error rather than nil,nil so the
		// v0.1 registry route does not answer 200 [] on a real failure.
		return nil, err
	}

	allSkills := make([]types.Skill, 0, len(result.Skills))
	for _, s := range result.Skills {
		if s != nil {
			allSkills = append(allSkills, *s)
		}
	}

	// Update cache
	p.skillsMu.Lock()
	p.cachedSkills = allSkills
	p.skillsCacheSet = true
	p.skillsTime = time.Now()
	p.skillsMu.Unlock()

	return allSkills, nil
}

// ListAvailablePlugins returns plugins from the registry API, with caching.
// Creates a PluginsClient on demand and fetches all plugins with auto-pagination.
//
// Error semantics mirror refreshCache's contract for the servers cache:
//   - authentication failures (401/403, surfaced as api.RegistryHTTPError that
//     unwraps to api.ErrRegistryUnauthorized) are always propagated — stale
//     cache must never mask a changed authentication state, or a revoked token
//     would silently serve stale data and hide the need to re-auth;
//   - other failures (network blip, 5xx) degrade gracefully to stale cache
//     when one is present;
//   - with no stale cache, the error is returned (never nil,nil), so the v0.1
//     registry route surfaces a real failure instead of an empty 200.
func (p *CachedAPIRegistryProvider) ListAvailablePlugins() ([]types.Plugin, error) {
	// Check cache
	p.pluginsMu.RLock()
	if p.pluginsCacheSet && time.Since(p.pluginsTime) < p.cacheTTL {
		plugins := p.cachedPlugins
		p.pluginsMu.RUnlock()
		return plugins, nil
	}
	p.pluginsMu.RUnlock()

	// Fetch from API
	pluginsClient, err := api.NewPluginsClient(p.apiURL, p.allowPrivateIp, p.tokenSource)
	if err != nil {
		// Client construction is a local failure (bad URL / transport), not an
		// auth-state change: fall back to stale cache when available.
		p.pluginsMu.RLock()
		defer p.pluginsMu.RUnlock()
		if p.pluginsCacheSet {
			return p.cachedPlugins, nil
		}
		return nil, fmt.Errorf("failed to create plugins client: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// ListPlugins auto-paginates internally, returning all plugins in one call
	result, err := pluginsClient.ListPlugins(ctx, nil)
	if err != nil {
		// Auth failures must propagate — never mask with stale cache.
		var httpErr *api.RegistryHTTPError
		if errors.As(err, &httpErr) && (httpErr.StatusCode == http.StatusUnauthorized || httpErr.StatusCode == http.StatusForbidden) {
			return nil, err
		}
		// A token that cannot be acquired is an auth failure too, not a transient one.
		if errors.Is(err, auth.ErrRegistryAuthRequired) {
			return nil, err
		}
		// Transient failures: degrade to stale cache if available.
		p.pluginsMu.RLock()
		defer p.pluginsMu.RUnlock()
		if p.pluginsCacheSet {
			return p.cachedPlugins, nil
		}
		// No stale cache: surface the error rather than nil,nil so the
		// v0.1 registry route does not answer 200 [] on a real failure.
		return nil, err
	}

	allPlugins := make([]types.Plugin, 0, len(result.Plugins))
	for _, pl := range result.Plugins {
		if pl != nil {
			allPlugins = append(allPlugins, *pl)
		}
	}

	// Update cache
	p.pluginsMu.Lock()
	p.cachedPlugins = allPlugins
	p.pluginsCacheSet = true
	p.pluginsTime = time.Now()
	p.pluginsMu.Unlock()

	return allPlugins, nil
}

// ConvertServerJSON wraps ConvertServerJSON for cached provider
func (*CachedAPIRegistryProvider) ConvertServerJSON(serverJSON *v0.ServerJSON) (types.ServerMetadata, error) {
	return ConvertServerJSON(serverJSON)
}

// ConvertServersToMetadataWithCache wraps ConvertServersToMetadata for cached provider
func (*CachedAPIRegistryProvider) ConvertServersToMetadataWithCache(servers []*v0.ServerJSON) ([]types.ServerMetadata, error) {
	return ConvertServersToMetadata(servers)
}

// GetServerWithContext returns a specific server by name with context support
func (p *CachedAPIRegistryProvider) GetServerWithContext(ctx context.Context, name string) (types.ServerMetadata, error) {
	// Check if context is already cancelled
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	return p.GetServer(name)
}

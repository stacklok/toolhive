// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package usagemetrics

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"time"

	"github.com/google/uuid"
)

const (
	// defaultInventoryEndpoint receives inventory reports. It is separate from
	// the tool count endpoint on purpose: inventory reports are not proxies and
	// carry no tool calls, so they must never land in the tool count data that
	// existing proxy and user metrics are computed from.
	defaultInventoryEndpoint = "https://updates.stacklok.com/api/v1/inventory"

	// inventoryComponent is the User-Agent component of inventory reports from
	// an API server that ToolHive Studio has not used.
	inventoryComponent = "serve"
	// inventoryComponentUI is the User-Agent component of inventory reports
	// once ToolHive Studio has used the API server. It matches the component
	// the update check reports for Studio requests, so dashboards can tell
	// Studio users from CLI users.
	inventoryComponentUI = "UI"

	// inventoryFirstReportDelay gives a freshly started API server time to
	// settle (and the update check time to create the anonymous ID) before the
	// first report.
	inventoryFirstReportDelay = time.Minute
	// inventoryReportInterval is how often the inventory is reported after the
	// first report. The inventory is state, not a tally, so a missed or repeated
	// report loses or double-counts nothing.
	inventoryReportInterval = time.Hour
)

// clientKeyPattern is the format the update service accepts for client keys.
// Keys are ToolHive client identifiers; anything else is reported as "other".
var clientKeyPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// Inventory describes the skills and plugins installed through ToolHive.
// Skill and plugin names, references and paths are never part of it.
type Inventory struct {
	// Skills is the number of installed skills, across all scopes and projects.
	Skills int64
	// Plugins is the number of installed plugins, across all scopes and projects.
	Plugins int64
	// SkillsByClient counts installed skills per AI client. Keys must be
	// ToolHive client identifiers (such as "claude-code") or "other".
	SkillsByClient map[string]int64
	// PluginsByClient counts installed plugins per AI client, keyed like
	// SkillsByClient.
	PluginsByClient map[string]int64
}

// InventoryRecord is the payload of an inventory report.
type InventoryRecord struct {
	Timestamp string `json:"timestamp"` // RFC 3339 in UTC

	SkillCount      int64            `json:"skill_count"`
	PluginCount     int64            `json:"plugin_count"`
	SkillsByClient  map[string]int64 `json:"skills_by_client,omitempty"`
	PluginsByClient map[string]int64 `json:"plugins_by_client,omitempty"`
}

// InventoryReporter periodically reports the skill and plugin inventory of a
// ToolHive API server. Every report is a full snapshot, so the latest report of
// a day is that day's inventory.
type InventoryReporter struct {
	instanceID string
	snapshot   func(context.Context) (Inventory, error)
	enabled    func() bool
	fromStudio func() bool
	client     *Client
	firstDelay time.Duration
	interval   time.Duration
}

// NewInventoryReporter creates a reporter. snapshot returns the current
// inventory and enabled reports whether usage metrics are allowed; both are
// called before every report, so an opt-out takes effect without a restart.
// fromStudio reports whether ToolHive Studio has used the API server; it is
// also called before every report, and while it returns true reports carry the
// UI component instead of serve.
func NewInventoryReporter(
	snapshot func(context.Context) (Inventory, error),
	enabled func() bool,
	fromStudio func() bool,
) (*InventoryReporter, error) {
	if snapshot == nil {
		return nil, errors.New("inventory snapshot function is required")
	}
	if enabled == nil {
		return nil, errors.New("inventory enabled function is required")
	}
	if fromStudio == nil {
		return nil, errors.New("inventory fromStudio function is required")
	}
	return &InventoryReporter{
		instanceID: uuid.NewString(),
		snapshot:   snapshot,
		enabled:    enabled,
		fromStudio: fromStudio,
		client:     NewClient(defaultInventoryEndpoint),
		firstDelay: inventoryFirstReportDelay,
		interval:   inventoryReportInterval,
	}, nil
}

// Run reports the inventory shortly after it is called and then once per
// interval, until ctx is cancelled. It blocks; run it in its own goroutine.
func (r *InventoryReporter) Run(ctx context.Context) {
	timer := time.NewTimer(r.firstDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			r.report(ctx)
			timer.Reset(r.interval)
		}
	}
}

// report sends one inventory snapshot. Failures are logged at DEBUG and
// otherwise ignored: the next report carries the full state again.
func (r *InventoryReporter) report(ctx context.Context) {
	if !r.enabled() {
		return
	}
	inv, err := r.snapshot(ctx)
	if err != nil {
		slog.Debug("failed to collect skill and plugin inventory", "error", err)
		return
	}
	component := func() string {
		if r.fromStudio() {
			return inventoryComponentUI
		}
		return inventoryComponent
	}()
	if err := r.client.send(ctx, r.instanceID, component, inv.record(time.Now().UTC())); err != nil {
		slog.Debug("failed to send skill and plugin inventory", "error", err)
	}
}

// record builds the report payload for the inventory at the given time.
func (inv Inventory) record(now time.Time) InventoryRecord {
	return InventoryRecord{
		Timestamp:       now.Format(time.RFC3339),
		SkillCount:      max(inv.Skills, 0),
		PluginCount:     max(inv.Plugins, 0),
		SkillsByClient:  normalizeClientCounts(inv.SkillsByClient),
		PluginsByClient: normalizeClientCounts(inv.PluginsByClient),
	}
}

// normalizeClientCounts returns a copy of counts with malformed keys folded
// into "other" and non-positive counts dropped, or nil when nothing is left.
func normalizeClientCounts(counts map[string]int64) map[string]int64 {
	out := make(map[string]int64, len(counts))
	for client, n := range counts {
		if n <= 0 {
			continue
		}
		if !clientKeyPattern.MatchString(client) {
			client = ValueOther
		}
		out[client] += n
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

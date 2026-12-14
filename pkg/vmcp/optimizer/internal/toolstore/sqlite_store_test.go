// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package toolstore

import (
	"context"
	"fmt"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive-core/mcpcompat/server"
	"github.com/stacklok/toolhive/pkg/vmcp/optimizer/internal/types"
)

// withEmbedTurnWait overrides defaultEmbedTurnWait.
func withEmbedTurnWait(wait time.Duration) Option {
	return func(s *sqliteToolStore) {
		s.embedTurnWait = wait
	}
}

// testDBCounter ensures each test gets a unique in-memory database.
var testDBCounter atomic.Int64

func newTestStore(t *testing.T, embeddingClient types.EmbeddingClient, cfg *types.OptimizerConfig) sqliteToolStore {
	t.Helper()
	id := testDBCounter.Add(1)
	store, err := newSQLiteToolStore(fmt.Sprintf("file:testdb_%d?mode=memory&cache=shared", id), embeddingClient, cfg)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = store.Close()
	})
	return store
}

func toolNames(tools []server.ServerTool) []string {
	names := make([]string, len(tools))
	for i, t := range tools {
		names[i] = t.Tool.Name
	}
	return names
}

func makeTools(tools ...mcp.Tool) []server.ServerTool {
	result := make([]server.ServerTool, len(tools))
	for i, tool := range tools {
		result[i] = server.ServerTool{Tool: tool}
	}
	return result
}

func TestNewSQLiteToolStore(t *testing.T) {
	t.Parallel()

	t.Run("without embedding client", func(t *testing.T) {
		t.Parallel()
		store := newTestStore(t, nil, nil)
		require.NotNil(t, store.db)
		require.NotNil(t, store.keepAlive)
		require.Nil(t, store.embeddingClient)
	})

	t.Run("with embedding client", func(t *testing.T) {
		t.Parallel()
		client := newFakeEmbeddingClient(384)
		store := newTestStore(t, client, nil)
		require.NotNil(t, store.embeddingClient)
	})
}

// TestSQLiteToolStore_SurvivesCanceledStatement is a regression test for #5889.
//
// Canceling a statement mid-flight makes modernc.org/sqlite interrupt the
// connection, which database/sql then discards rather than returning to the
// pool. Without the store's keep-alive connection that empties the pool, and
// emptying the pool destroys the shared in-memory database: every later
// operation fails with "no such table: llm_capabilities" until the process
// restarts.
func TestSQLiteToolStore_SurvivesCanceledStatement(t *testing.T) {
	t.Parallel()

	store := newTestStore(t, nil, nil)
	tools := makeTools(mcp.NewTool("read_file", mcp.WithDescription("Read a file from disk")))
	require.NoError(t, store.UpsertTools(context.Background(), tools))

	// Counting to 200 million takes far longer than the deadline below, so the
	// statement is always canceled while it is still executing.
	const slowQuery = `WITH RECURSIVE counter(x) AS (
		SELECT 1 UNION ALL SELECT x + 1 FROM counter WHERE x < 200000000
	) SELECT count(*) FROM counter`

	for range 3 {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		var count int
		require.Error(t, store.db.QueryRowContext(ctx, slowQuery).Scan(&count))
		cancel()
	}

	// The store still works: schema, FTS5 index and rows all intact.
	results, err := store.Search(
		context.Background(),
		types.SearchQuery{Description: "read a file"},
		toolNames(tools),
	)
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.Equal(t, "read_file", results[0].Name)
}

func TestSQLiteToolStore_UpsertTools(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		initial      []server.ServerTool
		upsert       []server.ServerTool
		searchQuery  string
		allowedTools []string
		wantLen      int
		wantDesc     string
	}{
		{
			name: "insert new tools",
			upsert: makeTools(
				mcp.NewTool("read_file", mcp.WithDescription("Read a file from disk")),
				mcp.NewTool("write_file", mcp.WithDescription("Write content to a file")),
			),
			searchQuery:  "file",
			allowedTools: []string{"read_file", "write_file"},
			wantLen:      2,
		},
		{
			name: "overwrite updates description",
			initial: makeTools(
				mcp.NewTool("read_file", mcp.WithDescription("Read a file")),
			),
			upsert: makeTools(
				mcp.NewTool("read_file", mcp.WithDescription("Read any file from the filesystem")),
			),
			searchQuery:  "filesystem",
			allowedTools: []string{"read_file"},
			wantLen:      1,
			wantDesc:     "Read any file from the filesystem",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newTestStore(t, nil, nil)
			ctx := context.Background()

			if tc.initial != nil {
				require.NoError(t, store.UpsertTools(ctx, tc.initial))
			}
			require.NoError(t, store.UpsertTools(ctx, tc.upsert))

			results, err := store.Search(ctx, types.SearchQuery{Description: tc.searchQuery}, tc.allowedTools)
			require.NoError(t, err)
			require.Len(t, results, tc.wantLen)
			if tc.wantDesc != "" && len(results) > 0 {
				require.Equal(t, tc.wantDesc, results[0].Description)
			}
		})
	}
}

// TestSQLiteToolStore_UpsertTools_KeepsFTSIndexInStep verifies repeated
// upserts of the same tools leave exactly one FTS5 entry per tool, and that
// the index itself holds no entry for a term dropped from a description.
func TestSQLiteToolStore_UpsertTools_KeepsFTSIndexInStep(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, nil, nil)
	ctx := context.Background()
	allowed := []string{"read_file", "write_file"}

	descriptions := []string{"alpha", "bravo", "charlie", "delta", "echo"}
	for _, word := range descriptions {
		require.NoError(t, store.UpsertTools(ctx, makeTools(
			mcp.NewTool("read_file", mcp.WithDescription("Read a file "+word)),
			mcp.NewTool("write_file", mcp.WithDescription("Write a file "+word)),
		)))
	}

	// The docsize shadow table holds one row per indexed document, so it
	// counts what the FTS5 index holds rather than the content table.
	var indexed int
	require.NoError(t, store.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM llm_capabilities_fts_docsize").Scan(&indexed))
	require.Equal(t, 2, indexed, "each tool must have exactly one FTS5 entry after repeated upserts")

	// Count index hits directly. Search joins hits back to the table on rowid,
	// which hides an entry left behind for a row that no longer exists, so it
	// cannot see a stale entry; a MATCH on the FTS5 table alone can.
	for _, stale := range descriptions[:len(descriptions)-1] {
		var hits int
		require.NoError(t, store.db.QueryRowContext(ctx,
			"SELECT COUNT(*) FROM llm_capabilities_fts WHERE llm_capabilities_fts MATCH ?", stale).Scan(&hits))
		require.Zero(t, hits, "the index must hold no entry for a replaced term: %s", stale)
	}

	results, err := store.Search(ctx, types.SearchQuery{Description: "echo"}, allowed)
	require.NoError(t, err)
	require.Len(t, results, 2)
}

func TestSQLiteToolStore_UpsertTools_WithEmbeddings(t *testing.T) {
	t.Parallel()
	client := newFakeEmbeddingClient(384)
	store := newTestStore(t, client, nil)
	ctx := context.Background()

	tools := makeTools(
		mcp.NewTool("read_file", mcp.WithDescription("Read a file from disk")),
		mcp.NewTool("send_email", mcp.WithDescription("Send an email message")),
	)
	require.NoError(t, store.UpsertTools(ctx, tools))

	// Verify embeddings were stored
	var count int
	err := store.db.QueryRow("SELECT COUNT(*) FROM llm_capabilities WHERE embedding IS NOT NULL").Scan(&count)
	require.NoError(t, err)
	require.Equal(t, 2, count)
}

func TestSQLiteToolStore_Search(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		tools        []server.ServerTool
		query        string
		keywords     []string
		allowedTools []string
		wantNames    []string
		wantNonEmpty bool // just assert results are non-empty (when exact names vary)
	}{
		{
			name: "search by name",
			tools: makeTools(
				mcp.NewTool("github_create_issue", mcp.WithDescription("Create a GitHub issue")),
				mcp.NewTool("github_list_repos", mcp.WithDescription("List GitHub repositories")),
				mcp.NewTool("slack_send_message", mcp.WithDescription("Send a Slack message")),
			),
			query:        "github",
			allowedTools: []string{"github_create_issue", "github_list_repos", "slack_send_message"},
			wantNames:    []string{"github_create_issue", "github_list_repos"},
		},
		{
			name: "search by description",
			tools: makeTools(
				mcp.NewTool("tool_a", mcp.WithDescription("Manage Kubernetes deployments")),
				mcp.NewTool("tool_b", mcp.WithDescription("Send email notifications")),
			),
			query:        "Kubernetes",
			allowedTools: []string{"tool_a", "tool_b"},
			wantNames:    []string{"tool_a"},
		},
		{
			name: "scoped to allowedTools",
			tools: makeTools(
				mcp.NewTool("file_read", mcp.WithDescription("Read files")),
				mcp.NewTool("file_write", mcp.WithDescription("Write files")),
				mcp.NewTool("file_delete", mcp.WithDescription("Delete files")),
			),
			query:        "file",
			allowedTools: []string{"file_read", "file_write"},
			wantNames:    []string{"file_read", "file_write"},
		},
		{
			name: "empty allowedTools returns no results",
			tools: makeTools(
				mcp.NewTool("tool_a", mcp.WithDescription("Tool A")),
				mcp.NewTool("tool_b", mcp.WithDescription("Tool B")),
			),
			query:        "tool",
			allowedTools: nil,
			wantNames:    nil,
		},
		{
			name: "no matches",
			tools: makeTools(
				mcp.NewTool("read_file", mcp.WithDescription("Read a file")),
			),
			query:        "nonexistent_xyz_query",
			allowedTools: []string{"read_file"},
			wantNames:    nil,
		},
		{
			name: "empty query returns no results",
			tools: makeTools(
				mcp.NewTool("read_file", mcp.WithDescription("Read a file")),
			),
			query:        "",
			allowedTools: []string{"read_file"},
			wantNames:    nil,
		},
		{
			name: "whitespace-only query returns no results",
			tools: makeTools(
				mcp.NewTool("read_file", mcp.WithDescription("Read a file")),
			),
			query:        "   ",
			allowedTools: []string{"read_file"},
			wantNames:    nil,
		},
		{
			name: "special chars - multi-word query matches",
			tools: makeTools(
				mcp.NewTool("read_file", mcp.WithDescription("Read a file from disk")),
			),
			query:        "read disk",
			allowedTools: []string{"read_file"},
			wantNonEmpty: true,
		},
		{
			name: "BM25 returns results for matching query",
			tools: makeTools(
				mcp.NewTool("generic_tool", mcp.WithDescription("A tool that does many things including search")),
				mcp.NewTool("search_tool", mcp.WithDescription("Search for files, search documents, search everything")),
			),
			query:        "search",
			allowedTools: []string{"generic_tool", "search_tool"},
			wantNonEmpty: true,
		},
		{
			name: "keywords surface a tool the description alone misses",
			tools: makeTools(
				mcp.NewTool("run_query", mcp.WithDescription("Executes arbitrary commands against a Postgres datastore")),
			),
			query:        "do something with data",
			keywords:     []string{"postgres"},
			allowedTools: []string{"run_query"},
			wantNames:    []string{"run_query"},
		},
		{
			// Negative twin of the case above. Without it, that case would keep
			// passing if keywords were ignored but the description happened to
			// start matching (say, if "data" left problematicWords).
			name: "same description without keywords finds nothing",
			tools: makeTools(
				mcp.NewTool("run_query", mcp.WithDescription("Executes arbitrary commands against a Postgres datastore")),
			),
			query:        "do something with data",
			keywords:     nil,
			allowedTools: []string{"run_query"},
			wantNames:    nil,
		},
		{
			name: "keywords all problematic falls back to description",
			tools: makeTools(
				mcp.NewTool("read_file", mcp.WithDescription("Read a file from disk")),
			),
			query:        "read disk",
			keywords:     []string{"table", "schema"},
			allowedTools: []string{"read_file"},
			wantNames:    []string{"read_file"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newTestStore(t, nil, nil)
			ctx := context.Background()

			require.NoError(t, store.UpsertTools(ctx, tc.tools))

			results, err := store.Search(ctx, types.SearchQuery{Description: tc.query, Keywords: tc.keywords}, tc.allowedTools)
			require.NoError(t, err)

			if tc.wantNonEmpty {
				require.NotEmpty(t, results)
			} else {
				var gotNames []string
				for _, r := range results {
					gotNames = append(gotNames, r.Name)
				}
				require.ElementsMatch(t, tc.wantNames, gotNames)
			}

		})
	}
}

func TestSQLiteToolStore_Search_ResultsCapped(t *testing.T) {
	t.Parallel()

	maxTools := 3
	tests := []struct {
		name    string
		cfg     *types.OptimizerConfig
		wantMax int
	}{
		{
			name:    "default max tools",
			cfg:     nil,
			wantMax: DefaultMaxToolsToReturn,
		},
		{
			name: "custom max tools",
			cfg: &types.OptimizerConfig{
				MaxToolsToReturn: &maxTools,
			},
			wantMax: 3,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newTestStore(t, nil, tc.cfg)
			ctx := context.Background()

			tools := makeTools(
				mcp.NewTool("file_read", mcp.WithDescription("Read files")),
				mcp.NewTool("file_write", mcp.WithDescription("Write files")),
				mcp.NewTool("file_delete", mcp.WithDescription("Delete files")),
				mcp.NewTool("file_copy", mcp.WithDescription("Copy files")),
				mcp.NewTool("file_move", mcp.WithDescription("Move files")),
				mcp.NewTool("file_list", mcp.WithDescription("List files")),
			)
			require.NoError(t, store.UpsertTools(ctx, tools))

			results, err := store.Search(ctx, types.SearchQuery{Description: "file"}, toolNames(tools))
			require.NoError(t, err)
			require.LessOrEqual(t, len(results), tc.wantMax,
				"results should be capped at %d", tc.wantMax)
		})
	}
}

func TestSQLiteToolStore_Close(t *testing.T) {
	t.Parallel()

	t.Run("close without embedding client", func(t *testing.T) {
		t.Parallel()
		store := newTestStore(t, nil, nil)
		require.NoError(t, store.Close())
	})

	t.Run("close with embedding client", func(t *testing.T) {
		t.Parallel()
		client := newFakeEmbeddingClient(384)
		store := newTestStore(t, client, nil)
		require.NoError(t, store.Close())
	})

	t.Run("double close is safe", func(t *testing.T) {
		t.Parallel()
		store := newTestStore(t, nil, nil)
		require.NoError(t, store.Close())
		// sql.DB.Close() returns nil on repeated calls
		require.NoError(t, store.Close())
	})
}

func TestSQLiteToolStore_Concurrent(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, nil, nil)
	ctx := context.Background()

	initial := makeTools(
		mcp.NewTool("tool_0", mcp.WithDescription("Initial tool")),
	)
	require.NoError(t, store.UpsertTools(ctx, initial))

	const numGoroutines = 10
	var wg sync.WaitGroup

	for i := range numGoroutines {
		wg.Add(2)

		go func(idx int) {
			defer wg.Done()
			tools := makeTools(
				mcp.NewTool(
					fmt.Sprintf("concurrent_tool_%d", idx),
					mcp.WithDescription(fmt.Sprintf("Concurrent tool number %d", idx)),
				),
			)
			if err := store.UpsertTools(ctx, tools); err != nil {
				t.Errorf("concurrent upsert failed for goroutine %d: %v", idx, err)
			}
		}(i)

		go func(idx int) {
			defer wg.Done()
			// Pass a known tool name so we don't hit the empty-allowedTools shortcut
			_, err := store.Search(ctx, types.SearchQuery{Description: "tool"}, []string{"tool_0"})
			if err != nil {
				t.Errorf("concurrent search failed for goroutine %d: %v", idx, err)
			}
		}(i)
	}

	wg.Wait()
}

func TestSQLiteToolStore_SemanticSearch(t *testing.T) {
	t.Parallel()
	client := newFakeEmbeddingClient(384)
	store := newTestStore(t, client, nil)
	ctx := context.Background()

	tools := makeTools(
		mcp.NewTool("read_file", mcp.WithDescription("Read a file from disk")),
		mcp.NewTool("write_file", mcp.WithDescription("Write content to a file")),
		mcp.NewTool("send_email", mcp.WithDescription("Send an email message")),
		mcp.NewTool("list_repos", mcp.WithDescription("List GitHub repositories")),
	)
	require.NoError(t, store.UpsertTools(ctx, tools))

	results, err := store.searchSemantic(ctx, "read a file from disk", toolNames(tools), DefaultMaxToolsToReturn)
	require.NoError(t, err)
	require.NotEmpty(t, results)
}

func TestSQLiteToolStore_HybridSearch(t *testing.T) {
	t.Parallel()
	client := newFakeEmbeddingClient(384)
	store := newTestStore(t, client, nil)
	ctx := context.Background()

	tools := makeTools(
		mcp.NewTool("read_file", mcp.WithDescription("Read a file from disk")),
		mcp.NewTool("write_file", mcp.WithDescription("Write content to a file")),
		mcp.NewTool("send_email", mcp.WithDescription("Send an email message")),
	)
	require.NoError(t, store.UpsertTools(ctx, tools))

	// Hybrid search should return results from both FTS5 and semantic
	results, err := store.Search(ctx, types.SearchQuery{Description: "file"}, toolNames(tools))
	require.NoError(t, err)
	require.NotEmpty(t, results)
	require.LessOrEqual(t, len(results), DefaultMaxToolsToReturn)
}

// TestSQLiteToolStore_SemanticArmEmbedsDescriptionOnly pins half of the hybrid
// design: whatever the keywords are, the semantic arm embeds Description and
// nothing else. A regression that embedded the keywords, or a concatenation of
// both fields, would go unnoticed through result assertions alone, because the
// merged set can look identical either way.
//
// The other half, keywords driving the lexical arm, is covered by the
// "keywords surface a tool the description alone misses" case in
// TestSQLiteToolStore_Search, which runs FTS5-only so the semantic arm cannot
// mask the result.
func TestSQLiteToolStore_SemanticArmEmbedsDescriptionOnly(t *testing.T) {
	t.Parallel()
	client := newFakeEmbeddingClient(384)
	store := newTestStore(t, client, nil)
	ctx := context.Background()

	tools := makeTools(
		mcp.NewTool("run_query", mcp.WithDescription("Executes arbitrary commands against a Postgres datastore")),
		mcp.NewTool("send_email", mcp.WithDescription("Send an email message")),
	)
	require.NoError(t, store.UpsertTools(ctx, tools))

	_, err := store.Search(ctx, types.SearchQuery{
		Description: "do something with data",
		Keywords:    []string{"postgres", "sql"},
	}, toolNames(tools))
	require.NoError(t, err)

	require.Equal(t, []string{"do something with data"}, client.embeddedTexts(),
		"semantic arm must embed Description verbatim, never the keywords")
}

// TestSQLiteToolStore_KeywordsOnly covers a SearchQuery with no description.
// FindTool rejects that upstream, but the store is a separate unit.
func TestSQLiteToolStore_KeywordsOnly(t *testing.T) {
	t.Parallel()

	tools := makeTools(
		mcp.NewTool("github_create_issue", mcp.WithDescription("Create a GitHub issue")),
		mcp.NewTool("slack_send_message", mcp.WithDescription("Send a Slack message")),
	)

	t.Run("keywords alone drive the lexical arm", func(t *testing.T) {
		t.Parallel()
		// FTS5-only, so the semantic arm cannot supply the match.
		store := newTestStore(t, nil, nil)
		ctx := context.Background()
		require.NoError(t, store.UpsertTools(ctx, tools))

		results, err := store.Search(ctx, types.SearchQuery{
			Keywords: []string{"github"},
		}, toolNames(tools))
		require.NoError(t, err)
		require.Equal(t, []string{"github_create_issue"}, matchNames(results))
	})

	t.Run("hybrid tolerates an empty description", func(t *testing.T) {
		t.Parallel()
		client := newFakeEmbeddingClient(384)
		store := newTestStore(t, client, nil)
		ctx := context.Background()
		require.NoError(t, store.UpsertTools(ctx, tools))

		_, err := store.Search(ctx, types.SearchQuery{
			Keywords: []string{"github"},
		}, toolNames(tools))
		require.NoError(t, err)
		// The semantic arm still runs and embeds the empty description.
		require.Equal(t, []string{""}, client.embeddedTexts())
	})
}

func TestSQLiteToolStore_ConcurrentSemantic(t *testing.T) {
	t.Parallel()
	client := newFakeEmbeddingClient(384)
	store := newTestStore(t, client, nil)
	ctx := context.Background()

	tools := makeTools(
		mcp.NewTool("read_file", mcp.WithDescription("Read a file from disk")),
		mcp.NewTool("write_file", mcp.WithDescription("Write content to a file")),
	)
	require.NoError(t, store.UpsertTools(ctx, tools))

	const numGoroutines = 10
	var wg sync.WaitGroup

	for i := range numGoroutines {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := store.Search(ctx, types.SearchQuery{Description: "file"}, toolNames(tools))
			if err != nil {
				t.Errorf("concurrent semantic search failed for goroutine %d: %v", idx, err)
			}
		}(i)
	}

	wg.Wait()
}

func TestSQLiteToolStore_EmbeddingRoundTrip(t *testing.T) {
	t.Parallel()

	// Verify that embeddings survive encode/decode round-trip
	original := []float32{0.1, -0.2, 0.3, 0.0, -1.0, 1.0}
	encoded := encodeEmbedding(original)
	decoded := decodeEmbedding(encoded)
	require.Equal(t, original, decoded)
}

// TestSanitizeFTS5Terms covers both callers of the sanitizer: an explicit
// keyword list, and the words of a description. Both converge on the same
// function, so a single-element slice containing spaces exercises the same
// whitespace split that strings.Fields(description) produces.
func TestSanitizeFTS5Terms(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		terms    []string
		wantExpr string
	}{
		{name: "single term", terms: []string{"simple"}, wantExpr: `"simple"`},
		{name: "two terms", terms: []string{"two", "words"}, wantExpr: `"two" OR "words"`},
		{name: "three terms", terms: []string{"hello", "world", "foo"}, wantExpr: `"hello" OR "world" OR "foo"`},
		{name: "nil list", terms: nil, wantExpr: ""},
		{name: "whitespace-only entry", terms: []string{"   "}, wantExpr: ""},
		{name: "empty string entry", terms: []string{""}, wantExpr: ""},

		// Special chars are NOT stripped; quoting makes them inert to FTS5.
		{name: "colon", terms: []string{"key:value"}, wantExpr: `"key:value"`},
		{name: "embedded quotes", terms: []string{`"quoted"`}, wantExpr: `"""quoted"""`},
		{name: "trailing star", terms: []string{"read*"}, wantExpr: `"read*"`},
		{name: "all stars", terms: []string{"***"}, wantExpr: `"***"`},
		{name: "plus operator", terms: []string{"read", "+", "file"}, wantExpr: `"read" OR "+" OR "file"`},

		// Problematic words are dropped, not phrase-searched. A phrase search
		// would demand exact adjacency and reliably match nothing.
		{name: "problematic word dropped", terms: []string{"name", "lookup"}, wantExpr: `"lookup"`},
		{name: "problematic word in middle", terms: []string{"search", "description", "fast"}, wantExpr: `"search" OR "fast"`},
		{name: "problematic word leaves two", terms: []string{"read", "tool", "write"}, wantExpr: `"read" OR "write"`},
		{name: "problematic word leaves one", terms: []string{"schema", "definition"}, wantExpr: `"definition"`},
		{name: "all problematic", terms: []string{"table", "schema"}, wantExpr: ""},
		{name: "mixed problematic and valid", terms: []string{"table", "postgres"}, wantExpr: `"postgres"`},

		// A single entry containing spaces splits, matching the description path.
		{name: "multi-word entry splits", terms: []string{"list issues"}, wantExpr: `"list" OR "issues"`},
		{name: "multi-word entry drops problematic", terms: []string{"name lookup"}, wantExpr: `"lookup"`},
		{name: "every word problematic yields empty", terms: []string{"name value"}, wantExpr: ""},

		{name: "duplicates deduped", terms: []string{"github", "github"}, wantExpr: `"github"`},
		{name: "dedup is case-insensitive", terms: []string{"GitHub", "github"}, wantExpr: `"GitHub"`},
		{name: "escapes embedded quote", terms: []string{`db"name`}, wantExpr: `"db""name"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			gotExpr := sanitizeFTS5Terms(tt.terms)
			require.Equal(t, tt.wantExpr, gotExpr)
		})
	}
}

func TestHybridSearchLimits(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		total        int
		ratio        float64
		wantFTS      int
		wantSemantic int
	}{
		{name: "all FTS5", total: 8, ratio: 0.0, wantFTS: 8, wantSemantic: 0},
		{name: "all semantic", total: 8, ratio: 1.0, wantFTS: 0, wantSemantic: 8},
		{name: "even split", total: 8, ratio: 0.5, wantFTS: 4, wantSemantic: 4},
		{name: "mostly semantic", total: 10, ratio: 0.7, wantFTS: 3, wantSemantic: 7},
		{name: "mostly FTS5", total: 10, ratio: 0.3, wantFTS: 7, wantSemantic: 3},
		{name: "rounding up", total: 7, ratio: 0.5, wantFTS: 3, wantSemantic: 4},
		{name: "zero total", total: 0, ratio: 0.5, wantFTS: 0, wantSemantic: 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fts, semantic := hybridSearchLimits(tc.total, tc.ratio)
			require.Equal(t, tc.wantFTS, fts, "FTS limit")
			require.Equal(t, tc.wantSemantic, semantic, "semantic limit")
			require.Equal(t, tc.total, fts+semantic, "limits must sum to total")
		})
	}
}

func TestMergeResults(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		fts        []mcp.Tool
		semantic   []mcp.Tool
		maxResults int
		wantNames  []string // expected names in order (semantic first, then FTS5)
	}{
		{
			name: "deduplicates keeping semantic entry",
			fts: []mcp.Tool{
				{Name: "tool_a", Description: "A"},
			},
			semantic: []mcp.Tool{
				{Name: "tool_a", Description: "A"},
			},
			maxResults: 10,
			wantNames:  []string{"tool_a"},
		},
		{
			name: "semantic results come first",
			fts: []mcp.Tool{
				{Name: "tool_a", Description: "A"},
			},
			semantic: []mcp.Tool{
				{Name: "tool_b", Description: "B"},
			},
			maxResults: 10,
			wantNames:  []string{"tool_b", "tool_a"},
		},
		{
			name: "preserves order within each group",
			fts: []mcp.Tool{
				{Name: "tool_c", Description: "C"},
				{Name: "tool_a", Description: "A"},
			},
			semantic: []mcp.Tool{
				{Name: "tool_b", Description: "B"},
			},
			maxResults: 10,
			wantNames:  []string{"tool_b", "tool_c", "tool_a"},
		},
		{
			name: "truncates to maxResults",
			fts: []mcp.Tool{
				{Name: "tool_a", Description: "A"},
				{Name: "tool_b", Description: "B"},
				{Name: "tool_c", Description: "C"},
			},
			semantic: []mcp.Tool{
				{Name: "tool_d", Description: "D"},
				{Name: "tool_e", Description: "E"},
			},
			maxResults: 3,
			wantNames:  []string{"tool_d", "tool_e", "tool_a"},
		},
		{
			name:       "both empty",
			fts:        nil,
			semantic:   nil,
			maxResults: 10,
			wantNames:  nil,
		},
		{
			name: "dedup with truncate combined",
			fts: []mcp.Tool{
				{Name: "dup", Description: "D"},
				{Name: "best", Description: "B"},
				{Name: "worst", Description: "W"},
			},
			semantic: []mcp.Tool{
				{Name: "dup", Description: "D"},
				{Name: "mid", Description: "M"},
			},
			maxResults: 3,
			wantNames:  []string{"dup", "mid", "best"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			merged := mergeResults(tc.fts, tc.semantic, tc.maxResults)

			var gotNames []string
			for _, m := range merged {
				gotNames = append(gotNames, m.Name)
			}
			require.Equal(t, tc.wantNames, gotNames)
		})
	}
}

func TestSQLiteToolStore_ConfigDefaults(t *testing.T) {
	t.Parallel()

	maxTools := 3
	hybridRatio := 0.8
	semanticThreshold := 0.5

	tests := []struct {
		name                  string
		cfg                   *types.OptimizerConfig
		wantMaxTools          int
		wantHybridRatio       float64
		wantSemanticThreshold float64
	}{
		{
			name:                  "nil config uses defaults",
			cfg:                   nil,
			wantMaxTools:          DefaultMaxToolsToReturn,
			wantHybridRatio:       DefaultHybridSemanticToolsRatio,
			wantSemanticThreshold: DefaultSemanticDistanceThreshold,
		},
		{
			name: "nil pointer fields use defaults",
			cfg: &types.OptimizerConfig{
				EmbeddingService: "http://example.com:8080",
			},
			wantMaxTools:          DefaultMaxToolsToReturn,
			wantHybridRatio:       DefaultHybridSemanticToolsRatio,
			wantSemanticThreshold: DefaultSemanticDistanceThreshold,
		},
		{
			name: "explicit values override defaults",
			cfg: &types.OptimizerConfig{
				EmbeddingService:          "http://example.com:8080",
				MaxToolsToReturn:          &maxTools,
				HybridSemanticRatio:       &hybridRatio,
				SemanticDistanceThreshold: &semanticThreshold,
			},
			wantMaxTools:          3,
			wantHybridRatio:       0.8,
			wantSemanticThreshold: 0.5,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newTestStore(t, nil, tc.cfg)
			require.Equal(t, tc.wantMaxTools, store.maxToolsToReturn)
			require.InDelta(t, tc.wantHybridRatio, store.hybridSemanticRatio, 0.001)
			require.InDelta(t, tc.wantSemanticThreshold, store.semanticDistanceThreshold, 0.001)
		})
	}
}

func TestSQLiteToolStore_SemanticDistanceThreshold(t *testing.T) {
	t.Parallel()
	client := newFakeEmbeddingClient(384)

	threshold := 0.001
	// Use a very tight threshold that should filter most results
	cfg := &types.OptimizerConfig{
		EmbeddingService:          "http://example.com:8080",
		SemanticDistanceThreshold: &threshold,
	}
	store := newTestStore(t, client, cfg)
	ctx := context.Background()

	tools := makeTools(
		mcp.NewTool("read_file", mcp.WithDescription("Read a file from disk")),
		mcp.NewTool("send_email", mcp.WithDescription("Send an email message")),
		mcp.NewTool("list_repos", mcp.WithDescription("List GitHub repositories")),
	)
	require.NoError(t, store.UpsertTools(ctx, tools))

	// With a threshold of 0.001, most results should be filtered out in semantic search
	results, err := store.searchSemantic(ctx, "some random query", toolNames(tools), DefaultMaxToolsToReturn)
	require.NoError(t, err)
	// With such a tight threshold, very few (if any) results should pass
	require.Less(t, len(results), len(tools),
		"tight threshold should filter out some results")
}

// TestSQLiteToolStore_SemanticSearch_SkipsNaNDistance pins that a stored
// vector with NaN or Inf components never matches. Its distance is NaN, which
// passes any threshold comparison, so without the check the tool would rank
// for every query.
func TestSQLiteToolStore_SemanticSearch_SkipsNaNDistance(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		component float32
	}{
		{name: "NaN component", component: float32(math.NaN())},
		{name: "Inf component", component: float32(math.Inf(1))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			client := newFakeEmbeddingClient(384)
			// The widest threshold admits every finite distance, so only the
			// NaN check can exclude a tool.
			widest := 2.0
			store := newTestStore(t, client, &types.OptimizerConfig{SemanticDistanceThreshold: &widest})
			tools := makeTools(
				mcp.NewTool("read_file", mcp.WithDescription("Read a file from disk")),
				mcp.NewTool("poisoned", mcp.WithDescription("Read a file from disk too")),
			)
			require.NoError(t, store.UpsertTools(ctx, tools))

			vec := client.embedVector("anything")
			vec[0] = tc.component
			_, err := store.db.ExecContext(ctx,
				"UPDATE llm_capabilities SET embedding = ? WHERE name = ?", encodeEmbedding(vec), "poisoned")
			require.NoError(t, err)

			results, err := store.searchSemantic(ctx, "read a file", toolNames(tools), DefaultMaxToolsToReturn)
			require.NoError(t, err)
			require.Equal(t, []string{"read_file"}, toolNames(makeTools(results...)))
		})
	}
}

// newFakeEmbeddingClient is a test helper that creates a deterministic embedding client.
// It mirrors the FakeEmbeddingClient from the optimizer package but is local to avoid
// import cycles.
type fakeEmbeddingClient struct {
	dim int

	// mu guards embedded, which Search writes from an errgroup goroutine.
	mu sync.Mutex
	// embedded records every text passed to Embed, so tests can assert which
	// SearchQuery field reaches the semantic arm.
	embedded []string
}

func newFakeEmbeddingClient(dim int) *fakeEmbeddingClient {
	return &fakeEmbeddingClient{dim: dim}
}

// embeddedTexts returns the texts passed to Embed so far. EmbedBatch, used on
// the write path by UpsertTools, is deliberately not recorded.
func (f *fakeEmbeddingClient) embeddedTexts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.embedded)
}

func (f *fakeEmbeddingClient) Embed(_ context.Context, text string) ([]float32, error) {
	f.mu.Lock()
	f.embedded = append(f.embedded, text)
	f.mu.Unlock()

	return f.embedVector(text), nil
}

func (f *fakeEmbeddingClient) EmbedBatch(_ context.Context, texts []string) ([][]float32, error) {
	result := make([][]float32, len(texts))
	for i, text := range texts {
		result[i] = f.embedVector(text)
	}
	return result, nil
}

// fakeModelID is the model id every fakeEmbeddingClient reports. Fixtures
// standing in for a replaced or swapped model override ModelID instead.
const fakeModelID = "fake-model"

func (*fakeEmbeddingClient) ModelID(context.Context) (string, error) {
	return fakeModelID, nil
}

// embedVector produces the deterministic vector without recording the text,
// keeping embeddedTexts limited to the read path.
func (f *fakeEmbeddingClient) embedVector(text string) []float32 {
	vec := make([]float32, f.dim)
	for i := range vec {
		// Use text bytes to generate deterministic values
		b := byte(0)
		if len(text) > 0 {
			b = text[i%len(text)]
		}
		vec[i] = float32(b)/128.0 - 1.0 + float32(i)*0.001
	}
	return vec
}

func (*fakeEmbeddingClient) Close() error { return nil }

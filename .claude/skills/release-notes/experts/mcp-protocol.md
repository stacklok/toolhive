# MCP protocol brief

Read this before assessing a PR that touches MCP transports, JSON-RPC
handling, or vMCP request routing. You are deciding whether MCP clients or
servers that worked with the previous release behave differently now.

## Check the spec, not memory

MCP changes between dated releases, so confirm any spec claim against the
current text:

- If context7 tools are available, resolve the library fresh ("Model Context
  Protocol specification") and query the topic. Don't reuse a library ID from
  memory; context7 pins one library per dated release.
- Otherwise use WebFetch: the unversioned index
  `https://modelcontextprotocol.io/specification` links to the current dated
  version, and `https://modelcontextprotocol.io/sitemap.xml` lists its pages.
- For exact field names or error codes, read the raw TypeScript schema at
  `https://github.com/modelcontextprotocol/modelcontextprotocol/tree/main/schema`.

## What counts as breaking

- Wire changes: envelope shape, `id` handling (MCP ids are string or number,
  never null), error codes, headers such as `Mcp-Session-Id`, or SSE framing.
- Session behaviour: how sessions are created, resumed, or expired, and which
  session carriers (header, query parameter) are accepted.
- Transport support: dropping or changing stdio, Streamable HTTP, or SSE
  behaviour, including proxy defaults.
- vMCP aggregation: tool, resource, or prompt names a client sees, conflict
  resolution, or capability negotiation.

## Where to look

- `pkg/transport/` (proxies under `pkg/transport/proxy/`, sessions under
  `pkg/transport/session/`)
- `pkg/mcp/` (JSON-RPC parsing and error encoding)
- `pkg/vmcp/`

Read the diff and the affected files; don't rely on the PR description alone.

## Verdict

Return Breaking, Deprecation, or Not breaking. For Breaking, name which
clients or servers are affected, what they now see, and the migration steps.
Say which source (spec page or schema) backs the verdict when it isn't
obvious.

// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package vmcp

import (
	"fmt"
	"io"
	"net/http"
)

// MaxBackendResponseHeaderBytes caps the response headers vMCP reads from a
// backend, set as MaxResponseHeaderBytes on every backend HTTP transport. The
// net/http default is 10 MiB; 1 MiB matches the net/http server's default
// request header limit and is far beyond what an MCP server sends.
const MaxBackendResponseHeaderBytes = 1 << 20

// MaxBackendSessionIDLength caps the Mcp-Session-Id a streamable-HTTP backend
// may assign. The transport keeps the ID and sends it back on every request,
// and the session factory persists it with the session's metadata. Real IDs are
// UUIDs or similar tokens well under 100 bytes.
const MaxBackendSessionIDLength = 4096

// backendSessionIDHeader is the streamable-HTTP session header.
const backendSessionIDHeader = "Mcp-Session-Id"

// CheckBackendSessionID returns an error when resp carries an Mcp-Session-Id
// longer than MaxBackendSessionIDLength, after draining a bounded part of the
// body, if any, and closing it, so the caller returns the error in place of resp. Every
// streamable-HTTP backend transport calls it on each response before the MCP
// transport reads the header and records it as the session ID, so such a
// backend fails its requests instead of having the ID kept and echoed.
// workloadID names the backend in the error.
func CheckBackendSessionID(workloadID string, resp *http.Response) error {
	n := len(resp.Header.Get(backendSessionIDHeader))
	if n <= MaxBackendSessionIDLength {
		return nil
	}
	if resp.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxBackendSessionIDLength))
		_ = resp.Body.Close()
	}
	return fmt.Errorf("backend %s sent an %s of %d bytes, limit is %d",
		workloadID, backendSessionIDHeader, n, MaxBackendSessionIDLength)
}

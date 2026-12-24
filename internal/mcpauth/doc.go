// Package mcpauth owns remote MCP server authorization: the per-project token
// store, the operator-driven OAuth authorization-code flow (PKCE, dynamic
// client registration or preregistration), and the audit hook for authorize,
// refresh, and revoke (docs/mcp-remote-and-oauth.md §6–§9).
//
// Boundary rule: mcpauth imports mcpclient for its names and error sentinels
// and nothing from agent, so authorization can never reach the model. The store
// hands out an oauth2.TokenSource, never a token string: a caller cannot render
// what it never receives (§6). A flow starts only from an explicit operator
// action, never from a session or a tool call (ADR-0020).
package mcpauth

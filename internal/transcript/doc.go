// Package transcript renders persisted session events into the lines a
// terminal prints.
//
// Boundary rule: one persisted event renders to the same lines whether it is
// printed live by the TUI or replayed from a session file (ADR-0001;
// docs/reports-and-viewer.md §7). transcript owns that rendering and the
// committed half of the stream — assistant text and reasoning, tool calls with
// their verdict and reason, tool results under the safety cap, plan and diff
// blocks, subagent blocks folded by run id, and the operation/refusal line
// vocabulary. It renders no live region of its own: it holds the streaming
// partial, the streaming reasoning, and the live blocks, and the front end
// draws them. It talks to no model and decides nothing. Styling is injected:
// the TUI passes its theme, and a pipe passes Plain, which emits no ANSI.
package transcript

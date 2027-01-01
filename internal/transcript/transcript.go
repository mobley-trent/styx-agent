package transcript

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/mobley-trent/styx-agent/internal/diff"
	"github.com/mobley-trent/styx-agent/internal/sessions"
)

const (
	// PrintLineCap is the most lines of one detail block committed to
	// scrollback: tool results, diffs, and subagent transcripts. Detail prints
	// in full, so the terminal is the pager; the cap is generous and exists only
	// so one pathological output (a multi-megabyte read, say) cannot flood the
	// scrollback. Past the cap the detail elides behind a marker, and the
	// session JSONL still holds the whole event (docs/tui-parity.md,
	// "scrollback is the pager").
	PrintLineCap = 2000
	// PrintByteCap is the most bytes of one detail block committed to
	// scrollback. It guards the case the line cap cannot: one enormous line
	// would still flood the scrollback if only its line count were bounded.
	PrintByteCap = 256 << 10
	// LiveTranscriptLines is the most transcript lines a still-live subagent
	// block renders in the live region. The live region is fixed and shallow,
	// so it shows the run's recent tail; the run's full transcript prints to
	// scrollback when it finishes.
	LiveTranscriptLines = 12
	// subagentIndent is how far a subagent block's lines are indented in the
	// transcript. Its assistant text wraps to the width that leaves.
	subagentIndent = 4
	// dispatchToolName is the delegation tool. Its result is the subagent
	// block's report, so the main stream skips the duplicate result line
	// (§4.2).
	dispatchToolName = "dispatch_subagent"
	// detailCancel is the subagent lifecycle detail that closes a run a gate
	// transition cancelled (docs/specialist-subagents.md §6.3). The block
	// prints as cancelled rather than done, with the reason as its failure.
	detailCancel = "cancel"
)

// previewCap is the most bytes a block's header preview keeps.
const previewCap = 80

// paramCap is the most bytes a compacted parameter object keeps.
const paramCap = 120

// Style renders the transcript's spans for one front end. It is the only
// styling seam: transcript never assumes a theme and writes no escape of its
// own. The TUI passes its theme; a pipe passes Plain.
type Style interface {
	// Answer renders one assistant answer at a wrap width — formatted markdown
	// in the TUI, the same layout with its styling stripped in a pipe.
	Answer(text string, width int) string
	// Reasoning renders one reasoning block.
	Reasoning(text string) string
	// Tool renders one tool-call line.
	Tool(line string) string
	// Fail renders one failure line.
	Fail(line string) string
	// Card renders one muted note line.
	Card(line string) string
	// Banner renders one operation line: engagement, isolation, MCP ready.
	Banner(line string) string
	// DiffHeader renders a diff's or plan's header line.
	DiffHeader(line string) string
	// DiffLine renders one diff line with its marker.
	DiffLine(op diff.Op, text string) string
	// Visible strips styling, so a one-line preview never carries a sequence.
	Visible(s string) string
}

// Plain is the style for a pipe: no ANSI, so a replayed transcript is text that
// grep, diff, and a ticket paste can read. An answer keeps the TUI's markdown
// layout — same wrapping, spacing, and markers — and drops only the styling, so
// the two front ends print the same lines.
type Plain struct {
	markdown MarkdownRenderer
}

// NewPlain builds the pipe's style.
func NewPlain() *Plain { return &Plain{} }

// Answer renders the answer with the TUI's markdown layout, stripped of ANSI.
func (p *Plain) Answer(text string, width int) string {
	return p.markdown.RenderPlain(text, width)
}

// Reasoning returns the reasoning's text unchanged.
func (p *Plain) Reasoning(text string) string { return text }

// Tool returns the line unchanged.
func (p *Plain) Tool(line string) string { return line }

// Fail returns the line unchanged.
func (p *Plain) Fail(line string) string { return line }

// Card returns the line unchanged.
func (p *Plain) Card(line string) string { return line }

// Banner returns the line unchanged.
func (p *Plain) Banner(line string) string { return line }

// DiffHeader returns the line unchanged.
func (p *Plain) DiffHeader(line string) string { return line }

// DiffLine returns the marker and the line's text.
func (p *Plain) DiffLine(op diff.Op, text string) string { return string(op) + text }

// Visible returns the text unchanged: a plain string carries no styling.
func (p *Plain) Visible(s string) string { return s }

// RunLines renders one child run's inner events through the session writer as
// top-level transcript lines (docs/child-runs.md §7): a run view is this writer
// with a run header and footer, never a second renderer.
func RunLines(style Style, width int, events []sessions.Event) []string {
	w := New(style)
	w.Width = width
	var lines []string
	for _, ev := range events {
		// The slice is already the run's; clearing attribution renders its
		// events as the main stream's lines rather than folding a block.
		ev.Subagent = ""
		ev.RunID = ""
		w.Apply(ev)
		lines = append(lines, w.Commit()...)
	}
	w.CommitPartial()
	return append(lines, w.Commit()...)
}

// Block is one subagent run as the transcript renders it (§9.5): a header with
// the role and run state, the run's transcript under the safety cap, and its
// report or failure. It is a view over the persisted subagent events — it holds
// no state the session JSONL does not also hold, apart from the live region's
// expansion and animation.
type Block struct {
	// RunID is the unique run id, or the role when a producer set none.
	RunID string
	// Role is the subagent's role, rendered as attribution.
	Role string
	// Running reports whether the run is still live.
	Running bool
	// Expanded is the live region's expand/collapse state. A committed block
	// always prints expanded.
	Expanded bool
	// Frame is the live spinner's animation step.
	Frame int
	// Preview is the header's one-line preview.
	Preview string
	// Lines are the run's inner events as transcript lines.
	Lines []string
	// Report is the run's closing text, rendered as an answer.
	Report string
	// Failure is the run's closing failure, when it had one.
	Failure string
	// Cancelled reports that a gate transition closed the run, so its header
	// says cancelled rather than done.
	Cancelled bool
}

// Toggle flips the block between collapsed and expanded while it is live.
func (b *Block) Toggle() { b.Expanded = !b.Expanded }

// Committed flattens the finished block for scrollback: the header, the run's
// full transcript under the safety cap, and its report. Detail is reached by
// printing more, not by toggling, so a committed block always prints expanded
// and its printed form is final (ADR-0001; spec "scrollback is the pager").
// A block that never closed — a session that ended mid-run — keeps its
// Running state, and its header says the run is incomplete rather than done.
func (b *Block) Committed(s Style) []string {
	status := "done"
	switch {
	case b.Running:
		status = "incomplete"
	case b.Cancelled:
		status = "cancelled"
	}
	return b.flatten(s, true, false, status)
}

// Live flattens the block for the live region: status names the run's state and
// a live expanded block keeps only its recent tail, because the region is fixed
// and shallow.
func (b *Block) Live(s Style, status string) []string { return b.flatten(s, b.Expanded, true, status) }

// flatten lays the block out as transcript lines. live selects the live
// region's bounded tail; a committed block prints the full transcript instead.
func (b *Block) flatten(s Style, expanded, live bool, status string) []string {
	marker := "▸"
	if expanded {
		marker = "▾"
	}
	header := fmt.Sprintf("%s subagent %s", marker, b.Role)
	// Run attribution keeps two runs of one role apart in the transcript, as
	// they are in the JSONL (§9.5, docs/reports-and-viewer.md §6.5).
	if b.RunID != "" && b.RunID != b.Role {
		header += " · run " + b.RunID
	}
	header += " · " + status
	if b.Preview != "" {
		header += " · " + b.Preview
	}
	out := []string{header}
	if !expanded {
		return out
	}
	indent := strings.Repeat(" ", subagentIndent)
	lines := b.Lines
	if live {
		// A live block only ever shows its recent activity in the fixed region;
		// the whole transcript is what committing prints.
		if len(lines) > LiveTranscriptLines {
			out = append(out, indent+s.Card(fmt.Sprintf("… %d earlier lines", len(lines)-LiveTranscriptLines)))
			lines = lines[len(lines)-LiveTranscriptLines:]
		}
	} else {
		lines = elidedLines(lines)
	}
	for _, ln := range lines {
		out = append(out, indent+ln)
	}
	if b.Failure != "" {
		out = append(out, indent+s.Fail("✗ "+b.Failure))
		return out
	}
	if b.Report != "" {
		out = append(out, indent+s.Card("─ report ─"))
		for _, ln := range strings.Split(strings.TrimRight(b.Report, "\n"), "\n") {
			out = append(out, indent+ln)
		}
	}
	return out
}

// Writer turns persisted session events into transcript lines. It owns the
// committed half of the stream: what is pending for the terminal's scrollback,
// the in-flight partial answer and reasoning, and the live subagent blocks.
type Writer struct {
	// Style renders the spans. It must not be nil.
	Style Style
	// Width is the wrap width for assistant answers.
	Width int

	pending   []string
	partial   string
	reasoning string
	// blocks stacks the live runs for each key, so two runs that share a
	// duplicated run id both keep a block and both print (docs/child-runs.md
	// §2.3, §8). The most recent open run owns the key's inner events.
	blocks map[string][]*Block
	order  []*Block
}

// New builds a writer with the given style and no live state.
func New(style Style) *Writer {
	return &Writer{Style: style, blocks: map[string][]*Block{}}
}

// Apply renders one session event onto the stream. Deltas accumulate into the
// live partial and reasoning; everything else commits to the pending lines
// (via Commit), except a subagent run, whose events fold into its block.
func (w *Writer) Apply(ev sessions.Event) {
	// Subagent lifecycle events open, update, and close a collapsible block;
	// the run's inner events fold into that block rather than the main stream
	// (§4.2, §9.5).
	if ev.Kind == sessions.KindSubagent {
		w.applySubagent(ev)
		return
	}
	if ev.Subagent != "" {
		w.applySubagentEvent(ev)
		return
	}

	switch ev.Kind {
	case sessions.KindUser:
		w.CommitPartial()
		w.Append("> " + ev.Text)
	case sessions.KindTextDelta:
		w.partial += ev.Text
	case sessions.KindReasoningDelta:
		// Reasoning streams dimmed above the answer. The deltas are superseded
		// by the assembled assistant event's Reasoning, exactly as streamed
		// text is superseded by its assembled Text.
		w.reasoning += ev.Text
	case sessions.KindAssistant:
		// The assembled message supersedes any deltas already rendered, and it
		// commits as rendered markdown: the deltas streamed raw above the
		// prompt, the scrollback holds the formatted answer (§3). Its reasoning
		// commits first, dimmed, so the scrollback reads thinking-then-answer.
		w.CommitReasoning(ev.Reasoning)
		w.partial = ""
		if strings.TrimSpace(ev.Text) != "" {
			w.Append(w.Style.Answer(ev.Text, w.Width))
		}
	case sessions.KindToolCall:
		w.CommitPartial()
		w.Append(w.Style.Tool("  " + toolCallText(ev)))
	case sessions.KindToolResult:
		// The delegation result is the subagent block's report; rendering it
		// again here would duplicate the run.
		if ev.Tool == dispatchToolName {
			return
		}
		w.CommitPartial()
		switch {
		case ev.Failure != "":
			w.Append(w.Style.Fail("    " + toolResultText(ev)))
		case ev.Result == "":
			w.Append("    " + toolResultText(ev))
		default:
			w.Append(indentLines(toolResultText(ev), "    "))
		}
	case sessions.KindDiff:
		w.CommitPartial()
		if ev.Diff != nil {
			w.Append("  " + w.Style.DiffHeader(ev.Diff.Summary()))
			// A committed diff prints in full: the scrollback is the pager, so
			// only the safety cap elides a pathological diff.
			lines := make([]string, 0, len(ev.Diff.Lines))
			for _, ln := range ev.Diff.Lines {
				lines = append(lines, "    "+w.Style.DiffLine(ln.Op, ln.Text))
			}
			w.Append(strings.Join(elidedLines(lines), "\n"))
		} else if ev.Path != "" {
			w.Append("  diff: " + ev.Path)
		}
	case sessions.KindPlan:
		w.CommitPartial()
		w.Append("  " + w.Style.DiffHeader("plan"))
		for _, step := range ev.Steps {
			w.Append("    · " + step.Tool + " " + CompactJSON(step.Params))
		}
	case sessions.KindCompaction:
		w.Append(w.Style.Card("… compacted: " + ev.Detail))
	case sessions.KindStateDigest:
		// The digest is a harness note about engagement state rather than model
		// output, so it commits as one dim line: the full view is in the prompt
		// and the session log, and the scrollback is not the place to reprint
		// it every time state changes.
		w.CommitPartial()
		w.Append(w.Style.Card("◇ " + firstLineText(ev.Text)))
	case sessions.KindEngagement:
		w.CommitPartial()
		switch {
		case ev.Engagement != "":
			w.Append(w.Style.Banner("⚑ engagement active: " + ev.Engagement))
		case ev.Detail != "":
			w.Append(w.Style.Banner("⚑ " + ev.Detail))
		}
	case sessions.KindIsolation:
		w.CommitPartial()
		text := ev.Detail
		if text == "" {
			text = ev.Isolation
		}
		w.Append(w.Style.Banner("⚑ " + text))
	case sessions.KindMCP:
		// MCP connection lifecycle is always visible: a server that failed to
		// launch, crashed, or disconnected must never be silent (§5.5).
		w.CommitPartial()
		w.Append(mcpLine(w.Style, ev))
	case sessions.KindUpdate:
		w.CommitPartial()
		w.Append(w.Style.Card("↑ " + ev.Detail))
	case sessions.KindError:
		w.CommitPartial()
		w.Append(w.Style.Fail("! " + ev.Failure))
	}
}

// mcpLine renders one MCP server lifecycle transition.
func mcpLine(s Style, ev sessions.Event) string {
	server := ev.Server
	if server == "" {
		server = "server"
	}
	switch ev.Status {
	case "ready":
		return s.Banner("⚑ mcp "+server+": ready") + " (" + ev.Detail + ")"
	case "failed":
		return s.Fail("! mcp " + server + " unavailable: " + ev.Detail)
	case "closed":
		return s.Card("  mcp " + server + ": closed")
	default:
		return s.Card("  mcp " + server + ": " + ev.Status)
	}
}

// runKey identifies a run: its unique run id, falling back to the role when a
// producer set no id.
func runKey(ev sessions.Event) string {
	if ev.RunID != "" {
		return ev.RunID
	}
	return ev.Subagent
}

// applySubagent opens, updates, or closes a subagent run's block.
func (w *Writer) applySubagent(ev sessions.Event) {
	key := runKey(ev)
	if ev.Detail == "start" {
		b := &Block{RunID: key, Role: ev.Subagent, Running: true}
		b.Preview = firstLineText(ev.Text)
		w.blocks[key] = append(w.blocks[key], b)
		w.order = append(w.order, b)
		return
	}
	b := w.popBlock(key)
	if b == nil {
		// A closing bracket with no start is not addressable and never
		// appears in the index, but the parent view still names it rather
		// than silently swallowing the line (docs/child-runs.md §8).
		w.appendOrphanClose(ev, key)
		return
	}
	b.Running = false
	b.Cancelled = ev.Detail == detailCancel
	switch {
	case ev.Failure != "":
		b.Failure = ev.Failure
		b.Preview = firstLineText(ev.Failure)
	case ev.Text != "":
		// The run's closing text is the block's report: assistant output, so it
		// prints formatted like any other answer, while the header preview stays
		// plain text.
		b.Report = w.Style.Answer(ev.Text, w.Width-subagentIndent)
		b.Preview = firstLineText(w.Style.Visible(b.Report))
	}
	// The run is finished, so its printed form is final: commit the block to
	// scrollback, full transcript included, and drop it from the live region.
	// Before this moment Tab can expand it; afterwards the printed lines are
	// immutable and Tab has nothing left to touch (ADR-0001, spec "scrollback
	// is the pager").
	w.Append(strings.Join(b.Committed(w.Style), "\n"))
}

// appendOrphanClose prints a closing bracket whose start is missing as an
// attributed line with a one-line note, in file position (docs/child-runs.md
// §8).
func (w *Writer) appendOrphanClose(ev sessions.Event, key string) {
	role := ev.Subagent
	if role == "" {
		role = key
	}
	status := "reported"
	switch {
	case ev.Detail == detailCancel:
		status = "cancelled"
	case ev.Failure != "":
		status = "failed"
	}
	line := "subagent " + role
	if key != "" && key != role {
		line += " · run " + key
	}
	line += " · " + status + " (start missing)"
	w.Append(w.Style.Card(line))
}

// applySubagentEvent folds one of a run's inner events into its block.
func (w *Writer) applySubagentEvent(ev sessions.Event) {
	switch ev.Kind {
	case sessions.KindTextDelta, sessions.KindReasoningDelta:
		// Deltas are superseded by the assembled assistant event, which for a
		// run carries both its text and its reasoning.
		return
	}
	b := w.latestBlock(runKey(ev))
	if b == nil {
		return
	}
	var rendered, previewText string
	switch ev.Kind {
	case sessions.KindAssistant:
		// A subagent's answer is assistant output too, so it is formatted the
		// same way — wrapped inside the block's own indentation — with its
		// reasoning dimmed above it, as in the main stream. The header preview
		// stays the answer's first line, not the thinking that preceded it.
		answer := w.Style.Answer(ev.Text, w.Width-subagentIndent)
		rendered, previewText = answer, answer
		if reasoning := strings.TrimSpace(ev.Reasoning); reasoning != "" {
			rendered = w.Style.Reasoning(reasoning) + "\n" + answer
		}
	case sessions.KindToolCall:
		rendered = toolCallText(ev)
	case sessions.KindToolResult:
		rendered = toolResultText(ev)
	case sessions.KindDiff:
		if ev.Diff != nil {
			rendered = ev.Diff.Summary()
		}
	case sessions.KindError:
		rendered = "! " + ev.Failure
	}
	if strings.TrimSpace(w.Style.Visible(rendered)) == "" {
		return
	}
	b.Lines = append(b.Lines, strings.Split(strings.TrimRight(rendered, "\n"), "\n")...)
	if previewText == "" {
		previewText = rendered
	}
	if preview := firstLineText(w.Style.Visible(previewText)); preview != "" {
		b.Preview = preview
	}
}

// Block returns the most recent open block for a run key, nil when no run
// opened it.
func (w *Writer) Block(key string) *Block { return w.latestBlock(key) }

// Blocks returns the still-live blocks in start order, so the live region
// renders them deterministically.
func (w *Writer) Blocks() []*Block {
	out := make([]*Block, 0, len(w.order))
	return append(out, w.order...)
}

// Retire removes the most recent open block for a run key from the live region.
func (w *Writer) Retire(key string) { w.popBlock(key) }

// latestBlock returns the most recent open block for a key without removing it.
func (w *Writer) latestBlock(key string) *Block {
	list := w.blocks[key]
	if len(list) == 0 {
		return nil
	}
	return list[len(list)-1]
}

// popBlock removes and returns the most recent open block for a key, and drops
// it from the start-order list.
func (w *Writer) popBlock(key string) *Block {
	list := w.blocks[key]
	if len(list) == 0 {
		return nil
	}
	b := list[len(list)-1]
	list = list[:len(list)-1]
	if len(list) == 0 {
		delete(w.blocks, key)
	} else {
		w.blocks[key] = list
	}
	for i, got := range w.order {
		if got == b {
			w.order = append(w.order[:i], w.order[i+1:]...)
			break
		}
	}
	return b
}

// Partial is the in-flight answer text, as the live region streams it.
func (w *Writer) Partial() string { return w.partial }

// Reasoning is the in-flight reasoning text, as the live region streams it.
func (w *Writer) Reasoning() string { return w.reasoning }

// Reset drops the live state — the partial answer, the reasoning, and any
// subagent block — without touching committed lines. /clear forgets the model
// context and the live region, but never the scrollback (ADR-0001).
func (w *Writer) Reset() {
	w.partial = ""
	w.reasoning = ""
	w.blocks = map[string][]*Block{}
	w.order = nil
}

// Append queues a rendered line (or several) to be printed into the terminal's
// scrollback. Committed lines are immutable once printed (ADR-0001).
func (w *Writer) Append(text string) {
	if strings.TrimRight(text, "\n") == "" {
		return
	}
	w.pending = append(w.pending, strings.Split(strings.TrimRight(text, "\n"), "\n")...)
}

// Commit drains the pending transcript lines. The caller prints them, then they
// are immutable (ADR-0001).
func (w *Writer) Commit() []string {
	lines := w.pending
	w.pending = nil
	return lines
}

// CommitPartial folds a live partial answer into the transcript as rendered
// markdown: a turn that ends without an assembled assistant event still prints
// a formatted answer (§3).
func (w *Writer) CommitPartial() {
	// Reasoning always commits ahead of the text it explains, whether the turn
	// finished, moved on to a tool call, or was cut short.
	w.CommitReasoning("")
	if w.partial == "" {
		return
	}
	w.Append(w.Style.Answer(w.partial, w.Width))
	w.partial = ""
}

// CommitReasoning commits the turn's reasoning to the scrollback, dimmed, and
// clears it. assembled is the model's own assembled reasoning_content when the
// caller has one (the assistant event); it supersedes the streamed deltas, the
// same way the assembled answer supersedes streamed text. The block prints
// whole: the cap that elides a pathological tool result points at the session
// log, and an interrupted turn's reasoning deltas have no record there to
// point at.
func (w *Writer) CommitReasoning(assembled string) {
	text := w.reasoning
	w.reasoning = ""
	if strings.TrimSpace(assembled) != "" {
		text = assembled
	}
	if strings.TrimSpace(text) == "" {
		return
	}
	w.Append(w.Style.Reasoning(text))
}

// toolCallText renders a tool call line, shared by the main stream and a
// subagent block.
func toolCallText(ev sessions.Event) string {
	return fmt.Sprintf("· %s %s → %s", ev.Tool, CompactJSON(ev.Params), verdictText(ev))
}

// toolResultText renders a tool result body, shared by the main stream and a
// subagent block. The caller supplies its own indentation and styling.
func toolResultText(ev sessions.Event) string {
	switch {
	case ev.Failure != "":
		return "✗ " + ev.Failure
	case ev.Result == "":
		return "(no output)"
	default:
		return strings.Join(elidedLines(strings.Split(strings.TrimRight(ev.Result, "\n"), "\n")), "\n")
	}
}

// verdictText renders a tool call's verdict and reason.
func verdictText(ev sessions.Event) string {
	if ev.Reason == "" {
		return ev.Verdict
	}
	return ev.Verdict + " (" + ev.Reason + ")"
}

// firstLineText returns a short one-line preview of a block of text.
func firstLineText(s string) string {
	for _, line := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			return Truncate(line, previewCap)
		}
	}
	return ""
}

// indentLines indents every line of a block.
func indentLines(s, prefix string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		if line != "" {
			lines[i] = prefix + line
		}
	}
	return strings.Join(lines, "\n")
}

// CompactJSON renders a parameter object on one line.
func CompactJSON(v any) string {
	s := fmt.Sprintf("%v", v)
	if len(s) > paramCap {
		s = Truncate(s, paramCap) + "…"
	}
	return s
}

// Truncate cuts a string to n bytes without splitting a rune.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// elidedLines applies the committed-output safety cap. Detail prints in full
// while it fits both caps; past them the block is cut and a marker names the
// elision and where the whole output survives, so a pathological result can
// never flood the scrollback silently (docs/tui-parity.md).
func elidedLines(lines []string) []string {
	kept, size := 0, 0
	for kept < len(lines) && kept < PrintLineCap {
		n := len(lines[kept]) + 1
		// The first line is always kept, however wide it is: eliding everything
		// would leave the operator with a marker and no output at all.
		if kept > 0 && size+n > PrintByteCap {
			break
		}
		size += n
		kept++
	}
	if kept == len(lines) {
		return lines
	}
	out := append(make([]string, 0, kept+1), lines[:kept]...)
	return append(out, fmt.Sprintf("… elided %d of %d lines (full output is in the session log)", len(lines)-kept, len(lines)))
}

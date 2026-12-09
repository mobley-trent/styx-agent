package tui

import (
	"bytes"
	"errors"
	"fmt"
	"image/color"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/mobley-trent/styx-agent/internal/diff"
	"github.com/mobley-trent/styx-agent/internal/sessions"
	"github.com/mobley-trent/styx-agent/internal/transcript"
)

// harness wires a Model with recording callbacks.
type harness struct {
	model    *Model
	submits  []string
	commands []string
	quit     bool
	// busy is what the status callback reports, so a test can put the model
	// in either the in-flight or the idle state Escape branches on.
	busy bool
	// interrupts counts calls to the Escape abort path.
	interrupts int
	// printed collects the transcript lines committed to the terminal's
	// scrollback: the harness replaces the model's print seam so tests can read
	// what the terminal receives above the live region.
	printed []string
	// theme is what the /theme preference callback reports.
	theme string
	// modelOptions and resumeOptions are the picker entries the harness's
	// command registry serves.
	modelOptions  []Option
	resumeOptions []Option
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{
		busy: true,
		// The registry mirrors the shape the harness serves: descriptions for
		// the menu, and picker entries for the commands that declare options.
		modelOptions: []Option{
			{Value: "deepseek-flash", Label: "deepseek-flash  (current)", Detail: "64k token window"},
			{Value: "deepseek-v4-pro", Label: "deepseek-v4-pro", Detail: "128k token window"},
		},
		resumeOptions: []Option{
			{Value: "20260101T000000Z-abcd", Label: "20260101T000000Z-abcd", Detail: "2026-01-01 00:00 · inspect main.go"},
		},
	}
	h.model = New(Config{
		Status: func() Status {
			return Status{Mode: "safe", Packs: "coding+red-team", Model: "deepseek-flash", Session: "abc123", Busy: h.busy}
		},
		Interrupt: func() { h.interrupts++ },
		Submit:    func(text string) { h.submits = append(h.submits, text) },
		Command: func(name, arg string) (string, error) {
			h.commands = append(h.commands, name+"|"+arg)
			switch name {
			case "help":
				return "commands: /help /resume /quit", nil
			case "boom":
				return "", errors.New("command failed")
			case "theme":
				h.theme = arg
				return "theme: " + arg, nil
			case "model":
				return "model: " + arg, nil
			default:
				return "", nil
			}
		},
		Commands: func() []CommandInfo {
			return []CommandInfo{
				{Name: "help", Usage: "/help", Description: "show this help"},
				{Name: "memory", Usage: "/memory", Description: "show the project's STYX.md"},
				{Name: "model", Usage: "/model [id]", Description: "list the pinned models",
					Options: func() []Option { return h.modelOptions }},
				{Name: "resume", Usage: "/resume [id]", Description: "list past sessions",
					Options: func() []Option { return h.resumeOptions }},
				{Name: "theme", Usage: "/theme [dark|light|auto]", Description: "choose a color scheme",
					Options: func() []Option {
						return []Option{{Value: "dark", Label: "dark"}, {Value: "light", Label: "light"}}
					}},
			}
		},
		Theme: func() string { return h.theme },
		Quit:  func() { h.quit = true },
	})
	h.model.print = func(lines ...string) tea.Cmd {
		h.printed = append(h.printed, lines...)
		return nil
	}
	return h
}

// newCapturedModel builds a Model whose print seam records the committed
// transcript lines that would be printed above the live region.
func newCapturedModel(cfg Config) (*Model, *[]string) {
	m := New(cfg)
	printed := new([]string)
	m.print = func(lines ...string) tea.Cmd {
		*printed = append(*printed, lines...)
		return nil
	}
	return m, printed
}

func (h *harness) update(msg tea.Msg) {
	_, _ = h.model.Update(msg)
}

func (h *harness) typeText(s string) {
	for _, r := range s {
		h.update(tea.KeyPressMsg{Text: string(r), Code: r})
	}
}

func (h *harness) view() string { return h.model.View().Content }

// printedText is the committed transcript, as the terminal's scrollback holds it.
func (h *harness) printedText() string { return strings.Join(h.printed, "\n") }

// plainPrinted is the committed transcript without styling, for tests that
// assert on content: a rendered answer is split by style sequences between
// words, so a phrase is only contiguous once those are stripped.
func (h *harness) plainPrinted() string { return transcript.StripANSI(h.printedText()) }

func TestStreamRendersModelOutput(t *testing.T) {
	h := newHarness(t)
	h.update(EventMsg{Event: sessions.Event{Kind: sessions.KindUser, Text: "what is in main.go?"}})
	h.update(EventMsg{Event: sessions.Event{Kind: sessions.KindTextDelta, Text: "Let "}})
	h.update(EventMsg{Event: sessions.Event{Kind: sessions.KindTextDelta, Text: "me look."}})

	// The in-flight partial streams in the live region, not in scrollback.
	if got := h.view(); !strings.Contains(got, "Let me look.") {
		t.Errorf("live region does not show the streaming partial answer:\n%s", got)
	}
	if got := h.printedText(); strings.Contains(got, "Let me look.") {
		t.Errorf("the streaming partial was committed before the turn moved on:\n%s", got)
	}

	h.update(EventMsg{Event: sessions.Event{
		Kind: sessions.KindToolCall, Tool: "read_file",
		Params: map[string]any{"path": "main.go"}, Verdict: "allow", Reason: "rule-match",
	}})
	h.update(EventMsg{Event: sessions.Event{
		Kind: sessions.KindToolResult, Tool: "read_file", Result: "package main\n",
	}})
	h.update(EventMsg{Event: sessions.Event{Kind: sessions.KindAssistant, Text: "It prints usage."}})

	// Rendered answers carry styling, so content is asserted on the visible text
	// (plainPrinted) rather than on the raw transcript.
	printed := h.plainPrinted()
	for _, want := range []string{"> what is in main.go?", "Let me look.", "read_file", "allow", "package main", "It prints usage."} {
		if !strings.Contains(printed, want) {
			t.Errorf("scrollback is missing %q:\n%s", want, printed)
		}
	}
	if live := h.view(); strings.Contains(live, "> what is in main.go?") || strings.Contains(live, "It prints usage.") {
		t.Errorf("committed transcript leaked into the live region:\n%s", live)
	}
}

func TestStreamRendersFailures(t *testing.T) {
	h := newHarness(t)
	h.update(EventMsg{Event: sessions.Event{Kind: sessions.KindToolResult, Tool: "read_file", Failure: "no such file"}})
	h.update(EventMsg{Event: sessions.Event{Kind: sessions.KindError, Failure: "turn cap reached"}})
	got := h.printedText()
	if !strings.Contains(got, "no such file") || !strings.Contains(got, "turn cap reached") {
		t.Errorf("failures are not rendered:\n%s", got)
	}
}

// Model reasoning streams dimmed above the answer and stays in the scrollback
// afterwards, so what the model was thinking is readable in the transcript
// rather than dropped on the floor (docs/tui-parity.md, "Cheap win · Reasoning
// display").
func TestReasoningStreamsDimmedAndCommits(t *testing.T) {
	h := newHarness(t)
	h.update(EventMsg{Event: sessions.Event{Kind: sessions.KindUser, Text: "scan the host"}})
	h.update(EventMsg{Event: sessions.Event{Kind: sessions.KindReasoningDelta, Text: "Weigh"}})
	h.update(EventMsg{Event: sessions.Event{Kind: sessions.KindReasoningDelta, Text: "ing options."}})

	live := h.view()
	if !strings.Contains(transcript.StripANSI(live), "Weighing options.") {
		t.Fatalf("reasoning does not stream in the live region:\n%s", live)
	}
	dim := h.model.styles.reasoning.Render("Weighing options.")
	if !strings.Contains(live, dim) {
		t.Errorf("streamed reasoning is not dimmed:\n%q", live)
	}
	if got := h.printedText(); strings.Contains(got, "Weighing") {
		t.Errorf("streaming reasoning was committed before the turn moved on:\n%s", got)
	}

	// The assembled assistant event carries the whole reasoning; it supersedes
	// the deltas rather than printing a second copy.
	h.update(EventMsg{Event: sessions.Event{
		Kind: sessions.KindAssistant, Text: "Port 80 is open.", Reasoning: "Weighing options.",
	}})

	printed := h.printedText()
	if got := strings.Count(printed, dim); got != 1 {
		t.Errorf("committed reasoning appears %d time(s), want once:\n%q", got, printed)
	}
	// Positions are compared on the visible transcript: a rendered answer is
	// split by style sequences between its words.
	visible := h.plainPrinted()
	reasoningAt := strings.Index(visible, "Weighing options.")
	answerAt := strings.Index(visible, "Port 80 is open.")
	if reasoningAt < 0 || answerAt < 0 || reasoningAt > answerAt {
		t.Errorf("the answer must print below the reasoning that explains it (reasoning@%d answer@%d):\n%s",
			reasoningAt, answerAt, visible)
	}
	if live := h.view(); strings.Contains(live, "Weighing") {
		t.Errorf("committed reasoning leaked back into the live region:\n%s", live)
	}
}

// Reasoning commits when the turn moves on to a tool call or ends in an error,
// not only when an assembled answer arrives: an interrupted turn keeps its
// thinking in the scrollback too.
func TestReasoningCommitsWhenTheTurnMovesOn(t *testing.T) {
	h := newHarness(t)
	h.update(EventMsg{Event: sessions.Event{Kind: sessions.KindReasoningDelta, Text: "Read the config first."}})
	h.update(EventMsg{Event: sessions.Event{
		Kind: sessions.KindToolCall, Tool: "read_file",
		Params: map[string]any{"path": "app.yaml"}, Verdict: "allow",
	}})
	if got := h.printedText(); !strings.Contains(got, h.model.styles.reasoning.Render("Read the config first.")) {
		t.Errorf("reasoning was dropped when the turn called a tool:\n%q", got)
	}

	aborted := newHarness(t)
	aborted.update(EventMsg{Event: sessions.Event{Kind: sessions.KindReasoningDelta, Text: "Half a thought."}})
	aborted.update(EventMsg{Event: sessions.Event{Kind: sessions.KindError, Failure: "turn interrupted"}})
	if got := aborted.printedText(); !strings.Contains(got, aborted.model.styles.reasoning.Render("Half a thought.")) {
		t.Errorf("an interrupted turn dropped its reasoning:\n%q", got)
	}
}

// The live region is fixed and shallow, so a long reasoning stream shows only
// its recent tail there; the whole block prints to the scrollback when the turn
// commits it (ADR-0001).
func TestReasoningLiveRegionShowsTheTail(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < 30; i++ {
		h.update(EventMsg{Event: sessions.Event{
			Kind: sessions.KindReasoningDelta, Text: fmt.Sprintf("thought %02d\n", i),
		}})
	}
	live := h.view()
	if !strings.Contains(live, "thought 29") {
		t.Fatalf("live region does not show the latest reasoning:\n%s", live)
	}
	if strings.Contains(live, "thought 00") {
		t.Errorf("live region shows the whole reasoning stream:\n%s", live)
	}
	if !strings.Contains(live, "earlier reasoning lines") {
		t.Errorf("live region does not say it elided earlier reasoning:\n%s", live)
	}

	h.update(EventMsg{Event: sessions.Event{Kind: sessions.KindAssistant, Text: "done"}})
	printed := h.plainPrinted()
	for _, want := range []string{"thought 00", "thought 29"} {
		if !strings.Contains(printed, want) {
			t.Errorf("scrollback is missing %q after the turn committed:\n%s", want, printed)
		}
	}
}

// A subagent's reasoning prints dimmed inside its block, and the block's header
// preview still names the answer rather than the thinking that preceded it.
func TestSubagentReasoningPrintsDimmedInItsBlock(t *testing.T) {
	h := newHarness(t)
	h.update(EventMsg{Event: sessions.Event{
		Kind: sessions.KindSubagent, Subagent: "coder", Detail: "start", Text: "fix the build",
	}})
	h.update(EventMsg{Event: sessions.Event{
		Kind: sessions.KindAssistant, Subagent: "coder",
		Reasoning: "The build fails on a missing import.",
		Text:      "Import added; the build passes.",
	}})
	blk := h.model.stream.Block("coder")
	if blk == nil {
		t.Fatal("no live block for the run")
	}
	if got := strings.Join(blk.Lines, "\n"); !strings.Contains(got, h.model.styles.reasoning.Render("The build fails on a missing import.")) {
		t.Errorf("subagent reasoning is missing or undimmed in the block:\n%v", blk.Lines)
	}
	if !strings.Contains(blk.Preview, "Import added; the build passes.") {
		t.Errorf("block preview = %q, want the answer's first line", blk.Preview)
	}
}

func TestEnterSubmitsPrompt(t *testing.T) {
	h := newHarness(t)
	h.typeText("hello there")
	h.update(tea.KeyPressMsg{Code: tea.KeyEnter})

	if len(h.submits) != 1 || h.submits[0] != "hello there" {
		t.Fatalf("submits = %v, want one \"hello there\"", h.submits)
	}
	if got := h.view(); strings.Contains(got, "hello there") {
		t.Errorf("the input buffer was not cleared after submit:\n%s", got)
	}
}

func TestSlashCommandDispatched(t *testing.T) {
	h := newHarness(t)
	h.typeText("/help")
	h.update(tea.KeyPressMsg{Code: tea.KeyEnter})

	if len(h.commands) != 1 || h.commands[0] != "help|" {
		t.Fatalf("commands = %v, want one help invocation", h.commands)
	}
	if got := h.printedText(); !strings.Contains(got, "commands: /help /resume /quit") {
		t.Errorf("command output is not rendered:\n%s", got)
	}

	h.typeText("/resume 20260101T000000Z-abcd")
	h.update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if len(h.commands) != 2 || h.commands[1] != "resume|20260101T000000Z-abcd" {
		t.Errorf("commands = %v, want the resume argument preserved", h.commands)
	}

	h.typeText("/boom")
	h.update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if got := h.printedText(); !strings.Contains(got, "command failed") {
		t.Errorf("command error is not rendered:\n%s", got)
	}
}

func TestQuitPaths(t *testing.T) {
	h := newHarness(t)
	h.typeText("/quit")
	_, cmd := h.model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if !h.quit {
		t.Error("/quit did not ask the app to quit")
	}
	if cmd == nil {
		t.Fatal("/quit returned no quit command")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Error("/quit command did not produce a QuitMsg")
	}

	exit := newHarness(t)
	exit.typeText("/exit")
	_, exitCmd := exit.model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if !exit.quit {
		t.Error("/exit did not ask the app to quit")
	}
	if exitCmd == nil {
		t.Fatal("/exit returned no quit command")
	}
	if _, ok := exitCmd().(tea.QuitMsg); !ok {
		t.Error("/exit command did not produce a QuitMsg")
	}

	other := newHarness(t)
	_, ctrlCmd := other.model.Update(tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl})
	if !other.quit {
		t.Error("ctrl+c did not ask the app to quit")
	}
	if ctrlCmd == nil {
		t.Fatal("ctrl+c returned no quit command")
	}
	if _, ok := ctrlCmd().(tea.QuitMsg); !ok {
		t.Error("ctrl+c command did not produce a QuitMsg")
	}
}

func TestBackspaceAndEscapeEdit(t *testing.T) {
	h := newHarness(t)
	h.typeText("abc")
	h.update(tea.KeyPressMsg{Code: tea.KeyBackspace})
	h.typeText("d")
	h.update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if len(h.submits) != 1 || h.submits[0] != "abd" {
		t.Fatalf("submits = %v, want \"abd\"", h.submits)
	}

	// Escape clears the line while the loop is idle (§5).
	h.busy = false
	h.typeText("gone")
	h.update(tea.KeyPressMsg{Code: tea.KeyEscape})
	h.update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if len(h.submits) != 1 {
		t.Errorf("submits = %v, want the escaped input to submit nothing", h.submits)
	}
	if h.interrupts != 0 {
		t.Errorf("idle Escape interrupted %d turn(s), want none", h.interrupts)
	}
}

// Escape aborts the in-flight turn instead of quitting, and leaves the line the
// operator was typing alone: the turn is what is being cancelled, not the
// draft (docs/tui-parity.md §5).
func TestEscapeInterruptsBusyTurn(t *testing.T) {
	h := newHarness(t)
	h.typeText("half a prompt")
	h.update(tea.KeyPressMsg{Code: tea.KeyEscape})

	if h.interrupts != 1 {
		t.Errorf("interrupts = %d, want 1", h.interrupts)
	}
	if h.quit {
		t.Error("Escape quit the program; only ctrl-c/ctrl-d may")
	}
	if got := h.model.editor.value(); got != "half a prompt" {
		t.Errorf("input line = %q, want the draft preserved across an interrupt", got)
	}
	// The program keeps running: Escape returns no quit command.
	_, cmd := h.model.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	if cmd != nil {
		t.Errorf("Escape returned a command, want the UI to stay up")
	}
	if h.interrupts != 2 {
		t.Errorf("interrupts = %d, want a second abort while still busy", h.interrupts)
	}
}

func TestStatusBarShowsModeAndModel(t *testing.T) {
	h := newHarness(t)
	got := h.view()
	if !strings.Contains(got, "safe") || !strings.Contains(got, "deepseek-flash") {
		t.Errorf("status bar is missing mode/model:\n%s", got)
	}
	if !strings.Contains(got, "coding+red-team") {
		t.Errorf("status bar is missing the active pack:\n%s", got)
	}
	if !strings.Contains(got, "working…") {
		t.Errorf("status bar does not show the busy indicator:\n%s", got)
	}
}

// Committed transcript is never trimmed to the terminal height: it prints in
// full into the terminal's own scrollback, which owns scrolling (ADR-0001).
func TestTranscriptPrintsInFull(t *testing.T) {
	h := newHarness(t)
	for i := 0; i < 40; i++ {
		h.update(EventMsg{Event: sessions.Event{Kind: sessions.KindUser, Text: "line"}})
	}
	h.update(tea.WindowSizeMsg{Width: 60, Height: 10})

	if got := strings.Count(h.printedText(), "line"); got != 40 {
		t.Errorf("scrollback holds %d of 40 committed lines, want all of them", got)
	}
	if got := h.view(); strings.Contains(got, "> line") {
		t.Errorf("committed lines were re-rendered in the live region:\n%s", got)
	}
}

// A tall committed payload is printed in chunks no taller than the terminal:
// Bubble Tea's print-above path cannot insert more lines than the screen
// height and leaves the overflow as blank scrollback otherwise.
func TestFlushChunksCommittedLinesToTerminalHeight(t *testing.T) {
	m := New(Config{Status: func() Status { return Status{Mode: "safe"} }})
	var batches [][]string
	m.print = func(lines ...string) tea.Cmd {
		batches = append(batches, append([]string(nil), lines...))
		return nil
	}
	// The wordmark is not the model's to print, so the transcript is exactly
	// the lines appended below.
	m.Update(tea.WindowSizeMsg{Width: 40, Height: 10})

	lines := make([]string, 0, 25)
	for i := 0; i < 24; i++ {
		lines = append(lines, "line")
	}
	lines = append(lines, strings.Repeat("x", 100)) // wraps to 3 rows at width 40
	for _, ln := range lines {
		m.append(ln)
	}
	m.flush()

	if len(batches) < 2 {
		t.Fatalf("print calls = %d, want the payload split across chunks", len(batches))
	}
	var got []string
	for _, b := range batches {
		if rows := renderedHeight(b, 40); rows > 9 {
			t.Errorf("a chunk renders %d rows, want at most the 10-row terminal minus one", rows)
		}
		got = append(got, b...)
	}
	if strings.Join(got, "\n") != strings.Join(lines, "\n") {
		t.Errorf("chunks changed the transcript order or content:\n%v", got)
	}
}

// renderedHeight sums the wrapped row height of a batch of lines.
func renderedHeight(lines []string, width int) int {
	rows := 0
	for _, ln := range lines {
		rows += renderedRows(ln, width)
	}
	return rows
}

// The view is the fixed live region only; AltScreen must stay off so the
// terminal, not styx, owns scrollback (ADR-0001).
func TestViewIsLiveRegionWithoutAltScreen(t *testing.T) {
	h := newHarness(t)
	h.update(EventMsg{Event: sessions.Event{Kind: sessions.KindUser, Text: "a committed line"}})
	h.update(EventMsg{Event: sessions.Event{Kind: sessions.KindTextDelta, Text: "streaming"}})

	v := h.model.View()
	if v.AltScreen {
		t.Error("View still uses AltScreen; native scrollback would be discarded")
	}
	if !strings.Contains(v.Content, "streaming") {
		t.Errorf("live region is missing the streaming partial:\n%s", v.Content)
	}
	if strings.Contains(v.Content, "a committed line") {
		t.Errorf("committed line was re-rendered in the live region:\n%s", v.Content)
	}
}

func TestStreamRendersInlineDiff(t *testing.T) {
	h := newHarness(t)
	h.update(EventMsg{Event: sessions.Event{
		Kind: sessions.KindDiff,
		Tool: "write_file",
		Path: "a.txt",
		Diff: diff.File("a.txt", "one\ntwo\n", "one\nTWO\n"),
	}})
	got := h.printedText()
	for _, want := range []string{"a.txt (+1 -1)", "-two", "+TWO", "one"} {
		if !strings.Contains(got, want) {
			t.Errorf("inline diff is missing %q:\n%s", want, got)
		}
	}
}

func TestStreamRendersMCPLifecycle(t *testing.T) {
	h := newHarness(t)
	h.update(EventMsg{Event: sessions.Event{Kind: sessions.KindMCP, Server: "nmap", Status: "ready", Detail: "2 tool(s)"}})
	h.update(EventMsg{Event: sessions.Event{Kind: sessions.KindMCP, Server: "ghidra", Status: "failed", Detail: "launch failed: executable not found"}})

	view := h.printedText()
	if !strings.Contains(view, "mcp nmap: ready") {
		t.Errorf("view = %q, want the ready server rendered", view)
	}
	if !strings.Contains(view, "mcp ghidra unavailable") || !strings.Contains(view, "executable not found") {
		t.Errorf("view = %q, want the failed server and its reason rendered", view)
	}
}

func TestStreamRendersPlan(t *testing.T) {
	h := newHarness(t)
	h.update(EventMsg{Event: sessions.Event{
		Kind: sessions.KindPlan,
		Steps: []sessions.PlanStep{
			{Tool: "write_file", Params: map[string]any{"path": "a.txt"}},
		},
	}})
	got := h.printedText()
	if !strings.Contains(got, "plan") || !strings.Contains(got, "write_file") {
		t.Errorf("plan block is not rendered:\n%s", got)
	}
}

func TestPermissionPromptCardResolves(t *testing.T) {
	h := newHarness(t)
	var reply string
	h.update(PromptMsg{
		Prompt: Prompt{
			Kind:   PromptPermission,
			Tool:   "write_file",
			Params: map[string]any{"path": "a.txt"},
			Reason: "rule-match",
			Risk:   "write",
		},
		Reply: func(choice string) { reply = choice },
	})

	got := h.view()
	for _, want := range []string{"permission", "write_file", "a.txt", "allow-once", "allow-session", "deny"} {
		if !strings.Contains(got, want) {
			t.Errorf("permission card is missing %q:\n%s", want, got)
		}
	}

	h.update(tea.KeyPressMsg{Text: "y", Code: 'y'})
	if reply != ChoiceAllowOnce {
		t.Errorf("reply = %q, want %q", reply, ChoiceAllowOnce)
	}
	if strings.Contains(h.view(), "permission") {
		t.Errorf("the card did not clear after resolving:\n%s", h.view())
	}
}

func TestDiffPromptCardResolves(t *testing.T) {
	cases := []struct {
		name string
		key  tea.KeyPressMsg
		want string
	}{
		{name: "accept", key: tea.KeyPressMsg{Text: "a", Code: 'a'}, want: ChoiceAccept},
		{name: "reject", key: tea.KeyPressMsg{Text: "r", Code: 'r'}, want: ChoiceReject},
		{name: "accept rest", key: tea.KeyPressMsg{Text: "A", Code: 'A'}, want: ChoiceAcceptRest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			var reply string
			h.update(PromptMsg{
				Prompt: Prompt{Kind: PromptDiff, Tool: "edit_file", Path: "a.txt", Diff: diff.File("a.txt", "one\n", "two\n")},
				Reply:  func(choice string) { reply = choice },
			})
			if got := h.view(); !strings.Contains(got, "accept-all-rest-of-turn") || !strings.Contains(got, "+two") {
				t.Fatalf("diff card is missing its controls or content:\n%s", got)
			}
			h.update(tc.key)
			if reply != tc.want {
				t.Errorf("reply = %q, want %q", reply, tc.want)
			}
		})
	}
}

func TestPromptCardCapturesKeyboard(t *testing.T) {
	h := newHarness(t)
	h.update(PromptMsg{
		Prompt: Prompt{Kind: PromptPermission, Tool: "write_file", Params: map[string]any{}},
		Reply:  func(string) {},
	})
	h.typeText("hello")
	h.update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if len(h.submits) != 0 {
		t.Errorf("submits = %v, want the open card to swallow input", h.submits)
	}
}

func TestQuitWorksWhileCardOpen(t *testing.T) {
	h := newHarness(t)
	h.update(PromptMsg{
		Prompt: Prompt{Kind: PromptPermission, Tool: "write_file", Params: map[string]any{}},
		Reply:  func(string) {},
	})
	_, cmd := h.model.Update(tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl})
	if !h.quit {
		t.Error("ctrl+c did not quit while a card was open")
	}
	if cmd == nil {
		t.Fatal("ctrl+c returned no quit command")
	}
}

// Detail is reached by printing more, not by toggling: a tool result prints in
// full into scrollback (docs/tui-parity.md, "scrollback is the pager").
func TestToolResultPrintsInFull(t *testing.T) {
	h := newHarness(t)
	body := make([]string, 0, 200)
	for i := 0; i < 200; i++ {
		body = append(body, fmt.Sprintf("result line %03d", i))
	}
	h.update(EventMsg{Event: sessions.Event{Kind: sessions.KindToolResult, Result: strings.Join(body, "\n")}})

	printed := h.plainPrinted()
	for _, want := range []string{"result line 000", "result line 120", "result line 199"} {
		if !strings.Contains(printed, want) {
			t.Errorf("scrollback is missing %q; a tool result within the cap prints in full", want)
		}
	}
	if strings.Contains(printed, "elided") || strings.Contains(printed, "more lines") {
		t.Errorf("a result within the safety cap was elided")
	}
}

// Only a pathological output elides, and it says so: one tool call must not
// flood the scrollback, while the session log keeps the whole event.
func TestPathologicalToolResultElides(t *testing.T) {
	h := newHarness(t)
	body := make([]string, 0, transcript.PrintLineCap+50)
	for i := 0; i < transcript.PrintLineCap+50; i++ {
		body = append(body, "flood line")
	}
	h.update(EventMsg{Event: sessions.Event{Kind: sessions.KindToolResult, Result: strings.Join(body, "\n")}})

	printed := h.plainPrinted()
	if got := strings.Count(printed, "flood line"); got != transcript.PrintLineCap {
		t.Errorf("printed %d lines, want the %d-line safety cap", got, transcript.PrintLineCap)
	}
	want := fmt.Sprintf("elided 50 of %d lines", transcript.PrintLineCap+50)
	if !strings.Contains(printed, want) || !strings.Contains(printed, "session log") {
		t.Errorf("elided output carries no marker naming the elision and where to find it")
	}
}

// The line cap is not the only guard: one enormous line would still flood the
// scrollback, so the byte cap elides too.
func TestPathologicalToolResultElidesBySize(t *testing.T) {
	h := newHarness(t)
	line := strings.Repeat("x", transcript.PrintByteCap/2)
	h.update(EventMsg{Event: sessions.Event{Kind: sessions.KindToolResult, Result: strings.Join([]string{line, line, line}, "\n")}})

	printed := h.plainPrinted()
	if !strings.Contains(printed, "elided 2 of 3 lines") {
		t.Errorf("an over-size result did not elide behind a marker")
	}
	if got := strings.Count(printed, "x"); got > transcript.PrintByteCap {
		t.Errorf("printed %d bytes, want at most the %d-byte safety cap", got, transcript.PrintByteCap)
	}
}

func TestPermissionCardShowsSubagentAttribution(t *testing.T) {
	h := newHarness(t)
	h.update(PromptMsg{
		Prompt: Prompt{Kind: PromptPermission, Tool: "bash", Subagent: "recon", Params: map[string]any{"command": "nmap -sV target"}},
		Reply:  func(string) {},
	})
	got := h.view()
	if !strings.Contains(got, "subagent recon") || !strings.Contains(got, "bash") {
		t.Errorf("permission card lacks subagent attribution:\n%s", got)
	}
}

// A committed diff prints in full: the scrollback is the pager, so only a
// pathological diff elides.
func TestCommittedDiffPrintsInFull(t *testing.T) {
	h := newHarness(t)
	var lines []diff.Line
	for i := 0; i < 80; i++ {
		lines = append(lines, diff.Line{Op: diff.OpAdd, Text: fmt.Sprintf("added %02d", i)})
	}
	h.update(EventMsg{Event: sessions.Event{Kind: sessions.KindDiff, Diff: &diff.FileDiff{Path: "a.txt", Added: 80, Lines: lines}}})

	printed := h.plainPrinted()
	for _, want := range []string{"added 00", "added 40", "added 79"} {
		if !strings.Contains(printed, want) {
			t.Errorf("committed diff is missing %q", want)
		}
	}
}

// A subagent block is mutable only while its run is live: it renders in the
// live region (animated, expandable) and is committed to scrollback, final,
// when the run finishes (ADR-0001; spec "scrollback is the pager").
func TestSubagentBlockIsLiveThenPrints(t *testing.T) {
	h := newHarness(t)
	h.update(EventMsg{Event: sessions.Event{
		Kind: sessions.KindSubagent, Subagent: "coder", Detail: "start", Text: "fix the build",
	}})
	got := h.view()
	for _, want := range []string{"subagent coder", "running", "fix the build"} {
		if !strings.Contains(got, want) {
			t.Fatalf("live block is missing %q:\n%s", want, got)
		}
	}

	h.update(EventMsg{Event: sessions.Event{
		Kind: sessions.KindToolCall, Subagent: "coder", Tool: "read_file",
		Params: map[string]any{"path": "main.go"}, Verdict: "allow",
	}})
	h.update(EventMsg{Event: sessions.Event{
		Kind: sessions.KindToolResult, Subagent: "coder", Tool: "read_file", Result: "package main\n",
	}})

	// Expanded while still live, the transcript shows in the live region.
	h.update(tea.KeyPressMsg{Code: tea.KeyTab})
	if got := h.view(); !strings.Contains(got, "package main") {
		t.Fatalf("expanded live block does not show its transcript:\n%s", got)
	}

	h.update(EventMsg{Event: sessions.Event{
		Kind: sessions.KindSubagent, Subagent: "coder", Detail: "report", Text: "build fixed",
	}})

	printed := h.printedText()
	for _, want := range []string{"subagent coder", "done", "package main", "build fixed", "report"} {
		if !strings.Contains(printed, want) {
			t.Errorf("committed block is missing %q:\n%s", want, printed)
		}
	}
	if strings.Contains(h.view(), "subagent coder") {
		t.Errorf("the committed block is still in the live region:\n%s", h.view())
	}
}

// A finished subagent block prints its whole transcript whether or not it was
// expanded while live, and its printed form is then final: Tab has nothing left
// to expand (spec "scrollback is the pager").
func TestCommittedSubagentBlockPrintsItsFullTranscript(t *testing.T) {
	h := newHarness(t)
	h.update(EventMsg{Event: sessions.Event{
		Kind: sessions.KindSubagent, Subagent: "coder", Detail: "start", Text: "fix the build",
	}})
	for i := 0; i < 30; i++ {
		h.update(EventMsg{Event: sessions.Event{
			Kind: sessions.KindToolResult, Subagent: "coder", Tool: "read_file",
			Result: fmt.Sprintf("transcript line %02d", i),
		}})
	}
	h.update(EventMsg{Event: sessions.Event{
		Kind: sessions.KindSubagent, Subagent: "coder", Detail: "report", Text: "build fixed",
	}})

	printed := h.plainPrinted()
	for _, want := range []string{"subagent coder", "transcript line 00", "transcript line 29", "build fixed"} {
		if !strings.Contains(printed, want) {
			t.Errorf("committed block is missing %q:\n%s", want, printed)
		}
	}

	// The block is committed, so the scrollback is immutable: Tab cannot
	// rewrite what has already printed.
	before := h.printedText()
	h.update(tea.KeyPressMsg{Code: tea.KeyTab})
	if got := h.printedText(); got != before {
		t.Errorf("Tab rewrote the committed transcript:\n%s", got)
	}
}

// The live region is fixed and shallow, so a still-running block shows its
// recent tail only; the full transcript arrives when the run commits.
func TestLiveSubagentBlockShowsOnlyItsTail(t *testing.T) {
	h := newHarness(t)
	h.update(EventMsg{Event: sessions.Event{
		Kind: sessions.KindSubagent, Subagent: "coder", Detail: "start", Text: "fix the build",
	}})
	for i := 0; i < 30; i++ {
		h.update(EventMsg{Event: sessions.Event{
			Kind: sessions.KindToolResult, Subagent: "coder", Tool: "read_file",
			Result: fmt.Sprintf("transcript line %02d", i),
		}})
	}
	h.update(tea.KeyPressMsg{Code: tea.KeyTab})

	got := h.view()
	if !strings.Contains(got, fmt.Sprintf("%d earlier lines", 30-transcript.LiveTranscriptLines)) {
		t.Errorf("live region does not mark the transcript it trimmed:\n%s", got)
	}
	if !strings.Contains(got, fmt.Sprintf("transcript line %02d", 29)) {
		t.Errorf("live region is missing the transcript tail:\n%s", got)
	}
	if strings.Contains(got, "transcript line 00") {
		t.Errorf("live region printed the whole transcript:\n%s", got)
	}
}

func TestSubagentBlocksSeparateSameRoleRuns(t *testing.T) {
	h := newHarness(t)
	h.update(EventMsg{Event: sessions.Event{
		Kind: sessions.KindSubagent, Subagent: "coder", RunID: "coder-1", Detail: "start", Text: "first",
	}})
	h.update(EventMsg{Event: sessions.Event{
		Kind: sessions.KindSubagent, Subagent: "coder", RunID: "coder-2", Detail: "start", Text: "second",
	}})
	h.update(EventMsg{Event: sessions.Event{
		Kind: sessions.KindToolResult, Subagent: "coder", RunID: "coder-1", Tool: "read_file", Result: "first-output",
	}})
	h.update(EventMsg{Event: sessions.Event{
		Kind: sessions.KindToolResult, Subagent: "coder", RunID: "coder-2", Tool: "read_file", Result: "second-output",
	}})

	// Each run's transcript holds only its own events.
	b1 := h.model.stream.Block("coder-1")
	b2 := h.model.stream.Block("coder-2")
	if b1 == nil || b2 == nil {
		t.Fatalf("blocks = %v, want one per run", h.model.stream.Blocks())
	}
	if len(b1.Lines) != 1 || b1.Lines[0] != "first-output" {
		t.Errorf("run coder-1 transcript = %v, want only its own output", b1.Lines)
	}
	if len(b2.Lines) != 1 || b2.Lines[0] != "second-output" {
		t.Errorf("run coder-2 transcript = %v, want only its own output", b2.Lines)
	}
}

func TestSubagentBlockSuppressesDispatchResult(t *testing.T) {
	h := newHarness(t)
	h.update(EventMsg{Event: sessions.Event{
		Kind: sessions.KindToolResult, Tool: "dispatch_subagent", Result: "the duplicated report",
	}})
	if strings.Contains(h.printedText(), "the duplicated report") {
		t.Errorf("the dispatch result was rendered twice:\n%s", h.printedText())
	}
}

func TestStatusBarShowsCompactionLevel(t *testing.T) {
	m := New(Config{Status: func() Status {
		return Status{Mode: "safe", Model: "deepseek-flash", Compaction: "ctx 42%"}
	}})
	if got := m.View().Content; !strings.Contains(got, "ctx 42%") {
		t.Errorf("status bar does not surface the compaction level:\n%s", got)
	}
}

func TestStatusBarShowsDegradedProvider(t *testing.T) {
	m := New(Config{Status: func() Status {
		return Status{Mode: "safe", Model: "deepseek-flash", Provider: "no api key"}
	}})
	got := m.View().Content
	if !strings.Contains(got, "provider no api key") {
		t.Errorf("status bar does not surface the degraded provider:\n%s", got)
	}
}

func TestStreamRendersCompaction(t *testing.T) {
	h := newHarness(t)
	h.update(EventMsg{Event: sessions.Event{
		Kind:   sessions.KindCompaction,
		Detail: "context 87% → 41%: evicted 2 tool result(s)",
	}})
	got := h.printedText()
	if !strings.Contains(got, "compacted") || !strings.Contains(got, "evicted 2 tool result(s)") {
		t.Errorf("compaction card is not rendered:\n%s", got)
	}
}

func TestStreamRendersStateDigestAsOneLine(t *testing.T) {
	h := newHarness(t)
	h.update(EventMsg{Event: sessions.Event{
		Kind: sessions.KindStateDigest,
		Text: "engagement state — revision 4\nhosts 2 · services 3\nfindings 1 (1 open, 1 unverified)",
	}})
	got := h.printedText()
	if !strings.Contains(got, "engagement state — revision 4") {
		t.Errorf("the digest's headline is not rendered:\n%s", got)
	}
	// The digest is a harness note, not model output: its body stays in the
	// prompt and the session log, and the scrollback keeps one line.
	if strings.Contains(got, "hosts 2") {
		t.Errorf("the digest should commit as a single line:\n%s", got)
	}
}

func TestThemeAutoSelectsFromBackground(t *testing.T) {
	h := newHarness(t)

	// The dark theme is the default before the terminal answers.
	if !h.model.dark || h.model.styles.name != "dark" {
		t.Fatalf("default theme = %q (dark=%v), want dark", h.model.styles.name, h.model.dark)
	}

	h.update(tea.BackgroundColorMsg{Color: color.White})
	if h.model.dark || h.model.styles.name != "light" {
		t.Errorf("light background selected %q (dark=%v), want light", h.model.styles.name, h.model.dark)
	}

	h.update(tea.BackgroundColorMsg{Color: color.Black})
	if !h.model.dark || h.model.styles.name != "dark" {
		t.Errorf("dark background selected %q (dark=%v), want dark", h.model.styles.name, h.model.dark)
	}
}

func TestThemesDiffer(t *testing.T) {
	dark, light := darkTheme(), lightTheme()
	for _, pair := range []struct {
		name string
		d, l color.Color
	}{
		{"add", dark.addColor, light.addColor},
		{"del", dark.delColor, light.delColor},
		{"accent", dark.accent, light.accent},
		{"text", dark.text, light.text},
	} {
		if pair.d == pair.l {
			t.Errorf("%s color is identical in dark and light themes (%v)", pair.name, pair.d)
		}
	}
}

func TestStatusBarShowsTargetsAndCost(t *testing.T) {
	m := New(Config{Status: func() Status {
		return Status{
			Mode:    "engagement",
			Model:   "deepseek-flash",
			Targets: "scope 10.0.0.0/24,192.0.2.44",
			Cost:    "cost $0.0012",
		}
	}})
	got := m.View().Content
	for _, want := range []string{"scope 10.0.0.0/24,192.0.2.44", "cost $0.0012"} {
		if !strings.Contains(got, want) {
			t.Errorf("status bar is missing %q:\n%s", want, got)
		}
	}
}

// TestStatusBarShowsTheHostBrowser covers the reach indicator
// (docs/browser-and-proxy.md §3.1, §9.1): while a host browser is running the
// bar says so, and it says nothing when none is.
func TestStatusBarShowsTheHostBrowser(t *testing.T) {
	browser := "browser: host"
	m := New(Config{Status: func() Status { return Status{Mode: "engagement", Browser: browser} }})
	if got := m.View().Content; !strings.Contains(got, "browser: host") {
		t.Errorf("status bar is missing the host-browser indicator:\n%s", got)
	}
	browser = ""
	if got := m.View().Content; strings.Contains(got, "browser:") {
		t.Errorf("status bar claims a browser after it stopped:\n%s", got)
	}
}

func TestStatusBarReflectsLiveIsolationChange(t *testing.T) {
	isolation := ""
	m := New(Config{Status: func() Status { return Status{Mode: "safe", Isolation: isolation} }})
	if strings.Contains(m.View().Content, "degraded-isolation") {
		t.Fatal("setup: isolation was already degraded")
	}

	// The isolation level samples live state, so a degradation surfacing on
	// the event bus updates the bar without a restart (§9.5).
	isolation = "degraded-isolation"
	_, _ = m.Update(EventMsg{Event: sessions.Event{Kind: sessions.KindIsolation, Detail: "degraded isolation"}})
	if !strings.Contains(m.View().Content, "degraded-isolation") {
		t.Errorf("status bar did not reflect the degraded isolation:\n%s", m.View().Content)
	}
}

func TestClearResetsModelContextButKeepsScrollback(t *testing.T) {
	cleared := false
	h := &harness{}
	h.model = New(Config{
		Status:  func() Status { return Status{Mode: "safe"} },
		Submit:  func(string) {},
		Clear:   func() { cleared = true },
		Command: func(string, string) (string, error) { return "", nil },
	})
	h.model.print = func(lines ...string) tea.Cmd {
		h.printed = append(h.printed, lines...)
		return nil
	}
	h.update(EventMsg{Event: sessions.Event{Kind: sessions.KindUser, Text: "remember this"}})
	if !strings.Contains(h.printedText(), "remember this") {
		t.Fatal("setup: the turn was not committed to scrollback")
	}

	h.typeText("/clear")
	h.update(tea.KeyPressMsg{Code: tea.KeyEnter})

	if !cleared {
		t.Error("/clear did not reset the harness conversation")
	}
	if !strings.Contains(h.printedText(), "cleared") {
		t.Errorf("no confirmation that context cleared:\n%s", h.printedText())
	}
	// Committed lines are immutable: /clear cannot reach back into scrollback.
	if !strings.Contains(h.printedText(), "remember this") {
		t.Errorf("the immutable scrollback was rewritten by /clear:\n%s", h.printedText())
	}
	if live := h.view(); strings.Contains(live, "remember this") {
		t.Errorf("cleared content is still in the live region:\n%s", live)
	}
}

func TestBannerRendersOnWideTerminal(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteBanner(&buf, bannerWidth+11, ""); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	for _, want := range []string{"/$$$$$$$", "|  $$$$$$/", `\______/`} {
		if !strings.Contains(got, want) {
			t.Errorf("wide terminal does not render the wordmark (%q):\n%s", want, got)
		}
	}
}

func TestBannerSkippedOnNarrowTerminal(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteBanner(&buf, bannerWidth-1, ""); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 0 {
		t.Errorf("narrow terminal rendered the wordmark instead of skipping it:\n%s", buf.String())
	}
}

func TestBannerWidthMatchesArt(t *testing.T) {
	widest := 0
	for _, ln := range bannerLines() {
		if w := lipgloss.Width(ln); w > widest {
			widest = w
		}
	}
	if widest != bannerWidth {
		t.Errorf("wordmark widest row = %d columns, guard = %d", widest, bannerWidth)
	}

	// Exactly at the guard it renders; one column under it does not.
	var at bytes.Buffer
	if err := WriteBanner(&at, bannerWidth, ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(at.String(), "/$$$$$$$") {
		t.Errorf("the banner was skipped at its own %d-column width:\n%s", bannerWidth, at.String())
	}
}

// The wordmark is written before the program starts, never through the UI's
// print seam: Bubble Tea prints committed lines by scrolling the screen once
// per line while it has no tracked cursor position, which leaves a blank
// scrollback line above the art for every banner row.
func TestBannerNotPrintedThroughScrollback(t *testing.T) {
	m, printed := newCapturedModel(Config{Status: func() Status { return Status{Mode: "safe"} }})
	m.Update(tea.WindowSizeMsg{Width: bannerWidth + 11, Height: 40})
	if got := strings.Join(*printed, "\n"); strings.Contains(got, "/$$") {
		t.Errorf("the wordmark travelled through the print seam:\n%s", got)
	}
}

func TestBannerStampsVersionBottomRight(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteBanner(&buf, bannerWidth+versionGap+20, "v9.9.9"); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	var row string
	for _, ln := range strings.Split(strings.TrimRight(got, "\n"), "\n") {
		if strings.Contains(ln, "v9.9.9") {
			row = ln
			break
		}
	}
	if row == "" {
		t.Fatalf("version is not stamped on any banner row:\n%s", got)
	}
	if !strings.Contains(row, `\______/`) {
		t.Errorf("version is not on the bottom art row:\n%s", row)
	}
	if i := strings.Index(row, "v9.9.9"); i < 0 || lipgloss.Width(row[:i]) < bannerWidth {
		t.Errorf("version is not right of the %d-column art:\n%s", bannerWidth, row)
	}
}

func TestBannerDropsVersionWhenTooNarrow(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteBanner(&buf, bannerWidth, "v9.9.9"); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	if !strings.Contains(got, "/$$$$$$$") {
		t.Fatalf("banner skipped at its own width:\n%s", got)
	}
	if strings.Contains(got, "v9.9.9") {
		t.Errorf("version stamped without room for it:\n%s", got)
	}
}

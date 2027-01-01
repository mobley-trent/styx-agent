package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/term"

	"github.com/mobley-trent/styx-agent/internal/sessions"
	"github.com/mobley-trent/styx-agent/internal/skills"
	"github.com/mobley-trent/styx-agent/internal/tui"
)

// turnRunner serializes turns: one at a time — the loop is not reentrant —
// each under its own cancelable context so Escape can abort the in-flight turn
// without ending the program (docs/tui-parity.md §5).
type turnRunner struct {
	// mu guards cancel, which the turn's own goroutine clears when it ends.
	mu     sync.Mutex
	cancel context.CancelFunc
	busy   atomic.Bool
	// onIdle runs after a turn ends and the runner is idle again; the TUI
	// uses it to re-render the status bar's busy marker.
	onIdle func()
}

// run starts fn on its own goroutine under a cancelable child of parent, and
// reports false when a turn is already in flight.
func (t *turnRunner) run(parent context.Context, fn func(context.Context)) bool {
	if !t.busy.CompareAndSwap(false, true) {
		return false
	}
	turnCtx, cancel := context.WithCancel(parent)
	t.mu.Lock()
	t.cancel = cancel
	t.mu.Unlock()
	go func() {
		defer func() {
			cancel()
			t.mu.Lock()
			t.cancel = nil
			t.mu.Unlock()
			// Idle before the busy flag clears, so an interrupt arriving
			// between the two finds no turn to cancel rather than the
			// previous turn's already-finished context.
			t.busy.Store(false)
			if t.onIdle != nil {
				t.onIdle()
			}
		}()
		fn(turnCtx)
	}()
	return true
}

// interrupt cancels the in-flight turn, if any. It is safe to call when idle.
func (t *turnRunner) interrupt() {
	t.mu.Lock()
	cancel := t.cancel
	t.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// active reports whether a turn is in flight.
func (t *turnRunner) active() bool { return t.busy.Load() }

// runTUI runs one session in the thin chat stream (§9.1). The loop runs on its
// own goroutine; every event it emits reaches the UI through the harness bus,
// and nothing renders that is not also persisted.
func runTUI(ctx context.Context, h *Harness) error {
	var program *tea.Program

	// A cancelable child context unblocks a live permission card when the
	// program exits, so the loop goroutine never waits on a terminal that is
	// gone.
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	turns := &turnRunner{onIdle: func() {
		if program != nil {
			program.Send(tui.RefreshMsg{})
		}
	}}

	// submit runs one turn at a time. It is shared by the input line and by
	// slash-command invocations like /<skill-name>.
	submit := func(text string) {
		turns.run(runCtx, func(turnCtx context.Context) {
			// The loop emits its own error event (§4.4); the turn stays
			// resumable and the UI already shows the failure.
			_ = h.Submit(turnCtx, text)
		})
	}

	// The wordmark is written before the program starts, never through the
	// UI's print seam: until the renderer has tracked a cursor position, every
	// line it prints above the live region scrolls the screen and leaves a
	// blank scrollback line behind — one per banner row.
	if width, ok := terminalWidth(h.out); ok {
		_ = tui.WriteBanner(h.out, width, h.Version)
	}
	h.printDegradedCapabilities(h.out)

	model := tui.New(h.tuiConfig(turns, submit))

	program = tea.NewProgram(model, tea.WithContext(runCtx))
	h.setUI(pumpMessages(runCtx, func(ev sessions.Event) { program.Send(tui.EventMsg{Event: ev}) }))
	h.setPromptUI(pumpMessages(runCtx, func(msg tui.PromptMsg) { program.Send(msg) }))
	h.setSubmitter(submit)
	// The opt-out update notifier makes its single releases fetch once, in the
	// background, after the UI is attached so the notice renders live (§12.3).
	go h.CheckForUpdate(runCtx)
	defer func() {
		h.setUI(nil)
		h.setPromptUI(nil)
		h.setSubmitter(nil)
	}()

	_, err := program.Run()
	cancel()
	if err != nil && !errors.Is(err, tea.ErrProgramKilled) {
		return err
	}
	return nil
}

// tuiConfig builds the TUI configuration for one interactive session.
func (h *Harness) tuiConfig(turns *turnRunner, submit func(string)) tui.Config {
	return tui.Config{
		Status:      func() tui.Status { return h.Status(turns.active()) },
		Submit:      submit,
		Clear:       h.ClearConversation,
		Command:     h.command,
		Commands:    h.commandInfos,
		Theme:       h.themePreference,
		Interrupt:   turns.interrupt,
		OpenBrowser: openURL,
	}
}

// terminalWidth reports the width of the terminal behind the harness's output.
// It reports false when that output is not a terminal, so piped output and
// tests skip the wordmark rather than guess a width.
func terminalWidth(w io.Writer) (int, bool) {
	f, ok := w.(*os.File)
	if !ok {
		return 0, false
	}
	width, _, err := term.GetSize(f.Fd())
	if err != nil || width < 1 {
		return 0, false
	}
	return width, true
}

// messagePumpDepth bounds the messages queued between the harness and the
// program. A mode switch emits a handful; the room is only there so a send
// never waits on the read loop.
const messagePumpDepth = 256

// pumpMessages returns the sink the harness installs for one kind of TUI
// message, and delivers it to send from its own goroutine. The program's
// message channel is unbuffered, and a slash command runs inside the program's
// update loop: a /mode switch emits session events from that loop, and a tool
// call can raise a permission prompt while the loop is busy. Calling send
// directly would wait for the loop it is blocking, so the pump keeps every
// send non-blocking and preserves the messages' order.
func pumpMessages[T any](ctx context.Context, send func(T)) func(T) {
	messages := make(chan T, messagePumpDepth)
	go func() {
		for {
			select {
			case msg := <-messages:
				send(msg)
			case <-ctx.Done():
				return
			}
		}
	}()
	return func(msg T) {
		select {
		case messages <- msg:
		case <-ctx.Done():
		}
	}
}

// command handles a slash command line: a registry command (aliases included),
// then a discovered agent skill, then an error.
func (h *Harness) command(name, arg string) (string, error) {
	if spec, ok := lookupCommand(name); ok {
		return spec.run(h, arg)
	}
	if sk, ok := h.lookupSkill(name); ok {
		return h.invokeSkill(sk, arg), nil
	}
	return "", fmt.Errorf("unknown command %q; try /help", name)
}

// lookupSkill resolves a user-typed skill name against the discovered catalog.
func (h *Harness) lookupSkill(name string) (skills.Skill, bool) {
	if h.skillCatalog == nil {
		return skills.Skill{}, false
	}
	return h.skillCatalog.Lookup(name)
}

// skillsText is the /skills listing: every discovered skill with its source and
// whether the model may invoke it (§8.4). It only lists — invocation is the
// operator's own /<skill-name> call, so the listing never advertises it.
// Project skills shadow global ones.
func (h *Harness) skillsText() string {
	if h.skillCatalog == nil || len(h.skillCatalog.Skills()) == 0 {
		return "no agent skills discovered (looked for SKILL.md under ~/.agents/skills and .styx/skills)"
	}
	var b strings.Builder
	b.WriteString("agent skills (project shadows global):")
	for _, sk := range h.skillCatalog.Skills() {
		mode := "model-invocable"
		if !sk.ModelInvocation {
			mode = "user-invoked"
		}
		fmt.Fprintf(&b, "\n  %s  [%s · %s]", sk.Name, mode, sk.Source)
		if sk.Description != "" {
			b.WriteString(" — " + firstLine(sk.Description))
		}
		if sk.Path != "" {
			b.WriteString("\n      " + sk.Path)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// invokeSkill runs a user invocation of a skill. A model-invocable skill is
// reached through the skill tool (so the model's call and its workflow result
// appear in the stream); a user-invoked skill is not available to the model, so
// the harness loads its workflow directly into the turn. With no interactive
// session attached, the rendered turn is returned as text.
func (h *Harness) invokeSkill(sk skills.Skill, arg string) string {
	text := userSkillPrompt(sk, arg)
	h.mu.Lock()
	submit := h.submitter
	h.mu.Unlock()
	if submit == nil {
		return text
	}
	submit(text)
	return fmt.Sprintf("invoking skill %q — the model will follow its workflow", sk.Name)
}

// userSkillPrompt renders the user turn a /<skill-name> invocation submits.
func userSkillPrompt(sk skills.Skill, arg string) string {
	arg = strings.TrimSpace(arg)
	if sk.ModelInvocation {
		var b strings.Builder
		fmt.Fprintf(&b, "Invoke the %q skill with the skill tool, then follow its workflow.", sk.Name)
		if arg != "" {
			fmt.Fprintf(&b, " Arguments for this invocation: %s", arg)
		}
		return b.String()
	}
	out := strings.TrimRight(sk.Invocation(nil), "\n")
	if arg != "" {
		out += "\n\nArguments for this invocation: " + arg
	}
	return out
}

// engagementCommand lists discovered engagement files, or activates one
// through the same gate the --engagement launch flag uses (§7.2).
func (h *Harness) engagementCommand(arg string) (string, error) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		files := h.ListEngagementFiles()
		if len(files) == 0 {
			return "no engagement files found (looked for *.engagement.yaml, engagement.yaml, and .styx/*.yaml)", nil
		}
		var b strings.Builder
		b.WriteString("engagement files:")
		for _, file := range files {
			b.WriteString("\n  " + file)
		}
		b.WriteString("\n\nactivate one with /engagement <file> (strict validation; a refusal leaves safe mode active)")
		return b.String(), nil
	}
	// Activating onto a different file while an engagement is active is a gate
	// transition: the old engagement is torn down first, which cancels every
	// live run before the new authorization exists (§6.3).
	switched := false
	if _, eng := h.modeAndEngagement(); eng != nil {
		if err := h.Deactivate(); err != nil {
			return "", err
		}
		switched = true
	}
	if err := h.ActivateEngagement(context.Background(), arg); err != nil {
		return "", err
	}
	_, eng := h.modeAndEngagement()
	if switched {
		return fmt.Sprintf("engagement changed: %s (prior engagement torn down; scope summary injected; egress allowlist programmed)", eng.Name()), nil
	}
	return fmt.Sprintf("engagement active: %s (scope summary injected; egress allowlist programmed)", eng.Name()), nil
}

// modeCommand reports the operating mode, or returns to safe mode. Returning
// to safe mode tears the engagement down: notes are appended to STYX.md and
// the scope summary and egress allowlist are removed (§7.3).
func (h *Harness) modeCommand(arg string) (string, error) {
	switch strings.TrimSpace(arg) {
	case "":
		if _, eng := h.modeAndEngagement(); eng != nil {
			return fmt.Sprintf("mode: engagement (%s)\nrun /mode safe to tear it down", eng.Name()), nil
		}
		return "mode: safe", nil
	case "safe":
		_, eng := h.modeAndEngagement()
		if eng == nil {
			return "already in safe mode", nil
		}
		name := eng.Name()
		if err := h.Deactivate(); err != nil {
			return "", err
		}
		return fmt.Sprintf("returned to safe mode; engagement %s torn down (notes appended to STYX.md)", name), nil
	case "engagement":
		return "activate engagement mode with /engagement <file>", nil
	default:
		return "", fmt.Errorf("unknown mode %q; use /mode safe", arg)
	}
}

// modelCommand lists the pinned models, or switches the session to one by ID
// (§3.1). The pinned set is validated against the provider on first use (§1
// "fail on demand"), so a swap is local and never fails here: it rescales the
// compaction trigger to the new model's context window (§4.5), and the next
// prompt carries the provider check.
func (h *Harness) modelCommand(arg string) (string, error) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		current := h.currentModel()
		var b strings.Builder
		b.WriteString("pinned models (validated against the provider on first use):")
		for _, m := range h.Config.Models {
			mark := " "
			if m.ID == current {
				mark = "*"
			}
			fmt.Fprintf(&b, "\n  %s %-16s %d token window (%s)", mark, m.ID, m.ContextWindow, m.EffectiveProvider())
		}
		b.WriteString("\n\nswitch with /model <id>; compaction rescales to the new window")
		return b.String(), nil
	}

	info, ok := h.Config.ModelByID(arg)
	if !ok {
		return "", fmt.Errorf("unknown model %q; pinned set: %s", arg, strings.Join(h.pinnedModelIDs(), ", "))
	}

	h.mu.Lock()
	if h.model == arg {
		h.mu.Unlock()
		return fmt.Sprintf("already using %s", arg), nil
	}
	h.model = arg
	h.mu.Unlock()

	if h.compactor != nil {
		h.compactor.SetContextWindow(info.ContextWindow)
		if _, explicit := h.Config.Routing["summarizer"]; !explicit {
			h.compactor.SetSummarizerWindow(info.ContextWindow)
		}
	}
	return fmt.Sprintf("model: %s (compaction threshold rescaled to the %d token window)", arg, info.ContextWindow), nil
}

// pinnedModelIDs returns the configured model IDs in declaration order.
func (h *Harness) pinnedModelIDs() []string {
	ids := make([]string, 0, len(h.Config.Models))
	for _, m := range h.Config.Models {
		ids = append(ids, m.ID)
	}
	return ids
}

// resumeCommand lists past sessions, or restores one.
func (h *Harness) resumeCommand(arg string) (string, error) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		list, err := h.ListSessions()
		if err != nil {
			return "", err
		}
		if len(list) == 0 {
			return "no past sessions for this project yet", nil
		}
		var b strings.Builder
		b.WriteString("sessions (newest first):")
		for _, s := range list {
			fmt.Fprintf(&b, "\n  %s  %s  %s", s.ID, s.Updated.Local().Format("2006-01-02 15:04"), firstLine(s.FirstPrompt()))
		}
		b.WriteString("\n\nrestore one with /resume <id>")
		return b.String(), nil
	}

	summary, err := h.Resume(arg)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("resumed %s (%d messages in context)", summary.ID, len(h.Messages())), nil
}

// firstLine trims a prompt to its first line for a one-line preview.
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	if len(s) > 60 {
		s = s[:60] + "…"
	}
	return s
}

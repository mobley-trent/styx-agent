// Package tui implements the terminal UI: the Bubble Tea program, streaming
// chat view, status bar, permission-prompt cards, and plan blocks.
//
// Boundary rule: tui renders events and collects decisions; it never talks to
// the model, executes tools, or contains policy logic — every permission
// decision still resolves through the policy engine.
//
// This build is the complete stream (§9): the chat stream, the one-line status
// bar, line input, diffs, prompt cards, plan blocks, subagent blocks, and the
// dark/light themes auto-selected from the terminal background.
package tui

import (
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/mobley-trent/styx-agent/internal/diff"
	"github.com/mobley-trent/styx-agent/internal/sessions"
	"github.com/mobley-trent/styx-agent/internal/transcript"
)

const (
	// liveReasoningLines is the most lines of streaming reasoning the live
	// region shows. Reasoning follows the same rule as a subagent block: the
	// fixed region shows the recent tail, and the whole block prints to
	// scrollback when the turn commits it.
	liveReasoningLines = 12
	// diffViewLines is the most lines of an inline diff rendered in a live
	// prompt card. A large diff is summarized there rather than flooding the
	// fixed live region; the committed diff prints in full under the safety cap.
	diffViewLines = 40
	// defaultWidth and defaultHeight are the terminal dimensions assumed until
	// the first WindowSizeMsg arrives.
	defaultWidth  = 80
	defaultHeight = 24
)

// spinnerInterval is how fast a running subagent's spinner advances.
const spinnerInterval = 120 * time.Millisecond

// spinnerFrames is the running subagent block's animation.
var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// spinnerMsg advances the running subagent blocks' spinners.
type spinnerMsg struct{}

// spinnerTick schedules the next spinner frame.
func spinnerTick() tea.Cmd {
	return tea.Tick(spinnerInterval, func(time.Time) tea.Msg { return spinnerMsg{} })
}

// Status is the persistent one-line status bar (§9.1): operating mode, model,
// and whatever else the app wants visible.
type Status struct {
	// Mode is "safe" or "engagement".
	Mode string
	// Packs is the active-pack readout — the packs whose full workflow is
	// injected ("coding+red-team"), or just "coding" when none are active
	// (§8.2, §9.1).
	Packs string
	// Model is the pinned model ID in force.
	Model string
	// Provider is the degraded-provider marker ("no api key", "provider
	// unavailable"), empty when the provider is healthy or untried. It warns
	// that a prompt will fail on demand (§1 "fail on demand", §9.1).
	Provider string
	// Targets is the in-scope target summary while engagement mode is active
	// ("scope 10.0.0.0/24,…"); empty in safe mode (§9.1).
	Targets string
	// Autonomy is the exploitation-autonomy marker ("exploit auto") while the
	// engagement's level approves in-scope exploits without a prompt; empty at
	// prompt, where the prompt card is already the signal
	// (docs/exploitation-phase.md §7).
	Autonomy string
	// Session is the current session ID, short-form.
	Session string
	// Isolation is the container enforcement level ("container" or
	// "degraded-isolation"), empty when no container is running, so the bar
	// never claims enforced egress it does not have (§5.2, §9.1).
	Isolation string
	// Browser is the host-browser indicator ("browser: host"), empty when no
	// browser is running, so a host process rendering hostile page content is
	// never invisible (docs/browser-and-proxy.md §3.1, §9.1).
	Browser string
	// MCP is the connected-server summary ("mcp 2/2"), empty when the project
	// configures no MCP servers (§5.5, §9.1).
	MCP string
	// Compaction is the context-fill readout ("ctx 42%"), empty when the
	// model's context window is unknown (§4.5, §9.1).
	Compaction string
	// Pending is the pending-parse readout ("parse 2 pending"): how many
	// scanner artifacts are waiting for their parser
	// (docs/parser-tool-contracts.md §4). Empty when nothing is pending.
	Pending string
	// Cost is the session's accumulated model spend ("cost $0.0012"), empty
	// until a turn reports usage (§3.1, §9.1).
	Cost string
	// Runs is the live subagent run counter ("runs 3/4", or
	// "runs 4/4 (1 queued)" while a dispatch waits on the cap), empty when no
	// run is live (docs/specialist-subagents.md §5.3).
	Runs string
	// Busy is true while the loop is working a turn.
	Busy bool
}

// Config wires the stream to the application. Every field is a callback the
// app owns; the UI holds no logic beyond rendering and input.
type Config struct {
	// Status returns the status line to render, read fresh each frame.
	Status func() Status
	// Submit receives a non-slash input line.
	Submit func(text string)
	// Command handles a slash command and returns text to render. A non-nil
	// error is rendered as an error line.
	Command func(name, arg string) (string, error)
	// Commands returns the harness command registry: the inline menu's rows and
	// each command's picker entries. Nil means the command surface is not
	// attached, and the menu stays shut (docs/tui-parity.md §4).
	Commands func() []CommandInfo
	// Theme returns the operator's /theme choice — "dark", "light", or empty
	// for the terminal background (§9.6).
	Theme func() string
	// Clear resets the harness conversation when the operator runs /clear. The
	// TUI clears its own transcript; the app forgets the model context.
	Clear func()
	// Interrupt aborts the in-flight turn. It is called on Escape while the
	// loop is busy (docs/tui-parity.md §5); Escape while idle clears the input
	// line instead and never reaches here.
	Interrupt func()
	// Quit is called when the user asks to leave.
	Quit func()
	// OpenBrowser opens the authorization card's URL in the operator's
	// browser when they press o. Nil leaves the URL for the operator to copy.
	OpenBrowser func(url string) error
}

// EventMsg carries one session event into the UI (§4.3).
type EventMsg struct {
	Event sessions.Event
}

// PromptKind discriminates a live operator interaction (§9.2, §9.3).
type PromptKind string

const (
	// PromptPermission is a policy permission prompt card (§9.3).
	PromptPermission PromptKind = "permission"
	// PromptDiff is a staged write's accept/reject diff review (§9.2).
	PromptDiff PromptKind = "diff"
	// PromptPlan is a proposed plan's approval card (§9.2).
	PromptPlan PromptKind = "plan"
	// PromptUnverified is the once-per-start confirmation for running an
	// operator-pinned image whose signature was waived
	// (docs/sandbox-image.md §7).
	PromptUnverified PromptKind = "unverified-image"
	// PromptAuthorize is the authorization card that starts a remote MCP
	// server's grant (docs/mcp-remote-and-oauth.md §7). It is not a permission
	// prompt: no policy verdict produced it and it authorizes a server, not a
	// call, so it renders distinctly.
	PromptAuthorize PromptKind = "authorize"
	// PromptConfirm asks a yes/no question about a destructive local action
	// that is not a tool call (revoking a stored MCP authorization). No policy
	// verdict produced it, so it is not a permission prompt.
	PromptConfirm PromptKind = "confirm"
)

// Prompt choices. They are the strings the app maps back onto the loop's
// decisions; the TUI itself decides nothing.
const (
	// ChoiceAllowOnce runs the call once.
	ChoiceAllowOnce = "allow-once"
	// ChoiceAllowSession runs this call and, for the rest of the session,
	// every call of the same tool that would otherwise prompt.
	ChoiceAllowSession = "allow-session"
	// ChoiceDeny refuses the call.
	ChoiceDeny = "deny"
	// ChoiceAccept applies a staged diff.
	ChoiceAccept = "accept"
	// ChoiceReject leaves the file untouched.
	ChoiceReject = "reject"
	// ChoiceAcceptRest applies this and every later diff this turn.
	ChoiceAcceptRest = "accept-rest"
	// ChoiceApprove pre-authorizes a plan for the turn.
	ChoiceApprove = "approve"
	// ChoiceCancel dismisses an authorization card without authorizing.
	ChoiceCancel = "cancel"
	// ChoicePastePrefix prefixes a redirect URL the operator pasted on an
	// authorization card: "paste:<url>".
	ChoicePastePrefix = "paste:"
	// ChoiceYes confirms a non-policy confirmation card (revoke).
	ChoiceYes = "yes"
	// ChoiceNo declines a non-policy confirmation card.
	ChoiceNo = "no"
)

// Prompt is one live operator interaction, rendered as an inline card.
type Prompt struct {
	// Kind selects the card: a permission ask or a diff review.
	Kind PromptKind
	// Tool is the invoked tool's name.
	Tool string
	// Params is the call's verbatim parameter object.
	Params map[string]any
	// Reason is the engine's audit-facing reason for a prompt.
	Reason string
	// Risk is the call's risk class, empty when none applies.
	Risk string
	// Subagent is the role of the subagent run that raised the card, empty
	// for the main stream (§4.2, §9.3). It is rendered as attribution.
	Subagent string
	// Path is the file a diff review touches.
	Path string
	// Diff is the staged change under review.
	Diff *diff.FileDiff
	// Steps are a proposed plan's actions, for the approval card.
	Steps []sessions.PlanStep
	// Auth is the authorization card's content (PromptAuthorize).
	Auth *AuthCard
	// Confirm is the confirmation card's content (PromptConfirm).
	Confirm *ConfirmCard
}

// ConfirmCard is a yes/no confirmation that is not a permission prompt, such
// as revoking a stored authorization (docs/mcp-remote-and-oauth.md §9).
type ConfirmCard struct {
	// Text is the question the operator confirms.
	Text string
}

// AuthCard is the content of an authorization card: the server being
// authorized, its endpoint and issuer, the scopes requested, the URL to open,
// the loopback callback address, and when the window closes (§7).
type AuthCard struct {
	// Server is the configured server's name.
	Server string
	// Endpoint is the MCP endpoint's host.
	Endpoint string
	// Issuer is the authorization server's issuer identifier.
	Issuer string
	// Scopes are the scopes requested.
	Scopes []string
	// URL is the authorization URL.
	URL string
	// Redirect is the loopback callback address.
	Redirect string
	// Deadline is when the authorization window closes; zero omits the
	// countdown.
	Deadline time.Time
}

// PromptMsg delivers a prompt to the UI from the loop's goroutine. Reply must
// be called exactly once, with one of the Choice constants (or paste:<url> for
// an authorization card), when the operator resolves the card. A Dismiss msg
// removes a card the flow already resolved elsewhere (its loopback callback
// arrived) or ended; it calls no reply.
type PromptMsg struct {
	Prompt  Prompt
	Reply   func(choice string)
	Dismiss bool
}

// RefreshMsg asks the UI to re-render without changing the stream. The app
// sends it when state the status bar reads changed outside an event — the
// busy flag, for instance.
type RefreshMsg struct{}

// transcriptStyle adapts the TUI's theme to the shared transcript renderer
// (docs/reports-and-viewer.md §7): the theme supplies the styling, the cached
// markdown renderer formats answers, and the transcript package owns the line
// layout both front ends print.
type transcriptStyle struct {
	th theme
	md *markdownRenderer
}

// Answer renders an assistant answer as terminal markdown.
func (s transcriptStyle) Answer(text string, width int) string { return s.md.render(text, s.th, width) }

// Reasoning renders one reasoning block, every line dimmed.
func (s transcriptStyle) Reasoning(text string) string { return renderReasoning(s.th, text) }

// Tool renders one tool-call line.
func (s transcriptStyle) Tool(line string) string { return s.th.tool.Render(line) }

// Fail renders one failure line.
func (s transcriptStyle) Fail(line string) string { return s.th.fail.Render(line) }

// Card renders one muted note line.
func (s transcriptStyle) Card(line string) string { return s.th.card.Render(line) }

// Banner renders one operation line.
func (s transcriptStyle) Banner(line string) string { return s.th.banner.Render(line) }

// DiffHeader renders a diff's or plan's header line.
func (s transcriptStyle) DiffHeader(line string) string { return s.th.diffHeader.Render(line) }

// DiffLine renders one diff line with its marker and styling.
func (s transcriptStyle) DiffLine(op diff.Op, text string) string {
	return renderDiffLine(s.th, diff.Line{Op: op, Text: text})
}

// Visible strips styling, so a one-line preview never carries a sequence.
func (s transcriptStyle) Visible(text string) string { return transcript.StripANSI(text) }

// Model is the thin chat-stream model.
type Model struct {
	cfg Config

	// styles is the active theme, auto-selected from the terminal background
	// (§9.6). dark reports which theme is in force.
	styles theme
	dark   bool

	// stream renders persisted events into transcript lines and holds the live
	// partial answer and subagent blocks. The TUI keeps only the live region;
	// everything committed goes through this one writer, which is also what a
	// replayed session uses (docs/reports-and-viewer.md §7).
	stream *transcript.Writer
	// markdown renders committed assistant answers as formatted markdown,
	// cached per theme and width (docs/tui-parity.md §3).
	markdown markdownRenderer
	// editor is the prompt line: a textarea with a history ring (§1 of
	// docs/tui-parity.md).
	editor inputEditor
	// menu is the inline fuzzy command menu, drawn above the input while the
	// line is a command name (§4).
	menu slashMenu
	// picker is the open modal command picker, nil when none is open (§4).
	picker *picker
	// termDark is the terminal's reported background, used while the operator
	// has no /theme preference (§9.6).
	termDark bool

	prompt *Prompt
	reply  func(string)
	// pasting is the authorization card's paste mode: keystrokes and pastes
	// build pasteBuf until Enter submits it as the redirect URL.
	pasting  bool
	pasteBuf string

	// print writes committed transcript lines above the live region. It is the
	// terminal seam: production installs tea.Println, tests capture the lines.
	print func(lines ...string) tea.Cmd
	// spinning reports whether a spinner tick is scheduled.
	spinning bool

	width  int
	height int
	quit   bool
}

// New builds the UI model. The dark theme is the default until the terminal
// answers the background-color query in Init (§9.6).
func New(cfg Config) *Model {
	m := &Model{
		cfg:    cfg,
		width:  defaultWidth,
		height: defaultHeight,
		// The dark theme is the default until the terminal answers the
		// background-color query or a /theme preference overrides it.
		termDark: true,
		dark:     true,
		styles:   themeFor(true),
		print:    func(lines ...string) tea.Cmd { return tea.Println(strings.Join(lines, "\n")) },
	}
	m.editor = newInputEditor(m.styles)
	m.editor.setWidth(m.width)
	m.stream = transcript.New(m.transcriptStyle())
	m.stream.Width = m.width
	m.syncTheme()
	return m
}

// Init implements tea.Model. It asks the terminal for its background color so
// the theme can auto-select (§9.6).
func (m *Model) Init() tea.Cmd {
	return func() tea.Msg { return tea.RequestBackgroundColor() }
}

// Update implements tea.Model.
func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.editor.setWidth(m.width)
		m.stream.Width = m.width
		if m.picker != nil {
			m.picker.setSize(m.width, m.pickerHeight(m.picker.rows()))
		}
		return m, m.flush()
	case tea.BackgroundColorMsg:
		m.termDark = msg.IsDark()
		m.syncTheme()
	case tea.KeyPressMsg:
		return m.key(msg)
	case tea.PasteMsg:
		// The authorization card's paste mode accepts the pasted redirect.
		if m.prompt != nil && m.prompt.Kind == PromptAuthorize && m.pasting {
			m.pasteBuf += strings.TrimSpace(msg.Content)
			return m, nil
		}
		// A live card owns the keyboard, so it swallows a paste too; a modal
		// picker does the same.
		if m.prompt != nil || m.picker != nil {
			return m, nil
		}
		// A bracketed paste edits the line like typing does; the textarea's
		// sanitizer collapses any newlines to spaces.
		m.editor.endRecall()
		cmd := m.editor.update(msg)
		m.refreshMenu()
		return m, cmd
	case EventMsg:
		m.stream.Apply(msg.Event)
		return m, tea.Batch(m.flush(), m.spin())
	case PromptMsg:
		if msg.Dismiss {
			if m.prompt != nil && (msg.Prompt.Kind == "" || m.prompt.Kind == msg.Prompt.Kind) {
				m.prompt, m.reply = nil, nil
				m.pasting, m.pasteBuf = false, ""
			}
			return m, nil
		}
		m.prompt = &msg.Prompt
		m.reply = msg.Reply
		m.pasting, m.pasteBuf = false, ""
	case spinnerMsg:
		for _, b := range m.stream.Blocks() {
			if b.Running {
				b.Frame++
			}
		}
		if m.hasRunningSubagent() {
			m.spinning = true
			return m, spinnerTick()
		}
		m.spinning = false
	}
	// Anything the picker's list waits on — the filter's match results, the
	// textinput blink — resolves inside the picker, not the editor.
	if m.picker != nil {
		return m, m.picker.update(msg)
	}
	return m, nil
}

// spin schedules the spinner tick when a run is active and none is pending.
func (m *Model) spin() tea.Cmd {
	if m.spinning || !m.hasRunningSubagent() {
		return nil
	}
	m.spinning = true
	return spinnerTick()
}

// hasRunningSubagent reports whether any block is still running.
func (m *Model) hasRunningSubagent() bool {
	for _, b := range m.stream.Blocks() {
		if b.Running {
			return true
		}
	}
	return false
}

// key handles one key press.
func (m *Model) key(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := msg.Key()
	// Quitting always works, even while a card is open: a live prompt must
	// never trap the operator.
	if key.Mod == tea.ModCtrl && (key.Code == 'c' || key.Code == 'd') {
		return m, m.quitCmd()
	}
	// A live card otherwise owns the keyboard: it is keyboard-first and
	// modal (§9.3). The authorization card has its own keys (§7).
	if m.prompt != nil {
		if m.prompt.Kind == PromptAuthorize {
			m.authKey(key)
			return m, nil
		}
		m.answerPrompt(key)
		return m, nil
	}
	// So does a modal picker (§4).
	if m.picker != nil {
		return m, m.pickerKey(msg)
	}
	// The inline command menu takes the keys that would otherwise move through
	// history or complete: while it is open they browse the commands (§4).
	if m.menu.active() {
		switch key.Code {
		case tea.KeyUp:
			m.menu.move(-1)
			return m, nil
		case tea.KeyDown:
			m.menu.move(1)
			return m, nil
		case tea.KeyTab:
			if info, ok := m.menu.current(); ok {
				m.editor.show("/" + info.Name)
				m.refreshMenu()
			}
			return m, nil
		case tea.KeyEnter: // KeyReturn is the same rune as KeyEnter
			if info, ok := m.menu.current(); ok {
				m.editor.show("/" + info.Name)
				return m, m.submit()
			}
		case tea.KeyEscape:
			// Escape closes the menu first; the line it was completing stays.
			m.menu.close()
			return m, nil
		}
	}
	switch key.Code {
	case tea.KeyTab:
		m.toggleLatestSubagent()
	case tea.KeyEnter: // KeyReturn is the same rune as KeyEnter
		return m, m.submit()
	case tea.KeyEscape:
		// Escape never quits (ctrl-c/ctrl-d keep that meaning). While a turn
		// is in flight it aborts it — the turn stays resumable and the loop
		// reports the abort as its error event; idle it clears the line.
		if m.busy() {
			if m.cfg.Interrupt != nil {
				m.cfg.Interrupt()
			}
			return m, nil
		}
		m.editor.reset()
	case tea.KeyUp:
		m.editor.historyPrev()
		m.refreshMenu()
	case tea.KeyDown:
		m.editor.historyNext()
		m.refreshMenu()
	default:
		// Everything else is editing: cursor movement, word navigation,
		// selection, deletion, and insertion all belong to the textarea.
		if typed(msg) {
			m.editor.endRecall()
		}
		cmd := m.editor.update(msg)
		m.refreshMenu()
		return m, cmd
	}
	return m, nil
}

// busy reports whether the loop is working a turn, read from the same status
// the bar renders so the input surface and the status bar never disagree.
func (m *Model) busy() bool {
	return m.cfg.Status != nil && m.cfg.Status().Busy
}

// submit handles the current input line. It returns a command when the line
// asks the program to leave (/quit, /exit), so the caller can hand tea.Quit
// back to the runtime exactly as ctrl-c does; otherwise it returns nil.
func (m *Model) submit() tea.Cmd {
	text := strings.TrimSpace(m.editor.value())
	m.editor.reset()
	m.menu.close()
	if text == "" {
		return nil
	}
	m.editor.remember(text)
	if !strings.HasPrefix(text, "/") {
		if m.cfg.Submit != nil {
			m.cfg.Submit(text)
		}
		return nil
	}

	name, arg, _ := strings.Cut(strings.TrimPrefix(text, "/"), " ")
	switch name {
	case "quit", "exit":
		return tea.Batch(m.quitCmd(), m.flush())
	case "clear":
		// /clear forgets the model context and any live content, but never the
		// scrollback: committed lines are immutable (ADR-0001). The app drops
		// the conversation; the live region drops what it held (§9.4).
		m.stream.Reset()
		if m.cfg.Clear != nil {
			m.cfg.Clear()
		}
		m.append("conversation context cleared")
		return m.flush()
	}
	// A command that declares options and was run bare opens its modal picker
	// instead of printing a list to type from (§4).
	if info, ok := m.commandInfo(name); ok && strings.TrimSpace(arg) == "" && info.Options != nil {
		if options := info.Options(); len(options) > 0 {
			m.openPicker(info.Name, options)
			return nil
		}
	}
	if m.cfg.Command == nil {
		m.append("no commands are available")
		return m.flush()
	}
	out, err := m.cfg.Command(name, arg)
	// A command may have changed the theme in force (/theme), so the live
	// region retints before the next frame.
	m.syncTheme()
	if err != nil {
		m.append("! " + err.Error())
		return m.flush()
	}
	if out != "" {
		m.append(out)
	}
	return m.flush()
}

// quitCmd is the command form of tea.Quit.
func (m *Model) quitCmd() tea.Cmd {
	m.quit = true
	if m.cfg.Quit != nil {
		m.cfg.Quit()
	}
	return func() tea.Msg { return tea.Quit() }
}

// authKey handles one key press on the authorization card: o opens the URL in
// a browser and leaves the card up, p enters paste mode for a redirect URL,
// and Escape cancels (§7).
func (m *Model) authKey(key tea.Key) {
	p := m.prompt
	if m.pasting {
		switch key.Code {
		case tea.KeyEnter:
			text := strings.TrimSpace(m.pasteBuf)
			reply := m.reply
			m.prompt, m.reply = nil, nil
			m.pasting, m.pasteBuf = false, ""
			if reply != nil {
				reply(ChoicePastePrefix + text)
			}
		case tea.KeyEscape:
			m.pasting, m.pasteBuf = false, ""
		case tea.KeyBackspace:
			if len(m.pasteBuf) > 0 {
				m.pasteBuf = m.pasteBuf[:len(m.pasteBuf)-1]
			}
		default:
			if key.Text != "" {
				m.pasteBuf += key.Text
			} else if key.Code >= 32 {
				m.pasteBuf += string(key.Code)
			}
		}
		return
	}
	switch key.Code {
	case 'p':
		m.pasting, m.pasteBuf = true, ""
	case 'o':
		if m.cfg.OpenBrowser != nil && p.Auth != nil {
			_ = m.cfg.OpenBrowser(p.Auth.URL)
		}
	case tea.KeyEscape:
		reply := m.reply
		m.prompt, m.reply = nil, nil
		if reply != nil {
			reply(ChoiceCancel)
		}
	}
}

// answerPrompt resolves the live card from a key press and replies to the
// loop exactly once.
func (m *Model) answerPrompt(key tea.Key) {
	choice := promptChoice(m.prompt.Kind, key)
	if choice == "" {
		return
	}
	reply := m.reply
	m.prompt = nil
	m.reply = nil
	if reply != nil {
		reply(choice)
	}
}

// promptChoice maps a key press onto a choice for the card kind. An empty
// result means the key did not resolve the card.
func promptChoice(kind PromptKind, key tea.Key) string {
	yes := key.Code == 'y'
	no := key.Code == 'n'
	enter := key.Code == tea.KeyEnter || key.Code == tea.KeyReturn
	escape := key.Code == tea.KeyEscape

	if kind == PromptPlan {
		switch {
		case yes || enter || key.Code == 'a':
			return ChoiceApprove
		case no || escape:
			return ChoiceDeny
		default:
			return ""
		}
	}
	if kind == PromptConfirm {
		switch {
		case yes:
			return ChoiceYes
		case no || enter || escape:
			return ChoiceNo
		default:
			return ""
		}
	}
	if kind == PromptDiff {
		switch {
		case key.Text == "A":
			return ChoiceAcceptRest
		case key.Code == 'a' || yes || enter:
			return ChoiceAccept
		case key.Code == 'r' || no || escape:
			return ChoiceReject
		default:
			return ""
		}
	}
	switch {
	case yes || enter:
		return ChoiceAllowOnce
	case key.Code == 'a' || key.Text == "s":
		return ChoiceAllowSession
	case no || escape:
		return ChoiceDeny
	default:
		return ""
	}
}

// promptBlock renders the live card, or nothing when no prompt is open.
func (m *Model) promptBlock() []string {
	if m.prompt == nil {
		return nil
	}
	p := m.prompt
	var lines []string

	if p.Kind == PromptPlan {
		lines = append(lines, m.styles.card.Render(fmt.Sprintf("╭─ plan approval (%d step(s))", len(p.Steps))))
		for _, step := range p.Steps {
			lines = append(lines, "│ · "+step.Tool+" "+transcript.CompactJSON(step.Params))
		}
		lines = append(lines, "│ "+
			m.styles.cardKey.Render("y")+" approve   "+
			m.styles.cardKey.Render("n")+" reject")
		lines = append(lines, m.styles.card.Render("╰─"))
		return lines
	}

	if p.Kind == PromptAuthorize {
		a := p.Auth
		if a == nil {
			a = &AuthCard{}
		}
		lines = append(lines, m.styles.card.Render("╭─ authorize "+a.Server+" (server authorization)"))
		lines = append(lines, "│ endpoint: "+a.Endpoint)
		if a.Issuer != "" {
			lines = append(lines, "│ issuer: "+a.Issuer)
		}
		scopes := strings.Join(a.Scopes, " ")
		if scopes == "" {
			scopes = "none"
		}
		lines = append(lines, "│ scopes: "+scopes)
		waiting := "│ waiting for the callback on " + a.Redirect
		if !a.Deadline.IsZero() {
			remaining := time.Until(a.Deadline)
			if remaining < 0 {
				remaining = 0
			}
			secs := int(remaining.Seconds())
			waiting += fmt.Sprintf("    %d:%02d", secs/60, secs%60)
		}
		lines = append(lines, waiting)
		if m.pasting {
			lines = append(lines, "│ paste redirect URL: "+m.pasteBuf+"_")
		} else {
			lines = append(lines, wrapAuthURLLines(a.URL, m.width)...)
			lines = append(lines, "│ "+
				m.styles.cardKey.Render("o")+" open in browser   "+
				m.styles.cardKey.Render("p")+" paste redirect URL   "+
				m.styles.cardKey.Render("esc")+" cancel")
		}
		lines = append(lines, m.styles.card.Render("╰─"))
		return lines
	}

	if p.Kind == PromptConfirm {
		text := ""
		if p.Confirm != nil {
			text = p.Confirm.Text
		}
		lines = append(lines, m.styles.card.Render("╭─ confirm"))
		lines = append(lines, "│ "+text)
		lines = append(lines, "│ "+
			m.styles.cardKey.Render("y")+" yes   "+
			m.styles.cardKey.Render("n")+" no")
		lines = append(lines, m.styles.card.Render("╰─"))
		return lines
	}

	if p.Kind == PromptUnverified {
		lines = append(lines, m.styles.card.Render("╭─ unverified sandbox image"))
		lines = append(lines, "│ image: "+p.Tool)
		lines = append(lines, "│ digest: "+p.Path)
		lines = append(lines, "│ the signature is not verified; this image runs on your say-so")
		lines = append(lines, "│ "+
			m.styles.cardKey.Render("y")+" run it unverified   "+
			m.styles.cardKey.Render("n")+" refuse")
		lines = append(lines, m.styles.card.Render("╰─"))
		return lines
	}

	if p.Kind == PromptDiff {
		header := "╭─ diff review"
		if p.Subagent != "" {
			header += " · subagent " + p.Subagent
		}
		if p.Diff != nil {
			header += " · " + p.Diff.Summary()
		} else if p.Path != "" {
			header += " · " + p.Path
		}
		lines = append(lines, m.styles.card.Render(header))
		if p.Diff != nil {
			for _, ln := range capDiffLines(p.Diff.Lines, diffViewLines) {
				lines = append(lines, "│ "+renderDiffLine(m.styles, ln))
			}
		}
		lines = append(lines, "│ "+
			m.styles.cardKey.Render("a")+" accept   "+
			m.styles.cardKey.Render("r")+" reject   "+
			m.styles.cardKey.Render("A")+" accept-all-rest-of-turn")
		lines = append(lines, m.styles.card.Render("╰─"))
		return lines
	}

	header := "╭─ permission · "
	if p.Subagent != "" {
		header += "subagent " + p.Subagent + " → "
	}
	header += p.Tool
	if risk := p.riskText(); risk != "" {
		header += " (" + risk + ")"
	}
	lines = append(lines, m.styles.card.Render(header))
	lines = append(lines, "│ params: "+transcript.CompactJSON(p.Params))
	lines = append(lines, "│ "+
		m.styles.cardKey.Render("y")+" allow-once   "+
		m.styles.cardKey.Render("a")+" allow-session   "+
		m.styles.cardKey.Render("n")+" deny")
	lines = append(lines, m.styles.card.Render("╰─"))
	return lines
}

// wrapAuthURLLines renders the authorization card's URL over as many card
// lines as the terminal width needs, so a long URL is fully readable instead
// of being clipped. Continuation lines keep the card's left border.
func wrapAuthURLLines(url string, width int) []string {
	if width <= 0 {
		width = defaultWidth
	}
	const firstPrefix = "│ open: "
	const continuationPrefix = "│ "
	firstWidth := lipgloss.Width(firstPrefix)
	if width <= firstWidth {
		return []string{firstPrefix + url}
	}
	lines := make([]string, 0, 1)
	line := firstPrefix
	lineWidth := firstWidth
	hasText := false
	for _, r := range url {
		runeWidth := lipgloss.Width(string(r))
		if hasText && lineWidth+runeWidth > width {
			lines = append(lines, line)
			line = continuationPrefix
			lineWidth = lipgloss.Width(continuationPrefix)
			hasText = false
		}
		line += string(r)
		lineWidth += runeWidth
		hasText = true
	}
	return append(lines, line)
}

// riskText names the card's risk class and prompt reason (§9.3).
func (p Prompt) riskText() string {
	var parts []string
	if p.Risk != "" {
		parts = append(parts, "risk: "+p.Risk)
	}
	if p.Reason != "" {
		parts = append(parts, "reason: "+p.Reason)
	}
	return strings.Join(parts, " · ")
}

// renderDiffLine renders one diff line with its marker and styling.
func renderDiffLine(th theme, ln diff.Line) string {
	switch ln.Op {
	case diff.OpAdd:
		return th.add.Render("+" + ln.Text)
	case diff.OpRemove:
		return th.del.Render("-" + ln.Text)
	default:
		return " " + ln.Text
	}
}

// capDiffLines keeps at most n diff lines and marks that more followed.
func capDiffLines(lines []diff.Line, n int) []diff.Line {
	if len(lines) <= n {
		return lines
	}
	out := append([]diff.Line(nil), lines[:n]...)
	out = append(out, diff.Line{Op: diff.OpContext, Text: fmt.Sprintf("… (%d more lines)", len(lines)-n)})
	return out
}

// View implements tea.Model. It renders only the fixed live region at the
// bottom of the terminal: still-live subagent blocks, the in-flight streaming
// partial, a live prompt card, the inline command menu, the input line, and the
// status bar. Committed transcript lines are printed once into the terminal's
// own scrollback and are never re-rendered, so the view stays short and
// AltScreen stays off (ADR-0001).
func (m *Model) View() tea.View {
	var b strings.Builder

	// A modal picker replaces the live region's content: it is what the
	// operator is looking at, and it owns the keyboard (§4). The status bar
	// stays visible below it.
	if m.picker != nil {
		for _, line := range m.picker.view(m.styles) {
			b.WriteString(line)
			b.WriteByte('\n')
		}
		b.WriteString(m.statusLine())
		return tea.NewView(b.String())
	}

	// The live region's other content is laid out first, so the subagent
	// blocks can spend only the height that is left.
	reasoning := m.reasoningBlock()
	partial := ""
	if m.stream.Partial() != "" {
		partial = strings.TrimRight(m.stream.Partial(), "\n")
	}
	promptBlock := m.promptBlock()
	menuBlock := m.menuBlock()
	fixed := len(reasoning) + len(promptBlock) + len(menuBlock) + 2
	if partial != "" {
		fixed += strings.Count(partial, "\n") + 1
	}

	// Still-running subagent blocks are the only transcript content that is
	// still mutable (their spinner animates and Tab can expand them), so they
	// live in the live region until their run finishes and prints.
	for _, line := range m.liveSubagentRows(m.height - fixed) {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	for _, line := range reasoning {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	if partial != "" {
		b.WriteString(partial)
		b.WriteByte('\n')
	}
	for _, line := range promptBlock {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	for _, line := range menuBlock {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	b.WriteString(m.inputLine())
	b.WriteByte('\n')
	b.WriteString(m.statusLine())

	return tea.NewView(b.String())
}

// liveSubagentRows renders the still-live subagent blocks in start order,
// clamped to the rows the live region has left (docs/specialist-subagents.md
// §5.3). Blocks fill the budget in start order; past it one line names how many
// runs did not fit and their roles. A finished run prints to scrollback and
// frees its block's rows for the next run in start order.
func (m *Model) liveSubagentRows(budget int) []string {
	blocks := m.stream.Blocks()
	if len(blocks) == 0 {
		return nil
	}
	rows := make([][]string, 0, len(blocks))
	total := 0
	for _, blk := range blocks {
		status := "done"
		if blk.Running {
			status = spinnerFrames[blk.Frame%len(spinnerFrames)] + " running"
		}
		blockRows := blk.Live(m.stream.Style, status)
		rows = append(rows, blockRows)
		total += len(blockRows)
	}
	if total <= budget {
		var out []string
		for _, blockRows := range rows {
			out = append(out, blockRows...)
		}
		return out
	}

	// The clamp line needs a row of its own, so the blocks may spend one less.
	// A region too short for even one line still names what did not fit.
	limit := budget - 1
	if limit < 0 {
		limit = 0
	}
	var out []string
	shown, used := 0, 0
	for ; shown < len(rows); shown++ {
		if used+len(rows[shown]) > limit {
			break
		}
		out = append(out, rows[shown]...)
		used += len(rows[shown])
	}
	roles := make([]string, 0, len(blocks)-shown)
	for _, blk := range blocks[shown:] {
		roles = append(roles, blk.Role)
	}
	return append(out, m.styles.card.Render(moreRunsLine(len(roles), roles)))
}

// moreRunsLine is the live region's clamp line: how many runs did not fit, and
// their roles in start order.
func moreRunsLine(n int, roles []string) string {
	word := "runs"
	if n == 1 {
		word = "run"
	}
	return fmt.Sprintf("… %d more %s (%s)", n, word, strings.Join(roles, ", "))
}

// reasoningBlock renders the streaming reasoning in the live region: dimmed,
// and bounded to its recent tail, because the region is fixed and shallow. The
// whole block prints to the scrollback when the turn commits it (ADR-0001).
func (m *Model) reasoningBlock() []string {
	reasoning := m.stream.Reasoning()
	if strings.TrimSpace(reasoning) == "" {
		return nil
	}
	lines := strings.Split(strings.TrimRight(reasoning, "\n"), "\n")
	if len(lines) > liveReasoningLines {
		head := m.styles.card.Render(fmt.Sprintf("… %d earlier reasoning lines", len(lines)-liveReasoningLines))
		lines = append([]string{head}, lines[len(lines)-liveReasoningLines:]...)
	}
	out := make([]string, 0, len(lines))
	for _, ln := range lines {
		out = append(out, m.styles.reasoning.Render(ln))
	}
	return out
}

// transcriptStyle is the writer's styling seam for the theme in force.
func (m *Model) transcriptStyle() transcript.Style {
	return transcriptStyle{th: m.styles, md: &m.markdown}
}

// syncTheme applies the theme the operator asked for: a /theme choice when one
// is set, otherwise the terminal's own background (§9.6). Committed lines keep
// the theme they were printed with, so a switch retints the live region and
// everything after it (ADR-0001).
func (m *Model) syncTheme() {
	dark := m.termDark
	switch m.themePreference() {
	case "dark":
		dark = true
	case "light":
		dark = false
	}
	if m.dark == dark && m.styles.name != "" {
		return
	}
	m.dark = dark
	m.styles = themeFor(dark)
	m.editor.setTheme(m.styles)
	m.stream.Style = m.transcriptStyle()
}

// themePreference is the operator's /theme choice, empty for auto.
func (m *Model) themePreference() string {
	if m.cfg.Theme == nil {
		return ""
	}
	return m.cfg.Theme()
}

// inputLine is the prompt line, rendered by the editor (which owns the block
// cursor and the prompt glyph).
func (m *Model) inputLine() string {
	return m.editor.view()
}

// statusLine is the one-line status bar (§9.1).
func (m *Model) statusLine() string {
	status := Status{}
	if m.cfg.Status != nil {
		status = m.cfg.Status()
	}
	parts := []string{status.Mode}
	if status.Packs != "" {
		parts = append(parts, status.Packs)
	}
	if status.Model != "" {
		parts = append(parts, status.Model)
	}
	if status.Provider != "" {
		parts = append(parts, m.styles.fail.Render("⚠ provider "+status.Provider))
	}
	if status.Isolation != "" {
		parts = append(parts, status.Isolation)
	}
	if status.Browser != "" {
		parts = append(parts, status.Browser)
	}
	if status.Targets != "" {
		parts = append(parts, status.Targets)
	}
	if status.Autonomy != "" {
		parts = append(parts, status.Autonomy)
	}
	if status.Pending != "" {
		parts = append(parts, status.Pending)
	}
	if status.MCP != "" {
		parts = append(parts, status.MCP)
	}
	if status.Compaction != "" {
		parts = append(parts, status.Compaction)
	}
	if status.Cost != "" {
		parts = append(parts, status.Cost)
	}
	if status.Runs != "" {
		parts = append(parts, status.Runs)
	}
	if status.Session != "" {
		parts = append(parts, status.Session)
	}
	if status.Busy {
		parts = append(parts, "working…")
	}
	text := strings.Join(parts, " · ")
	if pad := m.width - lipgloss.Width(text); pad > 0 {
		text += strings.Repeat(" ", pad)
	}
	return m.styles.status.Render(text)
}

// toggleLatestSubagent expands or collapses the most recent still-live block.
func (m *Model) toggleLatestSubagent() {
	blocks := m.stream.Blocks()
	if len(blocks) == 0 {
		return
	}
	blocks[len(blocks)-1].Toggle()
}

// append queues a rendered line (or several) to be printed into the terminal's
// scrollback. Committed lines are immutable once printed (ADR-0001).
func (m *Model) append(text string) { m.stream.Append(text) }

// flush returns the command that prints the pending transcript lines above the
// live region, or nil when nothing is pending.
//
// The lines are printed in chunks no taller than the terminal. Bubble Tea
// prints committed lines with one cursor-relative insert-above operation whose
// length is bounded by the screen height; a taller payload cannot be inserted
// and leaves its overflow as blank lines in the scrollback. Splitting the
// payload keeps each insertion within that bound, and tea.Sequence preserves
// the line order across the chunks.
func (m *Model) flush() tea.Cmd {
	lines := m.stream.Commit()
	if len(lines) == 0 {
		return nil
	}
	chunks := chunkLines(lines, m.width, m.height)
	cmds := make([]tea.Cmd, 0, len(chunks))
	for _, chunk := range chunks {
		cmds = append(cmds, m.print(chunk...))
	}
	return tea.Sequence(cmds...)
}

// chunkLines groups lines so no group renders taller than the terminal. A line
// is measured at the terminal width, so a wrapped line counts for its full
// rendered height. A single line taller than the terminal is emitted alone: it
// cannot be split further without altering the transcript.
func chunkLines(lines []string, width, height int) [][]string {
	if width < 1 {
		width = defaultWidth
	}
	if height < 1 {
		height = defaultHeight
	}
	limit := height - 1
	if limit < 1 {
		limit = 1
	}
	var chunks [][]string
	start := 0
	rows := 0
	for i, line := range lines {
		lineRows := renderedRows(line, width)
		if rows > 0 && rows+lineRows > limit {
			chunks = append(chunks, lines[start:i])
			start = i
			rows = 0
		}
		rows += lineRows
	}
	if start < len(lines) {
		chunks = append(chunks, lines[start:])
	}
	return chunks
}

// renderedRows is the number of terminal rows a line occupies at the given
// width, accounting for wrapping.
func renderedRows(line string, width int) int {
	w := lipgloss.Width(line)
	if w <= width {
		return 1
	}
	return (w + width - 1) / width
}

// renderReasoning renders a reasoning block for the transcript: every line
// dimmed, so a committed answer stays visually distinct from the thinking that
// preceded it. The terminal wraps a long line itself, as it does for tool
// output.
func renderReasoning(th theme, text string) string {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	for i, ln := range lines {
		lines[i] = th.reasoning.Render(strings.TrimRight(ln, " "))
	}
	return strings.Join(lines, "\n")
}

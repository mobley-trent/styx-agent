package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mobley-trent/styx-agent/internal/audit"
	"github.com/mobley-trent/styx-agent/internal/config"
	"github.com/mobley-trent/styx-agent/internal/engagementstate"
	"github.com/mobley-trent/styx-agent/internal/findingsexport"
	"github.com/mobley-trent/styx-agent/internal/model"
	"github.com/mobley-trent/styx-agent/internal/sessions"
	"github.com/mobley-trent/styx-agent/internal/transcript"
)

// viewWidth is the wrap width the viewer renders assistant answers at, the
// same width the shared renderer's golden transcript uses.
const viewWidth = 80

// ViewOptions configures `styx view` (docs/reports-and-viewer.md §6).
type ViewOptions struct {
	// ProjectDir is the project root an id is resolved in. Empty uses the
	// working directory.
	ProjectDir string
	// Argument is a session id or a .jsonl path.
	Argument string
	// Width is the wrap width; zero uses viewWidth.
	Width int
}

// View renders one session offline as plain text: a header, the transcript
// through the shared renderer, the engagement's findings at view time, and the
// session's own totals. It starts no server, pager, or interactive surface, and
// it emits no ANSI (§6.1).
func View(opts ViewOptions) (string, error) {
	projectDir := strings.TrimSpace(opts.ProjectDir)
	if projectDir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		projectDir = wd
	}
	arg := strings.TrimSpace(opts.Argument)
	if arg == "" {
		return "", errors.New("a session id or a .jsonl path is required")
	}

	path, id, project, err := resolveViewSession(projectDir, arg)
	if err != nil {
		return "", err
	}
	records, err := readViewSession(path)
	if err != nil {
		return "", err
	}

	var events []sessions.Event
	for _, rec := range records {
		if rec.err == nil {
			events = append(events, rec.event)
		}
	}

	width := opts.Width
	if width <= 0 {
		width = viewWidth
	}
	style := transcript.NewPlain()
	writer := transcript.New(style)
	writer.Width = width

	var lines []string
	lines = append(lines, viewHeader(id, project, events))
	for _, rec := range records {
		if rec.err != nil {
			// An unreadable line is reported and reading continues: a reader is
			// not an enforcement point (§6.3).
			lines = append(lines, writer.Commit()...)
			lines = append(lines, fmt.Sprintf("! unreadable record at line %d: %v", rec.line, rec.err))
			continue
		}
		// An unknown kind renders nothing: the shared writer handles the kinds
		// this build knows and has no default branch, so the same-major
		// compatibility contract keeps an old viewer usable on a newer log.
		writer.Apply(rec.event)
		lines = append(lines, writer.Commit()...)
	}
	writer.CommitPartial()
	lines = append(lines, writer.Commit()...)
	// A session that ended while a subagent run was open leaves its block in
	// the writer's live region. The viewer has no live region to redraw, so it
	// prints the block rather than dropping the run's persisted events (§6.2).
	for _, block := range writer.Blocks() {
		lines = append(lines, block.Committed(style)...)
	}

	if block := viewFindings(projectDir, events); len(block) > 0 {
		lines = append(lines, "")
		lines = append(lines, block...)
	}
	lines = append(lines, "")
	lines = append(lines, viewFooter(projectDir, events)...)

	return strings.Join(lines, "\n") + "\n", nil
}

// resolveViewSession turns the argument into a session file: a .jsonl path or
// anything carrying a path separator is opened as a file, and anything else is
// a session id resolved through the store for the project (§6.1). An unknown id
// names the ids that do exist.
func resolveViewSession(projectDir, arg string) (path, id, project string, err error) {
	if strings.HasSuffix(arg, ".jsonl") || strings.ContainsAny(arg, `/\`) {
		path = arg
		id = strings.TrimSuffix(filepath.Base(path), ".jsonl")
		project = filepath.Base(filepath.Dir(path))
		if _, statErr := os.Stat(path); statErr != nil {
			return "", "", "", fmt.Errorf("read session %s: %w", path, statErr)
		}
		return path, id, project, nil
	}

	store := sessions.NewStore("")
	list, listErr := store.List(projectDir)
	if listErr != nil {
		return "", "", "", listErr
	}
	ids := make([]string, 0, len(list))
	for _, summary := range list {
		if summary.ID == arg {
			return summary.Path, summary.ID, sessions.ProjectKey(projectDir), nil
		}
		ids = append(ids, summary.ID)
	}
	if len(ids) == 0 {
		return "", "", "", fmt.Errorf("no session %q in %s: no sessions recorded", arg, projectDir)
	}
	return "", "", "", fmt.Errorf("no session %q in %s; known sessions: %s", arg, projectDir, strings.Join(ids, ", "))
}

// viewRecord is one line of the session file: a decoded event, or the reason
// the line could not be read.
type viewRecord struct {
	line  int
	event sessions.Event
	err   error
}

// readViewSession reads a session file line by line, keeping a damaged record
// as a record rather than failing the file (§6.3). A missing or empty file is
// an error naming the path.
func readViewSession(path string) ([]viewRecord, error) {
	//nolint:gosec // the path is the argument the operator asked to view.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read session %s: %w", path, err)
	}
	if strings.TrimSpace(string(data)) == "" {
		return nil, fmt.Errorf("session %s is empty", path)
	}

	var records []viewRecord
	for i, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev sessions.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			records = append(records, viewRecord{line: i + 1, err: err})
			continue
		}
		records = append(records, viewRecord{line: i + 1, event: ev})
	}
	return records, nil
}

// viewHeader is the facts the file itself holds: the session id, its project,
// the first event's time, and how many events it carries (§6.2).
func viewHeader(id, project string, events []sessions.Event) string {
	first := "unknown"
	if len(events) > 0 && !events[0].Time.IsZero() {
		first = events[0].Time.UTC().Format(time.RFC3339)
	}
	return fmt.Sprintf("session %s · project %s · first event %s · %d %s",
		id, project, first, len(events), plural(len(events), "event", "events"))
}

// viewFindings renders the engagement's state at view time, headed so a reader
// never attributes today's findings to the session (§6.2). A session with no
// engagement carries no findings block; an engagement with no store says so
// instead of inventing a revision.
func viewFindings(projectDir string, events []sessions.Event) []string {
	name := viewEngagement(events)
	if name == "" {
		return nil
	}
	snap, _, err := engagementstate.ReadSnapshot(projectDir, name)
	if err != nil {
		if errors.Is(err, engagementstate.ErrNoStore) {
			return []string{fmt.Sprintf("## Findings — no engagement state store for %s at view time", name)}
		}
		return []string{"## Findings — engagement state unavailable: " + err.Error()}
	}

	lines := []string{fmt.Sprintf("## Findings — engagement state at view time, revision %d", snap.Revision)}
	resolved := findingsexport.ReportableResolved(snap)
	if len(resolved) == 0 {
		return append(lines, "  (no reportable findings)")
	}
	for _, r := range resolved {
		f := r.Finding
		line := fmt.Sprintf("  · [%s] %s · %s · %s", f.Severity, f.Title, f.Status, f.Verification)
		if len(r.Affected) > 0 {
			line += " · " + strings.Join(r.Affected, ", ")
		}
		lines = append(lines, line)
	}
	return lines
}

// viewEngagement is the engagement the session activated, taken from its own
// engagement events. A session may activate more than one; the last one named
// is the one the store is read for.
func viewEngagement(events []sessions.Event) string {
	name := ""
	for _, ev := range events {
		if ev.Kind == sessions.KindEngagement && ev.Engagement != "" {
			name = ev.Engagement
		}
	}
	return name
}

// viewFooter is the session's own totals: token and cost totals folded from its
// usage events, and how many calls it refused (§6.2). Cost is priced with the
// model each usage event names, at that event's time.
func viewFooter(projectDir string, events []sessions.Event) []string {
	var prompt, completion, hit, miss int
	denied := 0
	usageSeen := false
	unpriced := false
	cost := 0.0
	cfg, _ := config.Load(config.DefaultGlobalPath(), config.ProjectPath(projectDir))

	for _, ev := range events {
		switch ev.Kind {
		case sessions.KindUsage:
			usageSeen = true
			prompt += ev.PromptTokens
			completion += ev.CompletionTokens
			hit += ev.CacheHitTokens
			miss += ev.CacheMissTokens
			var m config.Model
			ok := false
			if cfg != nil {
				m, ok = cfg.ModelByID(ev.Model)
			}
			if !ok {
				// A turn the config cannot price has no cost to claim; saying
				// "$0.00" would be a fact the file does not hold.
				unpriced = true
				continue
			}
			cost += m.Info().Pricing.Cost(model.Usage{
				PromptTokens:     ev.PromptTokens,
				CompletionTokens: ev.CompletionTokens,
				CacheHitTokens:   ev.CacheHitTokens,
				CacheMissTokens:  ev.CacheMissTokens,
			}, ev.Time)
		case sessions.KindToolCall:
			switch audit.Verdict(ev.Verdict) {
			case audit.VerdictDeny, audit.VerdictHardDeny:
				denied++
			}
		}
	}

	lines := make([]string, 0, 2)
	if usageSeen {
		line := fmt.Sprintf("usage %d tokens (%d prompt, %d completion; cache %d hit / %d miss)",
			prompt+completion, prompt, completion, hit, miss)
		if unpriced {
			line += " · cost unavailable (no price for the model)"
		} else {
			line += fmt.Sprintf(" · cost $%.4f", cost)
		}
		lines = append(lines, line)
	} else {
		lines = append(lines, "usage no model usage recorded")
	}
	lines = append(lines, fmt.Sprintf("denied %d %s", denied, plural(denied, "call", "calls")))
	return lines
}

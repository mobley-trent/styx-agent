// Command styx is the styx-agent harness binary.
//
// v1 is a terminal agent harness for coding plus security work: the harness
// mediates everything an untrusted model may do. This file is only the CLI
// entry point — startup wiring lives in internal/app, and each internal
// package documents its boundary rule in its doc comment.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/mobley-trent/styx-agent/internal/app"
	"github.com/mobley-trent/styx-agent/internal/findingsexport"
	"github.com/mobley-trent/styx-agent/internal/sandbox"
	"github.com/mobley-trent/styx-agent/internal/update"
)

const usage = `Usage: styx [flags]
       styx update
       styx view <session-id | path.jsonl> [--runs | --run <run-id>]
       styx mcp auth [<server> | --revoke <server> | --revoke --all]

styx-agent: a terminal agent harness for coding plus red-team, reverse-
engineering, and blue-team work, with harness-enforced dual-mode safety.

Flags:
  -n, --non-interactive <task>
                        Run exactly one task in one turn with no terminal:
                        the answer goes to stdout, the transcript to stderr.
                        Prompts cannot be asked, so they are denied
                        (docs/headless-ci.md)
  --out <dir>           Write the findings export (vulnerabilities.json,
                        vulnerabilities.csv, findings.sarif) into <dir> after
                        a non-interactive run; needs -n
                        (docs/findings-export.md)
  --fail-on <severity>  Fail a non-interactive run when a gated finding is at
                        or above <severity>: critical, high, medium, low, or
                        info; needs -n (docs/headless-ci.md)
  --max-budget <usd>    Cap the run's model spend at <usd>: a positive amount
                        with at most four decimals (2.50, 0.0025). Once the
                        cap is spent the run refuses its next model turn and
                        exits 1; needs -n (docs/budget-cap.md)
  --scope-mode diff     Narrow a non-interactive run to the targets the change
                        declares, intersected with the engagement's pool: it
                        can only remove targets, never add one; needs -n,
                        --engagement, and --diff-base
                        (docs/headless-ci.md §11.2, docs/api-spec-targets.md
                        §5)
  --diff-base <ref>     The ref --scope-mode diff resolves to its merge-base
                        with HEAD (the PR-shaped diff); needs -n and
                        --scope-mode diff
  --allow-unverified-image
                        Run a digest-pinned image that is not the signed
                        sandbox image, without verifying it: asks once at
                        startup and records the waiver in the audit trail
                        (docs/sandbox-image.md)
  --engagement <file>   Activate engagement mode through the engagement gate
                        (strict validation; without it, safe mode is default)
  --project <dir>       Project root to run in (default: the working directory)
  --version             Print the styx version
  --help, -h            Show this help

Commands:
  report                Generate the engagement report: one Markdown document
                        over engagement state and the engagement file
                        (docs/reports-and-viewer.md); writes
                        .styx/report/<engagement>.md
                        Usage: styx report [--engagement <path>] [--out <path>]
  view                  Print one session offline as plain text on stdout:
                        transcript, findings, and the session's totals
                        (docs/reports-and-viewer.md §6); --runs prints the
                        child-run index, --run <id> prints one child run
                        (docs/child-runs.md §4–§5)
                        Usage: styx view <session-id | path.jsonl> [--runs | --run <run-id>]
  update                Print the latest release and the upgrade command for
                        the detected install source (no self-updater)
  mcp auth [<server>]   List configured MCP servers and their authorization
                        state (read-only)
  mcp auth <server>     Authorize a remote OAuth MCP server through its
                        authorization card
  mcp auth --revoke <server>
                        Revoke one server's stored authorization
  mcp auth --revoke --all
                        Revoke every stored MCP authorization for the user
                        (docs/mcp-remote-and-oauth.md §13)

Exit codes:
  0  clean — the run finished and no gate failed it
  1  broken — a turn error, the turn cap, or a signal
  2  usage error
  3  gate failed — a gated finding is at or above --fail-on
  4  run not clean — a prompt was denied with no operator

Environment:
  DEEPSEEK_API_KEY      DeepSeek credential (required for prompts; env-only, never persisted)
  STYX_BASE_URL         Override the OpenAI-compatible model base URL

Configuration:
  ~/.config/styx/config.yaml   Global configuration
  .styx/config.yaml            Project overlay (project wins)
  STYX.md                      Project memory, loaded into the system prompt
`

// runApp is the launch seam. Tests replace it to assert the options a CLI
// invocation produces without starting a terminal program.
var runApp = app.Run

// runMCPCommand is the `styx mcp` seam. Tests replace it to assert the parsed
// options without touching the operator's filesystem or config.
var runMCPCommand = app.MCP

func main() {
	stdout, stderr, code := run(os.Args, moduleVersion())
	writeOut(os.Stdout, stdout)
	writeOut(os.Stderr, stderr)
	os.Exit(code)
}

func writeOut(w io.Writer, s string) {
	if s != "" {
		// Best effort: a failed stdout/stderr write has no meaningful
		// recovery in main; the exit code still carries the verdict.
		_, _ = fmt.Fprint(w, s)
	}
}

// run is the testable seam for main: argv in, stdout/stderr text and exit
// code out. It parses flags and either prints something terminal (help,
// version, an error) or launches the harness.
func run(argv []string, version string) (stdout, stderr string, exitCode int) {
	if len(argv) > 1 && argv[1] == "report" {
		return runReport(context.Background(), argv[2:])
	}
	if len(argv) > 1 && argv[1] == "view" {
		return runView(argv[2:])
	}
	if len(argv) > 1 && argv[1] == "mcp" {
		return runMCP(context.Background(), argv[2:])
	}
	opts, err := parseArgs(argv[1:])
	if err != nil {
		return "", fmt.Sprintf("styx: %v\n\n%s\n", err, usage), 2
	}
	switch {
	case opts.help:
		return usage, "", 0
	case opts.version:
		// The pinned sandbox digest rides the version line so "what will this
		// binary run" is answerable without opening the source
		// (docs/sandbox-image.md §4.4).
		return fmt.Sprintf("styx %s\nsandbox image %s\n", version, sandbox.ImageRef), "", 0
	case opts.update:
		return runUpdate(context.Background(), version)
	}

	if err := runApp(context.Background(), app.Options{
		Engagement:           opts.engagement,
		ProjectDir:           opts.project,
		Version:              version,
		SourceBuild:          isSourceBuild(),
		NonInteractive:       opts.nonInteractive,
		Task:                 opts.task,
		OutDir:               opts.out,
		FailOn:               opts.failOn,
		MaxBudget:            opts.maxBudgetUSD,
		ScopeMode:            opts.scopeMode,
		DiffBase:             opts.diffBase,
		AllowUnverifiedImage: opts.allowUnverifiedImage,
		Stdin:                os.Stdin,
		Stdout:               os.Stdout,
		Stderr:               os.Stderr,
	}); err != nil {
		// A finished run's verdict is not a broken run (§8.1): the runner has
		// already printed the line that explains it, so only the code changes.
		if code, ok := app.VerdictCode(err); ok {
			return "", "", code
		}
		// A run the harness refused to configure — an image it will not trust,
		// a flag that needs a digest — is a usage error, not a broken run.
		if app.IsUsageError(err) {
			return "", fmt.Sprintf("styx: %v\n\n%s\n", err, usage), 2
		}
		return "", fmt.Sprintf("styx: %v\n", err), 1
	}
	return "", "", 0
}

// reportArgs is the parsed `styx report` command line (§5.1).
type reportArgs struct {
	engagement string
	out        string
	help       bool
}

// runReport implements `styx report` (§5): one document over an engagement,
// exit 0 written, 1 any failure, 2 usage, and nothing on stdout.
func runReport(ctx context.Context, args []string) (stdout, stderr string, exitCode int) {
	rep, err := parseReportArgs(args)
	if err != nil {
		return "", fmt.Sprintf("styx: %v\n\n%s\n", err, usage), 2
	}
	if rep.help {
		return usage, "", 0
	}
	receipt, err := app.Report(ctx, app.ReportOptions{
		Engagement: rep.engagement,
		Out:        rep.out,
	})
	if err != nil {
		return "", fmt.Sprintf("styx: %v\n", err), 1
	}
	return "", receipt + "\n", 0
}

// parseReportArgs parses the report command's flags. Anything else is a usage
// error: a stray argument must never be read as an engagement.
func parseReportArgs(args []string) (reportArgs, error) {
	var rep reportArgs
	for i := 0; i < len(args); i++ {
		arg := args[i]
		name, inline, hasInline := strings.Cut(arg, "=")
		var target *string
		switch name {
		case "--help", "-h":
			rep.help = true
			continue
		case "--engagement":
			target = &rep.engagement
		case "--out":
			target = &rep.out
		default:
			return rep, fmt.Errorf("unknown flag or command %q", arg)
		}
		if hasInline {
			*target = inline
			continue
		}
		if i+1 >= len(args) {
			return rep, fmt.Errorf("flag %s needs a value", name)
		}
		i++
		*target = args[i]
	}
	rep.engagement = strings.TrimSpace(rep.engagement)
	rep.out = strings.TrimSpace(rep.out)
	return rep, nil
}

// viewArgs is the parsed `styx view` command line.
type viewArgs struct {
	argument string
	runs     bool
	runID    string
	help     bool
}

// runView implements `styx view` (§6): one session printed offline as plain
// text on stdout, exit 0 printed, 1 any read or resolution failure, 2 usage.
func runView(args []string) (stdout, stderr string, exitCode int) {
	v, err := parseViewArgs(args)
	if err != nil {
		return "", fmt.Sprintf("styx: %v\n\n%s\n", err, usage), 2
	}
	if v.help {
		return usage, "", 0
	}
	out, err := app.View(app.ViewOptions{Argument: v.argument, Runs: v.runs, RunID: v.runID})
	if err != nil {
		return "", fmt.Sprintf("styx: %v\n", err), 1
	}
	return out, "", 0
}

// parseViewArgs parses the view command's one positional argument and its
// child-run selectors. A flag or a second argument is a usage error: a stray
// word must never be read as a session id (docs/child-runs.md §8).
func parseViewArgs(args []string) (viewArgs, error) {
	var v viewArgs
	var positional []string
	runSet := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, inline, hasInline := strings.Cut(a, "=")
		switch name {
		case "--help", "-h":
			v.help = true
		case "--runs":
			if hasInline {
				return v, errors.New("--runs takes no value")
			}
			v.runs = true
		case "--run":
			runSet = true
			if hasInline {
				v.runID = inline
				continue
			}
			if i+1 >= len(args) {
				return v, errors.New("flag --run needs a run id")
			}
			i++
			v.runID = args[i]
		default:
			if strings.HasPrefix(a, "-") {
				return v, fmt.Errorf("unknown flag or command %q", a)
			}
			positional = append(positional, a)
		}
	}
	if v.help {
		return v, nil
	}
	if len(positional) == 0 {
		return v, errors.New("view needs a session id or a .jsonl path")
	}
	if len(positional) > 1 {
		return v, errors.New("view takes exactly one session id or path")
	}
	if v.runs && runSet {
		return v, errors.New("--runs and --run cannot be combined")
	}
	if runSet && strings.TrimSpace(v.runID) == "" {
		return v, errors.New("--run needs a run id")
	}
	v.argument = positional[0]
	return v, nil
}

// mcpArgs is the parsed `styx mcp auth` command line (docs/mcp-remote-and-
// oauth.md §13).
type mcpArgs struct {
	server  string
	revoke  bool
	all     bool
	project string
	help    bool
}

// runMCP implements `styx mcp auth`: authorize a remote OAuth server, revoke
// a stored grant (one or all), or list every configured server read-only.
// Exit 0 on success, 1 on an operation or audit failure, 2 on a usage error.
func runMCP(ctx context.Context, args []string) (stdout, stderr string, exitCode int) {
	m, err := parseMCPArgs(args)
	if err != nil {
		return "", fmt.Sprintf("styx: %v\n\n%s\n", err, usage), 2
	}
	if m.help {
		return usage, "", 0
	}
	out, err := runMCPCommand(ctx, app.MCPOptions{
		ProjectDir: m.project,
		Server:     m.server,
		Revoke:     m.revoke,
		All:        m.all,
		Stdin:      os.Stdin,
		Stdout:     os.Stdout,
	})
	if err != nil {
		code := 1
		if app.IsUsageError(err) {
			code = 2
		}
		return out, fmt.Sprintf("styx: %v\n", err), code
	}
	return out, "", 0
}

// parseMCPArgs parses the mcp command's arguments. Only the grammar in the
// issue is accepted: `auth [<server> | --revoke <server> | --revoke --all]`,
// plus `--project <dir>` and `--help`.
func parseMCPArgs(args []string) (mcpArgs, error) {
	var m mcpArgs
	if len(args) == 0 {
		return m, errors.New("usage: styx mcp auth [<server> | --revoke <server> | --revoke --all]")
	}
	if args[0] == "--help" || args[0] == "-h" {
		m.help = true
		return m, nil
	}
	if args[0] != "auth" {
		return m, fmt.Errorf("unknown mcp command %q; usage: styx mcp auth [<server> | --revoke <server> | --revoke --all]", args[0])
	}
	var positional []string
	for i := 1; i < len(args); i++ {
		arg := args[i]
		name, inline, hasInline := strings.Cut(arg, "=")
		switch name {
		case "--help", "-h":
			m.help = true
		case "--revoke":
			if hasInline {
				return m, errors.New("--revoke takes no value; name the server as a positional argument")
			}
			m.revoke = true
		case "--all":
			if hasInline {
				return m, errors.New("--all takes no value")
			}
			m.all = true
		case "--project":
			if hasInline {
				m.project = inline
				continue
			}
			if i+1 >= len(args) {
				return m, errors.New("flag --project needs a value")
			}
			i++
			m.project = args[i]
		default:
			if strings.HasPrefix(arg, "-") {
				return m, fmt.Errorf("unknown flag or command %q", arg)
			}
			positional = append(positional, arg)
		}
	}
	if m.help {
		return m, nil
	}
	if len(positional) > 1 {
		return m, errors.New("auth takes at most one server name")
	}
	if len(positional) == 1 {
		m.server = positional[0]
	}
	return m, nil
}

// runUpdate implements `styx update` (§12.3): compare the running version with
// the latest release and print the exact upgrade command for the detected
// install source. It never rewrites the binary.
func runUpdate(ctx context.Context, version string) (stdout, stderr string, exitCode int) {
	source := update.Unknown
	if exe, err := executablePath(); err == nil {
		source = update.DetectSource(resolveSymlinks(exe), os.Getenv)
	}

	rel, err := fetchLatest(ctx, version)
	if err != nil {
		// An unreachable endpoint must not hide the useful half of the
		// report: the operator still gets the detected source and command.
		return update.Report(version, update.Release{}, source) + "\n",
			fmt.Sprintf("styx: update check failed: %v\n", err), 1
	}
	return update.Report(version, rel, source) + "\n", "", 0
}

// fetchLatest is the `styx update` network seam. Tests replace it so no test
// touches the network.
var fetchLatest = func(ctx context.Context, current string) (update.Release, error) {
	rel, _, err := update.NewNotifier(current, nil).Check(ctx)
	return rel, err
}

// executablePath locates the running binary; tests replace it.
var executablePath = os.Executable

// resolveSymlinks follows a Homebrew-style bin symlink back to its Cellar
// target, so `styx update` detects the tap even when the binary is launched
// through /opt/homebrew/bin or /usr/local/bin. A path that cannot be resolved
// (the usual case for a plain binary) is returned unchanged.
func resolveSymlinks(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return path
}

// cliOptions is the parsed command line.
type cliOptions struct {
	engagement     string
	project        string
	nonInteractive bool
	// task is the single positional argument of a non-interactive run (§2).
	task string
	// out is the findings export directory (docs/findings-export.md §5),
	// and outSet records that the flag was given: an empty value is a usage
	// error, never an absent flag.
	out    string
	outSet bool
	// failOn is the severity gate's threshold (docs/headless-ci.md §8), and
	// failOnSet records that the flag was given, so an empty value is a usage
	// error rather than no gate.
	failOn    string
	failOnSet bool
	// maxBudget is the budget cap's value as given, and maxBudgetUSD its
	// parsed amount (docs/budget-cap.md §8). maxBudgetSet records that the
	// flag was given, so an empty value is a usage error rather than no cap.
	maxBudget    string
	maxBudgetSet bool
	maxBudgetUSD float64
	// scopeMode is --scope-mode: only "diff" is accepted, and scopeModeSet
	// records that the flag was given, so an empty value is a usage error
	// rather than no scoping (docs/headless-ci.md §11.2).
	scopeMode    string
	scopeModeSet bool
	// diffBase is --diff-base: the ref diff scope resolves to its merge-base
	// with HEAD, and diffBaseSet records that the flag was given.
	diffBase    string
	diffBaseSet bool
	// allowUnverifiedImage waives image signature verification for an
	// operator-pinned digest (docs/sandbox-image.md §7).
	allowUnverifiedImage bool
	// positional collects the bare arguments; whether they are a task or a
	// stray command is decided once -n is known.
	positional []string
	help       bool
	version    bool
	update     bool
}

// parseArgs parses the harness's flags. It accepts both `--flag value` and
// `--flag=value`, and rejects anything else: an unrecognized flag must never
// silently start the harness in a mode the operator did not ask for.
func parseArgs(args []string) (cliOptions, error) {
	var opts cliOptions
	// pendingFlag, when non-nil, is the flag whose value is the next
	// argument: `--flag value` rather than `--flag=value`.
	var pendingFlag *string
	var pendingName string

	for _, arg := range args {
		if pendingFlag != nil {
			*pendingFlag = arg
			pendingFlag = nil
			continue
		}

		name, inline, hasInline := strings.Cut(arg, "=")
		var target *string
		switch name {
		case "--help", "-h":
			opts.help = true
			continue
		case "--version":
			opts.version = true
			continue
		case "update":
			opts.update = true
			continue
		case "-n", "--non-interactive":
			opts.nonInteractive = true
			continue
		case "--allow-unverified-image":
			opts.allowUnverifiedImage = true
			continue
		case "--engagement":
			target = &opts.engagement
		case "--project":
			target = &opts.project
		case "--out":
			target = &opts.out
			opts.outSet = true
		case "--fail-on":
			target = &opts.failOn
			opts.failOnSet = true
		case "--max-budget":
			target = &opts.maxBudget
			opts.maxBudgetSet = true
		case "--scope-mode":
			target = &opts.scopeMode
			opts.scopeModeSet = true
		case "--diff-base":
			target = &opts.diffBase
			opts.diffBaseSet = true
		default:
			// A bare argument is the task of a non-interactive run, and a stray
			// word anywhere else. Which one it is is decided once every flag
			// has been seen, since -n may follow the task. Anything with a
			// leading dash is a flag this build does not know, never a task.
			if strings.HasPrefix(arg, "-") {
				return opts, fmt.Errorf("unknown flag or command %q", arg)
			}
			opts.positional = append(opts.positional, arg)
			continue
		}

		if hasInline {
			*target = inline
			continue
		}
		pendingFlag, pendingName = target, name
	}
	if pendingFlag != nil {
		return opts, fmt.Errorf("flag %s needs a value", pendingName)
	}

	// --out is CI-shaped: given without -n it is a usage error (§2.2), never
	// silently ignored.
	if opts.outSet {
		opts.out = strings.TrimSpace(opts.out)
		if opts.out == "" {
			return opts, errors.New("--out needs a directory")
		}
		if !opts.nonInteractive {
			return opts, errors.New("--out needs a non-interactive run (-n)")
		}
	}

	// --fail-on is CI-shaped too (§2.2, §8.4): its value must be one of the five
	// store severities, and given without -n it is a usage error rather than a
	// silently ignored gate.
	if opts.failOnSet {
		opts.failOn = strings.TrimSpace(opts.failOn)
		if opts.failOn == "" {
			return opts, errors.New("--fail-on needs a severity")
		}
		if _, ok := findingsexport.Threshold(opts.failOn); !ok {
			return opts, fmt.Errorf("--fail-on %q: want critical, high, medium, low, or info", opts.failOn)
		}
		if !opts.nonInteractive {
			return opts, errors.New("--fail-on needs a non-interactive run (-n)")
		}
	}

	// --max-budget is CI-shaped too (§2.2, docs/budget-cap.md §8): a positive
	// plain decimal with at most four fractional digits, and a usage error
	// rather than a silently ignored ceiling without -n.
	if opts.maxBudgetSet {
		amount, err := parseUSD(opts.maxBudget)
		if err != nil {
			return opts, fmt.Errorf("--max-budget %q: %w", opts.maxBudget, err)
		}
		if !opts.nonInteractive {
			return opts, errors.New("--max-budget needs a non-interactive run (-n)")
		}
		opts.maxBudgetUSD = amount
	}

	// --scope-mode and --diff-base are diff scoping's flags
	// (docs/headless-ci.md §11.2): the mode accepts only `diff`, it needs an
	// engagement to narrow and an explicit base, and both flags are CI-shaped,
	// so without -n they are usage errors rather than silently ignored ones.
	if opts.scopeModeSet {
		opts.scopeMode = strings.TrimSpace(opts.scopeMode)
		switch opts.scopeMode {
		case "":
			return opts, errors.New("--scope-mode needs a mode (diff)")
		case app.ScopeModeDiff:
		default:
			return opts, fmt.Errorf("--scope-mode %q: want diff", opts.scopeMode)
		}
	}
	if opts.diffBaseSet {
		opts.diffBase = strings.TrimSpace(opts.diffBase)
		if opts.diffBase == "" {
			return opts, errors.New("--diff-base needs a ref")
		}
		if strings.HasPrefix(opts.diffBase, "-") {
			return opts, fmt.Errorf("--diff-base %q: not a ref", opts.diffBase)
		}
	}
	if opts.scopeModeSet {
		if !opts.nonInteractive {
			return opts, errors.New("--scope-mode needs a non-interactive run (-n)")
		}
		if strings.TrimSpace(opts.engagement) == "" {
			return opts, errors.New("--scope-mode diff needs --engagement: with no engagement file there is no scope to narrow to")
		}
		if !opts.diffBaseSet {
			return opts, errors.New("--scope-mode diff needs --diff-base <ref>")
		}
	} else if opts.diffBaseSet {
		if !opts.nonInteractive {
			return opts, errors.New("--diff-base needs a non-interactive run (-n)")
		}
		return opts, errors.New("--diff-base needs --scope-mode diff")
	}

	if !opts.nonInteractive {
		if len(opts.positional) > 0 {
			return opts, fmt.Errorf("unknown flag or command %q", opts.positional[0])
		}
		return opts, nil
	}

	// With -n, a bare argument is always the task, never a command (§2): a
	// command combined with a flag that cannot honour it is a usage error, like
	// --version -n.
	switch {
	case opts.update:
		return opts, errors.New("-n cannot be combined with the update command")
	case opts.version:
		return opts, errors.New("-n cannot be combined with --version")
	case opts.help:
		return opts, errors.New("-n cannot be combined with --help")
	case len(opts.positional) == 0:
		return opts, errors.New("-n needs one task")
	case len(opts.positional) > 1:
		return opts, fmt.Errorf("-n takes exactly one task; got %d", len(opts.positional))
	}
	opts.task = strings.TrimSpace(opts.positional[0])
	if opts.task == "" {
		return opts, errors.New("-n needs one task")
	}
	return opts, nil
}

// errBadUSD is the budget cap's one usage error: the value is not a positive
// plain decimal with at most four fractional digits.
var errBadUSD = errors.New("want a positive USD amount with at most four decimals (2.50, 0.0025)")

// parseUSD parses the budget cap's value (docs/budget-cap.md §8). It refuses
// an empty value, a zero, a sign, an exponent, and more than four fractional
// digits rather than reinterpreting them: 0 is not "no budget", it is a run
// that may not make a single model call, and 1e3 is an amount nobody wrote the
// way a dollar figure is written.
func parseUSD(s string) (float64, error) {
	s = strings.TrimSpace(s)
	whole, frac, hasFrac := strings.Cut(s, ".")
	if whole == "" || !allDigits(whole) {
		return 0, errBadUSD
	}
	if hasFrac && (frac == "" || len(frac) > 4 || !allDigits(frac)) {
		return 0, errBadUSD
	}
	amount, err := strconv.ParseFloat(s, 64)
	if err != nil || amount <= 0 {
		return 0, errBadUSD
	}
	return amount, nil
}

// allDigits reports whether s is one or more ASCII digits.
func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// versionOverride is stamped at release build time via -ldflags
// (-X main.versionOverride). Empty for regular builds, which fall back to
// VCS-stamped build info, then "dev".
var versionOverride string

// releaseBuild is stamped "1" at release build time. Its absence marks a
// source build (go build / go install), for which the update notifier is
// disabled (§12.1, §12.3).
var releaseBuild string

// isSourceBuild reports whether this binary was built from source rather than
// shipped as a release artifact.
func isSourceBuild() bool { return releaseBuild == "" }

// moduleVersion reports the version for --version output. Release binaries
// are stamped by goreleaser; unstamped builds report "dev".
func moduleVersion() string {
	if versionOverride != "" {
		return versionOverride
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "dev"
	}
	return moduleVersionFrom(info)
}

// moduleVersionFrom extracts the version from build info, mapping the
// placeholder "(devel)" — what `go install` and local builds report — to "dev".
func moduleVersionFrom(info *debug.BuildInfo) string {
	v := info.Main.Version
	if v == "" || v == "(devel)" {
		return "dev"
	}
	return v
}

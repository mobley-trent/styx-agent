package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/mobley-trent/styx-agent/internal/app"
	"github.com/mobley-trent/styx-agent/internal/update"
)

// TestReportCommand pins `styx report`'s usage surface and exit codes.
func TestReportCommand(t *testing.T) {
	t.Run("help exits 0 with usage", func(t *testing.T) {
		stdout, stderr, code := run([]string{"styx", "report", "--help"}, "v0.1.0")
		if code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
		if !strings.Contains(stdout, "Usage: styx") || stderr != "" {
			t.Errorf("stdout=%q stderr=%q", stdout, stderr)
		}
	})

	t.Run("unknown flag exits 2", func(t *testing.T) {
		stdout, stderr, code := run([]string{"styx", "report", "--bogus"}, "v0.1.0")
		if code != 2 {
			t.Fatalf("exit code = %d, want 2", code)
		}
		if stdout != "" || !strings.Contains(stderr, `unknown flag or command "--bogus"`) {
			t.Errorf("stdout=%q stderr=%q", stdout, stderr)
		}
	})

	t.Run("invalid engagement exits 1 and writes nothing", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		invalid := "apiVersion: styx.engagement/v1\nname: broken\ntargets:\n  - 10.0.0.33\n"
		if err := os.WriteFile(filepath.Join(dir, "engagement.yaml"), []byte(invalid), 0o600); err != nil {
			t.Fatalf("write engagement: %v", err)
		}
		out := filepath.Join(dir, "override", "acme.md")
		stdout, stderr, code := run([]string{"styx", "report", "--out", out}, "v0.1.0")
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
		if stdout != "" || !strings.Contains(stderr, "roe") {
			t.Errorf("stdout=%q stderr=%q", stdout, stderr)
		}
		for _, path := range []string{out, filepath.Join(dir, ".styx")} {
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Errorf("%s written on refusal: %v", path, err)
			}
		}
	})

	t.Run("no engagement exits 1", func(t *testing.T) {
		t.Chdir(t.TempDir())
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		stdout, stderr, code := run([]string{"styx", "report"}, "v0.1.0")
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
		if stdout != "" || !strings.Contains(stderr, "no engagement file") {
			t.Errorf("stdout=%q stderr=%q", stdout, stderr)
		}
	})
}

// TestViewCommand pins `styx view`'s usage surface and exit codes.
func TestViewCommand(t *testing.T) {
	t.Run("help exits 0 with usage", func(t *testing.T) {
		stdout, stderr, code := run([]string{"styx", "view", "--help"}, "v0.1.0")
		if code != 0 || stderr != "" {
			t.Fatalf("exit code = %d stderr = %q, want 0 and none", code, stderr)
		}
		if !strings.Contains(stdout, "styx view <session-id | path.jsonl>") {
			t.Errorf("stdout = %q, want the view usage", stdout)
		}
	})

	t.Run("missing argument exits 2", func(t *testing.T) {
		stdout, stderr, code := run([]string{"styx", "view"}, "v0.1.0")
		if code != 2 {
			t.Fatalf("exit code = %d, want 2", code)
		}
		if stdout != "" || !strings.Contains(stderr, "view needs a session id") {
			t.Errorf("stdout=%q stderr=%q", stdout, stderr)
		}
	})

	t.Run("renders a path as plain text", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "fixture.jsonl")
		body := `{"time":"2026-10-01T12:00:00Z","kind":"user","text":"hello viewer"}` + "\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write fixture: %v", err)
		}
		stdout, stderr, code := run([]string{"styx", "view", path}, "v0.1.0")
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
		}
		for _, want := range []string{"session fixture", "> hello viewer", "denied 0 calls"} {
			if !strings.Contains(stdout, want) {
				t.Errorf("stdout = %q, want %q", stdout, want)
			}
		}
		if strings.Contains(stdout, "\x1b") {
			t.Errorf("stdout carries ANSI: %q", stdout)
		}
	})

	t.Run("--runs and --run together exit 2", func(t *testing.T) {
		stdout, stderr, code := run([]string{"styx", "view", "sess", "--runs", "--run", "coder-1"}, "v0.1.0")
		if code != 2 {
			t.Fatalf("exit code = %d, want 2 (stderr=%q)", code, stderr)
		}
		if stdout != "" || !strings.Contains(stderr, "--runs and --run cannot be combined") {
			t.Errorf("stdout=%q stderr=%q", stdout, stderr)
		}
	})

	t.Run("--run needs a value", func(t *testing.T) {
		stdout, stderr, code := run([]string{"styx", "view", "sess", "--run"}, "v0.1.0")
		if code != 2 {
			t.Fatalf("exit code = %d, want 2 (stderr=%q)", code, stderr)
		}
		if stdout != "" || !strings.Contains(stderr, "--run needs a run id") {
			t.Errorf("stdout=%q stderr=%q", stdout, stderr)
		}
	})

	t.Run("--runs on a session with no runs exits 0", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "fixture.jsonl")
		body := `{"time":"2026-10-01T12:00:00Z","kind":"user","text":"hello"}` + "\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write fixture: %v", err)
		}
		stdout, stderr, code := run([]string{"styx", "view", path, "--runs"}, "v0.1.0")
		if code != 0 || stderr != "" {
			t.Fatalf("exit code = %d stderr = %q, want 0 and none", code, stderr)
		}
		if stdout != "no child runs\n" {
			t.Errorf("stdout = %q, want %q", stdout, "no child runs\n")
		}
	})

	t.Run("one child run prints and exits 0", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "fixture.jsonl")
		body := `{"time":"2026-10-01T12:00:00Z","kind":"subagent","subagent":"coder","run_id":"coder-1","detail":"start","text":"fix it"}` + "\n" +
			`{"time":"2026-10-01T12:00:05Z","kind":"subagent","subagent":"coder","run_id":"coder-1","detail":"report","text":"fixed"}` + "\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write fixture: %v", err)
		}
		stdout, stderr, code := run([]string{"styx", "view", path, "--run", "coder-1"}, "v0.1.0")
		if code != 0 || stderr != "" {
			t.Fatalf("exit code = %d stderr = %q, want 0 and none", code, stderr)
		}
		for _, want := range []string{"# Child run coder-1", "## Report", "fixed"} {
			if !strings.Contains(stdout, want) {
				t.Errorf("stdout = %q, want %q", stdout, want)
			}
		}
	})

	t.Run("unknown child run exits 1 listing the runs", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "fixture.jsonl")
		body := `{"time":"2026-10-01T12:00:00Z","kind":"subagent","subagent":"coder","run_id":"coder-1","detail":"start","text":"fix it"}` + "\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write fixture: %v", err)
		}
		stdout, stderr, code := run([]string{"styx", "view", path, "--run", "nope"}, "v0.1.0")
		if code != 1 {
			t.Fatalf("exit code = %d, want 1 (stderr=%q)", code, stderr)
		}
		if stdout != "" || !strings.Contains(stderr, "nope") || !strings.Contains(stderr, "coder-1") {
			t.Errorf("stdout=%q stderr=%q", stdout, stderr)
		}
	})

	t.Run("unknown session exits 1", func(t *testing.T) {
		t.Chdir(t.TempDir())
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		stdout, stderr, code := run([]string{"styx", "view", "nope"}, "v0.1.0")
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
		if stdout != "" || !strings.Contains(stderr, "no sessions recorded") {
			t.Errorf("stdout=%q stderr=%q", stdout, stderr)
		}
	})
}

func TestRun(t *testing.T) {
	tests := []struct {
		name      string
		args      []string
		version   string
		exitCode  int
		wantUsage bool
		wantOut   string
		wantErr   string
	}{
		{
			name:      "help flag prints usage to stdout and exits 0",
			args:      []string{"styx", "--help"},
			version:   "v0.1.0",
			wantUsage: true,
			wantOut:   "Usage: styx",
		},
		{
			name:      "h shorthand behaves like help",
			args:      []string{"styx", "-h"},
			version:   "v0.1.0",
			wantUsage: true,
			wantOut:   "Usage: styx",
		},
		{
			name:    "version flag prints version line",
			args:    []string{"styx", "--version"},
			version: "v9.9.9-test",
			wantOut: "styx v9.9.9-test",
		},
		{
			// docs/sandbox-image.md §4.4: "what will this binary run" is
			// answerable without opening the source.
			name:    "version line names the pinned sandbox image",
			args:    []string{"styx", "--version"},
			version: "v9.9.9-test",
			wantOut: "sandbox image ghcr.io/mobley-trent/styx-sandbox@sha256:",
		},
		{
			name:      "unknown flag fails with usage on stderr and exit 2",
			args:      []string{"styx", "--bogus"},
			version:   "v0.1.0",
			wantUsage: true,
			wantErr:   `unknown flag or command "--bogus"`,
			exitCode:  2,
		},
		{
			name:      "missing flag value fails with usage and exit 2",
			args:      []string{"styx", "--engagement"},
			version:   "v0.1.0",
			wantUsage: true,
			wantErr:   "needs a value",
			exitCode:  2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr, code := run(tt.args, tt.version)
			if code != tt.exitCode {
				t.Fatalf("exit code = %d, want %d", code, tt.exitCode)
			}
			if tt.wantUsage && !strings.Contains(stdout+stderr, "Usage: styx") {
				t.Errorf("output does not contain usage: stdout=%q stderr=%q", stdout, stderr)
			}
			if tt.wantOut != "" && !strings.Contains(stdout, tt.wantOut) {
				t.Errorf("stdout %q does not contain %q", stdout, tt.wantOut)
			}
			if tt.wantErr != "" && !strings.Contains(stderr, tt.wantErr) {
				t.Errorf("stderr %q does not contain %q", stderr, tt.wantErr)
			}
		})
	}
}

func TestRunLaunchesHarness(t *testing.T) {
	tests := []struct {
		name           string
		args           []string
		wantEngagement string
		wantProject    string
	}{
		{name: "no args launches in safe mode", args: []string{"styx"}},
		{
			name:           "engagement flag passes the file through the gate",
			args:           []string{"styx", "--engagement", "engagement.yaml"},
			wantEngagement: "engagement.yaml",
		},
		{
			name:           "inline flag form",
			args:           []string{"styx", "--engagement=acme.yaml", "--project", "/repo"},
			wantEngagement: "acme.yaml",
			wantProject:    "/repo",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got *app.Options
			previous := runApp
			runApp = func(_ context.Context, opts app.Options) error {
				got = &opts
				return nil
			}
			t.Cleanup(func() { runApp = previous })

			stdout, stderr, code := run(tt.args, "v0.1.0")
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty for a launch", stdout)
			}
			if got == nil {
				t.Fatal("the harness was never launched")
			}
			if got.Engagement != tt.wantEngagement {
				t.Errorf("engagement = %q, want %q", got.Engagement, tt.wantEngagement)
			}
			if got.ProjectDir != tt.wantProject {
				t.Errorf("project = %q, want %q", got.ProjectDir, tt.wantProject)
			}
		})
	}
}

func TestRunReportsLaunchFailure(t *testing.T) {
	previous := runApp
	runApp = func(context.Context, app.Options) error { return errors.New("refusing to start: bad engagement file") }
	t.Cleanup(func() { runApp = previous })

	_, stderr, code := run([]string{"styx"}, "v0.1.0")
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if !strings.Contains(stderr, "refusing to start") {
		t.Errorf("stderr = %q, want the launch failure", stderr)
	}
}

func TestRunUpdate(t *testing.T) {
	tests := []struct {
		name     string
		exe      string
		exeErr   error
		rel      update.Release
		fetchErr error
		wantOut  []string
		wantErr  string
		code     int
	}{
		{
			name:    "homebrew source prints the tap upgrade",
			exe:     "/opt/homebrew/Cellar/styx/0.1.0/bin/styx",
			rel:     update.Release{Version: "v0.2.0", URL: "https://example/rel"},
			wantOut: []string{"current: v0.1.0", "latest:  v0.2.0", "brew upgrade mobley-trent/styx/styx"},
			code:    0,
		},
		{
			name:    "unknown source points at the releases page",
			exe:     "/usr/local/bin/styx",
			rel:     update.Release{Version: "v0.1.0"},
			wantOut: []string{"already up to date"},
			code:    0,
		},
		{
			name:     "fetch failure still prints the upgrade command",
			exe:      "/home/eddy/.local/bin/styx",
			fetchErr: errors.New("offline"),
			wantOut:  []string{"curl -fsSL https://raw.githubusercontent.com/mobley-trent/styx-agent/main/install.sh | sh"},
			wantErr:  "update check failed",
			code:     1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Pin HOME/GOPATH so install-source detection is deterministic
			// regardless of the machine running the tests.
			t.Setenv("HOME", "/home/eddy")
			t.Setenv("GOPATH", "")
			t.Setenv("GOBIN", "")
			previousExe, previousFetch := executablePath, fetchLatest
			t.Cleanup(func() { executablePath, fetchLatest = previousExe, previousFetch })
			executablePath = func() (string, error) { return tt.exe, tt.exeErr }
			fetchLatest = func(context.Context, string) (update.Release, error) {
				return tt.rel, tt.fetchErr
			}

			stdout, stderr, code := run([]string{"styx", "update"}, "v0.1.0")
			if code != tt.code {
				t.Fatalf("exit code = %d, want %d (stderr=%q)", code, tt.code, stderr)
			}
			for _, want := range tt.wantOut {
				if !strings.Contains(stdout, want) {
					t.Errorf("stdout %q does not contain %q", stdout, want)
				}
			}
			if tt.wantErr != "" && !strings.Contains(stderr, tt.wantErr) {
				t.Errorf("stderr %q does not contain %q", stderr, tt.wantErr)
			}
		})
	}
}

func TestResolveSymlinks(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "Cellar", "styx", "0.1.0", "bin", "styx")
	if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "bin", "styx")
	if err := os.MkdirAll(filepath.Dir(link), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	if got := resolveSymlinks(link); got != target {
		t.Errorf("resolveSymlinks(symlink) = %q, want %q", got, target)
	}
	missing := filepath.Join(dir, "absent")
	if got := resolveSymlinks(missing); got != missing {
		t.Errorf("resolveSymlinks(missing) = %q, want %q", got, missing)
	}
}

func TestVersionFallback(t *testing.T) {
	// The unit test binary carries no VCS stamping; version must fall back to dev.
	if got := moduleVersion(); got != "dev" {
		t.Errorf("moduleVersion() = %q, want %q", got, "dev")
	}
}

func TestVersionOverrideWins(t *testing.T) {
	// The release ldflags stamp takes precedence over build info.
	old := versionOverride
	defer func() { versionOverride = old }()
	versionOverride = "v7.7.7"
	if got := moduleVersion(); got != "v7.7.7" {
		t.Errorf("moduleVersion() = %q, want %q", got, "v7.7.7")
	}
}

func TestModuleVersionFrom(t *testing.T) {
	tests := []struct {
		name string
		main debug.Module
		want string
	}{
		{name: "stamped version passes through", main: debug.Module{Version: "v1.2.3"}, want: "v1.2.3"},
		{name: "devel placeholder maps to dev", main: debug.Module{Version: "(devel)"}, want: "dev"},
		{name: "empty version maps to dev", main: debug.Module{Version: ""}, want: "dev"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := moduleVersionFrom(&debug.BuildInfo{Main: tt.main}); got != tt.want {
				t.Errorf("moduleVersionFrom() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestNonInteractiveFlags(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantErr  string
		wantTask string
	}{
		{name: "missing task", args: []string{"styx", "-n"}, wantErr: "-n needs one task"},
		{name: "long flag missing task", args: []string{"styx", "--non-interactive"}, wantErr: "-n needs one task"},
		{name: "two tasks", args: []string{"styx", "-n", "one", "two"}, wantErr: "-n takes exactly one task"},
		{name: "update with -n", args: []string{"styx", "update", "-n"}, wantErr: "-n cannot be combined with the update command"},
		{name: "version with -n", args: []string{"styx", "--version", "-n"}, wantErr: "-n cannot be combined with --version"},
		{name: "unknown flag after -n is never the task", args: []string{"styx", "-n", "--bogus"}, wantErr: `unknown flag or command "--bogus"`},
		{name: "bare word without -n is not a task", args: []string{"styx", "scan"}, wantErr: `unknown flag or command "scan"`},
		{name: "task after the flag", args: []string{"styx", "-n", "scan the box"}, wantTask: "scan the box"},
		{name: "task before the flag", args: []string{"styx", "scan the box", "-n"}, wantTask: "scan the box"},
		{name: "long flag form", args: []string{"styx", "--non-interactive", "scan the box"}, wantTask: "scan the box"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got *app.Options
			previous := runApp
			runApp = func(_ context.Context, opts app.Options) error {
				got = &opts
				return nil
			}
			t.Cleanup(func() { runApp = previous })

			stdout, stderr, code := run(tt.args, "v0.1.0")
			if tt.wantTask == "" {
				if code != 2 {
					t.Fatalf("exit code = %d, want 2 (stderr=%q)", code, stderr)
				}
				if !strings.Contains(stderr, tt.wantErr) {
					t.Errorf("stderr = %q, want %q", stderr, tt.wantErr)
				}
				if got != nil {
					t.Errorf("the harness was launched for a usage error: %+v", got)
				}
				return
			}

			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty for a launch", stdout)
			}
			if got == nil {
				t.Fatal("the harness was never launched")
			}
			if !got.NonInteractive || got.Task != tt.wantTask {
				t.Errorf("options = {NonInteractive:%v Task:%q}, want {true %q}", got.NonInteractive, got.Task, tt.wantTask)
			}
		})
	}
}

// TestAllowUnverifiedImageFlag covers docs/sandbox-image.md §7: the waiver is a
// flag that reaches the harness (never a config key), and a refusal the harness
// raises about the image is a usage error rather than a broken run.
func TestAllowUnverifiedImageFlag(t *testing.T) {
	var got *app.Options
	previous := runApp
	runApp = func(_ context.Context, opts app.Options) error {
		got = &opts
		return nil
	}
	t.Cleanup(func() { runApp = previous })

	stdout, stderr, code := run([]string{"styx", "--allow-unverified-image"}, "v0.1.0")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stdout=%q stderr=%q)", code, stdout, stderr)
	}
	if got == nil || !got.AllowUnverifiedImage {
		t.Fatalf("options = %+v, want the waiver to reach the harness", got)
	}
}

func TestImageUsageRefusalExitsTwo(t *testing.T) {
	previous := runApp
	runApp = func(context.Context, app.Options) error {
		return app.UsageError{Message: "refusing to start: ghcr.io/example/lab:latest is not pinned by digest"}
	}
	t.Cleanup(func() { runApp = previous })

	_, stderr, code := run([]string{"styx"}, "v0.1.0")
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(stderr, "not pinned by digest") || !strings.Contains(stderr, "Usage: styx") {
		t.Fatalf("stderr = %q, want the refusal and the usage text", stderr)
	}
}

// TestOutFlag covers docs/findings-export.md §5: --out reaches the harness, and
// given without -n it is a usage error rather than a silently ignored flag.
func TestOutFlag(t *testing.T) {
	var got *app.Options
	previous := runApp
	runApp = func(_ context.Context, opts app.Options) error {
		got = &opts
		return nil
	}
	t.Cleanup(func() { runApp = previous })

	stdout, stderr, code := run([]string{"styx", "-n", "scan", "--out", "reports"}, "v0.1.0")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty for a launch", stdout)
	}
	if got == nil || got.OutDir != "reports" {
		t.Fatalf("options = %+v, want OutDir \"reports\"", got)
	}

	// Inline form, and the flag before the task.
	got = nil
	if _, stderr, code := run([]string{"styx", "--out=out/nested", "-n", "scan"}, "v0.1.0"); code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
	}
	if got == nil || got.OutDir != "out/nested" {
		t.Fatalf("options = %+v, want OutDir \"out/nested\"", got)
	}

	for _, c := range []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "without -n", args: []string{"styx", "--out", "reports"}, wantErr: "--out needs a non-interactive run"},
		{name: "empty value", args: []string{"styx", "-n", "scan", "--out="}, wantErr: "--out needs a directory"},
		{name: "missing value", args: []string{"styx", "-n", "scan", "--out"}, wantErr: "--out needs a value"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var launched *app.Options
			runApp = func(_ context.Context, opts app.Options) error {
				launched = &opts
				return nil
			}
			t.Cleanup(func() { runApp = previous })

			_, stderr, code := run(c.args, "v0.1.0")
			if code != 2 {
				t.Fatalf("exit code = %d, want 2 (stderr=%q)", code, stderr)
			}
			if !strings.Contains(stderr, c.wantErr) {
				t.Errorf("stderr = %q, want %q", stderr, c.wantErr)
			}
			if launched != nil {
				t.Errorf("the harness was launched for a usage error: %+v", launched)
			}
		})
	}
}

// TestFailOnFlag covers docs/headless-ci.md §8.4: --fail-on reaches the harness
// as one of the five store severities, and anything else — including the flag
// without -n — is a usage error rather than a silently ignored gate.
func TestFailOnFlag(t *testing.T) {
	var got *app.Options
	previous := runApp
	runApp = func(_ context.Context, opts app.Options) error {
		got = &opts
		return nil
	}
	t.Cleanup(func() { runApp = previous })

	stdout, stderr, code := run([]string{"styx", "-n", "scan", "--fail-on", "high"}, "v0.1.0")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty for a launch", stdout)
	}
	if got == nil || got.FailOn != "high" {
		t.Fatalf("options = %+v, want FailOn \"high\"", got)
	}

	// Inline form, and the flag before the task.
	got = nil
	if _, stderr, code := run([]string{"styx", "--fail-on=critical", "-n", "scan"}, "v0.1.0"); code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
	}
	if got == nil || got.FailOn != "critical" {
		t.Fatalf("options = %+v, want FailOn \"critical\"", got)
	}

	for _, c := range []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "without -n", args: []string{"styx", "--fail-on", "high"}, wantErr: "--fail-on needs a non-interactive run"},
		{name: "unknown severity", args: []string{"styx", "-n", "scan", "--fail-on", "severe"}, wantErr: `--fail-on "severe": want critical, high, medium, low, or info`},
		{name: "none is not a severity", args: []string{"styx", "-n", "scan", "--fail-on", "none"}, wantErr: `--fail-on "none"`},
		{name: "empty value", args: []string{"styx", "-n", "scan", "--fail-on="}, wantErr: "--fail-on needs a severity"},
		{name: "missing value", args: []string{"styx", "-n", "scan", "--fail-on"}, wantErr: "--fail-on needs a value"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var launched *app.Options
			runApp = func(_ context.Context, opts app.Options) error {
				launched = &opts
				return nil
			}
			t.Cleanup(func() { runApp = previous })

			_, stderr, code := run(c.args, "v0.1.0")
			if code != 2 {
				t.Fatalf("exit code = %d, want 2 (stderr=%q)", code, stderr)
			}
			if !strings.Contains(stderr, c.wantErr) {
				t.Errorf("stderr = %q, want %q", stderr, c.wantErr)
			}
			if launched != nil {
				t.Errorf("the harness was launched for a usage error: %+v", launched)
			}
		})
	}
}

// TestMaxBudgetFlag covers docs/budget-cap.md §8: a positive plain decimal with
// at most four fractional digits, parsed into the harness's ceiling; anything
// else — empty, zero, negative, non-numeric, an exponent, a fifth decimal — is
// a usage error, and so is giving the flag without -n.
func TestMaxBudgetFlag(t *testing.T) {
	accepted := []struct {
		value string
		want  float64
	}{
		{"2.50", 2.50},
		{"0.0025", 0.0025},
		{"1", 1},
		{"0.05", 0.05},
	}
	for _, tc := range accepted {
		t.Run("accepts "+tc.value, func(t *testing.T) {
			var got *app.Options
			previous := runApp
			runApp = func(_ context.Context, opts app.Options) error {
				got = &opts
				return nil
			}
			t.Cleanup(func() { runApp = previous })

			_, stderr, code := run([]string{"styx", "-n", "scan", "--max-budget", tc.value}, "v0.1.0")
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
			}
			if got == nil || got.MaxBudget != tc.want {
				t.Fatalf("options = %+v, want MaxBudget %v", got, tc.want)
			}
		})
	}

	for _, value := range []string{"", "0", "-1", "abc", "1e3", "0.00025"} {
		t.Run("refuses "+value, func(t *testing.T) {
			previous := runApp
			runApp = func(context.Context, app.Options) error {
				t.Error("the harness was launched for a bad cap")
				return nil
			}
			t.Cleanup(func() { runApp = previous })

			_, stderr, code := run([]string{"styx", "-n", "scan", "--max-budget=" + value}, "v0.1.0")
			if code != 2 {
				t.Fatalf("exit code = %d, want 2 (stderr=%q)", code, stderr)
			}
			if !strings.Contains(stderr, "--max-budget") {
				t.Errorf("stderr = %q, want the flag named", stderr)
			}
		})
	}

	t.Run("refused without -n", func(t *testing.T) {
		previous := runApp
		runApp = func(context.Context, app.Options) error {
			t.Error("the harness was launched with a headless-only flag")
			return nil
		}
		t.Cleanup(func() { runApp = previous })

		_, stderr, code := run([]string{"styx", "--max-budget", "2.50"}, "v0.1.0")
		if code != 2 {
			t.Fatalf("exit code = %d, want 2 (stderr=%q)", code, stderr)
		}
		if !strings.Contains(stderr, "--max-budget needs a non-interactive run") {
			t.Errorf("stderr = %q, want the flag refused without -n", stderr)
		}
	})

	if !strings.Contains(usage, "--max-budget <usd>") {
		t.Error("the flag is not documented in usage")
	}
}

// TestVerdictExitCodes covers §8.1: a failed gate is 3, a run that denied a
// prompt with the gate passing is 4, a broken run stays 1, and a clean run is 0.
// The runner has already printed the verdict's line, so the CLI adds none.
func TestVerdictExitCodes(t *testing.T) {
	tests := []struct {
		name    string
		err     error
		want    int
		wantMsg bool
	}{
		{"gate failed", &app.GateFailure{Threshold: "high", Failing: 2, Unverified: 1}, 3, false},
		{"not clean", &app.NotClean{Denied: 1}, 4, false},
		{"broken", context.Canceled, 1, true},
		{"clean", nil, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			previous := runApp
			runApp = func(context.Context, app.Options) error { return tt.err }
			t.Cleanup(func() { runApp = previous })

			_, stderr, code := run([]string{"styx", "-n", "scan"}, "v0.1.0")
			if code != tt.want {
				t.Fatalf("exit code = %d, want %d (stderr=%q)", code, tt.want, stderr)
			}
			if tt.wantMsg {
				if !strings.Contains(stderr, "styx: context canceled") {
					t.Errorf("stderr = %q, want the broken run's error", stderr)
				}
				return
			}
			if stderr != "" {
				t.Errorf("stderr = %q, want none: the runner already printed the verdict", stderr)
			}
		})
	}
}

// TestDiffScopeFlagUsage pins docs/headless-ci.md §11.2's flag contract: a
// scope flag that cannot be honoured is a usage error (2), never a silently
// ignored one.
func TestDiffScopeFlagUsage(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "scope mode without -n",
			args: []string{"styx", "--scope-mode", "diff", "--engagement", "e.yaml", "--diff-base", "main"},
			want: "--scope-mode needs a non-interactive run",
		},
		{
			name: "diff base without -n",
			args: []string{"styx", "--diff-base", "main"},
			want: "--diff-base needs a non-interactive run",
		},
		{
			name: "scope mode without an engagement",
			args: []string{"styx", "-n", "--scope-mode", "diff", "--diff-base", "main", "scan"},
			want: "--scope-mode diff needs --engagement",
		},
		{
			name: "scope mode without a base",
			args: []string{"styx", "-n", "--engagement", "e.yaml", "--scope-mode", "diff", "scan"},
			want: "--scope-mode diff needs --diff-base",
		},
		{
			name: "unknown scope mode",
			args: []string{"styx", "-n", "--engagement", "e.yaml", "--diff-base", "main", "--scope-mode", "full", "scan"},
			want: `--scope-mode "full": want diff`,
		},
		{
			name: "empty scope mode",
			args: []string{"styx", "-n", "--engagement", "e.yaml", "--diff-base", "main", "--scope-mode=", "scan"},
			want: "--scope-mode needs a mode",
		},
		{
			name: "diff base without a scope mode",
			args: []string{"styx", "-n", "--engagement", "e.yaml", "--diff-base", "main", "scan"},
			want: "--diff-base needs --scope-mode diff",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, stderr, code := run(tt.args, "v0.1.0")
			if code != 2 {
				t.Fatalf("exit code = %d, want 2 (stderr=%q)", code, stderr)
			}
			if !strings.Contains(stderr, tt.want) {
				t.Errorf("stderr = %q, want %q", stderr, tt.want)
			}
			if !strings.Contains(stderr, "Usage: styx") {
				t.Errorf("stderr has no usage after a usage error: %q", stderr)
			}
		})
	}
}

// TestParseDiffScopeFlags checks the accepted shape reaches the harness: the
// mode, the ref, and the one task.
func TestParseDiffScopeFlags(t *testing.T) {
	opts, err := parseArgs([]string{
		"-n", "--engagement", "e.yaml", "--diff-base", "origin/main",
		"--scope-mode", "diff", "scan the change",
	})
	if err != nil {
		t.Fatalf("parseArgs() = %v", err)
	}
	if opts.scopeMode != "diff" || opts.diffBase != "origin/main" {
		t.Errorf("scope mode = %q, base = %q; want diff and origin/main", opts.scopeMode, opts.diffBase)
	}
	if opts.task != "scan the change" {
		t.Errorf("task = %q, want the one positional", opts.task)
	}
}

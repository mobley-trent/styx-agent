package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mobley-trent/styx-agent/internal/app"
)

func TestParseMCPArgs(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want mcpArgs
	}{
		{"list", []string{"auth"}, mcpArgs{}},
		{"authorize", []string{"auth", "vendor"}, mcpArgs{server: "vendor"}},
		{"revoke", []string{"auth", "--revoke", "vendor"}, mcpArgs{server: "vendor", revoke: true}},
		{"revoke all", []string{"auth", "--revoke", "--all"}, mcpArgs{revoke: true, all: true}},
		{"project", []string{"auth", "--project", "/work/app", "vendor"}, mcpArgs{server: "vendor", project: "/work/app"}},
		{"project inline", []string{"auth", "--project=/work/app", "vendor"}, mcpArgs{server: "vendor", project: "/work/app"}},
		{"help", []string{"auth", "--help"}, mcpArgs{help: true}},
		{"help first", []string{"--help"}, mcpArgs{help: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseMCPArgs(tc.args)
			if err != nil {
				t.Fatalf("parseMCPArgs(%v) = %v", tc.args, err)
			}
			if got != tc.want {
				t.Errorf("parseMCPArgs(%v) = %+v, want %+v", tc.args, got, tc.want)
			}
		})
	}
	for _, args := range [][]string{
		{},
		{"login"},
		{"auth", "--unknown"},
		{"auth", "vendor", "other"},
		{"auth", "--revoke=1", "vendor"},
		{"auth", "--all=1"},
		{"auth", "--project"},
	} {
		if _, err := parseMCPArgs(args); err == nil {
			t.Errorf("parseMCPArgs(%v) = nil error, want a usage error", args)
		}
	}
}

func TestRunMCPDispatchAndExitCodes(t *testing.T) {
	orig := runMCPCommand
	t.Cleanup(func() { runMCPCommand = orig })

	var got app.MCPOptions
	called := false
	runMCPCommand = func(_ context.Context, opts app.MCPOptions) (string, error) {
		called = true
		got = opts
		return "listed\n", nil
	}
	stdout, stderr, code := run([]string{"styx", "mcp", "auth", "--project", "/work/app", "vendor"}, "test")
	if code != 0 || stderr != "" || stdout != "listed\n" {
		t.Fatalf("run() = (%q, %q, %d), want (\"listed\\n\", \"\", 0)", stdout, stderr, code)
	}
	if !called || got.ProjectDir != "/work/app" || got.Server != "vendor" || got.Revoke || got.All {
		t.Errorf("MCPOptions = %+v, want project /work/app, server vendor", got)
	}

	// revoke flags reach the options.
	runMCPCommand = func(_ context.Context, opts app.MCPOptions) (string, error) {
		got = opts
		return "revoked\n", nil
	}
	_, _, code = run([]string{"styx", "mcp", "auth", "--revoke", "--all"}, "test")
	if code != 0 || !got.Revoke || !got.All {
		t.Errorf("revoke --all options = %+v, code %d; want Revoke and All", got, code)
	}

	// A usage error from the command exits 2; an operational failure exits 1.
	runMCPCommand = func(context.Context, app.MCPOptions) (string, error) {
		return "", app.UsageError{Message: "no MCP server named \"x\" in the config"}
	}
	_, stderr, code = run([]string{"styx", "mcp", "auth", "x"}, "test")
	if code != 2 || !strings.Contains(stderr, "no MCP server named") {
		t.Errorf("usage error: stderr=%q code=%d, want code 2", stderr, code)
	}
	runMCPCommand = func(context.Context, app.MCPOptions) (string, error) {
		return "", errors.New("authorization cancelled")
	}
	_, stderr, code = run([]string{"styx", "mcp", "auth", "vendor"}, "test")
	if code != 1 || !strings.Contains(stderr, "authorization cancelled") {
		t.Errorf("operational error: stderr=%q code=%d, want code 1", stderr, code)
	}

	// A parse error exits 2 with usage.
	_, stderr, code = run([]string{"styx", "mcp", "auth", "--bogus"}, "test")
	if code != 2 || !strings.Contains(stderr, "unknown flag or command") || !strings.Contains(stderr, "mcp auth <server>") {
		t.Errorf("parse error: stderr=%q code=%d, want usage and code 2", stderr, code)
	}

	// --help prints the shared usage with the mcp surface.
	stdout, stderr, code = run([]string{"styx", "mcp", "auth", "--help"}, "test")
	if code != 0 || stderr != "" || !strings.Contains(stdout, "mcp auth --revoke --all") {
		t.Errorf("help: stdout=%q stderr=%q code=%d, want usage and code 0", stdout, stderr, code)
	}
}

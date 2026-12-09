package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mobley-trent/styx-agent/internal/engagement"
	"github.com/mobley-trent/styx-agent/internal/engagementstate"
	"github.com/mobley-trent/styx-agent/internal/findingsexport"
	"github.com/mobley-trent/styx-agent/internal/report"
)

// ReportOptions configures `styx report` (docs/reports-and-viewer.md §5).
type ReportOptions struct {
	// ProjectDir is the project root. Empty uses the working directory.
	ProjectDir string
	// Engagement overrides engagement-file discovery. Empty resolves the one
	// candidate, and refuses when there are zero or several.
	Engagement string
	// Out overrides the default `.styx/report/<engagement>.md` path.
	Out string
}

// Report generates one engagement report and returns the stderr receipt line.
// It reads the engagement file through the gate's own validation and the state
// store without taking its write lock, then writes the document atomically.
func Report(ctx context.Context, opts ReportOptions) (string, error) {
	projectDir := strings.TrimSpace(opts.ProjectDir)
	if projectDir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		projectDir = wd
	}

	engPath, err := resolveReportEngagement(projectDir, opts.Engagement)
	if err != nil {
		return "", err
	}
	eng, err := engagement.Load(ctx, engPath)
	if err != nil {
		return "", err
	}

	snap, storePath, err := engagementstate.ReadSnapshot(projectDir, eng.Name())
	if err != nil {
		if errors.Is(err, engagementstate.ErrNoStore) {
			return "", fmt.Errorf("no state store for engagement %q (looked for %s)", eng.Name(), storePath)
		}
		return "", err
	}

	data, err := report.Render(snap, eng)
	if err != nil {
		return "", err
	}

	dest := strings.TrimSpace(opts.Out)
	if dest == "" {
		dest = filepath.Join(projectDir, ".styx", "report", reportFileName(eng.Name()))
	}
	if err := writeReportFile(dest, data); err != nil {
		return "", fmt.Errorf("write report: %w", err)
	}

	reported, omitted := findingsexport.Counts(snap)
	return fmt.Sprintf("styx: report %s (state revision %d, %d findings, %d omitted)",
		displayPath(projectDir, dest), snap.Revision, reported, omitted), nil
}

// resolveReportEngagement picks the engagement file to report over (§5.2): an
// explicit path wins, exactly one discovered candidate is used, and zero or
// several refuse rather than guess.
func resolveReportEngagement(projectDir, override string) (string, error) {
	if path := strings.TrimSpace(override); path != "" {
		return path, nil
	}
	files := discoverEngagementFiles(projectDir)
	switch len(files) {
	case 0:
		return "", fmt.Errorf("no engagement file found in %s (looked for %s)",
			projectDir, strings.Join(engagementFilePatterns, ", "))
	case 1:
		return files[0], nil
	default:
		return "", fmt.Errorf("several engagement files found: %s; choose one with --engagement",
			strings.Join(files, ", "))
	}
}

// reportFileName is the engagement's name made safe as one file name.
func reportFileName(name string) string {
	name = strings.TrimSpace(name)
	name = strings.NewReplacer("/", "-", "\\", "-").Replace(name)
	if name == "" {
		return "engagement.md"
	}
	return name + ".md"
}

// displayPath renders the written path relative to the project when it is
// inside it, so the receipt reads `.styx/report/acme-q4.md`.
func displayPath(projectDir, path string) string {
	rel, err := filepath.Rel(projectDir, path)
	if err != nil || strings.HasPrefix(rel, "..") {
		return path
	}
	return rel
}

// writeReportFile writes the report atomically: a temporary file in the
// destination directory, renamed into place. A failure removes the temporary
// and leaves any previous report untouched (§5.3).
func writeReportFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o644); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

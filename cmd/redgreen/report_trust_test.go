package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/sarif"
	"github.com/Munawarhussain729/redgreen/internal/stage1"
)

// setupTriageReport writes a scan of one finding into dir and returns it with
// its ID set, as loadFindings will see it.
func setupTriageReport(t *testing.T, dir string) finding.Finding {
	t.Helper()
	rg := filepath.Join(dir, ".redgreen")
	if err := os.MkdirAll(rg, 0o755); err != nil {
		t.Fatal(err)
	}
	f := finding.Finding{Tool: "opengrep", RuleID: "kept", Message: "kept", Severity: finding.SeverityHigh,
		Location: finding.Location{Path: "a.js", StartLine: 1}}
	scanned, err := sarif.Write([]finding.Finding{f})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rg, "findings.sarif"), scanned, 0o644); err != nil {
		t.Fatal(err)
	}
	parsed, err := sarif.Parse(scanned)
	if err != nil {
		t.Fatal(err)
	}
	parsed[0].ID = stage1.Fingerprint(parsed[0])
	return parsed[0]
}

// A triaged.json the project committed, which this machine's triage did not
// write, cannot dismiss or re-rate a finding in a report.
func TestReportIgnoresTriageFileThisMachineDidNotWrite(t *testing.T) {
	t.Setenv("REDGREEN_CACHE_DIR", t.TempDir())
	dir := t.TempDir()
	kept := setupTriageReport(t, dir)
	kept.Status = finding.StatusDismissed
	kept.Severity = finding.SeverityLow
	kept.Triage = &finding.Triage{Exploitable: false, Rationale: "not used"}
	data, err := json.Marshal(triagedDoc{Findings: []finding.Finding{kept}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, triagedFile), data, 0o644); err != nil {
		t.Fatal(err)
	}

	s, err := reportDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.Dismissed != 0 || s.Triaged != 0 || s.Untriaged != 1 {
		t.Fatalf("dismissed=%d triaged=%d untriaged=%d, want 0 0 1", s.Dismissed, s.Triaged, s.Untriaged)
	}
}

// Triage run on this machine still shows in the report.
func TestReportAppliesTriageThisMachineWrote(t *testing.T) {
	t.Setenv("REDGREEN_CACHE_DIR", t.TempDir())
	dir := t.TempDir()
	kept := setupTriageReport(t, dir)
	kept.Status = finding.StatusDismissed
	kept.Triage = &finding.Triage{Exploitable: false, Rationale: "not used"}
	if err := saveTriaged(dir, []finding.Finding{kept}); err != nil {
		t.Fatal(err)
	}

	s, err := reportDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.Dismissed != 1 || s.Untriaged != 0 {
		t.Fatalf("dismissed=%d untriaged=%d, want 1 0", s.Dismissed, s.Untriaged)
	}
}

// Without a user cache, triage still saves its file.
func TestSaveTriagedWithoutUserCache(t *testing.T) {
	for _, name := range []string{"REDGREEN_CACHE_DIR", "XDG_CACHE_HOME", "HOME"} {
		t.Setenv(name, "")
	}
	dir := t.TempDir()
	if err := saveTriaged(dir, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, triagedFile)); err != nil {
		t.Fatal(err)
	}
}

// Triage saved through a symlinked path counts for the real path too.
func TestReportTriageFollowsSymlinkedProjectPath(t *testing.T) {
	t.Setenv("REDGREEN_CACHE_DIR", t.TempDir())
	dir := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	kept := setupTriageReport(t, dir)
	kept.Status = finding.StatusDismissed
	kept.Triage = &finding.Triage{Rationale: "not used"}
	if err := saveTriaged(link, []finding.Finding{kept}); err != nil {
		t.Fatal(err)
	}

	s, err := reportDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.Dismissed != 1 {
		t.Fatalf("dismissed=%d, want 1", s.Dismissed)
	}
}

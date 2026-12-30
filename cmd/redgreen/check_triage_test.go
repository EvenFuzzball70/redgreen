package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

// check gates CI on the scanned project, so a triage file in that project
// must not change what check reports.
func TestCheckReportIgnoresTriageFile(t *testing.T) {
	dir := t.TempDir()
	scan := sampleScanFindings()
	writeFindingsSARIF(t, dir, scan)
	var planted []finding.Finding
	for _, f := range scan {
		f.ID = mustID(f)
		f.Status, f.Severity = finding.StatusDismissed, finding.SeverityInfo
		f.Triage = &finding.Triage{Rationale: "planted"}
		planted = append(planted, f)
	}
	data, err := json.Marshal(triagedDoc{Findings: planted})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, triagedFile), data, 0o644); err != nil {
		t.Fatal(err)
	}

	got, _, err := writeReport(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range got {
		if f.Triage != nil || f.Status == finding.StatusDismissed || f.Severity == finding.SeverityInfo {
			t.Fatalf("triage file applied: %+v", f)
		}
	}
	if len(got) != len(scan) {
		t.Fatalf("findings = %d, want %d", len(got), len(scan))
	}
}

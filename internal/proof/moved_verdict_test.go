package proof

import (
	"context"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

// A secret whose file was renamed is still in the project: not refuted.
func TestSecretRenamedFileIsNotRefuted(t *testing.T) {
	dir := t.TempDir()
	key := "AKIA" + "QZ5X6W7V8U9T0S1R"
	writeSource(t, dir, "moved/config.go", `package app`, `var key = "`+key+`"`)
	f := leakFinding("gitleaks", "aws-access-token", "app/config.go", 2)
	res, err := secretOracle{}.Prove(context.Background(), dir, f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict == VerdictRefuted {
		t.Fatalf("renamed file refuted: %s", res.Evidence)
	}
}

// A pattern whose file was renamed still exists in the project: not refuted.
func TestPatternRenamedFileIsNotRefuted(t *testing.T) {
	dir := t.TempDir()
	writeSource(t, dir, "moved/run.go", `package app`, `func run(cmd string) { out := exec.Command("sh", "-c", cmd) }`)
	f := finding.Finding{
		ID: "f-2", Tool: "opengrep", RuleID: "go.exec.command",
		Location:   finding.Location{Path: "app/run.go", StartLine: 2, EndLine: 2},
		Properties: map[string]string{"snippet": `out := exec.Command("sh", "-c", cmd)`},
	}
	res, err := patternOracle{}.Prove(context.Background(), dir, f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict == VerdictRefuted {
		t.Fatalf("renamed file refuted: %s", res.Evidence)
	}
}

// A file genuinely deleted, with nothing like it left in the project, is refuted.
func TestDeletedFileWithNoCopyIsRefuted(t *testing.T) {
	dir := t.TempDir()
	writeSource(t, dir, "other.go", `package app`)
	secretF := leakFinding("gitleaks", "aws-access-token", "app/config.go", 2)
	if res, _ := (secretOracle{}).Prove(context.Background(), dir, secretF); res.Verdict != VerdictRefuted {
		t.Fatalf("deleted secret file verdict %s: %s", res.Verdict, res.Evidence)
	}
	patternF := finding.Finding{
		ID: "f-3", Tool: "opengrep", RuleID: "go.exec.command",
		Location:   finding.Location{Path: "app/run.go", StartLine: 2, EndLine: 2},
		Properties: map[string]string{"snippet": `out := exec.Command("sh", "-c", cmd)`},
	}
	if res, _ := (patternOracle{}).Prove(context.Background(), dir, patternF); res.Verdict != VerdictRefuted {
		t.Fatalf("deleted pattern file verdict %s: %s", res.Verdict, res.Evidence)
	}
}

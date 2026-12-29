package sandbox

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCandidatesPicksOnlySuspectedRoutes(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".redgreen"), 0o755); err != nil {
		t.Fatal(err)
	}
	proofs := `{"results":[
	  {"finding":{"id":"a","ruleId":"rules.redgreen.auth.express-write-without-check","location":{"path":"server.js","startLine":7}},
	   "result":{"oracle":"suspect","verdict":"inconclusive"}},
	  {"finding":{"id":"b","ruleId":"gitleaks.generic","location":{"path":"x.js","startLine":1}},
	   "result":{"oracle":"secret","verdict":"confirmed"}}
	]}`
	if err := os.WriteFile(filepath.Join(dir, ".redgreen", "proofs.json"), []byte(proofs), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := Candidates(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].FindingID != "a" || got[0].Path != "server.js" || got[0].Line != 7 {
		t.Fatalf("candidates = %+v", got)
	}
}

func TestStartCommandFallsBackToCommonEntryFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"dependencies":{"express":"4"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.js"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := startCommand(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "node" || got[1] != "server.js" {
		t.Fatalf("start = %v, want node server.js", got)
	}
}

func TestCandidatesReadsEveryProofsShape(t *testing.T) {
	suspect := `{"finding":{"id":"a","ruleId":"r1","location":{"path":"x.js","startLine":3}},"result":{"oracle":"suspect"}}`
	want := Target{FindingID: "a", Path: "x.js", Line: 3, RuleID: "r1"}
	cases := []struct {
		name string
		body string
		want Target
	}{
		{"envelope", `{"results":[` + suspect + `]}`, want},
		{"findingId", `{"results":[{"finding":{"ruleId":"r","location":{"path":"server.js","startLine":7}},"result":{"findingId":"a","oracle":"suspect","verdict":"inconclusive"}}]}`, Target{FindingID: "a", Path: "server.js", Line: 7, RuleID: "r"}},
		{"bare array", `[{"findingId":"a","oracle":"suspect","verdict":"inconclusive"}]`, Target{FindingID: "a"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.MkdirAll(filepath.Join(dir, ".redgreen"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, ".redgreen", "proofs.json"), []byte(tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			got, err := Candidates(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0] != tc.want {
				t.Fatalf("got %+v, want [%+v]", got, tc.want)
			}
		})
	}
}

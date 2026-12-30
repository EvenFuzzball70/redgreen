package generator

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

func sample() (finding.Finding, proof.Result) {
	f := finding.Finding{
		ID:       "sec-1",
		RuleID:   "generic-api-key",
		Location: finding.Location{Path: "config/app.yml", StartLine: 7},
		Status:   finding.StatusConfirmed,
	}
	r := proof.Result{
		FindingID: "sec-1",
		Verdict:   proof.VerdictConfirmed,
		Reproducer: &proof.Reproducer{
			Kind:    "secret-regex",
			Command: []string{"grep", "-E", "[A-Z0-9]{20}", "config/app.yml"},
			Files: map[string]string{
				"path":    "config/app.yml",
				"pattern": "[A-Z0-9]{20}",
				"line":    "7",
			},
		},
	}
	return f, r
}

func TestGolden(t *testing.T) {
	f, r := sample()
	cases := []struct {
		name string
		f    finding.Finding
		r    proof.Result
	}{
		{"secret-regex", f, r},
	}

	f2 := f
	f2.ID = "dep-1"
	r2 := proof.Result{
		FindingID: "dep-1",
		Verdict:   proof.VerdictConfirmed,
		Reproducer: &proof.Reproducer{
			Kind: "dep-version",
			Files: map[string]string{
				"path":    "go.mod",
				"package": "golang.org/x/text",
				"range":   "v0.3.0..v0.3.5",
			},
		},
	}
	cases = append(cases, struct {
		name string
		f    finding.Finding
		r    proof.Result
	}{"dep-version", f2, r2})

	f3 := f
	f3.ID = "pat-1"
	f3.Location = finding.Location{Path: "internal/db/query.go", StartLine: 42}
	r3 := proof.Result{
		FindingID: "pat-1",
		Verdict:   proof.VerdictConfirmed,
		Reproducer: &proof.Reproducer{
			Kind:    "pattern",
			Command: []string{"grep", "-E", "fmt.Sprintf", "internal/db/query.go"},
			Files: map[string]string{
				"pattern": "fmt\\.Sprintf",
				"line":    "42",
			},
		},
	}
	cases = append(cases, struct {
		name string
		f    finding.Finding
		r    proof.Result
	}{"pattern", f3, r3})

	reg := New()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := reg.Generate(context.Background(), t.TempDir(), tc.f, tc.r)
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			want := readGolden(t, tc.name+".sh")
			if string(got.Content) != want {
				t.Fatalf("content mismatch\n--- got ---\n%s\n--- want ---\n%s", got.Content, want)
			}
			wantPath := ".redgreen/tests/" + tc.f.ID + "-" + tc.name + ".sh"
			if got.Path != wantPath {
				t.Fatalf("path = %q, want %q", got.Path, wantPath)
			}
			wantCmd := []string{"sh", wantPath}
			if len(got.RunCmd) != len(wantCmd) {
				t.Fatalf("runcmd = %v, want %v", got.RunCmd, wantCmd)
			}
			for i := range wantCmd {
				if got.RunCmd[i] != wantCmd[i] {
					t.Fatalf("runcmd = %v, want %v", got.RunCmd, wantCmd)
				}
			}
		})
	}
}

func TestDeterministic(t *testing.T) {
	f, r := sample()
	reg := New()
	a, err := reg.Generate(context.Background(), t.TempDir(), f, r)
	if err != nil {
		t.Fatal(err)
	}
	b, err := reg.Generate(context.Background(), t.TempDir(), f, r)
	if err != nil {
		t.Fatal(err)
	}
	if string(a.Content) != string(b.Content) || a.Path != b.Path {
		t.Fatalf("output not deterministic:\n%s\n---\n%s", a.Content, b.Content)
	}
}

func TestDepVersionStaysRedBelowFixed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fixed string
		cases []struct {
			name    string
			content string
			red     bool
		}
	}{
		{
			name:  "fixed 2.0",
			fixed: "2.0",
			cases: []struct {
				name    string
				content string
				red     bool
			}{
				{"vulnerable pinned", "requests==1.0\n", true},
				{"partial upgrade below fixed", "requests==1.5\n", true},
				{"fixed version", "requests==2.0\n", false},
				{"above fixed", "requests==2.1\n", false},
			},
		},
		{
			name:  "fixed 2.5",
			fixed: "2.5",
			cases: []struct {
				name    string
				content string
				red     bool
			}{
				{"patch below fixed", "requests==2.4.1\n", true},
				{"fixed version", "requests==2.5\n", false},
			},
		},
	} {
		test, err := New().Generate(context.Background(), "", finding.Finding{ID: "f-1"}, proof.Result{
			Reproducer: &proof.Reproducer{Kind: "dep-version", Files: map[string]string{
				"path": "requirements.txt", "package": "requests", "range": "0..1.0", "fixed": tc.fixed,
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range tc.cases {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(c.content), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "t.sh"), test.Content, 0o644); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("sh", "t.sh")
			cmd.Dir = dir
			out, err := cmd.CombinedOutput()
			if (err != nil) != c.red {
				t.Fatalf("%s/%s: red=%t want %t: %s", tc.name, c.name, err != nil, c.red, out)
			}
		}
	}
}

func TestDepVersionReadsExactPackage(t *testing.T) {
	test, err := New().Generate(context.Background(), "", finding.Finding{ID: "f-2"}, proof.Result{
		Reproducer: &proof.Reproducer{Kind: "dep-version", Files: map[string]string{
			"path": "requirements.txt", "package": "flask", "range": "0..1.0", "fixed": "2.1",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name    string
		content string
		red     bool
	}{
		{"vulnerable with similar package before", "flask-cors==4.0.1\nflask==1.0\n", true},
		{"comment mentions package", "# flask is great\nflask-cors==4.0.1\nflask==1.0\n", true},
		{"fixed with similar package in range", "flask-cors==1.5\nflask==2.5\n", false},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(c.content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "t.sh"), test.Content, 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "t.sh")
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if (err != nil) != c.red {
			t.Fatalf("%s: red=%t want %t: %s", c.name, err != nil, c.red, out)
		}
	}
}

// With no fixed version known an upgrade proves nothing: the test stays
// red and says to rescan.
func TestDepVersionNoFixedStaysRed(t *testing.T) {
	test, err := New().Generate(context.Background(), "", finding.Finding{ID: "f-3"}, proof.Result{
		Reproducer: &proof.Reproducer{Kind: "dep-version", Files: map[string]string{
			"path": "requirements.txt", "package": "a", "range": "0..1.2.0",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, content string
		red, rescan   bool
	}{
		{"flagged version still red", "a==1.2.0\n", true, false},
		{"upgrade above range stays red", "a==1.9.0\n", true, true},
		{"major upgrade stays red", "a==3.0.0\n", true, true},
		{"package removed", "b==1.0.0\n", false, false},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(c.content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "t.sh"), test.Content, 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "t.sh")
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if (err != nil) != c.red {
			t.Fatalf("%s: red=%t want %t: %s", c.name, err != nil, c.red, out)
		}
		if c.rescan && !strings.Contains(string(out), "rescan") {
			t.Fatalf("%s: output %q does not say to rescan", c.name, out)
		}
	}
}

func TestDepVersionNoFixedLockfileStaysRed(t *testing.T) {
	test, err := New().Generate(context.Background(), "", finding.Finding{ID: "f-4"}, proof.Result{
		Reproducer: &proof.Reproducer{Kind: "dep-version", Files: map[string]string{
			"path": "package-lock.json", "package": "a", "range": "0..1.2.0",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, content string
		red, rescan   bool
	}{
		{"flagged copy still red", `{"packages":{"node_modules/a":{"version":"1.2.0"}}}` + "\n", true, false},
		{"upgraded copy stays red", `{"packages":{"node_modules/a":{"version":"1.9.0"}}}` + "\n", true, true},
		{"package gone", `{"packages":{"node_modules/b":{"version":"1.0.0"}}}` + "\n", false, false},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(c.content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "t.sh"), test.Content, 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "t.sh")
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if (err != nil) != c.red {
			t.Fatalf("%s: red=%t want %t: %s", c.name, err != nil, c.red, out)
		}
		if c.rescan && !strings.Contains(string(out), "rescan") {
			t.Fatalf("%s: output %q does not say to rescan", c.name, out)
		}
	}
}

func TestMovedToAnotherFileStaysRed(t *testing.T) {
	cases := []struct {
		name     string
		origFile string
		origBody string
		movedTo  string
		moved    string
		cleaned  string
		f        finding.Finding
		r        proof.Result
	}{
		{
			name:     "secret-regex",
			origFile: "config/app.yml",
			origBody: "name: app\napi_key: AKIAIOSFODNN7EXAMPLE12\n",
			movedTo:  "config/other.yml",
			moved:    "name: app\n",
			cleaned:  "name: other\n",
			f: finding.Finding{
				ID:       "sec-move",
				RuleID:   "generic-api-key",
				Location: finding.Location{Path: "config/app.yml", StartLine: 2},
				Status:   finding.StatusConfirmed,
			},
			r: proof.Result{
				FindingID: "sec-move",
				Verdict:   proof.VerdictConfirmed,
				Reproducer: &proof.Reproducer{
					Kind:    "secret-regex",
					Command: []string{"grep", "-E", "[A-Z0-9]{20}", "config/app.yml"},
					Files: map[string]string{
						"path":    "config/app.yml",
						"pattern": "[A-Z0-9]{20}",
						"line":    "2",
					},
				},
			},
		},
		{
			name:     "pattern",
			origFile: "internal/db/query.go",
			origBody: "package db\nfunc run(u string) {\n\tdb.Exec(fmt.Sprintf(u))\n}\n",
			movedTo:  "internal/db/other.go",
			moved:    "package db\nfunc run(u string) {}\n",
			cleaned:  "package db\nfunc helper(u string) {}\n",
			f: finding.Finding{
				ID:       "pat-move",
				RuleID:   "sql-concat",
				Location: finding.Location{Path: "internal/db/query.go", StartLine: 3},
				Status:   finding.StatusConfirmed,
			},
			r: proof.Result{
				FindingID: "pat-move",
				Verdict:   proof.VerdictConfirmed,
				Reproducer: &proof.Reproducer{
					Kind:    "pattern",
					Command: []string{"grep", "-E", `fmt\.Sprintf`, "internal/db/query.go"},
					Files: map[string]string{
						"path":    "internal/db/query.go",
						"pattern": `fmt\.Sprintf`,
						"line":    "3",
					},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			origPath := filepath.Join(dir, tc.origFile)
			if err := os.MkdirAll(filepath.Dir(origPath), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(origPath, []byte(tc.origBody), 0o644); err != nil {
				t.Fatal(err)
			}

			test, err := New().Generate(context.Background(), dir, tc.f, tc.r)
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			scriptPath := filepath.Join(dir, test.Path)
			if err := os.MkdirAll(filepath.Dir(scriptPath), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(scriptPath, test.Content, 0o644); err != nil {
				t.Fatal(err)
			}

			// Cut flagged line from original file (keeping original file) and paste into another.
			if err := os.WriteFile(origPath, []byte(tc.moved), 0o644); err != nil {
				t.Fatal(err)
			}
			movedPath := filepath.Join(dir, tc.movedTo)
			if err := os.MkdirAll(filepath.Dir(movedPath), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(movedPath, []byte(tc.origBody), 0o644); err != nil {
				t.Fatal(err)
			}

			cmd := exec.Command("sh", test.Path)
			cmd.Dir = dir
			if out, err := cmd.CombinedOutput(); err == nil {
				t.Fatalf("expected script to stay red after moving line to %s, got green:\n%s", tc.movedTo, out)
			}

			// Remove flagged line from the other file too: now it should pass.
			if err := os.WriteFile(movedPath, []byte(tc.cleaned), 0o644); err != nil {
				t.Fatal(err)
			}
			cmd = exec.Command("sh", test.Path)
			cmd.Dir = dir
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("expected script to pass after fixing moved line: %v\n%s", err, out)
			}
		})
	}
}

func TestMovedLineWithDeletedSiblingStaysRed(t *testing.T) {
	dir := t.TempDir()
	origPath := filepath.Join(dir, "config", "app.yml")
	if err := os.MkdirAll(filepath.Dir(origPath), 0o755); err != nil {
		t.Fatal(err)
	}
	// Two matching lines; rank=1 gives allowed=1 in app.yml.
	if err := os.WriteFile(origPath, []byte("k1: AKIAIOSFODNN7EXAMPLE12\nk2: AKIAIOSFODNN7EXAMPLE34\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	f := finding.Finding{
		ID:       "sec-sib",
		RuleID:   "generic-api-key",
		Location: finding.Location{Path: "config/app.yml", StartLine: 1},
		Status:   finding.StatusConfirmed,
	}
	r := proof.Result{
		FindingID: "sec-sib",
		Verdict:   proof.VerdictConfirmed,
		Reproducer: &proof.Reproducer{
			Kind:    "secret-regex",
			Command: []string{"grep", "-E", "[A-Z0-9]{20}", "config/app.yml"},
			Files: map[string]string{
				"path":    "config/app.yml",
				"pattern": "[A-Z0-9]{20}",
				"line":    "1",
				"rank":    "1",
			},
		},
	}

	test, err := New().Generate(context.Background(), dir, f, r)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	scriptPath := filepath.Join(dir, test.Path)
	if err := os.MkdirAll(filepath.Dir(scriptPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scriptPath, test.Content, 0o644); err != nil {
		t.Fatal(err)
	}

	// Delete the allowed sibling from app.yml and move the flagged line to other.yml.
	if err := os.WriteFile(origPath, []byte("name: app\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config", "other.yml"), []byte("k1: AKIAIOSFODNN7EXAMPLE12\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("sh", test.Path)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("expected script to stay red when flagged line moved and sibling deleted, got green:\n%s", out)
	}
}

func TestPatternUnrelatedConstructElsewhereStaysGreen(t *testing.T) {
	dir := t.TempDir()
	origPath := filepath.Join(dir, "internal", "db", "query.go")
	if err := os.MkdirAll(filepath.Dir(origPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(origPath, []byte("package db\nfunc run(u string) {\n\tdb.Exec(fmt.Sprintf(\"SELECT %s\", u))\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	f := finding.Finding{
		ID:       "pat-unrel",
		RuleID:   "sql-concat",
		Location: finding.Location{Path: "internal/db/query.go", StartLine: 3},
		Status:   finding.StatusConfirmed,
	}
	r := proof.Result{
		FindingID: "pat-unrel",
		Verdict:   proof.VerdictConfirmed,
		Reproducer: &proof.Reproducer{
			Kind:    "pattern",
			Command: []string{"grep", "-E", `fmt\.Sprintf`, "internal/db/query.go"},
			Files: map[string]string{
				"path":    "internal/db/query.go",
				"pattern": `fmt\.Sprintf`,
				"line":    "3",
			},
		},
	}

	test, err := New().Generate(context.Background(), dir, f, r)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	scriptPath := filepath.Join(dir, test.Path)
	if err := os.MkdirAll(filepath.Dir(scriptPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scriptPath, test.Content, 0o644); err != nil {
		t.Fatal(err)
	}

	// Fix query.go and add an unrelated fmt.Sprintf in another file.
	if err := os.WriteFile(origPath, []byte("package db\nfunc run(u string) {\n\tdb.Exec(\"SELECT ?\", u)\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "internal", "db", "other.go"), []byte("package db\nfunc log(x string) string { return fmt.Sprintf(\"ok: %s\", x) }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("sh", test.Path)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("expected script to pass with unrelated fmt.Sprintf elsewhere: %v\n%s", err, out)
	}
}

func readGolden(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read golden %s: %v", name, err)
	}
	return string(b)
}

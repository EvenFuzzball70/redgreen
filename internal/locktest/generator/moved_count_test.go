package generator

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

// One of two identical flagged values is removed and the file renamed: the
// remaining copy is still in the project, so the test stays red.
func TestSecretTestStaysRedWhenRemainingCopyMoves(t *testing.T) {
	dir := t.TempDir()
	key := "AKIA" + "QZ5X6W7V8U9T0S1R"
	body := "name = \"x\"\nkey = \"" + key + "\"\nother = \"" + key + "\"\n"
	if err := os.WriteFile(filepath.Join(dir, "a.env"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	res := proof.Result{Reproducer: &proof.Reproducer{Kind: "secret-regex", Files: map[string]string{
		"path": "a.env", "pattern": "AKIA[0-9A-Z]{16}", "line": "2", "rank": "1",
	}}}
	test, err := New().Generate(context.Background(), dir, finding.Finding{ID: "f"}, res)
	if err != nil {
		t.Fatal(err)
	}
	// the flagged copy is fixed, the other copy moves with the file
	if err := os.WriteFile(filepath.Join(dir, "a.env"), []byte("name = \"x\"\nother = \""+key+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "a.env"), filepath.Join(dir, "moved.env")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "t.sh"), test.Content, 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "t.sh")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("moved copy passed as fixed: %s", out)
	}
}

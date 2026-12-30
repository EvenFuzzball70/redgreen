package sandbox

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSourceLineDoesNotFollowLinks(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "creds.txt"), []byte("GET /outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "routes.js"), []byte("app.get('/inside')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "creds.txt"), filepath.Join(dir, "file-link.js")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "dir-link")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}

	if line, err := sourceLine(dir, "routes.js", 1); err != nil || line != "app.get('/inside')" {
		t.Fatalf("regular file: %q, %v", line, err)
	}
	for _, rel := range []string{"file-link.js", "dir-link/creds.txt"} {
		if line, err := sourceLine(dir, rel, 1); err == nil {
			t.Errorf("%s returned %q from outside the project", rel, line)
		}
	}
}

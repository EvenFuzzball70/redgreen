package projectfile

import (
	"os"
	"path/filepath"
	"testing"
)

func link(t *testing.T, target, name string) {
	t.Helper()
	if err := os.Symlink(target, name); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
}

func TestReadRegularRefusesLinksOutOfTheProject(t *testing.T) {
	outside := t.TempDir()
	secret := filepath.Join(outside, "token.txt")
	if err := os.WriteFile(secret, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte("inside"), 0o644); err != nil {
		t.Fatal(err)
	}
	link(t, secret, filepath.Join(dir, "file-link"))
	link(t, outside, filepath.Join(dir, "dir-link"))

	if b, err := ReadRegular(dir, "app.js"); err != nil || string(b) != "inside" {
		t.Fatalf("regular file: %q, %v", b, err)
	}
	for _, rel := range []string{"file-link", "dir-link/token.txt", "../x", "/etc/passwd"} {
		if b, err := ReadRegular(dir, rel); err == nil {
			t.Errorf("%s read %q", rel, b)
		}
	}
}

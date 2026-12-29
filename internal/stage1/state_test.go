package stage1

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// An uncommitted edit must change the cache key, or a rescan after a fix
// returns the old findings.
func TestTreeStateFollowsEdits(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(".env", "KEY=abc")
	first := treeState(dir)

	write(".redgreen/cache/x.sarif", "{}")
	if treeState(dir) != first {
		t.Fatal("redgreen's own output changed the key")
	}
	write(".env", "KEY=")
	if treeState(dir) == first {
		t.Fatal("an edit did not change the key")
	}
}

// A rewrite that keeps the size and the modification time must still
// change the key, or a scan after the edit reuses the old findings.
func TestTreeStateFollowsContentWithSameSizeAndTime(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.env")
	if err := os.WriteFile(path, []byte("MODE=aaaa"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	first := treeState(dir)

	if err := os.WriteFile(path, []byte("MODE=bbbb"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if treeState(dir) == first {
		t.Fatal("same-size rewrite with the same mtime kept the key")
	}
}

// A link out of the project is fingerprinted as a link, so changing the
// file it points at does not change the key and is never read.
func TestTreeStateDoesNotReadThroughSymlinks(t *testing.T) {
	outside := t.TempDir()
	target := filepath.Join(outside, "notes.txt")
	if err := os.WriteFile(target, []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Symlink(target, filepath.Join(dir, "link.txt")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	first := treeState(dir)

	if err := os.WriteFile(target, []byte("two"), 0o644); err != nil {
		t.Fatal(err)
	}
	if treeState(dir) != first {
		t.Fatal("a change behind a symlink changed the key")
	}
}

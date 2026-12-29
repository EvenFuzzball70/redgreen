package generator

import (
	"os"
	"path/filepath"
	"testing"
)

// A link inside the project must not make the generator read a file outside
// it, since the generated test embeds what it reads.
func TestGeneratorReadsDoNotFollowLinks(t *testing.T) {
	outside := t.TempDir()
	target := filepath.Join(outside, "notes.txt")
	if err := os.WriteFile(target, []byte("pattern here\nother line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Symlink(target, filepath.Join(dir, "linked.txt")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "dirlink")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}

	if got := flaggedLine(dir, "linked.txt", 1); got != "" {
		t.Errorf("flaggedLine read through a file link: %q", got)
	}
	if got := flaggedLine(dir, "dirlink/notes.txt", 1); got != "" {
		t.Errorf("flaggedLine read through a directory link: %q", got)
	}
	if n := allowedMatches(dir, "linked.txt", "pattern", 0); n != 0 {
		t.Errorf("allowedMatches counted lines behind a link: %d", n)
	}
	if n := allowedFlat(dir, "dirlink/notes.txt", "pattern", 0); n != 0 {
		t.Errorf("allowedFlat counted lines behind a directory link: %d", n)
	}
	if n := allowedFlat(dir, "linked.txt", "pattern", 0); n != 0 {
		t.Errorf("allowedFlat counted lines behind a link: %d", n)
	}
}

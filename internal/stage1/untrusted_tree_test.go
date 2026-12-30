package stage1

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A large file must not keep its inline ignore live.
func TestNeutralizedTreeCoversLargeFiles(t *testing.T) {
	src, dir := t.TempDir(), t.TempDir()
	body := "#trivy:ignore:*\nresource {}\n" + strings.Repeat("# padding\n", 200_000)
	if err := os.WriteFile(filepath.Join(src, "main.tf"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := neutralizedTree(src, dir, []string{"trivy:ignore"})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(root, "main.tf"))
	if strings.Contains(string(got), "trivy:ignore") {
		t.Fatal("large file kept its marker")
	}
}

// Too large to rewrite means the scan cannot be trusted, so it fails.
func TestNeutralizedTreeRefusesHugeFiles(t *testing.T) {
	src, dir := t.TempDir(), t.TempDir()
	path := filepath.Join(src, "main.tf")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, maxSuppressionFile+1); err != nil {
		t.Fatal(err)
	}
	if _, err := neutralizedTree(src, dir, []string{"trivy:ignore"}); err == nil {
		t.Fatal("a file over the limit was skipped without an error")
	}
}

func TestGitleaksIgnoreDirectoryIsNotMasked(t *testing.T) {
	src := t.TempDir()
	if err := os.Mkdir(filepath.Join(src, ".gitleaksignore"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, m := range (&Runner{}).mounts(toolSpec{name: "gitleaks"}, src, t.TempDir(), t.TempDir()) {
		if m.Target == "/src/.gitleaksignore" {
			t.Fatalf("file mounted over a directory: %+v", m)
		}
	}
}

func TestMountArgsAllowColonInPath(t *testing.T) {
	got := mountArgs(Mount{Source: "/tmp/0", Target: "/src/k8s:prod.yaml", ReadOnly: true})
	want := []string{"--mount", "type=bind,source=/tmp/0,target=/src/k8s:prod.yaml,readonly"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("args = %q", got)
	}
	if got := mountArgs(Mount{Source: "/a", Target: "/src"}); strings.Join(got, " ") != "-v /a:/src" {
		t.Fatalf("plain args = %q", got)
	}
}

// A link to a directory cannot take a file mount either, while a link that
// only resolves inside the container must still be masked.
func TestGitleaksIgnoreLinks(t *testing.T) {
	for target, masked := range map[string]bool{".": false, "/src/real-ignore": true} {
		src := t.TempDir()
		if err := os.Symlink(target, filepath.Join(src, ".gitleaksignore")); err != nil {
			t.Fatal(err)
		}
		got := false
		for _, m := range (&Runner{}).mounts(toolSpec{name: "gitleaks"}, src, t.TempDir(), t.TempDir()) {
			got = got || m.Target == "/src/.gitleaksignore"
		}
		if got != masked {
			t.Errorf("link to %s: masked = %v, want %v", target, got, masked)
		}
	}
}

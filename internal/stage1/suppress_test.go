package stage1

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNeutralizedTreeBreaksInlineIgnores(t *testing.T) {
	src, dir := t.TempDir(), t.TempDir()
	for name, body := range map[string]string{
		"main.tf":  "#trivy:ignore:*\n#tfsec:ignore:x\nresource {}\n",
		"clean.tf": "resource {}\n",
	} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root, err := neutralizedTree(src, dir, []string{"trivy:ignore", "tfsec:ignore"})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(root, "main.tf"))
	if string(got) != "#trivy-ignore:*\n#tfsec-ignore:x\nresource {}\n" {
		t.Fatalf("copy: %q", got)
	}
	got, _ = os.ReadFile(filepath.Join(root, "clean.tf"))
	if string(got) != "resource {}\n" {
		t.Fatalf("clean copy: %q", got)
	}
}

// A marker without a colon, such as checkov's annotation key, must be broken too.
func TestNeutralizedTreeBreaksSlashMarkers(t *testing.T) {
	src, dir := t.TempDir(), t.TempDir()
	body := "metadata:\n  annotations:\n    checkov.io/skip1: CKV_K8S_20=x\n"
	if err := os.WriteFile(filepath.Join(src, "pod.yaml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := neutralizedTree(src, dir, []string{"checkov.io/skip"})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(root, "pod.yaml"))
	if strings.Contains(string(got), "checkov.io/skip") {
		t.Fatalf("marker still live: %q", got)
	}
}

// Project files cannot make the scan fail by their number. Each marked file
// used to need its own mount, and past 200 the tool was skipped.
func TestNeutralizedTreeHasNoFileLimit(t *testing.T) {
	src, dir := t.TempDir(), t.TempDir()
	const n = 250
	for i := 0; i < n; i++ {
		body := fmt.Sprintf("#trivy:ignore:*\nresource %d {}\n", i)
		if err := os.WriteFile(filepath.Join(src, fmt.Sprintf("m%03d.tf", i)), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root, err := neutralizedTree(src, dir, []string{"trivy:ignore"})
	if err != nil {
		t.Fatalf("many marked files: %v", err)
	}
	for i := 0; i < n; i++ {
		got, _ := os.ReadFile(filepath.Join(root, fmt.Sprintf("m%03d.tf", i)))
		if strings.Contains(string(got), "trivy:ignore") {
			t.Fatalf("file %d still has the marker", i)
		}
	}
}

// A config file reached through a symlink keeps its ignore only if the copy
// is neutralized too: the symlink's name is .tf, its target is not.
func TestNeutralizedTreeFollowsSymlinkedConfig(t *testing.T) {
	src, dir := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "real.json"), []byte("#trivy:ignore:*\n{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real.json", filepath.Join(src, "main.tf")); err != nil {
		t.Fatal(err)
	}
	root, err := neutralizedTree(src, dir, []string{"trivy:ignore"})
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(filepath.Join(root, "main.tf"))
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("symlinked config still a link: %v", info.Mode())
	}
	got, _ := os.ReadFile(filepath.Join(root, "main.tf"))
	if strings.Contains(string(got), "trivy:ignore") {
		t.Fatalf("marker still live through the link: %q", got)
	}
}

// A link that leaves the project is not followed, so the host file cannot
// reach the scan through it.
func TestNeutralizedTreeIgnoresLinksOutsideProject(t *testing.T) {
	src, dir, outside := t.TempDir(), t.TempDir(), t.TempDir()
	host := filepath.Join(outside, "host.tf")
	if err := os.WriteFile(host, []byte("#trivy:ignore:*\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(host, filepath.Join(src, "main.tf")); err != nil {
		t.Fatal(err)
	}
	root, err := neutralizedTree(src, dir, []string{"trivy:ignore"})
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(filepath.Join(root, "main.tf"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("link outside the project was replaced by a copy: %v", info.Mode())
	}
}

// trivy does not follow links, so a link to a file inside the project must
// become a regular copy or its contents vanish from the scan.
func TestNeutralizedTreeMaterializesFileLinks(t *testing.T) {
	src, dir := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "real.tf"), []byte("resource {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real.tf", filepath.Join(src, "main.json")); err != nil {
		t.Fatal(err)
	}
	root, err := neutralizedTree(src, dir, []string{"trivy:ignore"})
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(filepath.Join(root, "main.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("link to a project file was kept as a link: %v", info.Mode())
	}
}

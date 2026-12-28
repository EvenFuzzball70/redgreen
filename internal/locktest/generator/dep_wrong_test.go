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

// runDepLock generates the dep-version test for files and runs it in a
// directory holding only the files given. It reports whether the test is
// red, or the generation error.
func runDepLock(t *testing.T, files map[string]string, rep map[string]string) (bool, error) {
	t.Helper()
	files0 := map[string]string{"package": "a", "range": "0..1.0.0", "fixed": "2.0.2"}
	for k, v := range rep {
		files0[k] = v
	}
	test, err := New().Generate(context.Background(), "", finding.Finding{ID: "f"},
		proof.Result{Reproducer: &proof.Reproducer{Kind: "dep-version", Files: files0}})
	if err != nil {
		return false, err
	}
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "t.sh"), test.Content, 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "t.sh")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Logf("output: %s", out)
	}
	return err != nil, nil
}

// A pre-release is below its release (PEP 440 and semver alike), and
// pre-releases of one release sort by their number.
func TestDepScriptPrereleaseOrder(t *testing.T) {
	for _, c := range []struct {
		name, file, content, fixed, pinnedRange string
		red                                     bool
	}{
		{"requirements rc1 below release", "requirements.txt", "a==2.0.0rc1\n", "2.0.0", "0..2.0.0rc1", true},
		{"lock rc1 below release", "package-lock.json", `{"packages": {"node_modules/a": {"version": "2.0.0rc1"}}}`, "2.0.0", "0..2.0.0rc1", true},
		{"rc9 below rc10", "requirements.txt", "a==2.0.0rc9\n", "2.0.0rc10", "0..2.0.0rc9", true},
		{"rc10 at its fix", "requirements.txt", "a==2.0.0rc10\n", "2.0.0rc10", "0..2.0.0rc9", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			red, err := runDepLock(t, map[string]string{c.file: c.content},
				map[string]string{"path": c.file, "fixed": c.fixed, "range": c.pinnedRange})
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			if red != c.red {
				t.Fatalf("red = %t, want %t", red, c.red)
			}
		})
	}
}

// A lockfile moved out of place is not a fix: the test stays red.
func TestDepScriptMissingManifestStaysRed(t *testing.T) {
	for _, file := range []string{"package-lock.json", "requirements.txt", "package.json", "go.mod"} {
		t.Run(file, func(t *testing.T) {
			red, err := runDepLock(t, nil, map[string]string{"path": file, "fixed": "2.0.2"})
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			if !red {
				t.Fatal("missing manifest passed as fixed")
			}
		})
	}
}

// Minified JSON and nested v1 dependencies are still judged.
func TestDepScriptLockfileShapes(t *testing.T) {
	for _, c := range []struct {
		name, content string
		red           bool
	}{
		{"minified v2 copy below fix", `{"packages":{"":{},"node_modules/a":{"version":"2.0.0"}}}` + "\n", true},
		{"minified v2 copy at fix", `{"packages":{"":{},"node_modules/a":{"version":"2.0.2"}}}` + "\n", false},
		{"minified v1 nested copy below fix", `{"dependencies":{"b":{"version":"1.0.0","dependencies":{"a":{"version":"2.0.0"}}}}}` + "\n", true},
		{"pretty v1 nested copy below fix", "{\n  \"dependencies\": {\n    \"b\": {\n      \"version\": \"1.0.0\",\n      \"dependencies\": {\n        \"a\": {\n          \"version\": \"2.0.0\"\n        }\n      }\n    }\n  }\n}\n", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			red, err := runDepLock(t, map[string]string{"package-lock.json": c.content},
				map[string]string{"path": "package-lock.json"})
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			if red != c.red {
				t.Fatalf("red = %t, want %t", red, c.red)
			}
		})
	}
}

// An overrides entry is not the direct pin.
func TestDepScriptPackageJSONOverrides(t *testing.T) {
	for _, c := range []struct {
		name, content string
		red           bool
	}{
		{"override at fix, direct pin below", `{"overrides":{"a":"2.0.2"},"dependencies":{"a":"2.0.0"}}` + "\n", true},
		{"pretty override first", "{\n  \"overrides\": {\n    \"a\": \"2.0.2\"\n  },\n  \"dependencies\": {\n    \"a\": \"2.0.0\"\n  }\n}\n", true},
		{"override below, direct pin at fix", `{"overrides":{"a":"2.0.0"},"dependencies":{"a":"2.0.2"}}` + "\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			red, err := runDepLock(t, map[string]string{"package.json": c.content},
				map[string]string{"path": "package.json"})
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			if red != c.red {
				t.Fatalf("red = %t, want %t", red, c.red)
			}
		})
	}
}

// A versioned replace applies only to the version it names; the effective
// version is the replacement's.
func TestDepScriptGoModVersionedReplace(t *testing.T) {
	for _, c := range []struct {
		name, content string
		red           bool
	}{
		{"replaced version to a fixed one", "require a v1.0.0\nreplace a v1.0.0 => a v2.1.0\n", false},
		{"replace names another version", "replace a v1.0.0 => a v0.1.0\nrequire a v2.5.0\n", false},
		{"replace of the pinned version stays vulnerable", "require a v1.0.0\nreplace a v1.0.0 => a v1.5.0\n", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			red, err := runDepLock(t, map[string]string{"go.mod": c.content},
				map[string]string{"path": "go.mod"})
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			if red != c.red {
				t.Fatalf("red = %t, want %t", red, c.red)
			}
		})
	}
}

// A fixed version may have the same leading v as Go module pins. Normalize
// each fixed version before the generated shell compares it with a pin.
func TestDepScriptLeadingVFixedVersions(t *testing.T) {
	for _, c := range []struct {
		name, file, content, fixed, fixedVersions, affected string
		red                                                 bool
	}{
		{"go pin at v-prefixed fix", "go.mod", "require a v0.3.8\n", "v0.3.8", "", "0..0.3.8", false},
		{"go pin below v-prefixed fix", "go.mod", "require a v0.3.7\n", "v0.3.8", "", "0..0.3.6", true},
		{"go pin at unprefixed fix", "go.mod", "require a v0.3.8\n", "0.3.8", "", "0..0.3.8", false},
		{"go pin at prefixed prerelease fix", "go.mod", "require a v0.3.8-rc.1\n", "v0.3.8-rc.1", "", "0..0.3.8", false},
		{"lockfile pin at v-prefixed fix", "package-lock.json", `{"packages":{"node_modules/a":{"version":"0.3.8"}}}`, "v0.3.8", "", "0..0.3.8", false},
		{"lockfile pin at earlier release line", "package-lock.json", `{"packages":{"node_modules/a":{"version":"0.3.8"}}}`, "2.0.2", "v0.3.8,2.0.2", "0..0.3.8", false},
		{"lockfile both versions at fixes", "package-lock.json", `{"packages":{"node_modules/a":{"version":"0.3.8"},"node_modules/b/node_modules/a":{"version":"2.0.2"}}}`, "v2.0.2", "0.3.8,v2.0.2", "0..0.3.8", false},
		{"lockfile nested copy below its fix", "package-lock.json", `{"packages":{"node_modules/a":{"version":"0.3.8"},"node_modules/b/node_modules/a":{"version":"2.0.1"}}}`, "v2.0.2", "v0.3.8,v2.0.2", "0..0.3.8", true},
		{"invalid double prefix leaves affected range", "go.mod", "require a v0.3.8\n", "vv0.3.8", "", "0..0.3.8", true},
		{"invalid list leaves conservative fallback", "package-lock.json", `{"packages":{"node_modules/a":{"version":"0.3.8"}}}`, "2.0.2", "v0.3.8,vnot-a-version", "0..0.3.8", true},
		{"empty list entry leaves conservative fallback", "package-lock.json", `{"packages":{"node_modules/a":{"version":"0.3.8"}}}`, "2.0.2", "v0.3.8,,v2.0.2", "0..0.3.8", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			red, err := runDepLock(t, map[string]string{c.file: c.content}, map[string]string{
				"path": c.file, "fixed": c.fixed, "fixedVersions": c.fixedVersions, "range": c.affected,
			})
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			if red != c.red {
				t.Fatalf("red = %t, want %t", red, c.red)
			}
		})
	}
}

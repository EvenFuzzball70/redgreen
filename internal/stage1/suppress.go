package stage1

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	// maxSuppressionFile bounds the memory one configuration file may take.
	// A larger file cannot be checked, so the tool fails rather than skip it.
	maxSuppressionFile = 32 << 20
	// maxSuppressedFiles bounds the extra mounts one scan may need.
	maxSuppressedFiles = 200
)

// neutralizedMounts copies every configuration file that holds one of the
// markers into dir with the marker broken, keeping line numbers, and returns
// the mounts that lay each copy over the original.
func neutralizedMounts(src, dir string, markers []string) ([]Mount, error) {
	if err := os.Chmod(dir, 0o755); err != nil {
		return nil, err
	}
	var mounts []Mount
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // the scanner cannot read it either
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == stateDir {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !takesInlineIgnore(d.Name()) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if info.Size() > maxSuppressionFile {
			return fmt.Errorf("%s is too large to check for inline ignores", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		clean := data
		for _, m := range markers {
			clean = bytes.ReplaceAll(clean, []byte(m), []byte(strings.Replace(m, ":", "-", 1)))
		}
		if bytes.Equal(clean, data) {
			return nil
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if len(mounts) == maxSuppressedFiles {
			return fmt.Errorf("cannot turn off the inline ignore in %s", rel)
		}
		out := filepath.Join(dir, strconv.Itoa(len(mounts)))
		if err := os.WriteFile(out, clean, 0o644); err != nil {
			return err
		}
		mounts = append(mounts, Mount{Source: out, Target: "/src/" + filepath.ToSlash(rel), ReadOnly: true})
		return nil
	})
	return mounts, err
}

func takesInlineIgnore(name string) bool {
	l := strings.ToLower(name)
	if strings.HasPrefix(l, "dockerfile") || strings.HasPrefix(l, "containerfile") {
		return true
	}
	switch filepath.Ext(l) {
	case ".tf", ".tofu", ".hcl", ".yaml", ".yml", ".tpl", ".bicep", ".dockerfile", ".containerfile":
		return true
	}
	return false
}

package stage1

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// maxSuppressionFile bounds the memory one configuration file may take.
// A larger file cannot be checked, so the tool fails rather than skip it.
const maxSuppressionFile = 32 << 20

// neutralizedTree copies src into dir/tree for a scanner whose inline ignore
// markers no flag turns off, and returns that copy's path to mount as /src.
// A configuration file holding a marker is written with the marker broken,
// keeping line numbers. Other files are hard-linked, so the copy costs little
// whatever the file count. A symlink to a file inside src is replaced by a
// copy of that file. Other symlinks are recreated as they are.
func neutralizedTree(src, dir string, markers []string) (string, error) {
	root := filepath.Join(dir, "tree")
	if err := os.Mkdir(root, 0o755); err != nil {
		return "", err
	}
	realSrc, err := filepath.EvalSymlinks(src)
	if err != nil {
		return "", err
	}
	err = filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d == nil {
			return nil // the scanner cannot read it either
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		out := filepath.Join(root, rel)
		switch {
		case d.IsDir():
			if rel == "." {
				return nil
			}
			return os.Mkdir(out, 0o755)
		case d.Type()&fs.ModeSymlink != 0:
			return copyLink(path, out, realSrc, markers)
		case d.Type().IsRegular():
			return copyFile(path, out, markers, takesInlineIgnore(d.Name()))
		}
		return nil
	})
	return root, err
}

// copyFile writes the copy of one regular file. Only configuration files are
// read, since only they can carry a marker that a scanner honours.
func copyFile(path, out string, markers []string, configFile bool) error {
	if configFile {
		info, err := os.Stat(path)
		if err == nil && info.Size() > maxSuppressionFile {
			return fmt.Errorf("%s is too large to check for inline ignores", path)
		}
		if data, err := os.ReadFile(path); err == nil {
			if clean, changed := breakMarkers(data, markers); changed {
				return os.WriteFile(out, clean, 0o644)
			}
		}
	}
	return linkOrCopy(path, out)
}

// copyLink recreates a symlink. A link to a regular file inside src becomes a
// copy of that file, since trivy does not follow links and would skip it. The
// copy is neutralized when either name takes inline ignores, so a marker
// cannot come back through the link. Other links are recreated as they are.
func copyLink(path, out, realSrc string, markers []string) error {
	if target, ok := regularTargetInside(path, realSrc); ok {
		config := takesInlineIgnore(filepath.Base(path)) || takesInlineIgnore(filepath.Base(target))
		return copyFile(target, out, markers, config)
	}
	link, err := os.Readlink(path)
	if err != nil {
		return nil
	}
	return os.Symlink(link, out)
}

// regularTargetInside resolves a link and reports its target when that is a
// regular file inside the project root realSrc.
func regularTargetInside(path, realSrc string) (string, bool) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(realSrc, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	return resolved, true
}

// linkOrCopy hard-links src to dst, falling back to a byte copy when the
// link cannot be made, for example across volumes.
func linkOrCopy(src, dst string) error {
	if os.Link(src, dst) == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return nil // the scanner cannot read it either
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}

// breakMarkers returns data with every marker broken, and whether any was found.
func breakMarkers(data []byte, markers []string) ([]byte, bool) {
	clean := data
	for _, m := range markers {
		clean = bytes.ReplaceAll(clean, []byte(m), []byte(brokenMarker(m)))
	}
	return clean, !bytes.Equal(clean, data)
}

// brokenMarker spells a marker so that no scanner reads it as one: the first
// ':' or '/' becomes '-', and a marker with neither gets a dash after its
// first letter.
func brokenMarker(m string) string {
	if i := strings.IndexAny(m, ":/"); i >= 0 {
		return m[:i] + "-" + m[i+1:]
	}
	return m[:1] + "-" + m[1:]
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

// Package projectfile reads files from a scanned project on the host without
// following links out of it.
package projectfile

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ReadRegular returns the content of the regular file at rel under dir. It
// refuses paths that leave dir and any path with a symlink below dir, so a
// link inside the project cannot point the read at ~/.ssh or similar.
func ReadRegular(dir, rel string) ([]byte, error) {
	full, err := Resolve(dir, rel)
	if err != nil {
		return nil, err
	}
	fi, err := os.Lstat(full)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", rel)
	}
	return os.ReadFile(full)
}

// Resolve joins rel onto dir and checks that every component below dir is a
// real directory or the final regular file, not a link.
func Resolve(dir, rel string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(strings.TrimLeft(filepath.ToSlash(rel), "/")))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q is outside the project", rel)
	}
	cur := dir
	for _, part := range strings.Split(clean, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			return "", err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%s is or sits under a symlink", rel)
		}
	}
	return cur, nil
}

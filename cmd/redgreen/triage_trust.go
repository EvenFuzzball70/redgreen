package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Munawarhussain729/redgreen/internal/scrub"
	"github.com/Munawarhussain729/redgreen/internal/usercache"
)

// triage records a digest of the triaged.json it writes in redgreen's user
// cache, outside every project. A report applies triage only when the file
// still matches that digest, so a triaged.json committed in a scanned
// project cannot set a status or severity.
func triageDigestPath(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	// one project, one record, however its path was spelled
	if abs, err = filepath.EvalSymlinks(abs); err != nil {
		return "", err
	}
	root, err := usercache.Root()
	if err != nil {
		return "", err
	}
	key := sha256.Sum256([]byte(abs))
	return filepath.Join(root, "triage-digests", hex.EncodeToString(key[:])), nil
}

func digestOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// recordTriage remembers the digest of the triaged.json just written for dir.
// Without a user cache there is nowhere to keep it, so triage still succeeds
// and reports leave its results out.
func recordTriage(dir string, data []byte) error {
	path, err := triageDigestPath(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "triage: reports will not include these results:", scrub.Line(err.Error()))
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(digestOf(data)), 0o600)
}

// triageTrusted reports whether data is the triaged.json this machine last
// wrote for dir. Without a recorded digest, nothing is trusted.
func triageTrusted(dir string, data []byte) bool {
	path, err := triageDigestPath(dir)
	if err != nil {
		return false
	}
	recorded, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return string(recorded) == digestOf(data)
}

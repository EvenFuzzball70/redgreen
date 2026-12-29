package stage1

import (
	"context"
	"errors"
	"os"
	"testing"
)

// modeDocker records whether the scratch mounts are private to the user.
type modeDocker struct {
	bad []string
}

func (m *modeDocker) ImageDigest(context.Context, string) (string, error) { return "sha", nil }

func (m *modeDocker) Run(_ context.Context, opts RunOptions) error {
	for _, mt := range opts.Mounts {
		if mt.Target != "/out" && mt.Target != "/cache" {
			continue
		}
		fi, err := os.Stat(mt.Source)
		if err != nil {
			return err
		}
		if fi.Mode().Perm()&0o077 != 0 {
			m.bad = append(m.bad, mt.Target+" "+fi.Mode().Perm().String())
		}
	}
	return errors.New("no report")
}

func TestScratchDirsAreNotWorldWritable(t *testing.T) {
	t.Setenv("REDGREEN_CACHE_DIR", t.TempDir())
	d := &modeDocker{}
	dir := t.TempDir()
	if _, err := NewRunner(d, NewCache(t.TempDir())).Run(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	if len(d.bad) > 0 {
		t.Fatalf("scratch mounts open to other users: %v", d.bad)
	}
}

package stage1

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

func TestCacheKey(t *testing.T) {
	tests := []struct {
		name                              string
		commit, tool, version, digest     string
		commit2, tool2, version2, digest2 string
		equal                             bool
	}{
		{"identical", "c", "t", "v", "d", "c", "t", "v", "d", true},
		{"commit differs", "c1", "t", "v", "d", "c2", "t", "v", "d", false},
		{"tool differs", "c", "t1", "v", "d", "c", "t2", "v", "d", false},
		{"version differs", "c", "t", "v1", "d", "c", "t", "v2", "d", false},
		{"digest differs", "c", "t", "v", "d1", "c", "t", "v", "d2", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k1 := Key(tt.commit, tt.tool, tt.version, tt.digest)
			k2 := Key(tt.commit2, tt.tool2, tt.version2, tt.digest2)
			if (k1 == k2) != tt.equal {
				t.Errorf("Key equality = %v, want %v", k1 == k2, tt.equal)
			}
		})
	}
}

func TestCacheStoreLoad(t *testing.T) {
	c := NewCache(t.TempDir())
	in := []finding.Finding{
		{
			Tool:     "gitleaks",
			RuleID:   "r1",
			Message:  "m",
			Severity: finding.SeverityHigh,
			Location: finding.Location{Path: "a.go", StartLine: 2},
		},
	}

	if _, ok := c.Load("commit1", "gitleaks", "v1", "sha256:d"); ok {
		t.Fatal("unexpected cache hit before Store")
	}
	if err := c.Store("commit1", "gitleaks", "v1", "sha256:d", in); err != nil {
		t.Fatalf("Store: %v", err)
	}
	got, ok := c.Load("commit1", "gitleaks", "v1", "sha256:d")
	if !ok {
		t.Fatal("cache miss after Store")
	}
	if len(got) != 1 || got[0].RuleID != "r1" || got[0].Severity != finding.SeverityHigh {
		t.Fatalf("round trip changed findings: %+v", got)
	}
	if got[0].Tool != "gitleaks" {
		t.Fatalf("tool name not restored: %s", got[0].Tool)
	}

	// a different commit must miss
	if _, ok := c.Load("commit2", "gitleaks", "v1", "sha256:d"); ok {
		t.Fatal("cache hit for different commit")
	}
	// a different digest must miss
	if _, ok := c.Load("commit1", "gitleaks", "v1", "sha256:other"); ok {
		t.Fatal("cache hit for different digest")
	}
}

func TestCacheLoadFreshMaxAge(t *testing.T) {
	c := NewCache(t.TempDir())
	if err := c.Store("c", "trivy", "v1", "d", nil); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(c.dir, "trivy-"+Key("c", "trivy", "v1", "d")+".sarif")
	now := time.Now()
	if err := os.Chtimes(p, now, now); err != nil {
		t.Fatal(err)
	}

	if _, ok := c.LoadFresh("c", "trivy", "v1", "d", now.Add(23*time.Hour), 24*time.Hour); !ok {
		t.Fatal("cache miss before max age")
	}
	if _, ok := c.LoadFresh("c", "trivy", "v1", "d", now.Add(24*time.Hour), 24*time.Hour); ok {
		t.Fatal("cache hit at max age")
	}
	if _, ok := c.LoadFresh("c", "trivy", "v1", "d", now.Add(48*time.Hour), 0); !ok {
		t.Fatal("unbounded LoadFresh should keep entry")
	}
}

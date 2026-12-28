package sandbox

import (
	"fmt"
	"path/filepath"

	"github.com/Munawarhussain729/redgreen/internal/locktest/store"
)

// Target is one suspected finding to replay.
type Target struct {
	FindingID string
	Path      string
	Line      int
	RuleID    string
}

// Candidates returns the findings the prove stage left as suspected: the
// auth rules, which no oracle can confirm statically.
func Candidates(dir string) ([]Target, error) {
	recs, err := store.Load(filepath.Join(dir, ".redgreen", "proofs.json"))
	if err != nil {
		return nil, fmt.Errorf("read proofs (run prove first): %w", err)
	}
	var out []Target
	for _, rec := range recs {
		if rec.Result.Oracle != "suspect" {
			continue
		}
		out = append(out, Target{
			FindingID: rec.Finding.ID,
			Path:      rec.Finding.Location.Path,
			Line:      rec.Finding.Location.StartLine,
			RuleID:    rec.Finding.RuleID,
		})
	}
	return out, nil
}

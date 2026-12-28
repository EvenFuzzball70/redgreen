package generator

import (
	"context"
	"fmt"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/locktest"
	"github.com/Munawarhussain729/redgreen/internal/proof"
	"github.com/Munawarhussain729/redgreen/internal/scrub"
)

type pattern struct{}

func (pattern) Supports(r proof.Reproducer) bool { return r.Kind == "pattern" }

func (g pattern) Generate(_ context.Context, dir string, f finding.Finding, res proof.Result) (locktest.Test, error) {
	r := parseRecipe(*res.Reproducer)
	if r.path == "" {
		r.path = f.Location.Path
	}
	if r.path == "" {
		return locktest.Test{}, fmt.Errorf("finding %s: pattern has no file", f.ID)
	}
	if r.pattern == "" {
		r.pattern = f.RuleID
	}
	if r.pattern == "" {
		return locktest.Test{}, fmt.Errorf("finding %s: pattern has no construct", f.ID)
	}
	// a proof written before secret scrubbing can carry the value itself;
	// refuse it rather than write the value into a test
	if scrub.Contains(r.pattern) {
		return locktest.Test{}, fmt.Errorf("finding %s: proof holds a secret value from an older redgreen; run prove again", f.ID)
	}
	expected := fmt.Sprintf("construct still present: %s", strings.TrimSpace(r.pattern))
	allowed := allowedMatches(dir, r.path, r.pattern, r.rank)
	movedPattern, movedFixed, allowedMoved := r.pattern, false, allowed
	if line := flaggedLine(dir, r.path, r.line); line != "" {
		movedPattern, movedFixed = line, true
		allowedMoved = allowedFixed(dir, r.path, line, r.rank)
	}
	content := presentScript(f.ID, "pattern", r.path, r.pattern, movedPattern, movedFixed, allowed, allowedFlat(dir, r.path, r.pattern, r.rank), allowedMoved, matchesElsewhere(dir, r.path, movedPattern, movedFixed), res.Reproducer.Command, expected)
	t := locktest.Test{
		Path:    testName(f, "pattern"),
		Content: []byte(content),
	}
	t.RunCmd = runCmd(t)
	return t, nil
}

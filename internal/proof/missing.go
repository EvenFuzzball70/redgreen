package proof

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

// errFound stops a project walk once the wanted text turns up.
var errFound = errors.New("found")

// fileHolds reports whether any regular file under dir, other than rel, has
// lines that has accepts. The walk skips .git and .redgreen (scan output
// holds redacted copies of the findings) and does not follow symlinks.
func fileHolds(dir, rel string, has func(lines []string) bool) (bool, error) {
	skip := filepath.Clean(rel)
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != dir && (d.Name() == ".git" || d.Name() == ".redgreen") {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		r, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		if filepath.Clean(r) == skip {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > maxSourceRead {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if has(strings.Split(string(data), "\n")) {
			return errFound
		}
		return nil
	})
	if errors.Is(err, errFound) {
		return true, nil
	}
	return false, err
}

// missingSecret decides a secret finding whose reported file is gone. The
// file may have been renamed or moved, and the value with it, so the value's
// shape is searched for across the project. Only when nothing credential-like
// remains anywhere is the finding refuted. That holds for the working tree
// only: a value deleted here may still sit in git history and needs rotating.
func missingSecret(res Result, dir, path string, f finding.Finding) Result {
	ruleRe := secretRulePatterns[f.RuleID]
	moved, err := fileHolds(dir, path, func(lines []string) bool {
		return secretLine(lines, f.RuleID, ruleRe) > 0
	})
	switch {
	case err != nil:
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("%s is missing and the project cannot be searched: %v", path, err)
	case moved:
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("%s is missing, but a credential-looking value remains elsewhere in the project", path)
	default:
		res.Verdict = VerdictRefuted
		res.Evidence = fmt.Sprintf("%s no longer exists, and no credential-looking value remains in the project", path)
	}
	return res
}

// findingAnchors returns the code a pattern finding names: the scanner's
// snippet when it has one, else the code its message quotes; the flag says
// which.
func findingAnchors(f finding.Finding) ([]string, bool) {
	if snippet := strings.TrimSpace(f.Properties["snippet"]); snippet != "" {
		return snippetLines(snippet), true
	}
	return patternAnchors(f.Message), false
}

// missingPattern decides a pattern finding whose reported file is gone. The
// flagged code may have been renamed with its file, so the anchors are
// searched across the project; if they all still appear in one file, the
// finding is inconclusive rather than refuted.
func missingPattern(res Result, dir, path string, f finding.Finding) Result {
	anchors, _ := findingAnchors(f)
	if len(anchors) == 0 {
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("the %s report carries no construct to re-check", f.RuleID)
		return res
	}
	moved, err := fileHolds(dir, path, func(lines []string) bool {
		for _, a := range anchors {
			if !anyLineMatches(spacedPattern(a), lines) {
				return false
			}
		}
		return true
	})
	switch {
	case err != nil:
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("%s is missing and the project cannot be searched: %v", path, err)
	case moved:
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("%s is missing, but the flagged code still appears in another file", path)
	default:
		res.Verdict = VerdictRefuted
		res.Evidence = fmt.Sprintf("%s no longer exists, and the flagged code appears nowhere in the project", path)
	}
	return res
}

func anyLineMatches(re *regexp.Regexp, lines []string) bool {
	for _, ln := range lines {
		if re.MatchString(ln) {
			return true
		}
	}
	return false
}

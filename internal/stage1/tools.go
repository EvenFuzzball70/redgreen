package stage1

import (
	"strings"
	"time"
)

// toolSpec describes one stage-1 scanner: the image to run, the CLI
// args that make it emit SARIF into /out, and whether it genuinely
// needs network access.
type toolSpec struct {
	name    string
	image   string
	args    []string
	network bool     // see per-tool comments
	env     []string // extra container env on top of HOME=/tmp
	// rules mounts redgreen's own rules and configs read-only at /rules.
	// Their version joins the cache key, see rulesVersion.
	rules bool
	// neutralize lists inline suppression markers that no flag turns off.
	// Files holding one are replaced by a copy with the marker broken.
	neutralize []string
	// registry pins opengrep's registry ruleset on the host and mounts it
	// at registryMount, see registry.go. Its digest joins the cache key.
	registry bool
	// cacheMaxAge limits how long cached findings stay valid; advisory
	// tools need a fresh vulnerability database.
	cacheMaxAge time.Duration
	empty       string // error text that means there was nothing to scan
	// appliesTo reports whether the tree has anything this tool checks. A
	// nil appliesTo means the tool always runs.
	appliesTo func(root string) bool
}

// version approximates the tool version by the image tag; the image
// digest in the cache key catches tagless or mutable images anyway.
func (t toolSpec) version() string {
	if i := strings.LastIndex(t.image, ":"); i > strings.LastIndex(t.image, "/") {
		return t.image[i+1:]
	}
	return "latest"
}

// The source tree is always mounted read-only at /src and a fresh
// scratch dir writable at /out. Scanners that exit non-zero on findings
// (gitleaks, osv-scanner) get a flag to keep exit 0; for the rest a
// failed run only counts as skipped when no report is produced.
var tools = []toolSpec{
	{
		name:  "gitleaks",
		image: "zricethezav/gitleaks:v8.18.4",
		// secrets scan is fully offline; --redact keeps cleartext out of
		// the report we cache and forward. The config and
		// --ignore-gitleaks-allow keep the project's own allowlists and
		// inline gitleaks:allow comments from hiding a secret.
		rules: true,
		args: []string{
			"detect", "--source", "/src", "--no-git",
			"--config", "/rules/" + gitleaksFile, "--ignore-gitleaks-allow",
			"--report-format", "sarif", "--report-path", "/out/gitleaks.sarif",
			"--exit-code", "0", "--redact",
		},
	},
	{
		name:  "trivy",
		image: "aquasec/trivy:0.58.0",
		// needs network on the first run to pull the vulnerability DB;
		// the DB lands in a persistent cache mount so later runs stay
		// fast, and air-gapped runs can pre-seed that dir instead
		network: true,
		args: []string{
			"fs", "--scanners", "vuln,secret,config",
			"--format", "sarif", "--output", "/out/trivy.sarif",
			"--cache-dir", "/cache", "/src",
		},
		env:         []string{"TRIVY_CACHE_DIR=/cache"},
		neutralize:  []string{"trivy:ignore", "tfsec:ignore"},
		cacheMaxAge: 24 * time.Hour,
	},
	{
		name:  "osv-scanner",
		image: "ghcr.io/google/osv-scanner:v2.0.2",
		// queries the osv.dev API per dependency; no offline mode.
		// --config keeps a project's osv-scanner.toml from hiding packages.
		network: true,
		rules:   true,
		// it fails on a project with nothing for it to read
		empty:       "No package sources found",
		cacheMaxAge: 24 * time.Hour,
		args: []string{
			"scan", "--recursive", "--config", "/rules/" + osvFile,
			"--format", "sarif", "--output", "/out/osv.sarif", "/src",
		},
	},
	{
		name:  "checkov",
		image: "bridgecrew/checkov:3.4.15",
		// static IaC checks run offline; --soft-fail keeps a findings
		// run from looking like a crash. checkov treats the output path
		// as a directory and writes results_sarif.sarif inside it.
		// --config-file keeps a project's .checkov.yaml from skipping checks.
		rules:     true,
		appliesTo: hasInfrastructure,
		// checkov honours inline skips and reports the finding as a
		// warning instead of an error, so both annotation spellings are broken.
		neutralize: []string{"checkov:skip", "checkov.io/skip"},
		args: []string{
			"-d", "/src", "-o", "sarif",
			"--output-file-path", "/out", "--soft-fail",
			"--config-file", "/rules/" + checkovFile,
		},
	},
	{
		name: "opengrep",
		// opengrep ships release binaries only; no official image
		// exists. Built from docker/opengrep — checksum-pinned,
		// scratch runtime, amd64 and arm64.
		image: "ghcr.io/munawarhussain729/redgreen-opengrep:1.33.1",
		// the registry ruleset ("--config auto") is pinned by redgreen
		// and mounted in, so the container needs no network. redgreen's
		// own rules come from the embedded file mounted at /rules.
		rules:    true,
		registry: true,
		args: []string{
			"scan", "--config", registryMount, "--config", "/rules/" + rulesFile,
			"--sarif", "--output", "/out/opengrep.sarif", "/src",
		},
	},
}

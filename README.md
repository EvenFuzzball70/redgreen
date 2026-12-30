# redgreen

Find, prove, fix, lock. A local security pipeline that ends in regression tests.

![redgreen: find, prove, lock red, fix, verify green](docs/demo.gif)

Most security tools stop at a list of maybe-problems. redgreen keeps going. It runs free scanners,
confirms each finding with ordinary code (no AI in the verdict), and turns every confirmed finding
into a small shell test that fails while the bug exists and passes once you fix it.

> Status: early. Expect rough edges.

## Install

**Prebuilt binaries first.** Each tagged release attaches binaries for linux and darwin, amd64 and
arm64, with `checksums.txt`. Replace the version and platform in this example:

```
VERSION=0.7.0
PLATFORM=linux_amd64
BASE=https://github.com/Munawarhussain729/redgreen/releases/download/v$VERSION
curl -fsSLO "$BASE/redgreen_${VERSION}_${PLATFORM}.tar.gz"
curl -fsSLO "$BASE/checksums.txt"
sha256sum --ignore-missing -c checksums.txt     # on macOS: shasum -a 256 --ignore-missing -c checksums.txt
tar -xzf "redgreen_${VERSION}_${PLATFORM}.tar.gz" redgreen
sudo install -m 0755 redgreen /usr/local/bin/redgreen
```

The latest release is v0.7.0. Changes merged to `main` after a release are not in its binaries
until the next release. To get them now, build from source:

```
go install github.com/Munawarhussain729/redgreen/cmd/redgreen@main
```

This needs Go 1.23+. Running the scanners needs Docker.

The npm package named `redgreen` is a different tool. It is not this project.

## Quick start

```
redgreen scan .            # run the scanners in Docker
redgreen prove .           # confirm findings with code, no AI
redgreen lock .            # write a red test per confirmed finding
# fix the code, then:
redgreen lock --verify .   # green means fixed, red means still there
```

Results go under `.redgreen/` in the scanned directory. Add it to `.gitignore`, or commit
`.redgreen/tests/` if you want the regression tests in your repo.

Full command reference, the baseline and exit codes: [docs/usage.md](docs/usage.md).

## How it works

1. **Find.** gitleaks, trivy, osv-scanner, checkov and opengrep run as containers with the source
   mounted read-only, all capabilities dropped, and no network unless the tool needs it. Results
   merge into one deduplicated SARIF file. Each scanner has a ten-minute time limit for image
   lookup/pull, rule setup and scanning; a timeout skips that tool by name without treating or
   caching partial reports as completed scans.
2. **Prove.** Oracles re-read the code and lockfiles. Secrets are checked by rule shape and entropy,
   dependencies by installed version against the affected range, and patterns by re-checking the
   flagged construct. A finding that no oracle can judge stays `inconclusive`. Nothing is confirmed
   without proof. An AI verdict from `triage` can mark a finding `triaged` or `dismissed`, but never
   confirms it.
3. **Lock.** Each confirmed finding becomes a self-contained shell test. It must fail on the current
   tree. A test that passes on a vulnerable tree is rejected.
4. **Fix, then verify.** Fix the code and run `redgreen lock --verify`. The tests flip to green.

## Safety notes

- Saved tests are shell scripts. `lock --verify` and `check` run them with your permissions, so
  read `.redgreen/tests/` before running on a repository you did not write, and use `--no-verify`
  there. An empty `HOME` is not a sandbox.
- Secret values are not written under `.redgreen/`. Findings, reports and tests hold a
  `<redacted>` placeholder instead. Redaction is pattern-based and can miss unusual formats.
- `triage` sends redacted finding details to an AI CLI you already use. Skip it on code you cannot
  share with that provider. Details: [docs/privacy.md](docs/privacy.md).
- The baseline is read as untrusted input. In CI, pull requests take the baseline and saved tests
  from the base branch. The saved-test part is **not in v0.6.0**: its action runs the pull
  request's own test scripts. See [docs/ci.md](docs/ci.md).

## Limits

- Oracles cover secrets, dependency versions, simple patterns and a few configuration rules.
  Other findings stay inconclusive.
- Generated tests are POSIX shell and read files. They do not exercise a running app.
- Finding ids follow the flagged code, so editing that line gives a new id.

The full limits list and the sandbox replay for missing-auth routes are in
[docs/limits.md](docs/limits.md) and [docs/sandbox.md](docs/sandbox.md).

## More docs

- [Using redgreen](docs/usage.md): commands, baseline, check and exit codes
- [CI](docs/ci.md): the GitHub Action and how pull requests are trusted
- [MCP server and Claude Code skill](docs/mcp.md)
- [What leaves your machine](docs/privacy.md) and the optional local model tier
- [Footprint](docs/footprint.md): measured time, memory and disk
- [Known limits](docs/limits.md) and [sandbox](docs/sandbox.md)

## Roadmap

More lockfile types (pnpm, yarn, poetry, cargo), offline rules, reachability for dependency
findings, and more oracles and test generators.

## Contribute and give feedback

- Read [CONTRIBUTING.md](CONTRIBUTING.md). Starter issues are labelled
  [`good first issue`](https://github.com/Munawarhussain729/redgreen/labels/good%20first%20issue).
- Tried it? Tell us how it went in [Discussions](https://github.com/Munawarhussain729/redgreen/discussions).
- Found a wrong result? [Open an issue](https://github.com/Munawarhussain729/redgreen/issues/new/choose).
- Security problems go through [SECURITY.md](SECURITY.md), not public issues.

## License

Apache-2.0

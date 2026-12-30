# Architecture for contributors

[Usage](usage.md) describes the commands and their exit codes. This guide explains where their
work happens and where to add a proof oracle or its regression-test generator.

## Follow a finding

```text
stage1 -> sarif (.redgreen/findings.sarif) -> proof (.redgreen/proofs.json)
              |                                 |
              |                                 +--> locktest (saved tests)
              +---------------+-----------------+
                              v
                         report

fresh scan + proof results + saved test states + baseline -> check
```

- **Scan:** [stage1](../internal/stage1/runner.go) runs applicable scanners in Docker, merges and
  fingerprints their findings, and records skipped scanners. [The SARIF codec](../internal/sarif/sarif.go)
  converts between SARIF and the [finding model](../internal/finding/). The
  [scan command](../cmd/redgreen/scan.go) writes `.redgreen/findings.sarif` only after a complete
  scan; if a required scanner fails, it preserves an existing report instead.
- **Prove:** [the proof runner](../internal/proof/runner.go) reads that SARIF, correlates findings by
  id, and calls the first oracle that supports each finding. It writes the finding and verdict
  together in `.redgreen/proofs.json`. An unsupported finding or an oracle error stays
  `inconclusive`; only an actual proof can confirm a finding. Optional AI triage is a separate
  stage: it does not produce confirmations.
- **Lock:** [the lock runner](../internal/locktest/runner.go) reads proof records through
  [the store](../internal/locktest/store/store.go). It generates tests only for confirmed findings
  from the latest scan with a reproducer, runs them, and rejects any that already pass. It keeps
  accepted tests under `.redgreen/tests/` and records their state in `.redgreen/tests/status.json`.
  `lock --verify` reruns saved tests, including those from earlier scans, to see whether fixes
  made them green.
- **Report and check:** [the report command](../cmd/redgreen/report.go) merges findings with their
  current proof records and, for an ordinary report, locally trusted triage data. The
  [report package](../internal/report/report.go) formats the Markdown and SARIF outputs.
  [The baseline package](../internal/baseline/baseline.go) records finding ids and suppressions in
  `.redgreen-baseline.json`; [the baseline command](../cmd/redgreen/baseline.go) creates it from
  a scan, not a lock run. [The check command](../cmd/redgreen/check.go) scans and proves again,
  verifies saved tests unless disabled, and compares current findings and still-red tests with
  the baseline. It ignores triage verdicts for that decision. An incomplete check cannot pass.

## Add a proof oracle and test generator

1. In [internal/proof](../internal/proof/), implement the
   [Oracle interface](../internal/proof/proof.go): `Name`, `Supports`, and `Prove`. For a small
   example of the structure, see [config.go](../internal/proof/config.go). Match only findings that
   your oracle can actually judge. Use the read-only project helpers in
   [source.go](../internal/proof/source.go); do not call a model or the network. Return
   `inconclusive` if the necessary evidence is unavailable or ambiguous. Confirm only when
   the evidence proves the issue; refute only when the evidence shows it is absent. Keep
   evidence redacted, and give a confirmed result a deterministic offline `Reproducer` with a
   kind that a generator understands.
2. Register the oracle in `Oracles()` in [runner.go](../internal/proof/runner.go).
   Order matters: the first supporting oracle wins. Add tests for supported and unsupported
   findings and all three verdicts using temporary synthetic files; follow
   [config_test.go](../internal/proof/config_test.go) and
   [runner_test.go](../internal/proof/runner_test.go).
3. Under [internal/locktest/generator](../internal/locktest/generator/), implement the
   [Generator interface](../internal/locktest/locktest.go). Match the reproducer kind in
   `Supports` and return deterministic shell-test bytes, a relative path under
   `.redgreen/tests/`, and the argv to run them in `Generate`. Use
   [config.go](../internal/locktest/generator/config.go) as an example. Register the generator in
   `New()` in [generator.go](../internal/locktest/generator/generator.go) and update its
   `kindsOf` list if adding a new kind.
4. Test the agreement between the oracle and generated script, not just the generated text.
   [config_agree_test.go](../internal/locktest/generator/config_agree_test.go) shows how to run
   the shell test on a synthetic fixture. Check that it exits nonzero when the issue is still
   present and zero after the issue is fixed; include ambiguous and moved-file cases where
   applicable. [The lock runner tests](../internal/locktest/runner_test.go) also exercise the
   red-to-green sequence and reject tests that pass on a vulnerable tree.

Run the relevant packages first, then the repository checks:

```sh
go test ./internal/proof ./internal/locktest/...
gofmt -l .
go vet ./...
go test ./...
```

Keep generated scripts and test data free of real secrets. The empty test HOME and short
environment are not a sandbox; read saved scripts before verifying a repository you did not
write. See [privacy](privacy.md), [limits](limits.md), and [CI](ci.md) for the boundaries.

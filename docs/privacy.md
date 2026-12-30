# What leaves your machine

- Scanners run locally in containers. trivy fetches its vulnerability database, osv-scanner
  queries osv.dev with package names and versions, and redgreen downloads the opengrep
  registry rule set, caching it for 7 days (the opengrep container itself has no
  network access).
- The prove and lock stages make no AI calls and no network calls.
- `redgreen triage` sends redacted finding details and a redacted slice of the flagged code to
  an AI CLI you already use and are logged into (currently Claude Code). That CLI runs with
  read-only file tools inside a temporary redacted copy of the project, not the project itself.
  The copy leaves out `.env*`, key and credential files, symlinks, binaries and large files, and
  is deleted after the run. Redaction is pattern-based and can miss a secret with an unusual
  format or name (see the redaction limits in `docs/limits.md`), so skip `triage` on code you cannot share with that provider. redgreen never reads or forwards your login tokens. The scanned
  project's own Claude settings, hooks and MCP servers are not loaded; your user settings are,
  so permissions you granted there still apply.
- With `--local-model`, `redgreen triage` first sends the same redacted prompt to a model on
  your machine through Ollama (`http://127.0.0.1:11434` by default). Only findings the local
  model is unsure about, or rates high or critical, go on to Claude. The local model can
  record a verdict and raise severity, but it never dismisses or confirms a finding. A host
  that is not on this machine is refused unless you also pass `--allow-remote-ollama`, because
  the prompt would then leave the machine.

## Local model tier (optional)

Triage can run a local model before Claude. It is off by default.

```
ollama pull qwen3:8b
redgreen triage --local-model qwen3:8b .
```

Only `triage` uses the local model. Prove and lock still make no AI calls.


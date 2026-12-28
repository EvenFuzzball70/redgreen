# Sandbox proof for suspected missing-auth routes (opt-in)


`redgreen sandbox` is a separate, explicit command. `scan`, `prove` and `lock` never run it.
It takes the findings that `prove` left as `suspected:` (unguarded Express write routes) and
replays the same write with no credentials in Docker. Only Express apps are supported for now.

```
redgreen sandbox install <dir>   # copy the project, npm ci --ignore-scripts (uses the network)
redgreen sandbox run <dir>       # replay the writes on an internal-only network, no network access
```

- A finding is `confirmed` only when the unauthenticated write returns 2xx and a GET on the same
  path changes (status or body). A 2xx alone is not enough. A rejected write is `inconclusive`,
  because that does not show the route is protected in general.
- Results go to `.redgreen/sandbox.json`. `proofs.json` is not changed, and `lock` makes no test from them.
- The app and probe containers run as your user, read-only, with no capabilities, no new
  privileges, memory, CPU and pid limits, and no host env or `.env` files. The app is on a
  network created with `--internal`, and only the probe reaches it, as the host `app`.
- Install is the only step with network access: npm fetches packages, so the install container
  can reach whatever npm can. Install scripts are disabled.
- The staged copy lives in your user cache (`REDGREEN_CACHE_DIR` or the OS cache dir), not in `.redgreen`.
- Limits: one write per finding, a body of `{}` and path parameters set to `1`, no seeded data,
  and the app must answer on port 3000. Routes mounted under a prefix elsewhere usually come back `inconclusive`.


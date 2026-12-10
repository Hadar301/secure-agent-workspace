# APPENG-7194 container path check

- Status: **superseded**
- Captured: `2026-12-10T10:21:51.690467Z` to `2026-12-10T10:21:53.817932Z`
- Workspace and sandbox: `a7194-ct` / `default--notebook`
- The earlier check targeted `/sandbox/.openclaw/openclaw.json`, owned by `1000:1000` under a `0700` directory.
- The deployed container startup uses `HOME` and `OPENCLAW_HOME` `/sandbox/workspace`, with config at `/sandbox/workspace/.openclaw/openclaw.json`.
- Rechecked at `2026-12-10T10:39:07Z`: the active config belongs to `1001060000:1001060000`, has mode `0600`, and passed read and write access checks.
- The earlier `EACCES` result does not show an active runtime config failure. No config content was read. No automation request was sent.

The JSON file beside this summary records both paths and the correction.

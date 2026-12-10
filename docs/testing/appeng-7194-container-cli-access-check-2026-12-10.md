# APPENG-7194 container CLI access check

- Status: **blocked**
- Captured: `2026-12-10T10:21:51.690467Z` to `2026-12-10T10:21:53.817932Z`
- Workspace and sandbox: `a7194-ct` / `default--notebook`
- In-pod exec and Gateway process UID: `1001060000`.
- `/sandbox/.openclaw` is owned by UID/GID `1000:1000` with mode `0700`.
- `openclaw.json` stat returns `EACCES`. The check did not read its contents.
- No automation request was sent. This access failure is inconclusive, not a refusal.
- No ownership or permission change was made.

The JSON file beside this summary records the redacted permission evidence.

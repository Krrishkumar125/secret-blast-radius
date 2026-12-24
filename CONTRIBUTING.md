# Contributing

Thanks for helping improve secret-blast-radius. This repo has zero runtime dependencies and runs directly on Node.js >= 18.18.

## Setup and tests

Clone the repo and run the test suite (no install step is needed):

```sh
npm test
npm run check
```

Tests use Node's built-in `node:test` runner and live under `test/`. Shared helpers are in `test/helpers.js`:

- `fixture(files)` creates a temporary directory tree and returns `{ root, cleanup }`.
- `FAKE` builds synthetic token-shaped strings at runtime so no real-looking secret is ever committed.

## Where scanners live

- `src/scanners.js`: core credential scanners (npm, GitHub, cloud/IaC, Kubernetes, AI/MCP configs, SSH, `.env`, environment variables).
- `src/supply.js`: supply-chain scanners (malicious lockfile versions, repo persistence, host persistence, PHP, PaaS/CLI tokens, certificates, install scripts).
- `src/frontend.js`: browser-exposed env vars and built frontend bundle checks.
- `src/caches.js`: package caches, private mirrors, Dockerfiles, and CI cache workflows.
- `src/v3.js` and `src/v4.js`: editor extensions, container images, git history exposure, OSV lookup, and hardening checks.
- `src/index.js`: scanner registration (`ALL_SCANNERS`) and rotation plan steps (`ROTATION`).
- `src/format.js`, `src/html.js`, `src/sarif.js`: text, Markdown runbook, HTML, and SARIF output formatters.

## Adding a scanner or check

1. Keep checks read-only and offline by default.
2. Add unit tests in `test/` using `fixture()` with synthetic data. Never put real credentials, tokens, or personal data in fixtures, snapshots, or docs.
3. Never print or return raw secret values in findings. Report the file location and a `fingerprint(value)` from `src/util.js`.
4. Use plain punctuation without em or en dashes. `test/no-dashes.test.js` enforces this across source files, docs, and all report formats.
5. Run `npm run check` before opening a pull request.

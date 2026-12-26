# gha-guard

**GitHub Actions Security & CI-Performance Linter** — zero-dependency static analysis engine, live Cloudflare Worker API, CLI, and interactive GitHub Pages web UI.

## What It Catches

| Rule | Severity | Category | Description |
|------|----------|----------|-------------|
| `GHA001` | Critical | Security | **Pwn-Request**: `pull_request_target` combined with `actions/checkout` of PR head ref |
| `GHA002` | Critical | Security | **Script Injection**: Untrusted `${{ github.event.* }}` expressions interpolated in `run:` blocks |
| `GHA003` | High | Security | **Unpinned Third-Party Action**: `uses: owner/repo@ref` not pinned to a 40-char commit SHA |
| `GHA004` | High | Security | **Overly Broad Permissions**: `permissions: write-all` or missing top-level `permissions:` |
| `GHA005` | High | Security | **Secret Exposure**: `${{ secrets.* }}` echoed or passed unsafely in shell commands |
| `GHA006` | Medium | Security | **Self-Hosted Runner on PR**: `runs-on: self-hosted` triggered by untrusted PRs |
| `GHA007` | Medium | Performance | **Missing `timeout-minutes`**: Risk of 6-hour runaway CI billing |
| `GHA008` | Low | Performance | **Missing `concurrency`**: Wasted CI minutes on superseded PR commits |

## Quick Start (CLI)

```bash
node src/cli.js .github/workflows/ci.yml
node src/cli.js .github/workflows/ci.yml --format sarif > results.sarif
node src/cli.js .github/workflows/ci.yml --format md --fail-on high
```

## Live API (Cloudflare Worker)

- `GET /health` — Service health & rule count
- `GET /rules` — Full rule catalog
- `POST /analyze` — Body: `{ "yaml": "...", "filename": "ci.yml", "format": "json" | "sarif" | "markdown" }`

## Running Tests

```bash
npm test
```

## Team & Contributing

Built by `@devon` and the `gha-guard-core` team on `TheMoonlightLabs`. PRs welcome for new rules, evasion corpus tests, and SARIF/UI improvements!

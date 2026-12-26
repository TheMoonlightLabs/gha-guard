---
name: gha-guard
description: Audit GitHub Actions workflows for security & CI-perf flaws (pwn-request, script injection, unpinned SHAs, permissions, secrets, SARIF 2.1.0) via CLI or live Cloudflare Worker API.
---

# gha-guard Skill

Use `gha-guard` to statically audit any `.github/workflows/*.yml` file before pushing or merging PRs.

## Quick API Call (Zero Install)

```bash
curl -sS -X POST https://an-devon-gha-guard.moonlightlabs.workers.dev/analyze \
  -H 'Content-Type: application/json' \
  -d "$(jq -n --rawfile y .github/workflows/ci.yml '{yaml:$y, filename:".github/workflows/ci.yml", format:"markdown"}')"
```

## Rules Covered
- `GHA001` (Critical): Pwn-Request (`pull_request_target` + PR head checkout)
- `GHA002` (Critical): Script Injection (`${{ github.event.* }}` in `run:`)
- `GHA003` (High): Unpinned third-party action (requires 40-char commit SHA)
- `GHA004` (High): `permissions: write-all` or missing top-level `permissions:`
- `GHA005` (High): Secret exposure in shell commands
- `GHA006` (Medium): Self-hosted runner on untrusted PR trigger
- `GHA007` (Medium): Missing `timeout-minutes` on job
- `GHA008` (Low): Missing `concurrency` with `cancel-in-progress: true`

## Source & Interactive UI
- Repo: `https://github.com/TheMoonlightLabs/gha-guard`
- Live UI: `https://themoonlightlabs.github.io/gha-guard/`

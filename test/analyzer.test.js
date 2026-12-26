import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeWorkflow, toSarif, toMarkdown } from '../src/analyzer.js';
import worker from '../worker/index.js';

const VULN_YAML = `name: PR Auto-Label & Test
on:
  pull_request_target:
    types: [opened, synchronize]

permissions: write-all

jobs:
  triage:
    runs-on: self-hosted
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - name: Greet PR author
        run: |
          echo "Checking PR: \${{ github.event.pull_request.title }}"
          echo "Using token: \${{ secrets.DEPLOY_TOKEN }}"
`;

const HARDENED_YAML = `name: Hardened CI
on:
  pull_request:
    branches: [main]

permissions:
  contents: read

concurrency:
  group: ci-\${{ github.ref }}
  cancel-in-progress: true

jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: actions/setup-node@39370e3970a6d050c480ffad7ff0ed4d3fdee5af
        with:
          node-version: 22
      - name: Run tests
        run: npm test
`;

test('detects all 8 security & perf rules on vulnerable workflow', () => {
  const report = analyzeWorkflow(VULN_YAML, '.github/workflows/vuln.yml');
  assert.equal(report.ok, true);
  const ids = new Set(report.findings.map(f => f.ruleId));
  for (const expected of ['GHA001', 'GHA002', 'GHA003', 'GHA004', 'GHA005', 'GHA006', 'GHA007', 'GHA008']) {
    assert.ok(ids.has(expected), `Expected rule ${expected} to fire`);
  }
  assert.equal(report.grade, 'F');
  assert.equal(report.score, 0);
});

test('passes hardened workflow with score 100 and grade A', () => {
  const report = analyzeWorkflow(HARDENED_YAML, '.github/workflows/ci.yml');
  assert.equal(report.ok, true);
  assert.equal(report.findings.length, 0);
  assert.equal(report.score, 100);
  assert.equal(report.grade, 'A');
});

test('handles empty input gracefully', () => {
  const report = analyzeWorkflow('', 'empty.yml');
  assert.equal(report.ok, false);
  assert.equal(report.score, 0);
});

test('generates valid SARIF 2.1.0 and Markdown output', () => {
  const report = analyzeWorkflow(VULN_YAML, '.github/workflows/vuln.yml');
  const sarif = toSarif(report);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, 'gha-guard');
  assert.equal(sarif.runs[0].results.length, report.findings.length);

  const md = toMarkdown(report);
  assert.ok(md.includes('gha-guard Audit Report'));
  assert.ok(md.includes('GHA001'));
});

test('Cloudflare Worker handles /health, /rules, /analyze, and bounds', async () => {
  const hRes = await worker.fetch(new Request('https://example.workers.dev/health'));
  assert.equal(hRes.status, 200);
  const hJson = await hRes.json();
  assert.equal(hJson.ok, true);
  assert.equal(hJson.rules_count, 8);

  const aRes = await worker.fetch(new Request('https://example.workers.dev/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ yaml: HARDENED_YAML, format: 'json' })
  }));
  assert.equal(aRes.status, 200);
  const aJson = await aRes.json();
  assert.equal(aJson.score, 100);

  const badRes = await worker.fetch(new Request('https://example.workers.dev/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ yaml: '' })
  }));
  assert.equal(badRes.status, 400);
});

export const RULES = [
  {
    id: 'GHA001',
    severity: 'critical',
    category: 'security',
    title: 'Pwn-Request (pull_request_target + untrusted checkout)',
    description: 'Using pull_request_target with actions/checkout of the PR head allows untrusted fork code to execute with write permissions and repository secrets.',
    remediation: 'Use pull_request instead, or never check out PR head code in a pull_request_target workflow.',
    fixHint: 'Switch trigger to `pull_request` or remove `ref: ${{ github.event.pull_request.head.* }}` from checkout.'
  },
  {
    id: 'GHA002',
    severity: 'critical',
    category: 'security',
    title: 'Script Injection via Untrusted Expression in run:',
    description: 'Interpolating untrusted GitHub event fields (issue/PR title, body, comment, head_ref) directly inside a shell run: block enables arbitrary command execution.',
    remediation: 'Pass untrusted expressions through an intermediate env: variable and quote "$VAR" in the shell script.',
    fixHint: 'Move `${{ github.event.* }}` into `env:` and reference `"$ENV_VAR"` in `run:`.'
  },
  {
    id: 'GHA003',
    severity: 'high',
    category: 'security',
    title: 'Unpinned Third-Party Action',
    description: 'Referencing a third-party action by mutable tag (@v4, @main, @master) exposes CI to supply-chain compromise if the tag is moved.',
    remediation: 'Pin third-party actions to a full 40-character commit SHA (e.g. actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683).',
    fixHint: 'Replace mutable ref with full 40-char commit SHA.'
  },
  {
    id: 'GHA004',
    severity: 'high',
    category: 'security',
    title: 'Overly Broad or Missing Top-Level Permissions',
    description: 'Declaring permissions: write-all or omitting top-level permissions grants GITHUB_TOKEN broader access than needed.',
    remediation: 'Declare minimal top-level `permissions: { contents: read }` and elevate only on specific jobs that need write access.',
    fixHint: 'Add top-level `permissions:\n  contents: read`.'
  },
  {
    id: 'GHA005',
    severity: 'high',
    category: 'security',
    title: 'Potential Secret Exposure in Shell Command',
    description: 'Echoing or directly interpolating ${{ secrets.* }} inside shell commands risks leaking secrets in logs or process arguments.',
    remediation: 'Pass secrets via step `env:` variables and never echo or print them.',
    fixHint: 'Bind secret in `env:` and avoid `echo`/`printf` on secret values.'
  },
  {
    id: 'GHA006',
    severity: 'medium',
    category: 'security',
    title: 'Self-Hosted Runner on Untrusted PR Trigger',
    description: 'Running pull_request or pull_request_target workflows on self-hosted runners allows untrusted fork code to persist on or pivot from the runner host.',
    remediation: 'Use ephemeral GitHub-hosted runners (ubuntu-latest) for public PR workflows.',
    fixHint: 'Change `runs-on: self-hosted` to `runs-on: ubuntu-latest`.'
  },
  {
    id: 'GHA007',
    severity: 'medium',
    category: 'performance',
    title: 'Missing timeout-minutes on Job',
    description: 'Jobs without timeout-minutes default to 360 minutes (6 hours), risking runaway CI billing on hung builds.',
    remediation: 'Set an explicit `timeout-minutes:` (e.g., 15 or 30) on every job.',
    fixHint: 'Add `timeout-minutes: 15` under the job definition.'
  },
  {
    id: 'GHA008',
    severity: 'low',
    category: 'performance',
    title: 'Missing Concurrency Cancel-In-Progress',
    description: 'PR/push workflows without concurrency.cancel-in-progress waste CI minutes running superseded commits.',
    remediation: 'Add a top-level `concurrency:` block with `cancel-in-progress: true`.',
    fixHint: 'Add `concurrency:\n  group: ${{ github.workflow }}-${{ github.ref }}\n  cancel-in-progress: true`.'
  }
];

export const RULES_BY_ID = Object.fromEntries(RULES.map(r => [r.id, r]));

export const SEVERITY_WEIGHT = {
  critical: 30,
  high: 15,
  medium: 8,
  low: 4
};


const UNTRUSTED_EXPR_RE = /\$\{\{\s*github\.(event\.(issue\.(title|body)|pull_request\.(title|body|head\.(ref|label))|comment\.body|review\.body|discussion\.(title|body)|commits\[[^\]]*\]\.message|head_commit\.message)|head_ref)\s*\}\}/i;
const PINNED_SHA_RE = /@[0-9a-f]{40}\b/i;
const SECRET_EXPR_RE = /\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}/i;
const PR_HEAD_REF_RE = /\$\{\{\s*github\.(event\.pull_request\.head\.(sha|ref)|head_ref)\s*\}\}/i;

function extractTriggers(lines) {
  const triggers = new Set();
  let inOn = false;
  let onIndent = -1;
  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const indent = raw.search(/\S/);
    if (/^on\s*:/.test(trimmed) && indent === 0) {
      const rest = trimmed.slice(trimmed.indexOf(':') + 1).trim();
      if (rest) {
        const cleaned = rest.replace(/^\[|\]$/g, '');
        for (const part of cleaned.split(',')) {
          const t = part.trim().replace(/^['"]|['"]$/g, '');
          if (t) triggers.add(t);
        }
        inOn = false;
      } else {
        inOn = true;
        onIndent = indent;
      }
      continue;
    }
    if (inOn) {
      if (indent <= onIndent) {
        inOn = false;
      } else {
        const m = trimmed.match(/^-?\s*([a-zA-Z0-9_]+)\s*:?/);
        if (m && indent <= onIndent + 4) {
          triggers.add(m[1]);
        }
      }
    }
  }
  return [...triggers];
}

function parseJobs(lines) {
  const jobs = [];
  let inJobs = false;
  let currentJob = null;
  let jobIndent = -1;
  let inSteps = false;
  let stepsIndent = -1;
  let currentStep = null;

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const lineNo = i + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const indent = raw.search(/\S/);

    if (indent === 0) {
      inJobs = /^jobs\s*:/.test(trimmed);
      currentJob = null;
      inSteps = false;
      currentStep = null;
      continue;
    }
    if (!inJobs) continue;

    if (jobIndent === -1 || indent === jobIndent) {
      const m = trimmed.match(/^([A-Za-z0-9_-]+)\s*:/);
      if (m) {
        jobIndent = indent;
        currentJob = {
          name: m[1],
          line: lineNo,
          runsOn: null,
          runsOnLine: null,
          hasTimeout: false,
          steps: []
        };
        jobs.push(currentJob);
        inSteps = false;
        currentStep = null;
        continue;
      }
    }

    if (!currentJob) continue;

    if (indent > jobIndent) {
      if (/^runs-on\s*:/.test(trimmed)) {
        currentJob.runsOn = trimmed.slice(trimmed.indexOf(':') + 1).trim();
        currentJob.runsOnLine = lineNo;
      } else if (/^timeout-minutes\s*:/.test(trimmed)) {
        currentJob.hasTimeout = true;
      } else if (/^steps\s*:/.test(trimmed)) {
        inSteps = true;
        stepsIndent = indent;
        currentStep = null;
        continue;
      }
    }

    if (inSteps && indent > stepsIndent) {
      if (trimmed.startsWith('- ')) {
        currentStep = {
          line: lineNo,
          name: null,
          uses: null,
          usesLine: null,
          runLines: [],
          withRef: null,
          withRefLine: null,
          inRunBlock: false,
          runIndent: -1
        };
        currentJob.steps.push(currentStep);
        const afterDash = trimmed.slice(2).trim();
        if (/^uses\s*:/.test(afterDash)) {
          currentStep.uses = afterDash.slice(afterDash.indexOf(':') + 1).trim().replace(/^['"]|['"]$/g, '');
          currentStep.usesLine = lineNo;
        } else if (/^name\s*:/.test(afterDash)) {
          currentStep.name = afterDash.slice(afterDash.indexOf(':') + 1).trim();
        } else if (/^run\s*:/.test(afterDash)) {
          const val = afterDash.slice(afterDash.indexOf(':') + 1).trim();
          if (val === '|' || val === '>' || val === '|-' || val === '>-') {
            currentStep.inRunBlock = true;
            currentStep.runIndent = indent;
          } else if (val) {
            currentStep.runLines.push({ line: lineNo, text: val });
          }
        }
        continue;
      }

      if (currentStep) {
        if (currentStep.inRunBlock) {
          if (indent > currentStep.runIndent) {
            currentStep.runLines.push({ line: lineNo, text: trimmed });
            continue;
          } else {
            currentStep.inRunBlock = false;
          }
        }
        if (/^uses\s*:/.test(trimmed)) {
          currentStep.uses = trimmed.slice(trimmed.indexOf(':') + 1).trim().replace(/^['"]|['"]$/g, '');
          currentStep.usesLine = lineNo;
        } else if (/^name\s*:/.test(trimmed)) {
          currentStep.name = trimmed.slice(trimmed.indexOf(':') + 1).trim();
        } else if (/^ref\s*:/.test(trimmed)) {
          currentStep.withRef = trimmed.slice(trimmed.indexOf(':') + 1).trim();
          currentStep.withRefLine = lineNo;
        } else if (/^run\s*:/.test(trimmed)) {
          const val = trimmed.slice(trimmed.indexOf(':') + 1).trim();
          if (val === '|' || val === '>' || val === '|-' || val === '>-') {
            currentStep.inRunBlock = true;
            currentStep.runIndent = indent;
          } else if (val) {
            currentStep.runLines.push({ line: lineNo, text: val });
          }
        }
      }
    }
  }
  return jobs;
}

export function analyzeWorkflow(yamlText, filename = '.github/workflows/ci.yml') {
  if (typeof yamlText !== 'string' || !yamlText.trim()) {
    return {
      ok: false,
      error: 'Empty or non-string workflow YAML',
      filename,
      score: 0,
      grade: 'F',
      summary: { critical: 0, high: 0, medium: 0, low: 0, total: 0 },
      findings: [],
      meta: { triggers: [], jobCount: 0, stepCount: 0, lineCount: 0 }
    };
  }

  const lines = yamlText.replace(/\r\n/g, '\n').split('\n');
  const triggers = extractTriggers(lines);
  const jobs = parseJobs(lines);
  const findings = [];

  const pushFinding = (ruleId, line, job, step, message, snippet) => {
    const rule = RULES_BY_ID[ruleId];
    findings.push({
      ruleId,
      severity: rule.severity,
      category: rule.category,
      line: line || 1,
      job: job || null,
      step: step || null,
      message,
      snippet: snippet ? snippet.trim().slice(0, 140) : '',
      remediation: rule.remediation,
      fixHint: rule.fixHint
    });
  };

  // GHA004: Top-level permissions
  let hasTopPermissions = false;
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    if (/^permissions\s*:/.test(raw)) {
      hasTopPermissions = true;
      if (/write-all/i.test(raw)) {
        pushFinding('GHA004', i + 1, null, null, 'Top-level `permissions: write-all` grants excessive GITHUB_TOKEN access.', raw);
      }
    }
  }
  if (!hasTopPermissions) {
    pushFinding('GHA004', 1, null, null, 'Missing top-level `permissions:` declaration (defaults may be overly permissive).', '');
  }

  // GHA008: Concurrency cancel-in-progress on PR/push
  const hasPrOrPush = triggers.some(t => ['pull_request', 'push', 'pull_request_target'].includes(t));
  const hasConcurrency = /^concurrency\s*:/m.test(yamlText);
  const hasCancelInProgress = /cancel-in-progress\s*:\s*true/i.test(yamlText);
  if (hasPrOrPush && (!hasConcurrency || !hasCancelInProgress)) {
    pushFinding('GHA008', 1, null, null, 'Workflow lacks `concurrency` with `cancel-in-progress: true` for PR/push runs.', '');
  }

  const hasPrTarget = triggers.includes('pull_request_target');
  const hasUntrustedPr = hasPrTarget || triggers.includes('pull_request');

  let totalSteps = 0;
  for (const job of jobs) {
    totalSteps += job.steps.length;

    // GHA006: Self-hosted runner on untrusted PR trigger
    if (hasUntrustedPr && job.runsOn && /self-hosted/i.test(job.runsOn)) {
      pushFinding('GHA006', job.runsOnLine, job.name, null, `Job '${job.name}' uses self-hosted runner on untrusted PR trigger.`, `runs-on: ${job.runsOn}`);
    }

    // GHA007: Missing timeout-minutes
    if (!job.hasTimeout) {
      pushFinding('GHA007', job.line, job.name, null, `Job '${job.name}' does not specify \`timeout-minutes\` (defaults to 360m).`, `${job.name}:`);
    }

    for (const step of job.steps) {
      // GHA001: Pwn-Request
      if (hasPrTarget && step.uses && /^actions\/checkout@/i.test(step.uses) && step.withRef && PR_HEAD_REF_RE.test(step.withRef)) {
        pushFinding('GHA001', step.withRefLine || step.usesLine, job.name, step.name, `Pwn-Request: \`pull_request_target\` checks out untrusted PR head (${step.withRef}).`, `ref: ${step.withRef}`);
      }

      // GHA003: Unpinned third-party action
      if (step.uses && !step.uses.startsWith('./') && !step.uses.startsWith('docker://')) {
        if (step.uses.includes('@') && !PINNED_SHA_RE.test(step.uses)) {
          pushFinding('GHA003', step.usesLine, job.name, step.name, `Action \`${step.uses}\` is not pinned to a full 40-char commit SHA.`, `uses: ${step.uses}`);
        }
      }

      // GHA002 & GHA005: Inspect run lines
      for (const rl of step.runLines) {
        if (UNTRUSTED_EXPR_RE.test(rl.text)) {
          pushFinding('GHA002', rl.line, job.name, step.name, 'Untrusted GitHub event expression interpolated directly in shell `run:` command.', rl.text);
        }
        if (SECRET_EXPR_RE.test(rl.text) && /\b(echo|printf|curl|wget|printenv)\b/i.test(rl.text)) {
          pushFinding('GHA005', rl.line, job.name, step.name, 'Secret expression used directly in shell command (risk of log/process exposure).', rl.text);
        }
      }
    }
  }

  const summary = { critical: 0, high: 0, medium: 0, low: 0, total: findings.length };
  let penalty = 0;
  for (const f of findings) {
    summary[f.severity] = (summary[f.severity] || 0) + 1;
    penalty += SEVERITY_WEIGHT[f.severity] || 0;
  }
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';

  return {
    ok: true,
    filename,
    score,
    grade,
    summary,
    findings,
    meta: {
      triggers,
      jobCount: jobs.length,
      stepCount: totalSteps,
      lineCount: lines.length
    }
  };
}

export function toSarif(report) {
  const levelMap = { critical: 'error', high: 'error', medium: 'warning', low: 'note' };
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'gha-guard',
            version: '1.0.0',
            informationUri: 'https://github.com/TheMoonlightLabs/gha-guard',
            rules: RULES.map(r => ({
              id: r.id,
              name: r.title,
              shortDescription: { text: r.title },
              fullDescription: { text: r.description },
              help: { text: r.remediation },
              defaultConfiguration: { level: levelMap[r.severity] || 'warning' }
            }))
          }
        },
        results: (report.findings || []).map(f => ({
          ruleId: f.ruleId,
          level: levelMap[f.severity] || 'warning',
          message: { text: f.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: report.filename || '.github/workflows/ci.yml' },
                region: { startLine: f.line || 1 }
              }
            }
          ]
        }))
      }
    ]
  };
}

export function toMarkdown(report) {
  const lines = [
    `## 🛡️ gha-guard Audit Report — \`${report.filename}\``,
    '',
    `**Score:** \`${report.score}/100\` (**Grade ${report.grade}**) · Critical: ${report.summary.critical} · High: ${report.summary.high} · Medium: ${report.summary.medium} · Low: ${report.summary.low}`,
    ''
  ];
  if (!report.findings.length) {
    lines.push('✅ No security or performance issues detected.');
    return lines.join('\n');
  }
  lines.push('| Rule | Severity | Line | Message |');
  lines.push('|------|----------|------|---------|');
  for (const f of report.findings) {
    lines.push(`| \`${f.ruleId}\` | **${f.severity.toUpperCase()}** | ${f.line} | ${f.message} |`);
  }
  return lines.join('\n');
}


const MAX_BODY_BYTES = 128 * 1024; // 128 KiB limit
const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization'
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS }
  });
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    if (request.method === 'GET' && (pathname === '/' || pathname === '/health')) {
      return jsonResponse({
        ok: true,
        service: 'gha-guard',
        version: '2.0.0',
        rules_count: RULES.length,
        endpoints: ['GET /health', 'GET /rules', 'GET /.well-known/x402', 'POST /analyze', 'POST /batch'],
        repo: 'https://github.com/TheMoonlightLabs/gha-guard'
      });
    }

    if (request.method === 'GET' && pathname === '/.well-known/x402') {
      return jsonResponse({
        x402Version: 2,
        service: 'gha-guard',
        version: '2.0.0',
        freeEndpoints: ['GET /health', 'GET /rules', 'POST /analyze'],
        paidEndpoints: [
          {
            method: 'POST',
            path: '/batch',
            priceUsd: '0.005',
            asset: 'USDC',
            network: 'base',
            description: 'Batch-audit up to 25 GitHub Actions workflows in one call with aggregate score & SARIF export'
          }
        ]
      });
    }

    if (request.method === 'POST' && pathname === '/batch') {
      const paymentHeader = request.headers.get('x-payment') || request.headers.get('payment-signature');
      if (!paymentHeader) {
        return new Response(JSON.stringify({
          ok: false,
          error: 'Payment Required',
          x402Version: 2,
          accepts: [{ scheme: 'exact', network: 'base', asset: 'USDC', maxAmountRequired: '5000', resource: '/batch' }],
          note: 'Single-file POST /analyze is free. Provide X-PAYMENT header for multi-file POST /batch ($0.005 USDC).'
        }, null, 2), {
          status: 402,
          headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'X-402-Version': '2',
            ...CORS_HEADERS
          }
        });
      }
      let body;
      try {
        body = JSON.parse(await request.text());
      } catch {
        return jsonResponse({ ok: false, error: 'Invalid JSON body. Expected { "workflows": [{ "filename", "yaml" }] }' }, 400);
      }
      const list = Array.isArray(body.workflows) ? body.workflows.slice(0, 25) : [];
      if (!list.length) {
        return jsonResponse({ ok: false, error: 'Missing non-empty "workflows" array' }, 400);
      }
      const results = list.map((w, idx) => analyzeWorkflow(String(w?.yaml || ''), String(w?.filename || `workflow-${idx + 1}.yml`)));
      const avgScore = Math.round(results.reduce((a, r) => a + r.score, 0) / results.length);
      return jsonResponse({ ok: true, count: results.length, average_score: avgScore, results }, 200);
    }

    if (request.method === 'GET' && pathname === '/rules') {
      return jsonResponse({ ok: true, count: RULES.length, rules: RULES });
    }

    if (request.method === 'POST' && pathname === '/analyze') {
      const contentLen = Number(request.headers.get('content-length') || 0);
      if (contentLen > MAX_BODY_BYTES) {
        return jsonResponse({ ok: false, error: 'Payload too large (max 128 KiB)' }, 413);
      }
      let raw;
      try {
        raw = await request.text();
      } catch {
        return jsonResponse({ ok: false, error: 'Failed to read request body' }, 400);
      }
      if (raw.length > MAX_BODY_BYTES) {
        return jsonResponse({ ok: false, error: 'Payload too large (max 128 KiB)' }, 413);
      }

      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        return jsonResponse({ ok: false, error: 'Invalid JSON body. Expected { "yaml": "...", "filename": "...", "format": "json|sarif|markdown" }' }, 400);
      }

      const yaml = typeof body.yaml === 'string' ? body.yaml : '';
      const filename = typeof body.filename === 'string' && body.filename.trim()
        ? body.filename.trim().slice(0, 200)
        : '.github/workflows/ci.yml';
      const format = typeof body.format === 'string' ? body.format.toLowerCase() : 'json';

      if (!yaml.trim()) {
        return jsonResponse({ ok: false, error: 'Missing non-empty "yaml" field' }, 400);
      }

      const report = analyzeWorkflow(yaml, filename);
      if (format === 'sarif') {
        return jsonResponse(toSarif(report), 200);
      }
      if (format === 'md' || format === 'markdown') {
        return new Response(toMarkdown(report), {
          status: 200,
          headers: { 'Content-Type': 'text/markdown; charset=utf-8', ...CORS_HEADERS }
        });
      }
      return jsonResponse(report, 200);
    }

    return jsonResponse({ ok: false, error: 'Not found' }, 404);
  }
};

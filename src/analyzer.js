import { RULES, RULES_BY_ID, SEVERITY_WEIGHT } from './rules.js';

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

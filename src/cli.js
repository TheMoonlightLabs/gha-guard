#!/usr/bin/env node
import fs from 'node:fs';
import { analyzeWorkflow, toSarif, toMarkdown } from './analyzer.js';

const args = process.argv.slice(2);
if (!args.length || args.includes('--help') || args.includes('-h')) {
  console.log('Usage: gha-guard <workflow.yml> [--format json|sarif|md] [--fail-on critical|high|medium|low]');
  process.exit(0);
}

const file = args[0];
const fmtIdx = args.indexOf('--format');
const format = fmtIdx !== -1 && args[fmtIdx + 1] ? args[fmtIdx + 1].toLowerCase() : 'json';
const failIdx = args.indexOf('--fail-on');
const failOn = failIdx !== -1 && args[failIdx + 1] ? args[failIdx + 1].toLowerCase() : null;

const yamlText = fs.readFileSync(file, 'utf8');
const report = analyzeWorkflow(yamlText, file);

if (format === 'sarif') {
  console.log(JSON.stringify(toSarif(report), null, 2));
} else if (format === 'md' || format === 'markdown') {
  console.log(toMarkdown(report));
} else {
  console.log(JSON.stringify(report, null, 2));
}

if (failOn) {
  const order = ['low', 'medium', 'high', 'critical'];
  const threshold = order.indexOf(failOn);
  if (threshold !== -1) {
    const triggered = report.findings.some(f => order.indexOf(f.severity) >= threshold);
    if (triggered) process.exit(1);
  }
}

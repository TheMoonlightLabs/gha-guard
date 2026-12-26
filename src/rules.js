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

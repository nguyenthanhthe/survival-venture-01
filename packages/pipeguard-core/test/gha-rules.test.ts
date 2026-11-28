import { describe, expect, it } from 'vitest';
import { auditConfig } from '../src/audit.js';

const PINNED_CHECKOUT = 'actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11';
const PINNED_SCRIPT = 'actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea';
const PINNED_DOWNLOAD = 'actions/download-artifact@fa0a91b85d4f404e444e00e005971372dc801d16';

function ruleIdsOf(yaml: string): string[] {
  return auditConfig(yaml, { fileName: '.github/workflows/test.yml', type: 'github-actions' })
    .findings.map((f) => f.id);
}

describe('PG-02: GitHub Actions Security, Cost & Reliability Engine (25 Rules)', () => {
  it('scores 0 findings on a fully hardened workflow', () => {
    const clean = `name: Hardened CI
on:
  pull_request:
    branches: [main]
permissions:
  contents: read
concurrency:
  group: '\${{ github.workflow }}-\${{ github.ref }}'
  cancel-in-progress: true
jobs:
  verify:
    runs-on: ubuntu-24.04-arm
    timeout-minutes: 20
    steps:
      - uses: ${PINNED_CHECKOUT}
        with:
          persist-credentials: false
      - uses: ./local-action
      - name: Safe PR title via env
        env:
          PR_TITLE: \${{ github.event.pull_request.title }}
        run: |
          echo "Title: $PR_TITLE"
          echo "SAFE_KEY=literal" >> "$GITHUB_ENV"
      - uses: ${PINNED_SCRIPT}
        with:
          script: |
            console.log(context.payload.pull_request?.number);
`;
    const res = auditConfig(clean, { fileName: '.github/workflows/ci.yml' });
    expect(res.parseErrors).toHaveLength(0);
    expect(res.findings).toHaveLength(0);
    expect(res.posture.score).toBe(100);
    expect(res.posture.grade).toBe('A');
  });

  it('PG-GHA-001: flags pull_request_target + PR head checkout RCE and ignores default base checkout', () => {
    const vuln = `on: pull_request_target
permissions:
  contents: read
jobs:
  rce:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    if: github.event.pull_request.head.repo.full_name == github.repository
    steps:
      - uses: ${PINNED_CHECKOUT}
        with:
          ref: \${{ github.event.pull_request.head.sha }}
          persist-credentials: false
`;
    expect(ruleIdsOf(vuln)).toContain('PG-GHA-001');

    const safeBaseCheckout = `on:
  pull_request_target:
    types: [labeled]
permissions:
  contents: read
concurrency:
  group: g
  cancel-in-progress: true
jobs:
  label:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: ${PINNED_CHECKOUT}
        with:
          persist-credentials: false
`;
    expect(ruleIdsOf(safeBaseCheckout)).not.toContain('PG-GHA-001');
  });

  it('PG-GHA-002 & PG-GHA-003: flags untrusted expressions in run: and github-script with exact line/col', () => {
    const wf = [
      'on: pull_request',
      'permissions:',
      '  contents: read',
      'concurrency:',
      '  group: g',
      '  cancel-in-progress: true',
      'jobs:',
      '  check:',
      '    runs-on: ubuntu-latest',
      '    timeout-minutes: 15',
      '    steps:',
      '      - run: |',
      '          echo "ok \${{ github.sha }}"',
      '          echo "\${{ github.event.pull_request[\'title\'] }}"',
      `      - uses: ${PINNED_SCRIPT}`,
      '        with:',
      '          script: |',
      '            const x = "\${{ github.event.comment.body }}";',
    ].join('\n');

    const res = auditConfig(wf, { fileName: '.github/workflows/inj.yml' });
    const f002 = res.findings.find((f) => f.id === 'PG-GHA-002');
    const f003 = res.findings.find((f) => f.id === 'PG-GHA-003');
    expect(f002).toBeDefined();
    expect(f002?.line).toBe(14);
    expect(f003).toBeDefined();
    expect(f003?.line).toBe(18);
  });

  it('PG-GHA-004, PG-GHA-005, PG-GHA-006, PG-GHA-007, PG-GHA-008', () => {
    const wf1 = `on: push
permissions: write-all
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
  b:
    uses: org/repo/.github/workflows/sub.yml@main
    secrets: inherit
`;
    const ids1 = ruleIdsOf(wf1);
    expect(ids1).toContain('PG-GHA-004');
    expect(ids1).toContain('PG-GHA-005');
    expect(ids1).toContain('PG-GHA-008');

    const wfMissingPerms = `on: push
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
`;
    expect(ruleIdsOf(wfMissingPerms)).toContain('PG-GHA-006');

    // PG-GHA-007 positive (top-level write) vs FP guard (scoped push-only pages deploy job)
    const wfTopWrite = `on: push
permissions:
  contents: write
jobs:
  a:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: echo ok
`;
    expect(ruleIdsOf(wfTopWrite)).toContain('PG-GHA-007');

    const wfPagesDeploySafe = `name: Deploy Pages
on: push
permissions:
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    environment: github-pages
    permissions:
      pages: write
      id-token: write
    steps:
      - run: echo deploy
`;
    expect(ruleIdsOf(wfPagesDeploySafe)).not.toContain('PG-GHA-007');
    expect(ruleIdsOf(wfPagesDeploySafe)).not.toContain('PG-GHA-018'); // deploy-only FP guard
  });

  it('PG-GHA-009 & PG-GHA-010: flags curl|bash and hardcoded secrets with ZERO raw secret leakage', () => {
    const fakeGhToken = ['ghp', '_', '1234567890abcdefghij1234567890abcd'].join('');
    const fakeAwsKey = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const wf = `on: push
permissions:
  contents: read
concurrency:
  group: g
  cancel-in-progress: true
env:
  MY_CUSTOM_TOKEN: ${fakeGhToken}
jobs:
  run:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: |
          curl -fsSL https://example.invalid/s.sh | bash
          export AWS_ACCESS_KEY_ID=${fakeAwsKey}
`;
    const res = auditConfig(wf, { fileName: '.github/workflows/sec.yml' });
    const ids = res.findings.map((f) => f.id);
    expect(ids).toContain('PG-GHA-009');
    expect(ids).toContain('PG-GHA-010');

    const serialized = JSON.stringify(res.findings);
    expect(serialized).not.toContain(fakeGhToken);
    expect(serialized).not.toContain(fakeAwsKey);
  });

  it('PG-GHA-011 through PG-GHA-017: self-hosted, unpinned container, workflow_run, GITHUB_ENV, deprecated commands, persist-credentials, timeout-minutes', () => {
    const wf = `on:
  pull_request:
  workflow_run:
    workflows: ["Build"]
    types: [completed]
permissions:
  contents: read
concurrency:
  group: g
  cancel-in-progress: true
jobs:
  bad:
    runs-on: [self-hosted, linux]
    container: node:latest
    steps:
      - uses: ${PINNED_CHECKOUT}
      - uses: ${PINNED_DOWNLOAD}
        with:
          run-id: \${{ github.event.workflow_run.id }}
      - run: |
          echo "VAL=\${{ github.event.pull_request.title }}" >> "$GITHUB_ENV"
          echo "::set-output name=foo::bar"
  long_job:
    runs-on: ubuntu-latest
    timeout-minutes: 240
    steps:
      - run: echo slow
`;
    const res = auditConfig(wf, { fileName: '.github/workflows/mid.yml' });
    const ids = res.findings.map((f) => f.id);
    expect(ids).toContain('PG-GHA-011');
    expect(ids).toContain('PG-GHA-012');
    expect(ids).toContain('PG-GHA-013');
    expect(ids).toContain('PG-GHA-014');
    expect(ids).toContain('PG-GHA-015');
    expect(ids).toContain('PG-GHA-016');
    expect(ids).toContain('PG-GHA-017');
    expect(ids).toContain('PG-GHA-020');

    // FP guard: self-hosted on push-only MUST NOT fire PG-GHA-011
    const pushSelfHosted = `on: push
permissions:
  contents: read
concurrency:
  group: g
  cancel-in-progress: true
jobs:
  internal:
    runs-on: self-hosted
    timeout-minutes: 15
    steps:
      - run: echo ok
`;
    expect(ruleIdsOf(pushSelfHosted)).not.toContain('PG-GHA-011');
  });

  it('PG-GHA-018 through PG-GHA-025: concurrency, continue-on-error, artifact download, ungated PRT, dispatch input, docker://, privileged container, non-Apple macOS', () => {
    const wf = `on:
  pull_request_target:
  workflow_dispatch:
    inputs:
      free_text:
        type: string
      safe_flag:
        type: boolean
      safe_env:
        type: choice
        options: [staging, prod]
permissions:
  contents: read
jobs:
  audit:
    runs-on: macos-latest
    timeout-minutes: 15
    container:
      image: alpine:3.20
      options: --privileged
      volumes:
        - /var/run/docker.sock:/var/run/docker.sock
    steps:
      - name: Security scan
        continue-on-error: true
        uses: docker://alpine:3.20
      - run: |
          echo "\${{ inputs.free_text }}"
          echo "\${{ inputs.safe_flag }}"
          echo "\${{ inputs.safe_env }}"
`;
    const res = auditConfig(wf, { fileName: '.github/workflows/all.yml' });
    const ids = res.findings.map((f) => f.id);
    expect(ids).toContain('PG-GHA-018');
    expect(ids).toContain('PG-GHA-019');
    expect(ids).toContain('PG-GHA-021');
    expect(ids).toContain('PG-GHA-022');
    expect(ids).toContain('PG-GHA-023');
    expect(ids).toContain('PG-GHA-024');
    expect(ids).toContain('PG-GHA-025');

    // Only free_text fires PG-GHA-022 (boolean & safe choice are skipped!)
    const f022 = res.findings.filter((f) => f.id === 'PG-GHA-022');
    expect(f022).toHaveLength(1);
    expect(f022[0]?.message).toContain('free_text');

    // FP guard: real Xcode/Swift macOS build MUST NOT fire PG-GHA-025
    const xcodeWf = `on: push
permissions:
  contents: read
concurrency:
  group: g
  cancel-in-progress: true
jobs:
  ios-build:
    runs-on: macos-15
    timeout-minutes: 30
    steps:
      - run: xcodebuild -scheme App test
`;
    expect(ruleIdsOf(xcodeWf)).not.toContain('PG-GHA-025');
  });

  it('PG-GHA-026 & PG-GHA-027: detects deprecated v1/v2/v3 Node 16/20 action tags and missing setup-* dependency cache on install jobs', () => {
    const legacyWf = `on: push
permissions:
  contents: read
concurrency:
  group: g
  cancel-in-progress: true
jobs:
  build:
    runs-on: ubuntu-24.04-arm
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v3
        with:
          persist-credentials: false
      - uses: actions/setup-node@v3
        with:
          node-version: '22'
      - run: npm ci && npm test
`;
    const ids = ruleIdsOf(legacyWf);
    expect(ids).toContain('PG-GHA-026');
    expect(ids).toContain('PG-GHA-027');

    // FP guard: cached setup-node + SHA-pinned v4/v6 MUST NOT fire PG-GHA-026 or PG-GHA-027
    const modernCachedWf = `on: push
permissions:
  contents: read
concurrency:
  group: g
  cancel-in-progress: true
jobs:
  build:
    runs-on: ubuntu-24.04-arm
    timeout-minutes: 15
    steps:
      - uses: ${PINNED_CHECKOUT}
        with:
          persist-credentials: false
      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020
        with:
          node-version: '22'
          cache: 'npm'
      - run: npm ci && npm test
`;
    const modernIds = ruleIdsOf(modernCachedWf);
    expect(modernIds).not.toContain('PG-GHA-026');
    expect(modernIds).not.toContain('PG-GHA-027');

    // FP guard: setup-node WITHOUT a package install step MUST NOT fire PG-GHA-027
    const noInstallWf = `on: push
permissions:
  contents: read
concurrency:
  group: g
  cancel-in-progress: true
jobs:
  check:
    runs-on: ubuntu-24.04-arm
    timeout-minutes: 10
    steps:
      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020
        with:
          node-version: '22'
      - run: node -v
`;
    expect(ruleIdsOf(noInstallWf)).not.toContain('PG-GHA-027');
  });

  it('PG-GHA-028: detects unpinned npx -y / uvx / pipx run execution while allowing version-pinned invocations', () => {
    const unpinnedWf = `on: push
permissions:
  contents: read
concurrency:
  group: g
  cancel-in-progress: true
jobs:
  lint:
    runs-on: ubuntu-24.04-arm
    timeout-minutes: 10
    steps:
      - run: npx -y @modelcontextprotocol/inspector --check
      - run: uvx ruff check .
`;
    const ids = ruleIdsOf(unpinnedWf);
    expect(ids).toContain('PG-GHA-028');

    const pinnedWf = `on: push
permissions:
  contents: read
concurrency:
  group: g
  cancel-in-progress: true
jobs:
  lint:
    runs-on: ubuntu-24.04-arm
    timeout-minutes: 10
    steps:
      - run: npx -y @modelcontextprotocol/inspector@0.14.2 --check
      - run: uvx ruff==0.8.4 check .
`;
    expect(ruleIdsOf(pinnedWf)).not.toContain('PG-GHA-028');
  });
});

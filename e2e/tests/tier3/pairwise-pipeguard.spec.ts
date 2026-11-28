import { spawnSync } from 'node:child_process';
import path from 'node:path';
import type { Locator, Page } from '@playwright/test';
import {
  TEST_IDS,
  activateDemoLicense,
  expect,
  gotoRoute,
  readFieldText,
  test,
  triggerDownload,
} from '../../helpers/zero-egress';
import {
  assertValidJunitXml,
  assertValidSarif,
  parseCliFindingsJson,
  resolveDemoLicenseKey,
  runPipeguard,
  withTempDir,
} from '../../helpers/cli';
import type { AuditFindingContract } from '../../helpers/cli';
import { buildZip } from '../../helpers/zip-fixtures';
import {
  ENTROPY_FIXTURES,
  PG_COMPOSE_VULNERABLE,
  PG_DOCKERFILE_HARDENED,
  PG_DOCKERFILE_VULNERABLE,
  PG_GHA_SINGLE_LINUX,
  PG_GHA_VULNERABLE_RCE_COST,
  PG_K8S_VULNERABLE_MULTIDOC,
  SYNTHETIC_SECRETS,
  computeGha2026MonthlyCost,
} from '../../helpers/data-fixtures';

interface ParsedPatchInfo {
  hasABPrefix: boolean;
  targetRelPath: string;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function findingPrimaryText(f: AuditFindingContract): string {
  return `${f.id} ${f.title} ${f.message}`;
}

function assertPgFindingsContract(
  findings: readonly AuditFindingContract[],
  forbiddenSecrets: readonly string[] = [],
): void {
  for (const f of findings) {
    expect(f.tool).toBe('pipeguard');
    expect(f.id.trim().length).toBeGreaterThan(0);
    expect(f.line).toBeGreaterThanOrEqual(1);
    expect(f.column).toBeGreaterThanOrEqual(1);
    expect(Array.isArray(f.standards)).toBe(true);
    expect(typeof f.remediation).toBe('string');

    const surfaces = [f.maskedExcerpt ?? '', f.title, f.message, f.remediation];
    for (const secret of forbiddenSecrets) {
      for (const surface of surfaces) {
        expect(surface).not.toContain(secret);
      }
    }
  }
}

async function getRenderedFindings(listLocator: Locator): Promise<string[]> {
  return listLocator.evaluate((root) => {
    const severityRx = /\b(critical|high|medium|low|info)\b/i;
    const emptyStateRx =
      /^\s*(no\s+(?:matching\s+)?(?:findings|issues|results|vulnerabilities)|0\s+findings|all\s+clear|clean\s+config)/i;
    const summaryOnlyRx =
      /^\s*(?:\d+\s+(?:critical|high|medium|low|info)\b[\s·,•|/;-]*)+$/i;

    const collect = (els: Element[]): string[] =>
      els
        .map((el) => (el.textContent ?? '').replace(/\s+/g, ' ').trim())
        .filter(
          (t) =>
            t.length > 0 &&
            severityRx.test(t) &&
            !emptyStateRx.test(t) &&
            !summaryOnlyRx.test(t),
        );

    const trs = Array.from(root.querySelectorAll('tbody tr'));
    if (trs.length > 0) return collect(trs);

    const roleItems = Array.from(root.querySelectorAll('[role="listitem"]'));
    if (roleItems.length > 0) return collect(roleItems);

    const articles = Array.from(root.querySelectorAll('article'));
    if (articles.length > 0) return collect(articles);

    const listItems = Array.from(
      root.querySelectorAll(':scope > li, :scope > ul > li, :scope > ol > li'),
    );
    if (listItems.length > 0) return collect(listItems);

    const direct = Array.from(root.children);
    const [onlyChild] = direct;
    if (direct.length === 1 && onlyChild && onlyChild.children.length > 1) {
      return collect(Array.from(onlyChild.children));
    }
    return collect(direct);
  });
}

async function readPostureScore(page: Page): Promise<number> {
  const raw = (await readFieldText(page.getByTestId(TEST_IDS.pgPostureScore))).trim();
  const match = raw.match(/-?\d+(?:\.\d+)?/);
  if (!match) {
    throw new Error(`Unable to parse numeric posture score from "${raw}"`);
  }
  const value = Number(match[0]);
  if (!Number.isFinite(value)) {
    throw new Error(`Posture score is non-finite: "${raw}"`);
  }
  return value;
}

async function readPostureGrade(page: Page): Promise<string> {
  const raw = (await readFieldText(page.getByTestId(TEST_IDS.pgPostureGrade))).trim();
  const match = raw.match(/\b([A-DF])\b/);
  if (!match || !match[1]) {
    throw new Error(`Unable to parse posture grade A-D/F from "${raw}"`);
  }
  return match[1];
}

const GRADE_CONTEXT = '(?:[Gg][Rr][Aa][Dd][Ee]|[Pp][Oo][Ss][Tt][Uu][Rr][Ee]|[Ss][Cc][Oo][Rr][Ee])';

function buildBidirectionalGradeRegex(gradePattern: string): RegExp {
  return new RegExp(
    `${GRADE_CONTEXT}[\\s\\S]{0,60}\\b(?:${gradePattern})\\b|\\b(?:${gradePattern})\\b[\\s\\S]{0,60}${GRADE_CONTEXT}`,
  );
}

function parseUsd(rawText: string): number {
  const normalized = rawText.replace(/,/g, '');
  const dollarMatch = /(-?)\$\s*(-?\d+(?:\.\d+)?)/.exec(normalized);
  const fallbackMatch = dollarMatch
    ? null
    : /(-?\d+(?:\.\d+)?)\s*(?:USD|\/mo)/i.exec(normalized);
  const numStr = dollarMatch
    ? `${dollarMatch[1] && !(dollarMatch[2] ?? '').startsWith('-') ? '-' : ''}${dollarMatch[2] ?? ''}`
    : fallbackMatch?.[1];
  if (!numStr) {
    throw new Error(`Unable to parse USD dollar amount from "${rawText}"`);
  }
  const value = Number.parseFloat(numStr);
  if (!Number.isFinite(value)) {
    throw new Error(`Non-finite USD value parsed from "${rawText}"`);
  }
  return value;
}

async function pollUsdCloseTo(
  locator: Locator,
  expected: number,
  tolerance = 0.02,
): Promise<number> {
  let latest = Number.NaN;
  await expect
    .poll(
      async () => {
        const text = await readFieldText(locator);
        try {
          latest = parseUsd(text);
          return Math.abs(latest - expected) <= tolerance;
        } catch {
          return false;
        }
      },
      { timeout: 15_000 },
    )
    .toBe(true);
  return latest;
}

async function selectFilterOption(
  control: Locator,
  pattern: RegExp,
): Promise<{ value: string; label: string }> {
  const tagName = await control.evaluate((el) => el.tagName.toUpperCase());
  if (tagName === 'SELECT') {
    const options = await control.locator('option').evaluateAll((els) =>
      els.map((el) => ({
        value: (el as HTMLOptionElement).value,
        label: (el.textContent ?? '').trim(),
      })),
    );
    const matched = options.find((opt) => pattern.test(opt.value) || pattern.test(opt.label));
    if (!matched) {
      throw new Error(`No <option> matching ${pattern} found in ${JSON.stringify(options)}`);
    }
    await control.selectOption(matched.value);
    return matched;
  }
  const btn = control
    .locator('button, [role="radio"], [role="tab"]')
    .filter({ hasText: pattern })
    .first();
  await expect(btn).toBeVisible();
  await btn.click();
  const label = (await btn.innerText()).trim();
  return { value: label, label };
}

function assertUnifiedDiffStructure(diffText: string, label: string): void {
  expect(diffText, `${label}: missing --- header`).toMatch(/^---\s+\S+/m);
  expect(diffText, `${label}: missing +++ header`).toMatch(/^\+\+\+\s+\S+/m);
  expect(diffText, `${label}: missing @@ hunk header`).toMatch(
    /^@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@/m,
  );
  expect(diffText, `${label}: missing added (+) diff line`).toMatch(/^\+(?!\+\+)/m);
}

function assertBasicYamlIntegrity(yamlText: string, label: string): void {
  expect(yamlText.trim().length, `${label}: YAML output is empty`).toBeGreaterThan(20);
  expect(yamlText, `${label}: YAML output contains tab indentation`).not.toMatch(/^\t+/m);
}

function assertBasicDockerfileIntegrity(dfText: string, label: string): void {
  expect(dfText.trim().length, `${label}: Dockerfile output is empty`).toBeGreaterThan(20);
  expect(dfText, `${label}: Dockerfile must start with FROM, ARG, or comment`).toMatch(
    /^\s*(?:(?:#[^\r\n]*|ARG[ \t]+[^ \t\r\n][^\r\n]*)\r?\n\s*)*FROM[ \t]+\S+/i,
  );
}

function inspectUnifiedPatch(patchText: string): ParsedPatchInfo {
  const oldMatch = /^---\s+([^\t\r\n]+)/m.exec(patchText);
  const newMatch = /^\+\+\+\s+([^\t\r\n]+)/m.exec(patchText);
  const hunkMatch = /^@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@/m.exec(patchText);
  expect(oldMatch, 'Patch must contain a --- header line').not.toBeNull();
  expect(newMatch, 'Patch must contain a +++ header line').not.toBeNull();
  expect(hunkMatch, 'Patch must contain a valid @@ hunk header').not.toBeNull();

  const rawOld = (oldMatch?.[1] ?? '').trim();
  const rawNew = (newMatch?.[1] ?? '').trim();
  expect(rawOld).not.toBe('/dev/null');
  expect(rawNew).not.toBe('/dev/null');

  const hasABPrefix = rawOld.startsWith('a/') && rawNew.startsWith('b/');
  const targetRelPath = hasABPrefix ? rawOld.slice(2) : rawOld;

  expect(targetRelPath.length).toBeGreaterThan(0);
  expect(targetRelPath.startsWith('/')).toBe(false);
  expect(targetRelPath.includes('..')).toBe(false);
  expect(targetRelPath.includes('\\')).toBe(false);

  return { hasABPrefix, targetRelPath };
}

function runGit(
  args: readonly string[],
  cwd: string,
): { status: number | null; stdout: string; stderr: string } {
  const res = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
  });
  return { status: res.status, stdout: res.stdout ?? '', stderr: res.stderr ?? '' };
}

function applyPatchWithGit(
  cwd: string,
  patchFilename: string,
  hasABPrefix: boolean,
): void {
  const baseArgs = hasABPrefix ? ['apply'] : ['apply', '-p0'];
  const check = runGit([...baseArgs, '--check', patchFilename], cwd);
  expect(
    check.status,
    `git apply --check failed (status=${String(check.status)}): ${check.stderr}`,
  ).toBe(0);

  const apply = runGit([...baseArgs, patchFilename], cwd);
  expect(
    apply.status,
    `git apply failed (status=${String(apply.status)}): ${apply.stderr}`,
  ).toBe(0);
}

function extractVisibleHtmlBodyText(html: string): string {
  const withoutHidden = html
    .replace(/<style(?:\s[^<>]*)?>[\s\S]*?<\/style\s*>/gi, ' ')
    .replace(/<script(?:\s[^<>]*)?>[\s\S]*?<\/script\s*>/gi, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<head(?:\s[^<>]*)?>[\s\S]*?<\/head\s*>/gi, ' ');

  // Strictly O(n) quote-aware HTML tag stripper (zero ReDoS on unclosed `<`)
  const parts: string[] = [];
  let i = 0;
  const n = withoutHidden.length;
  while (i < n) {
    if (withoutHidden[i] === '<') {
      let j = i + 1;
      let quote = '';
      while (j < n) {
        const ch = withoutHidden[j]!;
        if (quote) {
          if (ch === quote) quote = '';
        } else if (ch === '"' || ch === "'") {
          quote = ch;
        } else if (ch === '>' || ch === '<') {
          break;
        }
        j += 1;
      }
      if (j < n && withoutHidden[j] === '>') {
        parts.push(' ');
        i = j + 1;
        continue;
      }
      parts.push(withoutHidden.slice(i, j));
      i = j;
      continue;
    }
    const nextLt = withoutHidden.indexOf('<', i);
    if (nextLt === -1) {
      parts.push(withoutHidden.slice(i));
      break;
    }
    parts.push(withoutHidden.slice(i, nextLt));
    i = nextLt;
  }

  return parts
    .join('')
    .replace(
      /&(?:nbsp|amp|lt|gt|quot|apos|#39|#(\d+)|#x([0-9a-fA-F]+));/gi,
      (m, dec: string | undefined, hex: string | undefined) => {
        const lower = m.toLowerCase();
        if (lower === '&nbsp;') return ' ';
        if (lower === '&amp;') return '&';
        if (lower === '&lt;') return '<';
        if (lower === '&gt;') return '>';
        if (lower === '&quot;') return '"';
        if (lower === '&apos;' || lower === '&#39;') return "'";
        const cp = dec ? Number.parseInt(dec, 10) : hex ? Number.parseInt(hex, 16) : -1;
        if (
          Number.isInteger(cp) &&
          cp >= 0x20 &&
          cp <= 0x10ffff &&
          (cp < 0xd800 || cp > 0xdfff)
        ) {
          return String.fromCodePoint(cp);
        }
        return m;
      },
    )
    .replace(/\s+/g, ' ')
    .trim();
}

const K8S_3DOC_DEPLOY_INGRESS_CLUSTERROLE =
  [
    'apiVersion: apps/v1', // L1
    'kind: Deployment', // L2
    'metadata:', // L3
    '  name: edge-api', // L4
    '  namespace: default', // L5
    'spec:', // L6
    '  replicas: 2', // L7
    '  selector:', // L8
    '    matchLabels:', // L9
    '      app: edge-api', // L10
    '  template:', // L11
    '    metadata:', // L12
    '      labels:', // L13
    '        app: edge-api', // L14
    '    spec:', // L15
    '      hostNetwork: true', // L16
    '      containers:', // L17
    '        - name: api', // L18
    '          image: ghcr.io/acme/edge-api:latest', // L19
    '          securityContext:', // L20
    '            privileged: true', // L21
    '            allowPrivilegeEscalation: true', // L22
    '---', // L23
    'apiVersion: networking.k8s.io/v1', // L24
    'kind: Ingress', // L25
    'metadata:', // L26
    '  name: edge-ingress', // L27
    '  namespace: prod-edge', // L28
    'spec:', // L29
    '  rules:', // L30
    '    - host: edge.acmecorp.invalid', // L31
    '      http:', // L32
    '        paths:', // L33
    '          - path: /', // L34
    '            pathType: Prefix', // L35
    '            backend:', // L36
    '              service:', // L37
    '                name: edge-api', // L38
    '                port:', // L39
    '                  number: 80', // L40
    '---', // L41
    'apiVersion: rbac.authorization.k8s.io/v1', // L42
    'kind: ClusterRole', // L43
    'metadata:', // L44
    '  name: wildcard-edge-admin', // L45
    'rules:', // L46
    '  - apiGroups: ["*"]', // L47
    '    resources: ["*"]', // L48
    '    verbs: ["*"]', // L49
  ].join('\n') + '\n';

const GHA_RCE_AND_MACOS_MATRIX =
  [
    'name: RCE and macOS Cost Matrix',
    'on:',
    '  pull_request_target:',
    '    types: [opened, synchronize]',
    'permissions: write-all',
    'jobs:',
    '  matrix-build:',
    '    strategy:',
    '      matrix:',
    '        os: [macos-latest, ubuntu-latest]',
    '        node: [20, 22]',
    '    runs-on: ${{ matrix.os }}',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '        with:',
    '          ref: ${{ github.event.pull_request.head.sha }}',
    '      - name: Unsafe PR title echo',
    '        run: \'echo "PR: ${{ github.event.pull_request.title }}"\'',
  ].join('\n') + '\n';

const GHA_FIXABLE_MONOTONIC_WF =
  [
    'name: Monotonic Hardening CI',
    'on:',
    '  push:',
    '    branches: [main]',
    '  pull_request:',
    'permissions: write-all',
    'jobs:',
    '  test:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - name: Run test suite',
    "        run: 'npm test'",
  ].join('\n') + '\n';

const GHA_LINUX_BATCH_WF =
  [
    'name: Batch Linux CI',
    'on:',
    '  push:',
    '    branches: [main]',
    'permissions:',
    '  contents: read',
    'concurrency:',
    '  group: linux-${{ github.ref }}',
    '  cancel-in-progress: true',
    'jobs:',
    '  test:',
    '    runs-on: ubuntu-latest',
    '    timeout-minutes: 10',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - run: echo "linux"',
  ].join('\n') + '\n';

const GHA_MACOS_BATCH_WF =
  [
    'name: Batch macOS CI',
    'on:',
    '  push:',
    '    branches: [main]',
    'permissions:',
    '  contents: read',
    'concurrency:',
    '  group: macos-${{ github.ref }}',
    '  cancel-in-progress: true',
    'jobs:',
    '  ios-build:',
    '    runs-on: macos-latest',
    '    timeout-minutes: 10',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - run: echo "macos"',
  ].join('\n') + '\n';

const GHA_LEGACY_BASELINE_WF =
  [
    'name: Legacy CI Pipeline',
    'on:',
    '  push:',
    '    branches: [main]',
    'permissions: write-all',
    'jobs:',
    '  legacy-test:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - run: echo "legacy tests"',
  ].join('\n') + '\n';

test.describe('Tier 3 Pairwise — PipeGuard Feature Interactions (T3-13..T3-24)', () => {
  test('[T3-13] PG-01 x PG-05: Multi-doc AST line counter reports exact monotonic physical line offsets across Deployment, Ingress, and ClusterRole in JSON and SARIF', async ({
    page,
    zeroEgress,
  }) => {
    const licenseKey = await resolveDemoLicenseKey({ page });

    await withTempDir(async (ws) => {
      const filePath = await ws.writeFile('edge-stack.yaml', K8S_3DOC_DEPLOY_INGRESS_CLUSTERROLE);

      const jsonRes = await runPipeguard([
        'audit',
        filePath,
        '--type',
        'auto',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(jsonRes.timedOut).toBe(false);
      expect(jsonRes.exitCode, `JSON audit stderr: ${jsonRes.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(jsonRes.stdout);
      assertPgFindingsContract(findings);

      const doc1 = findings.filter((f) => f.line >= 1 && f.line <= 22);
      const doc2 = findings.filter((f) => f.line >= 24 && f.line <= 40);
      const doc3 = findings.filter((f) => f.line >= 42 && f.line <= 49);

      expect(doc1.length).toBeGreaterThanOrEqual(3);
      expect(
        doc1.some((f) => /privileged/i.test(findingPrimaryText(f)) && f.line >= 18 && f.line <= 22),
      ).toBe(true);
      expect(
        doc1.some(
          (f) => /hostNetwork|host.?network/i.test(findingPrimaryText(f)) && f.line >= 15 && f.line <= 17,
        ),
      ).toBe(true);

      expect(doc2.length).toBeGreaterThanOrEqual(1);
      expect(doc2.some((f) => /tls|https|ingress|encrypt/i.test(findingPrimaryText(f)))).toBe(true);

      expect(doc3.length).toBeGreaterThanOrEqual(1);
      expect(
        doc3.some((f) => /wildcard|\*|over.?permissive|rbac/i.test(findingPrimaryText(f))),
      ).toBe(true);

      expect(Math.max(...doc1.map((f) => f.line))).toBeLessThan(23);
      expect(Math.min(...doc2.map((f) => f.line))).toBeGreaterThan(23);
      expect(Math.max(...doc2.map((f) => f.line))).toBeLessThan(41);
      expect(Math.min(...doc3.map((f) => f.line))).toBeGreaterThan(41);

      const sarifRes = await runPipeguard([
        'audit',
        filePath,
        '--type',
        'auto',
        '--format',
        'sarif',
        '--fail-on',
        'none',
        '--license-key',
        licenseKey,
      ]);
      expect(sarifRes.timedOut).toBe(false);
      expect(sarifRes.exitCode, `SARIF audit stderr: ${sarifRes.stderr}`).toBe(0);

      const sarif = assertValidSarif(sarifRes.stdout, {
        expectedTool: 'pipeguard',
        minResults: findings.length,
      });
      const firstRun = sarif.runs[0];
      expect(firstRun).toBeDefined();
      const startLines = (firstRun?.results ?? [])
        .map((r) => r.locations?.[0]?.physicalLocation?.region?.startLine)
        .filter((line): line is number => typeof line === 'number');

      expect(startLines.some((l) => l >= 1 && l <= 22)).toBe(true);
      expect(startLines.some((l) => l >= 24 && l <= 40)).toBe(true);
      expect(startLines.some((l) => l >= 42 && l <= 49)).toBe(true);
    }, 't3-13-');

    await gotoRoute(page, '/pipeguard/k8s-hardening/');
    await page.getByTestId(TEST_IDS.pgTypeSelect).selectOption('auto');
    await page.getByTestId(TEST_IDS.pgInput).fill(K8S_3DOC_DEPLOY_INGRESS_CLUSTERROLE);

    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect
      .poll(
        async () => {
          const items = await getRenderedFindings(list);
          const joined = items.join('\n');
          return (
            items.length >= 5 &&
            /privileged/i.test(joined) &&
            /tls|ingress/i.test(joined) &&
            /wildcard|\*|rbac/i.test(joined)
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    zeroEgress.assertNoViolations('T3-13');
  });

  test('[T3-14] PG-02 x PG-03: GHA OWASP security engine and 2026 cost/rounding simulator surface both security and FinOps findings while keeping dollar metrics intact under filtering', async ({
    page,
    zeroEgress,
  }) => {
    const expectedCost = computeGha2026MonthlyCost(
      ['macos', 'macos', 'linux-x64', 'linux-x64'],
      1000,
      65,
    );
    expect(expectedCost.billedMonthlyUsd).toBe(272);
    expect(expectedCost.roundingWasteUsd).toBe(124.67);

    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    await page.getByTestId(TEST_IDS.pgInput).fill(GHA_RCE_AND_MACOS_MATRIX);
    await page.getByTestId(TEST_IDS.pgRunsInput).fill('1000');
    await page.getByTestId(TEST_IDS.pgDurationInput).fill('65');

    const monthlyCost = page.getByTestId(TEST_IDS.pgMonthlyCost);
    const roundingWaste = page.getByTestId(TEST_IDS.pgRoundingWaste);
    const savingsEstimate = page.getByTestId(TEST_IDS.pgSavingsEstimate);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    const sevFilter = page.getByTestId(TEST_IDS.pgFilterSeverity);
    const stdFilter = page.getByTestId(TEST_IDS.pgFilterStandard);

    await pollUsdCloseTo(monthlyCost, 272.0, 0.02);
    await pollUsdCloseTo(roundingWaste, 124.67, 0.02);
    await expect
      .poll(
        async () => {
          try {
            const val = parseUsd(await readFieldText(savingsEstimate));
            return val > 0 && val <= 272.0;
          } catch {
            return false;
          }
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    let allFindings: string[] = [];
    await expect
      .poll(
        async () => {
          allFindings = await getRenderedFindings(list);
          return allFindings.length >= 4;
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    // Filter severity to critical -> subset shown, FinOps dollar totals unchanged
    await selectFilterOption(sevFilter, /^critical$/i);
    await expect
      .poll(
        async () => {
          const items = await getRenderedFindings(list);
          return (
            items.length >= 1 &&
            items.length < allFindings.length &&
            items.every((item) => /\bcritical\b/i.test(item))
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);
    await pollUsdCloseTo(monthlyCost, 272.0, 0.02);
    await pollUsdCloseTo(roundingWaste, 124.67, 0.02);

    // Reset severity, filter by OWASP -> findings shown & FinOps totals still unchanged
    await selectFilterOption(sevFilter, /^(?:all(?:\s+severit(?:y|ies))?|any|reset|)$/i);
    await selectFilterOption(stdFilter, /owasp/i);
    await expect
      .poll(
        async () => {
          const items = await getRenderedFindings(list);
          return items.length >= 1 && items.every((item) => /owasp/i.test(item));
        },
        { timeout: 10_000 },
      )
      .toBe(true);
    await pollUsdCloseTo(monthlyCost, 272.0, 0.02);
    await pollUsdCloseTo(roundingWaste, 124.67, 0.02);

    await selectFilterOption(stdFilter, /^(?:all(?:\s+standards?)?|any|reset|)$/i);
    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBe(allFindings.length);

    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('rce-cost.yml', GHA_RCE_AND_MACOS_MATRIX);
      const cliRes = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--runs-per-month',
        '1000',
        '--avg-seconds',
        '65',
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);
      expect(cliRes.timedOut).toBe(false);
      expect(cliRes.exitCode).toBe(1);

      const findings = parseCliFindingsJson(cliRes.stdout);
      assertPgFindingsContract(findings);
      expect(
        findings.some((f) =>
          /pull_request_target|injection|write-all|permissions/i.test(findingPrimaryText(f)),
        ),
      ).toBe(true);
      expect(
        findings.some((f) =>
          /concurrency|timeout-minutes|macos|cost|rounding/i.test(findingPrimaryText(f)),
        ),
      ).toBe(true);
      expect(new Set(findings.map((f) => f.category)).size).toBeGreaterThanOrEqual(2);
    }, 't3-14-');

    zeroEgress.assertNoViolations('T3-14');
  });

  test('[T3-15] PG-02 x PG-07: GHA security findings trigger deterministic auto-fix adding permissions, timeout-minutes, and concurrency with valid YAML and posture score jump', async ({
    page,
    zeroEgress,
  }) => {
    const forbiddenSecrets = [SYNTHETIC_SECRETS.githubPat, SYNTHETIC_SECRETS.stripeLive] as const;

    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);

    await pgInput.fill(PG_GHA_VULNERABLE_RCE_COST);

    let beforeCount = 0;
    await expect
      .poll(
        async () => {
          beforeCount = (await getRenderedFindings(list)).length;
          return beforeCount >= 5;
        },
        { timeout: 15_000 },
      )
      .toBe(true);
    const beforeScore = await readPostureScore(page);
    expect(beforeScore).toBeLessThan(70);

    await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
    let diffText = '';
    await expect
      .poll(
        async () => {
          diffText = await readFieldText(page.getByTestId(TEST_IDS.pgAutofixDiff));
          return /^@@\s+-\d+/m.test(diffText);
        },
        { timeout: 15_000 },
      )
      .toBe(true);
    assertUnifiedDiffStructure(diffText, 'T3-15 GHA autofix diff');

    await page.getByTestId(TEST_IDS.pgAutofixApplyBtn).click();
    await expect
      .poll(
        async () => {
          try {
            const updated = await readFieldText(pgInput);
            const count = (await getRenderedFindings(list)).length;
            const score = await readPostureScore(page);
            return (
              updated.trimEnd() !== PG_GHA_VULNERABLE_RCE_COST.trimEnd() &&
              count < beforeCount &&
              score >= beforeScore &&
              score >= 0 &&
              score <= 100
            );
          } catch {
            return false;
          }
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const patched = await readFieldText(pgInput);
    assertBasicYamlIntegrity(patched, 'T3-15 GHA patched');
    expect(patched).toMatch(/permissions:/i);
    expect(patched).toMatch(/timeout-minutes:/i);
    expect(patched).toMatch(/concurrency:/i);
    expect(patched).not.toMatch(/permissions:\s*write-all/i);
    expect(patched).toContain('jobs:');
    expect(patched).toContain('matrix-build:');
    expect(patched).toContain('release-helper:');
    expect(patched).toContain('actions/checkout');

    await withTempDir(async (ws) => {
      const origPath = await ws.writeFile('orig.yml', `${PG_GHA_VULNERABLE_RCE_COST}\n`);
      const patchedPath = await ws.writeFile('patched.yml', `${patched.trimEnd()}\n`);
      const pass1Path = ws.resolve('pass1.yml');
      const pass2Path = ws.resolve('pass2.yml');

      const origRes = await runPipeguard([
        'audit',
        origPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(origRes.exitCode).toBe(0);
      const origCli = parseCliFindingsJson(origRes.stdout);

      const patchedRes = await runPipeguard([
        'audit',
        patchedPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(patchedRes.exitCode, `Patched re-audit stderr: ${patchedRes.stderr}`).toBe(0);
      for (const secret of forbiddenSecrets) {
        expect(patchedRes.stdout).not.toContain(secret);
      }
      const patchedCli = parseCliFindingsJson(patchedRes.stdout);
      assertPgFindingsContract(patchedCli, forbiddenSecrets);
      expect(patchedCli.length).toBeLessThan(origCli.length);

      // CLI --autofix idempotency
      const fix1 = await runPipeguard([
        'audit',
        origPath,
        '--type',
        'github-actions',
        '--autofix',
        '--out',
        pass1Path,
        '--fail-on',
        'none',
      ]);
      expect(fix1.exitCode).toBe(0);
      const fix2 = await runPipeguard([
        'audit',
        pass1Path,
        '--type',
        'github-actions',
        '--autofix',
        '--out',
        pass2Path,
        '--fail-on',
        'none',
      ]);
      expect(fix2.exitCode).toBe(0);
      expect(await ws.readFile('pass2.yml')).toBe(await ws.readFile('pass1.yml'));
    }, 't3-15-');

    zeroEgress.assertNoViolations('T3-15');
  });

  test('[T3-16] PG-03 x PG-11: 2026 cost simulator transitions deterministically between PASS and FAIL across maxMonthlyCiCostUsd budget gate in Web and CLI', async ({
    page,
    zeroEgress,
  }) => {
    expect(computeGha2026MonthlyCost(['linux-x64'], 1000, 65).billedMonthlyUsd).toBe(12);
    expect(computeGha2026MonthlyCost(['linux-x64'], 1500, 65).billedMonthlyUsd).toBe(18);
    expect(computeGha2026MonthlyCost(['linux-x64'], 1500, 60).billedMonthlyUsd).toBe(9);
    expect(computeGha2026MonthlyCost(['linux-x64'], 1500, 60).roundingWasteUsd).toBe(0);

    const budgetPolicy = 'version: 1\nmaxMonthlyCiCostUsd: 15\n';

    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    const demo = await activateDemoLicense(page);
    const licenseKey = demo.key ?? (await resolveDemoLicenseKey({ page }));

    await page.getByTestId(TEST_IDS.pgInput).fill(PG_GHA_SINGLE_LINUX);
    await page.getByTestId(TEST_IDS.pgRunsInput).fill('1000');
    await page.getByTestId(TEST_IDS.pgDurationInput).fill('65');

    const monthlyCost = page.getByTestId(TEST_IDS.pgMonthlyCost);
    const roundingWaste = page.getByTestId(TEST_IDS.pgRoundingWaste);
    const budgetStatus = page.getByTestId(TEST_IDS.pgBudgetStatus);

    await pollUsdCloseTo(monthlyCost, 12.0, 0.02);

    await page.getByTestId(TEST_IDS.pgPolicyInput).fill(budgetPolicy);
    await page.getByTestId(TEST_IDS.pgPolicyApplyBtn).click();

    await expect
      .poll(
        async () => {
          const text = await readFieldText(budgetStatus);
          return /pass|within|ok|under/i.test(text) && !/fail|exceed/i.test(text);
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    // 1500 runs x 65s -> $18.00 > $15 -> FAIL
    await page.getByTestId(TEST_IDS.pgRunsInput).fill('1500');
    await pollUsdCloseTo(monthlyCost, 18.0, 0.02);
    await expect
      .poll(async () => /fail|exceed|over|breach/i.test(await readFieldText(budgetStatus)), {
        timeout: 10_000,
      })
      .toBe(true);

    // 1500 runs x 60s -> $9.00, $0.00 rounding waste <= $15 -> PASS
    await page.getByTestId(TEST_IDS.pgDurationInput).fill('60');
    await pollUsdCloseTo(monthlyCost, 9.0, 0.02);
    await pollUsdCloseTo(roundingWaste, 0.0, 0.01);
    await expect
      .poll(
        async () => {
          const text = await readFieldText(budgetStatus);
          return /pass|within|ok|under/i.test(text) && !/fail|exceed/i.test(text);
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    // CLI parity across all 3 budget states with --fail-on none
    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('single-linux.yml', `${PG_GHA_SINGLE_LINUX}\n`);
      const policyPath = await ws.writeFile('budget15.yml', budgetPolicy);

      const cases = [
        { runs: '1000', secs: '65', expectedExit: 0 },
        { runs: '1500', secs: '65', expectedExit: 1 },
        { runs: '1500', secs: '60', expectedExit: 0 },
      ] as const;

      for (const c of cases) {
        const res = await runPipeguard([
          'audit',
          wfPath,
          '--type',
          'github-actions',
          '--policy',
          policyPath,
          '--runs-per-month',
          c.runs,
          '--avg-seconds',
          c.secs,
          '--fail-on',
          'none',
          '--license-key',
          licenseKey,
        ]);
        expect(res.timedOut).toBe(false);
        expect(
          res.exitCode,
          `CLI (${c.runs}x${c.secs}s) stderr: ${res.stderr}`,
        ).toBe(c.expectedExit);
      }
    }, 't3-16-');

    zeroEgress.assertNoViolations('T3-16');
  });

  test('[T3-17] PG-04 x PG-07: Dockerfile CIS and layer-cache linter pairs with deterministic auto-fix to produce valid hardened Dockerfile with fewer findings and higher posture score', async ({
    page,
    zeroEgress,
  }) => {
    const forbiddenSecrets = [
      SYNTHETIC_SECRETS.npmToken,
      SYNTHETIC_SECRETS.awsSecretKey,
    ] as const;

    await gotoRoute(page, '/pipeguard/dockerfile-linter/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);

    await pgInput.fill(PG_DOCKERFILE_VULNERABLE);

    let beforeCount = 0;
    await expect
      .poll(
        async () => {
          const items = await getRenderedFindings(list);
          beforeCount = items.length;
          return (
            beforeCount >= 5 &&
            items.some((t) => /\bsudo\b|remote\s+url|PG-DF-005|PG-DF-013/i.test(t))
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);
    const beforeScore = await readPostureScore(page);

    await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
    let diffText = '';
    await expect
      .poll(
        async () => {
          diffText = await readFieldText(page.getByTestId(TEST_IDS.pgAutofixDiff));
          return /^@@\s+-\d+/m.test(diffText);
        },
        { timeout: 15_000 },
      )
      .toBe(true);
    assertUnifiedDiffStructure(diffText, 'T3-17 Dockerfile diff');

    await page.getByTestId(TEST_IDS.pgAutofixApplyBtn).click();
    await expect
      .poll(
        async () => {
          try {
            const updated = await readFieldText(pgInput);
            const count = (await getRenderedFindings(list)).length;
            const score = await readPostureScore(page);
            return (
              updated.trimEnd() !== PG_DOCKERFILE_VULNERABLE.trimEnd() &&
              count < beforeCount &&
              score >= beforeScore &&
              score >= 0 &&
              score <= 100
            );
          } catch {
            return false;
          }
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const patched = await readFieldText(pgInput);
    assertBasicDockerfileIntegrity(patched, 'T3-17 Dockerfile');
    expect(patched).toMatch(/^\s*USER\s+(?!root\b)\S+|--no-install-recommends|rm\s+-rf\s+\/var\/lib\/apt\/lists/im);
    expect(patched).toContain('AS builder');
    expect(patched).toContain('AS runtime');
    expect(patched).toContain('COPY --from=builder');
    expect(patched).toContain('EXPOSE 8080');
    expect(patched).toContain('CMD');

    await withTempDir(async (ws) => {
      const origPath = await ws.writeFile('Dockerfile.orig', `${PG_DOCKERFILE_VULNERABLE}\n`);
      const patchedPath = await ws.writeFile('Dockerfile.patched', `${patched.trimEnd()}\n`);

      const origRes = await runPipeguard([
        'audit',
        origPath,
        '--type',
        'dockerfile',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(origRes.exitCode).toBe(0);
      const beforeCli = parseCliFindingsJson(origRes.stdout);

      const patchedRes = await runPipeguard([
        'audit',
        patchedPath,
        '--type',
        'dockerfile',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(patchedRes.exitCode, `Dockerfile re-audit stderr: ${patchedRes.stderr}`).toBe(0);
      for (const secret of forbiddenSecrets) {
        expect(patchedRes.stdout).not.toContain(secret);
      }
      const afterCli = parseCliFindingsJson(patchedRes.stdout);
      assertPgFindingsContract(afterCli, forbiddenSecrets);
      expect(afterCli.length).toBeLessThan(beforeCli.length);
      expect(afterCli.length).toBeGreaterThan(0);
    }, 't3-17-');

    zeroEgress.assertNoViolations('T3-17');
  });

  test('[T3-18] PG-05 x PG-07: Multi-doc K8s hardening auto-fix hardens Deployment while preserving sibling ClusterRole and ClusterRoleBinding manifests intact', async ({
    page,
    zeroEgress,
  }) => {
    await gotoRoute(page, '/pipeguard/k8s-hardening/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);

    await pgInput.fill(PG_K8S_VULNERABLE_MULTIDOC);

    let beforeCount = 0;
    await expect
      .poll(
        async () => {
          const items = await getRenderedFindings(list);
          beforeCount = items.length;
          return (
            beforeCount >= 5 &&
            items.some((t) =>
              /cluster-admin|ClusterRole|hostNetwork|hostPID|readOnlyRootFilesystem|PG-K8S/i.test(t),
            ) &&
            !items.some((t) =>
              /runAsUser:\s*0|Dangerous Linux Capability|Hardcoded Secret in Container|Access to secrets|PG-K8S-004|PG-K8S-007|PG-K8S-017|PG-K8S-022/i.test(
                t,
              ),
            )
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);
    const beforeScore = await readPostureScore(page);

    await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
    let diffText = '';
    await expect
      .poll(
        async () => {
          diffText = await readFieldText(page.getByTestId(TEST_IDS.pgAutofixDiff));
          return /^@@\s+-\d+/m.test(diffText);
        },
        { timeout: 15_000 },
      )
      .toBe(true);
    assertUnifiedDiffStructure(diffText, 'T3-18 K8s multidoc diff');

    await page.getByTestId(TEST_IDS.pgAutofixApplyBtn).click();
    await expect
      .poll(
        async () => {
          try {
            const updated = await readFieldText(pgInput);
            const count = (await getRenderedFindings(list)).length;
            const score = await readPostureScore(page);
            return (
              updated.trimEnd() !== PG_K8S_VULNERABLE_MULTIDOC.trimEnd() &&
              count < beforeCount &&
              score >= beforeScore &&
              score >= 0 &&
              score <= 100
            );
          } catch {
            return false;
          }
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const patched = await readFieldText(pgInput);
    assertBasicYamlIntegrity(patched, 'T3-18 K8s multidoc');
    const docs = patched
      .split(/^---\s*$/m)
      .map((d) => d.trim())
      .filter((d) => d.length > 0);
    expect(docs).toHaveLength(3);

    const doc0 = docs[0] ?? '';
    const doc1 = docs[1] ?? '';
    const doc2 = docs[2] ?? '';
    expect(doc0).toContain('kind: Deployment');
    expect(doc0).toContain('payments-api');
    expect(doc0).toMatch(
      /runAsNonRoot|readOnlyRootFilesystem|allowPrivilegeEscalation:\s*false|capabilities|limits/i,
    );
    expect(doc1).toContain('kind: ClusterRole');
    expect(doc1).toContain('wildcard-admin-role');
    expect(doc2).toContain('kind: ClusterRoleBinding');
    expect(doc2).toContain('default-sa-cluster-admin');

    await withTempDir(async (ws) => {
      const origPath = await ws.writeFile('orig.yaml', `${PG_K8S_VULNERABLE_MULTIDOC}\n`);
      const patchedPath = await ws.writeFile('patched.yaml', `${patched.trimEnd()}\n`);

      const origRes = await runPipeguard([
        'audit',
        origPath,
        '--type',
        'kubernetes',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(origRes.exitCode).toBe(0);
      const beforeCli = parseCliFindingsJson(origRes.stdout);

      const patchedRes = await runPipeguard([
        'audit',
        patchedPath,
        '--type',
        'kubernetes',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(patchedRes.exitCode, `K8s re-audit stderr: ${patchedRes.stderr}`).toBe(0);
      const afterCli = parseCliFindingsJson(patchedRes.stdout);
      assertPgFindingsContract(afterCli);
      expect(afterCli.length).toBeLessThan(beforeCli.length);
      expect(
        afterCli.some((f) => /wildcard|\*|rbac/i.test(findingPrimaryText(f))),
      ).toBe(true);
      expect(
        afterCli.some((f) => /cluster-admin/i.test(findingPrimaryText(f))),
      ).toBe(true);
    }, 't3-18-');

    zeroEgress.assertNoViolations('T3-18');
  });

  test('[T3-19] PG-06 x PG-07: Docker Compose hardening analyzer pairs with deterministic auto-fix preserving services while reducing findings and raising posture score', async ({
    page,
    zeroEgress,
  }) => {
    const forbiddenSecrets = [
      ENTROPY_FIXTURES.highEntropySecrets.dbPassword,
      SYNTHETIC_SECRETS.stripeLive,
    ] as const;

    await gotoRoute(page, '/pipeguard/');
    await page.getByTestId(TEST_IDS.pgTypeSelect).selectOption('compose');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);

    await pgInput.fill(PG_COMPOSE_VULNERABLE);

    let beforeCount = 0;
    await expect
      .poll(
        async () => {
          const items = await getRenderedFindings(list);
          beforeCount = items.length;
          return (
            beforeCount >= 5 &&
            items.some((t) =>
              /privileged|docker\.sock|network_mode|cap_drop|read_only|compose/i.test(t),
            ) &&
            !items.some((t) => /pull_request_target|actions\/checkout/i.test(t))
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);
    const beforeScore = await readPostureScore(page);

    await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
    let diffText = '';
    await expect
      .poll(
        async () => {
          diffText = await readFieldText(page.getByTestId(TEST_IDS.pgAutofixDiff));
          return /^@@\s+-\d+/m.test(diffText);
        },
        { timeout: 15_000 },
      )
      .toBe(true);
    assertUnifiedDiffStructure(diffText, 'T3-19 Compose diff');

    await page.getByTestId(TEST_IDS.pgAutofixApplyBtn).click();
    await expect
      .poll(
        async () => {
          try {
            const updated = await readFieldText(pgInput);
            const count = (await getRenderedFindings(list)).length;
            const score = await readPostureScore(page);
            return (
              updated.trimEnd() !== PG_COMPOSE_VULNERABLE.trimEnd() &&
              count < beforeCount &&
              score >= beforeScore &&
              score >= 0 &&
              score <= 100
            );
          } catch {
            return false;
          }
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const patched = await readFieldText(pgInput);
    assertBasicYamlIntegrity(patched, 'T3-19 Compose');
    expect(patched).toMatch(/cap_drop|read_only|security_opt|127\.0\.0\.1:/i);
    expect(patched).toContain('api:');
    expect(patched).toContain('postgres:');
    expect(patched).toContain('redis:');
    expect(patched).toContain('5432');
    expect(patched).toContain('6379');

    await withTempDir(async (ws) => {
      const origPath = await ws.writeFile('orig-compose.yml', `${PG_COMPOSE_VULNERABLE}\n`);
      const patchedPath = await ws.writeFile('patched-compose.yml', `${patched.trimEnd()}\n`);

      const origRes = await runPipeguard([
        'audit',
        origPath,
        '--type',
        'compose',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(origRes.exitCode).toBe(0);
      const beforeCli = parseCliFindingsJson(origRes.stdout);

      const patchedRes = await runPipeguard([
        'audit',
        patchedPath,
        '--type',
        'compose',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(patchedRes.exitCode, `Compose re-audit stderr: ${patchedRes.stderr}`).toBe(0);
      for (const secret of forbiddenSecrets) {
        expect(patchedRes.stdout).not.toContain(secret);
      }
      const afterCli = parseCliFindingsJson(patchedRes.stdout);
      assertPgFindingsContract(afterCli, forbiddenSecrets);
      expect(afterCli.length).toBeLessThan(beforeCli.length);
    }, 't3-19-');

    zeroEgress.assertNoViolations('T3-19');
  });

  test('[T3-20] PG-07 x PG-08: Applying auto-fix under active severity/standard filters shrinks filtered findings and increases posture score monotonically', async ({
    page,
    zeroEgress,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    const sevFilter = page.getByTestId(TEST_IDS.pgFilterSeverity);
    const stdFilter = page.getByTestId(TEST_IDS.pgFilterStandard);

    await pgInput.fill(GHA_FIXABLE_MONOTONIC_WF);

    let allBefore = 0;
    let scoreBefore = -1;
    await expect
      .poll(
        async () => {
          allBefore = (await getRenderedFindings(list)).length;
          try {
            scoreBefore = await readPostureScore(page);
          } catch {
            return false;
          }
          return allBefore >= 3 && scoreBefore > 0 && scoreBefore < 100;
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const gradeBefore = await readPostureGrade(page);
    expect(gradeBefore).toMatch(/^[A-DF]$/);
    expect(scoreBefore).toBeGreaterThan(0);
    expect(scoreBefore).toBeLessThan(100);

    // Activate OWASP standard filter; score must stay unchanged
    await selectFilterOption(stdFilter, /owasp/i);
    let owaspBefore = 0;
    await expect
      .poll(
        async () => {
          const items = await getRenderedFindings(list);
          owaspBefore = items.length;
          return owaspBefore >= 1 && items.every((item) => /owasp/i.test(item));
        },
        { timeout: 10_000 },
      )
      .toBe(true);
    expect(await readPostureScore(page)).toBe(scoreBefore);

    // Generate & apply auto-fix while OWASP filter is active
    await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
    await expect
      .poll(
        async () => /^@@\s+-\d+/m.test(await readFieldText(page.getByTestId(TEST_IDS.pgAutofixDiff))),
        { timeout: 15_000 },
      )
      .toBe(true);
    await page.getByTestId(TEST_IDS.pgAutofixApplyBtn).click();

    let scoreAfter = scoreBefore;
    await expect
      .poll(
        async () => {
          try {
            const updated = await readFieldText(pgInput);
            scoreAfter = await readPostureScore(page);
            return (
              updated.trimEnd() !== GHA_FIXABLE_MONOTONIC_WF.trimEnd() &&
              scoreAfter > scoreBefore
            );
          } catch {
            return false;
          }
        },
        { timeout: 15_000 },
      )
      .toBe(true);
    expect(scoreAfter).toBeGreaterThan(scoreBefore);
    expect(scoreAfter).toBeLessThanOrEqual(100);
    const gradeAfter = await readPostureGrade(page);
    expect(gradeAfter).toMatch(/^[A-DF]$/);

    let owaspAfterItems: string[] = [];
    await expect
      .poll(
        async () => {
          owaspAfterItems = await getRenderedFindings(list);
          return (
            owaspAfterItems.length >= 1 &&
            owaspAfterItems.length < owaspBefore &&
            owaspAfterItems.every((item) => /owasp/i.test(item))
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    // Reset standard filter -> full remaining count strictly < allBefore, score remains scoreAfter
    await selectFilterOption(stdFilter, /^(?:all(?:\s+standards?)?|any|all[-_]standards?|reset|)$/i);
    let allAfter = 0;
    await expect
      .poll(
        async () => {
          allAfter = (await getRenderedFindings(list)).length;
          return allAfter >= 1 && allAfter < allBefore && allAfter >= owaspAfterItems.length;
        },
        { timeout: 10_000 },
      )
      .toBe(true);
    expect(allAfter).toBeLessThan(allBefore);
    expect(await readPostureScore(page)).toBe(scoreAfter);

    // Filter by high severity -> unpinned action remains visible as high, score still scoreAfter
    await selectFilterOption(sevFilter, /^high$/i);
    let highAfterItems: string[] = [];
    await expect
      .poll(
        async () => {
          highAfterItems = await getRenderedFindings(list);
          return (
            highAfterItems.length >= 1 &&
            highAfterItems.every((item) => /\bhigh\b/i.test(item))
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);
    expect(highAfterItems.length).toBeLessThanOrEqual(allAfter);
    expect(await readPostureScore(page)).toBe(scoreAfter);

    zeroEgress.assertNoViolations('T3-20');
  });

  test('[T3-21] PG-07 x PG-12: Web and CLI auto-fix .patch exports apply cleanly via real git apply with matching post-patch finding reduction', async ({
    page,
    zeroEgress,
  }) => {
    const original = `${PG_GHA_VULNERABLE_RCE_COST}\n`;

    await gotoRoute(page, '/pipeguard/');
    const demo = await activateDemoLicense(page);
    const licenseKey = demo.key ?? (await resolveDemoLicenseKey({ page }));

    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);

    await pgInput.fill(original);
    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 15_000 })
      .toBeGreaterThanOrEqual(5);

    await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
    await expect
      .poll(
        async () => /^@@\s+-\d+/m.test(await readFieldText(page.getByTestId(TEST_IDS.pgAutofixDiff))),
        { timeout: 15_000 },
      )
      .toBe(true);

    const webPatchDl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportPatchBtn).click(),
    );
    expect(webPatchDl.filename).toMatch(/\.(patch|diff)$/i);
    const webPatchInfo = inspectUnifiedPatch(webPatchDl.text);

    await page.getByTestId(TEST_IDS.pgAutofixApplyBtn).click();
    let webAppliedYaml = '';
    await expect
      .poll(
        async () => {
          webAppliedYaml = await readFieldText(pgInput);
          return webAppliedYaml !== original;
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    await withTempDir(async (ws) => {
      // Repo 1: apply Web .patch via real git apply
      const repo1Dir = ws.resolve('repo1');
      const webTargetAbs = await ws.writeFile(
        path.posix.join('repo1', webPatchInfo.targetRelPath),
        original,
      );
      await ws.writeFile('repo1/web.patch', webPatchDl.text);
      const webAppliedAbs = await ws.writeFile('web-applied.yml', `${webAppliedYaml.trimEnd()}\n`);

      expect(runGit(['init', '-q'], repo1Dir).status).toBe(0);

      const beforeRes = await runPipeguard([
        'audit',
        webTargetAbs,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(beforeRes.exitCode).toBe(0);
      const beforeFindings = parseCliFindingsJson(beforeRes.stdout);
      expect(beforeFindings.length).toBeGreaterThanOrEqual(5);

      applyPatchWithGit(repo1Dir, 'web.patch', webPatchInfo.hasABPrefix);

      const afterWebPatchRes = await runPipeguard([
        'audit',
        webTargetAbs,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(afterWebPatchRes.exitCode).toBe(0);
      const afterWebPatchFindings = parseCliFindingsJson(afterWebPatchRes.stdout);

      const webAppliedCliRes = await runPipeguard([
        'audit',
        webAppliedAbs,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(webAppliedCliRes.exitCode).toBe(0);
      const webAppliedCliFindings = parseCliFindingsJson(webAppliedCliRes.stdout);

      expect(afterWebPatchFindings.length).toBeLessThan(beforeFindings.length);
      expect(afterWebPatchFindings.length).toBe(webAppliedCliFindings.length);

      // Repo 2: apply CLI --autofix --patch-out via real git apply
      const repo2Dir = ws.resolve('repo2');
      await ws.writeFile('repo2/ci.yml', original);
      expect(runGit(['init', '-q'], repo2Dir).status).toBe(0);

      const cliGenRes = await runPipeguard(
        [
          'audit',
          'ci.yml',
          '--type',
          'github-actions',
          '--autofix',
          '--patch-out',
          'cli.patch',
          '--fail-on',
          'none',
          '--license-key',
          licenseKey,
        ],
        { cwd: repo2Dir },
      );
      expect(cliGenRes.timedOut).toBe(false);
      expect(cliGenRes.exitCode, `CLI patch gen stderr: ${cliGenRes.stderr}`).toBe(0);

      const cliPatchText = await ws.readFile('repo2/cli.patch');
      const cliPatchInfo = inspectUnifiedPatch(cliPatchText);
      expect(path.posix.basename(cliPatchInfo.targetRelPath)).toBe('ci.yml');

      applyPatchWithGit(repo2Dir, 'cli.patch', cliPatchInfo.hasABPrefix);

      const afterCliPatchRes = await runPipeguard(
        [
          'audit',
          'ci.yml',
          '--type',
          'github-actions',
          '--format',
          'json',
          '--fail-on',
          'none',
        ],
        { cwd: repo2Dir },
      );
      expect(afterCliPatchRes.exitCode).toBe(0);
      const afterCliPatchFindings = parseCliFindingsJson(afterCliPatchRes.stdout);

      expect(afterCliPatchFindings.length).toBeLessThan(beforeFindings.length);
      expect(afterCliPatchFindings.length).toBe(afterWebPatchFindings.length);
    }, 't3-21-');

    zeroEgress.assertNoViolations('T3-21');
  });

  test('[T3-22] PG-09 x PG-13: Built-in GHA and K8s fixtures export aligned Executive HTML, SARIF 2.1.0, and JUnit XML reports', async ({
    page,
    zeroEgress,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    await activateDemoLicense(page);

    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);

    // Fixture A: Built-in GitHub Actions sample
    await page.getByTestId(TEST_IDS.pgSampleGha).click();
    await expect
      .poll(
        async () => {
          const inp = await readFieldText(pgInput);
          const items = await getRenderedFindings(list);
          let cost = 0;
          try {
            cost = parseUsd(await readFieldText(page.getByTestId(TEST_IDS.pgMonthlyCost)));
          } catch {
            cost = 0;
          }
          return /jobs:/i.test(inp) && /runs-on:/i.test(inp) && items.length >= 3 && cost > 0;
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const ghaScore = await readPostureScore(page);
    const ghaGrade = await readPostureGrade(page);

    const ghaHtmlDl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportReportBtn).click(),
    );
    expect(ghaHtmlDl.text).toMatch(/<html/i);
    expect(ghaHtmlDl.text).not.toMatch(/<script[^>]+src=["']https?:\/\//i);
    expect(ghaHtmlDl.text).not.toMatch(/<link[^>]+href=["']https?:\/\//i);
    const ghaBody = extractVisibleHtmlBodyText(ghaHtmlDl.text);
    expect(ghaBody).toMatch(buildBidirectionalGradeRegex(escapeRegExp(ghaGrade)));
    expect(ghaBody).toContain(String(Math.round(ghaScore)));
    expect(ghaBody).toMatch(/OWASP/i);
    expect(ghaBody).toMatch(/\$\s*\d+(?:\.\d{2})?/);

    const ghaSarifDl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportSarifBtn).click(),
    );
    const sarifGha = assertValidSarif(ghaSarifDl.text, {
      expectedTool: 'pipeguard',
      minResults: 3,
    });
    const ghaResults = sarifGha.runs[0]?.results ?? [];
    for (const r of ghaResults) {
      expect(r.locations?.[0]?.physicalLocation?.region?.startLine).toBeGreaterThanOrEqual(1);
    }

    const ghaJunitDl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportJunitBtn).click(),
    );
    const junitGha = assertValidJunitXml(ghaJunitDl.text, {
      expectedTool: 'pipeguard',
      minFailures: 3,
    });
    expect(junitGha.failureCount).toBe(ghaResults.length);

    // Fixture B: Built-in Kubernetes multi-doc sample
    await page.getByTestId(TEST_IDS.pgSampleK8s).click();
    await expect
      .poll(
        async () => {
          const inp = await readFieldText(pgInput);
          const listText = await readFieldText(list);
          return (
            /^---\s*$/m.test(inp) &&
            /kind:\s*ClusterRole/i.test(inp) &&
            /wildcard|cluster-admin|rbac/i.test(listText) &&
            !/pull_request_target/i.test(listText)
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const k8sGrade = await readPostureGrade(page);

    const k8sHtmlDl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportReportBtn).click(),
    );
    expect(k8sHtmlDl.text).toMatch(/<html/i);
    expect(k8sHtmlDl.text).not.toMatch(/<script[^>]+src=["']https?:\/\//i);
    expect(k8sHtmlDl.text).not.toMatch(/<link[^>]+href=["']https?:\/\//i);
    const k8sBody = extractVisibleHtmlBodyText(k8sHtmlDl.text);
    expect(k8sBody).toMatch(buildBidirectionalGradeRegex(escapeRegExp(k8sGrade)));
    expect(k8sBody).toMatch(/NSA|CISA/i);

    const k8sSarifDl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportSarifBtn).click(),
    );
    const sarifK8s = assertValidSarif(k8sSarifDl.text, {
      expectedTool: 'pipeguard',
      minResults: 3,
    });
    const k8sResults = sarifK8s.runs[0]?.results ?? [];

    const k8sJunitDl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportJunitBtn).click(),
    );
    const junitK8s = assertValidJunitXml(k8sJunitDl.text, {
      expectedTool: 'pipeguard',
      minFailures: 3,
    });
    expect(junitK8s.failureCount).toBe(k8sResults.length);

    zeroEgress.assertNoViolations('T3-22');
  });

  test('[T3-23] PG-10 x PG-11: Repo ZIP batch audit applies .pipeguard.yml suppression and rolled-up multi-workflow maxMonthlyCiCostUsd budget gate', async ({
    page,
    zeroEgress,
  }) => {
    const combinedSpend = computeGha2026MonthlyCost(['linux-x64', 'macos'], 1000, 65);
    expect(combinedSpend.billedMonthlyUsd).toBe(136);

    await gotoRoute(page, '/pipeguard/');
    const demo = await activateDemoLicense(page);
    const licenseKey = demo.key ?? (await resolveDemoLicenseKey({ page }));

    // Discover exact unpinned-action ruleId dynamically via CLI JSON
    let targetRuleId = '';
    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('ci-linux.yml', GHA_LINUX_BATCH_WF);
      const res = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(res.exitCode).toBe(0);
      const findings = parseCliFindingsJson(res.stdout);
      const preferred =
        findings.find((f) => /pin|sha|checkout/i.test(findingPrimaryText(f))) ?? findings[0];
      expect(preferred).toBeDefined();
      if (!preferred) {
        throw new Error('Expected at least 1 finding on GHA_LINUX_BATCH_WF');
      }
      targetRuleId = preferred.id;
    }, 't3-23-discover-');

    expect(targetRuleId.length).toBeGreaterThan(0);
    const ruleTokenRx = new RegExp(
      `(?<![A-Za-z0-9_-])${escapeRegExp(targetRuleId)}(?![A-Za-z0-9_-])`,
    );

    const buildBatchPolicy = (maxUsd: number): string =>
      [
        'version: 1',
        `maxMonthlyCiCostUsd: ${maxUsd}`,
        'suppressions:',
        `  - ruleId: "${targetRuleId}"`,
        '    reason: "Approved temporary checkout pin waiver"',
        '    expires: "2099-12-31"',
      ].join('\n') + '\n';

    const policyFail = buildBatchPolicy(100);
    const policyPass = buildBatchPolicy(200);

    const repoZip = buildZip(
      {
        '.github/workflows/ci-linux.yml': GHA_LINUX_BATCH_WF,
        '.github/workflows/ci-macos.yml': GHA_MACOS_BATCH_WF,
        'services/api/Dockerfile': `${PG_DOCKERFILE_VULNERABLE}\n`,
        'k8s/payments.yaml': `${PG_K8S_VULNERABLE_MULTIDOC}\n`,
      },
      { compress: true },
    );

    await page.getByTestId(TEST_IDS.pgFileInput).setInputFiles({
      name: 'monorepo.zip',
      mimeType: 'application/zip',
      buffer: repoZip,
    });

    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect
      .poll(
        async () => {
          const text = await readFieldText(list);
          return (
            text.includes('ci-linux.yml') &&
            text.includes('ci-macos.yml') &&
            text.includes('Dockerfile') &&
            text.includes('payments.yaml') &&
            ruleTokenRx.test(text)
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    await page.getByTestId(TEST_IDS.pgRunsInput).fill('1000');
    await page.getByTestId(TEST_IDS.pgDurationInput).fill('65');
    await pollUsdCloseTo(page.getByTestId(TEST_IDS.pgMonthlyCost), 136.0, 0.02);

    const budgetStatus = page.getByTestId(TEST_IDS.pgBudgetStatus);

    // Apply policyFail ($136 > $100 -> FAIL + targetRuleId suppressed)
    await page.getByTestId(TEST_IDS.pgPolicyInput).fill(policyFail);
    await page.getByTestId(TEST_IDS.pgPolicyApplyBtn).click();
    await expect
      .poll(
        async () => {
          const listText = await readFieldText(list);
          const statusText = await readFieldText(budgetStatus);
          return (
            !ruleTokenRx.test(listText) &&
            listText.includes('Dockerfile') &&
            listText.includes('payments.yaml') &&
            /fail|exceed|over|breach/i.test(statusText)
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    // Apply policyPass ($136 <= $200 -> PASS + targetRuleId remains suppressed)
    await page.getByTestId(TEST_IDS.pgPolicyInput).fill(policyPass);
    await page.getByTestId(TEST_IDS.pgPolicyApplyBtn).click();
    await expect
      .poll(
        async () => {
          const listText = await readFieldText(list);
          const statusText = await readFieldText(budgetStatus);
          return (
            !ruleTokenRx.test(listText) &&
            /pass|within|ok|under/i.test(statusText) &&
            !/fail|exceed/i.test(statusText)
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    // CLI directory batch parity
    await withTempDir(async (ws) => {
      await ws.writeFile('repo/.github/workflows/ci-linux.yml', GHA_LINUX_BATCH_WF);
      await ws.writeFile('repo/.github/workflows/ci-macos.yml', GHA_MACOS_BATCH_WF);
      await ws.writeFile('repo/services/api/Dockerfile', `${PG_DOCKERFILE_VULNERABLE}\n`);
      await ws.writeFile('repo/k8s/payments.yaml', `${PG_K8S_VULNERABLE_MULTIDOC}\n`);
      await ws.writeFile('policy-fail.yml', policyFail);
      await ws.writeFile('policy-pass.yml', policyPass);

      const failRes = await runPipeguard(
        [
          'audit',
          'repo',
          '--policy',
          'policy-fail.yml',
          '--runs-per-month',
          '1000',
          '--avg-seconds',
          '65',
          '--format',
          'json',
          '--fail-on',
          'none',
          '--license-key',
          licenseKey,
        ],
        { cwd: ws.dir },
      );
      expect(failRes.timedOut).toBe(false);
      expect(failRes.exitCode, `CLI failRes stderr: ${failRes.stderr}`).toBe(1);
      const failFindings = parseCliFindingsJson(failRes.stdout);
      expect(failFindings.every((f) => f.id !== targetRuleId)).toBe(true);
      expect(failFindings.some((f) => f.file.includes('Dockerfile'))).toBe(true);
      expect(failFindings.some((f) => f.file.includes('payments.yaml'))).toBe(true);

      const passRes = await runPipeguard(
        [
          'audit',
          'repo',
          '--policy',
          'policy-pass.yml',
          '--runs-per-month',
          '1000',
          '--avg-seconds',
          '65',
          '--format',
          'json',
          '--fail-on',
          'none',
          '--license-key',
          licenseKey,
        ],
        { cwd: ws.dir },
      );
      expect(passRes.timedOut).toBe(false);
      expect(passRes.exitCode, `CLI passRes stderr: ${passRes.stderr}`).toBe(0);
      const passFindings = parseCliFindingsJson(passRes.stdout);
      expect(passFindings.every((f) => f.id !== targetRuleId)).toBe(true);
    }, 't3-23-');

    zeroEgress.assertNoViolations('T3-23');
  });

  test('[T3-24] PG-10 x PG-13: Repo directory batch audit with CLI --baseline passes unchanged debt and emits regression-only SARIF on a newly introduced Dockerfile finding', async ({
    page,
    zeroEgress,
  }) => {
    const licenseKey = await resolveDemoLicenseKey({ page });
    const dockerfileRegression = PG_DOCKERFILE_HARDENED.replace(
      'USER 10001:10001',
      'USER root\nRUN chmod 777 /srv/app',
    );
    expect(dockerfileRegression).not.toBe(PG_DOCKERFILE_HARDENED);

    await withTempDir(async (ws) => {
      await ws.writeFile('repo/.github/workflows/ci.yml', GHA_LEGACY_BASELINE_WF);
      await ws.writeFile('repo/k8s/deploy.yaml', `${PG_K8S_VULNERABLE_MULTIDOC}\n`);
      await ws.writeFile('repo/docker-compose.yml', `${PG_COMPOSE_VULNERABLE}\n`);
      await ws.writeFile('repo/docker/Dockerfile', `${PG_DOCKERFILE_HARDENED}\n`);

      // 1. Capture baseline findings across multi-file legacy debt
      const baseRes = await runPipeguard(
        [
          'audit',
          'repo',
          '--format',
          'json',
          '--fail-on',
          'none',
          '--license-key',
          licenseKey,
        ],
        { cwd: ws.dir },
      );
      expect(baseRes.timedOut).toBe(false);
      expect(baseRes.exitCode, `Baseline capture stderr: ${baseRes.stderr}`).toBe(0);
      const baselineFindings = parseCliFindingsJson(baseRes.stdout);
      expect(baselineFindings.length).toBeGreaterThanOrEqual(8);
      expect(baselineFindings.some((f) => f.file.includes('ci.yml'))).toBe(true);
      expect(baselineFindings.some((f) => f.file.includes('deploy.yaml'))).toBe(true);
      expect(baselineFindings.some((f) => f.file.includes('docker-compose.yml'))).toBe(true);

      await ws.writeFile('baseline.json', baseRes.stdout);

      // 2. Unchanged repo with --baseline passes (exit 0, 0 SARIF results)
      const unchangedRes = await runPipeguard(
        [
          'audit',
          'repo',
          '--baseline',
          'baseline.json',
          '--format',
          'sarif',
          '--fail-on',
          'high',
          '--license-key',
          licenseKey,
        ],
        { cwd: ws.dir },
      );
      expect(unchangedRes.timedOut).toBe(false);
      expect(unchangedRes.exitCode, `Unchanged baseline stderr: ${unchangedRes.stderr}`).toBe(0);
      const cleanSarif = assertValidSarif(unchangedRes.stdout, {
        expectedTool: 'pipeguard',
        minResults: 0,
      });
      expect(cleanSarif.runs[0]?.results).toHaveLength(0);

      // 3. Introduce Dockerfile regression ONLY -> exit 1 + regression-only SARIF/JSON/JUnit
      await ws.writeFile('repo/docker/Dockerfile', `${dockerfileRegression}\n`);

      const regSarifRes = await runPipeguard(
        [
          'audit',
          'repo',
          '--baseline',
          'baseline.json',
          '--format',
          'sarif',
          '--fail-on',
          'high',
          '--license-key',
          licenseKey,
        ],
        { cwd: ws.dir },
      );
      expect(regSarifRes.timedOut).toBe(false);
      expect(regSarifRes.exitCode).toBe(1);
      const regSarif = assertValidSarif(regSarifRes.stdout, {
        expectedTool: 'pipeguard',
        minResults: 1,
        forbiddenSecrets: [
          SYNTHETIC_SECRETS.stripeLive,
          ENTROPY_FIXTURES.highEntropySecrets.dbPassword,
        ],
      });
      const sarifResults = regSarif.runs[0]?.results ?? [];
      expect(sarifResults.length).toBeGreaterThanOrEqual(1);
      expect(sarifResults.length).toBeLessThan(baselineFindings.length);

      for (const r of sarifResults) {
        const uri = r.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? '';
        expect(uri).toContain('Dockerfile');
        expect(uri).not.toContain('ci.yml');
        expect(uri).not.toContain('deploy.yaml');
        expect(uri).not.toContain('docker-compose.yml');
      }

      const regJsonRes = await runPipeguard(
        [
          'audit',
          'repo',
          '--baseline',
          'baseline.json',
          '--format',
          'json',
          '--fail-on',
          'high',
          '--license-key',
          licenseKey,
        ],
        { cwd: ws.dir },
      );
      expect(regJsonRes.timedOut).toBe(false);
      expect(regJsonRes.exitCode).toBe(1);
      const regJson = parseCliFindingsJson(regJsonRes.stdout);
      assertPgFindingsContract(regJson);
      expect(regJson).toHaveLength(sarifResults.length);
      for (const f of regJson) {
        expect(f.file).toContain('Dockerfile');
        expect(f.file).not.toContain('ci.yml');
        expect(f.file).not.toContain('deploy.yaml');
        expect(f.file).not.toContain('docker-compose.yml');
      }

      const regJunitRes = await runPipeguard(
        [
          'audit',
          'repo',
          '--baseline',
          'baseline.json',
          '--format',
          'junit',
          '--fail-on',
          'high',
          '--license-key',
          licenseKey,
        ],
        { cwd: ws.dir },
      );
      expect(regJunitRes.timedOut).toBe(false);
      expect(regJunitRes.exitCode).toBe(1);
      const regJunit = assertValidJunitXml(regJunitRes.stdout, {
        expectedTool: 'pipeguard',
        minFailures: sarifResults.length,
      });
      expect(regJunit.failureCount).toBe(sarifResults.length);
    }, 't3-24-');

    zeroEgress.assertNoViolations('T3-24');
  });
});

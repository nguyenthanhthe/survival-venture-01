import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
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
import {
  ENTROPY_FIXTURES,
  MINIMAL_PNG_1X1,
  PG_COMPOSE_VULNERABLE,
  PG_DOCKERFILE_VULNERABLE,
  PG_K8S_VULNERABLE_MULTIDOC,
  SYNTHETIC_SECRETS,
  computeGha2026MonthlyCost,
} from '../../helpers/data-fixtures';
import { buildZip, parseZip } from '../../helpers/zip-fixtures';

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
  tolerance = 0.05,
): Promise<number> {
  let latest = Number.NaN;
  await expect
    .poll(
      async () => {
        try {
          latest = parseUsd(await readFieldText(locator));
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

function parseScore(rawText: string): number {
  const match = rawText.trim().match(/-?\d+(?:\.\d+)?/);
  if (!match) {
    throw new Error(`Unable to parse numeric posture score from "${rawText}"`);
  }
  const value = Number(match[0]);
  if (!Number.isFinite(value)) {
    throw new Error(`Posture score is non-finite: "${rawText}"`);
  }
  return value;
}

function parseGrade(rawText: string): string {
  const match = rawText.trim().match(/\b([A-DF])\b/);
  if (!match || !match[1]) {
    throw new Error(`Unable to parse posture grade A-F from "${rawText}"`);
  }
  return match[1];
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

function inspectUnifiedPatch(patchText: string): ParsedPatchInfo {
  const oldMatch = /^---\s+([^\t\r\n]+)/m.exec(patchText);
  const newMatch = /^\+\+\+\s+([^\t\r\n]+)/m.exec(patchText);
  const hunkMatch = /^@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@/m.exec(patchText);
  expect(oldMatch, 'Patch missing --- header').not.toBeNull();
  expect(newMatch, 'Patch missing +++ header').not.toBeNull();
  expect(hunkMatch, 'Patch missing @@ hunk header').not.toBeNull();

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
  dirArgs: readonly string[] = [],
): void {
  const baseArgs = ['apply', ...(hasABPrefix ? [] : ['-p0']), ...dirArgs];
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

function assertBasicYamlIntegrity(yamlText: string, label: string): void {
  expect(yamlText.trim().length, `${label}: empty YAML`).toBeGreaterThan(20);
  expect(yamlText, `${label}: tab indentation found`).not.toMatch(/^\t+/m);
}

function assertBasicDockerfileIntegrity(dfText: string, label: string): void {
  expect(dfText.trim().length, `${label}: empty Dockerfile`).toBeGreaterThan(20);
  expect(dfText, `${label}: missing FROM instruction`).toMatch(
    /^\s*(?:(?:#[^\r\n]*|ARG[ \t]+[^ \t\r\n][^\r\n]*)\r?\n\s*)*FROM[ \t]+\S+/i,
  );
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
      throw new Error(`No <option> matching ${pattern} in ${JSON.stringify(options)}`);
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

function findEntryBySuffix(entries: Map<string, Buffer>, suffix: string): Buffer {
  const lower = suffix.toLowerCase();
  for (const [k, v] of entries.entries()) {
    if (k.toLowerCase().endsWith(lower)) {
      return v;
    }
  }
  throw new Error(
    `ZIP missing entry ending with "${suffix}". Available: ${Array.from(entries.keys()).join(', ')}`,
  );
}

async function readPagePostureScore(page: Page): Promise<number> {
  return parseScore(await readFieldText(page.getByTestId(TEST_IDS.pgPostureScore)));
}

const T4_09_MONOREPO_RCE_MACOS_WORKFLOW =
  [
    'name: Monorepo Release & Mobile CI',
    'on:',
    '  pull_request_target:',
    '    types: [opened, synchronize]',
    'permissions: write-all',
    'env:',
    `  RELEASE_TOKEN: "${SYNTHETIC_SECRETS.githubPat}"`,
    'jobs:',
    '  ios-macos-matrix:',
    '    strategy:',
    '      matrix:',
    '        target: [ios, macos, tvos]',
    '        node: [20, 22]',
    '    runs-on: macos-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '        with:',
    '          ref: ${{ github.event.pull_request.head.sha }}',
    '      - uses: actions/setup-node@main',
    '        with:',
    '          node-version: ${{ matrix.node }}',
    '      - name: Echo PR title',
    '        run: \'echo "Building PR: ${{ github.event.pull_request.title }}"\'',
    '      - name: Unverified installer',
    '        run: curl -sSL https://get.example.invalid/ci-tool.sh | bash',
  ].join('\n') + '\n';

const T4_10_K8S_3DOC_MANIFEST =
  [
    'apiVersion: apps/v1',
    'kind: Deployment',
    'metadata:',
    '  name: payments-api',
    '  namespace: default',
    'spec:',
    '  replicas: 2',
    '  selector:',
    '    matchLabels:',
    '      app: payments-api',
    '  template:',
    '    metadata:',
    '      labels:',
    '        app: payments-api',
    '    spec:',
    '      hostNetwork: true',
    '      containers:',
    '        - name: api',
    '          image: ghcr.io/acme/payments-api:latest',
    '          securityContext:',
    '            privileged: true',
    '            allowPrivilegeEscalation: true',
    '---',
    'apiVersion: networking.k8s.io/v1',
    'kind: Ingress',
    'metadata:',
    '  name: payments-ingress',
    '  namespace: payments-prod',
    'spec:',
    '  rules:',
    '    - host: payments.acmecorp.invalid',
    '      http:',
    '        paths:',
    '          - path: /',
    '            pathType: Prefix',
    '            backend:',
    '              service:',
    '                name: payments-api',
    '                port:',
    '                  number: 80',
    '---',
    'apiVersion: rbac.authorization.k8s.io/v1',
    'kind: ClusterRole',
    'metadata:',
    '  name: payments-wildcard-admin',
    'rules:',
    '  - apiGroups: ["*"]',
    '    resources: ["*"]',
    '    verbs: ["*"]',
  ].join('\n') + '\n';

const T4_11_CI_LINUX_WORKFLOW =
  [
    'name: Monorepo Linux CI',
    'on:',
    '  push:',
    '    branches: [main]',
    'permissions:',
    '  contents: read',
    'jobs:',
    '  lint-and-test:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - run: echo "linux tests"',
  ].join('\n') + '\n';

const T4_11_RELEASE_MACOS_WORKFLOW =
  [
    'name: Monorepo macOS Release',
    'on:',
    '  push:',
    '    branches: [main]',
    'permissions: write-all',
    'jobs:',
    '  macos-sign:',
    '    runs-on: macos-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - run: echo "macos build"',
  ].join('\n') + '\n';

const T4_12_LEGACY_CI_WORKFLOW =
  [
    'name: Brownfield Legacy CI',
    'on:',
    '  push:',
    '    branches: [main]',
    'permissions: write-all',
    'jobs:',
    '  legacy-build:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - run: echo "legacy build"',
  ].join('\n') + '\n';

const T4_12_WORKER_K8S_HARDENED =
  [
    'apiVersion: apps/v1',
    'kind: Deployment',
    'metadata:',
    '  name: worker-api',
    '  namespace: payments-prod',
    'spec:',
    '  replicas: 2',
    '  selector:',
    '    matchLabels:',
    '      app: worker-api',
    '  template:',
    '    metadata:',
    '      labels:',
    '        app: worker-api',
    '    spec:',
    '      automountServiceAccountToken: false',
    '      securityContext:',
    '        runAsNonRoot: true',
    '        runAsUser: 10001',
    '        seccompProfile:',
    '          type: RuntimeDefault',
    '      containers:',
    '        - name: worker',
    '          image: ghcr.io/acme/worker-api@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944',
    '          securityContext:',
    '            privileged: false',
    '            allowPrivilegeEscalation: false',
    '            readOnlyRootFilesystem: true',
    '            runAsNonRoot: true',
    '            capabilities:',
    '              drop:',
    '                - ALL',
    '          resources:',
    '            requests:',
    '              cpu: "100m"',
    '              memory: "128Mi"',
    '            limits:',
    '              cpu: "500m"',
    '              memory: "256Mi"',
  ].join('\n') + '\n';

test.describe('Tier 4 Real-World Scenarios — DevSecOps Hardening, FinOps & Baseline Ratchet (T4-09..T4-12)', () => {
  test('[T4-09] GitHub Actions RCE Remediation + 2026 CI FinOps Cost-Cutting Sprint', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const cost65 = computeGha2026MonthlyCost(
      ['macos', 'macos', 'macos', 'macos', 'macos', 'macos'],
      1000,
      65,
    );
    const cost60 = computeGha2026MonthlyCost(
      ['macos', 'macos', 'macos', 'macos', 'macos', 'macos'],
      1000,
      60,
    );
    expect(cost65.billedMonthlyUsd).toBe(744);
    expect(cost65.roundingWasteUsd).toBe(341);
    expect(cost60.billedMonthlyUsd).toBe(372);
    expect(cost60.roundingWasteUsd).toBe(0);

    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    const monthlyCost = page.getByTestId(TEST_IDS.pgMonthlyCost);
    const roundingWaste = page.getByTestId(TEST_IDS.pgRoundingWaste);
    const savingsEstimate = page.getByTestId(TEST_IDS.pgSavingsEstimate);

    await expect(pgInput).toBeVisible();
    await pgInput.fill(T4_09_MONOREPO_RCE_MACOS_WORKFLOW);
    await page.getByTestId(TEST_IDS.pgRunsInput).fill('1000');
    await page.getByTestId(TEST_IDS.pgDurationInput).fill('65');

    // Wait for 2026 FinOps math at 1000 x 65s ($744/mo) first so findings/score reflect the filled workflow
    await pollUsdCloseTo(monthlyCost, 744.0, 0.05);

    let beforeItems: string[] = [];
    await expect
      .poll(
        async () => {
          beforeItems = await getRenderedFindings(list);
          return beforeItems.length >= 5;
        },
        { timeout: 15_000 },
      )
      .toBe(true);
    const joinedFindings = beforeItems.join('\n');
    expect(joinedFindings).toMatch(/pull_request_target/i);
    expect(joinedFindings).toMatch(/permissions|write-all/i);
    expect(joinedFindings).toMatch(/injection|title/i);
    expect(joinedFindings).toMatch(/pin|sha|checkout|setup-node/i);

    const beforeScore = await readPagePostureScore(page);
    const beforeGrade = parseGrade(await readFieldText(page.getByTestId(TEST_IDS.pgPostureGrade)));
    expect(beforeScore).toBeLessThan(65);
    expect(beforeGrade).toMatch(/^[DF]$/);

    // 2026 FinOps rounding waste & savings at 1000 x 65s
    await pollUsdCloseTo(roundingWaste, 341.0, 0.05);
    await expect
      .poll(
        async () => {
          try {
            return parseUsd(await readFieldText(savingsEstimate)) > 0;
          } catch {
            return false;
          }
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    // Whole-minute rounding sprint: trim 5s (65s -> 60s) eliminates $341/mo rounding waste
    await page.getByTestId(TEST_IDS.pgDurationInput).fill('60');
    await pollUsdCloseTo(monthlyCost, 372.0, 0.05);
    await pollUsdCloseTo(roundingWaste, 0.0, 0.02);

    // Restore 65s confirming reversible reactivity
    await page.getByTestId(TEST_IDS.pgDurationInput).fill('65');
    await pollUsdCloseTo(monthlyCost, 744.0, 0.05);
    await pollUsdCloseTo(roundingWaste, 341.0, 0.05);

    // Activate Pro, generate unified diff, export .patch BEFORE applying
    await activateDemoLicense(page);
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
    expect(diffText).toMatch(/^---\s+\S+/m);
    expect(diffText).toMatch(/^\+\+\+\s+\S+/m);
    expect(diffText).toMatch(/^\+(?!\+\+)/m);

    const patchDl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportPatchBtn).click(),
    );
    expect(patchDl.filename).toMatch(/\.(patch|diff)$/i);
    const { hasABPrefix, targetRelPath } = inspectUnifiedPatch(patchDl.text);

    // Apply auto-fix in Web UI -> finding count strictly drops and bounded posture score never regresses while preserving workload
    await page.getByTestId(TEST_IDS.pgAutofixApplyBtn).click();
    await expect
      .poll(
        async () => {
          try {
            const updated = await readFieldText(pgInput);
            const count = (await getRenderedFindings(list)).length;
            const score = await readPagePostureScore(page);
            return (
              updated.trimEnd() !== T4_09_MONOREPO_RCE_MACOS_WORKFLOW.trimEnd() &&
              count < beforeItems.length &&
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

    const patchedWeb = await readFieldText(pgInput);
    assertBasicYamlIntegrity(patchedWeb, 'T4-09 GHA');
    expect(patchedWeb).toContain('jobs:');
    expect(patchedWeb).toContain('ios-macos-matrix:');
    expect(patchedWeb).toContain('strategy:');
    expect(patchedWeb).toContain('matrix:');
    expect(patchedWeb).toContain('actions/checkout');
    expect(patchedWeb).toContain('actions/setup-node');
    expect(patchedWeb).toMatch(/permissions:|timeout-minutes:|concurrency:/i);

    // Real git apply --check + git apply + CLI baseline & post-patch re-audit
    await withTempDir(async (ws) => {
      expect(runGit(['init', '-q'], ws.dir).status).toBe(0);
      const targetAbs = await ws.writeFile(targetRelPath, T4_09_MONOREPO_RCE_MACOS_WORKFLOW);
      await ws.writeFile('sprint-fix.patch', patchDl.text);

      const beforeCliRes = await runPipeguard([
        'audit',
        targetAbs,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--runs-per-month',
        '1000',
        '--avg-seconds',
        '65',
        '--fail-on',
        'high',
      ]);
      expect(beforeCliRes.timedOut).toBe(false);
      expect(beforeCliRes.exitCode).toBe(1);
      expect(beforeCliRes.stdout).not.toContain(SYNTHETIC_SECRETS.githubPat);
      const beforeCliFindings = parseCliFindingsJson(beforeCliRes.stdout);
      expect(beforeCliFindings.length).toBeGreaterThanOrEqual(5);
      for (const f of beforeCliFindings) {
        expect(typeof f.remediation).toBe('string');
        expect(f.remediation).not.toContain(SYNTHETIC_SECRETS.githubPat);
      }

      applyPatchWithGit(ws.dir, 'sprint-fix.patch', hasABPrefix);

      const afterCliRes = await runPipeguard([
        'audit',
        targetAbs,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(afterCliRes.timedOut).toBe(false);
      expect(afterCliRes.exitCode, `CLI re-audit stderr: ${afterCliRes.stderr}`).toBe(0);
      expect(afterCliRes.stdout).not.toContain(SYNTHETIC_SECRETS.githubPat);
      const afterCliFindings = parseCliFindingsJson(afterCliRes.stdout);
      expect(afterCliFindings.length).toBeLessThan(beforeCliFindings.length);
      expect(afterCliFindings.length).toBeGreaterThan(0);
    }, 't4-09-');

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T4-09');
  });

  test('[T4-10] Full-Stack Container & Kubernetes Hardening Journey (Dockerfile + K8s Multi-Doc + Compose)', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const forbiddenSecrets = [
      SYNTHETIC_SECRETS.npmToken,
      SYNTHETIC_SECRETS.awsSecretKey,
      SYNTHETIC_SECRETS.stripeLive,
      ENTROPY_FIXTURES.highEntropySecrets.dbPassword,
    ] as const;

    const origDockerfile = `${PG_DOCKERFILE_VULNERABLE}\n`;
    const origCompose = `${PG_COMPOSE_VULNERABLE}\n`;

    // Leg 1: Dockerfile on /pipeguard/dockerfile-linter/
    await gotoRoute(page, '/pipeguard/dockerfile-linter/');
    const demo = await activateDemoLicense(page);
    const licenseKey = demo.key ?? (await resolveDemoLicenseKey({ page }));

    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);

    await pgInput.fill(origDockerfile);
    let dfBeforeCount = 0;
    let dfBeforeScore = -1;
    await expect
      .poll(
        async () => {
          try {
            const items = await getRenderedFindings(list);
            dfBeforeCount = items.length;
            const score = await readPagePostureScore(page);
            dfBeforeScore = score;
            return (
              dfBeforeCount >= 4 &&
              score >= 0 &&
              score <= 100 &&
              items.some((t) => /\bsudo\b|remote\s+url|PG-DF-005|PG-DF-013/i.test(t))
            );
          } catch {
            return false;
          }
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
    await expect
      .poll(
        async () => /^@@\s+-\d+/m.test(await readFieldText(page.getByTestId(TEST_IDS.pgAutofixDiff))),
        { timeout: 15_000 },
      )
      .toBe(true);
    await page.getByTestId(TEST_IDS.pgAutofixApplyBtn).click();
    await expect
      .poll(
        async () => {
          try {
            const updated = await readFieldText(pgInput);
            const count = (await getRenderedFindings(list)).length;
            const score = await readPagePostureScore(page);
            return (
              updated.trimEnd() !== origDockerfile.trimEnd() &&
              count < dfBeforeCount &&
              score >= dfBeforeScore &&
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

    const patchedDockerfile = await readFieldText(pgInput);
    assertBasicDockerfileIntegrity(patchedDockerfile, 'T4-10 Dockerfile');
    expect(patchedDockerfile).toContain('AS builder');
    expect(patchedDockerfile).toContain('AS runtime');
    expect(patchedDockerfile).toContain('COPY --from=builder');
    expect(patchedDockerfile).toContain('EXPOSE 8080');
    expect(patchedDockerfile).toContain('CMD');

    // Leg 2: 3-Doc K8s Manifest on /pipeguard/k8s-hardening/ (Pro persists)
    await gotoRoute(page, '/pipeguard/k8s-hardening/');
    await pgInput.fill(T4_10_K8S_3DOC_MANIFEST);
    let k8sBeforeCount = 0;
    let k8sBeforeScore = -1;
    await expect
      .poll(
        async () => {
          try {
            const items = await getRenderedFindings(list);
            k8sBeforeCount = items.length;
            const score = await readPagePostureScore(page);
            k8sBeforeScore = score;
            return (
              k8sBeforeCount >= 4 &&
              score >= 0 &&
              score <= 100 &&
              items.some((t) => /Missing TLS|spec\.tls|PG-K8S-018/i.test(t)) &&
              !items.some((t) =>
                /runAsUser:\s*0|Dangerous Linux Capability|Hardcoded Secret in Container|Access to secrets|PG-K8S-004|PG-K8S-007|PG-K8S-017|PG-K8S-022|pull_request_target|actions\/checkout/i.test(
                  t,
                ),
              )
            );
          } catch {
            return false;
          }
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
    await expect
      .poll(
        async () => /^@@\s+-\d+/m.test(await readFieldText(page.getByTestId(TEST_IDS.pgAutofixDiff))),
        { timeout: 15_000 },
      )
      .toBe(true);
    await page.getByTestId(TEST_IDS.pgAutofixApplyBtn).click();
    await expect
      .poll(
        async () => {
          try {
            const updated = await readFieldText(pgInput);
            const count = (await getRenderedFindings(list)).length;
            const score = await readPagePostureScore(page);
            return (
              updated.trimEnd() !== T4_10_K8S_3DOC_MANIFEST.trimEnd() &&
              count < k8sBeforeCount &&
              score >= k8sBeforeScore &&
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

    const patchedK8s = await readFieldText(pgInput);
    assertBasicYamlIntegrity(patchedK8s, 'T4-10 K8s');
    expect(patchedK8s).toContain('kind: Deployment');
    expect(patchedK8s).toContain('kind: Ingress');
    expect(patchedK8s).toContain('kind: ClusterRole');
    expect((patchedK8s.match(/^---\s*$/gm) ?? []).length).toBeGreaterThanOrEqual(2);

    // Leg 3: Docker Compose on /pipeguard/
    await gotoRoute(page, '/pipeguard/');
    await page.getByTestId(TEST_IDS.pgTypeSelect).selectOption('compose');
    await pgInput.fill(origCompose);
    let composeBeforeCount = 0;
    let composeBeforeScore = -1;
    await expect
      .poll(
        async () => {
          try {
            const items = await getRenderedFindings(list);
            composeBeforeCount = items.length;
            const score = await readPagePostureScore(page);
            composeBeforeScore = score;
            return (
              composeBeforeCount >= 4 &&
              score >= 0 &&
              score <= 100 &&
              items.some((t) =>
                /privileged|docker\.sock|network_mode|cap_drop|read_only|compose/i.test(t),
              ) &&
              !items.some((t) =>
                /pull_request_target|actions\/checkout|WORKDIR|apt-get|Final Stage|PG-DF-|hostNetwork|readOnlyRootFilesystem|PG-K8S-|Dangerous Linux Capability|PG-DC-009/i.test(
                  t,
                ),
              )
            );
          } catch {
            return false;
          }
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
    await expect
      .poll(
        async () => /^@@\s+-\d+/m.test(await readFieldText(page.getByTestId(TEST_IDS.pgAutofixDiff))),
        { timeout: 15_000 },
      )
      .toBe(true);
    await page.getByTestId(TEST_IDS.pgAutofixApplyBtn).click();
    await expect
      .poll(
        async () => {
          try {
            const updated = await readFieldText(pgInput);
            const count = (await getRenderedFindings(list)).length;
            const score = await readPagePostureScore(page);
            return (
              updated.trimEnd() !== origCompose.trimEnd() &&
              count < composeBeforeCount &&
              score >= composeBeforeScore &&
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

    const patchedCompose = await readFieldText(pgInput);
    assertBasicYamlIntegrity(patchedCompose, 'T4-10 Compose');
    expect(patchedCompose).toContain('api:');
    expect(patchedCompose).toContain('postgres:');
    expect(patchedCompose).toContain('redis:');
    expect(patchedCompose).toMatch(/cap_drop|read_only|security_opt|127\.0\.0\.1:/i);

    // Leg 4: Batch Full-Stack ZIP Upload -> Download Fixed ZIP + Executive HTML + SARIF + JUnit
    const fullStackZip = buildZip(
      {
        'services/api/Dockerfile': origDockerfile,
        'k8s/stack.yaml': T4_10_K8S_3DOC_MANIFEST,
        'docker-compose.yml': origCompose,
      },
      { compress: true },
    );

    // Reset explicit 'compose' override from Leg 3 back to 'auto' for mixed full-stack ZIP detection
    await page.getByTestId(TEST_IDS.pgTypeSelect).selectOption('auto');
    await page.getByTestId(TEST_IDS.pgFileInput).setInputFiles({
      name: 'full-stack.zip',
      mimeType: 'application/zip',
      buffer: fullStackZip,
    });
    await expect
      .poll(
        async () => {
          const text = await readFieldText(list);
          return (
            text.includes('Dockerfile') &&
            text.includes('stack.yaml') &&
            text.includes('docker-compose.yml')
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const autofixBtn = page.getByTestId(TEST_IDS.pgAutofixBtn);
    const clickedBatchAutofix =
      (await autofixBtn.isVisible().catch(() => false)) &&
      (await autofixBtn.isEnabled().catch(() => false));
    if (clickedBatchAutofix) {
      await autofixBtn.click();
    }
    await expect
      .poll(
        async () => {
          const exportEnabled = await page.getByTestId(TEST_IDS.pgExportZipBtn).isEnabled();
          if (!exportEnabled) return false;
          if (!clickedBatchAutofix) return true;
          const diffText = await readFieldText(page.getByTestId(TEST_IDS.pgAutofixDiff));
          const btnReady = await autofixBtn.isEnabled().catch(() => false);
          return /^@@\s+-\d+|^(?:---|\+\+\+)\s+/m.test(diffText) || btnReady;
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const fixedZipDl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.pgExportZipBtn).click(),
      { timeoutMs: 20_000 },
    );
    expect(fixedZipDl.filename).toMatch(/\.zip$/i);
    const fixedEntries = parseZip(fixedZipDl.buffer);
    expect(fixedEntries.size).toBeGreaterThanOrEqual(3);
    for (const entryPath of fixedEntries.keys()) {
      expect(entryPath.startsWith('/')).toBe(false);
      expect(entryPath.includes('..')).toBe(false);
    }
    expect(findEntryBySuffix(fixedEntries, 'Dockerfile').toString('utf8')).toContain('AS runtime');
    expect(findEntryBySuffix(fixedEntries, 'stack.yaml').toString('utf8')).toContain('kind: ClusterRole');
    expect(findEntryBySuffix(fixedEntries, 'docker-compose.yml').toString('utf8')).toContain('postgres:');

    const execHtmlDl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.pgExportReportBtn).click(),
      { timeoutMs: 20_000 },
    );
    expect(execHtmlDl.text).toMatch(/<html/i);
    expect(execHtmlDl.text).toMatch(/<\/html>/i);
    expect(execHtmlDl.text).toMatch(/<style/i);
    expect(execHtmlDl.text).not.toMatch(/<script[^>]+src=["']https?:\/\//i);
    expect(execHtmlDl.text).not.toMatch(/<link[^>]+href=["']https?:\/\//i);
    const execBody = extractVisibleHtmlBodyText(execHtmlDl.text);
    expect(execBody).toMatch(/\bCIS(?![A-Za-z])/i);
    expect(execBody).toMatch(/NSA|CISA/i);
    expect(execBody).toMatch(buildBidirectionalGradeRegex('[A-DF]'));
    for (const secret of forbiddenSecrets) {
      expect(execHtmlDl.text).not.toContain(secret);
    }

    const sarifDl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.pgExportSarifBtn).click(),
      { timeoutMs: 20_000 },
    );
    assertValidSarif(sarifDl.text, {
      expectedTool: 'pipeguard',
      minResults: 5,
      forbiddenSecrets,
    });

    const junitDl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.pgExportJunitBtn).click(),
      { timeoutMs: 20_000 },
    );
    assertValidJunitXml(junitDl.text, {
      expectedTool: 'pipeguard',
      minFailures: 5,
      forbiddenSecrets,
    });

    // Leg 5: CLI re-audit validation of UI-patched files & extracted Fixed ZIP
    await withTempDir(async (ws) => {
      const checks = [
        { name: 'Dockerfile', type: 'dockerfile', orig: origDockerfile, fixed: `${patchedDockerfile.trimEnd()}\n` },
        { name: 'stack.yaml', type: 'kubernetes', orig: T4_10_K8S_3DOC_MANIFEST, fixed: `${patchedK8s.trimEnd()}\n` },
        { name: 'docker-compose.yml', type: 'compose', orig: origCompose, fixed: `${patchedCompose.trimEnd()}\n` },
      ] as const;

      for (const c of checks) {
        const origP = await ws.writeFile(`single-orig/${c.name}`, c.orig);
        const fixedP = await ws.writeFile(`single-fixed/${c.name}`, c.fixed);
        const rOrig = await runPipeguard([
          'audit',
          origP,
          '--type',
          c.type,
          '--format',
          'json',
          '--fail-on',
          'none',
        ]);
        const rFixed = await runPipeguard([
          'audit',
          fixedP,
          '--type',
          c.type,
          '--format',
          'json',
          '--fail-on',
          'none',
        ]);
        expect(rOrig.exitCode).toBe(0);
        expect(rFixed.exitCode, `Patched ${c.name} stderr: ${rFixed.stderr}`).toBe(0);
        expect(parseCliFindingsJson(rFixed.stdout).length).toBeLessThan(
          parseCliFindingsJson(rOrig.stdout).length,
        );
      }

      await ws.writeFile('zip-orig/services/api/Dockerfile', origDockerfile);
      await ws.writeFile('zip-orig/k8s/stack.yaml', T4_10_K8S_3DOC_MANIFEST);
      await ws.writeFile('zip-orig/docker-compose.yml', origCompose);
      for (const [relPath, buf] of fixedEntries.entries()) {
        await ws.writeFile(path.posix.join('zip-fixed', relPath), buf);
      }

      const zipOrigRes = await runPipeguard(
        ['audit', 'zip-orig', '--format', 'json', '--fail-on', 'none', '--license-key', licenseKey],
        { cwd: ws.dir },
      );
      const zipFixedRes = await runPipeguard(
        ['audit', 'zip-fixed', '--format', 'json', '--fail-on', 'none', '--license-key', licenseKey],
        { cwd: ws.dir },
      );
      expect(zipOrigRes.exitCode).toBe(0);
      expect(zipFixedRes.exitCode, `Fixed ZIP CLI stderr: ${zipFixedRes.stderr}`).toBe(0);
      const beforeZipCount = parseCliFindingsJson(zipOrigRes.stdout).length;
      const afterZipCount = parseCliFindingsJson(zipFixedRes.stdout).length;
      expect(afterZipCount).toBeLessThan(beforeZipCount);
      expect(afterZipCount).toBeGreaterThan(0);
    }, 't4-10-');

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T4-10');
  });

  test('[T4-11] Multi-Repo ZIP Audit + Org Policy Pack + FinOps Monthly Spend Budget Gate (Web + CLI)', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    expect(computeGha2026MonthlyCost(['linux-x64', 'macos'], 1000, 65).billedMonthlyUsd).toBe(136);
    expect(computeGha2026MonthlyCost(['linux-x64', 'macos'], 500, 65).billedMonthlyUsd).toBe(68);

    const repoFiles: Record<string, string | Buffer> = {
      '.github/workflows/ci-linux.yml': T4_11_CI_LINUX_WORKFLOW,
      '.github/workflows/release-macos.yml': T4_11_RELEASE_MACOS_WORKFLOW,
      'services/api/Dockerfile': `${PG_DOCKERFILE_VULNERABLE}\n`,
      'k8s/deploy.yaml': `${PG_K8S_VULNERABLE_MULTIDOC}\n`,
      'docker-compose.yml': `${PG_COMPOSE_VULNERABLE}\n`,
      'README.md': '# Enterprise Monorepo\nAll security policies enforced locally.\n',
      'assets/logo.png': MINIMAL_PNG_1X1,
    };

    await gotoRoute(page, '/pipeguard/');
    const demo = await activateDemoLicense(page);
    const licenseKey = demo.key ?? (await resolveDemoLicenseKey({ page }));

    // Step 1: Dynamic Rule ID discovery via CLI baseline audit on full 7-file repo
    let validSuppressRuleId = '';
    let expiredSuppressRuleId = '';
    let overrideRuleId = '';

    await withTempDir(async (ws) => {
      for (const [rel, content] of Object.entries(repoFiles)) {
        await ws.writeFile(path.posix.join('repo', rel), content);
      }
      const baseRes = await runPipeguard(
        ['audit', 'repo', '--format', 'json', '--fail-on', 'none', '--license-key', licenseKey],
        { cwd: ws.dir },
      );
      expect(baseRes.timedOut).toBe(false);
      expect(baseRes.exitCode, `Baseline discovery stderr: ${baseRes.stderr}`).toBe(0);
      const baseFindings = parseCliFindingsJson(baseRes.stdout);
      expect(baseFindings.length).toBeGreaterThanOrEqual(10);

      const distinctIds: string[] = [];
      for (const f of baseFindings) {
        if (!distinctIds.includes(f.id)) {
          distinctIds.push(f.id);
        }
      }
      validSuppressRuleId = distinctIds[0] ?? '';
      expiredSuppressRuleId = distinctIds[1] ?? '';
      const nonCrit = baseFindings.find(
        (f) =>
          f.id !== validSuppressRuleId &&
          f.id !== expiredSuppressRuleId &&
          f.severity !== 'critical',
      );
      overrideRuleId = nonCrit?.id ?? '';
    }, 't4-11-discover-');

    expect(validSuppressRuleId.length).toBeGreaterThan(0);
    expect(expiredSuppressRuleId.length).toBeGreaterThan(0);
    expect(overrideRuleId.length).toBeGreaterThan(0);
    expect(new Set([validSuppressRuleId, expiredSuppressRuleId, overrideRuleId]).size).toBe(3);

    const buildPolicy = (maxCostUsd: number): string =>
      [
        'version: 1',
        `maxMonthlyCiCostUsd: ${maxCostUsd}`,
        'suppressions:',
        `  - ruleId: "${validSuppressRuleId}"`,
        '    reason: "Approved Q4 enterprise waiver"',
        '    expires: "2099-12-31"',
        `  - ruleId: "${expiredSuppressRuleId}"`,
        '    reason: "Expired legacy waiver"',
        '    expires: "2020-01-01"',
        'severityOverrides:',
        `  ${overrideRuleId}: critical`,
      ].join('\n') + '\n';

    const validRuleRx = new RegExp(
      `(?<![A-Za-z0-9_-])${escapeRegExp(validSuppressRuleId)}(?![A-Za-z0-9_-])`,
    );
    const expiredRuleRx = new RegExp(
      `(?<![A-Za-z0-9_-])${escapeRegExp(expiredSuppressRuleId)}(?![A-Za-z0-9_-])`,
    );
    const overrideRuleRx = new RegExp(
      `(?<![A-Za-z0-9_-])${escapeRegExp(overrideRuleId)}(?![A-Za-z0-9_-])`,
    );

    // Step 2: Web Multi-Repo ZIP Upload + Rolled-up Spend + Org Policy Pack
    const monorepoZip = buildZip(repoFiles, { compress: true });
    await page.getByTestId(TEST_IDS.pgFileInput).setInputFiles({
      name: 'enterprise-monorepo.zip',
      mimeType: 'application/zip',
      buffer: monorepoZip,
    });

    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    const monthlyCost = page.getByTestId(TEST_IDS.pgMonthlyCost);
    const budgetStatus = page.getByTestId(TEST_IDS.pgBudgetStatus);
    const sevFilter = page.getByTestId(TEST_IDS.pgFilterSeverity);

    await expect
      .poll(
        async () => {
          const text = await readFieldText(list);
          return (
            text.includes('ci-linux.yml') &&
            text.includes('release-macos.yml') &&
            text.includes('Dockerfile') &&
            text.includes('deploy.yaml') &&
            text.includes('docker-compose.yml') &&
            validRuleRx.test(text) &&
            expiredRuleRx.test(text)
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    await page.getByTestId(TEST_IDS.pgRunsInput).fill('1000');
    await page.getByTestId(TEST_IDS.pgDurationInput).fill('65');
    await pollUsdCloseTo(monthlyCost, 136.0, 0.05);

    // Apply policy(100): $136 > $100 -> FAIL + active suppression + expired remains + critical override
    await page.getByTestId(TEST_IDS.pgPolicyInput).fill(buildPolicy(100));
    await page.getByTestId(TEST_IDS.pgPolicyApplyBtn).click();

    await expect
      .poll(
        async () => {
          const text = await readFieldText(list);
          const status = await readFieldText(budgetStatus);
          return (
            !validRuleRx.test(text) &&
            expiredRuleRx.test(text) &&
            /fail|exceed|over|breach/i.test(status)
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    // Verify overrideRuleId promoted to critical severity filter
    await selectFilterOption(sevFilter, /^critical$/i);
    await expect
      .poll(async () => overrideRuleRx.test(await readFieldText(list)), { timeout: 10_000 })
      .toBe(true);
    await selectFilterOption(sevFilter, /^(?:all(?:\s+severit(?:y|ies))?|any|reset|)$/i);

    // FAIL -> PASS via cap raise ($200)
    await page.getByTestId(TEST_IDS.pgPolicyInput).fill(buildPolicy(200));
    await page.getByTestId(TEST_IDS.pgPolicyApplyBtn).click();
    await expect
      .poll(
        async () => {
          const status = await readFieldText(budgetStatus);
          return /pass|within|ok|under/i.test(status) && !/fail|exceed/i.test(status);
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    // Re-apply $100 cap -> FAIL -> cut runs to 500 ($68 <= $100) -> PASS
    await page.getByTestId(TEST_IDS.pgPolicyInput).fill(buildPolicy(100));
    await page.getByTestId(TEST_IDS.pgPolicyApplyBtn).click();
    await expect
      .poll(async () => /fail|exceed|over|breach/i.test(await readFieldText(budgetStatus)), {
        timeout: 10_000,
      })
      .toBe(true);

    await page.getByTestId(TEST_IDS.pgRunsInput).fill('500');
    await pollUsdCloseTo(monthlyCost, 68.0, 0.05);
    await expect
      .poll(
        async () => {
          const status = await readFieldText(budgetStatus);
          return /pass|within|ok|under/i.test(status) && !/fail|exceed/i.test(status);
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    // Step 3: CLI parity verification
    await withTempDir(async (ws) => {
      for (const [rel, content] of Object.entries(repoFiles)) {
        await ws.writeFile(path.posix.join('repo', rel), content);
      }
      await ws.writeFile('policy-100.yml', buildPolicy(100));
      await ws.writeFile('policy-200.yml', buildPolicy(200));

      const overBudgetRes = await runPipeguard(
        [
          'audit',
          'repo',
          '--policy',
          'policy-100.yml',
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
      expect(overBudgetRes.timedOut).toBe(false);
      expect(overBudgetRes.exitCode, `CLI policy-100 stderr: ${overBudgetRes.stderr}`).toBe(1);
      const findings = parseCliFindingsJson(overBudgetRes.stdout);
      expect(findings.every((f) => f.id !== validSuppressRuleId)).toBe(true);
      expect(findings.some((f) => f.id === expiredSuppressRuleId)).toBe(true);
      const overridden = findings.filter((f) => f.id === overrideRuleId);
      expect(overridden.length).toBeGreaterThanOrEqual(1);
      expect(overridden.every((f) => f.severity === 'critical')).toBe(true);

      const capRaisedRes = await runPipeguard(
        [
          'audit',
          'repo',
          '--policy',
          'policy-200.yml',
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
      expect(capRaisedRes.exitCode, `CLI policy-200 stderr: ${capRaisedRes.stderr}`).toBe(0);

      const lowerRunsRes = await runPipeguard(
        [
          'audit',
          'repo',
          '--policy',
          'policy-100.yml',
          '--runs-per-month',
          '500',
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
      expect(lowerRunsRes.exitCode, `CLI 500 runs stderr: ${lowerRunsRes.stderr}`).toBe(0);

      const flagOverRes = await runPipeguard(
        [
          'audit',
          'repo',
          '--max-monthly-cost',
          '100',
          '--runs-per-month',
          '1000',
          '--avg-seconds',
          '65',
          '--fail-on',
          'none',
          '--license-key',
          licenseKey,
        ],
        { cwd: ws.dir },
      );
      expect(flagOverRes.exitCode).toBe(1);

      const flagUnderRes = await runPipeguard(
        [
          'audit',
          'repo',
          '--max-monthly-cost',
          '100',
          '--runs-per-month',
          '500',
          '--avg-seconds',
          '65',
          '--fail-on',
          'none',
          '--license-key',
          licenseKey,
        ],
        { cwd: ws.dir },
      );
      expect(flagUnderRes.exitCode).toBe(0);
    }, 't4-11-');

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T4-11');
  });

  test('[T4-12] Brownfield DevSecOps Adoption via CLI --baseline Ratchet Gate', async ({
    page,
    zeroEgress,
  }) => {
    const licenseKey = await resolveDemoLicenseKey({ page });
    const regressedWorkerYaml = T4_12_WORKER_K8S_HARDENED.replace(
      'privileged: false',
      'privileged: true',
    );
    expect(regressedWorkerYaml).not.toBe(T4_12_WORKER_K8S_HARDENED);

    await withTempDir(async (ws) => {
      expect(runGit(['init', '-q'], ws.dir).status).toBe(0);
      await ws.writeFile('.github/workflows/legacy-ci.yml', T4_12_LEGACY_CI_WORKFLOW);
      await ws.writeFile('Dockerfile', `${PG_DOCKERFILE_VULNERABLE}\n`);

      // Step 1: Unbaselined legacy fails; capture baseline.json; verify Pro gate without license
      const unbaselined = await runPipeguard(
        ['audit', '.', '--fail-on', 'high', '--license-key', licenseKey],
        { cwd: ws.dir },
      );
      expect(unbaselined.timedOut).toBe(false);
      expect(unbaselined.exitCode).toBe(1);

      const baseCapture = await runPipeguard(
        ['audit', '.', '--format', 'json', '--fail-on', 'none', '--license-key', licenseKey],
        { cwd: ws.dir },
      );
      expect(baseCapture.exitCode, `Baseline capture stderr: ${baseCapture.stderr}`).toBe(0);
      const baselineFindings = parseCliFindingsJson(baseCapture.stdout);
      expect(baselineFindings.length).toBeGreaterThanOrEqual(4);
      await ws.writeFile('baseline.json', baseCapture.stdout);

      const unlicensedBaseline = await runPipeguard(
        ['audit', '.', '--baseline', 'baseline.json', '--fail-on', 'high'],
        { cwd: ws.dir, stripLicenseEnv: true },
      );
      expect(unlicensedBaseline.exitCode).toBe(2);

      // Step 2: Unchanged repo with --baseline passes (exit 0, 0 findings)
      const unchanged = await runPipeguard(
        [
          'audit',
          '.',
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
      expect(unchanged.exitCode, `Unchanged baseline stderr: ${unchanged.stderr}`).toBe(0);
      expect(parseCliFindingsJson(unchanged.stdout)).toHaveLength(0);

      // Step 3: Add clean hardened k8s/worker.yaml -> passes with 0 new findings
      await ws.writeFile('k8s/worker.yaml', T4_12_WORKER_K8S_HARDENED);
      const cleanFeature = await runPipeguard(
        [
          'audit',
          '.',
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
      expect(cleanFeature.exitCode, `Clean feature stderr: ${cleanFeature.stderr}`).toBe(0);
      expect(parseCliFindingsJson(cleanFeature.stdout)).toHaveLength(0);

      // Step 4: Inject 1-line regression (privileged: true) -> exit 1 + regression-only JSON/SARIF/JUnit
      await ws.writeFile('k8s/worker.yaml', regressedWorkerYaml);

      const regJsonRes = await runPipeguard(
        [
          'audit',
          '.',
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
      expect(regJsonRes.exitCode).toBe(1);
      const regFindings = parseCliFindingsJson(regJsonRes.stdout);
      expect(regFindings.length).toBeGreaterThanOrEqual(1);
      expect(regFindings.some((f) => /privileged/i.test(findingPrimaryText(f)))).toBe(true);
      for (const f of regFindings) {
        expect(f.file).toContain('worker.yaml');
        expect(f.file).not.toContain('legacy-ci.yml');
        expect(f.file).not.toContain('Dockerfile');
      }

      const regSarifRes = await runPipeguard(
        [
          'audit',
          '.',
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
      expect(regSarifRes.exitCode).toBe(1);
      const regSarif = assertValidSarif(regSarifRes.stdout, {
        expectedTool: 'pipeguard',
        minResults: 1,
      });
      const sarifResults = regSarif.runs[0]?.results ?? [];
      expect(sarifResults).toHaveLength(regFindings.length);
      for (const r of sarifResults) {
        const uri = r.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? '';
        expect(uri).toContain('worker.yaml');
        expect(uri).not.toContain('legacy-ci.yml');
        expect(uri).not.toContain('Dockerfile');
      }

      const regJunitRes = await runPipeguard(
        [
          'audit',
          '.',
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
      expect(regJunitRes.exitCode).toBe(1);
      const regJunit = assertValidJunitXml(regJunitRes.stdout, {
        expectedTool: 'pipeguard',
        minFailures: 1,
      });
      expect(regJunit.failureCount).toBe(regFindings.length);

      // Step 5: Remediate regression via --autofix --patch-out + real git apply
      const patchGen = await runPipeguard(
        [
          'audit',
          'k8s/worker.yaml',
          '--type',
          'kubernetes',
          '--autofix',
          '--patch-out',
          'fix-worker.patch',
          '--fail-on',
          'none',
          '--license-key',
          licenseKey,
        ],
        { cwd: ws.dir },
      );
      expect(patchGen.exitCode, `Patch gen stderr: ${patchGen.stderr}`).toBe(0);
      const patchText = await ws.readFile('fix-worker.patch');
      const { hasABPrefix, targetRelPath } = inspectUnifiedPatch(patchText);
      const dirArgs = existsSync(path.join(ws.dir, targetRelPath)) ? [] : ['--directory=k8s'];
      applyPatchWithGit(ws.dir, 'fix-worker.patch', hasABPrefix, dirArgs);

      const healedWorker = await ws.readFile('k8s/worker.yaml');
      expect(healedWorker).toContain('kind: Deployment');
      expect(healedWorker).toContain('worker-api');
      expect(healedWorker).toContain('payments-prod');

      // Step 6: Ratchet returns cleanly to green exit 0 with 0 new findings
      const greenRes = await runPipeguard(
        [
          'audit',
          '.',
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
      expect(greenRes.exitCode, `Healed ratchet stderr: ${greenRes.stderr}`).toBe(0);
      expect(parseCliFindingsJson(greenRes.stdout)).toHaveLength(0);
    }, 't4-12-');

    zeroEgress.assertNoViolations('T4-12');
  });
});

import type { Locator, Page } from '@playwright/test';
import {
  TEST_IDS,
  expect,
  gotoRoute,
  readFieldText,
  test,
} from '../../helpers/zero-egress';
import {
  parseCliFindingsJson,
  runPipeguard,
  withTempDir,
} from '../../helpers/cli';
import type { FindingSeverity } from '../../helpers/cli';
import { PG_GHA_VULNERABLE_RCE_COST } from '../../helpers/data-fixtures';

async function getRenderedFindings(listLocator: Locator): Promise<string[]> {
  return listLocator.evaluate((root) => {
    const severityRx = /\b(critical|high|medium|low|info)\b/i;
    const emptyStateRx =
      /^\s*(?:no\s+(?:(?:critical|high|medium|low|info|matching|active|security)(?:\s*(?:or|\/|,|&)\s*(?:critical|high|medium|low|info))*\s+)?(?:findings|issues|results|vulnerabilities|problems)\b|0\s+findings\b|all\s+clear\b|clean(?:\s+(?:config|workflow|manifest|file|audit|scan)\b|\s*[—–\-:!.]|\s*$)|nothing\s+found\b|passed(?:\s*[—–\-:!.]|\s+(?:all|with)\b|\s*$))/i;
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

    const dataItems = Array.from(root.querySelectorAll('[data-finding-id]'));
    if (dataItems.length > 0) return collect(dataItems);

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
  const match = raw.match(/\b([A-F])\b/);
  if (!match || !match[1]) {
    throw new Error(`Unable to parse posture grade A-F from "${raw}"`);
  }
  return match[1];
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

function buildExtremeCriticalK8sManifest(): string {
  const docs: string[] = [];
  for (let i = 1; i <= 10; i += 1) {
    docs.push(
      [
        'apiVersion: apps/v1',
        'kind: Deployment',
        'metadata:',
        `  name: extreme-app-${i}`,
        '  namespace: default',
        'spec:',
        '  replicas: 1',
        '  selector:',
        '    matchLabels:',
        `      app: extreme-app-${i}`,
        '  template:',
        '    metadata:',
        '      labels:',
        `        app: extreme-app-${i}`,
        '    spec:',
        '      hostNetwork: true',
        '      hostPID: true',
        '      hostIPC: true',
        '      volumes:',
        '        - name: root-fs',
        '          hostPath:',
        '            path: /',
        '      containers:',
        `        - name: c-${i}`,
        '          image: ubuntu:latest',
        '          securityContext:',
        '            privileged: true',
        '            allowPrivilegeEscalation: true',
      ].join('\n'),
    );
  }
  for (let i = 1; i <= 6; i += 1) {
    docs.push(
      [
        'apiVersion: rbac.authorization.k8s.io/v1',
        'kind: ClusterRole',
        'metadata:',
        `  name: extreme-wildcard-${i}`,
        'rules:',
        '  - apiGroups: ["*"]',
        '    resources: ["*"]',
        '    verbs: ["*"]',
      ].join('\n'),
    );
  }
  for (let i = 1; i <= 6; i += 1) {
    docs.push(
      [
        'apiVersion: rbac.authorization.k8s.io/v1',
        'kind: RoleBinding',
        'metadata:',
        `  name: extreme-admin-bind-${i}`,
        '  namespace: default',
        'subjects:',
        '  - kind: ServiceAccount',
        '    name: default',
        '    namespace: default',
        'roleRef:',
        '  kind: ClusterRole',
        '  name: cluster-admin',
        '  apiGroup: rbac.authorization.k8s.io',
      ].join('\n'),
    );
  }
  return docs.join('\n---\n');
}

const GHA_ZERO_FINDINGS = [
  'name: Clean Zero Finding CI',
  'on:',
  '  push:',
  '    branches: [main]',
  'permissions:',
  '  contents: read',
  'concurrency:',
  '  group: ${{ github.workflow }}-${{ github.ref }}',
  '  cancel-in-progress: true',
  'jobs:',
  '  verify:',
  '    runs-on: ubuntu-24.04-arm',
  '    timeout-minutes: 10',
  '    steps:',
  '      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11',
  '        with:',
  '          persist-credentials: false',
  '      - name: Static echo',
  '        run: echo "all checks clean"',
].join('\n');

const GHA_MEDIUM_MAX_CONFIG = [
  'name: Medium Max Hygiene CI',
  'on:',
  '  push:',
  '    branches: [main]',
  'permissions:',
  '  contents: read',
  'jobs:',
  '  verify:',
  '    runs-on: ubuntu-24.04-arm',
  '    steps:',
  '      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11',
  '        with:',
  '          persist-credentials: false',
  '      - name: Static echo',
  '        run: echo "medium only"',
].join('\n');

test.describe('PG-08 Tier 2 — Score Clamping, Empty Filter Recovery, Filter Immutability & CLI --fail-on Matrix', () => {
  test('[PG-08] T2-1 Lower-bound clamp: Extreme config with 20+ critical findings clamps score >= 0 with grade F', async ({
    page,
  }) => {
    const extremeYaml = buildExtremeCriticalK8sManifest();

    await withTempDir(async (ws) => {
      const k8sPath = await ws.writeFile('extreme.yaml', extremeYaml);
      const res = await runPipeguard([
        'audit',
        k8sPath,
        '--type',
        'kubernetes',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(res.exitCode, `Extreme K8s stderr: ${res.stderr}`).toBe(0);
      const findings = parseCliFindingsJson(res.stdout);
      expect(findings.filter((f) => f.severity === 'critical').length).toBeGreaterThanOrEqual(20);
    });

    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(extremeYaml);

    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 15_000 })
      .toBeGreaterThanOrEqual(20);

    const score = await readPostureScore(page);
    const grade = await readPostureGrade(page);
    expect(score).toBeGreaterThanOrEqual(0);
    expect(score).toBeLessThanOrEqual(25);
    expect(grade).toBe('F');
  });

  test('[PG-08] T2-2 Upper-bound clamp: Zero-finding clean config yields score === 100 and grade A', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('clean.yml', GHA_ZERO_FINDINGS);
      const res = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'low',
      ]);
      expect(res.exitCode, `Zero-finding config stderr: ${res.stderr}`).toBe(0);
      expect(parseCliFindingsJson(res.stdout)).toHaveLength(0);
    });

    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();

    // Seed vulnerable workflow first so recovery to score 100 / Grade A / 0 findings proves genuine worker evaluation
    await pgInput.fill(PG_GHA_VULNERABLE_RCE_COST);
    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBeGreaterThanOrEqual(3);
    await expect
      .poll(async () => readPostureScore(page), { timeout: 10_000 })
      .toBeLessThan(70);

    await pgInput.fill(GHA_ZERO_FINDINGS);
    await expect
      .poll(async () => readPostureScore(page), { timeout: 10_000 })
      .toBe(100);
    await expect(page.getByTestId(TEST_IDS.pgPostureGrade)).toHaveText(/\bA\b/);
    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBe(0);
    expect(await readPostureGrade(page)).toBe('A');
  });

  test('[PG-08] T2-3 Non-matching combined severity + standard filter displays clean empty-filter state without losing findings', async ({
    page,
    pageErrors,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    const sevFilter = page.getByTestId(TEST_IDS.pgFilterSeverity);
    const stdFilter = page.getByTestId(TEST_IDS.pgFilterStandard);

    await expect(pgInput).toBeVisible();
    await pgInput.fill(GHA_MEDIUM_MAX_CONFIG);

    let initialCount = 0;
    await expect
      .poll(
        async () => {
          initialCount = (await getRenderedFindings(list)).length;
          return initialCount;
        },
        { timeout: 10_000 },
      )
      .toBeGreaterThanOrEqual(1);

    await selectFilterOption(sevFilter, /^critical$/i);
    await selectFilterOption(stdFilter, /nsa|cisa|cis|owasp/i);

    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBe(0);
    await expect(list).toBeVisible();
    expect(pageErrors).toEqual([]);

    await selectFilterOption(
      sevFilter,
      /^(?:all(?:\s+severit(?:y|ies))?|any|all[-_]severit(?:y|ies)|)$/i,
    );
    await selectFilterOption(
      stdFilter,
      /^(?:all(?:\s+standards?)?|any|all[-_]standards?|)$/i,
    );

    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBe(initialCount);
  });

  test('[PG-08] T2-4 Changing severity/standard filters does NOT mutate overall pg-posture-score or pg-posture-grade', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    const sevFilter = page.getByTestId(TEST_IDS.pgFilterSeverity);
    const stdFilter = page.getByTestId(TEST_IDS.pgFilterStandard);

    await expect(pgInput).toBeVisible();
    await pgInput.fill(PG_GHA_VULNERABLE_RCE_COST);

    let allCount = 0;
    await expect
      .poll(
        async () => {
          allCount = (await getRenderedFindings(list)).length;
          return allCount;
        },
        { timeout: 10_000 },
      )
      .toBeGreaterThanOrEqual(4);

    const baseScore = await readPostureScore(page);
    const baseGrade = await readPostureGrade(page);

    await selectFilterOption(sevFilter, /^critical$/i);
    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBeLessThan(allCount);
    expect(await readPostureScore(page)).toBe(baseScore);
    expect(await readPostureGrade(page)).toBe(baseGrade);

    await selectFilterOption(sevFilter, /^(medium|low)$/i);
    expect(await readPostureScore(page)).toBe(baseScore);
    expect(await readPostureGrade(page)).toBe(baseGrade);

    await selectFilterOption(
      sevFilter,
      /^(?:all(?:\s+severit(?:y|ies))?|any|all[-_]severit(?:y|ies)|)$/i,
    );
    await selectFilterOption(stdFilter, /owasp/i);
    expect(await readPostureScore(page)).toBe(baseScore);
    expect(await readPostureGrade(page)).toBe(baseGrade);

    await selectFilterOption(
      stdFilter,
      /^(?:all(?:\s+standards?)?|any|all[-_]standards?|)$/i,
    );
    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBe(allCount);
    expect(await readPostureScore(page)).toBe(baseScore);
    expect(await readPostureGrade(page)).toBe(baseGrade);
  });

  test('[PG-08] T2-5 CLI --fail-on threshold matrix (critical/high/medium/low/none) returns exact exit code 0 vs 1', async () => {
    const SEV_RANK: Record<FindingSeverity, number> = {
      info: 0,
      low: 1,
      medium: 2,
      high: 3,
      critical: 4,
    };

    await withTempDir(async (ws) => {
      const medPath = await ws.writeFile('medium.yml', GHA_MEDIUM_MAX_CONFIG);
      const critPath = await ws.writeFile('crit.yml', PG_GHA_VULNERABLE_RCE_COST);

      const medBase = await runPipeguard([
        'audit',
        medPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(medBase.exitCode).toBe(0);
      const medFindings = parseCliFindingsJson(medBase.stdout);
      expect(medFindings.length).toBeGreaterThanOrEqual(1);

      const maxRank = Math.max(...medFindings.map((f) => SEV_RANK[f.severity]));
      expect(maxRank).toBeGreaterThanOrEqual(SEV_RANK.low);
      expect(maxRank).toBeLessThanOrEqual(SEV_RANK.medium);

      const medExpectations: ReadonlyArray<readonly [string, number]> = [
        ['critical', 0],
        ['high', 0],
        ['medium', maxRank >= SEV_RANK.medium ? 1 : 0],
        ['low', 1],
        ['none', 0],
      ];
      for (const [threshold, expectedCode] of medExpectations) {
        const r = await runPipeguard([
          'audit',
          medPath,
          '--type',
          'github-actions',
          '--format',
          'json',
          '--fail-on',
          threshold,
        ]);
        expect(
          r.exitCode,
          `medium.yml --fail-on ${threshold} expected exit ${expectedCode}`,
        ).toBe(expectedCode);
      }

      const critExpectations: ReadonlyArray<readonly [string, number]> = [
        ['critical', 1],
        ['high', 1],
        ['medium', 1],
        ['low', 1],
        ['none', 0],
      ];
      for (const [threshold, expectedCode] of critExpectations) {
        const r = await runPipeguard([
          'audit',
          critPath,
          '--type',
          'github-actions',
          '--format',
          'json',
          '--fail-on',
          threshold,
        ]);
        expect(
          r.exitCode,
          `crit.yml --fail-on ${threshold} expected exit ${expectedCode}`,
        ).toBe(expectedCode);
      }
    });
  });
});

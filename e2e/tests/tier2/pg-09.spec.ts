import type { Locator, Page } from '@playwright/test';
import {
  TEST_IDS,
  expect,
  getBasePath,
  gotoRoute,
  readFieldText,
  resolveRoutePath,
  test,
} from '../../helpers/zero-egress';
import {
  PG_COMPOSE_VULNERABLE,
  PG_DOCKERFILE_VULNERABLE,
  PG_GHA_VULNERABLE_RCE_COST,
  PG_K8S_VULNERABLE_MULTIDOC,
  XSS_PAYLOADS,
} from '../../helpers/data-fixtures';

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

async function readUsdAmount(locator: Locator): Promise<number> {
  const raw = (await readFieldText(locator)).trim();
  const cleaned = raw.replace(/,/g, '');
  const match =
    cleaned.match(/\$\s*(-?\d+(?:\.\d+)?)/) ?? cleaned.match(/(-?\d+(?:\.\d+)?)/);
  if (!match || !match[1]) {
    throw new Error(`Unable to parse USD amount from "${raw}"`);
  }
  const value = Number(match[1]);
  if (!Number.isFinite(value)) {
    throw new Error(`USD amount is non-finite: "${raw}"`);
  }
  return value;
}

test.describe('PG-09 Tier 2 — Preset Privacy, Unknown/XSS Hash Safety, Rapid Switching & Dedicated Subroutes', () => {
  test('[PG-09] T2-1 Privacy Guarantee: Custom user infra YAML pasted into pg-input is NEVER serialized into URL hash or query', async ({
    page,
  }) => {
    const SENTINEL_1 = 'PRIVATE_CLUSTER_TOKEN_8822';
    const SENTINEL_2 = 'INTERNAL_PROD_HOST_9911';
    const customYaml = [
      `name: ${SENTINEL_1}`,
      'on: [push]',
      'permissions: write-all',
      'jobs:',
      '  deploy:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: actions/checkout@v4',
      `      - run: echo "${SENTINEL_2}"`,
    ].join('\n');

    // Scenario A: Starting from a hash preset, then pasting private user YAML
    await gotoRoute(page, '/pipeguard/', { hash: '#sample=gha-rce-cost' });
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();
    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBeGreaterThanOrEqual(3);

    await pgInput.fill(customYaml);
    await expect(list).not.toContainText(/pull_request_target/i);
    await expect(list).toContainText(/write-all|permissions/i);

    const urlAfterPreset = page.url();
    const parsedA = new URL(urlAfterPreset);
    const decodedA = decodeURIComponent(urlAfterPreset);
    for (const surface of [urlAfterPreset, decodedA, parsedA.hash, parsedA.search]) {
      expect(surface).not.toContain(SENTINEL_1);
      expect(surface).not.toContain(SENTINEL_2);
    }

    // Scenario B: Clean navigation without hash preset
    await gotoRoute(page, '/pipeguard/');
    await expect(pgInput).toBeVisible();
    await pgInput.fill(customYaml);
    await expect(list).toContainText(/write-all|permissions/i);

    const urlClean = page.url();
    const parsedB = new URL(urlClean);
    const decodedB = decodeURIComponent(urlClean);
    for (const surface of [urlClean, decodedB, parsedB.hash, parsedB.search]) {
      expect(surface).not.toContain(SENTINEL_1);
      expect(surface).not.toContain(SENTINEL_2);
    }
  });

  test('[PG-09] T2-2 Unknown hash preset (#sample=unknown-config) loads PipeGuard cleanly with zero pageerror', async ({
    page,
    pageErrors,
  }) => {
    await gotoRoute(page, '/pipeguard/', { hash: '#sample=unknown-config' });
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);

    await expect(pgInput).toBeVisible();
    await expect(page.getByTestId(TEST_IDS.pgSampleGha)).toBeVisible();
    await expect(list).toBeVisible();
    await expect(page.getByTestId(TEST_IDS.pgPostureScore)).toBeVisible();
    expect(pageErrors).toEqual([]);

    // Confirm workbench stays fully interactive after unknown-slug fallback
    await page.getByTestId(TEST_IDS.pgTypeSelect).selectOption('compose');
    await pgInput.fill(PG_COMPOSE_VULNERABLE);
    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBeGreaterThanOrEqual(3);
    expect(pageErrors).toEqual([]);
  });

  test('[PG-09] T2-3 XSS payload inside hash (#sample=<script>window.__xss=1</script>) executes zero JS', async ({
    page,
    pageErrors,
  }) => {
    await gotoRoute(page, '/pipeguard/', { hash: `#sample=${XSS_PAYLOADS.scriptTag}` });
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    expect(
      await page.evaluate(() => (window as unknown as { __xss?: unknown }).__xss),
    ).toBeUndefined();
    expect(pageErrors).toEqual([]);

    await page.goto('about:blank');
    await gotoRoute(page, '/pipeguard/', {
      hash: `#sample=${encodeURIComponent(XSS_PAYLOADS.imgOnerror)}`,
    });
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    expect(
      await page.evaluate(() => (window as unknown as { __xss?: unknown }).__xss),
    ).toBeUndefined();
    expect(pageErrors).toEqual([]);

    // Workbench remains functional after hostile hash probe
    await page.getByTestId(TEST_IDS.pgSampleGha).click();
    await expect
      .poll(
        async () => (await getRenderedFindings(page.getByTestId(TEST_IDS.pgFindingsList))).length,
        { timeout: 10_000 },
      )
      .toBeGreaterThanOrEqual(3);
  });

  test('[PG-09] T2-4 Rapidly switching through all 4 sample buttons clears previous findings, cost metrics, and stale autofix diff', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    const diffLoc = page.getByTestId(TEST_IDS.pgAutofixDiff);
    const costLoc = page.getByTestId(TEST_IDS.pgMonthlyCost);
    await expect(pgInput).toBeVisible();

    // Load GHA sample, verify positive cost, and open an active autofix diff
    await page.getByTestId(TEST_IDS.pgSampleGha).click();
    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBeGreaterThanOrEqual(3);
    const ghaCost = await readUsdAmount(costLoc);
    expect(ghaCost).toBeGreaterThan(0);

    await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
    await expect
      .poll(async () => await readFieldText(diffLoc), { timeout: 10_000 })
      .toMatch(/^@@\s+-\d+/m);

    // Rapidly switch Dockerfile -> K8s -> Compose without sleeping
    await page.getByTestId(TEST_IDS.pgSampleDockerfile).click();
    await page.getByTestId(TEST_IDS.pgSampleK8s).click();
    await page.getByTestId(TEST_IDS.pgSampleCompose).click();

    await expect
      .poll(
        async () => {
          const val = await readFieldText(pgInput);
          return (
            val.includes('services:') &&
            !val.includes('pull_request_target') &&
            !val.includes('ClusterRole')
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    await expect
      .poll(
        async () => {
          const text = await readFieldText(list);
          return (
            /docker\.sock|privileged|5432|6379|0\.0\.0\.0|cap_drop|read_only|compose/i.test(text) &&
            !/pull_request_target|cluster-admin/i.test(text)
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    // Stale GHA autofix diff MUST be cleared or hidden
    await expect
      .poll(
        async () => {
          if (!(await diffLoc.isVisible())) return true;
          const dt = await readFieldText(diffLoc);
          return (
            !/^@@\s+-\d+/m.test(dt) &&
            !/pull_request_target|timeout-minutes|permissions:\s*write-all/i.test(dt)
          );
        },
        { timeout: 10_000, message: 'Stale GHA autofix diff persisted after switching to Compose' },
      )
      .toBe(true);

    // Stale GHA monthly cost MUST be cleared (hidden, N/A, or $0.00)
    await expect
      .poll(
        async () => {
          if (!(await costLoc.isVisible())) return true;
          const ct = (await readFieldText(costLoc)).trim().replace(/,/g, '');
          const m = ct.match(/\$\s*(-?\d+(?:\.\d+)?)/);
          if (!m || !m[1]) return true;
          return Number(m[1]) === 0;
        },
        { timeout: 10_000, message: 'Stale GHA positive monthly cost persisted on Compose sample' },
      )
      .toBe(true);
  });

  test('[PG-09] T2-5 Dedicated subroutes (/pipeguard/github-actions-audit/, /pipeguard/dockerfile-linter/, /pipeguard/k8s-hardening/) render active PipeGuard workbench', async ({
    page,
  }) => {
    const basePath = getBasePath();
    const subroutes: ReadonlyArray<readonly [string, string, RegExp]> = [
      [
        '/pipeguard/github-actions-audit/',
        PG_GHA_VULNERABLE_RCE_COST,
        /pull_request_target|injection|unpinned|permissions/i,
      ],
      [
        '/pipeguard/dockerfile-linter/',
        PG_DOCKERFILE_VULNERABLE,
        /user|root|latest|apt|add/i,
      ],
      [
        '/pipeguard/k8s-hardening/',
        PG_K8S_VULNERABLE_MULTIDOC,
        /privileged|host|wildcard|cluster-admin/i,
      ],
    ];

    for (const [route, fixture, expectedCue] of subroutes) {
      await gotoRoute(page, route);
      const currentUrl = new URL(page.url());
      expect(currentUrl.pathname.startsWith(basePath)).toBe(true);
      expect(currentUrl.pathname).toBe(resolveRoutePath(route));

      const pgInput = page.getByTestId(TEST_IDS.pgInput);
      const list = page.getByTestId(TEST_IDS.pgFindingsList);
      await expect(pgInput).toBeVisible();
      await pgInput.fill(fixture);

      await expect
        .poll(async () => (await getRenderedFindings(list)).length, {
          timeout: 10_000,
          message: `[${route}] expected >= 3 findings`,
        })
        .toBeGreaterThanOrEqual(3);
      expect(await readFieldText(list)).toMatch(expectedCue);

      const score = await readPostureScore(page);
      expect(score).toBeGreaterThanOrEqual(0);
      expect(score).toBeLessThanOrEqual(100);
    }
  });
});

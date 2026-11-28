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

test.describe('PG-09 Tier 1 — Built-In Vulnerable Config Fixtures & Safe Shareable Presets', () => {
  test('[PG-09] T1-1 pg-sample-gha loads RCE + macOS Cost-Bomb GHA workflow with active findings & positive monthly cost', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();

    await page.getByTestId(TEST_IDS.pgSampleGha).click();

    await expect
      .poll(
        async () => {
          const text = await readFieldText(pgInput);
          return /jobs:/i.test(text) && /runs-on:/i.test(text);
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBeGreaterThanOrEqual(3);

    await expect
      .poll(async () => readUsdAmount(page.getByTestId(TEST_IDS.pgMonthlyCost)), {
        timeout: 10_000,
      })
      .toBeGreaterThan(0);

    const score = await readPostureScore(page);
    const grade = await readPostureGrade(page);
    expect(score).toBeGreaterThanOrEqual(0);
    expect(score).toBeLessThan(80);
    expect(['C', 'D', 'F']).toContain(grade);
  });

  test('[PG-09] T1-2 pg-sample-dockerfile loads root bloated Dockerfile with CIS & cache findings', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();

    await page.getByTestId(TEST_IDS.pgSampleDockerfile).click();

    await expect
      .poll(
        async () => {
          const text = await readFieldText(pgInput);
          return /^\s*FROM\s+/im.test(text) && /RUN\s+|COPY\s+|ENV\s+/i.test(text);
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBeGreaterThanOrEqual(3);

    expect(await readFieldText(list)).toMatch(/user|root|latest|apt|cache|copy|cis/i);
    const score = await readPostureScore(page);
    expect(score).toBeGreaterThanOrEqual(0);
    expect(score).toBeLessThan(85);
  });

  test('[PG-09] T1-3 pg-sample-k8s loads privileged multi-doc K8s + wildcard RBAC fixture with multi-doc findings', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();

    await page.getByTestId(TEST_IDS.pgSampleK8s).click();

    await expect
      .poll(
        async () => {
          const text = await readFieldText(pgInput);
          return (
            /^---\s*$/m.test(text) &&
            /kind:\s*ClusterRole/i.test(text) &&
            /privileged/i.test(text)
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBeGreaterThanOrEqual(3);

    const listText = await readFieldText(list);
    expect(listText).toMatch(/privileged|host|non.?root|read.?only/i);
    expect(listText).toMatch(/wildcard|cluster-admin|rbac|clusterrole/i);
  });

  test('[PG-09] T1-4 pg-sample-compose loads exposed Docker Compose fixture with socket/port/password findings', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();

    await page.getByTestId(TEST_IDS.pgSampleCompose).click();

    await expect
      .poll(
        async () => {
          const text = await readFieldText(pgInput);
          return (
            text.includes('services:') &&
            /docker\.sock|privileged|0\.0\.0\.0|5432|6379|3306|27017|password/i.test(text)
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBeGreaterThanOrEqual(3);

    expect(await readFieldText(list)).toMatch(
      /docker\.sock|privileged|port|0\.0\.0\.0|password|cap_drop|read_only/i,
    );
  });

  test('[PG-09] T1-5 Safe shareable hash preset URL (#sample=gha-rce-cost) pre-loads GHA fixture on direct navigation', async ({
    page,
  }) => {
    const expectedPath = resolveRoutePath('/pipeguard/');
    const basePath = getBasePath();

    await gotoRoute(page, '/pipeguard/', { hash: '#sample=gha-rce-cost' });
    const currentUrl = new URL(page.url());
    expect(currentUrl.pathname.startsWith(basePath)).toBe(true);
    expect(currentUrl.pathname).toBe(expectedPath);
    expect(currentUrl.hash).toContain('sample=gha-rce-cost');

    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();

    await expect
      .poll(
        async () => {
          const text = await readFieldText(pgInput);
          return /jobs:/i.test(text) && /runs-on:/i.test(text);
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBeGreaterThanOrEqual(3);

    await expect
      .poll(async () => readUsdAmount(page.getByTestId(TEST_IDS.pgMonthlyCost)), {
        timeout: 10_000,
      })
      .toBeGreaterThan(0);
  });
});

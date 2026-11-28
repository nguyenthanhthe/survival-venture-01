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
import {
  PG_DOCKERFILE_VULNERABLE,
  PG_GHA_HARDENED,
  PG_GHA_VULNERABLE_RCE_COST,
  PG_K8S_VULNERABLE_MULTIDOC,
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

test.describe('PG-08 Tier 1 — Posture Score (0-100 Grade) & Standards Filter', () => {
  test('[PG-08] T1-1 Computes 0-100 numeric score and A-F grade (vulnerable sample scores low D/F; hardened scores high A/B)', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();

    await pgInput.fill(PG_GHA_VULNERABLE_RCE_COST);
    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBeGreaterThanOrEqual(4);

    const vulnScore = await readPostureScore(page);
    const vulnGrade = await readPostureGrade(page);
    expect(vulnScore).toBeGreaterThanOrEqual(0);
    expect(vulnScore).toBeLessThan(70);
    expect(['D', 'F']).toContain(vulnGrade);

    await pgInput.fill(PG_GHA_HARDENED);
    await expect
      .poll(async () => readPostureScore(page), { timeout: 10_000 })
      .toBeGreaterThan(vulnScore);

    const hardenedScore = await readPostureScore(page);
    const hardenedGrade = await readPostureGrade(page);
    expect(hardenedScore).toBeGreaterThanOrEqual(80);
    expect(hardenedScore).toBeLessThanOrEqual(100);
    expect(['A', 'B']).toContain(hardenedGrade);
  });

  test('[PG-08] T1-2 Filters findings strictly by severity via pg-filter-severity and restores full list on reset', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    const sevFilter = page.getByTestId(TEST_IDS.pgFilterSeverity);
    await expect(pgInput).toBeVisible();

    await pgInput.fill(PG_GHA_VULNERABLE_RCE_COST);
    let allItems: string[] = [];
    await expect
      .poll(
        async () => {
          allItems = await getRenderedFindings(list);
          return allItems.length;
        },
        { timeout: 10_000 },
      )
      .toBeGreaterThanOrEqual(4);

    await selectFilterOption(sevFilter, /^critical$/i);
    let critItems: string[] = [];
    await expect
      .poll(
        async () => {
          critItems = await getRenderedFindings(list);
          return critItems.length >= 1 && critItems.length < allItems.length;
        },
        { timeout: 10_000 },
      )
      .toBe(true);
    expect(critItems.every((item) => /\bcritical\b/i.test(item))).toBe(true);

    await selectFilterOption(
      sevFilter,
      /^(?:all(?:\s+severit(?:y|ies))?|any|all[-_]severit(?:y|ies)|)$/i,
    );
    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBe(allItems.length);
  });

  test('[PG-08] T1-3 Filters findings strictly by compliance standard via pg-filter-standard (OWASP CI/CD, CIS Docker, NSA/CISA K8s)', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    const stdFilter = page.getByTestId(TEST_IDS.pgFilterStandard);
    await expect(pgInput).toBeVisible();

    const pairs: ReadonlyArray<readonly [string, string, RegExp, RegExp, RegExp | null]> = [
      [
        'OWASP CI/CD',
        PG_GHA_VULNERABLE_RCE_COST,
        /owasp/i,
        /pull_request_target|write-all/i,
        null,
      ],
      [
        'CIS Docker',
        PG_DOCKERFILE_VULNERABLE,
        /\bcis(?![a-z])/i,
        /\bapt-get\b|sudo|777|\bcis(?![a-z])/i,
        /pull_request_target|write-all/i,
      ],
      [
        'NSA/CISA K8s',
        PG_K8S_VULNERABLE_MULTIDOC,
        /nsa|cisa/i,
        /cluster-admin|hostnetwork|wildcard|rbac/i,
        /sudo|777|\bapt-get\b/i,
      ],
    ];

    const resetStandardRx = /^(?:all(?:\s+standards?)?|any|all[-_]standards?|)$/i;

    for (const [label, fixture, standardRx, fixtureCue, priorCue] of pairs) {
      await selectFilterOption(stdFilter, resetStandardRx);
      await pgInput.fill(fixture);

      let allCount = 0;
      await expect
        .poll(
          async () => {
            const items = await getRenderedFindings(list);
            const joined = items.join(' ');
            allCount = items.length;
            const priorCleared = priorCue === null || !priorCue.test(joined);
            return items.length >= 3 && priorCleared && fixtureCue.test(joined);
          },
          {
            timeout: 10_000,
            message: `[${label}] expected >= 3 findings matching ${fixtureCue} with prior fixture cleared before standard filter`,
          },
        )
        .toBe(true);

      await selectFilterOption(stdFilter, standardRx);
      let filtered: string[] = [];
      await expect
        .poll(
          async () => {
            filtered = await getRenderedFindings(list);
            return filtered.length;
          },
          { timeout: 10_000, message: `[${label}] expected >= 1 finding matching ${standardRx}` },
        )
        .toBeGreaterThanOrEqual(1);
      expect(
        filtered.every((t) => standardRx.test(t)),
        `[${label}] all filtered findings must reference ${standardRx}`,
      ).toBe(true);

      await selectFilterOption(stdFilter, resetStandardRx);
      await expect
        .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
        .toBe(allCount);
    }
  });

  test('[PG-08] T1-4 Reports security, cost, and reliability categories in pg-findings-list and CLI JSON', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('ci.yml', PG_GHA_VULNERABLE_RCE_COST);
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
      expect(res.exitCode, `CLI stderr: ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      expect(
        findings.some((f) => /security|rce|secret|inject|priv|supply|perm/i.test(f.category)),
        'Expected security category finding in CLI JSON',
      ).toBe(true);
      expect(
        findings.some((f) => /cost|finops|billing|rounding/i.test(f.category)),
        'Expected cost/finops category finding in CLI JSON',
      ).toBe(true);
      expect(
        findings.some((f) => /reliability|timeout|concurren|stability/i.test(f.category)),
        'Expected reliability category finding in CLI JSON',
      ).toBe(true);
      expect(new Set(findings.map((f) => f.category)).size).toBeGreaterThanOrEqual(2);
    });

    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(PG_GHA_VULNERABLE_RCE_COST);

    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBeGreaterThanOrEqual(4);

    const listText = await readFieldText(list);
    expect(listText).toMatch(/security|rce|injection|permission/i);
    expect(listText).toMatch(/cost|macos|minute|finops/i);
    expect(listText).toMatch(/reliability|timeout|concurrency/i);
  });

  test('[PG-08] T1-5 Applying auto-fix increases numeric pg-posture-score monotonically', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    const diffView = page.getByTestId(TEST_IDS.pgAutofixDiff);

    await expect(pgInput).toBeVisible();
    await pgInput.fill(PG_GHA_VULNERABLE_RCE_COST);
    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBeGreaterThanOrEqual(4);

    const scoreBefore = await readPostureScore(page);
    await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
    await expect
      .poll(async () => await readFieldText(diffView), {
        timeout: 10_000,
        message: 'Expected unified diff hunk (@@) in pg-autofix-diff before applying auto-fix',
      })
      .toMatch(/^@@\s+-\d+/m);

    await page.getByTestId(TEST_IDS.pgAutofixApplyBtn).click();
    await expect
      .poll(async () => readPostureScore(page), { timeout: 10_000 })
      .toBeGreaterThan(scoreBefore);

    const scoreAfter = await readPostureScore(page);
    expect(scoreBefore).toBeGreaterThanOrEqual(0);
    expect(scoreAfter).toBeGreaterThan(scoreBefore);
    expect(scoreAfter).toBeLessThanOrEqual(100);
  });
});

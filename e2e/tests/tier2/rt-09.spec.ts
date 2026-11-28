import type { Page } from '@playwright/test';
import {
  TEST_IDS,
  expect,
  getBasePath,
  gotoRoute,
  readFieldText,
  resolveRoutePath,
  test,
} from '../../helpers/zero-egress';
import { PII_FIXTURES, SYNTHETIC_SECRETS } from '../../helpers/data-fixtures';

async function expectZeroResidualBadge(page: Page): Promise<string> {
  const badge = page.getByTestId(TEST_IDS.rtResidualBadge);
  await expect(badge).toBeVisible();
  let text = '';
  await expect
    .poll(
      async () => {
        text = (await badge.innerText()).trim();
        const hasZero = /\b0\b/.test(text);
        const hasPositiveResidual =
          /(?:residual(?:\s+(?:risk|findings?|leaks?|count))?\s*[:=-]\s*[1-9]\d*|[1-9]\d*\s+(?:enabled\s+)?residual)/i.test(
            text,
          );
        return hasZero && !hasPositiveResidual;
      },
      {
        timeout: 10_000,
        message: 'Expected rt-residual-badge to verify 0 residual findings',
      },
    )
    .toBe(true);
  return text;
}

async function copyPresetUrl(page: Page): Promise<string> {
  await page.evaluate(() =>
    navigator.clipboard.writeText('__E2E_CLIPBOARD_SENTINEL__'),
  );
  await page.getByTestId(TEST_IDS.rtCopyPresetBtn).click();

  let copiedUrl = '';
  await expect
    .poll(
      async () => {
        copiedUrl = await page.evaluate(() => navigator.clipboard.readText());
        return copiedUrl !== '' && copiedUrl !== '__E2E_CLIPBOARD_SENTINEL__';
      },
      {
        timeout: 10_000,
        message: 'Expected rt-copy-preset-btn to write preset URL to clipboard',
      },
    )
    .toBe(true);

  return copiedUrl;
}

function safeDecode(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

test.describe('RT-09 Tier 2 — Sample Datasets & Preset URL Privacy/Security Edge Cases', () => {
  test('[RT-09] T2-1 Privacy Guarantee: Custom user text pasted into rt-input is NEVER serialized into URL hash or clipboard preset', async ({
    page,
    context,
  }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await gotoRoute(page, '/redactrail/');

    const sentinel = 'USER_PRIVATE_SENTINEL_774411';
    const awsKey = SYNTHETIC_SECRETS.awsAccessKeyId;
    const email = PII_FIXTURES.emails.valid.primary;
    const privateInput = `PRIVATE_TAG=${sentinel}\nAWS_KEY=${awsKey}\nEMAIL=${email}`;

    await page.getByTestId(TEST_IDS.rtInput).fill(privateInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        return (
          out.includes(sentinel) &&
          !out.includes(awsKey) &&
          !out.includes(email)
        );
      })
      .toBe(true);

    const copiedUrl = await copyPresetUrl(page);
    const currentUrl = page.url();
    const inspected = [
      currentUrl,
      safeDecode(currentUrl),
      copiedUrl,
      safeDecode(copiedUrl),
    ];

    for (const candidate of inspected) {
      expect(candidate).not.toContain(sentinel);
      expect(candidate).not.toContain(awsKey);
      expect(candidate).not.toContain(email);
    }
  });

  test('[RT-09] T2-2 Unknown hash preset (#sample=invalid-slug&mode=bogus) falls back safely with zero pageerror', async ({
    page,
    pageErrors,
  }) => {
    await gotoRoute(page, '/redactrail/', {
      hash: 'sample=invalid-slug&mode=bogus',
    });

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const modeSelect = page.getByTestId(TEST_IDS.rtModeSelect);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await expect(rtInput).toBeVisible();
    await expect(modeSelect).toBeVisible();

    const activeMode = await modeSelect.inputValue();
    expect(['mask', 'tokenize', 'partial', 'pseudonym']).toContain(activeMode);

    // Workbench stays 100% functional after invalid preset fallback
    await rtInput.fill(`AWS_KEY=${SYNTHETIC_SECRETS.awsAccessKeyId}`);
    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        return (
          out.includes('AWS_KEY=') &&
          !out.includes(SYNTHETIC_SECRETS.awsAccessKeyId)
        );
      })
      .toBe(true);

    expect(pageErrors).toHaveLength(0);
  });

  test('[RT-09] T2-3 XSS payload inside URL hash (#sample=<img src=x onerror=window.__xss=1>) executes zero JS', async ({
    page,
    pageErrors,
  }) => {
    await gotoRoute(page, '/redactrail/', {
      hash: 'sample=<img src=x onerror=window.__xss=1>&mode=<script>window.__xss=2</script>',
    });

    await expect(page.getByTestId(TEST_IDS.rtInput)).toBeVisible();

    const xssFlag = await page.evaluate(
      () => (window as unknown as Record<string, unknown>).__xss,
    );
    expect(xssFlag).toBeUndefined();
    expect(await page.locator('img[onerror]').count()).toBe(0);
    expect(pageErrors).toHaveLength(0);
  });

  test('[RT-09] T2-4 Rapidly cycling all 5 sample buttons clears stale findings and HAR table state', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/');

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const harTable = page.getByTestId(TEST_IDS.rtHarTable);

    // Start on HAR sample and confirm HAR table populates with real HTTP entry data
    await page.getByTestId(TEST_IDS.rtSampleHar).click();
    await expect(harTable).toBeVisible();
    await expect
      .poll(async () => {
        const tableText = await harTable.innerText();
        const out = await readFieldText(rtOutput);
        try {
          const parsed = JSON.parse(out) as { log?: { version?: string } };
          return (
            /\b(GET|POST|PUT|DELETE|PATCH)\b/.test(tableText) &&
            /\b[1-5]\d{2}\b/.test(tableText) &&
            parsed.log?.version === '1.2'
          );
        } catch {
          return false;
        }
      })
      .toBe(true);

    const harSampleText = (await harTable.innerText()).trim();
    expect(harSampleText.length).toBeGreaterThan(0);

    // Rapidly cycle remaining 4 sample buttons ending on .env
    await page.getByTestId(TEST_IDS.rtSampleLog).click();
    await page.getByTestId(TEST_IDS.rtSampleAi).click();
    await page.getByTestId(TEST_IDS.rtSampleCsv).click();
    await page.getByTestId(TEST_IDS.rtSampleEnv).click();

    await expect
      .poll(async () => {
        const inp = (await readFieldText(rtInput)).trim();
        const out = (await readFieldText(rtOutput)).trim();
        return (
          inp.length > 0 &&
          !inp.startsWith('{') &&
          /[A-Z0-9_]+=.+/.test(inp) &&
          out.length > 0 &&
          !out.startsWith('{') &&
          out !== inp
        );
      })
      .toBe(true);

    // Stale HAR table state must be hidden or cleared of HAR HTTP method/status entry rows
    await expect
      .poll(async () => {
        const visible = await harTable.isVisible().catch(() => false);
        if (!visible) return true;
        const currText = (await harTable.innerText()).trim();
        const hasHarEntryMarkers =
          /\b(GET|POST|PUT|DELETE|PATCH)\b/.test(currText) &&
          /\b[1-5]\d{2}\b/.test(currText);
        return !hasHarEntryMarkers && currText !== harSampleText;
      })
      .toBe(true);

    await expectZeroResidualBadge(page);
  });

  test('[RT-09] T2-5 Generated preset URL honors active E2E_BASE_PATH (/survival-venture-01/ or /) and resolves to HTTP 200', async ({
    page,
    context,
  }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await gotoRoute(page, '/redactrail/');

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const modeSelect = page.getByTestId(TEST_IDS.rtModeSelect);

    await page.getByTestId(TEST_IDS.rtSampleEnv).click();
    let envInput = '';
    await expect
      .poll(async () => {
        envInput = await readFieldText(rtInput);
        return envInput.trim().length > 0;
      })
      .toBe(true);

    await modeSelect.selectOption('tokenize');
    const copiedUrl = await copyPresetUrl(page);

    const parsed = new URL(copiedUrl);
    const expectedBase = getBasePath();
    const expectedRoute = resolveRoutePath('/redactrail/');

    expect(parsed.pathname.startsWith(expectedBase)).toBe(true);
    expect(
      parsed.pathname === expectedRoute ||
        `${parsed.pathname}/` === expectedRoute,
    ).toBe(true);
    expect(parsed.pathname).not.toContain('//');
    expect(parsed.hash).toContain('sample=');
    expect(parsed.hash).toContain('mode=tokenize');

    const freshPage = await context.newPage();
    try {
      const response = await freshPage.goto(copiedUrl, {
        waitUntil: 'domcontentloaded',
      });
      expect(response?.status()).toBe(200);
      await expect(freshPage.getByTestId(TEST_IDS.rtModeSelect)).toHaveValue(
        'tokenize',
      );
      await expect
        .poll(async () =>
          await readFieldText(freshPage.getByTestId(TEST_IDS.rtInput)),
        )
        .toBe(envInput);
    } finally {
      await freshPage.close();
    }
  });
});

import type { Page } from '@playwright/test';
import {
  TEST_IDS,
  expect,
  gotoRoute,
  readFieldText,
  test,
} from '../../helpers/zero-egress';
import { parseRfc4180Csv } from '../../helpers/data-fixtures';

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

test.describe('RT-09 Tier 1 — Built-In Synthetic Sample Datasets & Safe Preset URLs', () => {
  test('[RT-09] T1-1 rt-sample-har loads valid HAR 1.2 fixture, populates rt-har-table, and produces clean valid HAR output', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/');

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const harTable = page.getByTestId(TEST_IDS.rtHarTable);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    await page.getByTestId(TEST_IDS.rtSampleHar).click();

    await expect
      .poll(async () => {
        const inputText = await readFieldText(rtInput);
        const outputText = await readFieldText(rtOutput);
        if (!inputText.trim() || !outputText.trim() || outputText === inputText) {
          return false;
        }
        try {
          const parsed = JSON.parse(outputText) as {
            log?: { version?: string; entries?: unknown[] };
          };
          return (
            parsed.log?.version === '1.2' &&
            Array.isArray(parsed.log.entries) &&
            parsed.log.entries.length >= 1
          );
        } catch {
          return false;
        }
      })
      .toBe(true);

    await expect(harTable).toBeVisible();
    await expect
      .poll(async () => {
        const tableText = await harTable.innerText();
        return (
          /\b(GET|POST|PUT|DELETE|PATCH)\b/.test(tableText) &&
          /\b[1-5]\d{2}\b/.test(tableText)
        );
      })
      .toBe(true);

    await expect
      .poll(async () => (await findingsList.innerText()).trim().length)
      .toBeGreaterThan(0);

    await expectZeroResidualBadge(page);
  });

  test('[RT-09] T1-2 rt-sample-log and rt-sample-env load distinct realistic fixtures with active redaction', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/');

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    // Load log sample
    await page.getByTestId(TEST_IDS.rtSampleLog).click();
    let logIn = '';
    let logOut = '';
    await expect
      .poll(async () => {
        logIn = await readFieldText(rtInput);
        logOut = await readFieldText(rtOutput);
        return (
          logIn.trim().length > 0 &&
          logOut.trim().length > 0 &&
          logOut !== logIn
        );
      })
      .toBe(true);
    await expectZeroResidualBadge(page);

    // Load .env sample
    await page.getByTestId(TEST_IDS.rtSampleEnv).click();
    let envIn = '';
    let envOut = '';
    await expect
      .poll(async () => {
        envIn = await readFieldText(rtInput);
        envOut = await readFieldText(rtOutput);
        return (
          envIn.trim().length > 0 &&
          envIn !== logIn &&
          /[A-Z0-9_]+=.+/.test(envIn) &&
          envOut.trim().length > 0 &&
          envOut !== envIn
        );
      })
      .toBe(true);
    await expectZeroResidualBadge(page);

    expect(logIn).not.toBe(envIn);
    expect(logOut).not.toBe(envOut);
  });

  test('[RT-09] T1-3 rt-sample-ai and rt-sample-csv load valid AI prompt and RFC-4180 CSV fixtures with active redaction', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/');

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    // Load AI prompt sample
    await page.getByTestId(TEST_IDS.rtSampleAi).click();
    let aiIn = '';
    await expect
      .poll(async () => {
        aiIn = await readFieldText(rtInput);
        const aiOut = await readFieldText(rtOutput);
        return aiIn.trim().length > 0 && aiOut.trim().length > 0 && aiOut !== aiIn;
      })
      .toBe(true);
    await expect
      .poll(async () => (await findingsList.innerText()).trim().length)
      .toBeGreaterThan(0);
    await expectZeroResidualBadge(page);

    // Load CSV sample
    await page.getByTestId(TEST_IDS.rtSampleCsv).click();
    let csvIn = '';
    let csvOut = '';
    await expect
      .poll(async () => {
        csvIn = await readFieldText(rtInput);
        csvOut = await readFieldText(rtOutput);
        return (
          csvIn.trim().length > 0 &&
          csvIn !== aiIn &&
          csvOut.trim().length > 0 &&
          csvOut !== csvIn
        );
      })
      .toBe(true);

    const inRows = parseRfc4180Csv(csvIn);
    const outRows = parseRfc4180Csv(csvOut);
    expect(inRows.length).toBeGreaterThanOrEqual(2);
    expect(outRows).toHaveLength(inRows.length);
    const expectedCols = inRows[0]?.length ?? 0;
    expect(expectedCols).toBeGreaterThanOrEqual(2);
    expect(outRows.every((r) => r.length === expectedCols)).toBe(true);

    await expectZeroResidualBadge(page);
  });

  test('[RT-09] T1-4 rt-copy-preset-btn generates safe #sample=...&mode=... URL that restores sample & mode in a fresh page', async ({
    page,
    context,
  }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await gotoRoute(page, '/redactrail/');

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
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
    await expect
      .poll(async () =>
        /\[[A-Z0-9_]+_\d{2,}\]/.test(await readFieldText(rtOutput)),
      )
      .toBe(true);

    const copiedUrl = await copyPresetUrl(page);
    const parsed = new URL(copiedUrl);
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

  test('[RT-09] T1-5 Direct navigation to preset URL with mode=partial pre-loads sample and selects partial mode', async ({
    page,
    context,
  }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await gotoRoute(page, '/redactrail/');

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    await page.getByTestId(TEST_IDS.rtSampleLog).click();

    let logInput = '';
    await expect
      .poll(async () => {
        logInput = await readFieldText(rtInput);
        return logInput.trim().length > 0;
      })
      .toBe(true);

    const copiedUrl = await copyPresetUrl(page);
    const slug = new URLSearchParams(
      new URL(copiedUrl).hash.replace(/^#/, ''),
    ).get('sample');
    expect(slug).toBeTruthy();

    const freshPage = await context.newPage();
    try {
      await gotoRoute(freshPage, '/redactrail/', {
        hash: `sample=${encodeURIComponent(slug ?? '')}&mode=partial`,
      });

      await expect(freshPage.getByTestId(TEST_IDS.rtModeSelect)).toHaveValue(
        'partial',
      );
      await expect
        .poll(async () =>
          await readFieldText(freshPage.getByTestId(TEST_IDS.rtInput)),
        )
        .toBe(logInput);

      await expect
        .poll(async () => {
          const out = await readFieldText(
            freshPage.getByTestId(TEST_IDS.rtOutput),
          );
          return out.includes('*') && out !== logInput;
        })
        .toBe(true);
    } finally {
      await freshPage.close();
    }
  });
});

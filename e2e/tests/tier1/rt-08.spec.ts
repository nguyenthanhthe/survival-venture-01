import type { Page } from '@playwright/test';
import {
  TEST_IDS,
  expect,
  gotoRoute,
  readFieldText,
  test,
} from '../../helpers/zero-egress';
import {
  PII_FIXTURES,
  RT_MULTI_FORMAT,
  SYNTHETIC_SECRETS,
} from '../../helpers/data-fixtures';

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

test.describe('RT-08 Tier 1 — Interactive Side-by-Side Diff & Residual-Risk Verifier', () => {
  test('[RT-08] T1-1 Displays synchronized Original vs Sanitized diff inside rt-diff-view highlighting redacted lines', async ({
    page,
  }) => {
    const awsKey = SYNTHETIC_SECRETS.awsAccessKeyId;
    const email = PII_FIXTURES.emails.valid.primary;
    const sample = [
      'SAFE_HEADER=release-2026',
      `AWS_ACCESS_KEY_ID=${awsKey}`,
      'SAFE_MIDDLE=region-us-east-1',
      `OWNER_EMAIL=${email}`,
      'SAFE_FOOTER=end',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('mask');
    await page.getByTestId(TEST_IDS.rtInput).fill(sample);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const diffView = page.getByTestId(TEST_IDS.rtDiffView);

    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('SAFE_FOOTER=end') &&
          !text.includes(awsKey) &&
          !text.includes(email)
        );
      })
      .toBe(true);

    await expect(diffView).toBeVisible();
    await expect
      .poll(async () => {
        const text = await diffView.innerText();
        return (
          text.includes('SAFE_HEADER=release-2026') &&
          text.includes('SAFE_MIDDLE=region-us-east-1') &&
          text.includes('SAFE_FOOTER=end') &&
          /\[REDACTED:[A-Z0-9_ -]+\]/.test(text)
        );
      })
      .toBe(true);
  });

  test('[RT-08] T1-2 Renders severity badges (critical/high/medium/low) in rt-findings-list matching detected finding classes', async ({
    page,
  }) => {
    const mixedInput = [
      SYNTHETIC_SECRETS.pemPrivateKey,
      `AWS_ACCESS_KEY_ID=${SYNTHETIC_SECRETS.awsAccessKeyId}`,
      `OWNER_EMAIL=${PII_FIXTURES.emails.valid.primary}`,
      `CLIENT_IP=${PII_FIXTURES.network.ipv4Valid[0]}`,
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtInput).fill(mixedInput);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          !text.includes(SYNTHETIC_SECRETS.awsAccessKeyId) &&
          !text.includes(PII_FIXTURES.emails.valid.primary) &&
          !text.includes(PII_FIXTURES.network.ipv4Valid[0])
        );
      })
      .toBe(true);

    await expect
      .poll(async () => (await findingsList.innerText()).trim().length)
      .toBeGreaterThan(0);

    const findingsText = await findingsList.innerText();
    expect(findingsText).toMatch(/critical|high/i);
    expect(findingsText).toMatch(/medium|low/i);

    const matchedSeverities = new Set(
      (findingsText.match(/\b(critical|high|medium|low)\b/gi) ?? []).map((s) =>
        s.toLowerCase(),
      ),
    );
    expect(matchedSeverities.size).toBeGreaterThanOrEqual(2);
  });

  test('[RT-08] T1-3 Post-redaction re-scan confirms 0 enabled residual findings in rt-residual-badge', async ({
    page,
  }) => {
    const rawSecrets = [
      SYNTHETIC_SECRETS.awsAccessKeyId,
      SYNTHETIC_SECRETS.stripeLive,
      SYNTHETIC_SECRETS.githubPat,
      PII_FIXTURES.emails.valid.primary,
      PII_FIXTURES.creditCards.valid.visa16,
    ];
    const sample = [
      `AWS_KEY=${rawSecrets[0]}`,
      `STRIPE_KEY=${rawSecrets[1]}`,
      `GITHUB_PAT=${rawSecrets[2]}`,
      `OWNER_EMAIL=${rawSecrets[3]}`,
      `CARD_PAN=${rawSecrets[4]}`,
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('mask');
    await page.getByTestId(TEST_IDS.rtInput).fill(sample);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('CARD_PAN=') &&
          rawSecrets.every((s) => !text.includes(s))
        );
      })
      .toBe(true);

    const badgeText = await expectZeroResidualBadge(page);
    expect(badgeText).toMatch(/\b0\b/);
  });

  test('[RT-08] T1-4 Diff view and residual badge stay synchronized across mode changes (mask -> partial -> tokenize)', async ({
    page,
  }) => {
    const awsKey = SYNTHETIC_SECRETS.awsAccessKeyId;
    const email = PII_FIXTURES.emails.valid.primary;
    const sample = `AWS_KEY=${awsKey}\nEMAIL=${email}`;

    await gotoRoute(page, '/redactrail/');
    const modeSelect = page.getByTestId(TEST_IDS.rtModeSelect);
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const diffView = page.getByTestId(TEST_IDS.rtDiffView);

    // Mask mode
    await modeSelect.selectOption('mask');
    await rtInput.fill(sample);
    await expect
      .poll(async () => /\[REDACTED:/.test(await diffView.innerText()))
      .toBe(true);
    await expectZeroResidualBadge(page);

    // Partial mode
    await modeSelect.selectOption('partial');
    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        const diff = await diffView.innerText();
        return (
          !out.includes(awsKey) &&
          !out.includes(email) &&
          /\*{2,}/.test(diff)
        );
      })
      .toBe(true);
    await expectZeroResidualBadge(page);

    // Tokenize mode
    await modeSelect.selectOption('tokenize');
    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        const diff = await diffView.innerText();
        return (
          !out.includes(awsKey) &&
          !out.includes(email) &&
          /\[[A-Z0-9_]+_\d{2,}\]/.test(diff)
        );
      })
      .toBe(true);
    await expectZeroResidualBadge(page);
  });

  test('[RT-08] T1-5 Clean secret-free text renders unchanged diff, 0 findings, and 0 residual badge', async ({
    page,
  }) => {
    const clean = RT_MULTI_FORMAT.cleanBenign;

    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtInput).fill(clean);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);
    const diffView = page.getByTestId(TEST_IDS.rtDiffView);

    await expect
      .poll(async () => (await readFieldText(rtOutput)).trim())
      .toBe(clean.trim());

    await expect(
      findingsList.locator('input[type="checkbox"], [role="switch"]'),
    ).toHaveCount(0);

    await expect(diffView).toBeVisible();
    const diffText = await diffView.innerText();
    expect(diffText).toContain('Service startup completed in 142ms.');
    expect(diffText).toContain('All health checks passed with HTTP 200 OK.');
    expect(diffText).not.toContain('[REDACTED:');

    await expectZeroResidualBadge(page);
  });
});

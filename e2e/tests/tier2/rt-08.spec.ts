import type { Locator, Page } from '@playwright/test';
import {
  TEST_IDS,
  expect,
  gotoRoute,
  readFieldText,
  test,
} from '../../helpers/zero-egress';
import { SYNTHETIC_SECRETS, XSS_PAYLOADS } from '../../helpers/data-fixtures';

function getFindingToggles(page: Page): Locator {
  return page
    .getByTestId(TEST_IDS.rtFindingsList)
    .locator('input[type="checkbox"], [role="switch"]');
}

async function isToggleOn(toggle: Locator): Promise<boolean> {
  return toggle.evaluate((el) => {
    if (el instanceof HTMLInputElement && el.type === 'checkbox') {
      return el.checked;
    }
    return el.getAttribute('aria-checked') === 'true';
  });
}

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

async function expectNoXssExecuted(page: Page): Promise<void> {
  const xssFlag = await page.evaluate(
    () => (window as unknown as Record<string, unknown>).__xss,
  );
  expect(xssFlag).toBeUndefined();
}

test.describe('RT-08 Tier 2 — Diff View & Residual Verifier Edge Cases & Security', () => {
  test('[RT-08] T2-1 Toggling a finding off updates rt-diff-view immediately to show unredacted line', async ({
    page,
  }) => {
    const awsKey = SYNTHETIC_SECRETS.awsAccessKeyId;
    const sample = `SAFE_LINE=keep\nAWS_ACCESS_KEY_ID=${awsKey}`;

    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('mask');
    await page.getByTestId(TEST_IDS.rtInput).fill(sample);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const diffView = page.getByTestId(TEST_IDS.rtDiffView);
    const toggles = getFindingToggles(page);

    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        const diff = await diffView.innerText();
        const count = await toggles.count();
        return !out.includes(awsKey) && diff.includes('[REDACTED:') && count >= 1;
      })
      .toBe(true);

    // Disable finding -> raw secret returns in output and [REDACTED: disappears from diff
    await toggles.nth(0).click();
    await expect.poll(() => isToggleOn(toggles.nth(0))).toBe(false);
    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        const diff = await diffView.innerText();
        return (
          out.includes(awsKey) &&
          diff.trim().length > 0 &&
          !diff.includes('[REDACTED:')
        );
      })
      .toBe(true);

    // Re-enable finding -> redaction and diff marker restored, 0 residual verified
    await toggles.nth(0).click();
    await expect.poll(() => isToggleOn(toggles.nth(0))).toBe(true);
    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        const diff = await diffView.innerText();
        return !out.includes(awsKey) && diff.includes('[REDACTED:');
      })
      .toBe(true);
    await expectZeroResidualBadge(page);
  });

  test('[RT-08] T2-2 Escapes HTML/XSS payloads on both original and sanitized sides of rt-diff-view', async ({
    page,
  }) => {
    const hostileInput = [
      `BANNER=${XSS_PAYLOADS.imgOnerror}`,
      `SCRIPT=${XSS_PAYLOADS.scriptTag}`,
      `SVG=${XSS_PAYLOADS.svgOnload}`,
      `AWS_KEY=${SYNTHETIC_SECRETS.awsAccessKeyId}`,
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('mask');
    await page.getByTestId(TEST_IDS.rtInput).fill(hostileInput);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const diffView = page.getByTestId(TEST_IDS.rtDiffView);

    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        const diff = await diffView.innerText();
        return (
          !out.includes(SYNTHETIC_SECRETS.awsAccessKeyId) &&
          diff.includes('[REDACTED:')
        );
      })
      .toBe(true);

    await expectNoXssExecuted(page);
    expect(
      await diffView.locator('script, img[onerror], svg[onload]').count(),
    ).toBe(0);

    const diffText = await diffView.innerText();
    expect(
      diffText.includes('<img') || diffText.includes('<script'),
    ).toBe(true);
  });

  test('[RT-08] T2-3 Multi-line PEM private key redaction preserves lines before and after PEM block in diff and output', async ({
    page,
  }) => {
    const prefix = 'BEFORE_PEM_CONTEXT=alpha-keep';
    const suffix = 'AFTER_PEM_CONTEXT=omega-keep';
    const pemLine1 =
      'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC9kM4vQ7wR2nX8';
    const pemLine2 =
      'cF3jH6yL1dG5sB0pW9uE4zA7mN3pQ9vW2xK5zR8bC4fJ6hL1tY0gD9sV3qP2wM4r';
    const doc = [prefix, SYNTHETIC_SECRETS.pemPrivateKey, suffix].join('\n');

    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('mask');
    await page.getByTestId(TEST_IDS.rtInput).fill(doc);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const diffView = page.getByTestId(TEST_IDS.rtDiffView);

    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        return (
          out.includes(prefix) &&
          out.includes(suffix) &&
          !out.includes(pemLine1) &&
          !out.includes(pemLine2)
        );
      })
      .toBe(true);

    const diffText = await diffView.innerText();
    expect(diffText).toContain(prefix);
    expect(diffText).toContain(suffix);
    expect(diffText).toContain('[REDACTED:');

    await expectZeroResidualBadge(page);
  });

  test('[RT-08] T2-4 Single 10,000-character line with embedded secret diffs and passes residual verification cleanly', async ({
    page,
    pageErrors,
  }) => {
    const awsKey = SYNTHETIC_SECRETS.awsAccessKeyId;
    const singleLongLine = `${'A'.repeat(5000)} AWS_KEY=${awsKey} ${'B'.repeat(5000)}`;

    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('mask');
    await page.getByTestId(TEST_IDS.rtInput).fill(singleLongLine);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const diffView = page.getByTestId(TEST_IDS.rtDiffView);

    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        return !out.includes(awsKey) && out.includes('[REDACTED:');
      })
      .toBe(true);

    const out = await readFieldText(rtOutput);
    expect(out.length).toBeGreaterThanOrEqual(10_000);

    await expect(diffView).toBeVisible();
    expect((await diffView.innerText()).trim().length).toBeGreaterThan(0);

    await expectZeroResidualBadge(page);
    expect(pageErrors).toHaveLength(0);
  });

  test('[RT-08] T2-5 Five consecutive identical secret lines all redact cleanly with 0 residual findings', async ({
    page,
  }) => {
    const stripeKey = SYNTHETIC_SECRETS.stripeLive;
    const line = `STRIPE_SECRET_KEY=${stripeKey}`;
    const fiveLines = Array.from({ length: 5 }, () => line).join('\n');

    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('mask');
    await page.getByTestId(TEST_IDS.rtInput).fill(fiveLines);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const diffView = page.getByTestId(TEST_IDS.rtDiffView);

    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        return (
          out.includes('STRIPE_SECRET_KEY=') && !out.includes(stripeKey)
        );
      })
      .toBe(true);

    const outLines = (await readFieldText(rtOutput)).trim().split(/\r?\n/);
    expect(outLines).toHaveLength(5);
    for (const outLine of outLines) {
      expect(outLine.startsWith('STRIPE_SECRET_KEY=')).toBe(true);
      expect(outLine).toMatch(/\[REDACTED:[A-Z0-9_ -]+\]/);
    }

    await expect(diffView).toBeVisible();
    expect((await diffView.innerText()).trim().length).toBeGreaterThan(0);
    await expectZeroResidualBadge(page);
  });
});

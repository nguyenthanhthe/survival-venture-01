import type { Locator, Page } from '@playwright/test';
import {
  TEST_IDS,
  expect,
  gotoRoute,
  readFieldText,
  test,
} from '../../helpers/zero-egress';
import { runCli, withTempDir } from '../../helpers/cli';
import { PII_FIXTURES, SYNTHETIC_SECRETS } from '../../helpers/data-fixtures';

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

function extractLineValue(output: string, prefix: string): string {
  const line = output.split(/\r?\n/).find((l) => l.startsWith(prefix));
  expect(line, `Expected output line starting with "${prefix}"`).toBeTruthy();
  return (line ?? '').slice(prefix.length).trim();
}

test.describe('RT-06 Tier 2 — Redaction Mode Edge Cases & Toggle Consistency', () => {
  test('[RT-06] T2-1 Rapid cycling across all 4 modes never mutates rt-input and updates rt-output deterministically', async ({
    page,
  }) => {
    const awsKey = SYNTHETIC_SECRETS.awsAccessKeyId;
    const email = PII_FIXTURES.emails.valid.primary;
    const ip = PII_FIXTURES.network.ipv4Valid[0];
    const sample = `AWS_ACCESS_KEY_ID=${awsKey}\nCONTACT=${email}\nIP=${ip}`;

    await gotoRoute(page, '/redactrail/');
    const modeSelect = page.getByTestId(TEST_IDS.rtModeSelect);
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await modeSelect.selectOption('mask');
    await rtInput.fill(sample);

    const pollForMode = async (
      mode: 'mask' | 'tokenize' | 'partial' | 'pseudonym',
      pattern: RegExp,
    ): Promise<string> => {
      await modeSelect.selectOption(mode);
      let out = '';
      await expect
        .poll(async () => {
          out = await readFieldText(rtOutput);
          return (
            !out.includes(awsKey) &&
            !out.includes(email) &&
            !out.includes(ip) &&
            pattern.test(out)
          );
        })
        .toBe(true);
      return out;
    };

    const outMask1 = await pollForMode('mask', /\[REDACTED:/);
    const outTok = await pollForMode('tokenize', /\[[A-Z0-9_]+_\d{2,}\]/);
    const outPart = await pollForMode('partial', /\*{2,}/);
    const outPseudo = await pollForMode('pseudonym', /sha256:[0-9a-f]{8,}/i);
    const outMask2 = await pollForMode('mask', /\[REDACTED:/);

    expect(new Set([outMask1, outTok, outPart, outPseudo]).size).toBe(4);
    expect(outMask2).toBe(outMask1);
    expect(await readFieldText(rtInput)).toBe(sample);
  });

  test('[RT-06] T2-2 Partial Mask mode on short values never exposes full plaintext unmasked', async ({
    page,
  }) => {
    const shortEmail = 'jo@co.io';
    const shortIp = '10.1.2.3';
    const ssn = PII_FIXTURES.ssns.valid[0];
    const sample = `EMAIL=${shortEmail}\nIP=${shortIp}\nSSN=${ssn}`;

    const assertShortValuesMasked = (output: string): void => {
      const pairs: ReadonlyArray<[string, string]> = [
        ['EMAIL=', shortEmail],
        ['IP=', shortIp],
        ['SSN=', ssn],
      ];
      for (const [prefix, rawVal] of pairs) {
        expect(output).not.toContain(rawVal);
        const redactedVal = extractLineValue(output, prefix);
        expect(redactedVal).not.toBe(rawVal);
        expect(redactedVal).toContain('*');
        expect(redactedVal.replace(/\*/g, '')).not.toBe(rawVal);
      }
    };

    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('partial');
    await page.getByTestId(TEST_IDS.rtInput).fill(sample);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('SSN=') &&
          !text.includes(shortEmail) &&
          !text.includes(shortIp) &&
          !text.includes(ssn)
        );
      })
      .toBe(true);

    assertShortValuesMasked(await readFieldText(rtOutput));

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('short.env', sample);
      const outPath = ws.resolve('short-clean.env');

      const res = await runCli([
        'redactrail',
        'scan',
        inPath,
        '--mode',
        'partial',
        '--out',
        outPath,
        '--fail-on',
        'none',
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(0);

      assertShortValuesMasked(await ws.readFile('short-clean.env'));
    }, 'rt06-t2-2-');
  });

  test('[RT-06] T2-3 CLI invalid --mode value (e.g. --mode bogus) exits deterministically with code 2', async () => {
    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile(
        'input.env',
        `AWS_ACCESS_KEY_ID=${SYNTHETIC_SECRETS.awsAccessKeyId}\n`,
      );

      for (const invalidMode of ['bogus', 'rot13']) {
        const res = await runCli([
          'redactrail',
          'scan',
          inPath,
          '--mode',
          invalidMode,
        ]);
        expect(res.timedOut).toBe(false);
        expect(res.exitCode).toBe(2);
        expect(res.stderr.trim().length).toBeGreaterThan(0);
      }
    }, 'rt06-t2-3-');
  });

  test('[RT-06] T2-4 Disabling findings via toggles updates output and residual state accurately without hiding unredacted exposure', async ({
    page,
  }) => {
    const awsKey = SYNTHETIC_SECRETS.awsAccessKeyId;
    const stripeKey = SYNTHETIC_SECRETS.stripeLive;
    const sample = `AWS_ACCESS_KEY_ID=${awsKey}\nSTRIPE_KEY=${stripeKey}`;

    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('mask');
    await page.getByTestId(TEST_IDS.rtInput).fill(sample);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const badge = page.getByTestId(TEST_IDS.rtResidualBadge);
    const toggles = getFindingToggles(page);

    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        const count = await toggles.count();
        return !out.includes(awsKey) && !out.includes(stripeKey) && count >= 2;
      })
      .toBe(true);
    await expectZeroResidualBadge(page);

    // Disable finding 0 -> XOR exposure
    await toggles.nth(0).click();
    await expect.poll(() => isToggleOn(toggles.nth(0))).toBe(false);
    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        return out.includes(awsKey) !== out.includes(stripeKey);
      })
      .toBe(true);

    // Disable finding 1 -> BOTH raw secrets reappear verbatim
    await toggles.nth(1).click();
    await expect.poll(() => isToggleOn(toggles.nth(1))).toBe(false);
    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        return out.includes(awsKey) && out.includes(stripeKey);
      })
      .toBe(true);

    await expect(badge).toBeVisible();
    const disabledBadgeText = (await badge.innerText()).trim();
    expect(disabledBadgeText).toMatch(/\d+/);
    expect(disabledBadgeText).not.toMatch(/\bNaN\b/);

    // Re-enable both toggles -> both redacted & 0 residual verified
    await toggles.nth(0).click();
    await toggles.nth(1).click();
    await expect.poll(() => isToggleOn(toggles.nth(0))).toBe(true);
    await expect.poll(() => isToggleOn(toggles.nth(1))).toBe(true);
    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        return !out.includes(awsKey) && !out.includes(stripeKey);
      })
      .toBe(true);
    await expectZeroResidualBadge(page);
  });

  test('[RT-06] T2-5 Pseudonym mode produces distinct hashes for distinct secrets and leaks zero raw secret substrings', async ({
    page,
  }) => {
    const email1 = PII_FIXTURES.emails.valid.primary;
    const email2 = PII_FIXTURES.emails.valid.ops;
    const awsKey = SYNTHETIC_SECRETS.awsAccessKeyId;
    const sample = `a=${email1}\nb=${email2}\nc=${awsKey}`;
    const forbiddenSubstrings = [
      'alice.chen',
      'acmecorp',
      'prod-payments',
      'AKIAQ9W4',
      'N6K8P3V5',
    ];

    const extractSha = (output: string, prefix: string): string => {
      const val = extractLineValue(output, prefix);
      const match = val.match(/sha256:[0-9a-f]{8,}/i);
      expect(match, `Expected sha256 tag for "${prefix}"`).not.toBeNull();
      return (match?.[0] ?? '').toLowerCase();
    };

    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('pseudonym');
    await page.getByTestId(TEST_IDS.rtInput).fill(sample);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          !text.includes(email1) &&
          !text.includes(email2) &&
          !text.includes(awsKey) &&
          /sha256:[0-9a-f]{8,}/i.test(text)
        );
      })
      .toBe(true);

    const webOut = await readFieldText(rtOutput);
    const tagA = extractSha(webOut, 'a=');
    const tagB = extractSha(webOut, 'b=');
    const tagC = extractSha(webOut, 'c=');

    expect(new Set([tagA, tagB, tagC]).size).toBe(3);
    for (const sub of forbiddenSubstrings) {
      expect(webOut).not.toContain(sub);
    }

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('distinct.env', sample);
      const outPath = ws.resolve('distinct-clean.env');

      const res = await runCli([
        'redactrail',
        'scan',
        inPath,
        '--mode',
        'pseudonym',
        '--out',
        outPath,
        '--fail-on',
        'none',
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(0);

      const cliOut = await ws.readFile('distinct-clean.env');
      expect(extractSha(cliOut, 'a=')).toBe(tagA);
      expect(extractSha(cliOut, 'b=')).toBe(tagB);
      expect(extractSha(cliOut, 'c=')).toBe(tagC);
      for (const sub of forbiddenSubstrings) {
        expect(cliOut).not.toContain(sub);
      }
    }, 'rt06-t2-5-');
  });
});

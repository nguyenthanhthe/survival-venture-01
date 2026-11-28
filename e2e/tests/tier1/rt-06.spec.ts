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

function extractLineValue(output: string, prefix: string): string {
  const line = output.split(/\r?\n/).find((l) => l.startsWith(prefix));
  expect(line, `Expected output line starting with "${prefix}"`).toBeTruthy();
  return (line ?? '').slice(prefix.length).trim();
}

test.describe('RT-06 Tier 1 — 4 Redaction Modes & Per-Finding Toggle Control', () => {
  test('[RT-06] T1-1 Category Mask mode (mask) emits [REDACTED:TYPE] placeholders in Web and CLI', async ({
    page,
    zeroEgress,
  }) => {
    const awsKey = SYNTHETIC_SECRETS.awsAccessKeyId;
    const email = PII_FIXTURES.emails.valid.primary;
    const sample = `AWS_ACCESS_KEY_ID=${awsKey}\nOWNER_EMAIL=${email}\nSERVICE=billing-api`;

    await gotoRoute(page, '/redactrail/');

    const modeSelect = page.getByTestId(TEST_IDS.rtModeSelect);
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    const options = await modeSelect
      .locator('option')
      .evaluateAll((els) =>
        els.map((el) => (el as HTMLOptionElement).value),
      );
    for (const mode of ['mask', 'tokenize', 'partial', 'pseudonym']) {
      expect(options).toContain(mode);
    }

    await modeSelect.selectOption('mask');
    await rtInput.fill(sample);

    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('SERVICE=billing-api') &&
          !text.includes(awsKey) &&
          !text.includes(email)
        );
      })
      .toBe(true);

    const webOut = await readFieldText(rtOutput);
    const webMatches = webOut.match(/\[REDACTED:[A-Z0-9_ -]+\]/g) ?? [];
    expect(webMatches.length).toBeGreaterThanOrEqual(2);
    expect(webOut).toContain('SERVICE=billing-api');

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('input.env', sample);
      const outPath = ws.resolve('masked.env');

      const res = await runCli([
        'redactrail',
        'scan',
        inPath,
        '--mode',
        'mask',
        '--out',
        outPath,
        '--fail-on',
        'none',
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(0);

      const cliOut = await ws.readFile('masked.env');
      expect(cliOut).not.toContain(awsKey);
      expect(cliOut).not.toContain(email);
      expect(cliOut).toContain('SERVICE=billing-api');
      const cliMatches = cliOut.match(/\[REDACTED:[A-Z0-9_ -]+\]/g) ?? [];
      expect(cliMatches.length).toBeGreaterThanOrEqual(2);
    }, 'rt06-t1-1-');

    zeroEgress.assertNoViolations('RT-06 T1-1');
  });

  test('[RT-06] T1-2 Reversible Deterministic Token mode (tokenize) assigns consistent [TYPE_01]/[TYPE_02] tokens across duplicates', async ({
    page,
  }) => {
    const email1 = PII_FIXTURES.emails.valid.primary;
    const email2 = PII_FIXTURES.emails.valid.ops;
    const sample = `primary=${email1}\nsecondary=${email2}\nrepeat_primary=${email1}`;

    await gotoRoute(page, '/redactrail/');
    const modeSelect = page.getByTestId(TEST_IDS.rtModeSelect);
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await modeSelect.selectOption('tokenize');
    await rtInput.fill(sample);

    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          !text.includes(email1) &&
          !text.includes(email2) &&
          /\[[A-Z0-9_]+_\d{2,}\]/.test(text)
        );
      })
      .toBe(true);

    const webOut = await readFieldText(rtOutput);
    const tok1 = extractLineValue(webOut, 'primary=');
    const tok2 = extractLineValue(webOut, 'secondary=');
    const tok3 = extractLineValue(webOut, 'repeat_primary=');

    expect(tok1).toMatch(/^\[[A-Z0-9_]+_\d{2,}\]$/);
    expect(tok2).toMatch(/^\[[A-Z0-9_]+_\d{2,}\]$/);
    expect(tok3).toMatch(/^\[[A-Z0-9_]+_\d{2,}\]$/);
    expect(tok1).toBe(tok3);
    expect(tok1).not.toBe(tok2);

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('emails.txt', sample);
      const outPath = ws.resolve('tokenized.txt');

      const res = await runCli([
        'redactrail',
        'scan',
        inPath,
        '--mode',
        'tokenize',
        '--out',
        outPath,
        '--fail-on',
        'none',
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(0);

      const cliOut = await ws.readFile('tokenized.txt');
      expect(cliOut).not.toContain(email1);
      expect(cliOut).not.toContain(email2);
      const cliTok1 = extractLineValue(cliOut, 'primary=');
      const cliTok2 = extractLineValue(cliOut, 'secondary=');
      const cliTok3 = extractLineValue(cliOut, 'repeat_primary=');
      expect(cliTok1).toMatch(/^\[[A-Z0-9_]+_\d{2,}\]$/);
      expect(cliTok2).toMatch(/^\[[A-Z0-9_]+_\d{2,}\]$/);
      expect(cliTok1).toBe(cliTok3);
      expect(cliTok1).not.toBe(cliTok2);
    }, 'rt06-t1-2-');
  });

  test('[RT-06] T1-3 Partial Mask mode (partial) masks core characters with * while keeping short non-sensitive prefix/suffix', async ({
    page,
  }) => {
    const awsKey = SYNTHETIC_SECRETS.awsAccessKeyId;
    const stripeKey = SYNTHETIC_SECRETS.stripeLive;
    const sample = `AWS_ACCESS_KEY_ID=${awsKey}\nSTRIPE_KEY=${stripeKey}`;

    await gotoRoute(page, '/redactrail/');
    const modeSelect = page.getByTestId(TEST_IDS.rtModeSelect);
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await modeSelect.selectOption('partial');
    await rtInput.fill(sample);

    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          !text.includes(awsKey) &&
          !text.includes(stripeKey) &&
          text.includes('*')
        );
      })
      .toBe(true);

    const assertPartialInvariants = (output: string): void => {
      const maskedAws = extractLineValue(output, 'AWS_ACCESS_KEY_ID=');
      const maskedStripe = extractLineValue(output, 'STRIPE_KEY=');

      expect(maskedAws).not.toBe(awsKey);
      expect(maskedAws).toMatch(/\*{2,}/);
      expect(maskedAws).not.toContain(awsKey.slice(6, 14));
      expect(
        maskedAws.startsWith(awsKey.slice(0, 2)) ||
          maskedAws.endsWith(awsKey.slice(-2)),
      ).toBe(true);

      expect(maskedStripe).not.toBe(stripeKey);
      expect(maskedStripe).toMatch(/\*{2,}/);
      expect(maskedStripe).not.toContain(stripeKey.slice(12, 24));
    };

    assertPartialInvariants(await readFieldText(rtOutput));

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('partial.env', sample);
      const outPath = ws.resolve('partial-clean.env');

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

      assertPartialInvariants(await ws.readFile('partial-clean.env'));
    }, 'rt06-t1-3-');
  });

  test('[RT-06] T1-4 SHA-256 Pseudonym mode (pseudonym) emits deterministic sha256:<hex> tags matching between Web and CLI', async ({
    page,
  }) => {
    const email = PII_FIXTURES.emails.valid.primary;
    const awsKey = SYNTHETIC_SECRETS.awsAccessKeyId;
    const sample = `OWNER=${email}\nAWS_KEY=${awsKey}\nREPEAT_OWNER=${email}`;

    const extractShaTag = (output: string, prefix: string): string => {
      const val = extractLineValue(output, prefix);
      const match = val.match(/sha256:[0-9a-f]{8,}/i);
      expect(match, `Expected sha256 tag on line "${prefix}"`).not.toBeNull();
      return (match?.[0] ?? '').toLowerCase();
    };

    await gotoRoute(page, '/redactrail/');
    const modeSelect = page.getByTestId(TEST_IDS.rtModeSelect);
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await modeSelect.selectOption('pseudonym');
    await rtInput.fill(sample);

    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          !text.includes(email) &&
          !text.includes(awsKey) &&
          /sha256:[0-9a-f]{8,}/i.test(text)
        );
      })
      .toBe(true);

    const webOut = await readFieldText(rtOutput);
    const webOwner1 = extractShaTag(webOut, 'OWNER=');
    const webAws = extractShaTag(webOut, 'AWS_KEY=');
    const webOwner2 = extractShaTag(webOut, 'REPEAT_OWNER=');

    expect(webOwner1).toBe(webOwner2);
    expect(webOwner1).not.toBe(webAws);

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('pseudo.env', sample);
      const outPath = ws.resolve('pseudo-clean.env');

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

      const cliOut = await ws.readFile('pseudo-clean.env');
      const cliOwner1 = extractShaTag(cliOut, 'OWNER=');
      const cliAws = extractShaTag(cliOut, 'AWS_KEY=');
      const cliOwner2 = extractShaTag(cliOut, 'REPEAT_OWNER=');

      expect(cliOwner1).toBe(webOwner1);
      expect(cliAws).toBe(webAws);
      expect(cliOwner2).toBe(webOwner2);
    }, 'rt06-t1-4-');
  });

  test('[RT-06] T1-5 Per-finding toggle inside rt-findings-list disables/re-enables a single finding live', async ({
    page,
  }) => {
    const awsKey = SYNTHETIC_SECRETS.awsAccessKeyId;
    const email = PII_FIXTURES.emails.valid.primary;
    const sample = `AWS_ACCESS_KEY_ID=${awsKey}\nOWNER_EMAIL=${email}`;

    await gotoRoute(page, '/redactrail/');
    const modeSelect = page.getByTestId(TEST_IDS.rtModeSelect);
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await modeSelect.selectOption('mask');
    await rtInput.fill(sample);

    const toggles = getFindingToggles(page);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        const count = await toggles.count();
        return !text.includes(awsKey) && !text.includes(email) && count >= 2;
      })
      .toBe(true);

    expect(await isToggleOn(toggles.nth(0))).toBe(true);
    expect(await isToggleOn(toggles.nth(1))).toBe(true);

    // Disable first finding: exactly 1 secret restored, sibling remains redacted (XOR)
    await toggles.nth(0).click();
    await expect.poll(() => isToggleOn(toggles.nth(0))).toBe(false);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return text.includes(awsKey) !== text.includes(email);
      })
      .toBe(true);

    // Re-enable first finding: both secrets redacted again
    await toggles.nth(0).click();
    await expect.poll(() => isToggleOn(toggles.nth(0))).toBe(true);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return !text.includes(awsKey) && !text.includes(email);
      })
      .toBe(true);
  });
});

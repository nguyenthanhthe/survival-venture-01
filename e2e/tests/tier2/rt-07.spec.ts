import type { Page } from '@playwright/test';
import {
  TEST_IDS,
  expect,
  gotoRoute,
  readFieldText,
  test,
} from '../../helpers/zero-egress';
import { runCli, withTempDir } from '../../helpers/cli';
import { corruptVaultJson } from '../../helpers/crypto-fixtures';
import {
  PII_FIXTURES,
  SYNTHETIC_SECRETS,
  XSS_PAYLOADS,
  shannonEntropy,
  syn,
} from '../../helpers/data-fixtures';

function extractLineValue(output: string, prefix: string): string {
  const line = output.split(/\r?\n/).find((l) => l.startsWith(prefix));
  expect(line, `Expected output line starting with "${prefix}"`).toBeTruthy();
  return (line ?? '').slice(prefix.length).trim();
}

async function expectNoXssExecuted(page: Page): Promise<void> {
  const xssFlag = await page.evaluate(
    () => (window as unknown as Record<string, unknown>).__xss,
  );
  expect(xssFlag).toBeUndefined();
}

test.describe('RT-07 Tier 2 — Reversible Vault Edge Cases, Metacharacters & Security', () => {
  test('[RT-07] T2-1 Hallucinated/unknown tokens ([EMAIL_99], [SECRET_42]) remain intact verbatim without crashing', async ({
    page,
    pageErrors,
  }) => {
    const email = PII_FIXTURES.emails.valid.primary;
    const ip = PII_FIXTURES.network.ipv4Valid[0];

    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('tokenize');
    await page.getByTestId(TEST_IDS.rtInput).fill(`EMAIL=${email}\nIP=${ip}`);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          !text.includes(email) &&
          !text.includes(ip) &&
          /\[[A-Z0-9_]+_\d{2,}\]/.test(text)
        );
      })
      .toBe(true);

    const emailTok = extractLineValue(await readFieldText(rtOutput), 'EMAIL=');
    await page
      .getByTestId(TEST_IDS.rtRehydrateInput)
      .fill(`Known=${emailTok} UnknownA=[EMAIL_99] UnknownB=[SECRET_42]`);
    await page.getByTestId(TEST_IDS.rtRehydrateBtn).click();

    const rehydrateOutput = page.getByTestId(TEST_IDS.rtRehydrateOutput);
    await expect
      .poll(async () => await readFieldText(rehydrateOutput))
      .toContain(`Known=${email}`);

    const restored = await readFieldText(rehydrateOutput);
    expect(restored).toContain('[EMAIL_99]');
    expect(restored).toContain('[SECRET_42]');
    expect(restored).not.toContain(emailTok);
    expect(pageErrors).toHaveLength(0);
  });

  test('[RT-07] T2-2 Empty rt-rehydrate-input or token-free prose returns cleanly without clearing active vault', async ({
    page,
    pageErrors,
  }) => {
    const email = PII_FIXTURES.emails.valid.primary;
    const awsKey = SYNTHETIC_SECRETS.awsAccessKeyId;

    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('tokenize');
    await page
      .getByTestId(TEST_IDS.rtInput)
      .fill(`EMAIL=${email}\nAWS_KEY=${awsKey}`);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          !text.includes(email) &&
          !text.includes(awsKey) &&
          /\[[A-Z0-9_]+_\d{2,}\]/.test(text)
        );
      })
      .toBe(true);

    const tokenized = await readFieldText(rtOutput);
    const emailTok = extractLineValue(tokenized, 'EMAIL=');
    const awsTok = extractLineValue(tokenized, 'AWS_KEY=');

    const rehydrateInput = page.getByTestId(TEST_IDS.rtRehydrateInput);
    const rehydrateBtn = page.getByTestId(TEST_IDS.rtRehydrateBtn);
    const rehydrateOutput = page.getByTestId(TEST_IDS.rtRehydrateOutput);

    // Empty input
    await rehydrateInput.fill('');
    if (await rehydrateBtn.isEnabled()) {
      await rehydrateBtn.click();
      const emptyOut = await readFieldText(rehydrateOutput);
      expect(emptyOut).not.toContain(email);
      expect(emptyOut).not.toContain(awsKey);
    } else {
      await expect(rehydrateBtn).toBeDisabled();
    }
    expect(pageErrors).toHaveLength(0);

    // Token-free prose
    await rehydrateInput.fill('No placeholders in this plain summary.');
    await rehydrateBtn.click();
    await expect
      .poll(async () => await readFieldText(rehydrateOutput))
      .toContain('No placeholders in this plain summary.');

    // Active vault must remain intact for subsequent rehydration
    await rehydrateInput.fill(`Still intact: ${emailTok} / ${awsTok}`);
    await rehydrateBtn.click();
    await expect
      .poll(async () => {
        const text = await readFieldText(rehydrateOutput);
        return text.includes(email) && text.includes(awsKey);
      })
      .toBe(true);
  });

  test("[RT-07] T2-3 Original secrets containing JS String.replace metacharacters ($&, $$, $1, $') rehydrate verbatim", async ({
    page,
  }) => {
    const metaSecret = syn(
      'k9XmP2vQ7rT4',
      '$&',
      '$$',
      '$1',
      "$'",
      'wZ8nB3cF6jH1yL5',
    );
    expect(metaSecret.length).toBeGreaterThanOrEqual(20);
    expect(shannonEntropy(metaSecret)).toBeGreaterThanOrEqual(4.2);

    const jsonDoc = JSON.stringify(
      { password: metaSecret, service: 'vault-meta' },
      null,
      2,
    );

    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('tokenize');
    await page.getByTestId(TEST_IDS.rtInput).fill(jsonDoc);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    let secretToken = '';
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        if (text.includes(metaSecret)) return false;
        try {
          const parsed = JSON.parse(text) as { password?: unknown };
          if (
            typeof parsed.password === 'string' &&
            /^\[[A-Z0-9_]+_\d{2,}\]$/.test(parsed.password)
          ) {
            secretToken = parsed.password;
            return true;
          }
          return false;
        } catch {
          return false;
        }
      })
      .toBe(true);

    expect(secretToken).toMatch(/^\[[A-Z0-9_]+_\d{2,}\]$/);

    await page
      .getByTestId(TEST_IDS.rtRehydrateInput)
      .fill(`BEFORE_MARKER ${secretToken} AFTER_MARKER`);
    await page.getByTestId(TEST_IDS.rtRehydrateBtn).click();

    const rehydrateOutput = page.getByTestId(TEST_IDS.rtRehydrateOutput);
    await expect
      .poll(async () => await readFieldText(rehydrateOutput))
      .toContain(`BEFORE_MARKER ${metaSecret} AFTER_MARKER`);

    const rehydrated = await readFieldText(rehydrateOutput);
    expect(rehydrated).toContain('$&');
    expect(rehydrated).toContain('$$');
    expect(rehydrated).toContain('$1');
    expect(rehydrated).toContain("$'");
    expect(rehydrated).not.toContain(secretToken);
    expect(rehydrated.split('AFTER_MARKER').length - 1).toBe(1);
  });

  test('[RT-07] T2-4 XSS payload inside LLM response renders safely inside rt-rehydrate-output with zero script execution', async ({
    page,
  }) => {
    const email = PII_FIXTURES.emails.valid.primary;

    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('tokenize');
    await page.getByTestId(TEST_IDS.rtInput).fill(`USER=${email}`);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return !text.includes(email) && /\[[A-Z0-9_]+_\d{2,}\]/.test(text);
      })
      .toBe(true);

    const emailTok = extractLineValue(await readFieldText(rtOutput), 'USER=');

    await page
      .getByTestId(TEST_IDS.rtRehydrateInput)
      .fill(
        `${XSS_PAYLOADS.scriptTag} ${XSS_PAYLOADS.imgOnerror} Restored: ${emailTok}`,
      );
    await page.getByTestId(TEST_IDS.rtRehydrateBtn).click();

    const rehydrateOutput = page.getByTestId(TEST_IDS.rtRehydrateOutput);
    await expect
      .poll(async () => {
        const text = await readFieldText(rehydrateOutput);
        return text.includes(`Restored: ${email}`) && !text.includes(emailTok);
      })
      .toBe(true);

    await expectNoXssExecuted(page);
    expect(
      await rehydrateOutput.locator('script, img[onerror]').count(),
    ).toBe(0);
  });

  test('[RT-07] T2-5 CLI redactrail rehydrate with missing vault file or malformed JSON exits deterministically with code 2', async () => {
    await withTempDir(async (ws) => {
      const replyPath = await ws.writeFile('reply.txt', 'Notify [EMAIL_01]\n');

      // 1. Missing vault file
      const missingRes = await runCli([
        'redactrail',
        'rehydrate',
        '--input',
        replyPath,
        '--vault',
        ws.resolve('missing.vault.json'),
        '--passphrase',
        'pass',
      ]);
      expect(missingRes.timedOut).toBe(false);
      expect(missingRes.exitCode).toBe(2);
      expect(missingRes.stderr.trim().length).toBeGreaterThan(0);

      // 2. Malformed invalid JSON vault
      const malformedPath = await ws.writeFile(
        'malformed.vault.json',
        corruptVaultJson('{}', 'invalid-json'),
      );
      const malformedRes = await runCli([
        'redactrail',
        'rehydrate',
        '--input',
        replyPath,
        '--vault',
        malformedPath,
        '--passphrase',
        'pass',
      ]);
      expect(malformedRes.timedOut).toBe(false);
      expect(malformedRes.exitCode).toBe(2);
      expect(malformedRes.stderr.trim().length).toBeGreaterThan(0);

      // 3. Empty JSON object vault
      const emptyPath = await ws.writeFile(
        'empty.vault.json',
        corruptVaultJson('{}', 'empty-object'),
      );
      const emptyRes = await runCli([
        'redactrail',
        'rehydrate',
        '--input',
        replyPath,
        '--vault',
        emptyPath,
        '--passphrase',
        'pass',
      ]);
      expect(emptyRes.timedOut).toBe(false);
      expect(emptyRes.exitCode).toBe(2);
      expect(emptyRes.stderr.trim().length).toBeGreaterThan(0);
    }, 'rt07-t2-5-');
  });
});

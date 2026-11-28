import type { Page } from '@playwright/test';
import {
  TEST_IDS,
  activateDemoLicense,
  assertProActionGated,
  createZeroEgressGuard,
  expect,
  gotoRoute,
  readFieldText,
  test,
  triggerDownload,
} from '../../helpers/zero-egress';
import type { DownloadedArtifact } from '../../helpers/zero-egress';
import { runRedactrail, withTempDir } from '../../helpers/cli';
import { corruptVaultJson } from '../../helpers/crypto-fixtures';
import {
  PII_FIXTURES,
  RT_MULTI_FORMAT,
  SYNTHETIC_SECRETS,
} from '../../helpers/data-fixtures';

const VAULT_RAW_SECRETS = [
  PII_FIXTURES.emails.valid.primary,
  PII_FIXTURES.network.ipv4Valid[0],
  PII_FIXTURES.network.ipv4Valid[1],
  SYNTHETIC_SECRETS.openaiProj,
] as const;

const VAULT_DECRYPT_ERROR_REGEX =
  /\b(?:wrong|incorrect|tamper(?:ed)?|corrupt(?:ed)?|invalid|failed|failure|error|operationerror|unable|cannot|can't|could not|couldn't|denied|reject(?:ed)?|mismatch|auth(?:entication)?\s*fail(?:ed|ure)?|decryption failed|integrity)\b/i;

const EMPTY_PASSPHRASE_ERROR_REGEX =
  /\b(?:empty|required|enter|provide|missing|must|cannot|invalid|error|short)\b/i;

const VAULT_MALFORMED_ERROR_REGEX =
  /\b(?:invalid|malformed|corrupt(?:ed)?|missing|failed|failure|error|(?:syntax|parse)error|unable|cannot|can't|could not|couldn't|not a valid|unreadable|unexpected|reject(?:ed)?|syntax error|parse error)\b/i;

async function snapshotAlertTexts(page: Page): Promise<string[]> {
  const raw = await page
    .locator('[role="alert"], [aria-live]')
    .allInnerTexts();
  return raw
    .map((t) => t.replace(/\s+/g, ' ').trim())
    .filter((t) => t.length > 0);
}

function hasNewMatchingAlert(
  beforeTexts: readonly string[],
  currTexts: readonly string[],
  pattern: RegExp,
): boolean {
  const prevCounts = new Map<string, number>();
  for (const t of beforeTexts) {
    prevCounts.set(t, (prevCounts.get(t) ?? 0) + 1);
  }
  const currCounts = new Map<string, number>();
  for (const t of currTexts) {
    currCounts.set(t, (currCounts.get(t) ?? 0) + 1);
  }
  for (const [text, count] of currCounts.entries()) {
    if (count > (prevCounts.get(text) ?? 0) && pattern.test(text)) {
      return true;
    }
  }
  return false;
}

async function exportTokenizedVault(
  page: Page,
  input: string,
  passphrase: string,
): Promise<{ tokenized: string; dl: DownloadedArtifact }> {
  await gotoRoute(page, '/redactrail/');
  await activateDemoLicense(page);

  await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('tokenize');
  await page.getByTestId(TEST_IDS.rtInput).fill(input);

  const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
  let tokenized = '';
  await expect
    .poll(
      async () => {
        tokenized = await readFieldText(rtOutput);
        const matches = tokenized.match(/\[[A-Z0-9_]+_\d+\]/g) ?? [];
        return (
          matches.length >= 3 &&
          VAULT_RAW_SECRETS.every((s) => !tokenized.includes(s))
        );
      },
      { timeout: 15_000 },
    )
    .toBe(true);

  await page.getByTestId(TEST_IDS.rtVaultPassphrase).fill(passphrase);
  const dl = await triggerDownload(
    page,
    () => page.getByTestId(TEST_IDS.rtVaultExportBtn).click(),
    { timeoutMs: 20_000 },
  );
  return { tokenized, dl };
}

test.describe('RT-12 Tier 2 — Encrypted Vault Negative Auth, Tampering, Gate & Unicode Tests', () => {
  test('[RT-12] T2-1 Wrong passphrase deterministically rejects .vault.json restore in Web and exits code 2 in CLI', async ({
    page,
    browser,
  }) => {
    const { tokenized, dl } = await exportTokenizedVault(
      page,
      RT_MULTI_FORMAT.aiPrompt,
      'Right-Passphrase-2026!',
    );

    // Web fresh isolated context with wrong passphrase
    const origin = new URL(page.url()).origin;
    const freshContext = await browser.newContext({
      baseURL: origin,
      acceptDownloads: true,
    });
    const freshGuard = await createZeroEgressGuard(freshContext);
    const freshPageErrors: Error[] = [];

    try {
      const freshPage = await freshContext.newPage();
      freshPage.on('pageerror', (err) => freshPageErrors.push(err));

      await gotoRoute(freshPage, '/redactrail/');
      await activateDemoLicense(freshPage);

      const beforeWrongPassAlerts = await snapshotAlertTexts(freshPage);
      await freshPage
        .getByTestId(TEST_IDS.rtVaultPassphrase)
        .fill('Wrong-Passphrase-9999!');
      const importInput = freshPage.getByTestId(TEST_IDS.rtVaultImportInput);
      await expect(importInput).toBeAttached();
      await importInput.setInputFiles({
        name: 'exported.vault.json',
        mimeType: 'application/json',
        buffer: dl.buffer,
      });

      await expect
        .poll(
          async () =>
            hasNewMatchingAlert(
              beforeWrongPassAlerts,
              await snapshotAlertTexts(freshPage),
              VAULT_DECRYPT_ERROR_REGEX,
            ),
          { timeout: 15_000 },
        )
        .toBe(true);

      await freshPage.getByTestId(TEST_IDS.rtRehydrateInput).fill(tokenized);
      const rehydrateBtn = freshPage.getByTestId(TEST_IDS.rtRehydrateBtn);
      if (await rehydrateBtn.isEnabled()) {
        await rehydrateBtn.click();
      }

      const rehydrated = await readFieldText(
        freshPage.getByTestId(TEST_IDS.rtRehydrateOutput),
      );
      for (const secret of VAULT_RAW_SECRETS) {
        expect(rehydrated).not.toContain(secret);
      }
      expect(freshPageErrors).toHaveLength(0);
      freshGuard.assertNoViolations('RT-12 T2-1');
    } finally {
      await freshGuard.dispose();
      await freshContext.close();
    }

    // CLI wrong passphrase -> exit 2 & zero raw secrets leaked
    await withTempDir(async (ws) => {
      const replyPath = await ws.writeFile('reply.txt', tokenized);
      const vaultPath = await ws.writeFile('exported.vault.json', dl.buffer);

      const res = await runRedactrail([
        'rehydrate',
        '--input',
        replyPath,
        '--vault',
        vaultPath,
        '--passphrase',
        'Wrong-Passphrase-9999!',
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(2);
      expect(res.stderr.trim().length).toBeGreaterThan(0);
      for (const secret of VAULT_RAW_SECRETS) {
        expect(res.stdout).not.toContain(secret);
      }
    }, 'rt12-t2-1-');
  });

  test('[RT-12] T2-2 Tampered ciphertext / auth-tag byte in .vault.json fails AES-GCM authentication in Web and CLI (exit 2)', async ({
    page,
    browser,
  }) => {
    const passphrase = 'Tamper-Test-Pass-2026!';
    const { tokenized, dl } = await exportTokenizedVault(
      page,
      RT_MULTI_FORMAT.aiPrompt,
      passphrase,
    );

    const tamperedJson = corruptVaultJson(dl.text, 'bitflip-ciphertext');
    expect(tamperedJson).not.toBe(dl.text);
    const tamperedBuf = Buffer.from(tamperedJson, 'utf8');

    // Web fresh isolated context with CORRECT passphrase + tampered vault
    const origin = new URL(page.url()).origin;
    const freshContext = await browser.newContext({
      baseURL: origin,
      acceptDownloads: true,
    });
    const freshGuard = await createZeroEgressGuard(freshContext);
    const freshPageErrors: Error[] = [];

    try {
      const freshPage = await freshContext.newPage();
      freshPage.on('pageerror', (err) => freshPageErrors.push(err));

      await gotoRoute(freshPage, '/redactrail/');
      await activateDemoLicense(freshPage);

      const beforeTamperAlerts = await snapshotAlertTexts(freshPage);
      await freshPage.getByTestId(TEST_IDS.rtVaultPassphrase).fill(passphrase);
      const importInput = freshPage.getByTestId(TEST_IDS.rtVaultImportInput);
      await expect(importInput).toBeAttached();
      await importInput.setInputFiles({
        name: 'bundle.vault.json',
        mimeType: 'application/json',
        buffer: tamperedBuf,
      });

      await expect
        .poll(
          async () =>
            hasNewMatchingAlert(
              beforeTamperAlerts,
              await snapshotAlertTexts(freshPage),
              VAULT_DECRYPT_ERROR_REGEX,
            ),
          { timeout: 15_000 },
        )
        .toBe(true);

      await freshPage.getByTestId(TEST_IDS.rtRehydrateInput).fill(tokenized);
      const rehydrateBtn = freshPage.getByTestId(TEST_IDS.rtRehydrateBtn);
      if (await rehydrateBtn.isEnabled()) {
        await rehydrateBtn.click();
      }

      const rehydrated = await readFieldText(
        freshPage.getByTestId(TEST_IDS.rtRehydrateOutput),
      );
      for (const secret of VAULT_RAW_SECRETS) {
        expect(rehydrated).not.toContain(secret);
      }
      expect(freshPageErrors).toHaveLength(0);
      freshGuard.assertNoViolations('RT-12 T2-2');
    } finally {
      await freshGuard.dispose();
      await freshContext.close();
    }

    // CLI tampered vault -> exit 2 & zero raw secrets
    await withTempDir(async (ws) => {
      const replyPath = await ws.writeFile('reply.txt', tokenized);
      const tamperedPath = await ws.writeFile(
        'tampered.vault.json',
        tamperedBuf,
      );

      const res = await runRedactrail([
        'rehydrate',
        '--input',
        replyPath,
        '--vault',
        tamperedPath,
        '--passphrase',
        passphrase,
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(2);
      expect(res.stderr.trim().length).toBeGreaterThan(0);
      for (const secret of VAULT_RAW_SECRETS) {
        expect(res.stdout).not.toContain(secret);
      }
    }, 'rt12-t2-2-');
  });

  test('[RT-12] T2-3 Empty passphrase prevented from unencrypted export AND Pro gate blocks vault export before activation', async ({
    page,
  }) => {
    // 1. Pro gate BEFORE license activation
    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('tokenize');
    await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.aiPrompt);

    await expect
      .poll(async () =>
        /\[[A-Z0-9_]+_\d+\]/.test(
          await readFieldText(page.getByTestId(TEST_IDS.rtOutput)),
        ),
      )
      .toBe(true);

    const passphraseInput = page.getByTestId(TEST_IDS.rtVaultPassphrase);
    if (await passphraseInput.isEditable().catch(() => false)) {
      await passphraseInput.fill('Gate-Test-Pass!');
    }

    const exportBtn = page.getByTestId(TEST_IDS.rtVaultExportBtn);
    await assertProActionGated(page, exportBtn);

    // 2. Empty passphrase AFTER Pro activation MUST NOT export unencrypted vault
    await activateDemoLicense(page);
    const beforeEmptyPassAlerts = await snapshotAlertTexts(page);
    await passphraseInput.fill('');

    if (await exportBtn.isDisabled()) {
      await expect(exportBtn).toBeDisabled();
      await passphraseInput.fill('Valid-Unlock-Pass-2026!');
      await expect(exportBtn).toBeEnabled();
    } else {
      let downloadFired = false;
      const onDownload = (): void => {
        downloadFired = true;
      };
      page.on('download', onDownload);
      try {
        await exportBtn.click();
        await expect
          .poll(async () =>
            hasNewMatchingAlert(
              beforeEmptyPassAlerts,
              await snapshotAlertTexts(page),
              EMPTY_PASSPHRASE_ERROR_REGEX,
            ),
          )
          .toBe(true);

        const lateDownload = await page
          .waitForEvent('download', { timeout: 350 })
          .catch(() => null);
        expect(lateDownload).toBeNull();
        expect(downloadFired).toBe(false);
      } finally {
        page.off('download', onDownload);
      }
    }
  });

  test('[RT-12] T2-4 Malformed/non-JSON file uploaded to rt-vault-import-input displays error without unhandled pageerror', async ({
    page,
    pageErrors,
  }) => {
    const invalidJson = corruptVaultJson('{}', 'invalid-json');
    const emptyObjectJson = corruptVaultJson('{}', 'empty-object');

    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.rtVaultPassphrase).fill('Some-Pass-2026!');
    const importInput = page.getByTestId(TEST_IDS.rtVaultImportInput);
    await expect(importInput).toBeAttached();

    // Upload invalid JSON and assert fresh vault-error alert
    const beforeBadAlerts = await snapshotAlertTexts(page);
    await importInput.setInputFiles({
      name: 'vault-a.vault.json',
      mimeType: 'application/json',
      buffer: Buffer.from(invalidJson, 'utf8'),
    });
    await expect
      .poll(
        async () =>
          hasNewMatchingAlert(
            beforeBadAlerts,
            await snapshotAlertTexts(page),
            VAULT_MALFORMED_ERROR_REGEX,
          ),
        { timeout: 10_000 },
      )
      .toBe(true);

    // Clear storage, reload /redactrail/, and re-activate demo Pro license so Step 1's alert is
    // cleared and both React hydration and async WebCrypto Pro verification complete before Step 2.
    await page.evaluate(() => window.localStorage.clear());
    await gotoRoute(page, '/redactrail/', { waitUntil: 'load' });
    await activateDemoLicense(page);
    await page.getByTestId(TEST_IDS.rtVaultPassphrase).fill('Some-Pass-2026!');
    const reloadedImportInput = page.getByTestId(TEST_IDS.rtVaultImportInput);
    await expect(reloadedImportInput).toBeAttached();

    // Upload empty JSON object and assert fresh vault-error alert
    const beforeEmptyAlerts = await snapshotAlertTexts(page);
    await reloadedImportInput.setInputFiles({
      name: 'vault-b.vault.json',
      mimeType: 'application/json',
      buffer: Buffer.from(emptyObjectJson, 'utf8'),
    });
    await expect
      .poll(
        async () =>
          hasNewMatchingAlert(
            beforeEmptyAlerts,
            await snapshotAlertTexts(page),
            VAULT_MALFORMED_ERROR_REGEX,
          ),
        { timeout: 10_000 },
      )
      .toBe(true);
    expect(pageErrors).toHaveLength(0);

    // CLI rejects both malformed vaults with exit code 2
    await withTempDir(async (ws) => {
      const replyPath = await ws.writeFile('reply.txt', 'hello [EMAIL_01]\n');
      for (const [name, body] of [
        ['invalid.vault.json', invalidJson],
        ['empty.vault.json', emptyObjectJson],
      ] as const) {
        const vaultPath = await ws.writeFile(name, body);
        const res = await runRedactrail([
          'rehydrate',
          '--input',
          replyPath,
          '--vault',
          vaultPath,
          '--passphrase',
          'Some-Pass-2026!',
        ]);
        expect(res.timedOut).toBe(false);
        expect(res.exitCode).toBe(2);
        expect(res.stderr.trim().length).toBeGreaterThan(0);
      }
    }, 'rt12-t2-4-');
  });

  test('[RT-12] T2-5 Unicode passphrase ("pässwörd-🔐-2026") round-trips accurately across Web export and Web/CLI restore', async ({
    page,
    browser,
  }) => {
    const unicodePass = 'pässwörd-🔐-2026';
    const { tokenized, dl } = await exportTokenizedVault(
      page,
      RT_MULTI_FORMAT.aiPrompt,
      unicodePass,
    );

    const parsed = JSON.parse(dl.text) as unknown;
    expect(typeof parsed).toBe('object');
    expect(dl.text).not.toContain(unicodePass);
    for (const secret of VAULT_RAW_SECRETS) {
      expect(dl.text).not.toContain(secret);
    }

    // Fresh Web context restore
    const origin = new URL(page.url()).origin;
    const freshContext = await browser.newContext({
      baseURL: origin,
      acceptDownloads: true,
    });
    const freshGuard = await createZeroEgressGuard(freshContext);
    const freshPageErrors: Error[] = [];

    try {
      const freshPage = await freshContext.newPage();
      freshPage.on('pageerror', (err) => freshPageErrors.push(err));

      await gotoRoute(freshPage, '/redactrail/');
      await activateDemoLicense(freshPage);

      await freshPage.getByTestId(TEST_IDS.rtVaultPassphrase).fill(unicodePass);
      const importInput = freshPage.getByTestId(TEST_IDS.rtVaultImportInput);
      await expect(importInput).toBeAttached();
      await importInput.setInputFiles({
        name: 'unicode.vault.json',
        mimeType: 'application/json',
        buffer: dl.buffer,
      });

      const rehydrateOutput = freshPage.getByTestId(TEST_IDS.rtRehydrateOutput);
      await freshPage.getByTestId(TEST_IDS.rtRehydrateInput).fill(tokenized);
      await expect
        .poll(
          async () => {
            await freshPage.getByTestId(TEST_IDS.rtRehydrateBtn).click();
            const restored = await readFieldText(rehydrateOutput);
            return VAULT_RAW_SECRETS.every((s) => restored.includes(s));
          },
          { timeout: 15_000 },
        )
        .toBe(true);

      expect(freshPageErrors).toHaveLength(0);
      freshGuard.assertNoViolations('RT-12 T2-5');
    } finally {
      await freshGuard.dispose();
      await freshContext.close();
    }

    // CLI restore with Unicode passphrase
    await withTempDir(async (ws) => {
      const replyPath = await ws.writeFile('reply.txt', tokenized);
      const vaultPath = await ws.writeFile('unicode.vault.json', dl.buffer);

      const res = await runRedactrail([
        'rehydrate',
        '--input',
        replyPath,
        '--vault',
        vaultPath,
        '--passphrase',
        unicodePass,
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(0);
      for (const secret of VAULT_RAW_SECRETS) {
        expect(res.stdout).toContain(secret);
      }
    }, 'rt12-t2-5-');
  });
});

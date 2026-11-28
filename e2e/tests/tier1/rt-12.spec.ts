import type { Page } from '@playwright/test';
import {
  TEST_IDS,
  activateDemoLicense,
  createZeroEgressGuard,
  expect,
  gotoRoute,
  readFieldText,
  test,
  triggerDownload,
} from '../../helpers/zero-egress';
import type { DownloadedArtifact } from '../../helpers/zero-egress';
import { runRedactrail, withTempDir } from '../../helpers/cli';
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

function collectJsonLeaves(
  value: unknown,
  numbers: number[],
  strings: string[],
): void {
  if (typeof value === 'number') {
    numbers.push(value);
  } else if (typeof value === 'string') {
    strings.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) {
      collectJsonLeaves(item, numbers, strings);
    }
  } else if (value !== null && typeof value === 'object') {
    for (const val of Object.values(value as Record<string, unknown>)) {
      collectJsonLeaves(val, numbers, strings);
    }
  }
}

test.describe('RT-12 Tier 1 — AES-256-GCM Encrypted Reversible Vault Export & Restore (Pro)', () => {
  test('[RT-12] T1-1 Exports encrypted .vault.json via rt-vault-export-btn containing valid JSON and ZERO plaintext secrets', async ({
    page,
  }) => {
    const passphrase = 'Correct-Vault-Pass-2026!';
    const { tokenized, dl } = await exportTokenizedVault(
      page,
      RT_MULTI_FORMAT.aiPrompt,
      passphrase,
    );

    expect(dl.filename).toMatch(/\.vault\.json$|\.json$/i);
    expect(dl.sizeBytes).toBeGreaterThan(64);

    const parsed = JSON.parse(dl.text) as unknown;
    expect(parsed).not.toBeNull();
    expect(typeof parsed).toBe('object');
    expect(Array.isArray(parsed)).toBe(false);

    for (const secret of VAULT_RAW_SECRETS) {
      expect(dl.text).not.toContain(secret);
      expect(tokenized).not.toContain(secret);
    }
    expect(dl.text).not.toContain(passphrase);
  });

  test('[RT-12] T1-2 Imports .vault.json in a brand-new isolated browser context with matching passphrase and rehydrates accurately', async ({
    page,
    browser,
  }) => {
    const passphrase = 'Vault-Restore-Pass-2026!';
    const { tokenized, dl } = await exportTokenizedVault(
      page,
      RT_MULTI_FORMAT.aiPrompt,
      passphrase,
    );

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

      // Fill passphrase BEFORE uploading .vault.json (immediate decrypt-on-upload contract)
      await freshPage.getByTestId(TEST_IDS.rtVaultPassphrase).fill(passphrase);
      const importInput = freshPage.getByTestId(TEST_IDS.rtVaultImportInput);
      await expect(importInput).toBeAttached();
      await importInput.setInputFiles({
        name: 'restore.vault.json',
        mimeType: 'application/json',
        buffer: dl.buffer,
      });

      const rehydrateInput = freshPage.getByTestId(TEST_IDS.rtRehydrateInput);
      const rehydrateBtn = freshPage.getByTestId(TEST_IDS.rtRehydrateBtn);
      const rehydrateOutput = freshPage.getByTestId(TEST_IDS.rtRehydrateOutput);

      await rehydrateInput.fill(`LLM fix summary:\n${tokenized}`);
      await expect
        .poll(
          async () => {
            await rehydrateBtn.click();
            const restored = await readFieldText(rehydrateOutput);
            return VAULT_RAW_SECRETS.every((s) => restored.includes(s));
          },
          { timeout: 15_000 },
        )
        .toBe(true);

      const finalRestored = await readFieldText(rehydrateOutput);
      for (const secret of VAULT_RAW_SECRETS) {
        expect(finalRestored).toContain(secret);
      }

      expect(freshPageErrors).toHaveLength(0);
      freshGuard.assertNoViolations('RT-12 T1-2');
    } finally {
      await freshGuard.dispose();
      await freshContext.close();
    }
  });

  test('[RT-12] T1-3 Two consecutive exports of identical input & passphrase produce distinct ciphertexts (fresh random salt/IV)', async ({
    page,
  }) => {
    const passphrase = 'Same-Passphrase-2026!';
    const { dl: dl1 } = await exportTokenizedVault(
      page,
      RT_MULTI_FORMAT.aiPrompt,
      passphrase,
    );

    const dl2 = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtVaultExportBtn).click(),
      { timeoutMs: 20_000 },
    );

    const parsed1 = JSON.parse(dl1.text) as unknown;
    const parsed2 = JSON.parse(dl2.text) as unknown;
    expect(typeof parsed1).toBe('object');
    expect(typeof parsed2).toBe('object');

    for (const secret of VAULT_RAW_SECRETS) {
      expect(dl1.text).not.toContain(secret);
      expect(dl2.text).not.toContain(secret);
    }

    expect(dl1.text).not.toBe(dl2.text);
    expect(Buffer.compare(dl1.buffer, dl2.buffer)).not.toBe(0);

    // Schema-agnostically verify the ciphertext payload itself changed (not merely a timestamp field)
    const strings1: string[] = [];
    const strings2: string[] = [];
    collectJsonLeaves(parsed1, [], strings1);
    collectJsonLeaves(parsed2, [], strings2);
    const longest1 = strings1.reduce(
      (best, s) => (s.length > best.length ? s : best),
      '',
    );
    const longest2 = strings2.reduce(
      (best, s) => (s.length > best.length ? s : best),
      '',
    );
    expect(longest1.length).toBeGreaterThanOrEqual(24);
    expect(longest2.length).toBeGreaterThanOrEqual(24);
    expect(longest1).not.toBe(longest2);
  });

  test('[RT-12] T1-4 CLI redactrail rehydrate decrypts Web-exported .vault.json with --passphrase restoring exact originals', async ({
    page,
  }) => {
    const passphrase = 'Cross-Runtime-2026!';
    const { tokenized, dl } = await exportTokenizedVault(
      page,
      RT_MULTI_FORMAT.aiPrompt,
      passphrase,
    );

    await withTempDir(async (ws) => {
      const replyPath = await ws.writeFile(
        'reply.txt',
        `Patched reply:\n${tokenized}\n`,
      );
      const vaultPath = await ws.writeFile('exported.vault.json', dl.buffer);

      const res = await runRedactrail([
        'rehydrate',
        '--input',
        replyPath,
        '--vault',
        vaultPath,
        '--passphrase',
        passphrase,
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(0);
      expect(res.stdout).toContain('Patched reply:');
      for (const secret of VAULT_RAW_SECRETS) {
        expect(res.stdout).toContain(secret);
      }
    }, 'rt12-t1-4-');
  });

  test('[RT-12] T1-5 Exported .vault.json reflects PBKDF2 600,000 iterations / SHA-256 / AES-256-GCM cryptographic parameters', async ({
    page,
  }) => {
    const { dl } = await exportTokenizedVault(
      page,
      RT_MULTI_FORMAT.aiPrompt,
      'Param-Inspect-2026!',
    );

    const parsed = JSON.parse(dl.text) as unknown;
    const numbers: number[] = [];
    const strings: string[] = [];
    collectJsonLeaves(parsed, numbers, strings);

    expect(
      numbers.includes(600_000) || strings.some((s) => s.includes('600000')),
    ).toBe(true);
    expect(dl.text).toMatch(/PBKDF2/i);
    expect(dl.text).toMatch(/SHA-?256/i);
    expect(dl.text).toMatch(/AES/i);
    expect(dl.text).toMatch(/GCM/i);

    const encodedBlobs = strings.filter((s) => s.length >= 12);
    expect(encodedBlobs.length).toBeGreaterThanOrEqual(2);
  });
});

import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import type { Page } from '@playwright/test';
import {
  TEST_IDS,
  activateDemoLicense,
  assertProActionGated,
  expect,
  gotoRoute,
  readFieldText,
  test,
  triggerDownload,
} from '../../helpers/zero-egress';
import {
  parseCliFindingsJson,
  resolveDemoLicenseKey,
  runRedactrail,
  withTempDir,
} from '../../helpers/cli';
import {
  buildCorruptZip,
  buildPathTraversalZip,
  buildZip,
  parseZip,
} from '../../helpers/zip-fixtures';
import {
  MINIMAL_PNG_1X1,
  RT_MULTI_FORMAT,
  SYNTHETIC_SECRETS,
} from '../../helpers/data-fixtures';

const TRAVERSAL_ENTRY_REGEX = /(?:^|[/\\])\.\.(?:[/\\]|$)|^[/\\]|\\/;
const PRO_GATE_ALERT_REGEX =
  /\b(?:pro|license|upgrade|locked|unlock|activate|commercial)\b/i;
const CORRUPT_ZIP_ERROR_REGEX =
  /\b(?:corrupt(?:ed)?|invalid|truncat(?:ed)?|malformed|failed|failure|error|unable|cannot|can't|could not|couldn't|unreadable|unexpected|not a valid|not a zip|bad zip|bad archive|reject(?:ed)?|unsupported)\b/i;
const ZIP_SLIP_ERROR_REGEX =
  /\b(?:zip[- ]?slip|path traversal|travers(?:al|e)|unsafe|reject(?:ed)?|blocked|denied|disallowed|forbidden|illegal|invalid|error|failed|outside)\b/i;

function findEntryBySuffix(
  entries: Map<string, Buffer>,
  suffix: string,
): Buffer {
  for (const [name, buf] of entries.entries()) {
    if (name.toLowerCase().endsWith(suffix.toLowerCase())) {
      return buf;
    }
  }
  throw new Error(
    `Expected ZIP entry ending with "${suffix}", found: [${[...entries.keys()].join(', ')}]`,
  );
}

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

async function closeLicenseModalIfVisible(page: Page): Promise<void> {
  const modal = page.getByTestId(TEST_IDS.licenseModal);
  if (!(await modal.isVisible().catch(() => false))) {
    return;
  }
  await page.keyboard.press('Escape');
  if (await modal.isVisible().catch(() => false)) {
    const closeBtn = modal
      .locator(
        'button[aria-label*="close" i], button:has-text("Close"), button:has-text("×"), button:has-text("Done")',
      )
      .first();
    if (await closeBtn.isVisible().catch(() => false)) {
      await closeBtn.click();
    } else {
      await page.getByTestId(TEST_IDS.licenseStatusBtn).click();
    }
  }
  await expect(modal).toBeHidden({ timeout: 5_000 });
}

test.describe('RT-10 Tier 2 — Batch ZIP Pro Gate, Corruption, Zip-Slip & Binary Edge Cases', () => {
  test('[RT-10] T2-1 Pro Gate (Web & CLI): ZIP batch export gated without Pro license (Web no download / modal; CLI exits code 2)', async ({
    page,
  }) => {
    // Web unlicensed check
    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);
    const fileInput = page.getByTestId(TEST_IDS.rtFileInput);
    const exportBtn = page.getByTestId(TEST_IDS.rtExportZipBtn);
    const licenseModal = page.getByTestId(TEST_IDS.licenseModal);

    await rtInput.fill(RT_MULTI_FORMAT.env);
    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        return (
          out.includes('LOG_LEVEL=info') &&
          !out.includes(SYNTHETIC_SECRETS.awsAccessKeyId)
        );
      })
      .toBe(true);

    const batchZip = buildZip(
      {
        'batch-alpha.env': RT_MULTI_FORMAT.env,
        'batch-beta.json': RT_MULTI_FORMAT.json,
      },
      { compress: true },
    );

    await expect(fileInput).toBeAttached();
    if (await fileInput.isEnabled()) {
      const wasExportEnabled = await exportBtn.isEnabled();
      const beforeUploadAlerts = await snapshotAlertTexts(page);
      await fileInput.setInputFiles({
        name: 'unlicensed-batch.zip',
        mimeType: 'application/zip',
        buffer: batchZip,
      });

      const uploadOutcome: {
        kind:
          | 'modal'
          | 'export-newly-enabled'
          | 'findings'
          | 'pro-alert'
          | 'pending';
      } = { kind: 'pending' };

      await expect
        .poll(
          async () => {
            if (await licenseModal.isVisible().catch(() => false)) {
              uploadOutcome.kind = 'modal';
              return uploadOutcome.kind;
            }
            if (!wasExportEnabled && (await exportBtn.isEnabled())) {
              uploadOutcome.kind = 'export-newly-enabled';
              return uploadOutcome.kind;
            }
            const findings = await findingsList.innerText();
            if (
              findings.includes('batch-alpha.env') ||
              findings.includes('batch-beta.json')
            ) {
              uploadOutcome.kind = 'findings';
              return uploadOutcome.kind;
            }
            const currAlerts = await snapshotAlertTexts(page);
            if (
              hasNewMatchingAlert(
                beforeUploadAlerts,
                currAlerts,
                PRO_GATE_ALERT_REGEX,
              )
            ) {
              uploadOutcome.kind = 'pro-alert';
              return uploadOutcome.kind;
            }
            uploadOutcome.kind = 'pending';
            return uploadOutcome.kind;
          },
          { timeout: 10_000 },
        )
        .not.toBe('pending');

      if (uploadOutcome.kind === 'modal') {
        await closeLicenseModalIfVisible(page);
      } else if (uploadOutcome.kind === 'pro-alert') {
        // Upload itself triggered a shared inline Pro-lock alert; reload and re-seed
        // rt-input so assertProActionGated observes a fresh post-click transition.
        await gotoRoute(page, '/redactrail/', { waitUntil: 'load' });
        await rtInput.fill(RT_MULTI_FORMAT.env);
        await expect
          .poll(async () => {
            const out = await readFieldText(rtOutput);
            return (
              out.includes('LOG_LEVEL=info') &&
              !out.includes(SYNTHETIC_SECRETS.awsAccessKeyId)
            );
          })
          .toBe(true);
      }
    }

    await assertProActionGated(page, exportBtn);

    // Activating Pro must unlock rt-export-zip-btn into a genuine sanitized ZIP download
    await closeLicenseModalIfVisible(page);
    await activateDemoLicense(page);

    const findingsBeforeUnlock = await findingsList.innerText();
    if (
      !findingsBeforeUnlock.includes('batch-alpha.env') ||
      !findingsBeforeUnlock.includes('batch-beta.json')
    ) {
      await fileInput.setInputFiles({
        name: 'licensed-batch.zip',
        mimeType: 'application/zip',
        buffer: batchZip,
      });
      await expect
        .poll(
          async () => {
            const text = await findingsList.innerText();
            return (
              text.includes('batch-alpha.env') &&
              text.includes('batch-beta.json')
            );
          },
          { timeout: 15_000 },
        )
        .toBe(true);
    }

    await expect(exportBtn).toBeEnabled();
    const unlockedDl = await triggerDownload(page, () => exportBtn.click(), {
      timeoutMs: 20_000,
    });
    const unlockedEntries = parseZip(unlockedDl.buffer);
    expect(unlockedEntries.size).toBeGreaterThanOrEqual(2);
    const unlockedEnv = findEntryBySuffix(unlockedEntries, '.env').toString(
      'utf8',
    );
    const unlockedJson = findEntryBySuffix(unlockedEntries, '.json').toString(
      'utf8',
    );
    expect(unlockedEnv).not.toContain(SYNTHETIC_SECRETS.awsAccessKeyId);
    expect(unlockedJson).not.toContain(SYNTHETIC_SECRETS.stripeLive);
    expect(typeof JSON.parse(unlockedJson)).toBe('object');

    // CLI unlicensed check (stripLicenseEnv defaults to true)
    await withTempDir(async (ws) => {
      const inZipPath = await ws.writeFile(
        'in.zip',
        buildZip({ 'prod.env': RT_MULTI_FORMAT.env }),
      );
      const outZipPath = ws.resolve('out.zip');

      const res = await runRedactrail([
        'scan',
        inZipPath,
        '--batch',
        '--out',
        outZipPath,
        '--fail-on',
        'none',
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(2);
      expect(res.stderr.trim().length).toBeGreaterThan(0);
      expect(existsSync(outZipPath)).toBe(false);
    }, 'rt10-t2-1-');
  });

  test('[RT-10] T2-2 Corrupt/truncated .zip file handled gracefully without worker crash (CLI exits code 2)', async ({
    page,
    pageErrors,
  }) => {
    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    const fileInput = page.getByTestId(TEST_IDS.rtFileInput);
    await expect(fileInput).toBeAttached();

    // Upload truncated ZIP and verify genuine corrupt-ZIP error UI
    const beforeTruncatedAlerts = await snapshotAlertTexts(page);
    await fileInput.setInputFiles({
      name: 'bundle-a.zip',
      mimeType: 'application/zip',
      buffer: buildCorruptZip('truncated-data'),
    });
    await expect
      .poll(
        async () =>
          hasNewMatchingAlert(
            beforeTruncatedAlerts,
            await snapshotAlertTexts(page),
            CORRUPT_ZIP_ERROR_REGEX,
          ),
        { timeout: 10_000 },
      )
      .toBe(true);

    // Clear storage, reload /redactrail/, and re-activate demo Pro license so alert state is
    // reset and both React hydration and async WebCrypto Pro verification complete before Step 2.
    await page.evaluate(() => window.localStorage.clear());
    await gotoRoute(page, '/redactrail/', { waitUntil: 'load' });
    await activateDemoLicense(page);
    const reloadedFileInput = page.getByTestId(TEST_IDS.rtFileInput);
    await expect(reloadedFileInput).toBeAttached();

    // Upload invalid-magic ZIP and verify fresh corrupt-ZIP error UI
    const beforeMagicAlerts = await snapshotAlertTexts(page);
    await reloadedFileInput.setInputFiles({
      name: 'bundle-b.zip',
      mimeType: 'application/zip',
      buffer: buildCorruptZip('invalid-magic'),
    });
    await expect
      .poll(
        async () =>
          hasNewMatchingAlert(
            beforeMagicAlerts,
            await snapshotAlertTexts(page),
            CORRUPT_ZIP_ERROR_REGEX,
          ),
        { timeout: 10_000 },
      )
      .toBe(true);

    // Verify workbench & Web Worker remain alive and genuinely redact after corrupt ZIPs
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        return (
          out.includes('LOG_LEVEL=info') &&
          !out.includes(SYNTHETIC_SECRETS.awsAccessKeyId) &&
          !out.includes(SYNTHETIC_SECRETS.stripeLive)
        );
      })
      .toBe(true);
    expect(pageErrors).toHaveLength(0);

    // CLI corrupt ZIPs (truncated-data and bad-crc) both exit 2
    const demoKey = await resolveDemoLicenseKey({ page });
    await withTempDir(async (ws) => {
      for (const kind of ['truncated-data', 'bad-crc'] as const) {
        const badPath = await ws.writeFile(`${kind}.zip`, buildCorruptZip(kind));
        const outPath = ws.resolve(`${kind}-out.zip`);

        const res = await runRedactrail([
          'scan',
          badPath,
          '--batch',
          '--out',
          outPath,
          '--license-key',
          demoKey,
        ]);
        expect(res.timedOut).toBe(false);
        expect(res.exitCode).toBe(2);
        expect(res.stderr.trim().length).toBeGreaterThan(0);
      }
    }, 'rt10-t2-2-');
  });

  test('[RT-10] T2-3 Zip-slip traversal entries (../../etc/passwd) inside uploaded ZIP are neutralized/rejected safely', async ({
    page,
    pageErrors,
  }) => {
    const demoKey = await resolveDemoLicenseKey({ page });
    const traversalZip = buildPathTraversalZip();

    // CLI real filesystem escape verification inside sandbox/in
    await withTempDir(async (ws) => {
      const inZip = await ws.writeFile('sandbox/in/traversal.zip', traversalZip);
      const outZip = ws.resolve('sandbox/out/clean.zip');

      const res = await runRedactrail(
        [
          'scan',
          inZip,
          '--batch',
          '--out',
          outZip,
          '--fail-on',
          'none',
          '--license-key',
          demoKey,
        ],
        { cwd: ws.resolve('sandbox/in') },
      );
      expect(res.timedOut).toBe(false);

      for (const escapedRel of [
        'evil.txt',
        'escape.env',
        'win-escape.txt',
        'sandbox/evil.txt',
        'sandbox/escape.env',
      ]) {
        expect(existsSync(ws.resolve(escapedRel))).toBe(false);
      }

      if (res.exitCode === 2) {
        expect(res.stderr.trim().length).toBeGreaterThan(0);
      } else {
        expect(res.exitCode).toBe(0);
        expect(existsSync(outZip)).toBe(true);
        const outEntries = parseZip(await ws.readBuffer('sandbox/out/clean.zip'));
        for (const [entryName, entryBuf] of outEntries.entries()) {
          expect(TRAVERSAL_ENTRY_REGEX.test(entryName)).toBe(false);
          expect(entryBuf.toString('utf8')).not.toContain(
            SYNTHETIC_SECRETS.awsAccessKeyId,
          );
        }
      }
    }, 'rt10-t2-3-');

    // Web Studio zip-slip handling
    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    const fileInput = page.getByTestId(TEST_IDS.rtFileInput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);
    await expect(fileInput).toBeAttached();

    const beforeTraversalAlerts = await snapshotAlertTexts(page);
    await fileInput.setInputFiles({
      name: 'archive-probe.zip',
      mimeType: 'application/zip',
      buffer: traversalZip,
    });

    // Deterministically wait for EITHER genuine batch findings OR a new zip-slip rejection alert
    const outcome: { kind: 'findings' | 'rejected' | 'pending' } = {
      kind: 'pending',
    };
    await expect
      .poll(
        async () => {
          const findings = (await findingsList.innerText()).trim();
          const toggleCount = await findingsList
            .locator('input[type="checkbox"], [role="switch"]')
            .count();
          if (findings.includes('app.env') || toggleCount >= 1) {
            outcome.kind = 'findings';
            return outcome.kind;
          }
          const currAlerts = await snapshotAlertTexts(page);
          if (
            hasNewMatchingAlert(
              beforeTraversalAlerts,
              currAlerts,
              ZIP_SLIP_ERROR_REGEX,
            )
          ) {
            outcome.kind = 'rejected';
            return outcome.kind;
          }
          return 'pending';
        },
        { timeout: 15_000 },
      )
      .not.toBe('pending');

    const exportBtn = page.getByTestId(TEST_IDS.rtExportZipBtn);
    if (outcome.kind === 'findings' && (await exportBtn.isEnabled())) {
      const maybeDownload = await Promise.all([
        page.waitForEvent('download', { timeout: 2_500 }).catch(() => null),
        exportBtn.click(),
      ]).then(([dl]) => dl);

      if (maybeDownload) {
        expect(await maybeDownload.failure()).toBeNull();
        let zipBuf: Buffer;
        const stream = await maybeDownload.createReadStream();
        if (stream) {
          const chunks: Buffer[] = [];
          for await (const chunk of stream) {
            chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
          }
          zipBuf = Buffer.concat(chunks);
        } else {
          const dlPath = await maybeDownload.path();
          expect(dlPath).toBeTruthy();
          zipBuf = await readFile(dlPath ?? '');
        }
        const zipEntries = parseZip(zipBuf);
        expect(zipEntries.size).toBeGreaterThanOrEqual(1);
        for (const [name, buf] of zipEntries.entries()) {
          expect(TRAVERSAL_ENTRY_REGEX.test(name)).toBe(false);
          expect(buf.toString('utf8')).not.toContain(
            SYNTHETIC_SECRETS.awsAccessKeyId,
          );
        }
      } else {
        const currAlerts = await snapshotAlertTexts(page);
        expect(
          hasNewMatchingAlert(
            beforeTraversalAlerts,
            currAlerts,
            ZIP_SLIP_ERROR_REGEX,
          ),
        ).toBe(true);
      }
    } else {
      const currAlerts = await snapshotAlertTexts(page);
      expect(
        hasNewMatchingAlert(
          beforeTraversalAlerts,
          currAlerts,
          ZIP_SLIP_ERROR_REGEX,
        ),
      ).toBe(true);
    }

    expect(pageErrors).toHaveLength(0);
  });

  test('[RT-10] T2-4 Empty ZIP (0 files) and all-clean ZIP complete gracefully with 0 findings (CLI exit 0)', async ({
    page,
    pageErrors,
  }) => {
    const emptyZip = buildZip({});
    const cleanZip = buildZip({ 'readme.txt': RT_MULTI_FORMAT.cleanBenign });

    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    const fileInput = page.getByTestId(TEST_IDS.rtFileInput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);
    await expect(fileInput).toBeAttached();

    await fileInput.setInputFiles({
      name: 'empty.zip',
      mimeType: 'application/zip',
      buffer: emptyZip,
    });
    await fileInput.setInputFiles({
      name: 'clean.zip',
      mimeType: 'application/zip',
      buffer: cleanZip,
    });

    await expect(
      findingsList.locator('input[type="checkbox"], [role="switch"]'),
    ).toHaveCount(0);

    // Confirm Web Worker remains healthy and clean text settles with 0 findings
    await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.cleanBenign);
    await expect
      .poll(async () => await readFieldText(page.getByTestId(TEST_IDS.rtOutput)))
      .toBe(RT_MULTI_FORMAT.cleanBenign);
    await expect(
      findingsList.locator('input[type="checkbox"], [role="switch"]'),
    ).toHaveCount(0);
    expect(pageErrors).toHaveLength(0);

    const demoKey = await resolveDemoLicenseKey({ page });
    await withTempDir(async (ws) => {
      const emptyPath = await ws.writeFile('empty.zip', emptyZip);
      const cleanPath = await ws.writeFile('clean.zip', cleanZip);
      const cleanOutPath = ws.resolve('clean-out.zip');

      const emptyRes = await runRedactrail([
        'scan',
        emptyPath,
        '--batch',
        '--format',
        'json',
        '--fail-on',
        'low',
        '--license-key',
        demoKey,
      ]);
      expect(emptyRes.timedOut).toBe(false);
      expect(emptyRes.exitCode).toBe(0);
      expect(parseCliFindingsJson(emptyRes.stdout)).toHaveLength(0);

      const cleanRes = await runRedactrail([
        'scan',
        cleanPath,
        '--batch',
        '--out',
        cleanOutPath,
        '--format',
        'json',
        '--fail-on',
        'low',
        '--license-key',
        demoKey,
      ]);
      expect(cleanRes.timedOut).toBe(false);
      expect(cleanRes.exitCode).toBe(0);
      expect(parseCliFindingsJson(cleanRes.stdout)).toHaveLength(0);

      const cleanOutMap = parseZip(await ws.readBuffer('clean-out.zip'));
      const readmeBuf = findEntryBySuffix(cleanOutMap, 'readme.txt');
      expect(readmeBuf.toString('utf8')).toBe(RT_MULTI_FORMAT.cleanBenign);
    }, 'rt10-t2-4-');
  });

  test('[RT-10] T2-5 ZIP mixing binary PNG bytes and text secrets scans text entries cleanly without crashing', async ({
    page,
    pageErrors,
  }) => {
    const mixedZip = buildZip(
      {
        'assets/pixel.png': MINIMAL_PNG_1X1,
        'config/prod.env': RT_MULTI_FORMAT.env,
      },
      { compress: false },
    );

    const forbidden = [
      SYNTHETIC_SECRETS.awsAccessKeyId,
      SYNTHETIC_SECRETS.stripeLive,
      SYNTHETIC_SECRETS.postgresUri,
    ];

    // Web Studio mixed ZIP scan + export
    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    const fileInput = page.getByTestId(TEST_IDS.rtFileInput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);
    await expect(fileInput).toBeAttached();
    await fileInput.setInputFiles({
      name: 'mixed.zip',
      mimeType: 'application/zip',
      buffer: mixedZip,
    });

    await expect
      .poll(
        async () => (await findingsList.innerText()).includes('prod.env'),
        { timeout: 15_000 },
      )
      .toBe(true);
    expect(pageErrors).toHaveLength(0);

    const webDl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtExportZipBtn).click(),
      { timeoutMs: 20_000 },
    );
    const webEntries = parseZip(webDl.buffer);
    const webEnvText = findEntryBySuffix(webEntries, '.env').toString('utf8');
    for (const secret of forbidden) {
      expect(webEnvText).not.toContain(secret);
    }

    // CLI mixed ZIP scan + export
    const demoKey = await resolveDemoLicenseKey({ page });
    await withTempDir(async (ws) => {
      const mixedPath = await ws.writeFile('mixed.zip', mixedZip);
      const outZipPath = ws.resolve('mixed-clean.zip');

      const res = await runRedactrail([
        'scan',
        mixedPath,
        '--batch',
        '--out',
        outZipPath,
        '--format',
        'json',
        '--fail-on',
        'none',
        '--license-key',
        demoKey,
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(0);
      expect(parseCliFindingsJson(res.stdout).length).toBeGreaterThanOrEqual(3);

      const cliEntries = parseZip(await ws.readBuffer('mixed-clean.zip'));
      const cliEnvText = findEntryBySuffix(cliEntries, '.env').toString('utf8');
      for (const secret of forbidden) {
        expect(cliEnvText).not.toContain(secret);
      }

      const pngEntry = [...cliEntries.entries()].find(([name]) =>
        name.toLowerCase().endsWith('.png'),
      );
      if (pngEntry) {
        expect(Buffer.compare(pngEntry[1], MINIMAL_PNG_1X1)).toBe(0);
      }
    }, 'rt10-t2-5-');
  });
});

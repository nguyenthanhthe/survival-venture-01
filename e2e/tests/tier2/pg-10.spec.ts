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
  runPipeguard,
  withTempDir,
} from '../../helpers/cli';
import {
  MINIMAL_PNG_1X1,
  PG_COMPOSE_VULNERABLE,
  PG_DOCKERFILE_VULNERABLE,
  PG_GHA_VULNERABLE_RCE_COST,
} from '../../helpers/data-fixtures';
import {
  buildCorruptZip,
  buildPathTraversalZip,
  buildZip,
  parseZip,
} from '../../helpers/zip-fixtures';

function parseScore(rawText: string): number {
  const trimmed = rawText.trim();
  if (/NaN|Infinity/i.test(trimmed)) {
    throw new Error(`Posture score contains NaN/Infinity: "${trimmed}"`);
  }
  const match = /(\d+(?:\.\d+)?)/.exec(trimmed);
  const numStr = match?.[1];
  if (!numStr) {
    throw new Error(`Unable to parse numeric posture score from "${trimmed}"`);
  }
  return Number.parseFloat(numStr);
}

async function dismissLicenseModalIfVisible(page: Page): Promise<void> {
  const modal = page.getByTestId(TEST_IDS.licenseModal);
  if (!(await modal.isVisible().catch(() => false))) {
    return;
  }
  await page.keyboard.press('Escape');
  if (!(await modal.isVisible().catch(() => false))) {
    return;
  }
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
  await expect(modal).toBeHidden({ timeout: 5_000 });
}

async function getVisibleAlertOrFeedbackText(page: Page): Promise<string> {
  return page.evaluate(() => {
    const chunks: string[] = [];
    for (const el of document.querySelectorAll(
      '[role="alert"], [aria-live], [data-testid="license-feedback"]',
    )) {
      const style = window.getComputedStyle(el);
      if (style.display === 'none' || style.visibility === 'hidden') continue;
      const text = (el.textContent ?? '').replace(/\s+/g, ' ').trim();
      if (text.length > 0) chunks.push(text);
    }
    return chunks.join(' | ');
  });
}

test.describe('PG-10 Tier 2 — Batch Pro Gate, Corrupt ZIP, Non-Config Files, Empty ZIP & Zip-Slip Defense', () => {
  test('[PG-10] T2-1 Pro Gate: Repo ZIP batch upload/dashboard gated cleanly before Pro license activation', async ({
    page,
  }) => {
    const repoZip = buildZip({
      '.github/workflows/ci.yml': PG_GHA_VULNERABLE_RCE_COST,
      Dockerfile: PG_DOCKERFILE_VULNERABLE,
    });

    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();

    const fileInput = page.getByTestId(TEST_IDS.pgFileInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);

    if (await fileInput.isDisabled()) {
      await expect(fileInput).toBeDisabled();
    } else {
      await fileInput.setInputFiles({
        name: 'gated-repo.zip',
        mimeType: 'application/zip',
        buffer: repoZip,
      });

      await expect
        .poll(
          async () => {
            const modalVisible = await page
              .getByTestId(TEST_IDS.licenseModal)
              .isVisible()
              .catch(() => false);
            const alertText = await getVisibleAlertOrFeedbackText(page);
            return modalVisible || /pro|license|upgrade|locked/i.test(alertText);
          },
          { timeout: 10_000, message: 'Expected unlicensed repo ZIP upload to surface Pro lock or license modal' },
        )
        .toBe(true);

      const gatedListText = await readFieldText(list);
      expect(gatedListText.includes('ci.yml') && gatedListText.includes('Dockerfile')).toBe(false);
    }

    await dismissLicenseModalIfVisible(page);
    await assertProActionGated(page, page.getByTestId(TEST_IDS.pgExportZipBtn));
    await dismissLicenseModalIfVisible(page);

    // Unlock Pro via demo license -> exact same ZIP MUST now audit both files cleanly
    await activateDemoLicense(page);
    await fileInput.setInputFiles({
      name: 'gated-repo.zip',
      mimeType: 'application/zip',
      buffer: repoZip,
    });

    await expect
      .poll(
        async () => {
          const text = await readFieldText(list);
          return text.includes('ci.yml') && text.includes('Dockerfile');
        },
        { timeout: 15_000, message: 'Expected unlocked Pro repo ZIP upload to audit ci.yml and Dockerfile' },
      )
      .toBe(true);
  });

  test('[PG-10] T2-2 Corrupt ZIP archive uploaded to pg-file-input shows graceful error without worker crash', async ({
    page,
    pageErrors,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    await activateDemoLicense(page);

    const fileInput = page.getByTestId(TEST_IDS.pgFileInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);

    // 1. invalid-magic -> must surface graceful error alert
    await fileInput.setInputFiles({
      name: 'bad-magic.zip',
      mimeType: 'application/zip',
      buffer: buildCorruptZip('invalid-magic'),
    });
    await expect
      .poll(
        async () => {
          const alertText = await getVisibleAlertOrFeedbackText(page);
          return /corrupt|invalid|error|fail|zip/i.test(alertText);
        },
        { timeout: 10_000, message: 'Expected graceful error alert for invalid-magic ZIP upload' },
      )
      .toBe(true);
    expect(pageErrors).toEqual([]);

    // 2. Reload cleanly (Pro license persists in localStorage) and verify truncated-data
    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    await page.getByTestId(TEST_IDS.pgFileInput).setInputFiles({
      name: 'truncated.zip',
      mimeType: 'application/zip',
      buffer: buildCorruptZip('truncated-data'),
    });
    await expect
      .poll(
        async () => {
          const alertText = await getVisibleAlertOrFeedbackText(page);
          return /corrupt|invalid|error|fail|zip|truncat/i.test(alertText);
        },
        { timeout: 10_000, message: 'Expected graceful error alert for truncated-data ZIP upload' },
      )
      .toBe(true);
    expect(pageErrors).toEqual([]);

    // 3. Reload cleanly, seed active findings, and verify bad-crc settles cleanly without crash or racing
    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    await page.getByTestId(TEST_IDS.pgInput).fill(PG_DOCKERFILE_VULNERABLE);
    await expect(list).toContainText(/sudo|777/i);

    await page.getByTestId(TEST_IDS.pgFileInput).setInputFiles({
      name: 'bad-crc.zip',
      mimeType: 'application/zip',
      buffer: buildCorruptZip('bad-crc'),
    });
    await expect
      .poll(
        async () => {
          const alertText = await getVisibleAlertOrFeedbackText(page);
          const listText = await readFieldText(list);
          return (
            /corrupt|crc|invalid|error|fail|zip/i.test(alertText) ||
            !/sudo|777/i.test(listText)
          );
        },
        { timeout: 10_000, message: 'Expected graceful error or clean empty handling for bad-crc ZIP' },
      )
      .toBe(true);
    expect(pageErrors).toEqual([]);

    // 4. Reload cleanly and confirm valid recovery ZIP still audits cleanly
    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    const recoveryZip = buildZip({
      '.github/workflows/ci.yml': PG_GHA_VULNERABLE_RCE_COST,
      Dockerfile: PG_DOCKERFILE_VULNERABLE,
    });
    await page.getByTestId(TEST_IDS.pgFileInput).setInputFiles({
      name: 'recovery.zip',
      mimeType: 'application/zip',
      buffer: recoveryZip,
    });

    await expect
      .poll(
        async () => {
          const text = await readFieldText(list);
          return text.includes('ci.yml') && text.includes('Dockerfile');
        },
        { timeout: 15_000 },
      )
      .toBe(true);
    expect(pageErrors).toEqual([]);
  });

  test('[PG-10] T2-3 Repo ZIP with non-config files (README.md, app.ts, binary .png) ignores unsupported files cleanly', async ({
    page,
    pageErrors,
  }) => {
    const readmeText = '# Acme Service\n\nPlain markdown documentation.\n';
    const tsSource = 'export function add(a: number, b: number): number { return a + b; }\n';

    const mixedZip = buildZip({
      'README.md': readmeText,
      'src/app.ts': tsSource,
      'assets/logo.png': MINIMAL_PNG_1X1,
      '.github/workflows/ci.yml': PG_GHA_VULNERABLE_RCE_COST,
      Dockerfile: PG_DOCKERFILE_VULNERABLE,
    });

    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    const demo = await activateDemoLicense(page);
    const licenseKey = demo.key ?? (await resolveDemoLicenseKey({ page }));

    await page.getByTestId(TEST_IDS.pgFileInput).setInputFiles({
      name: 'mixed-files.zip',
      mimeType: 'application/zip',
      buffer: mixedZip,
    });

    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect
      .poll(
        async () => {
          const text = await readFieldText(list);
          return text.includes('ci.yml') && text.includes('Dockerfile');
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const listText = await readFieldText(list);
    expect(listText).not.toMatch(/README\.md|app\.ts|logo\.png/i);
    const score = parseScore(await readFieldText(page.getByTestId(TEST_IDS.pgPostureScore)));
    expect(score).toBeGreaterThanOrEqual(0);
    expect(score).toBeLessThanOrEqual(100);
    expect(pageErrors).toEqual([]);

    // CLI directory parity with binary PNG and source files
    await withTempDir(async (ws) => {
      await ws.writeFile('README.md', readmeText);
      await ws.writeFile('src/app.ts', tsSource);
      await ws.writeFile('assets/logo.png', MINIMAL_PNG_1X1);
      await ws.writeFile('.github/workflows/ci.yml', PG_GHA_VULNERABLE_RCE_COST);
      await ws.writeFile('Dockerfile', PG_DOCKERFILE_VULNERABLE);

      const res = await runPipeguard([
        'audit',
        ws.dir,
        '--format',
        'json',
        '--fail-on',
        'none',
        '--license-key',
        licenseKey,
      ]);
      expect(res.exitCode, `CLI mixed dir stderr: ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      expect(findings.some((f) => f.file.includes('ci.yml'))).toBe(true);
      expect(findings.some((f) => f.file.includes('Dockerfile'))).toBe(true);
      expect(findings.every((f) => !/README\.md|app\.ts|logo\.png/i.test(f.file))).toBe(true);
    });
  });

  test('[PG-10] T2-4 Empty ZIP archive (0 files) displays graceful empty state with no NaN posture score', async ({
    page,
    pageErrors,
  }) => {
    const emptyZip = buildZip({});

    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    await activateDemoLicense(page);

    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const fileInput = page.getByTestId(TEST_IDS.pgFileInput);
    const scoreLoc = page.getByTestId(TEST_IDS.pgPostureScore);
    const costLoc = page.getByTestId(TEST_IDS.pgMonthlyCost);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);

    // Seed vulnerable Dockerfile first so uploading empty-repo.zip proves a genuine worker state transition
    await pgInput.fill(PG_DOCKERFILE_VULNERABLE);
    await expect(list).toContainText(/sudo|777|latest/i);
    await expect
      .poll(async () => parseScore(await readFieldText(scoreLoc)), { timeout: 10_000 })
      .toBeLessThan(85);

    await fileInput.setInputFiles({
      name: 'empty-repo.zip',
      mimeType: 'application/zip',
      buffer: emptyZip,
    });

    await expect(list).not.toContainText(/sudo|777/i);
    await expect
      .poll(
        async () => {
          const alertText = await getVisibleAlertOrFeedbackText(page);
          const listText = await readFieldText(list);
          const scoreText = await readFieldText(scoreLoc);
          return (
            !/sudo|777/i.test(listText) &&
            (/empty|no\s+(?:supported\s+)?(?:config|files|findings)|0\s+files/i.test(
              `${alertText} ${listText}`,
            ) ||
              /^\s*(?:100|0|-|—|N\/A)\b/i.test(scoreText))
          );
        },
        { timeout: 10_000, message: 'Expected graceful empty state after uploading 0-entry ZIP' },
      )
      .toBe(true);

    expect(await readFieldText(scoreLoc)).not.toMatch(/NaN|Infinity|undefined/i);
    if (await costLoc.isVisible().catch(() => false)) {
      expect(await readFieldText(costLoc)).not.toMatch(/NaN|Infinity/i);
    }
    expect(pageErrors).toEqual([]);

    // Recovery proof: valid Dockerfile audits cleanly after empty ZIP
    await fileInput.setInputFiles({
      name: 'Dockerfile',
      mimeType: 'text/plain',
      buffer: Buffer.from(PG_DOCKERFILE_VULNERABLE, 'utf8'),
    });
    await expect(list).toContainText(/latest|sudo|777|user/i);
  });

  test('[PG-10] T2-5 Zip-slip traversal entries (../../../evil.yml) inside repo ZIP are neutralized/rejected safely', async ({
    page,
    pageErrors,
  }) => {
    const zipSlip1 = buildPathTraversalZip({
      '.github/workflows/safe.yml': PG_GHA_VULNERABLE_RCE_COST,
      Dockerfile: PG_DOCKERFILE_VULNERABLE,
    });
    const zipSlip2 = buildZip([
      { name: '../../../evil-workflow.yml', content: PG_GHA_VULNERABLE_RCE_COST },
      { name: '/etc/evil-compose.yml', content: PG_COMPOSE_VULNERABLE },
      { name: '..\\..\\win-Dockerfile', content: PG_DOCKERFILE_VULNERABLE },
      { name: 'safe-compose/docker-compose.yml', content: PG_COMPOSE_VULNERABLE },
    ]);

    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    await activateDemoLicense(page);

    const probes = [
      ['zip-slip-1.zip', zipSlip1, /safe\.yml|Dockerfile/i],
      ['zip-slip-2.zip', zipSlip2, /docker-compose\.yml/i],
    ] as const;

    const zipSlipState: {
      outcome: 'rejected' | 'sanitized' | 'pending';
      lastOutcome: 'rejected' | 'sanitized' | 'pending';
    } = {
      outcome: 'pending',
      lastOutcome: 'pending',
    };

    for (const [i, [label, buf, safeCue]] of probes.entries()) {
      if (i > 0) {
        // Reload cleanly between archives (Pro license persists in localStorage) to prevent stale-DOM races
        await gotoRoute(page, '/pipeguard/');
        await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
      }
      const fileInput = page.getByTestId(TEST_IDS.pgFileInput);
      const list = page.getByTestId(TEST_IDS.pgFindingsList);

      await fileInput.setInputFiles({
        name: label,
        mimeType: 'application/zip',
        buffer: buf,
      });

      zipSlipState.outcome = 'pending';
      await expect
        .poll(
          async () => {
            const alertText = await getVisibleAlertOrFeedbackText(page);
            const listText = await readFieldText(list);
            if (/traversal|unsafe|path|invalid|reject|blocked|skipped|error/i.test(alertText)) {
              zipSlipState.outcome = 'rejected';
              return zipSlipState.outcome;
            }
            if (safeCue.test(listText)) {
              zipSlipState.outcome = 'sanitized';
              return zipSlipState.outcome;
            }
            return 'pending';
          },
          { timeout: 10_000, message: `[${label}] expected either zip-slip rejection alert or safe-entry-only audit` },
        )
        .not.toBe('pending');

      expect(['rejected', 'sanitized']).toContain(zipSlipState.outcome);
      expect(pageErrors).toEqual([]);

      const listText = await readFieldText(list);
      expect(listText).not.toMatch(/\.\.[/\\]|\/etc\/passwd|\/etc\/evil-compose\.yml/i);
      zipSlipState.lastOutcome = zipSlipState.outcome;
    }

    // If sanitized ingestion succeeded and batch ZIP export is enabled, verify exported ZIP has 0 traversal members
    const exportZipBtn = page.getByTestId(TEST_IDS.pgExportZipBtn);
    if (
      zipSlipState.lastOutcome === 'sanitized' &&
      (await exportZipBtn.isVisible().catch(() => false)) &&
      (await exportZipBtn.isEnabled().catch(() => false))
    ) {
      const downloaded = await triggerDownload(page, () => exportZipBtn.click());
      const parsed = parseZip(downloaded.buffer);
      for (const entryName of parsed.keys()) {
        expect(entryName.startsWith('/')).toBe(false);
        expect(entryName.includes('\\')).toBe(false);
        expect(entryName.split('/').includes('..')).toBe(false);
      }
    }
  });
});

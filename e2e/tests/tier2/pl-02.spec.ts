import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import type { Page } from '@playwright/test';
import {
  TEST_IDS,
  activateLicenseKey,
  assertProActionGated,
  expect,
  gotoRoute,
  test,
} from '../../helpers/zero-egress';
import {
  CLI_BINS,
  REPO_ROOT,
  assertBinaryExists,
  resolveDemoLicenseKey,
  runPipeguard,
  runRedactrail,
  withTempDir,
} from '../../helpers/cli';
import {
  expiredLicenseKey,
  forgedEd25519Key,
  forgedP256Key,
  malformedLicenseKeys,
  tamperLicensePayload,
  tamperLicenseSignature,
  verifyTestLicenseLocally,
  wrongProductLicenseKey,
} from '../../helpers/crypto-fixtures';
import type { LicenseProduct } from '../../helpers/crypto-fixtures';
import {
  PG_GHA_SINGLE_LINUX,
  PG_GHA_VULNERABLE_RCE_COST,
  RT_MULTI_FORMAT,
  RT_POLICIES,
  RT_POLICY_TEST_INPUT,
} from '../../helpers/data-fixtures';

const LICENSE_KEY_REGEX =
  /(?<![A-Za-z0-9_-])ZS1E?\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?![A-Za-z0-9_-])/;
const REJECTION_FEEDBACK_REGEX =
  /invalid|error|reject|fail|malformed|format|signature|tamper|unknown|untrusted|expired|mismatch|product|unsupported|denied|not valid|enter|required/i;
const POSITIVE_ACTIVATION_REGEX = /\bactivated\b|\bunlocked\b|\bpro active\b/i;

const READABLE_DIST_EXTS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.html',
  '.css',
  '.json',
  '.map',
  '.txt',
  '.xml',
  '.svg',
]);
const FORBIDDEN_DIST_KEY_EXTS = new Set(['.pem', '.key', '.p12', '.pfx']);

function resolveStaticDistDir(): string {
  const override = process.env.E2E_STATIC_DIR?.trim();
  if (override) {
    return path.resolve(override);
  }
  return path.resolve(REPO_ROOT, 'apps', 'web', 'dist');
}

async function findStoredLicenseKeys(page: Page): Promise<string[]> {
  const rawValues = await page.evaluate(() => {
    const vals: string[] = [];
    for (let i = 0; i < window.localStorage.length; i += 1) {
      const k = window.localStorage.key(i);
      if (k !== null) {
        const v = window.localStorage.getItem(k);
        if (v !== null) vals.push(v);
      }
    }
    return vals;
  });
  const keys: string[] = [];
  for (const v of rawValues) {
    const m = v.match(LICENSE_KEY_REGEX);
    if (m) keys.push(m[0]);
  }
  return keys;
}

async function dismissLicenseModalIfVisible(page: Page): Promise<void> {
  const modal = page.getByTestId(TEST_IDS.licenseModal);
  if (!(await modal.isVisible())) {
    return;
  }
  await page.keyboard.press('Escape');
  if (await modal.isVisible()) {
    const closeBtn = modal
      .locator(
        'button[aria-label*="close" i], button:has-text("Close"), button:has-text("×"), button:has-text("Done")',
      )
      .first();
    if (await closeBtn.isVisible()) {
      await closeBtn.click();
    }
  }
  if (await modal.isVisible()) {
    await page.getByTestId(TEST_IDS.licenseStatusBtn).click();
  }
  await expect(modal).toBeHidden({ timeout: 5_000 });
}

function assertRejectionFeedback(feedbackText: string, caseLabel: string): void {
  expect(
    feedbackText.trim().length,
    `${caseLabel}: expected non-empty license rejection feedback`,
  ).toBeGreaterThan(0);
  expect(
    feedbackText,
    `${caseLabel}: expected rejection wording in "${feedbackText}"`,
  ).toMatch(REJECTION_FEEDBACK_REGEX);
  expect(
    feedbackText,
    `${caseLabel}: must not report successful activation in "${feedbackText}"`,
  ).not.toMatch(POSITIVE_ACTIVATION_REGEX);
}

async function collectAllFiles(dir: string): Promise<string[]> {
  const out: string[] = [];
  const entries = await readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...(await collectAllFiles(full)));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out.sort();
}

function extractEnclosingObjectSnippet(
  content: string,
  matchIndex: number,
  maxRadius = 2048,
): string {
  const minStart = Math.max(0, matchIndex - maxRadius);
  const maxEnd = Math.min(content.length, matchIndex + maxRadius);

  let depth = 0;
  let start = minStart;
  for (let i = matchIndex; i >= minStart; i -= 1) {
    const ch = content[i];
    if (ch === '}') {
      depth += 1;
    } else if (ch === '{') {
      if (depth === 0) {
        start = i;
        break;
      }
      depth -= 1;
    }
  }

  depth = 0;
  let end = maxEnd;
  for (let i = matchIndex; i < maxEnd; i += 1) {
    const ch = content[i];
    if (ch === '{') {
      depth += 1;
    } else if (ch === '}') {
      if (depth === 0) {
        end = i + 1;
        break;
      }
      depth -= 1;
    }
  }
  return content.slice(start, end);
}

test.describe('PL-02 Tier 2 — License Adversarial Rejection & Private Key Hygiene', () => {
  test('[PL-02] T2-1 Rejects malformed key formats (empty, junk, ZS2.*, missing dots) in Web license-feedback and CLI (exit 2)', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const allMalformed = malformedLicenseKeys();
    expect(allMalformed).toHaveLength(14);
    const byName = new Map(allMalformed.map((tc) => [tc.name, tc]));

    const getCase = (name: string): string => {
      const found = byName.get(name);
      if (!found) {
        throw new Error(`Missing malformed license test fixture "${name}"`);
      }
      return found.key;
    };

    // Web UI checks
    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
    await expect
      .poll(
        async () =>
          (await page.getByTestId(TEST_IDS.rtFindingsList).innerText()).trim()
            .length,
        { timeout: 15_000 },
      )
      .toBeGreaterThan(0);

    // Empty string handling (disabled button OR explicit rejection feedback)
    await page.getByTestId(TEST_IDS.licenseStatusBtn).click();
    await expect(page.getByTestId(TEST_IDS.licenseModal)).toBeVisible();
    await page.getByTestId(TEST_IDS.licenseKeyInput).fill('');
    const activateBtn = page.getByTestId(TEST_IDS.licenseActivateBtn);
    if (await activateBtn.isDisabled()) {
      await expect(activateBtn).toBeDisabled();
    } else {
      await activateBtn.click();
      await expect
        .poll(
          async () =>
            (await page.getByTestId(TEST_IDS.licenseFeedback).innerText()).trim()
              .length,
          { timeout: 5_000 },
        )
        .toBeGreaterThan(0);
      const emptyFb = (
        await page.getByTestId(TEST_IDS.licenseFeedback).innerText()
      ).trim();
      assertRejectionFeedback(emptyFb, 'web empty key');
    }
    await dismissLicenseModalIfVisible(page);
    expect(await findStoredLicenseKeys(page)).toEqual([]);

    const webMalformedCases: ReadonlyArray<{ label: string; key: string }> = [
      { label: 'junk string', key: 'not-a-valid-key' },
      { label: 'missingSegmentsOne', key: getCase('missingSegmentsOne') },
      { label: 'missingSegmentsTwo', key: getCase('missingSegmentsTwo') },
      { label: 'unknownPrefix ZS2.*', key: getCase('unknownPrefix') },
      { label: 'badBase64UrlPayload', key: getCase('badBase64UrlPayload') },
      { label: 'nonJsonPayload', key: getCase('nonJsonPayload') },
      { label: 'truncatedSig32Bytes', key: getCase('truncatedSig32Bytes') },
      { label: 'xssPayloadInKey', key: getCase('xssPayloadInKey') },
    ];

    for (const tc of webMalformedCases) {
      const { feedbackText } = await activateLicenseKey(page, tc.key);
      assertRejectionFeedback(feedbackText, `web ${tc.label}`);
    }

    const xssVal = await page.evaluate(
      () => (window as unknown as Record<string, unknown>).__xss,
    );
    expect(xssVal).toBeUndefined();

    await dismissLicenseModalIfVisible(page);
    expect(await findStoredLicenseKeys(page)).toEqual([]);
    await assertProActionGated(page, page.getByTestId(TEST_IDS.rtExportSarifBtn));

    // CLI checks
    await withTempDir(async (ws) => {
      const rtFile = await ws.writeFile('doc.env', RT_POLICY_TEST_INPUT);
      const rtPolicy = await ws.writeFile('.redactrail.yml', RT_POLICIES.validYaml);
      const pgFile = await ws.writeFile('ci.yml', `${PG_GHA_SINGLE_LINUX}\n`);

      const cliMalformedNames = [
        'empty',
        'missingSegmentsOne',
        'missingSegmentsTwo',
        'extraSegment',
        'unknownPrefix',
        'badBase64UrlPayload',
        'badBase64UrlSig',
        'nonJsonPayload',
        'truncatedSig32Bytes',
        'missingRequiredFields',
        'wrongVersion',
      ] as const;

      for (const name of cliMalformedNames) {
        const res = await runRedactrail([
          'scan',
          rtFile,
          '--policy',
          rtPolicy,
          '--fail-on',
          'none',
          '--license-key',
          getCase(name),
        ]);
        expect(res.timedOut, `CLI redactrail ${name} timed out`).toBe(false);
        expect(res.exitCode, `CLI redactrail ${name} must exit 2`).toBe(2);
        expect(
          res.stderr.trim().length,
          `CLI redactrail ${name} must write stderr error`,
        ).toBeGreaterThan(0);
      }

      const pgBadEnv = await runPipeguard(
        [
          'audit',
          pgFile,
          '--runs-per-month',
          '1000',
          '--avg-seconds',
          '65',
          '--max-monthly-cost',
          '50',
          '--fail-on',
          'none',
        ],
        { env: { ZEROEGRESS_LICENSE_KEY: getCase('unknownPrefix') } },
      );
      expect(pgBadEnv.timedOut).toBe(false);
      expect(pgBadEnv.exitCode).toBe(2);
      expect(pgBadEnv.stderr.trim().length).toBeGreaterThan(0);
    }, 'pl02-t2-1-');

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-02 T2-1');
  });

  test('[PL-02] T2-2 Rejects 1-byte tampered payload or 1-byte tampered signature on valid ZS1.* key in Web and CLI (exit 2)', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const validKey = await resolveDemoLicenseKey({ page });

    // Cleanly reset browser storage & reload after potential Tier 3 extraction
    await gotoRoute(page, '/redactrail/');
    await page.evaluate(() => window.localStorage.clear());
    await gotoRoute(page, '/redactrail/');

    const tamperedCases = [
      {
        label: 'tamperedSeats',
        key: tamperLicensePayload(validKey, (p) => ({
          ...p,
          seats: p.seats + 100,
        })),
      },
      {
        label: 'tamperedTier',
        key: tamperLicensePayload(validKey, (p) => ({
          ...p,
          tier: p.tier === 'pro' ? 'team' : 'pro',
        })),
      },
      {
        label: 'tamperedSigHead',
        key: tamperLicenseSignature(validKey, 0),
      },
      {
        label: 'tamperedSigTail',
        key: tamperLicenseSignature(validKey, 63),
      },
    ] as const;

    for (const tc of tamperedCases) {
      expect(tc.key).not.toBe(validKey);
    }

    // Web UI checks
    await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
    await expect
      .poll(
        async () =>
          (await page.getByTestId(TEST_IDS.rtFindingsList).innerText()).trim()
            .length,
        { timeout: 15_000 },
      )
      .toBeGreaterThan(0);

    for (const tc of tamperedCases) {
      const { feedbackText } = await activateLicenseKey(page, tc.key);
      assertRejectionFeedback(feedbackText, `web ${tc.label}`);
    }

    await dismissLicenseModalIfVisible(page);
    expect(await findStoredLicenseKeys(page)).toEqual([]);
    await assertProActionGated(page, page.getByTestId(TEST_IDS.rtExportSarifBtn));

    // CLI checks
    await withTempDir(async (ws) => {
      const rtFile = await ws.writeFile('doc.env', RT_POLICY_TEST_INPUT);
      const rtPolicy = await ws.writeFile('.redactrail.yml', RT_POLICIES.validYaml);
      const pgFile = await ws.writeFile('ci.yml', `${PG_GHA_SINGLE_LINUX}\n`);

      for (const tc of tamperedCases) {
        const res = await runRedactrail([
          'scan',
          rtFile,
          '--policy',
          rtPolicy,
          '--fail-on',
          'none',
          '--license-key',
          tc.key,
        ]);
        expect(res.timedOut).toBe(false);
        expect(res.exitCode, `CLI redactrail ${tc.label} must exit 2`).toBe(2);
        expect(res.stderr.trim().length).toBeGreaterThan(0);
      }

      const pgTamperedFlag = await runPipeguard([
        'audit',
        pgFile,
        '--runs-per-month',
        '1000',
        '--avg-seconds',
        '65',
        '--max-monthly-cost',
        '50',
        '--fail-on',
        'none',
        '--license-key',
        tamperedCases[0].key,
      ]);
      expect(pgTamperedFlag.timedOut).toBe(false);
      expect(pgTamperedFlag.exitCode).toBe(2);
      expect(pgTamperedFlag.stderr.trim().length).toBeGreaterThan(0);

      const pgTamperedEnv = await runPipeguard(
        [
          'audit',
          pgFile,
          '--runs-per-month',
          '1000',
          '--avg-seconds',
          '65',
          '--max-monthly-cost',
          '50',
          '--fail-on',
          'none',
        ],
        { env: { ZEROEGRESS_LICENSE_KEY: tamperedCases[2].key } },
      );
      expect(pgTamperedEnv.timedOut).toBe(false);
      expect(pgTamperedEnv.exitCode).toBe(2);
      expect(pgTamperedEnv.stderr.trim().length).toBeGreaterThan(0);
    }, 'pl02-t2-2-');

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-02 T2-2');
  });

  test('[PL-02] T2-3 Rejects synthetically signed P-256 (ZS1.*) & Ed25519 (ZS1E.*) keys from untrusted keypair / unknown kid', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const p256Unknown = await forgedP256Key({ kid: 'rogue-p256-kid-99' });
    const p256SpoofDev = await forgedP256Key({ kid: 'dev-test-p256-v1' });
    const p256SpoofProd = await forgedP256Key({ kid: 'prod-k1' });
    const edUnknown = await forgedEd25519Key({ kid: 'rogue-ed25519-kid-99' });
    const edSpoofDev = await forgedEd25519Key({ kid: 'dev-test-ed25519-v1' });

    const forgedCases = [
      { label: 'p256Unknown', forged: p256Unknown },
      { label: 'p256SpoofDev', forged: p256SpoofDev },
      { label: 'p256SpoofProd', forged: p256SpoofProd },
      { label: 'edUnknown', forged: edUnknown },
      { label: 'edSpoofDev', forged: edSpoofDev },
    ] as const;

    // Self-verify each forged key against its own attacker publicJwk so rejection is genuine
    for (const tc of forgedCases) {
      const check = await verifyTestLicenseLocally(
        tc.forged.key,
        tc.forged.publicJwk,
      );
      expect(
        check.valid,
        `Forged key ${tc.label} must be cryptographically self-consistent`,
      ).toBe(true);
    }

    // Web UI checks
    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
    await expect
      .poll(
        async () =>
          (await page.getByTestId(TEST_IDS.rtFindingsList).innerText()).trim()
            .length,
        { timeout: 15_000 },
      )
      .toBeGreaterThan(0);

    for (const tc of forgedCases) {
      const { feedbackText } = await activateLicenseKey(page, tc.forged.key);
      assertRejectionFeedback(feedbackText, `web ${tc.label}`);
    }

    await dismissLicenseModalIfVisible(page);
    expect(await findStoredLicenseKeys(page)).toEqual([]);
    await assertProActionGated(page, page.getByTestId(TEST_IDS.rtExportSarifBtn));

    // CLI checks
    await withTempDir(async (ws) => {
      const rtFile = await ws.writeFile('doc.env', RT_POLICY_TEST_INPUT);
      const rtPolicy = await ws.writeFile('.redactrail.yml', RT_POLICIES.validYaml);
      const pgFile = await ws.writeFile('ci.yml', `${PG_GHA_SINGLE_LINUX}\n`);

      for (const tc of forgedCases) {
        const res = await runRedactrail([
          'scan',
          rtFile,
          '--policy',
          rtPolicy,
          '--fail-on',
          'none',
          '--license-key',
          tc.forged.key,
        ]);
        expect(res.timedOut).toBe(false);
        expect(res.exitCode, `CLI redactrail ${tc.label} must exit 2`).toBe(2);
        expect(res.stderr.trim().length).toBeGreaterThan(0);
      }

      for (const tc of [forgedCases[1], forgedCases[4]]) {
        const res = await runPipeguard([
          'audit',
          pgFile,
          '--runs-per-month',
          '1000',
          '--avg-seconds',
          '65',
          '--max-monthly-cost',
          '50',
          '--fail-on',
          'none',
          '--license-key',
          tc.forged.key,
        ]);
        expect(res.timedOut).toBe(false);
        expect(res.exitCode, `CLI pipeguard ${tc.label} must exit 2`).toBe(2);
        expect(res.stderr.trim().length).toBeGreaterThan(0);
      }
    }, 'pl02-t2-3-');

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-02 T2-3');
  });

  test('[PL-02] T2-4 Rejects expired key (exp in past) and product-mismatched key (redactrail-only key on PipeGuard) deterministically', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const validDemoKey = await resolveDemoLicenseKey({ page });

    // Cleanly reset browser storage & reload after potential Tier 3 extraction
    await gotoRoute(page, '/redactrail/');
    await page.evaluate(() => window.localStorage.clear());
    await gotoRoute(page, '/redactrail/');

    const expiredP256 = await expiredLicenseKey('ES256', {
      kid: 'dev-test-p256-v1',
    });
    const expiredEd = await expiredLicenseKey('EdDSA', {
      kid: 'dev-test-ed25519-v1',
    });
    const expiredFromDemo = tamperLicensePayload(validDemoKey, (p) => ({
      ...p,
      exp: Math.floor(Date.now() / 1000) - 86_400,
    }));
    const pipeguardOnlyOnRt = await wrongProductLicenseKey('ES256', 'pipeguard', {
      kid: 'dev-test-p256-v1',
    });
    const redactrailOnlyOnPg = await wrongProductLicenseKey('EdDSA', 'redactrail', {
      kid: 'dev-test-ed25519-v1',
    });
    const unknownProdKey = (
      await forgedP256Key({
        kid: 'dev-test-p256-v1',
        prod: 'unknown-product' as unknown as LicenseProduct,
      })
    ).key;

    // Web UI — RedacTrail
    await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
    await expect
      .poll(
        async () =>
          (await page.getByTestId(TEST_IDS.rtFindingsList).innerText()).trim()
            .length,
        { timeout: 15_000 },
      )
      .toBeGreaterThan(0);

    const rtRejected = [
      { label: 'expiredP256', key: expiredP256 },
      { label: 'expiredEd', key: expiredEd },
      { label: 'expiredFromDemo', key: expiredFromDemo },
      { label: 'pipeguardOnlyOnRt', key: pipeguardOnlyOnRt },
      { label: 'unknownProdKey', key: unknownProdKey },
    ] as const;

    for (const tc of rtRejected) {
      const { feedbackText } = await activateLicenseKey(page, tc.key);
      assertRejectionFeedback(feedbackText, `web redactrail ${tc.label}`);
    }

    await dismissLicenseModalIfVisible(page);
    expect(await findStoredLicenseKeys(page)).toEqual([]);
    await assertProActionGated(page, page.getByTestId(TEST_IDS.rtExportSarifBtn));

    // Web UI — PipeGuard
    await gotoRoute(page, '/pipeguard/');
    await page
      .getByTestId(TEST_IDS.pgInput)
      .fill(PG_GHA_VULNERABLE_RCE_COST);
    await expect
      .poll(
        async () =>
          (await page.getByTestId(TEST_IDS.pgFindingsList).innerText()).trim()
            .length,
        { timeout: 15_000 },
      )
      .toBeGreaterThan(0);

    for (const tc of [
      { label: 'redactrailOnlyOnPg', key: redactrailOnlyOnPg },
      { label: 'expiredP256', key: expiredP256 },
    ] as const) {
      const { feedbackText } = await activateLicenseKey(page, tc.key);
      assertRejectionFeedback(feedbackText, `web pipeguard ${tc.label}`);
    }

    await dismissLicenseModalIfVisible(page);
    expect(await findStoredLicenseKeys(page)).toEqual([]);
    await assertProActionGated(page, page.getByTestId(TEST_IDS.pgExportPatchBtn));

    // CLI checks
    await withTempDir(async (ws) => {
      const rtFile = await ws.writeFile('doc.env', RT_POLICY_TEST_INPUT);
      const rtPolicy = await ws.writeFile('.redactrail.yml', RT_POLICIES.validYaml);
      const pgFile = await ws.writeFile('ci.yml', `${PG_GHA_SINGLE_LINUX}\n`);

      for (const tc of rtRejected) {
        const res = await runRedactrail([
          'scan',
          rtFile,
          '--policy',
          rtPolicy,
          '--fail-on',
          'none',
          '--license-key',
          tc.key,
        ]);
        expect(res.timedOut).toBe(false);
        expect(res.exitCode, `CLI redactrail ${tc.label} must exit 2`).toBe(2);
        expect(res.stderr.trim().length).toBeGreaterThan(0);
      }

      const pgRejected = [
        { label: 'expiredP256', key: expiredP256 },
        { label: 'expiredEd', key: expiredEd },
        { label: 'expiredFromDemo', key: expiredFromDemo },
        { label: 'redactrailOnlyOnPg', key: redactrailOnlyOnPg },
        { label: 'unknownProdKey', key: unknownProdKey },
      ] as const;

      for (const tc of pgRejected) {
        const res = await runPipeguard([
          'audit',
          pgFile,
          '--runs-per-month',
          '1000',
          '--avg-seconds',
          '65',
          '--max-monthly-cost',
          '50',
          '--fail-on',
          'none',
          '--license-key',
          tc.key,
        ]);
        expect(res.timedOut).toBe(false);
        expect(res.exitCode, `CLI pipeguard ${tc.label} must exit 2`).toBe(2);
        expect(res.stderr.trim().length).toBeGreaterThan(0);
      }
    }, 'pl02-t2-4-');

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-02 T2-4');
  });

  test('[PL-02] T2-5 Security Hygiene: Built web bundle and repository contain ZERO production private signing keys', async () => {
    const distDir = resolveStaticDistDir();
    expect(existsSync(distDir), `Missing built static dist at "${distDir}"`).toBe(
      true,
    );

    const allDistFiles = await collectAllFiles(distDir);
    const readableDistFiles = allDistFiles.filter((f) => {
      const base = path.basename(f);
      const ext = path.extname(f).toLowerCase();
      return base === '_headers' || READABLE_DIST_EXTS.has(ext);
    });
    expect(readableDistFiles.length).toBeGreaterThanOrEqual(3);

    const cliBinList = [CLI_BINS.cli, CLI_BINS.redactrail, CLI_BINS.pipeguard];
    for (const binPath of cliBinList) {
      assertBinaryExists(binPath);
    }

    const findings: string[] = [];

    for (const f of allDistFiles) {
      const ext = path.extname(f).toLowerCase();
      if (FORBIDDEN_DIST_KEY_EXTS.has(ext)) {
        findings.push(
          `Forbidden key artifact in dist: ${path.relative(distDir, f)}`,
        );
      }
    }

    const filesToScan = [...readableDistFiles, ...cliBinList];
    const ktyRe =
      /(?:^|[{,\s]|\\[nrt])(?:(\\*["'])kty\1|kty)\s*:\s*(\\*["'])(?:EC|OKP|RSA)\2/g;
    const ktyTestRe =
      /(?:^|[{,\s]|\\[nrt])(?:(\\*["'])kty\1|kty)\s*:\s*(\\*["'])(?:EC|OKP|RSA)\2/;
    const crvTestRe =
      /(?:^|[{,\s]|\\[nrt])(?:(\\*["'])crv\1|crv)\s*:\s*(\\*["'])(?:P-256|P-384|P-521|Ed25519|Ed448)\2/;
    const prodKidPropRe =
      /(?:^|[{,\s]|\\[nrt])(?:(\\*["'])kid\1|kid)\s*:\s*(\\*["'])[^"'\\]*prod-k1[^"'\\]*\2/i;
    const jwkPrivateDRe =
      /(?:^|[{,\s]|\\[nrt])(?:(\\*["'])d\1|d)\s*:\s*(\\*["'])[A-Za-z0-9_-]{24,}\2/;
    const jwkPrivateDGlobalRe =
      /(?:^|[{,\s]|\\[nrt])(?:(\\*["'])d\1|d)\s*:\s*(\\*["'])[A-Za-z0-9_-]{24,}\2/g;
    const propBoundaryOffset = (matchText: string): number =>
      /^\\[nrt]/.test(matchText) ? 2 : /^[{,\s]/.test(matchText) ? 1 : 0;
    const prodKidRe = /prod-k1/gi;
    const pemPrivateKeyWithBodyRe =
      /-----BEGIN (?:[A-Z0-9 ]*?)PRIVATE KEY-----(?:[\r\n\s]|\\r|\\n)+[A-Za-z0-9+/=]{40,}/;
    const pkcs8P256Header = 'MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEH';
    const pkcs8Ed25519Header = 'MC4CAQAwBQYDK2VwBCIE';

    for (const filePath of filesToScan) {
      const rel = path.relative(REPO_ROOT, filePath);
      const content = await readFile(filePath, 'utf8');

      // 1. Private JWK scalar "d" strictly inside kty: EC|OKP|RSA object (avoids SVG <path d="...">)
      ktyRe.lastIndex = 0;
      let km: RegExpExecArray | null;
      while ((km = ktyRe.exec(content)) !== null) {
        const ktyStart = km.index + propBoundaryOffset(km[0]);
        const snippet = extractEnclosingObjectSnippet(content, ktyStart);
        if (jwkPrivateDRe.test(snippet)) {
          findings.push(`${rel}: private JWK scalar "d" found inside kty object`);
        }
      }

      // 2. prod-k1 proximity guard (±1000 chars)
      prodKidRe.lastIndex = 0;
      let pm: RegExpExecArray | null;
      while ((pm = prodKidRe.exec(content)) !== null) {
        const start = Math.max(0, pm.index - 1000);
        const end = Math.min(content.length, pm.index + 1000);
        const windowText = content.slice(start, end);

        let hasLeakedPrivateJwk = false;
        jwkPrivateDGlobalRe.lastIndex = 0;
        let dm: RegExpExecArray | null;
        while ((dm = jwkPrivateDGlobalRe.exec(windowText)) !== null) {
          const dStartInContent =
            start + dm.index + propBoundaryOffset(dm[0]);
          const dObjSnippet = extractEnclosingObjectSnippet(
            content,
            dStartInContent,
          );
          if (
            ktyTestRe.test(dObjSnippet) ||
            crvTestRe.test(dObjSnippet) ||
            prodKidPropRe.test(dObjSnippet)
          ) {
            hasLeakedPrivateJwk = true;
            break;
          }
        }

        if (hasLeakedPrivateJwk || pemPrivateKeyWithBodyRe.test(windowText)) {
          findings.push(
            `${rel}: private key material found in proximity to prod-k1`,
          );
        }
      }

      // 3. Real ASN.1 PKCS#8 P-256 or Ed25519 private key headers
      if (content.includes(pkcs8P256Header)) {
        findings.push(`${rel}: real PKCS#8 P-256 private key header detected`);
      }
      if (content.includes(pkcs8Ed25519Header)) {
        findings.push(`${rel}: real PKCS#8 Ed25519 private key header detected`);
      }
    }

    // 4. Read-only git ls-files check for tracked private key files
    const gitLs = spawnSync('git', ['ls-files'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout: 15_000,
    });
    expect(gitLs.status).toBe(0);
    const trackedFiles = gitLs.stdout
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l.length > 0);
    expect(trackedFiles.length).toBeGreaterThan(0);

    const forbiddenTrackedRe =
      /(?:(?:^|\/)(?:prod[-_]?k\d+.*|.*prod.*private.*)\.(?:pem|key|jwk|json)$|\.private\.jwk\.json$|\.(?:p12|pfx|keystore)$)/i;
    for (const tracked of trackedFiles) {
      if (forbiddenTrackedRe.test(tracked)) {
        findings.push(`Forbidden tracked private key file in git: ${tracked}`);
      }
    }

    expect(
      findings,
      `Security hygiene violation(s) detected:\n${findings.join('\n')}`,
    ).toEqual([]);
  });
});

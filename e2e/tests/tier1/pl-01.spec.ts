import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import {
  SUITE_ROUTES,
  TEST_IDS,
  activateDemoLicense,
  expect,
  gotoRoute,
  readFieldText,
  test,
  triggerDownload,
} from '../../helpers/zero-egress';
import { REPO_ROOT, assertValidSarif } from '../../helpers/cli';
import {
  PG_GHA_SINGLE_LINUX,
  PG_GHA_VULNERABLE_RCE_COST,
  RT_MULTI_FORMAT,
  SYNTHETIC_SECRETS,
} from '../../helpers/data-fixtures';

const ALLOWED_CONNECT_SRC_TOKENS = new Set([
  "'self'",
  "'none'",
  'blob:',
  'data:',
]);

function resolveStaticDistDir(): string {
  const override = process.env.E2E_STATIC_DIR?.trim();
  if (override) {
    return path.resolve(override);
  }
  return path.resolve(REPO_ROOT, 'apps', 'web', 'dist');
}

function parseCspDirectives(csp: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const rawPart of csp.split(';')) {
    const trimmed = rawPart.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/);
    const name = tokens[0]?.toLowerCase();
    // Per W3C CSP3, the first occurrence of a directive takes precedence.
    if (name && !directives.has(name)) {
      directives.set(name, tokens.slice(1));
    }
  }
  return directives;
}

function assertStrictConnectSrc(csp: string, contextLabel: string): void {
  const directives = parseCspDirectives(csp);
  const connectSrc = directives.get('connect-src');
  expect(
    connectSrc,
    `${contextLabel}: missing connect-src directive in "${csp}"`,
  ).toBeDefined();
  const normalized = (connectSrc ?? []).map((tok) => tok.toLowerCase());
  expect(
    normalized,
    `${contextLabel}: connect-src must include 'self' (got "${normalized.join(' ')}")`,
  ).toContain("'self'");
  for (const tok of normalized) {
    expect(
      ALLOWED_CONNECT_SRC_TOKENS.has(tok),
      `${contextLabel}: disallowed external/wildcard connect-src token "${tok}" in "${csp}"`,
    ).toBe(true);
  }
}

test.describe('PL-01 Tier 1 — Zero-Egress CSP & Verifiable Offline Trust Badge', () => {
  test("[PL-01] T1-1 All 11 pre-rendered routes include strict <meta http-equiv=\"Content-Security-Policy\"> with connect-src 'self'", async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    expect(SUITE_ROUTES).toHaveLength(11);

    for (const route of SUITE_ROUTES) {
      const res = await gotoRoute(page, route);
      const cspMeta = page
        .locator('meta[http-equiv="Content-Security-Policy" i]')
        .first();
      await expect(
        cspMeta,
        `Route ${route} must attach <meta http-equiv="Content-Security-Policy">`,
      ).toBeAttached();

      const content = (await cspMeta.getAttribute('content'))?.trim() ?? '';
      expect(
        content.length,
        `Route ${route} <meta CSP> content must be non-empty`,
      ).toBeGreaterThan(0);
      assertStrictConnectSrc(content, `route ${route} <meta CSP>`);

      const hostname = new URL(page.url()).hostname;
      const headerCsp = res?.headers()['content-security-policy'];
      if (hostname === '127.0.0.1' || hostname === 'localhost') {
        expect(
          headerCsp,
          `Local static server on ${route} should rely on <meta CSP> without synthetic HTTP header`,
        ).toBeUndefined();
      } else if (headerCsp !== undefined) {
        assertStrictConnectSrc(headerCsp, `route ${route} HTTP CSP header`);
      }
    }

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-01 T1-1');
  });

  test('[PL-01] T1-2 Clicking zero-egress-badge opens trust-modal displaying CSP proof & runtime network verification', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    await gotoRoute(page, '/');

    const badge = page.getByTestId(TEST_IDS.zeroEgressBadge);
    const modal = page.getByTestId(TEST_IDS.trustModal);

    await expect(badge).toBeVisible();
    await expect(modal).toBeHidden();

    await badge.click();
    await expect(modal).toBeVisible();

    const text = (await modal.innerText()).trim();
    expect(text.length).toBeGreaterThanOrEqual(40);
    expect(text).toMatch(/connect-src|content-security-policy|\bcsp\b/i);
    expect(text).toMatch(
      /zero[- ]?egress|offline|local|client[- ]?side|0\s*(?:external|outbound|egress|network|requests?)|no\s+external/i,
    );

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-01 T1-2');
  });

  test('[PL-01] T1-3 Full RedacTrail & PipeGuard interactive scans execute with ZERO external network requests', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    // RedacTrail interactive scan + HAR sample
    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const rtFindings = page.getByTestId(TEST_IDS.rtFindingsList);
    const rtResidual = page.getByTestId(TEST_IDS.rtResidualBadge);

    await rtInput.fill(RT_MULTI_FORMAT.env);
    await expect
      .poll(
        async () => {
          const out = await readFieldText(rtOutput);
          return (
            out.includes('AWS_ACCESS_KEY_ID=') &&
            !out.includes(SYNTHETIC_SECRETS.awsAccessKeyId) &&
            !out.includes(SYNTHETIC_SECRETS.stripeLive) &&
            !out.includes(SYNTHETIC_SECRETS.postgresUri)
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    await expect
      .poll(async () => (await rtFindings.innerText()).trim().length, {
        timeout: 10_000,
      })
      .toBeGreaterThan(0);

    await expect(rtResidual).toBeVisible();
    const residualText = (await rtResidual.innerText()).trim();
    expect(residualText).toMatch(/\b0\b|clean|pass|verified/i);

    await page.getByTestId(TEST_IDS.rtSampleHar).click();
    await expect
      .poll(
        async () => {
          const out = (await readFieldText(rtOutput)).trim();
          if (!out.startsWith('{')) return false;
          try {
            const parsed = JSON.parse(out) as Record<string, unknown>;
            return typeof parsed === 'object' && parsed !== null && 'log' in parsed;
          } catch {
            return false;
          }
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    // PipeGuard interactive audit + deterministic auto-fix diff
    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const pgFindings = page.getByTestId(TEST_IDS.pgFindingsList);
    const pgScore = page.getByTestId(TEST_IDS.pgPostureScore);
    const pgAutofixBtn = page.getByTestId(TEST_IDS.pgAutofixBtn);
    const pgAutofixDiff = page.getByTestId(TEST_IDS.pgAutofixDiff);

    await pgInput.fill(PG_GHA_VULNERABLE_RCE_COST);
    await expect
      .poll(async () => (await pgFindings.innerText()).trim().length, {
        timeout: 15_000,
      })
      .toBeGreaterThan(0);

    const scoreText = (await pgScore.innerText()).trim();
    const scoreMatch = scoreText.match(/\b(\d{1,3})\b/);
    expect(scoreMatch, `Expected numeric posture score in "${scoreText}"`).not.toBeNull();
    const parsedScore = Number(scoreMatch?.[1]);
    expect(parsedScore).toBeGreaterThanOrEqual(0);
    expect(parsedScore).toBeLessThanOrEqual(100);

    await pgAutofixBtn.click();
    await expect
      .poll(
        async () => {
          const diff = await readFieldText(pgAutofixDiff);
          return diff.includes('---') && diff.includes('+++');
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-01 T1-3');
  });

  test("[PL-01] T1-4 Built Cloudflare Pages apps/web/dist/_headers enforces Content-Security-Policy with connect-src 'self'", async () => {
    const distDir = resolveStaticDistDir();
    const headersPath = path.join(distDir, '_headers');
    expect(
      existsSync(headersPath),
      `Expected built Cloudflare Pages headers file at "${headersPath}"`,
    ).toBe(true);

    const raw = await readFile(headersPath, 'utf8');
    expect(raw.trim().length).toBeGreaterThan(0);
    expect(
      raw,
      'Cloudflare _headers must define a catch-all /* or root / route rule',
    ).toMatch(/^\s*\/\*?\s*$/m);

    const cspValues: string[] = [];
    const cspLineRe = /^\s*content-security-policy\s*:\s*(.+)$/gim;
    let match: RegExpExecArray | null;
    while ((match = cspLineRe.exec(raw)) !== null) {
      const value = match[1]?.trim();
      if (value) {
        cspValues.push(value);
      }
    }

    expect(
      cspValues.length,
      `Expected at least one Content-Security-Policy header line in "${headersPath}"`,
    ).toBeGreaterThanOrEqual(1);

    for (const cspVal of cspValues) {
      assertStrictConnectSrc(cspVal, 'apps/web/dist/_headers');
    }
  });

  test('[PL-01] T1-5 Offline flight-mode (context.setOffline(true)) executes RedacTrail & PipeGuard scans & local exports 100% locally', async ({
    context,
    page,
    pageErrors,
    zeroEgress,
  }) => {
    // Online preload: load both studios, activate demo Pro license, warm up workers
    await gotoRoute(page, '/redactrail/', { waitUntil: 'networkidle' });
    await activateDemoLicense(page);

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    await rtInput.fill(RT_MULTI_FORMAT.cleanBenign);
    await expect
      .poll(
        async () => (await readFieldText(rtOutput)).includes('Service startup completed'),
        { timeout: 15_000 },
      )
      .toBe(true);

    const pgPage = await context.newPage();
    try {
      await gotoRoute(pgPage, '/pipeguard/', { waitUntil: 'networkidle' });
      const pgInput = pgPage.getByTestId(TEST_IDS.pgInput);
      const pgScore = pgPage.getByTestId(TEST_IDS.pgPostureScore);
      const pgFindings = pgPage.getByTestId(TEST_IDS.pgFindingsList);

      await pgInput.fill(PG_GHA_SINGLE_LINUX);
      await expect
        .poll(async () => (await pgScore.innerText()).trim().length, {
          timeout: 15_000,
        })
        .toBeGreaterThan(0);

      // Switch browser context strictly offline
      await context.setOffline(true);

      expect(await page.evaluate(() => navigator.onLine)).toBe(false);
      expect(await pgPage.evaluate(() => navigator.onLine)).toBe(false);

      // RedacTrail offline sensitive scan + SARIF export
      await rtInput.fill(RT_MULTI_FORMAT.env);
      await expect
        .poll(
          async () => {
            const out = await readFieldText(rtOutput);
            return (
              out.includes('AWS_ACCESS_KEY_ID=') &&
              !out.includes(SYNTHETIC_SECRETS.awsAccessKeyId) &&
              !out.includes(SYNTHETIC_SECRETS.stripeLive) &&
              !out.includes(SYNTHETIC_SECRETS.postgresUri)
            );
          },
          { timeout: 15_000 },
        )
        .toBe(true);

      const rtSarif = await triggerDownload(page, () =>
        page.getByTestId(TEST_IDS.rtExportSarifBtn).click(),
      );
      expect(rtSarif.sizeBytes).toBeGreaterThan(100);
      assertValidSarif(rtSarif.text, {
        expectedTool: 'redactrail',
        minResults: 1,
        forbiddenSecrets: [
          SYNTHETIC_SECRETS.awsAccessKeyId,
          SYNTHETIC_SECRETS.stripeLive,
          SYNTHETIC_SECRETS.postgresUri,
        ],
      });

      // PipeGuard offline audit + autofix diff + SARIF export
      await pgInput.fill(PG_GHA_VULNERABLE_RCE_COST);
      await expect
        .poll(
          async () => {
            const txt = await pgFindings.innerText();
            return /pull_request_target|write-all|PG-GHA|script injection|curl|macos/i.test(
              txt,
            );
          },
          { timeout: 15_000 },
        )
        .toBe(true);

      await pgPage.getByTestId(TEST_IDS.pgAutofixBtn).click();
      await expect
        .poll(
          async () => {
            const diff = await readFieldText(
              pgPage.getByTestId(TEST_IDS.pgAutofixDiff),
            );
            return diff.includes('---') && diff.includes('+++');
          },
          { timeout: 15_000 },
        )
        .toBe(true);

      const pgSarif = await triggerDownload(pgPage, () =>
        pgPage.getByTestId(TEST_IDS.pgExportSarifBtn).click(),
      );
      expect(pgSarif.sizeBytes).toBeGreaterThan(100);
      assertValidSarif(pgSarif.text, {
        expectedTool: 'pipeguard',
        minResults: 1,
        forbiddenSecrets: [
          SYNTHETIC_SECRETS.githubPat,
          SYNTHETIC_SECRETS.stripeLive,
        ],
      });
    } finally {
      await context.setOffline(false);
      if (!pgPage.isClosed()) {
        await pgPage.close();
      }
    }

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-01 T1-5');
  });
});

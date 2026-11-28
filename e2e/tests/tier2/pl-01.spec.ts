import { existsSync } from 'node:fs';
import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import type { Page } from '@playwright/test';
import {
  SUITE_ROUTES,
  TEST_IDS,
  expect,
  gotoRoute,
  readFieldText,
  test,
} from '../../helpers/zero-egress';
import type { SuiteRoute } from '../../helpers/zero-egress';
import { REPO_ROOT } from '../../helpers/cli';
import {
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

const FORBIDDEN_THIRD_PARTY_DOMAINS = [
  'fonts.googleapis.com',
  'fonts.gstatic.com',
  'use.typekit.net',
  'google-analytics.com',
  'googletagmanager.com',
  'analytics.google.com',
  'plausible.io',
  'cdn.usefathom.com',
  'static.cloudflareinsights.com',
  'posthog.com',
  'mixpanel.com',
  'segment.com',
  'hotjar.com',
  'clarity.ms',
  'sentry-cdn.com',
  'umami.is',
  'cdn.jsdelivr.net',
  'unpkg.com',
  'cdnjs.cloudflare.com',
  'esm.sh',
  'ajax.googleapis.com',
] as const;

function resolveStaticDistDir(): string {
  const override = process.env.E2E_STATIC_DIR?.trim();
  if (override) {
    return path.resolve(override);
  }
  return path.resolve(REPO_ROOT, 'apps', 'web', 'dist');
}

function routeToDistHtmlPath(distDir: string, route: SuiteRoute): string {
  const trimmed = route.replace(/^\/+|\/+$/g, '');
  return trimmed === ''
    ? path.join(distDir, 'index.html')
    : path.join(distDir, trimmed, 'index.html');
}

async function collectFilesByExt(
  dir: string,
  extensions: ReadonlySet<string>,
): Promise<string[]> {
  const out: string[] = [];
  const entries = await readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...(await collectFilesByExt(full, extensions)));
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (extensions.has(ext)) {
        out.push(full);
      }
    }
  }
  return out.sort();
}

function parseCspDirectives(csp: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const rawPart of csp.split(';')) {
    const trimmed = rawPart.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/);
    const name = tokens[0]?.toLowerCase();
    if (name && !directives.has(name)) {
      directives.set(name, tokens.slice(1));
    }
  }
  return directives;
}

function assertStrictZeroEgressPolicy(csp: string, label: string): void {
  const directives = parseCspDirectives(csp);
  const connectSrc = directives.get('connect-src');
  expect(
    connectSrc,
    `${label}: missing connect-src directive in "${csp}"`,
  ).toBeDefined();

  const connectTokens = (connectSrc ?? []).map((t) => t.toLowerCase());
  expect(
    connectTokens,
    `${label}: connect-src must contain 'self'`,
  ).toContain("'self'");
  for (const tok of connectTokens) {
    expect(
      ALLOWED_CONNECT_SRC_TOKENS.has(tok),
      `${label}: disallowed connect-src token "${tok}" in "${csp}"`,
    ).toBe(true);
  }
  expect(
    connectTokens.join(' '),
    `${label}: connect-src must not contain wildcard or external schemes`,
  ).not.toMatch(/\b(?:https?:|wss?:)|(?<!\S)\*(?!\S)/i);

  const defaultSrc = directives.get('default-src');
  if (defaultSrc) {
    for (const tok of defaultSrc.map((t) => t.toLowerCase())) {
      expect(
        tok === '*' || tok === 'https:' || tok === 'http:',
        `${label}: default-src forbids wildcard/external scheme "${tok}"`,
      ).toBe(false);
    }
  }

  const scriptSrc = directives.get('script-src');
  if (scriptSrc) {
    for (const tok of scriptSrc.map((t) => t.toLowerCase())) {
      expect(
        tok === '*' ||
          tok === 'https:' ||
          tok === 'http:' ||
          tok === "'unsafe-eval'",
        `${label}: script-src forbids "${tok}"`,
      ).toBe(false);
    }
  }

  const objectSrc = directives.get('object-src');
  if (objectSrc) {
    for (const tok of objectSrc.map((t) => t.toLowerCase())) {
      expect(
        tok === '*' || tok === 'https:' || tok === 'http:',
        `${label}: object-src forbids wildcard/external scheme "${tok}"`,
      ).toBe(false);
    }
  }
}

async function dismissTrustModal(page: Page): Promise<void> {
  const modal = page.getByTestId(TEST_IDS.trustModal);
  if (!(await modal.isVisible())) {
    return;
  }
  await page.keyboard.press('Escape');
  if (await modal.isVisible()) {
    const closeBtn = modal
      .locator(
        'button[aria-label*="close" i], button[aria-label*="dismiss" i], button:has-text("Close"), button:has-text("Dismiss"), button:has-text("×"), button:has-text("\u2715"), button:has-text("Done")',
      )
      .first();
    if (await closeBtn.isVisible()) {
      await closeBtn.click();
    }
  }
  if (await modal.isVisible()) {
    await page.getByTestId(TEST_IDS.zeroEgressBadge).click();
  }
  await expect(modal).toBeHidden({ timeout: 5_000 });
}

test.describe('PL-01 Tier 2 — CSP Enforcement, Third-Party Script Audit & Trust Modal Resilience', () => {
  test("[PL-01] T2-1 Browser CSP actively blocks attempted external fetch('https://example.com') inside page context", async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const probeRoutes: readonly SuiteRoute[] = ['/', '/redactrail/'];

    for (const route of probeRoutes) {
      const res = await gotoRoute(page, route);
      const hostname = new URL(page.url()).hostname;
      if (hostname === '127.0.0.1' || hostname === 'localhost') {
        expect(
          res?.headers()['content-security-policy'],
          `Expected browser-native <meta CSP> enforcement without HTTP header on ${route}`,
        ).toBeUndefined();
      }

      const cspMeta = page
        .locator('meta[http-equiv="Content-Security-Policy" i]')
        .first();
      await expect(cspMeta).toBeAttached();
      const metaContent = (await cspMeta.getAttribute('content'))?.trim() ?? '';
      expect(metaContent.length).toBeGreaterThan(0);

      const externalRequests: string[] = [];
      const onRequest = (req: { url: () => string }): void => {
        if (req.url().includes('example.com')) {
          externalRequests.push(req.url());
        }
      };
      page.on('request', onRequest);

      try {
        const probe = await page.evaluate(async () => {
          interface SpvRecord {
            violatedDirective: string;
            effectiveDirective: string;
            blockedURI: string;
            disposition: string;
          }
          const spvs: SpvRecord[] = [];
          let resolveFirst: (() => void) | undefined;
          const firstSpv = new Promise<void>((resolve) => {
            resolveFirst = resolve;
          });
          const onSpv = (ev: SecurityPolicyViolationEvent): void => {
            spvs.push({
              violatedDirective: ev.violatedDirective,
              effectiveDirective: ev.effectiveDirective,
              blockedURI: ev.blockedURI,
              disposition: ev.disposition,
            });
            resolveFirst?.();
          };
          document.addEventListener('securitypolicyviolation', onSpv);
          let fetchRejected = false;
          try {
            await fetch('https://example.com');
          } catch {
            fetchRejected = true;
          }
          await Promise.race([
            firstSpv,
            new Promise<void>((resolve) => setTimeout(resolve, 500)),
          ]);
          document.removeEventListener('securitypolicyviolation', onSpv);
          return { fetchRejected, spvs };
        });

        expect(
          probe.fetchRejected,
          `fetch('https://example.com') must reject on ${route}`,
        ).toBe(true);
        expect(
          probe.spvs.length,
          `Browser CSP must emit SecurityPolicyViolationEvent on ${route}`,
        ).toBeGreaterThanOrEqual(1);
        expect(
          probe.spvs.some(
            (s) =>
              /connect-src/i.test(s.effectiveDirective || s.violatedDirective) &&
              s.blockedURI.includes('example.com') &&
              s.disposition === 'enforce',
          ),
          `Expected enforced connect-src violation for example.com on ${route}, got ${JSON.stringify(probe.spvs)}`,
        ).toBe(true);
        expect(
          externalRequests,
          `CSP must block external fetch before Playwright network dispatch on ${route}`,
        ).toEqual([]);
      } finally {
        page.off('request', onRequest);
      }
    }

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-01 T2-1');
  });

  test('[PL-01] T2-2 CSP directive prohibits wildcard egress (no connect-src *, no connect-src https:)', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    for (const route of SUITE_ROUTES) {
      await gotoRoute(page, route);
      const cspMeta = page
        .locator('meta[http-equiv="Content-Security-Policy" i]')
        .first();
      await expect(cspMeta).toBeAttached();
      const content = (await cspMeta.getAttribute('content'))?.trim() ?? '';
      expect(content.length).toBeGreaterThan(0);
      assertStrictZeroEgressPolicy(content, `route ${route} <meta CSP>`);
    }

    const headersPath = path.join(resolveStaticDistDir(), '_headers');
    expect(existsSync(headersPath), `Missing built _headers at ${headersPath}`).toBe(
      true,
    );
    const rawHeaders = await readFile(headersPath, 'utf8');
    const cspLineRe = /^\s*content-security-policy\s*:\s*(.+)$/gim;
    let foundHeadersCsp = 0;
    let m: RegExpExecArray | null;
    while ((m = cspLineRe.exec(rawHeaders)) !== null) {
      const value = m[1]?.trim();
      if (value) {
        foundHeadersCsp += 1;
        assertStrictZeroEgressPolicy(value, 'apps/web/dist/_headers');
      }
    }
    expect(foundHeadersCsp).toBeGreaterThanOrEqual(1);

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-01 T2-2');
  });

  test('[PL-01] T2-3 Built HTML across all 11 routes contains zero third-party analytics, CDN scripts, or external Google Fonts', async () => {
    const distDir = resolveStaticDistDir();
    expect(existsSync(distDir), `Missing built static dist at ${distDir}`).toBe(true);

    for (const route of SUITE_ROUTES) {
      const htmlPath = routeToDistHtmlPath(distDir, route);
      expect(
        existsSync(htmlPath),
        `Missing pre-rendered HTML for route "${route}" at "${htmlPath}"`,
      ).toBe(true);
    }

    const htmlFiles = await collectFilesByExt(distDir, new Set(['.html']));
    const cssFiles = await collectFilesByExt(distDir, new Set(['.css']));
    expect(htmlFiles.length).toBeGreaterThanOrEqual(11);

    const offenders: string[] = [];

    for (const htmlFile of htmlFiles) {
      const rel = path.relative(distDir, htmlFile);
      const html = await readFile(htmlFile, 'utf8');
      const lower = html.toLowerCase();

      const scriptRe = /<script\b([^>]*)>/gi;
      let sm: RegExpExecArray | null;
      while ((sm = scriptRe.exec(html)) !== null) {
        const attrs = sm[1] ?? '';
        const srcMatch = /\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/i.exec(
          attrs,
        );
        const src = srcMatch?.[1] ?? srcMatch?.[2] ?? srcMatch?.[3] ?? '';
        if (src && /^(?:https?:)?\/\//i.test(src.trim())) {
          offenders.push(`${rel}: external <script src="${src}">`);
        }
      }

      const linkRe = /<link\b([^>]*)>/gi;
      let lm: RegExpExecArray | null;
      while ((lm = linkRe.exec(html)) !== null) {
        const attrs = lm[1] ?? '';
        const relMatch = /\brel\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/i.exec(
          attrs,
        );
        const hrefMatch =
          /\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/i.exec(attrs);
        const relVal = (
          relMatch?.[1] ??
          relMatch?.[2] ??
          relMatch?.[3] ??
          ''
        ).toLowerCase();
        const hrefVal = (
          hrefMatch?.[1] ??
          hrefMatch?.[2] ??
          hrefMatch?.[3] ??
          ''
        ).trim();
        if (
          hrefVal &&
          /(?:stylesheet|preload|modulepreload|preconnect|dns-prefetch|prefetch|icon)/i.test(
            relVal,
          ) &&
          /^(?:https?:)?\/\//i.test(hrefVal)
        ) {
          offenders.push(`${rel}: external <link rel="${relVal}" href="${hrefVal}">`);
        }
      }

      for (const domain of FORBIDDEN_THIRD_PARTY_DOMAINS) {
        if (lower.includes(domain)) {
          offenders.push(`${rel}: forbidden third-party domain "${domain}"`);
        }
      }
    }

    for (const cssFile of cssFiles) {
      const rel = path.relative(distDir, cssFile);
      const css = await readFile(cssFile, 'utf8');
      const lower = css.toLowerCase();
      if (/@import\s+(?:url\()?["']?(?:https?:)?\/\//i.test(css)) {
        offenders.push(`${rel}: external CSS @import URL`);
      }
      for (const domain of FORBIDDEN_THIRD_PARTY_DOMAINS) {
        if (lower.includes(domain)) {
          offenders.push(`${rel}: forbidden third-party CSS domain "${domain}"`);
        }
      }
    }

    expect(
      offenders,
      `Detected forbidden external script/font/analytics references:\n${offenders.join('\n')}`,
    ).toEqual([]);
  });

  test('[PL-01] T2-4 Trust modal opens and dismisses cleanly across multiple routes without trapping UI or throwing pageerror', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const routes = ['/', '/redactrail/', '/pipeguard/'] as const;

    for (const route of routes) {
      await gotoRoute(page, route);
      const badge = page.getByTestId(TEST_IDS.zeroEgressBadge);
      const modal = page.getByTestId(TEST_IDS.trustModal);

      await expect(badge).toBeVisible();
      await badge.click();
      await expect(modal).toBeVisible();
      await dismissTrustModal(page);

      if (route === '/') {
        // Verify clean idempotent second open/dismiss cycle
        await badge.click();
        await expect(modal).toBeVisible();
        await dismissTrustModal(page);

        await page.getByTestId(TEST_IDS.navRedactrail).click();
        await expect
          .poll(() => new URL(page.url()).pathname, { timeout: 10_000 })
          .toContain('redactrail');
      } else if (route === '/redactrail/') {
        await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
        await expect
          .poll(
            async () => {
              const out = await readFieldText(page.getByTestId(TEST_IDS.rtOutput));
              return (
                out.includes('AWS_ACCESS_KEY_ID=') &&
                !out.includes(SYNTHETIC_SECRETS.awsAccessKeyId)
              );
            },
            { timeout: 15_000 },
          )
          .toBe(true);
      } else {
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
      }
    }

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-01 T2-4');
  });

  test('[PL-01] T2-5 Zero console errors or CSP violation errors occur during normal usage of all 11 routes', async ({
    context,
    page,
    consoleErrors,
    pageErrors,
    zeroEgress,
  }) => {
    await context.addInitScript(() => {
      const win = window as unknown as Record<string, unknown>;
      const list: Array<{
        effectiveDirective: string;
        violatedDirective: string;
        blockedURI: string;
      }> = [];
      win.__pl01SpvEvents = list;
      document.addEventListener('securitypolicyviolation', (ev) => {
        list.push({
          effectiveDirective: ev.effectiveDirective,
          violatedDirective: ev.violatedDirective,
          blockedURI: ev.blockedURI,
        });
      });
    });

    const allCspViolations: string[] = [];

    for (const route of SUITE_ROUTES) {
      await gotoRoute(page, route, { waitUntil: 'networkidle' });

      if (route === '/redactrail/') {
        await page.getByTestId(TEST_IDS.rtSampleEnv).click();
        await expect
          .poll(
            async () =>
              (await readFieldText(page.getByTestId(TEST_IDS.rtOutput))).trim()
                .length,
            { timeout: 15_000 },
          )
          .toBeGreaterThan(0);
        await expect
          .poll(
            async () =>
              (await page.getByTestId(TEST_IDS.rtFindingsList).innerText()).trim()
                .length,
            { timeout: 10_000 },
          )
          .toBeGreaterThan(0);
      } else if (route === '/pipeguard/') {
        await page.getByTestId(TEST_IDS.pgSampleGha).click();
        await expect
          .poll(
            async () =>
              (await page.getByTestId(TEST_IDS.pgFindingsList).innerText()).trim()
                .length,
            { timeout: 15_000 },
          )
          .toBeGreaterThan(0);
      } else if (route === '/pricing/') {
        await expect(page.getByTestId(TEST_IDS.pricingGrid)).toBeVisible();
      }

      const routeSpvs = await page.evaluate(() => {
        const win = window as unknown as Record<string, unknown>;
        const list = win.__pl01SpvEvents;
        return Array.isArray(list)
          ? (list as Array<{
              effectiveDirective: string;
              violatedDirective: string;
              blockedURI: string;
            }>)
          : [];
      });
      for (const spv of routeSpvs) {
        allCspViolations.push(
          `${route}: ${spv.effectiveDirective || spv.violatedDirective} blocked ${spv.blockedURI}`,
        );
      }
    }

    expect(
      allCspViolations,
      `Unexpected CSP violations during normal browsing:\n${allCspViolations.join('\n')}`,
    ).toEqual([]);
    expect(
      consoleErrors,
      `Unexpected console.error messages across 11 routes:\n${consoleErrors.join('\n')}`,
    ).toEqual([]);
    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-01 T2-5');
  });
});

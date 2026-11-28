import { access, readFile } from 'node:fs/promises';
import path from 'node:path';
import type { Locator } from '@playwright/test';
import {
  SUITE_ROUTES,
  TEST_IDS,
  createZeroEgressGuard,
  expect,
  getBasePath,
  gotoRoute,
  resolveRoutePath,
  test,
} from '../../helpers/zero-egress';
import type { ZeroEgressGuard } from '../../helpers/zero-egress';
import { REPO_ROOT } from '../../helpers/cli';

function resolveStaticDistDir(): string {
  const override = process.env.E2E_STATIC_DIR?.trim();
  if (override) {
    return path.resolve(override);
  }
  return path.resolve(REPO_ROOT, 'apps', 'web', 'dist');
}

function matchesRoutePathname(
  actualPathname: string,
  expectedRoutePath: string,
): boolean {
  const normActual = actualPathname.endsWith('/')
    ? actualPathname
    : `${actualPathname}/`;
  const normExpected = expectedRoutePath.endsWith('/')
    ? expectedRoutePath
    : `${expectedRoutePath}/`;
  return normActual === normExpected;
}

test.describe('PL-04 Tier 2 — 404 Handling, Asset Integrity, Deep Reloads, Legal Docs & Mobile Viewport', () => {
  test('[PL-04] T2-1 Unknown route returns HTTP 404 with branded 404.html content and link back home', async ({
    page,
    request,
    pageErrors,
    zeroEgress,
  }) => {
    const staticDir = resolveStaticDistDir();
    const fallback404Path = path.join(staticDir, '404.html');
    await access(fallback404Path);
    const fallbackHtml = await readFile(fallback404Path, 'utf8');
    expect(fallbackHtml.length).toBeGreaterThan(100);
    expect(fallbackHtml).toMatch(/<html|<!doctype\s+html/i);
    expect(fallbackHtml).toMatch(/404|not\s+found/i);

    // Probe strictly inside active mount so serve-static.mjs serves 404.html
    const unknownRoute = '/nonexistent-route-e2e-404/';
    const unknownUrl = resolveRoutePath(unknownRoute);
    const httpRes = await request.get(unknownUrl);
    expect(httpRes.status(), `GET ${unknownUrl} expected HTTP 404`).toBe(404);
    expect((httpRes.headers()['content-type'] ?? '').toLowerCase()).toContain(
      'text/html',
    );
    expect(await httpRes.text()).toMatch(/404|not\s+found/i);

    await gotoRoute(page, unknownRoute, { expectStatus: 404 });
    const bodyText = await page.locator('body').innerText();
    expect(bodyText).toMatch(/404|not\s+found/i);

    const expectedHomePath = resolveRoutePath('/');
    const navHome = page.getByTestId(TEST_IDS.navHome);
    if ((await navHome.count()) > 0 && (await navHome.isVisible())) {
      await navHome.click();
    } else {
      const currentOrigin = new URL(page.url()).origin;
      const allLinks = page.locator('a[href]');
      const linkCount = await allLinks.count();
      let matchedHomeLink: Locator | null = null;

      for (let i = 0; i < linkCount; i += 1) {
        const candidate = allLinks.nth(i);
        if (!(await candidate.isVisible())) continue;
        const href = (await candidate.getAttribute('href'))?.trim() ?? '';
        if (!href) continue;
        try {
          const resolved = new URL(href, page.url());
          if (
            resolved.origin === currentOrigin &&
            matchesRoutePathname(resolved.pathname, expectedHomePath)
          ) {
            matchedHomeLink = candidate;
            break;
          }
        } catch {
          // Ignore malformed hrefs while searching for a same-origin home link
        }
      }

      if (matchedHomeLink !== null) {
        await matchedHomeLink.click();
      } else {
        const fallbackLink = allLinks
          .filter({ hasText: /home|back|return|zeroegress/i })
          .first();
        await expect(fallbackLink).toBeVisible();
        await fallbackLink.click();
      }
    }

    await expect
      .poll(
        () =>
          matchesRoutePathname(new URL(page.url()).pathname, expectedHomePath),
        { timeout: 10_000 },
      )
      .toBe(true);

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-04 T2-1');
  });

  test('[PL-04] T2-2 Zero 404 responses for JS/CSS/image assets across all 11 routes under active E2E_BASE_PATH', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const failedResponses: string[] = [];
    const failedRequests: string[] = [];
    let okResponseCount = 0;
    let currentRoute = '';

    const onResponse = (res: { status: () => number; url: () => string }): void => {
      const status = res.status();
      if (status >= 400) {
        failedResponses.push(`[${currentRoute}] HTTP ${status} ${res.url()}`);
      } else if (status >= 200 && status < 400) {
        okResponseCount += 1;
      }
    };
    const onRequestFailed = (req: {
      url: () => string;
      failure: () => { errorText: string } | null;
    }): void => {
      failedRequests.push(
        `[${currentRoute}] ${req.url()} (${req.failure()?.errorText ?? 'unknown'})`,
      );
    };

    page.on('response', onResponse);
    page.on('requestfailed', onRequestFailed);

    try {
      for (const route of SUITE_ROUTES) {
        currentRoute = route;
        await gotoRoute(page, route, { waitUntil: 'networkidle' });
      }
    } finally {
      page.off('response', onResponse);
      page.off('requestfailed', onRequestFailed);
    }

    expect(okResponseCount).toBeGreaterThanOrEqual(11);
    expect(
      failedResponses,
      `Found HTTP >= 400 asset/page responses:\n${failedResponses.join('\n')}`,
    ).toEqual([]);
    expect(
      failedRequests,
      `Found failed asset requests:\n${failedRequests.join('\n')}`,
    ).toEqual([]);
    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-04 T2-2');
  });

  test('[PL-04] T2-3 Hard refresh (page.reload()) on deep subroutes (/redactrail/har-sanitizer/, /pipeguard/k8s-hardening/) returns HTTP 200 cleanly', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const basePath = getBasePath();
    const deepSubroutes = [
      { route: '/redactrail/har-sanitizer/', anchor: TEST_IDS.rtInput },
      { route: '/redactrail/ai-prompt-redactor/', anchor: TEST_IDS.rtInput },
      { route: '/pipeguard/github-actions-audit/', anchor: TEST_IDS.pgInput },
      { route: '/pipeguard/k8s-hardening/', anchor: TEST_IDS.pgInput },
      { route: '/pricing/', anchor: TEST_IDS.pricingGrid },
      { route: '/docs/', anchor: TEST_IDS.navHome },
    ] as const;

    for (const item of deepSubroutes) {
      await gotoRoute(page, item.route);
      const reloadRes = await page.reload({ waitUntil: 'domcontentloaded' });
      expect(
        reloadRes?.status(),
        `Hard reload on ${item.route} must return HTTP 200`,
      ).toBe(200);
      expect(
        matchesRoutePathname(
          new URL(page.url()).pathname,
          resolveRoutePath(item.route, basePath),
        ),
      ).toBe(true);
      await expect(page.getByTestId(item.anchor)).toBeVisible();
      if (item.route === '/docs/') {
        const bodyLen = (await page.locator('body').innerText()).trim().length;
        expect(bodyLen).toBeGreaterThanOrEqual(40);
      }
    }

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-04 T2-3');
  });

  test('[PL-04] T2-4 Repository legal/trust docs (LICENSE, PRIVACY.md, SECURITY.md) exist and document zero-egress & security disclosure', async () => {
    const licenseText = await readFile(path.join(REPO_ROOT, 'LICENSE'), 'utf8');
    const privacyText = await readFile(
      path.join(REPO_ROOT, 'PRIVACY.md'),
      'utf8',
    );
    const securityText = await readFile(
      path.join(REPO_ROOT, 'SECURITY.md'),
      'utf8',
    );

    expect(licenseText.trim().length).toBeGreaterThanOrEqual(500);
    expect(licenseText).toMatch(/MIT License/i);
    expect(licenseText).toMatch(/Permission is hereby granted, free of charge/i);

    expect(privacyText.trim().length).toBeGreaterThanOrEqual(300);
    expect(privacyText).toMatch(/zero[- ]egress|client[- ]side|100%\s+local/i);
    expect(privacyText).toMatch(
      /never\s+leaves?|no\s+(?:user\s+)?(?:data|telemetry|tracking|analytics)|does\s+not\s+(?:collect|transmit|send|upload)|zero\s+(?:telemetry|tracking|analytics|upload)/i,
    );
    expect(privacyText).toMatch(/Content-Security-Policy|CSP|connect-src|offline/i);
    expect(privacyText).not.toMatch(/lemon[\s_-]?squeezy/i);

    expect(securityText.trim().length).toBeGreaterThanOrEqual(300);
    expect(securityText).toMatch(
      /vulnerabilit(?:y|ies)|security\s+(?:policy|advisori|issue)/i,
    );
    expect(securityText).toMatch(/report|disclos/i);
    expect(securityText).not.toMatch(/lemon[\s_-]?squeezy/i);
  });

  test('[PL-04] T2-5 Mobile viewport (375×812) renders core routes without horizontal overflow', async ({
    browser,
    baseURL,
  }) => {
    const mobileCtx = await browser.newContext({
      viewport: { width: 375, height: 812 },
      baseURL,
    });
    let mobileGuard: ZeroEgressGuard | null = null;
    const mobilePageErrors: Error[] = [];

    try {
      mobileGuard = await createZeroEgressGuard(mobileCtx);
      const mobilePage = await mobileCtx.newPage();
      mobilePage.on('pageerror', (err) => mobilePageErrors.push(err));

      const coreRoutes = [
        '/',
        '/redactrail/',
        '/pipeguard/',
        '/pricing/',
        '/docs/',
      ] as const;

      for (const route of coreRoutes) {
        await gotoRoute(mobilePage, route, { waitUntil: 'load' });
        await expect(mobilePage.getByTestId(TEST_IDS.navHome)).toBeAttached();
        const bodyLen = (await mobilePage.locator('body').innerText()).trim()
          .length;
        expect(bodyLen).toBeGreaterThanOrEqual(40);

        const metrics = await mobilePage.evaluate(() => ({
          scrollWidth: document.documentElement.scrollWidth,
          clientWidth: document.documentElement.clientWidth,
          bodyScrollWidth: document.body.scrollWidth,
        }));

        expect(metrics.clientWidth).toBe(375);
        expect(
          metrics.scrollWidth,
          `${route} documentElement horizontal overflow (${metrics.scrollWidth} > ${metrics.clientWidth + 1})`,
        ).toBeLessThanOrEqual(metrics.clientWidth + 1);
        expect(
          metrics.bodyScrollWidth,
          `${route} body horizontal overflow (${metrics.bodyScrollWidth} > ${metrics.clientWidth + 1})`,
        ).toBeLessThanOrEqual(metrics.clientWidth + 1);
      }

      expect(mobilePageErrors).toHaveLength(0);
      mobileGuard.assertNoViolations('PL-04 T2-5 mobile viewport');
    } finally {
      try {
        if (mobileGuard) {
          await mobileGuard.dispose();
        }
      } finally {
        await mobileCtx.close();
      }
    }
  });
});

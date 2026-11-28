import {
  SUITE_ROUTES,
  TEST_IDS,
  expect,
  getBasePath,
  gotoRoute,
  resolveRoutePath,
  test,
} from '../../helpers/zero-egress';

function normalizeTrailingSlash(p: string): string {
  return p.endsWith('/') ? p : `${p}/`;
}

function matchesRoutePathname(
  actualPathname: string,
  expectedRoutePath: string,
): boolean {
  return (
    normalizeTrailingSlash(actualPathname) ===
    normalizeTrailingSlash(expectedRoutePath)
  );
}

function mapOgImageToLocalPath(ogImageContent: string, basePath: string): string {
  const trimmed = ogImageContent.trim();
  if (/^https?:\/\//i.test(trimmed)) {
    const parsed = new URL(trimmed);
    return basePath !== '/' && parsed.pathname.startsWith(basePath)
      ? parsed.pathname
      : resolveRoutePath(parsed.pathname, basePath);
  }
  const resolved = new URL(
    trimmed,
    `http://127.0.0.1${resolveRoutePath('/', basePath)}`,
  );
  return basePath !== '/' && resolved.pathname.startsWith(basePath)
    ? resolved.pathname
    : resolveRoutePath(resolved.pathname, basePath);
}

function collectJsonLdTypes(node: unknown, out: Set<string>): void {
  if (Array.isArray(node)) {
    for (const item of node) {
      collectJsonLdTypes(item, out);
    }
    return;
  }
  if (node !== null && typeof node === 'object') {
    const rec = node as Record<string, unknown>;
    const rawType = rec['@type'];
    if (typeof rawType === 'string') {
      out.add(rawType);
    } else if (Array.isArray(rawType)) {
      for (const t of rawType) {
        if (typeof t === 'string') {
          out.add(t);
        }
      }
    }
    if ('@graph' in rec) {
      collectJsonLdTypes(rec['@graph'], out);
    }
  }
}

function extractVisibleStaticBodyText(html: string): string {
  const bodyMatch = /<body\b[^>]*>([\s\S]*?)<\/body>/i.exec(html);
  const source = bodyMatch?.[1] ?? html;
  return source
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript\b[^>]*>[\s\S]*?<\/noscript>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

test.describe('PL-04 Tier 1 — Build-Time Static Multi-Route Prerendering & SEO Assets', () => {
  test('[PL-04] T1-1 All 11 pre-rendered routes return HTTP 200 directly from static server with non-empty static HTML', async ({
    request,
  }) => {
    expect(SUITE_ROUTES).toHaveLength(11);

    for (const route of SUITE_ROUTES) {
      const target = resolveRoutePath(route);
      const res = await request.get(target);
      expect(res.status(), `GET ${target} must return HTTP 200`).toBe(200);
      expect(
        (res.headers()['content-type'] ?? '').toLowerCase(),
        `GET ${target} must return text/html`,
      ).toContain('text/html');

      const html = await res.text();
      expect(html.length, `GET ${target} HTML length`).toBeGreaterThan(200);
      expect(html, `GET ${target} missing <!doctype html>`).toMatch(
        /<!doctype\s+html>/i,
      );
      expect(html, `GET ${target} missing <title>`).toMatch(
        /<title>[^<]+<\/title>/i,
      );

      const staticBodyText = extractVisibleStaticBodyText(html);
      expect(
        staticBodyText.length,
        `GET ${target} must contain genuine pre-rendered visible body text (>= 40 chars)`,
      ).toBeGreaterThanOrEqual(40);
    }
  });

  test('[PL-04] T1-2 All 11 routes have unique <title>, non-empty <meta name="description">, and valid <link rel="canonical">', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const basePath = getBasePath();
    const titles: string[] = [];
    const canonicals: string[] = [];

    for (const route of SUITE_ROUTES) {
      await gotoRoute(page, route);
      const seo = await page.evaluate(() => ({
        title: document.title.trim(),
        description: (
          document
            .querySelector('meta[name="description"]')
            ?.getAttribute('content') ?? ''
        ).trim(),
        canonical: (
          document
            .querySelector('link[rel="canonical"]')
            ?.getAttribute('href') ?? ''
        ).trim(),
      }));

      expect(
        seo.title.length,
        `Route ${route} <title> too short: "${seo.title}"`,
      ).toBeGreaterThanOrEqual(5);
      expect(
        seo.description.length,
        `Route ${route} <meta name="description"> too short`,
      ).toBeGreaterThanOrEqual(20);
      expect(
        seo.canonical.length,
        `Route ${route} missing <link rel="canonical">`,
      ).toBeGreaterThan(0);

      const expectedPath = resolveRoutePath(route, basePath);
      if (/^https?:\/\//i.test(seo.canonical)) {
        const parsed = new URL(seo.canonical);
        const normCanonicalPath = normalizeTrailingSlash(parsed.pathname);
        const normExpected = normalizeTrailingSlash(expectedPath);
        expect(
          normCanonicalPath,
          `Route ${route} canonical "${seo.canonical}" pathname must exactly match "${normExpected}"`,
        ).toBe(normExpected);
      } else {
        expect(seo.canonical.startsWith(basePath)).toBe(true);
        expect(matchesRoutePathname(seo.canonical, expectedPath)).toBe(true);
      }

      titles.push(seo.title);
      canonicals.push(seo.canonical);
    }

    expect(new Set(titles).size, 'All 11 routes must have unique <title>').toBe(
      11,
    );
    expect(
      new Set(canonicals).size,
      'All 11 routes must have unique canonical URLs',
    ).toBe(11);
    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-04 T1-2');
  });

  test('[PL-04] T1-3 Pre-rendered HTML includes valid JSON-LD (SoftwareApplication + FAQPage) and HTTP-200 og:image asset', async ({
    page,
    request,
    pageErrors,
    zeroEgress,
  }) => {
    const basePath = getBasePath();
    await gotoRoute(page, '/');

    // Verify og:image locally via zero-egress pathname mapping
    const ogImage = await page.evaluate(() =>
      (
        document
          .querySelector('meta[property="og:image"]')
          ?.getAttribute('content') ?? ''
      ).trim(),
    );
    expect(ogImage.length, 'Home page must define <meta property="og:image">').toBeGreaterThan(0);

    const localOgPath = mapOgImageToLocalPath(ogImage, basePath);
    const imgRes = await request.get(localOgPath);
    expect(
      imgRes.status(),
      `Local og:image asset "${localOgPath}" (from "${ogImage}") must return HTTP 200`,
    ).toBe(200);

    const contentType = (imgRes.headers()['content-type'] ?? '').toLowerCase();
    expect(
      contentType,
      `og:image Content-Type must be an image MIME type (got "${contentType}")`,
    ).toMatch(/^image\/(?:svg\+xml|png|jpeg|webp|avif|gif)/i);

    const imgBuf = await imgRes.body();
    expect(imgBuf.byteLength).toBeGreaterThan(100);
    if (contentType.includes('svg')) {
      expect(imgBuf.toString('utf8').toLowerCase()).toContain('<svg');
    } else if (contentType.includes('png')) {
      expect(imgBuf[0]).toBe(0x89);
      expect(imgBuf[1]).toBe(0x50);
      expect(imgBuf[2]).toBe(0x4e);
      expect(imgBuf[3]).toBe(0x47);
    }

    // Collect JSON-LD blocks on '/' and additional core routes if needed
    const jsonLdTypes = new Set<string>();
    let parsedBlocks = 0;

    const inspectJsonLdOnCurrentPage = async (routeLabel: string): Promise<void> => {
      const rawScripts = await page.evaluate(() =>
        Array.from(
          document.querySelectorAll('script[type="application/ld+json"]'),
        ).map((s) => (s.textContent ?? '').trim()),
      );
      for (const raw of rawScripts) {
        expect(
          raw.length,
          `Empty JSON-LD script block on ${routeLabel}`,
        ).toBeGreaterThan(0);
        const parsed = JSON.parse(raw) as unknown;
        parsedBlocks += 1;
        collectJsonLdTypes(parsed, jsonLdTypes);
      }
    };

    await inspectJsonLdOnCurrentPage('/');
    if (
      !jsonLdTypes.has('SoftwareApplication') ||
      !jsonLdTypes.has('FAQPage')
    ) {
      const secondaryRoutes = [
        '/redactrail/',
        '/pipeguard/',
        '/pricing/',
        '/docs/',
      ] as const;
      for (const r of secondaryRoutes) {
        await gotoRoute(page, r);
        await inspectJsonLdOnCurrentPage(r);
        if (
          jsonLdTypes.has('SoftwareApplication') &&
          jsonLdTypes.has('FAQPage')
        ) {
          break;
        }
      }
    }

    expect(parsedBlocks).toBeGreaterThanOrEqual(1);
    expect(
      jsonLdTypes.has('SoftwareApplication'),
      `Expected SoftwareApplication JSON-LD @type (found: [${[...jsonLdTypes].join(', ')}])`,
    ).toBe(true);
    expect(
      jsonLdTypes.has('FAQPage'),
      `Expected FAQPage JSON-LD @type (found: [${[...jsonLdTypes].join(', ')}])`,
    ).toBe(true);

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-04 T1-3');
  });

  test('[PL-04] T1-4 sitemap.xml includes all 11 routes and robots.txt references sitemap (both HTTP 200)', async ({
    request,
  }) => {
    const basePath = getBasePath();

    const sitemapUrl = resolveRoutePath('/sitemap.xml', basePath);
    const sitemapRes = await request.get(sitemapUrl);
    expect(sitemapRes.status(), `GET ${sitemapUrl}`).toBe(200);
    expect((sitemapRes.headers()['content-type'] ?? '').toLowerCase()).toMatch(
      /xml/i,
    );

    const sitemapXml = await sitemapRes.text();
    expect(sitemapXml).toContain('<urlset');
    expect(sitemapXml).toContain('</urlset>');

    const locs: string[] = [];
    const locRe = /<loc>([^<]+)<\/loc>/gi;
    let m: RegExpExecArray | null;
    while ((m = locRe.exec(sitemapXml)) !== null) {
      const val = m[1]?.trim();
      if (val) locs.push(val);
    }
    expect(locs.length).toBeGreaterThanOrEqual(11);

    const locPathnames = new Set<string>();
    for (const loc of locs) {
      const parsed = /^https?:\/\//i.test(loc)
        ? new URL(loc)
        : new URL(loc, 'http://127.0.0.1');
      locPathnames.add(normalizeTrailingSlash(parsed.pathname));
    }

    for (const route of SUITE_ROUTES) {
      const expectedRoutePath = normalizeTrailingSlash(
        resolveRoutePath(route, basePath),
      );
      const normalizedBare = normalizeTrailingSlash(route);
      const found =
        locPathnames.has(expectedRoutePath) ||
        (basePath === '/' && locPathnames.has(normalizedBare));
      expect(
        found,
        `sitemap.xml missing route "${expectedRoutePath}" (found: [${[...locPathnames].join(', ')}])`,
      ).toBe(true);
    }

    const robotsUrl = resolveRoutePath('/robots.txt', basePath);
    const robotsRes = await request.get(robotsUrl);
    expect(robotsRes.status(), `GET ${robotsUrl}`).toBe(200);
    expect(
      (robotsRes.headers()['content-type'] ?? '').toLowerCase(),
    ).toContain('text/plain');

    const robotsTxt = await robotsRes.text();
    expect(robotsTxt).toMatch(/^\s*User-agent:\s*\S+/im);
    expect(robotsTxt).not.toMatch(/^\s*Disallow:\s*\/\s*$/im);

    const sitemapLine = /^\s*Sitemap:\s*(\S+)\s*$/im.exec(robotsTxt);
    expect(
      sitemapLine,
      `robots.txt must declare a Sitemap: directive:\n${robotsTxt}`,
    ).not.toBeNull();
    const sitemapRef = sitemapLine?.[1] ?? '';
    expect(sitemapRef.endsWith('sitemap.xml')).toBe(true);
    if (basePath !== '/') {
      expect(sitemapRef).toContain(basePath);
    }
  });

  test('[PL-04] T1-5 Top nav (nav-home, nav-redactrail, nav-pipeguard, nav-pricing, nav-docs) navigates cleanly honoring E2E_BASE_PATH', async ({
    page,
    consoleErrors,
    pageErrors,
    zeroEgress,
  }) => {
    const basePath = getBasePath();
    await gotoRoute(page, '/');

    const navIds = [
      TEST_IDS.navHome,
      TEST_IDS.navRedactrail,
      TEST_IDS.navPipeguard,
      TEST_IDS.navPricing,
      TEST_IDS.navDocs,
    ] as const;

    for (const navId of navIds) {
      const link = page.getByTestId(navId);
      await expect(link).toBeVisible();
      const href = await link.getAttribute('href');
      if (href !== null && href.trim().length > 0) {
        expect(href).not.toContain('//');
        if (basePath !== '/' && href.startsWith('/')) {
          expect(href.startsWith(basePath)).toBe(true);
        }
      }
    }

    const navSteps = [
      {
        navId: TEST_IDS.navRedactrail,
        expectedRoute: '/redactrail/',
        readyTestId: TEST_IDS.rtInput,
      },
      {
        navId: TEST_IDS.navPipeguard,
        expectedRoute: '/pipeguard/',
        readyTestId: TEST_IDS.pgInput,
      },
      {
        navId: TEST_IDS.navPricing,
        expectedRoute: '/pricing/',
        readyTestId: TEST_IDS.pricingGrid,
      },
      {
        navId: TEST_IDS.navDocs,
        expectedRoute: '/docs/',
        readyTestId: null,
      },
      {
        navId: TEST_IDS.navHome,
        expectedRoute: '/',
        readyTestId: null,
      },
    ] as const;

    for (const step of navSteps) {
      const expectedPath = resolveRoutePath(step.expectedRoute, basePath);
      await page.getByTestId(step.navId).click();
      await expect
        .poll(
          () => matchesRoutePathname(new URL(page.url()).pathname, expectedPath),
          { timeout: 10_000 },
        )
        .toBe(true);

      const pathname = new URL(page.url()).pathname;
      expect(pathname.startsWith(basePath)).toBe(true);
      expect(pathname).not.toContain('//');

      if (step.readyTestId !== null) {
        await expect(page.getByTestId(step.readyTestId)).toBeVisible();
      } else {
        const bodyLen = (await page.locator('body').innerText()).trim().length;
        expect(bodyLen).toBeGreaterThanOrEqual(40);
      }
    }

    expect(consoleErrors).toHaveLength(0);
    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-04 T1-5');
  });
});

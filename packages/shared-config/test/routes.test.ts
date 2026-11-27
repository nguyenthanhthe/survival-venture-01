import { describe, expect, it } from 'vitest';
import {
  getRouteCanonicalUrl,
  getRouteMeta,
  isSuiteRoute,
  matchRouteMeta,
  ROUTE_SEO_META,
  SUITE_ROUTES,
} from '../src/index.js';

describe('@suite/config routes & SEO metadata', () => {
  it('defines the exact 11 SUITE_ROUTES matching PROJECT.md verbatim', () => {
    expect(SUITE_ROUTES).toEqual([
      '/',
      '/redactrail/',
      '/redactrail/har-sanitizer/',
      '/redactrail/ai-prompt-redactor/',
      '/redactrail/log-env-scrubber/',
      '/pipeguard/',
      '/pipeguard/github-actions-audit/',
      '/pipeguard/dockerfile-linter/',
      '/pipeguard/k8s-hardening/',
      '/pricing/',
      '/docs/',
    ]);
    for (const route of SUITE_ROUTES) {
      expect(route.startsWith('/')).toBe(true);
      expect(route.endsWith('/')).toBe(true);
    }
  });

  it('gives every route unique title, description, h1, ogTitle, valid OG asset, keywords, and >= 3 FAQs', () => {
    const titles = new Set<string>();
    const descriptions = new Set<string>();
    const h1s = new Set<string>();
    const ogTitles = new Set<string>();

    for (const route of SUITE_ROUTES) {
      const meta = ROUTE_SEO_META[route];
      expect(meta).toBeDefined();
      expect(getRouteMeta(route)).toBe(meta);
      expect(meta.route).toBe(route);
      expect(meta.title.trim().length).toBeGreaterThan(10);
      expect(meta.description.trim().length).toBeGreaterThan(30);
      expect(meta.h1.trim().length).toBeGreaterThan(10);
      expect(meta.ogTitle.trim().length).toBeGreaterThan(10);
      expect(meta.ogDescription.trim().length).toBeGreaterThan(20);
      expect(meta.ogImagePath.startsWith('/og/')).toBe(true);
      expect(meta.keywords.length).toBeGreaterThanOrEqual(3);
      expect(meta.faqItems.length).toBeGreaterThanOrEqual(3);

      for (const faq of meta.faqItems) {
        expect(faq.question.trim().length).toBeGreaterThan(10);
        expect(faq.answer.trim().length).toBeGreaterThan(20);
      }

      titles.add(meta.title);
      descriptions.add(meta.description);
      h1s.add(meta.h1);
      ogTitles.add(meta.ogTitle);
    }

    expect(titles.size).toBe(11);
    expect(descriptions.size).toBe(11);
    expect(h1s.size).toBe(11);
    expect(ogTitles.size).toBe(11);
  });

  it('validates route membership strictly via isSuiteRoute', () => {
    for (const route of SUITE_ROUTES) {
      expect(isSuiteRoute(route)).toBe(true);
    }
    expect(isSuiteRoute('/unknown/')).toBe(false);
    expect(isSuiteRoute('/redactrail')).toBe(false);
  });

  it('matches browser pathnames with or without trailing slash and under custom basePath', () => {
    expect(matchRouteMeta('/survival-venture-01/redactrail')?.route).toBe('/redactrail/');
    expect(matchRouteMeta('/survival-venture-01/redactrail/')?.route).toBe('/redactrail/');
    expect(matchRouteMeta('/survival-venture-01')?.route).toBe('/');
    expect(matchRouteMeta('/pipeguard/k8s-hardening', '/')?.route).toBe(
      '/pipeguard/k8s-hardening/',
    );
    expect(matchRouteMeta('/survival-venture-01/does-not-exist/')).toBeUndefined();
    expect(matchRouteMeta('/survival-venture-01/%2e/docs/', '/survival-venture-01/')?.route).toBe(
      '/docs/',
    );
    expect(
      matchRouteMeta('/survival-venture-01/%2e%2e/evil', '/survival-venture-01/'),
    ).toBeUndefined();
  });

  it('builds clean canonical URLs for every route', () => {
    expect(
      getRouteCanonicalUrl('/docs/', 'https://nguyenthanhthe.github.io', '/survival-venture-01/'),
    ).toBe('https://nguyenthanhthe.github.io/survival-venture-01/docs/');
    expect(getRouteCanonicalUrl('/docs/', 'https://zeroegress.pages.dev', '/')).toBe(
      'https://zeroegress.pages.dev/docs/',
    );
  });
});

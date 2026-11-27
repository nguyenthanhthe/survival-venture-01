import { describe, expect, it } from 'vitest';
import {
  buildFaqPageJsonLd,
  buildSoftwareApplicationJsonLd,
  parseOriginAndBase,
  serializeJsonLd,
  SUITE_ROUTES,
} from '../src/index.js';

describe('@suite/config JSON-LD builders', () => {
  it('parses origin and basePath uniformly with or without trailing slash', () => {
    expect(parseOriginAndBase('https://nguyenthanhthe.github.io/survival-venture-01/')).toEqual({
      origin: 'https://nguyenthanhthe.github.io',
      basePath: '/survival-venture-01/',
    });
    expect(parseOriginAndBase('https://nguyenthanhthe.github.io/survival-venture-01')).toEqual({
      origin: 'https://nguyenthanhthe.github.io',
      basePath: '/survival-venture-01/',
    });
    expect(parseOriginAndBase('https://zeroegress.pages.dev')).toEqual({
      origin: 'https://zeroegress.pages.dev',
      basePath: '/',
    });
    expect(parseOriginAndBase('https://nguyenthanhthe.github.io/survival-venture-01/%2e%2e/')).toEqual({
      origin: 'https://nguyenthanhthe.github.io',
      basePath: '/',
    });
    expect(parseOriginAndBase('http://localhost:4173/survival-venture-01/')).toEqual({
      origin: 'http://localhost:4173',
      basePath: '/survival-venture-01/',
    });
    expect(() => parseOriginAndBase('javascript:alert(1)')).toThrow(TypeError);
    expect(() => parseOriginAndBase('file:///etc/passwd')).toThrow(TypeError);
    expect(() => parseOriginAndBase('data:text/html,hi')).toThrow(TypeError);
  });

  it('builds valid SoftwareApplication JSON-LD for all 11 routes in both oss-demo and commercial modes', () => {
    const origins = [
      'https://nguyenthanhthe.github.io/survival-venture-01/',
      'https://zeroegress.pages.dev',
    ];

    for (const originBase of origins) {
      for (const route of SUITE_ROUTES) {
        const ossDoc = buildSoftwareApplicationJsonLd(route, originBase);
        expect(ossDoc['@context']).toBe('https://schema.org');
        expect(ossDoc['@type']).toBe('SoftwareApplication');
        expect(typeof ossDoc.url).toBe('string');
        expect(typeof ossDoc.image).toBe('string');
        expect((ossDoc.url as string).replace(/^https:\/\//, '')).not.toContain('//');
        expect((ossDoc.image as string).replace(/^https:\/\//, '')).not.toContain('//');
        expect(ossDoc.isAccessibleForFree).toBe(true);
        const ossOffers = ossDoc.offers as Array<Record<string, unknown>>;
        expect(ossOffers).toHaveLength(1);
        expect(ossOffers[0]?.price).toBe('0');

        const commercialDoc = buildSoftwareApplicationJsonLd(route, originBase, {
          mode: 'commercial',
        });
        const commOffers = commercialDoc.offers as Array<Record<string, unknown>>;
        expect(commOffers.length).toBe(3);
        expect(commOffers[0]?.price).toBe('0');
        expect(Number(commOffers[1]?.price)).toBeGreaterThan(0);
        expect(Number(commOffers[2]?.price)).toBeGreaterThan(Number(commOffers[1]?.price));
      }
    }
  });

  it('builds valid FAQPage JSON-LD with >= 3 questions for every route', () => {
    for (const route of SUITE_ROUTES) {
      const faqDoc = buildFaqPageJsonLd(route);
      expect(faqDoc['@context']).toBe('https://schema.org');
      expect(faqDoc['@type']).toBe('FAQPage');
      const mainEntity = faqDoc.mainEntity as Array<Record<string, unknown>>;
      expect(mainEntity.length).toBeGreaterThanOrEqual(3);
      for (const entry of mainEntity) {
        expect(entry['@type']).toBe('Question');
        expect(typeof entry.name).toBe('string');
        const answer = entry.acceptedAnswer as Record<string, unknown>;
        expect(answer['@type']).toBe('Answer');
        expect(typeof answer.text).toBe('string');
      }
    }
  });

  it('escapes HTML script breakout characters and Unicode line separators cleanly in serializeJsonLd', () => {
    const payload = {
      name: '</script><script>alert("xss")</script>',
      notes: 'A & B > C < D \u2028 line \u2029 para',
    };
    const serialized = serializeJsonLd(payload);
    expect(serialized).not.toContain('</script>');
    expect(serialized).not.toContain('<');
    expect(serialized).not.toContain('>');
    expect(serialized).not.toContain('&');
    expect(serialized).not.toContain('\u2028');
    expect(serialized).not.toContain('\u2029');
    expect(JSON.parse(serialized)).toEqual(payload);
  });
});

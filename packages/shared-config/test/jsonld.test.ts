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

  it('rejects backslash authority confusion, embedded credentials, and query/fragment smuggling in parseOriginAndBase and buildSoftwareApplicationJsonLd', () => {
    const malformedUrls = [
      // Backslash authority confusion & path backslashes
      'https://evil.com\\@good.com',
      'https://evil.com\\@nguyenthanhthe.github.io/survival-venture-01/',
      'https://zeroegress.pages.dev\\sub',
      // Embedded credentials
      'https://user:pass@host',
      'https://@host',
      'https://user@host/sub',
      'https://:pass@host/sub',
      // Query & fragment smuggling
      'https://host?q=1',
      'https://host?',
      'https://host/sub#frag',
      'https://host#',
      'https://host/sub?a=1#b',
      // Non-http(s) and malformed origins
      '',
      '   ',
      'not-a-url',
      'ftp://example.com',
      'blob:https://zeroegress.pages.dev/1',
      '//cdn.example.com',
    ] as const;

    for (const badUrl of malformedUrls) {
      expect(() => parseOriginAndBase(badUrl)).toThrow(TypeError);
      expect(() => buildSoftwareApplicationJsonLd('/', badUrl)).toThrow(TypeError);
    }
  });

  it('rejects all 30 non-whitespace C0/DEL control bytes (0x00..0x08, 0x0b..0x0c, 0x0e..0x1f, 0x7f) in path, host, and leading positions', () => {
    const disallowedControlBytes: readonly number[] = [
      ...Array.from({ length: 0x09 }, (_, i) => i), // 0x00..0x08
      0x0b,
      0x0c,
      ...Array.from({ length: 0x12 }, (_, i) => 0x0e + i), // 0x0e..0x1f
      0x7f,
    ];
    expect(disallowedControlBytes).toHaveLength(30);

    // Explicit C1-Iter4-F1 vectors
    for (const explicit of [
      'https://host/sub\u0000a/',
      'https://host/sub\u0007a/',
      'https://host/sub\u007fa/',
    ]) {
      expect(() => parseOriginAndBase(explicit)).toThrow(TypeError);
      expect(() => buildSoftwareApplicationJsonLd('/', explicit)).toThrow(TypeError);
    }

    for (const byte of disallowedControlBytes) {
      const ch = String.fromCharCode(byte);
      const vectors = [
        `https://host/sub${ch}a/`,
        `https://host${ch}/sub/`,
        `${ch}https://host/sub/`,
      ];
      for (const vector of vectors) {
        expect(() => parseOriginAndBase(vector)).toThrow(TypeError);
        expect(() => buildSoftwareApplicationJsonLd('/', vector)).toThrow(TypeError);
      }
    }
  });

  it('rejects non-ASCII Unicode whitespace and non-string runtime inputs while preserving valid ASCII-space-padded origin+base URLs', () => {
    const unicodeWhitespaceUrls = [
      '\u00a0https://host/sub',
      '\ufeffhttps://host/sub',
      '\u2000https://host/sub',
      '\u2028https://host/sub',
      '\u2029https://host/sub',
      '\u3000https://host/sub',
      '\u1680https://host/sub',
    ] as const;

    for (const badUrl of unicodeWhitespaceUrls) {
      expect(() => parseOriginAndBase(badUrl)).toThrow(TypeError);
      expect(() => buildSoftwareApplicationJsonLd('/', badUrl)).toThrow(TypeError);
    }

    const nonStringInputs: readonly unknown[] = [null, undefined, 123, {}, Object.create(null)];
    for (const badInput of nonStringInputs) {
      expect(() => parseOriginAndBase(badInput as string)).toThrow(TypeError);
      expect(() => buildSoftwareApplicationJsonLd('/', badInput as string)).toThrow(TypeError);
    }

    // Valid inputs preserved including ASCII-space padding via WHATWG URL preprocessing
    expect(parseOriginAndBase('  https://zeroegress.pages.dev/  ')).toEqual({
      origin: 'https://zeroegress.pages.dev',
      basePath: '/',
    });
    expect(parseOriginAndBase('  https://nguyenthanhthe.github.io/survival-venture-01/  ')).toEqual(
      {
        origin: 'https://nguyenthanhthe.github.io',
        basePath: '/survival-venture-01/',
      },
    );
    expect(parseOriginAndBase('https://zeroegress.pages.dev\r\n/')).toEqual({
      origin: 'https://zeroegress.pages.dev',
      basePath: '/',
    });
    expect(
      buildSoftwareApplicationJsonLd('/redactrail/', '  https://zeroegress.pages.dev/  ').url,
    ).toBe('https://zeroegress.pages.dev/redactrail/');
    expect(
      buildSoftwareApplicationJsonLd(
        '/redactrail/',
        'https://nguyenthanhthe.github.io/survival-venture-01/%2e%2e/',
      ).url,
    ).toBe('https://nguyenthanhthe.github.io/redactrail/');
  });
});

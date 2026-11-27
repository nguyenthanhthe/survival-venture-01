import { describe, expect, it } from 'vitest';
import {
  buildCanonicalUrl,
  DEFAULT_BASE_PATH,
  matchRouteMeta,
  normalizeBasePath,
  stripBase,
  SUITE_ROUTES,
  withBase,
} from '../src/index.js';

describe('@suite/config basePath helpers', () => {
  describe('normalizeBasePath', () => {
    it('normalizes empty, whitespace, and root-slash inputs to "/"', () => {
      expect(normalizeBasePath(undefined)).toBe('/');
      expect(normalizeBasePath('')).toBe('/');
      expect(normalizeBasePath('   ')).toBe('/');
      expect(normalizeBasePath('/')).toBe('/');
      expect(normalizeBasePath('///')).toBe('/');
    });

    it('ensures leading and trailing slash and collapses repeated slashes', () => {
      expect(normalizeBasePath('survival-venture-01')).toBe('/survival-venture-01/');
      expect(normalizeBasePath('/survival-venture-01')).toBe('/survival-venture-01/');
      expect(normalizeBasePath('/survival-venture-01/')).toBe('/survival-venture-01/');
      expect(normalizeBasePath('///survival-venture-01///')).toBe('/survival-venture-01/');
      expect(normalizeBasePath('//a//b')).toBe('/a/b/');
    });
  });

  describe('withBase', () => {
    it('prefixes relative and root-relative paths under /survival-venture-01/', () => {
      expect(withBase('', DEFAULT_BASE_PATH)).toBe('/survival-venture-01/');
      expect(withBase('/', DEFAULT_BASE_PATH)).toBe('/survival-venture-01/');
      expect(withBase('/redactrail/', DEFAULT_BASE_PATH)).toBe('/survival-venture-01/redactrail/');
      expect(withBase('redactrail/', DEFAULT_BASE_PATH)).toBe('/survival-venture-01/redactrail/');
      expect(withBase('/redactrail/?a=1', DEFAULT_BASE_PATH)).toBe(
        '/survival-venture-01/redactrail/?a=1',
      );
      expect(withBase('/redactrail/#sample=har', DEFAULT_BASE_PATH)).toBe(
        '/survival-venture-01/redactrail/#sample=har',
      );
      expect(withBase('/redactrail/?a=1#sample=har', DEFAULT_BASE_PATH)).toBe(
        '/survival-venture-01/redactrail/?a=1#sample=har',
      );
      expect(withBase('?a=1', DEFAULT_BASE_PATH)).toBe('/survival-venture-01/?a=1');
      expect(withBase('/#sample=har', DEFAULT_BASE_PATH)).toBe('/survival-venture-01/#sample=har');
      expect(withBase('#sample=har', DEFAULT_BASE_PATH)).toBe('#sample=har');
    });

    it('handles root basePath "/" cleanly', () => {
      expect(withBase('', '/')).toBe('/');
      expect(withBase('/', '/')).toBe('/');
      expect(withBase('/pipeguard/', '/')).toBe('/pipeguard/');
      expect(withBase('pipeguard/', '/')).toBe('/pipeguard/');
      expect(withBase('?foo=bar', '/')).toBe('/?foo=bar');
      expect(withBase('/#hash', '/')).toBe('/#hash');
      expect(withBase('#hash', '/')).toBe('#hash');
    });

    it('is idempotent for already-prefixed paths without double-prefixing', () => {
      expect(withBase('/survival-venture-01', DEFAULT_BASE_PATH)).toBe('/survival-venture-01/');
      expect(withBase('/survival-venture-01/', DEFAULT_BASE_PATH)).toBe('/survival-venture-01/');
      expect(withBase('/survival-venture-01/docs/?x=1#y', DEFAULT_BASE_PATH)).toBe(
        '/survival-venture-01/docs/?x=1#y',
      );
    });

    it('does not confuse false-prefix lookalikes with the base path', () => {
      expect(withBase('/survival-venture-01-extra/', DEFAULT_BASE_PATH)).toBe(
        '/survival-venture-01/survival-venture-01-extra/',
      );
    });

    it('normalizes repeated slashes without misclassifying them as protocol-relative URLs', () => {
      expect(withBase('//', DEFAULT_BASE_PATH)).toBe('/survival-venture-01/');
      expect(withBase('///', DEFAULT_BASE_PATH)).toBe('/survival-venture-01/');
      expect(withBase('////', DEFAULT_BASE_PATH)).toBe('/survival-venture-01/');
      expect(withBase('///docs/', DEFAULT_BASE_PATH)).toBe('/survival-venture-01/docs/');
      expect(withBase('///docs/?q=1#top', DEFAULT_BASE_PATH)).toBe(
        '/survival-venture-01/docs/?q=1#top',
      );
      expect(withBase('//?a=1', DEFAULT_BASE_PATH)).toBe('/survival-venture-01/?a=1');
      expect(withBase('//#hash', DEFAULT_BASE_PATH)).toBe('/survival-venture-01/#hash');
      expect(withBase('///', '/')).toBe('/');
      expect(withBase('///docs/', '/')).toBe('/docs/');
    });

    it('collapses dot segments safely so internal paths cannot escape basePath', () => {
      expect(withBase('/survival-venture-01/../evil', DEFAULT_BASE_PATH)).toBe(
        '/survival-venture-01/evil',
      );
      expect(withBase('/survival-venture-01/../../etc/passwd', DEFAULT_BASE_PATH)).toBe(
        '/survival-venture-01/etc/passwd',
      );
      expect(withBase('/survival-venture-01/docs/../pricing/', DEFAULT_BASE_PATH)).toBe(
        '/survival-venture-01/pricing/',
      );
      expect(withBase('/survival-venture-01/./docs/', DEFAULT_BASE_PATH)).toBe(
        '/survival-venture-01/docs/',
      );
      expect(withBase('/survival-venture-01/..', DEFAULT_BASE_PATH)).toBe('/survival-venture-01/');
      expect(normalizeBasePath('/a/b/../c/')).toBe('/a/c/');
      expect(normalizeBasePath('/../')).toBe('/');
    });

    it('leaves external and special schemes untouched', () => {
      expect(withBase('https://github.com/a', DEFAULT_BASE_PATH)).toBe('https://github.com/a');
      expect(withBase('http://example.com', DEFAULT_BASE_PATH)).toBe('http://example.com');
      expect(withBase('mailto:dev@example.com', DEFAULT_BASE_PATH)).toBe('mailto:dev@example.com');
      expect(withBase('tel:+1234567890', DEFAULT_BASE_PATH)).toBe('tel:+1234567890');
      expect(withBase('data:image/svg+xml,<svg/>', DEFAULT_BASE_PATH)).toBe(
        'data:image/svg+xml,<svg/>',
      );
      expect(withBase('//cdn.example.com/x.js', DEFAULT_BASE_PATH)).toBe('//cdn.example.com/x.js');
    });
  });

  describe('stripBase', () => {
    it('strips deployment base path, collapses dot segments, and preserves false-prefix lookalikes', () => {
      expect(stripBase('/survival-venture-01', DEFAULT_BASE_PATH)).toBe('/');
      expect(stripBase('/survival-venture-01/', DEFAULT_BASE_PATH)).toBe('/');
      expect(stripBase('/survival-venture-01/redactrail/', DEFAULT_BASE_PATH)).toBe('/redactrail/');
      expect(stripBase('/survival-venture-01-extra/', DEFAULT_BASE_PATH)).toBe(
        '/survival-venture-01-extra/',
      );
      expect(stripBase('/survival-venture-01/../evil', DEFAULT_BASE_PATH)).toBe('/evil');
      expect(stripBase('/survival-venture-01/docs/../pricing/', DEFAULT_BASE_PATH)).toBe(
        '/pricing/',
      );
      expect(stripBase('/survival-venture-01/../../etc/passwd', DEFAULT_BASE_PATH)).toBe(
        '/etc/passwd',
      );
      expect(stripBase('/docs/', '/')).toBe('/docs/');
    });
  });

  describe('buildCanonicalUrl', () => {
    it('builds canonical URLs without double slashes for root and subpath origins', () => {
      expect(
        buildCanonicalUrl('/redactrail/', 'https://nguyenthanhthe.github.io', '/survival-venture-01/'),
      ).toBe('https://nguyenthanhthe.github.io/survival-venture-01/redactrail/');
      expect(
        buildCanonicalUrl('/redactrail/', 'https://nguyenthanhthe.github.io///', '/survival-venture-01'),
      ).toBe('https://nguyenthanhthe.github.io/survival-venture-01/redactrail/');
      expect(buildCanonicalUrl('/pricing/', 'https://zeroegress.pages.dev/', '/')).toBe(
        'https://zeroegress.pages.dev/pricing/',
      );
      expect(buildCanonicalUrl('/', 'https://zeroegress.pages.dev', '/')).toBe(
        'https://zeroegress.pages.dev/',
      );
    });

    it('handles repeated slashes, dot segments, and bare fragments cleanly while rejecting external/protocol-relative routes', () => {
      expect(
        buildCanonicalUrl('///', 'https://nguyenthanhthe.github.io', DEFAULT_BASE_PATH),
      ).toBe('https://nguyenthanhthe.github.io/survival-venture-01/');
      expect(
        buildCanonicalUrl('///docs/', 'https://nguyenthanhthe.github.io', DEFAULT_BASE_PATH),
      ).toBe('https://nguyenthanhthe.github.io/survival-venture-01/docs/');
      expect(
        buildCanonicalUrl('#hash-only', 'https://nguyenthanhthe.github.io', DEFAULT_BASE_PATH),
      ).toBe('https://nguyenthanhthe.github.io/survival-venture-01/#hash-only');
      expect(buildCanonicalUrl('#hash-only', 'https://zeroegress.pages.dev/', '/')).toBe(
        'https://zeroegress.pages.dev/#hash-only',
      );
      expect(
        buildCanonicalUrl(
          '/survival-venture-01/../evil',
          'https://nguyenthanhthe.github.io',
          DEFAULT_BASE_PATH,
        ),
      ).toBe('https://nguyenthanhthe.github.io/survival-venture-01/evil');

      expect(() =>
        buildCanonicalUrl('https://evil.com', 'https://nguyenthanhthe.github.io', DEFAULT_BASE_PATH),
      ).toThrow(TypeError);
      expect(() =>
        buildCanonicalUrl(
          '//cdn.example.com',
          'https://nguyenthanhthe.github.io',
          DEFAULT_BASE_PATH,
        ),
      ).toThrow(TypeError);
      expect(() =>
        buildCanonicalUrl(
          'javascript:alert(1)',
          'https://nguyenthanhthe.github.io',
          DEFAULT_BASE_PATH,
        ),
      ).toThrow(TypeError);
    });

    it('neutralizes WHATWG backslash and ASCII control-character URL differentials across withBase, stripBase, normalizeBasePath, and buildCanonicalUrl', () => {
      const originB = 'https://zeroegress.pages.dev';
      const originA = 'https://nguyenthanhthe.github.io';

      // Backslash protocol-relative bypasses neutralized to on-origin single-slash paths
      for (const raw of ['/\\evil.com', '\\\\evil.com', '///\\evil.com', '\\/evil.com', '//\\evil.com']) {
        const resolved = withBase(raw, '/');
        expect(resolved).toBe('/evil.com');
        expect(new URL(resolved, `${originB}/`).href).toBe(`${originB}/evil.com`);
      }

      // ASCII tab/LF/CR/C0/DEL stripping before classification prevents domain confusion (https://docs/)
      for (const raw of [
        '///\t/docs/',
        '///\n/docs/',
        '///\r/docs/',
        '///\u0000/docs/',
        '///\u007f/docs/',
      ]) {
        const resolved = withBase(raw, '/');
        expect(resolved).toBe('/docs/');
        expect(new URL(resolved, `${originB}/`).href).toBe(`${originB}/docs/`);
      }

      // Backslash dot-segment traversal clamped safely inside basePath
      expect(withBase('/survival-venture-01/..\\..\\evil', DEFAULT_BASE_PATH)).toBe(
        '/survival-venture-01/evil',
      );
      expect(stripBase('/survival-venture-01/..\\..\\evil', DEFAULT_BASE_PATH)).toBe('/evil');
      expect(normalizeBasePath('/\t/survival-venture-01\\')).toBe('/survival-venture-01/');
      expect(normalizeBasePath('\\\\')).toBe('/');

      // buildCanonicalUrl clamps backslash dot segments and strips origin control chars
      expect(
        buildCanonicalUrl('/survival-venture-01/..\\..\\evil', originA, DEFAULT_BASE_PATH),
      ).toBe('https://nguyenthanhthe.github.io/survival-venture-01/evil');
      expect(buildCanonicalUrl('/docs/', `${originB}\r\n/`, '/')).toBe(
        'https://zeroegress.pages.dev/docs/',
      );

      // buildCanonicalUrl rejects control-char obfuscated and WHATWG backslash protocol-relative URLs
      for (const malicious of [
        '//\tcdn.example.com',
        '//\ncdn.example.com',
        '//\rcdn.example.com',
        'java\tscript:alert(1)',
        'java\nscript:alert(1)',
        '/\\evil.com',
        '\\\\evil.com',
        '\\/evil.com',
        '/\t\\evil.com',
        '\\\n\\evil.com',
      ]) {
        expect(() => buildCanonicalUrl(malicious, originB, '/')).toThrow(TypeError);
        expect(() => buildCanonicalUrl(malicious, originA, DEFAULT_BASE_PATH)).toThrow(TypeError);
      }
    });
  });

  describe('property-based WHATWG URL invariants', () => {
    const ORIGIN_OSS = 'https://nguyenthanhthe.github.io';
    const ORIGIN_COMMERCIAL = 'https://zeroegress.pages.dev';
    const DEPLOY_TARGETS: ReadonlyArray<readonly [origin: string, base: string]> = [
      [ORIGIN_COMMERCIAL, '/'],
      [ORIGIN_OSS, DEFAULT_BASE_PATH],
    ];
    // eslint-disable-next-line no-control-regex
    const HAS_ASCII_CONTROL_RE = /[\u0000-\u001f\u007f]/;

    it('sweeps all 33 ASCII control bytes (0x00..0x1f, 0x7f) and Unicode whitespace across obfuscated host/scheme templates without escaping origin or basePath', () => {
      const controlBytes: readonly number[] = [
        ...Array.from({ length: 0x20 }, (_, i) => i),
        0x7f,
      ];
      expect(controlBytes).toHaveLength(33);

      for (const byte of controlBytes) {
        const ch = String.fromCharCode(byte);
        const inputs = [
          `/${ch}/evil.com`,
          `java${ch}script:alert(1)`,
          `h${ch}ttps://evil.com`,
          `//${ch}evil.com`,
          `${ch}https://evil.com`,
          `/${ch}/docs/`,
          `${ch}//evil.com`,
          `/${ch}\\evil.com`,
        ];

        for (const inp of inputs) {
          for (const [origin, base] of DEPLOY_TARGETS) {
            const out = withBase(inp, base);
            expect(out).not.toMatch(HAS_ASCII_CONTROL_RE);

            const resolvedFromOrigin = new URL(out, origin);
            expect(resolvedFromOrigin.origin).toBe(origin);
            expect(resolvedFromOrigin.pathname.startsWith(base)).toBe(true);

            const resolvedFromDoc = new URL(out, `${origin}${base}`);
            expect(resolvedFromDoc.origin).toBe(origin);
            expect(resolvedFromDoc.pathname.startsWith(base)).toBe(true);

            expect(() => buildCanonicalUrl(inp, origin, base)).toThrow(TypeError);
          }
        }
      }

      // Guard against JS .trim() vs WHATWG whitespace differential (U+00A0, U+1680, U+2000, U+2028, U+2029, U+3000, U+FEFF)
      for (const ws of ['\u00a0', '\u1680', '\u2000', '\u2028', '\u2029', '\u3000', '\ufeff']) {
        for (const tail of ['https://evil.com', 'javascript:alert(1)', '//evil.com']) {
          for (const [origin, base] of DEPLOY_TARGETS) {
            const input = `${ws}${tail}`;
            const out = withBase(input, base);
            const resolved = new URL(out, origin);
            expect(resolved.origin).toBe(origin);
            expect(resolved.pathname.startsWith(base)).toBe(true);
            expect(out).not.toBe(tail);
            expect(() => buildCanonicalUrl(input, origin, base)).toThrow(TypeError);
          }
        }
      }
    });

    it('sweeps all 28 slash/backslash prefix permutations (lengths 2..4) plus len-5 backtracking traps for withBase containment and buildCanonicalUrl TypeError enforcement', () => {
      const prefixes28: readonly string[] = [2, 3, 4].flatMap((len) =>
        Array.from({ length: 1 << len }, (_, mask) =>
          Array.from({ length: len }, (_, bit) =>
            (mask & (1 << (len - 1 - bit))) !== 0 ? '\\' : '/',
          ).join(''),
        ),
      );
      expect(prefixes28).toHaveLength(28);
      for (const required of [
        '//',
        '/\\',
        '\\/',
        '\\\\',
        '///',
        '//\\',
        '/\\\\',
        '\\\\\\',
        '\\//',
        '\\\\/',
        '///\\',
        '////',
      ]) {
        expect(prefixes28).toContain(required);
      }

      for (const prefix of prefixes28) {
        const withHost = `${prefix}evil.com`;

        for (const [origin, base] of DEPLOY_TARGETS) {
          // Bare prefix, query-only, and hash-only forms collapse safely onto base
          expect(withBase(prefix, base)).toBe(base);
          expect(withBase(`${prefix}?a=1`, base)).toBe(`${base}?a=1`);
          expect(withBase(`${prefix}#hash`, base)).toBe(`${base}#hash`);

          // Prefix + host in withBase:
          // - Exact '//' is a valid RFC 3986 protocol-relative external URL (matches //cdn.example.com/x.js)
          // - All other 27 prefixes (25 backslash-containing + '///' + '////') stay strictly on-origin inside base
          const out = withBase(withHost, base);
          if (prefix === '//') {
            expect(out).toBe('//evil.com');
          } else {
            expect(out).toBe(`${base}evil.com`);
            const resolved = new URL(out, `${origin}${base}`);
            expect(resolved.origin).toBe(origin);
            expect(resolved.pathname).toBe(`${base}evil.com`);
            expect(resolved.pathname.startsWith(base)).toBe(true);
          }

          // Prefix + host in buildCanonicalUrl:
          // - Pure 3+ forward slashes ('///', '////') with zero backslashes preserve existing ///docs/ contract
          // - All other 26 prefixes ('//' + all 25 backslash-containing permutations) MUST throw TypeError
          if (prefix === '///' || prefix === '////') {
            const canon = buildCanonicalUrl(withHost, origin, base);
            expect(canon).toBe(`${origin}${base}evil.com`);
            const parsed = new URL(canon);
            expect(parsed.origin).toBe(origin);
            expect(parsed.pathname).toBe(`${base}evil.com`);
          } else {
            expect(() => buildCanonicalUrl(withHost, origin, base)).toThrow(TypeError);
          }
        }
      }

      // Length-5 backslash backtracking traps & whitespace-after-slashes traps
      for (const [origin, base] of DEPLOY_TARGETS) {
        for (const trap of ['////\\evil.com', '/// \\evil.com', '\\\\\\evil.com', '//?a=1', '//#hash']) {
          const out = withBase(trap, base);
          const resolved = new URL(out, `${origin}${base}`);
          expect(resolved.origin).toBe(origin);
          expect(resolved.pathname.startsWith(base)).toBe(true);
        }
        expect(() => buildCanonicalUrl('////\\evil.com', origin, base)).toThrow(TypeError);
        expect(() => buildCanonicalUrl('/// \\evil.com', origin, base)).toThrow(TypeError);
        expect(buildCanonicalUrl('//?a=1', origin, base)).toBe(`${origin}${base}?a=1`);
        expect(buildCanonicalUrl('//#hash', origin, base)).toBe(`${origin}${base}#hash`);
      }
    });

    it('sweeps WHATWG §4.3 percent-encoded dot-segments across withBase, stripBase, normalizeBasePath, buildCanonicalUrl, and matchRouteMeta', () => {
      const singleDotVariants = ['.', '%2e', '%2E'] as const;
      const doubleDotVariants = [
        '..',
        '.%2e',
        '.%2E',
        '%2e.',
        '%2E.',
        '%2e%2e',
        '%2e%2E',
        '%2E%2e',
        '%2E%2E',
      ] as const;

      for (const s of singleDotVariants) {
        const docsPath = `/survival-venture-01/${s}/docs/`;
        expect(withBase(docsPath, DEFAULT_BASE_PATH)).toBe('/survival-venture-01/docs/');
        expect(stripBase(docsPath, DEFAULT_BASE_PATH)).toBe('/docs/');
        expect(normalizeBasePath(`/survival-venture-01/${s}/`)).toBe('/survival-venture-01/');
        expect(buildCanonicalUrl(docsPath, ORIGIN_OSS, DEFAULT_BASE_PATH)).toBe(
          `${ORIGIN_OSS}/survival-venture-01/docs/`,
        );
        expect(matchRouteMeta(docsPath, DEFAULT_BASE_PATH)?.route).toBe('/docs/');
        expect(matchRouteMeta(`/survival-venture-01/${s}/redactrail`, DEFAULT_BASE_PATH)?.route).toBe(
          '/redactrail/',
        );
        expect(withBase(`/survival-venture-01/${s}`, DEFAULT_BASE_PATH)).toBe(
          '/survival-venture-01/',
        );
      }

      for (const d of doubleDotVariants) {
        const escapePath = `/survival-venture-01/${d}/evil`;
        const wb = withBase(escapePath, DEFAULT_BASE_PATH);
        expect(wb).toBe('/survival-venture-01/evil');
        const resolvedWb = new URL(wb, `${ORIGIN_OSS}${DEFAULT_BASE_PATH}`);
        expect(resolvedWb.origin).toBe(ORIGIN_OSS);
        expect(resolvedWb.pathname).toBe('/survival-venture-01/evil');
        expect(resolvedWb.pathname.startsWith(DEFAULT_BASE_PATH)).toBe(true);

        expect(stripBase(escapePath, DEFAULT_BASE_PATH)).toBe('/evil');
        expect(matchRouteMeta(escapePath, DEFAULT_BASE_PATH)).toBeUndefined();

        const canon = buildCanonicalUrl(escapePath, ORIGIN_OSS, DEFAULT_BASE_PATH);
        expect(canon).toBe(`${ORIGIN_OSS}/survival-venture-01/evil`);
        expect(new URL(canon).pathname).toBe('/survival-venture-01/evil');

        expect(normalizeBasePath(`/survival-venture-01/${d}/`)).toBe('/');
        expect(normalizeBasePath(`/survival-venture-01/${d}`)).toBe('/');
        expect(normalizeBasePath(`/a/b/${d}/c/`)).toBe('/a/c/');
        expect(withBase(`/survival-venture-01/${d}`, DEFAULT_BASE_PATH)).toBe(
          '/survival-venture-01/',
        );

        const siblingPath = `/survival-venture-01/docs/${d}/pricing/`;
        expect(withBase(siblingPath, DEFAULT_BASE_PATH)).toBe('/survival-venture-01/pricing/');
        expect(stripBase(siblingPath, DEFAULT_BASE_PATH)).toBe('/pricing/');
        expect(matchRouteMeta(siblingPath, DEFAULT_BASE_PATH)?.route).toBe('/pricing/');
        expect(buildCanonicalUrl(siblingPath, ORIGIN_OSS, DEFAULT_BASE_PATH)).toBe(
          `${ORIGIN_OSS}/survival-venture-01/pricing/`,
        );
      }

      // Nested, mixed-case, backslash-mixed, and query/hash combinations
      const nestedEscapes = [
        '/survival-venture-01/a/%2e%2e/%2e%2e/evil',
        '/survival-venture-01/a/%2E%2e/.%2E/evil',
        '/survival-venture-01/a/b/%2e./.%2e/%2E%2E/evil',
        '/survival-venture-01/%2e%2e\\evil',
        '/survival-venture-01\\%2e%2e\\evil',
      ];
      for (const nested of nestedEscapes) {
        expect(withBase(nested, DEFAULT_BASE_PATH)).toBe('/survival-venture-01/evil');
        expect(stripBase(nested, DEFAULT_BASE_PATH)).toBe('/evil');
        expect(matchRouteMeta(nested, DEFAULT_BASE_PATH)).toBeUndefined();
        expect(buildCanonicalUrl(nested, ORIGIN_OSS, DEFAULT_BASE_PATH)).toBe(
          `${ORIGIN_OSS}/survival-venture-01/evil`,
        );
      }

      expect(withBase('/survival-venture-01/a/%2E%2e/.%2E/evil?x=1#y', DEFAULT_BASE_PATH)).toBe(
        '/survival-venture-01/evil?x=1#y',
      );
      expect(matchRouteMeta('/survival-venture-01/a/%2e/%2e%2e/docs/', DEFAULT_BASE_PATH)?.route).toBe(
        '/docs/',
      );

      // Double-encoded %252e%252e and non-dot names stay safely inside basePath verbatim
      const doubleEncoded = withBase('/survival-venture-01/%252e%252e/evil', DEFAULT_BASE_PATH);
      expect(doubleEncoded).toBe('/survival-venture-01/%252e%252e/evil');
      expect(new URL(doubleEncoded, ORIGIN_OSS).pathname.startsWith(DEFAULT_BASE_PATH)).toBe(true);
      expect(withBase('/survival-venture-01/.../docs/', DEFAULT_BASE_PATH)).toBe(
        '/survival-venture-01/.../docs/',
      );
      expect(withBase('/survival-venture-01/.well-known/security.txt', DEFAULT_BASE_PATH)).toBe(
        '/survival-venture-01/.well-known/security.txt',
      );
    });

    it('prevents dual-sentinel host collisions, blob: origin inheritance, and same-scheme relative bypasses', () => {
      const sentinelAttacks = [
        'https://sentinel-a.zeroegress.invalid/x',
        'http://sentinel-b.zeroegress.invalid/x',
        '//sentinel-a.zeroegress.invalid/x',
        '//sentinel-b.zeroegress.invalid/x',
        'https:docs/',
        'http:docs/',
        'https:/docs/',
        'blob:https://sentinel-a.zeroegress.invalid/1',
      ] as const;

      for (const attack of sentinelAttacks) {
        for (const [origin, base] of DEPLOY_TARGETS) {
          expect(withBase(attack, base)).toBe(attack);
          expect(() => buildCanonicalUrl(attack, origin, base)).toThrow(TypeError);
        }
      }

      // Malformed bare special schemes are handled symmetrically (never passthrough; TypeError in buildCanonicalUrl)
      for (const broken of ['https:', 'http:', 'https:/', 'http:/']) {
        for (const [origin, base] of DEPLOY_TARGETS) {
          const out = withBase(broken, base);
          const resolved = new URL(out, `${origin}${base}`);
          expect(resolved.origin).toBe(origin);
          expect(resolved.pathname.startsWith(base)).toBe(true);
          expect(() => buildCanonicalUrl(broken, origin, base)).toThrow(TypeError);
        }
      }
    });

    it('validates buildCanonicalUrl origins strictly while accepting clean http(s) origins', () => {
      const malformedOrigins = [
        '',
        '   ',
        'not-a-url',
        'javascript:alert(1)',
        'file:///etc/passwd',
        'data:text/html,hi',
        'ftp://example.com',
        'https://user:pass@host',
        'https://@host',
        'https://host/sub',
        'https://host?q=1',
        'https://host#h',
        'https://evil.com\\@good.com',
        'https://host\u0000',
        '\u0001https://host',
        'https://host\u007f',
        '\u00a0https://host',
      ] as const;

      for (const badOrigin of malformedOrigins) {
        expect(() => buildCanonicalUrl('/docs/', badOrigin, DEFAULT_BASE_PATH)).toThrow(TypeError);
        expect(() => buildCanonicalUrl('/docs/', badOrigin, '/')).toThrow(TypeError);
      }

      expect(buildCanonicalUrl('/docs/', 'https://nguyenthanhthe.github.io///', DEFAULT_BASE_PATH)).toBe(
        'https://nguyenthanhthe.github.io/survival-venture-01/docs/',
      );
      expect(buildCanonicalUrl('/docs/', 'https://zeroegress.pages.dev\r\n/', '/')).toBe(
        'https://zeroegress.pages.dev/docs/',
      );
      expect(buildCanonicalUrl('/docs/', '  https://zeroegress.pages.dev/  ', '/')).toBe(
        'https://zeroegress.pages.dev/docs/',
      );
      expect(buildCanonicalUrl('/docs/', 'http://localhost:4173/', DEFAULT_BASE_PATH)).toBe(
        'http://localhost:4173/survival-venture-01/docs/',
      );
    });

    it('verifies full 11 SUITE_ROUTES x 5 bases idempotency, stripBase roundtrip, route matching, and valid external passthroughs', () => {
      const fiveBases = [
        '/',
        '/survival-venture-01/',
        'survival-venture-01',
        '/nested/subpath/',
        '///a//b///',
      ] as const;

      expect(SUITE_ROUTES).toHaveLength(11);
      expect(fiveBases).toHaveLength(5);

      const validExternalUrls = [
        '//cdn.example.com/x.js',
        'https://github.com/a',
        'http://example.com/path?q=1#h',
        'mailto:a@b.c',
        'tel:+123',
        'data:image/svg+xml,<svg/>',
        'blob:https://zeroegress.pages.dev/550e8400-e29b-41d4-a716-446655440000',
      ] as const;

      for (const rawBase of fiveBases) {
        const normBase = normalizeBasePath(rawBase);

        for (const route of SUITE_ROUTES) {
          const prefixed = withBase(route, rawBase);

          // On-origin & basePath containment
          const resolved = new URL(prefixed, ORIGIN_OSS);
          expect(resolved.origin).toBe(ORIGIN_OSS);
          expect(resolved.pathname).toBe(prefixed);
          expect(resolved.pathname.startsWith(normBase)).toBe(true);

          // Idempotency
          expect(withBase(prefixed, rawBase)).toBe(prefixed);
          expect(withBase(prefixed, normBase)).toBe(prefixed);

          // stripBase roundtrip
          expect(stripBase(prefixed, rawBase)).toBe(route);
          expect(stripBase(prefixed, normBase)).toBe(route);

          // matchRouteMeta roundtrip (with and without trailing slash)
          expect(matchRouteMeta(prefixed, rawBase)?.route).toBe(route);
          if (route !== '/') {
            expect(matchRouteMeta(prefixed.slice(0, -1), rawBase)?.route).toBe(route);
          }

          // Canonical URL cleanliness
          const canon = buildCanonicalUrl(route, ORIGIN_OSS, rawBase);
          expect(canon).toBe(`${ORIGIN_OSS}${prefixed}`);
          expect(canon.replace(/^https:\/\//, '')).not.toContain('//');
        }

        // Valid external URLs pass through withBase untouched (and with ASCII-space trimming)
        // while buildCanonicalUrl rejects every one with TypeError
        for (const ext of validExternalUrls) {
          expect(withBase(ext, rawBase)).toBe(ext);
          expect(withBase(`  ${ext}  `, rawBase)).toBe(ext);
          expect(() => buildCanonicalUrl(ext, ORIGIN_OSS, rawBase)).toThrow(TypeError);
        }
      }
    });
  });
});

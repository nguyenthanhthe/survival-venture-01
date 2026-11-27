import { describe, expect, it } from 'vitest';
import {
  buildCanonicalUrl,
  DEFAULT_BASE_PATH,
  normalizeBasePath,
  stripBase,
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
});

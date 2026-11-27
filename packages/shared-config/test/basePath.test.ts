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
    it('strips deployment base path and preserves false-prefix lookalikes', () => {
      expect(stripBase('/survival-venture-01', DEFAULT_BASE_PATH)).toBe('/');
      expect(stripBase('/survival-venture-01/', DEFAULT_BASE_PATH)).toBe('/');
      expect(stripBase('/survival-venture-01/redactrail/', DEFAULT_BASE_PATH)).toBe('/redactrail/');
      expect(stripBase('/survival-venture-01-extra/', DEFAULT_BASE_PATH)).toBe(
        '/survival-venture-01-extra/',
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
  });
});

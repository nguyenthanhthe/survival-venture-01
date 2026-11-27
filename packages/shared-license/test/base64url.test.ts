import { describe, expect, it } from 'vitest';
import { decodeBase64UrlStrict, encodeBase64Url } from '../src/index.js';

describe('@suite/license base64url', () => {
  it('roundtrips across boundary byte lengths matching Node Buffer base64url byte-for-byte', () => {
    const lengths = [0, 1, 2, 3, 4, 5, 31, 32, 63, 64, 65, 256, 4096];
    for (const len of lengths) {
      const bytes = new Uint8Array(len);
      for (let i = 0; i < len; i += 1) {
        bytes[i] = (i * 73 + 19) & 0xff;
      }

      const encoded = encodeBase64Url(bytes);
      const expected = Buffer.from(bytes).toString('base64url');
      expect(encoded).toBe(expected);

      if (len === 0) {
        expect(decodeBase64UrlStrict(encoded)).toBeNull();
      } else {
        const decoded = decodeBase64UrlStrict(encoded);
        expect(decoded).not.toBeNull();
        expect(decoded).toBeInstanceOf(Uint8Array);
        expect(decoded?.buffer).toBeInstanceOf(ArrayBuffer);
        expect(Array.from(decoded ?? [])).toEqual(Array.from(bytes));
      }
    }
  });

  it('encodes and decodes URL-safe "-" and "_" characters properly', () => {
    const special = new Uint8Array([0xfb, 0xff, 0xbf]);
    const encoded = encodeBase64Url(special);
    expect(encoded).toBe('-_-_');
    const decoded = decodeBase64UrlStrict(encoded);
    expect(Array.from(decoded ?? [])).toEqual([0xfb, 0xff, 0xbf]);
  });

  it('strictly rejects empty, padded, non-URL-safe, whitespace, non-ASCII, and non-canonical trailing bits', () => {
    expect(decodeBase64UrlStrict('')).toBeNull();
    expect(decodeBase64UrlStrict('A')).toBeNull(); // len % 4 === 1
    expect(decodeBase64UrlStrict('AA==')).toBeNull(); // padding
    expect(decodeBase64UrlStrict('ab+c')).toBeNull(); // standard '+'
    expect(decodeBase64UrlStrict('ab/c')).toBeNull(); // standard '/'
    expect(decodeBase64UrlStrict('AA BB')).toBeNull(); // whitespace
    expect(decodeBase64UrlStrict('AAAA\u00e9')).toBeNull(); // non-ASCII
    expect(decodeBase64UrlStrict('AB')).toBeNull(); // non-canonical bottom 4 bits (0x01 !== 0)
    expect(decodeBase64UrlStrict('AAB')).toBeNull(); // non-canonical bottom 2 bits (0x01 !== 0)

    // Canonical encodings with zero trailing bits succeed
    expect(Array.from(decodeBase64UrlStrict('AA') ?? [])).toEqual([0]);
    expect(Array.from(decodeBase64UrlStrict('AAA') ?? [])).toEqual([0, 0]);
  });
});

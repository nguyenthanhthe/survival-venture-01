import { describe, expect, it } from 'vitest';
import { pseudonymizeValue, sha256Bytes, sha256Hex, utf8ToBytes } from '../src/index.js';

async function webCryptoSha256Hex(input: string | Uint8Array): Promise<string> {
  const bytes = typeof input === 'string' ? utf8ToBytes(input) : new Uint8Array(new ArrayBuffer(input.byteLength));
  if (typeof input !== 'string') {
    bytes.set(input);
  }
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

describe('RT-06: Pure-TS Synchronous FIPS 180-4 SHA-256 & Pseudonymizer', () => {
  it('matches official NIST FIPS 180-4 test vectors', () => {
    expect(sha256Hex('')).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    expect(sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(sha256Hex('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq')).toBe(
      '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
    );
    expect(
      sha256Hex(
        'abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu',
      ),
    ).toBe('cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1');
    expect(sha256Hex('a'.repeat(1_000_000))).toBe(
      'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0',
    );
  });

  it('matches WebCrypto SHA-256 bit-for-bit across block boundaries, multi-byte UTF-8, and non-zero byteOffset subarrays', async () => {
    const cases: Array<string | Uint8Array> = [
      'x'.repeat(55),
      'x'.repeat(56),
      'x'.repeat(63),
      'x'.repeat(64),
      'x'.repeat(65),
      'x'.repeat(128),
      'héllo 🌍 秘密 🔒',
    ];

    for (const c of cases) {
      const expected = await webCryptoSha256Hex(c);
      expect(sha256Hex(c)).toBe(expected);
      expect(sha256Bytes(c).byteLength).toBe(32);
    }

    // Non-zero byteOffset subarray test
    const full = new Uint8Array([0xaa, 0xbb, 0x61, 0x62, 0x63, 0xcc, 0xdd]);
    const sub = full.subarray(2, 5); // "abc"
    expect(sub.byteOffset).toBe(2);
    expect(sha256Hex(sub)).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });

  it('produces deterministic sha256:<8hex> pseudonyms', () => {
    const p1 = pseudonymizeValue('maya.chen@meridian-pay.io');
    const p2 = pseudonymizeValue('maya.chen@meridian-pay.io');
    expect(p1).toBe(p2);
    expect(p1).toMatch(/^sha256:[0-9a-f]{8}$/);
    expect(p1).toBe(`sha256:${sha256Hex('maya.chen@meridian-pay.io').slice(0, 8)}`);
  });
});

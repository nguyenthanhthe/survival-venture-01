import { describe, expect, it } from 'vitest';
import {
  decodeBase64UrlStrict,
  generateKeyPair,
  signLicensePayload,
  type LicenseAlgorithm,
  type LicensePayload,
} from '../src/index.js';
import {
  sanitizePrivateJwk,
  sanitizePublicJwk,
  toArrayBufferBytes,
  verifyRawSignature,
} from '../src/crypto.js';

const samplePayload: LicensePayload = {
  v: 1,
  iss: 'survival-venture-01',
  kid: 'unit-test-k1',
  prod: 'suite',
  tier: 'pro',
  seats: 1,
  sub: 'engineer@acme.example',
  iat: 1795737600,
  exp: null,
};

describe('@suite/license WebCrypto keygen & signing', () => {
  it('generates normalized ECDSA P-256 keypairs by default with zero private coord on publicJwk', async () => {
    const pair = await generateKeyPair();
    expect(pair.publicJwk).toMatchObject({ kty: 'EC', crv: 'P-256' });
    expect(typeof pair.publicJwk.x).toBe('string');
    expect(typeof pair.publicJwk.y).toBe('string');
    expect('d' in pair.publicJwk).toBe(false);

    expect(pair.privateJwk).toMatchObject({
      kty: 'EC',
      crv: 'P-256',
      x: pair.publicJwk.x,
      y: pair.publicJwk.y,
    });
    expect(typeof pair.privateJwk.d).toBe('string');
  });

  it('generates normalized Ed25519 keypairs with zero private coord on publicJwk', async () => {
    const pair = await generateKeyPair('EdDSA');
    expect(pair.publicJwk).toMatchObject({ kty: 'OKP', crv: 'Ed25519' });
    expect(typeof pair.publicJwk.x).toBe('string');
    expect('d' in pair.publicJwk).toBe(false);
    expect('y' in pair.publicJwk).toBe(false);

    expect(pair.privateJwk).toMatchObject({
      kty: 'OKP',
      crv: 'Ed25519',
      x: pair.publicJwk.x,
    });
    expect(typeof pair.privateJwk.d).toBe('string');
  });

  it('signs ES256 keys with ZS1 prefix and 64-byte raw signature', async () => {
    const pair = await generateKeyPair('ES256');
    const key = await signLicensePayload(samplePayload, pair.privateJwk, 'ES256');
    const parts = key.split('.');
    expect(parts).toHaveLength(3);
    expect(parts[0]).toBe('ZS1');
    const sigBytes = decodeBase64UrlStrict(parts[2] ?? '');
    expect(sigBytes?.byteLength).toBe(64);
  });

  it('signs EdDSA keys with ZS1E prefix and 64-byte deterministic signature', async () => {
    const pair = await generateKeyPair('EdDSA');
    const key1 = await signLicensePayload(samplePayload, pair.privateJwk, 'EdDSA');
    const key2 = await signLicensePayload(samplePayload, pair.privateJwk, 'EdDSA');
    expect(key1).toBe(key2);

    const parts = key1.split('.');
    expect(parts).toHaveLength(3);
    expect(parts[0]).toBe('ZS1E');
    const sigBytes = decodeBase64UrlStrict(parts[2] ?? '');
    expect(sigBytes?.byteLength).toBe(64);
  });

  it('throws on invalid payload, public-only JWK, or mismatched algorithm JWK', async () => {
    const ecPair = await generateKeyPair('ES256');
    const edPair = await generateKeyPair('EdDSA');

    await expect(
      signLicensePayload({ ...samplePayload, seats: 0 }, ecPair.privateJwk, 'ES256'),
    ).rejects.toThrow();
    await expect(signLicensePayload(samplePayload, ecPair.publicJwk, 'ES256')).rejects.toThrow();
    await expect(signLicensePayload(samplePayload, edPair.privateJwk, 'ES256')).rejects.toThrow();
    await expect(signLicensePayload(samplePayload, ecPair.privateJwk, 'EdDSA')).rejects.toThrow();
  });

  it('rejects unsupported runtime algorithm strings instead of falling through to Ed25519', async () => {
    const edPair = await generateKeyPair('EdDSA');
    const hs256 = 'HS256' as unknown as LicenseAlgorithm;
    const rs256 = 'RS256' as unknown as LicenseAlgorithm;

    await expect(generateKeyPair(hs256)).rejects.toThrow(/Unsupported license algorithm/);
    await expect(generateKeyPair(rs256)).rejects.toThrow(/Unsupported license algorithm/);
    await expect(signLicensePayload(samplePayload, edPair.privateJwk, hs256)).rejects.toThrow(
      /Unsupported license algorithm/,
    );
    await expect(signLicensePayload(samplePayload, edPair.privateJwk, rs256)).rejects.toThrow(
      /Unsupported license algorithm/,
    );

    expect(sanitizePublicJwk(edPair.publicJwk, hs256)).toBeNull();
    expect(sanitizePublicJwk(edPair.publicJwk, rs256)).toBeNull();
    expect(sanitizePrivateJwk(edPair.privateJwk, hs256)).toBeNull();
    expect(sanitizePrivateJwk(edPair.privateJwk, rs256)).toBeNull();

    const sigBuf = new Uint8Array(new ArrayBuffer(64));
    const verifyRes = await verifyRawSignature(
      hs256,
      edPair.publicJwk,
      toArrayBufferBytes('ZS1E.test'),
      sigBuf,
    );
    expect(verifyRes).toEqual({ ok: false, error: 'INVALID_SIGNATURE' });
  });
});

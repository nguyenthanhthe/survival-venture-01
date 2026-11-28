import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  DEV_TEST_DEMO_ED25519_LICENSE_KEY,
  DEV_TEST_DEMO_LICENSE_KEY,
  DEV_TEST_PUBLIC_KEYS,
  decodeBase64UrlStrict,
  encodeBase64Url,
  generateKeyPair,
  PROD_PUBLIC_KEYS,
  signLicensePayload,
  verifyLicenseKey,
  type LicensePayload,
  type LicenseProduct,
} from '../src/index.js';
import { DEV_TEST_KEYPAIRS } from '@suite/license/dev-keys';

function flipFirstBit(b64url: string): string {
  const bytes = decodeBase64UrlStrict(b64url);
  if (!bytes || bytes.length === 0) {
    throw new Error('Cannot flip bit on invalid base64url');
  }
  const mutated = new Uint8Array(bytes);
  mutated[0] = (mutated[0] ?? 0) ^ 0x01;
  return encodeBase64Url(mutated);
}

describe('@suite/license verifyLicenseKey', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('verifies pre-signed ES256 and Ed25519 demo keys across all products with isDemoKey: true', async () => {
    const products: Array<LicenseProduct | undefined> = [
      undefined,
      'redactrail',
      'pipeguard',
      'suite',
    ];

    for (const prod of products) {
      const esRes = await verifyLicenseKey(DEV_TEST_DEMO_LICENSE_KEY, prod);
      expect(esRes.valid).toBe(true);
      expect(esRes.algorithm).toBe('ES256');
      expect(esRes.isDemoKey).toBe(true);
      expect(esRes.payload?.kid).toBe('dev-test-p256-v1');

      const edRes = await verifyLicenseKey(DEV_TEST_DEMO_ED25519_LICENSE_KEY, prod);
      expect(edRes.valid).toBe(true);
      expect(edRes.algorithm).toBe('EdDSA');
      expect(edRes.isDemoKey).toBe(true);
      expect(edRes.payload?.kid).toBe('dev-test-ed25519-v1');
    }
  });

  it('exposes only public JWK coordinates in PROD_PUBLIC_KEYS and isolates production keyrings from demo keys', async () => {
    expect(Object.keys(PROD_PUBLIC_KEYS)).toContain('prod-k1');
    for (const jwk of Object.values(PROD_PUBLIC_KEYS)) {
      expect('d' in jwk).toBe(false);
    }

    const demoAgainstProdRing = await verifyLicenseKey(DEV_TEST_DEMO_LICENSE_KEY, 'suite', {
      publicKeys: PROD_PUBLIC_KEYS,
    });
    expect(demoAgainstProdRing).toEqual({
      valid: false,
      algorithm: 'ES256',
      error: 'UNKNOWN_KEY_ID',
    });

    const prodPair = await generateKeyPair('ES256');
    const prodPayload: LicensePayload = {
      v: 1,
      iss: 'survival-venture-01',
      kid: 'prod-k1',
      prod: 'suite',
      tier: 'team',
      seats: 10,
      sub: 'security@enterprise.example',
      iat: 1795737600,
      exp: null,
    };
    const prodKey = await signLicensePayload(prodPayload, prodPair.privateJwk, 'ES256');
    const prodOnlyKeyring = { 'prod-k1': prodPair.publicJwk };

    const demoAgainstProd = await verifyLicenseKey(DEV_TEST_DEMO_LICENSE_KEY, 'suite', {
      publicKeys: prodOnlyKeyring,
    });
    expect(demoAgainstProd).toEqual({
      valid: false,
      algorithm: 'ES256',
      error: 'UNKNOWN_KEY_ID',
    });

    const prodResult = await verifyLicenseKey(prodKey, 'pipeguard', {
      publicKeys: prodOnlyKeyring,
    });
    expect(prodResult).toEqual({
      valid: true,
      algorithm: 'ES256',
      payload: prodPayload,
      isDemoKey: false,
    });
  });

  it('roundtrips fresh ES256 and EdDSA keypairs including whitespace trimming and dev-keys subpath', async () => {
    const devSignedEs = await signLicensePayload(
      {
        v: 1,
        iss: 'survival-venture-01',
        kid: DEV_TEST_KEYPAIRS.es256.kid,
        prod: 'redactrail',
        tier: 'pro',
        seats: 1,
        sub: 'tester@zeroegress.local',
        iat: 1795737600,
        exp: null,
      },
      DEV_TEST_KEYPAIRS.es256.privateJwk,
      'ES256',
    );
    const resEs = await verifyLicenseKey(`  \n${devSignedEs}\t  `, 'redactrail');
    expect(resEs.valid).toBe(true);
    expect(resEs.algorithm).toBe('ES256');
    expect(resEs.isDemoKey).toBe(true);

    const devSignedEd = await signLicensePayload(
      {
        v: 1,
        iss: 'survival-venture-01',
        kid: DEV_TEST_KEYPAIRS.ed25519.kid,
        prod: 'pipeguard',
        tier: 'team',
        seats: 10,
        sub: 'ci@zeroegress.local',
        iat: 1795737600,
        exp: null,
      },
      DEV_TEST_KEYPAIRS.ed25519.privateJwk,
      'EdDSA',
    );
    const resEd = await verifyLicenseKey(devSignedEd, 'pipeguard');
    expect(resEd.valid).toBe(true);
    expect(resEd.algorithm).toBe('EdDSA');
    expect(resEd.isDemoKey).toBe(true);
  });

  it('rejects payload/signature tampering, short signatures, whitespace re-encoding, prefix swap, and key-type mismatch', async () => {
    const [prefix, payloadB64, sigB64] = DEV_TEST_DEMO_LICENSE_KEY.split('.');
    if (!prefix || !payloadB64 || !sigB64) {
      throw new Error('Demo key format unexpectedly invalid');
    }

    // 1-bit flip in signature
    const badSig = await verifyLicenseKey(`${prefix}.${payloadB64}.${flipFirstBit(sigB64)}`);
    expect(badSig).toEqual({ valid: false, algorithm: 'ES256', error: 'INVALID_SIGNATURE' });

    // 1-bit flip in payload (using valid re-encoded modified JSON)
    const decodedJson = JSON.parse(
      new TextDecoder().decode(decodeBase64UrlStrict(payloadB64) ?? new Uint8Array()),
    ) as LicensePayload;
    const tamperedPayloadB64 = encodeBase64Url(
      new TextEncoder().encode(JSON.stringify({ ...decodedJson, seats: 99 })),
    );
    const badPayload = await verifyLicenseKey(`${prefix}.${tamperedPayloadB64}.${sigB64}`);
    expect(badPayload).toEqual({ valid: false, algorithm: 'ES256', error: 'INVALID_SIGNATURE' });

    // Re-encoded identical JSON with extra space -> signing input bytes changed -> INVALID_SIGNATURE
    const spacedPayloadB64 = encodeBase64Url(
      new TextEncoder().encode(`${new TextDecoder().decode(decodeBase64UrlStrict(payloadB64) ?? new Uint8Array())} `),
    );
    const spacedRes = await verifyLicenseKey(`${prefix}.${spacedPayloadB64}.${sigB64}`);
    expect(spacedRes).toEqual({ valid: false, algorithm: 'ES256', error: 'INVALID_SIGNATURE' });

    // Truncated 63-byte valid base64url signature
    const shortSigB64 = encodeBase64Url(new Uint8Array(63));
    const shortSigRes = await verifyLicenseKey(`${prefix}.${payloadB64}.${shortSigB64}`);
    expect(shortSigRes).toEqual({ valid: false, algorithm: 'ES256', error: 'INVALID_SIGNATURE' });

    // Cross-algorithm prefix swap (ZS1 -> ZS1E and ZS1E -> ZS1)
    const swapToEd = await verifyLicenseKey(`ZS1E.${payloadB64}.${sigB64}`);
    expect(swapToEd).toEqual({ valid: false, algorithm: 'EdDSA', error: 'INVALID_SIGNATURE' });

    const [, edPayloadB64, edSigB64] = DEV_TEST_DEMO_ED25519_LICENSE_KEY.split('.');
    const swapToEc = await verifyLicenseKey(`ZS1.${edPayloadB64 ?? ''}.${edSigB64 ?? ''}`);
    expect(swapToEc).toEqual({ valid: false, algorithm: 'ES256', error: 'INVALID_SIGNATURE' });

    // Mismatched curve (P-384 JWK in keyring for ES256)
    const badCurveRes = await verifyLicenseKey(DEV_TEST_DEMO_LICENSE_KEY, 'suite', {
      publicKeys: {
        'dev-test-p256-v1': { kty: 'EC', crv: 'P-384', x: 'AAAA', y: 'BBBB' },
      },
    });
    expect(badCurveRes).toEqual({ valid: false, algorithm: 'ES256', error: 'INVALID_SIGNATURE' });

    // JWK with conflicting runtime metadata (key_ops: ['sign'], alg) is sanitized cleanly
    const noisyPub: JsonWebKey = {
      ...DEV_TEST_PUBLIC_KEYS['dev-test-p256-v1'],
      key_ops: ['sign'],
      alg: 'ES256',
      ext: true,
    };
    const sanitizedRes = await verifyLicenseKey(DEV_TEST_DEMO_LICENSE_KEY, 'suite', {
      publicKeys: { 'dev-test-p256-v1': noisyPub },
    });
    expect(sanitizedRes.valid).toBe(true);
  });

  it('enforces strict error precedence: forged expired + wrong-product key returns INVALID_SIGNATURE', async () => {
    const forgedPayload: LicensePayload = {
      v: 1,
      iss: 'survival-venture-01',
      kid: 'dev-test-p256-v1',
      prod: 'redactrail',
      tier: 'pro',
      seats: 1,
      sub: 'forged@attacker.example',
      iat: 1000,
      exp: 1001,
    };
    const payloadB64 = encodeBase64Url(new TextEncoder().encode(JSON.stringify(forgedPayload)));
    const fakeSigB64 = encodeBase64Url(new Uint8Array(64).fill(7));

    const result = await verifyLicenseKey(`ZS1.${payloadB64}.${fakeSigB64}`, 'pipeguard', {
      nowUnix: 9_999_999_999,
    });
    expect(result).toEqual({
      valid: false,
      algorithm: 'ES256',
      error: 'INVALID_SIGNATURE',
    });
  });

  it('enforces exact expiration boundaries (nowUnix < exp valid, nowUnix >= exp EXPIRED, exp: null perpetual)', async () => {
    const pair = await generateKeyPair('EdDSA');
    const payload: LicensePayload = {
      v: 1,
      iss: 'survival-venture-01',
      kid: 'prod-k2',
      prod: 'suite',
      tier: 'pro',
      seats: 1,
      sub: 'user@acme.example',
      iat: 1000,
      exp: 2000,
    };
    const key = await signLicensePayload(payload, pair.privateJwk, 'EdDSA');
    const publicKeys = { 'prod-k2': pair.publicJwk };

    expect((await verifyLicenseKey(key, 'suite', { nowUnix: 1999, publicKeys })).valid).toBe(true);

    const exactBoundary = await verifyLicenseKey(key, 'suite', { nowUnix: 2000, publicKeys });
    expect(exactBoundary).toEqual({
      valid: false,
      algorithm: 'EdDSA',
      payload,
      isDemoKey: false,
      error: 'EXPIRED',
    });

    const pastBoundary = await verifyLicenseKey(key, 'suite', { nowUnix: 2001, publicKeys });
    expect(pastBoundary.error).toBe('EXPIRED');

    const perpetual = await verifyLicenseKey(DEV_TEST_DEMO_LICENSE_KEY, 'suite', {
      nowUnix: 9_999_999_999,
    });
    expect(perpetual.valid).toBe(true);
  });

  it('rejects negative or non-finite options.nowUnix by falling back to system clock so expired keys never pass', async () => {
    const pair = await generateKeyPair('ES256');
    const publicKeys = { 'prod-neg-now': pair.publicJwk };

    const expiredKey = await signLicensePayload(
      {
        v: 1,
        iss: 'survival-venture-01',
        kid: 'prod-neg-now',
        prod: 'suite',
        tier: 'pro',
        seats: 1,
        sub: 'expired@acme.example',
        iat: 1000,
        exp: 2000,
      },
      pair.privateJwk,
      'ES256',
    );

    for (const invalidNow of [-100, -1, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      const res = await verifyLicenseKey(expiredKey, 'suite', {
        nowUnix: invalidNow,
        publicKeys,
      });
      expect(res.valid).toBe(false);
      expect(res.error).toBe('EXPIRED');
    }

    const epochZeroKey = await signLicensePayload(
      {
        v: 1,
        iss: 'survival-venture-01',
        kid: 'prod-neg-now',
        prod: 'suite',
        tier: 'pro',
        seats: 1,
        sub: 'epoch0@acme.example',
        iat: 0,
        exp: 0,
      },
      pair.privateJwk,
      'ES256',
    );

    const negOneOnZero = await verifyLicenseKey(epochZeroKey, 'suite', {
      nowUnix: -1,
      publicKeys,
    });
    expect(negOneOnZero.valid).toBe(false);
    expect(negOneOnZero.error).toBe('EXPIRED');
  });

  it('enforces the full 3x3 signed product scope matrix', async () => {
    const pair = await generateKeyPair('ES256');
    const publicKeys = { 'prod-scope': pair.publicJwk };

    const makeSigned = (prod: LicenseProduct) =>
      signLicensePayload(
        {
          v: 1,
          iss: 'survival-venture-01',
          kid: 'prod-scope',
          prod,
          tier: 'pro',
          seats: 1,
          sub: 'scope@acme.example',
          iat: 1795737600,
          exp: null,
        },
        pair.privateJwk,
        'ES256',
      );

    const rtKey = await makeSigned('redactrail');
    const pgKey = await makeSigned('pipeguard');
    const suiteKey = await makeSigned('suite');

    expect((await verifyLicenseKey(rtKey, 'redactrail', { publicKeys })).valid).toBe(true);
    expect((await verifyLicenseKey(rtKey, 'pipeguard', { publicKeys })).error).toBe(
      'PRODUCT_MISMATCH',
    );
    expect((await verifyLicenseKey(rtKey, 'suite', { publicKeys })).error).toBe('PRODUCT_MISMATCH');

    expect((await verifyLicenseKey(pgKey, 'pipeguard', { publicKeys })).valid).toBe(true);
    expect((await verifyLicenseKey(pgKey, 'redactrail', { publicKeys })).error).toBe(
      'PRODUCT_MISMATCH',
    );
    expect((await verifyLicenseKey(pgKey, 'suite', { publicKeys })).error).toBe('PRODUCT_MISMATCH');

    expect((await verifyLicenseKey(suiteKey, 'redactrail', { publicKeys })).valid).toBe(true);
    expect((await verifyLicenseKey(suiteKey, 'pipeguard', { publicKeys })).valid).toBe(true);
    expect((await verifyLicenseKey(suiteKey, 'suite', { publicKeys })).valid).toBe(true);
  });

  it('maps format errors, malformed UTF-8/JSON/schema payloads, and unknown/prototype key IDs accurately', async () => {
    for (const bad of ['', 'not-a-key', 'ZS2.AAAA.BBBB', 'ZS1.a.b.c', 'ZS1.bad+char.AAAA', 'ZS1.AB.AAAA']) {
      const res = await verifyLicenseKey(bad);
      expect(res.valid).toBe(false);
      expect(res.error).toBe('INVALID_FORMAT');
    }

    // Invalid UTF-8 bytes in payload
    const badUtf8B64 = encodeBase64Url(new Uint8Array([0xff, 0xfe, 0xfd]));
    const fakeSig = encodeBase64Url(new Uint8Array(64));
    expect((await verifyLicenseKey(`ZS1.${badUtf8B64}.${fakeSig}`)).error).toBe(
      'MALFORMED_PAYLOAD',
    );

    // Invalid JSON
    const badJsonB64 = encodeBase64Url(new TextEncoder().encode('{broken'));
    expect((await verifyLicenseKey(`ZS1.${badJsonB64}.${fakeSig}`)).error).toBe(
      'MALFORMED_PAYLOAD',
    );

    // Schema violation
    const badSchemaB64 = encodeBase64Url(new TextEncoder().encode(JSON.stringify({ v: 2 })));
    expect((await verifyLicenseKey(`ZS1.${badSchemaB64}.${fakeSig}`)).error).toBe(
      'MALFORMED_PAYLOAD',
    );

    // Unknown kid and Object.prototype property name kid ("toString")
    const makeKeyWithKid = (kid: string) =>
      `ZS1.${encodeBase64Url(
        new TextEncoder().encode(
          JSON.stringify({
            v: 1,
            iss: 'survival-venture-01',
            kid,
            prod: 'suite',
            tier: 'pro',
            seats: 1,
            sub: 'a@b.c',
            iat: 1,
            exp: null,
          }),
        ),
      )}.${fakeSig}`;

    expect((await verifyLicenseKey(makeKeyWithKid('unknown-kid'))).error).toBe('UNKNOWN_KEY_ID');
    expect((await verifyLicenseKey(makeKeyWithKid('toString'))).error).toBe('UNKNOWN_KEY_ID');
  });

  it('returns UNSUPPORTED_CRYPTO when WebCrypto is unavailable or throws NotSupportedError', async () => {
    const importSpy = vi
      .spyOn(globalThis.crypto.subtle, 'importKey')
      .mockRejectedValueOnce(new DOMException('Ed25519 not supported', 'NotSupportedError'));
    const notSupportedRes = await verifyLicenseKey(DEV_TEST_DEMO_ED25519_LICENSE_KEY);
    expect(notSupportedRes).toEqual({
      valid: false,
      algorithm: 'EdDSA',
      error: 'UNSUPPORTED_CRYPTO',
    });
    importSpy.mockRestore();

    vi.stubGlobal('crypto', { subtle: undefined });
    try {
      const noSubtleRes = await verifyLicenseKey(DEV_TEST_DEMO_LICENSE_KEY);
      expect(noSubtleRes).toEqual({
        valid: false,
        algorithm: 'ES256',
        error: 'UNSUPPORTED_CRYPTO',
      });
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

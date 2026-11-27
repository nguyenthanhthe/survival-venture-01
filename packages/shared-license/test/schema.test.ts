import { describe, expect, it } from 'vitest';
import {
  doesLicenseCoverProduct,
  isDevTestKeyId,
  validateLicensePayload,
  type LicensePayload,
  type LicenseProduct,
} from '../src/index.js';

function makeValidPayload(overrides: Partial<LicensePayload> = {}): LicensePayload {
  return {
    v: 1,
    iss: 'survival-venture-01',
    kid: 'prod-k1',
    prod: 'suite',
    tier: 'pro',
    seats: 1,
    sub: 'dev@acme.example',
    iat: 1795737600,
    exp: null,
    ...overrides,
  };
}

describe('@suite/license schema validation', () => {
  it('accepts valid minimal, perpetual, bounded, and already-expired payloads', () => {
    expect(validateLicensePayload(makeValidPayload())).toBe(true);
    expect(
      validateLicensePayload(
        makeValidPayload({
          kid: 'dev-test-p256-v1',
          prod: 'redactrail',
          tier: 'team',
          seats: 100_000,
          iat: 0,
          exp: 0,
        }),
      ),
    ).toBe(true);
    // Intentionally allows exp < iat so expired test keys return EXPIRED instead of MALFORMED_PAYLOAD
    expect(validateLicensePayload(makeValidPayload({ iat: 2000, exp: 1000 }))).toBe(true);
  });

  it('rejects non-objects, missing fields, extra fields, and __proto__ keys', () => {
    expect(validateLicensePayload(null)).toBe(false);
    expect(validateLicensePayload(undefined)).toBe(false);
    expect(validateLicensePayload([])).toBe(false);
    expect(validateLicensePayload('string')).toBe(false);

    const base = makeValidPayload();
    for (const key of Object.keys(base)) {
      const missing: Record<string, unknown> = { ...base };
      delete missing[key];
      expect(validateLicensePayload(missing)).toBe(false);
    }

    expect(validateLicensePayload({ ...base, extra: true })).toBe(false);

    const protoInjected = JSON.parse(
      '{"__proto__":{},"v":1,"iss":"survival-venture-01","kid":"k1","prod":"suite","tier":"pro","seats":1,"sub":"a@b","iat":1,"exp":null}',
    ) as unknown;
    expect(validateLicensePayload(protoInjected)).toBe(false);
  });

  it('rejects invalid field types and out-of-range values', () => {
    expect(validateLicensePayload({ ...makeValidPayload(), v: 2 })).toBe(false);
    expect(validateLicensePayload({ ...makeValidPayload(), v: '1' })).toBe(false);
    expect(validateLicensePayload({ ...makeValidPayload(), iss: 'other' })).toBe(false);
    expect(validateLicensePayload({ ...makeValidPayload(), kid: '' })).toBe(false);
    expect(validateLicensePayload({ ...makeValidPayload(), kid: '../evil' })).toBe(false);
    expect(validateLicensePayload({ ...makeValidPayload(), prod: 'unknown' })).toBe(false);
    expect(validateLicensePayload({ ...makeValidPayload(), tier: 'enterprise' })).toBe(false);
    expect(validateLicensePayload({ ...makeValidPayload(), seats: 0 })).toBe(false);
    expect(validateLicensePayload({ ...makeValidPayload(), seats: -1 })).toBe(false);
    expect(validateLicensePayload({ ...makeValidPayload(), seats: 1.5 })).toBe(false);
    expect(validateLicensePayload({ ...makeValidPayload(), seats: Number.NaN })).toBe(false);
    expect(validateLicensePayload({ ...makeValidPayload(), seats: Number.POSITIVE_INFINITY })).toBe(
      false,
    );
    expect(validateLicensePayload({ ...makeValidPayload(), sub: '   ' })).toBe(false);
    expect(validateLicensePayload({ ...makeValidPayload(), iat: -1 })).toBe(false);
    expect(validateLicensePayload({ ...makeValidPayload(), iat: 1.5 })).toBe(false);
    expect(validateLicensePayload({ ...makeValidPayload(), iat: Number.NaN })).toBe(false);
    expect(validateLicensePayload({ ...makeValidPayload(), exp: -5 })).toBe(false);
    expect(validateLicensePayload({ ...makeValidPayload(), exp: 1.2 })).toBe(false);
    expect(validateLicensePayload({ ...makeValidPayload(), exp: '2027' })).toBe(false);
  });

  it('evaluates the complete 3x3 product coverage truth table', () => {
    const products: LicenseProduct[] = ['redactrail', 'pipeguard', 'suite'];
    for (const expected of products) {
      expect(doesLicenseCoverProduct('suite', expected)).toBe(true);
    }
    expect(doesLicenseCoverProduct('redactrail', 'redactrail')).toBe(true);
    expect(doesLicenseCoverProduct('redactrail', 'pipeguard')).toBe(false);
    expect(doesLicenseCoverProduct('redactrail', 'suite')).toBe(false);

    expect(doesLicenseCoverProduct('pipeguard', 'pipeguard')).toBe(true);
    expect(doesLicenseCoverProduct('pipeguard', 'redactrail')).toBe(false);
    expect(doesLicenseCoverProduct('pipeguard', 'suite')).toBe(false);
  });

  it('identifies dev-test key IDs strictly', () => {
    expect(isDevTestKeyId('dev-test-p256-v1')).toBe(true);
    expect(isDevTestKeyId('dev-test-ed25519-v1')).toBe(true);
    expect(isDevTestKeyId('prod-k1')).toBe(false);
    expect(isDevTestKeyId('k1')).toBe(false);
  });
});

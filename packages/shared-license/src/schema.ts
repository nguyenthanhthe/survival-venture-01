import {
  LICENSE_ISSUER,
  LICENSE_VERSION,
  type LicensePayload,
  type LicenseProduct,
  type LicenseTier,
} from './types.js';

const EXPECTED_PAYLOAD_KEYS: ReadonlySet<string> = new Set([
  'v',
  'iss',
  'kid',
  'prod',
  'tier',
  'seats',
  'sub',
  'iat',
  'exp',
]);

const VALID_PRODUCTS: ReadonlySet<string> = new Set<LicenseProduct>([
  'redactrail',
  'pipeguard',
  'suite',
]);

const VALID_TIERS: ReadonlySet<string> = new Set<LicenseTier>(['pro', 'team']);
const VALID_KID_RE = /^[a-zA-Z0-9._-]+$/;
const MAX_SEATS = 100_000;

/**
 * Strict runtime validator for LicensePayload.
 * Enforces exact 9-key shape (rejecting missing keys, extra keys, and own __proto__ properties)
 * and tight field bounds. Intentionally permits exp < iat so expired test keys report EXPIRED
 * rather than MALFORMED_PAYLOAD.
 */
export function validateLicensePayload(raw: unknown): raw is LicensePayload {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return false;
  }

  const record = raw as Record<string, unknown>;
  const keys = Object.keys(record);
  if (keys.length !== EXPECTED_PAYLOAD_KEYS.size) {
    return false;
  }

  for (const key of keys) {
    if (!EXPECTED_PAYLOAD_KEYS.has(key)) {
      return false;
    }
  }

  if (record.v !== LICENSE_VERSION) return false;
  if (record.iss !== LICENSE_ISSUER) return false;

  const kid = record.kid;
  if (typeof kid !== 'string' || kid.length < 1 || kid.length > 64 || !VALID_KID_RE.test(kid)) {
    return false;
  }

  const prod = record.prod;
  if (typeof prod !== 'string' || !VALID_PRODUCTS.has(prod)) {
    return false;
  }

  const tier = record.tier;
  if (typeof tier !== 'string' || !VALID_TIERS.has(tier)) {
    return false;
  }

  const seats = record.seats;
  if (
    typeof seats !== 'number' ||
    !Number.isSafeInteger(seats) ||
    seats < 1 ||
    seats > MAX_SEATS
  ) {
    return false;
  }

  const sub = record.sub;
  if (typeof sub !== 'string' || sub.trim().length < 1 || sub.length > 256) {
    return false;
  }

  const iat = record.iat;
  if (typeof iat !== 'number' || !Number.isSafeInteger(iat) || iat < 0) {
    return false;
  }

  const exp = record.exp;
  if (exp !== null) {
    if (typeof exp !== 'number' || !Number.isSafeInteger(exp) || exp < 0) {
      return false;
    }
  }

  return true;
}

/**
 * Checks whether a license's product scope authorizes the expected product.
 * 'suite' covers 'redactrail', 'pipeguard', and 'suite'.
 */
export function doesLicenseCoverProduct(
  licenseProd: LicenseProduct,
  expectedProduct: LicenseProduct,
): boolean {
  if (licenseProd === 'suite') return true;
  return licenseProd === expectedProduct;
}

/**
 * Identifies non-production dev/test/demo preview key IDs.
 */
export function isDevTestKeyId(kid: string): boolean {
  return kid.startsWith('dev-test-');
}

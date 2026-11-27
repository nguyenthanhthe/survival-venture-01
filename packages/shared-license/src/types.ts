export type LicenseProduct = 'redactrail' | 'pipeguard' | 'suite';
export type LicenseTier = 'pro' | 'team';
export type LicenseAlgorithm = 'ES256' | 'EdDSA';

export type LicenseVerificationError =
  | 'INVALID_FORMAT'
  | 'UNKNOWN_KEY_ID'
  | 'INVALID_SIGNATURE'
  | 'EXPIRED'
  | 'PRODUCT_MISMATCH'
  | 'MALFORMED_PAYLOAD'
  | 'UNSUPPORTED_CRYPTO';

export interface LicensePayload {
  v: 1;
  iss: 'survival-venture-01';
  kid: string;
  prod: LicenseProduct;
  tier: LicenseTier;
  seats: number;
  sub: string;
  iat: number;
  exp: number | null;
}

export interface LicenseVerificationResult {
  valid: boolean;
  algorithm?: LicenseAlgorithm;
  payload?: LicensePayload;
  isDemoKey?: boolean;
  error?: LicenseVerificationError;
}

export interface VerifyLicenseOptions {
  nowUnix?: number;
  publicKeys?: Record<string, JsonWebKey>;
}

export interface LicenseKeyPair {
  publicJwk: JsonWebKey;
  privateJwk: JsonWebKey;
}

export const LICENSE_VERSION = 1 as const;
export const LICENSE_ISSUER = 'survival-venture-01' as const;

export const LICENSE_PREFIX_BY_ALGORITHM: Readonly<Record<LicenseAlgorithm, 'ZS1' | 'ZS1E'>> =
  Object.freeze({
    ES256: 'ZS1',
    EdDSA: 'ZS1E',
  });

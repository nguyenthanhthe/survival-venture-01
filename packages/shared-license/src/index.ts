export {
  LICENSE_VERSION,
  LICENSE_ISSUER,
  LICENSE_PREFIX_BY_ALGORITHM,
  type LicenseProduct,
  type LicenseTier,
  type LicenseAlgorithm,
  type LicenseVerificationError,
  type LicensePayload,
  type LicenseVerificationResult,
  type VerifyLicenseOptions,
  type LicenseKeyPair,
} from './types.js';

export { encodeBase64Url, decodeBase64UrlStrict } from './base64url.js';
export { canonicalJson } from './canonicalJson.js';
export {
  validateLicensePayload,
  doesLicenseCoverProduct,
  isDevTestKeyId,
} from './schema.js';
export { generateKeyPair, signLicensePayload } from './crypto.js';
export { verifyLicenseKey } from './verify.js';
export {
  DEV_TEST_PUBLIC_KEYS,
  PROD_PUBLIC_KEYS,
  DEFAULT_PUBLIC_KEYS,
  DEV_TEST_DEMO_LICENSE_KEY,
  DEV_TEST_DEMO_ED25519_LICENSE_KEY,
} from './publicKeys.js';

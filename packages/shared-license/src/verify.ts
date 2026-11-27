import { decodeBase64UrlStrict } from './base64url.js';
import { toArrayBufferBytes, verifyRawSignature } from './crypto.js';
import { DEFAULT_PUBLIC_KEYS } from './publicKeys.js';
import { doesLicenseCoverProduct, isDevTestKeyId, validateLicensePayload } from './schema.js';
import type {
  LicenseAlgorithm,
  LicenseProduct,
  LicenseVerificationResult,
  VerifyLicenseOptions,
} from './types.js';

const MAX_LICENSE_KEY_LENGTH = 8192;

function resolveAlgorithmFromPrefix(prefix: string): LicenseAlgorithm | null {
  if (prefix === 'ZS1') return 'ES256';
  if (prefix === 'ZS1E') return 'EdDSA';
  return null;
}

/**
 * Verifies an offline ZeroEgress license key (ECDSA P-256 "ZS1.*" or Ed25519 "ZS1E.*")
 * with zero network calls and strict error precedence:
 *   1. Format & prefix check (INVALID_FORMAT)
 *   2. Strict canonical base64url decode (INVALID_FORMAT)
 *   3. Fatal UTF-8 + JSON + strict 9-key schema validation (MALFORMED_PAYLOAD)
 *   4. Prototype-safe keyring lookup (UNKNOWN_KEY_ID)
 *   5. WebCrypto availability & cryptographic signature verification (UNSUPPORTED_CRYPTO / INVALID_SIGNATURE)
 *      -- ALWAYS executes strictly BEFORE expiry & product checks!
 *   6. Expiration check (EXPIRED)
 *   7. Product scope check (PRODUCT_MISMATCH)
 */
export async function verifyLicenseKey(
  key: string,
  expectedProduct?: LicenseProduct,
  options?: VerifyLicenseOptions,
): Promise<LicenseVerificationResult> {
  if (typeof key !== 'string') {
    return { valid: false, error: 'INVALID_FORMAT' };
  }

  const trimmed = key.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_LICENSE_KEY_LENGTH) {
    return { valid: false, error: 'INVALID_FORMAT' };
  }

  const parts = trimmed.split('.');
  if (parts.length !== 3) {
    return { valid: false, error: 'INVALID_FORMAT' };
  }

  const prefix = parts[0] ?? '';
  const payloadB64 = parts[1] ?? '';
  const sigB64 = parts[2] ?? '';

  const algorithm = resolveAlgorithmFromPrefix(prefix);
  if (!algorithm || payloadB64.length === 0 || sigB64.length === 0) {
    return { valid: false, error: 'INVALID_FORMAT' };
  }

  const payloadBytes = decodeBase64UrlStrict(payloadB64);
  const sigBytes = decodeBase64UrlStrict(sigB64);
  if (!payloadBytes || !sigBytes) {
    return { valid: false, algorithm, error: 'INVALID_FORMAT' };
  }

  let parsedPayload: unknown;
  try {
    const jsonText = new TextDecoder('utf-8', { fatal: true }).decode(payloadBytes);
    parsedPayload = JSON.parse(jsonText);
  } catch {
    return { valid: false, algorithm, error: 'MALFORMED_PAYLOAD' };
  }

  if (!validateLicensePayload(parsedPayload)) {
    return { valid: false, algorithm, error: 'MALFORMED_PAYLOAD' };
  }

  const payload = parsedPayload;
  const keyring = options?.publicKeys ?? DEFAULT_PUBLIC_KEYS;
  if (!Object.prototype.hasOwnProperty.call(keyring, payload.kid)) {
    return { valid: false, algorithm, error: 'UNKNOWN_KEY_ID' };
  }

  const publicJwk = keyring[payload.kid];
  if (typeof publicJwk !== 'object' || publicJwk === null) {
    return { valid: false, algorithm, error: 'UNKNOWN_KEY_ID' };
  }

  const signingInput = toArrayBufferBytes(`${prefix}.${payloadB64}`);
  const sigCheck = await verifyRawSignature(algorithm, publicJwk, signingInput, sigBytes);
  if (!sigCheck.ok) {
    return { valid: false, algorithm, error: sigCheck.error };
  }

  const isDemoKey = isDevTestKeyId(payload.kid);
  const nowUnix =
    typeof options?.nowUnix === 'number' &&
    Number.isFinite(options.nowUnix) &&
    options.nowUnix >= 0
      ? options.nowUnix
      : Math.floor(Date.now() / 1000);

  if (payload.exp !== null && nowUnix >= payload.exp) {
    return {
      valid: false,
      algorithm,
      payload,
      isDemoKey,
      error: 'EXPIRED',
    };
  }

  if (expectedProduct !== undefined && !doesLicenseCoverProduct(payload.prod, expectedProduct)) {
    return {
      valid: false,
      algorithm,
      payload,
      isDemoKey,
      error: 'PRODUCT_MISMATCH',
    };
  }

  return {
    valid: true,
    algorithm,
    payload,
    isDemoKey,
  };
}

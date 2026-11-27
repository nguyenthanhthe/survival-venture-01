import { encodeBase64Url } from './base64url.js';
import { canonicalJson } from './canonicalJson.js';
import { validateLicensePayload } from './schema.js';
import {
  LICENSE_PREFIX_BY_ALGORITHM,
  type LicenseAlgorithm,
  type LicenseKeyPair,
  type LicensePayload,
} from './types.js';

const EXPECTED_SIGNATURE_BYTE_LENGTH = 64;

export function toArrayBufferBytes(text: string): Uint8Array<ArrayBuffer> {
  const encoded = new TextEncoder().encode(text);
  const buffer = new ArrayBuffer(encoded.byteLength);
  const copy = new Uint8Array(buffer);
  copy.set(encoded);
  return copy;
}

function isNonEmptyString(val: unknown): val is string {
  return typeof val === 'string' && val.length > 0;
}

function isSupportedAlgorithm(alg: unknown): alg is LicenseAlgorithm {
  return alg === 'ES256' || alg === 'EdDSA';
}

/**
 * Normalizes and validates a public JWK for the target algorithm, stripping private coordinates
 * and runtime-specific fields (key_ops, ext, alg) to prevent cross-browser importKey errors.
 */
export function sanitizePublicJwk(jwk: JsonWebKey, algorithm: LicenseAlgorithm): JsonWebKey | null {
  if (typeof jwk !== 'object' || jwk === null) return null;

  if (algorithm === 'ES256') {
    if (
      jwk.kty !== 'EC' ||
      jwk.crv !== 'P-256' ||
      !isNonEmptyString(jwk.x) ||
      !isNonEmptyString(jwk.y)
    ) {
      return null;
    }
    return {
      kty: 'EC',
      crv: 'P-256',
      x: jwk.x,
      y: jwk.y,
    };
  }

  if (algorithm === 'EdDSA') {
    if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || !isNonEmptyString(jwk.x)) {
      return null;
    }
    return {
      kty: 'OKP',
      crv: 'Ed25519',
      x: jwk.x,
    };
  }

  return null;
}

/**
 * Normalizes and validates a private JWK for signing with the target algorithm.
 */
export function sanitizePrivateJwk(
  jwk: JsonWebKey,
  algorithm: LicenseAlgorithm,
): JsonWebKey | null {
  if (typeof jwk !== 'object' || jwk === null) return null;

  if (algorithm === 'ES256') {
    if (
      jwk.kty !== 'EC' ||
      jwk.crv !== 'P-256' ||
      !isNonEmptyString(jwk.x) ||
      !isNonEmptyString(jwk.y) ||
      !isNonEmptyString(jwk.d)
    ) {
      return null;
    }
    return {
      kty: 'EC',
      crv: 'P-256',
      x: jwk.x,
      y: jwk.y,
      d: jwk.d,
    };
  }

  if (algorithm === 'EdDSA') {
    if (
      jwk.kty !== 'OKP' ||
      jwk.crv !== 'Ed25519' ||
      !isNonEmptyString(jwk.x) ||
      !isNonEmptyString(jwk.d)
    ) {
      return null;
    }
    return {
      kty: 'OKP',
      crv: 'Ed25519',
      x: jwk.x,
      d: jwk.d,
    };
  }

  return null;
}

function getSubtleCrypto(): SubtleCrypto | null {
  const subtle = globalThis.crypto?.subtle;
  return subtle ?? null;
}

function isNotSupportedError(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    'name' in err &&
    (err as { name?: unknown }).name === 'NotSupportedError'
  );
}

function isCryptoKeyPair(value: CryptoKey | CryptoKeyPair): value is CryptoKeyPair {
  return 'publicKey' in value && 'privateKey' in value;
}

/**
 * Generates an asymmetric license keypair using WebCrypto (compatible with browsers and Node 22).
 * Defaults to ECDSA P-256 ('ES256') for universal browser support; also supports 'EdDSA' (Ed25519).
 */
export async function generateKeyPair(
  algorithm: LicenseAlgorithm = 'ES256',
): Promise<LicenseKeyPair> {
  if (!isSupportedAlgorithm(algorithm)) {
    throw new Error(
      `Unsupported license algorithm: ${String(algorithm)}. Expected 'ES256' or 'EdDSA'.`,
    );
  }

  const subtle = getSubtleCrypto();
  if (!subtle) {
    throw new Error('WebCrypto SubtleCrypto is unavailable in this runtime');
  }

  const keyGenParams: EcKeyGenParams | Algorithm =
    algorithm === 'ES256' ? { name: 'ECDSA', namedCurve: 'P-256' } : { name: 'Ed25519' };

  const generated = await subtle.generateKey(keyGenParams, true, ['sign', 'verify']);
  if (!isCryptoKeyPair(generated)) {
    throw new Error(`Expected asymmetric CryptoKeyPair for algorithm ${algorithm}`);
  }

  const rawPublic = await subtle.exportKey('jwk', generated.publicKey);
  const rawPrivate = await subtle.exportKey('jwk', generated.privateKey);

  const publicJwk = sanitizePublicJwk(rawPublic, algorithm);
  const privateJwk = sanitizePrivateJwk(rawPrivate, algorithm);
  if (!publicJwk || !privateJwk) {
    throw new Error(`Exported JWK did not match expected ${algorithm} parameters`);
  }

  return { publicJwk, privateJwk };
}

/**
 * Signs a validated LicensePayload using the provided private JWK and returns
 * "ZS1.<b64url(canonicalPayload)>.<b64url(64ByteSig)>" (ES256) or
 * "ZS1E.<b64url(canonicalPayload)>.<b64url(64ByteSig)>" (EdDSA).
 */
export async function signLicensePayload(
  payload: LicensePayload,
  privateJwk: JsonWebKey,
  algorithm: LicenseAlgorithm = 'ES256',
): Promise<string> {
  if (!isSupportedAlgorithm(algorithm)) {
    throw new Error(
      `Unsupported license algorithm: ${String(algorithm)}. Expected 'ES256' or 'EdDSA'.`,
    );
  }

  if (!validateLicensePayload(payload)) {
    throw new Error('Invalid LicensePayload: failed schema validation');
  }

  const cleanPrivate = sanitizePrivateJwk(privateJwk, algorithm);
  if (!cleanPrivate) {
    throw new Error(`Private JWK does not match algorithm ${algorithm} or is missing private "d"`);
  }

  const subtle = getSubtleCrypto();
  if (!subtle) {
    throw new Error('WebCrypto SubtleCrypto is unavailable in this runtime');
  }

  const prefix = LICENSE_PREFIX_BY_ALGORITHM[algorithm];
  const canonicalPayload = canonicalJson(payload);
  const payloadB64 = encodeBase64Url(toArrayBufferBytes(canonicalPayload));
  const signingInput = toArrayBufferBytes(`${prefix}.${payloadB64}`);

  const importParams: EcKeyImportParams | Algorithm =
    algorithm === 'ES256' ? { name: 'ECDSA', namedCurve: 'P-256' } : { name: 'Ed25519' };
  const signParams: EcdsaParams | AlgorithmIdentifier =
    algorithm === 'ES256' ? { name: 'ECDSA', hash: 'SHA-256' } : 'Ed25519';

  const privateKey = await subtle.importKey('jwk', cleanPrivate, importParams, false, ['sign']);
  const sigBuffer = await subtle.sign(signParams, privateKey, signingInput);
  const sigBytes = new Uint8Array(sigBuffer);

  if (sigBytes.byteLength !== EXPECTED_SIGNATURE_BYTE_LENGTH) {
    throw new Error(
      `Unexpected ${algorithm} signature length: expected ${EXPECTED_SIGNATURE_BYTE_LENGTH} bytes, got ${sigBytes.byteLength}`,
    );
  }

  const sigB64 = encodeBase64Url(sigBytes);
  return `${prefix}.${payloadB64}.${sigB64}`;
}

export type RawSignatureVerifyResult =
  | { ok: true }
  | { ok: false; error: 'INVALID_SIGNATURE' | 'UNSUPPORTED_CRYPTO' };

/**
 * Verifies a 64-byte raw signature over domain-separated signingInput bytes using WebCrypto.
 */
export async function verifyRawSignature(
  algorithm: LicenseAlgorithm,
  publicJwk: JsonWebKey,
  signingInput: Uint8Array<ArrayBuffer>,
  signature: Uint8Array<ArrayBuffer>,
): Promise<RawSignatureVerifyResult> {
  if (!isSupportedAlgorithm(algorithm)) {
    return { ok: false, error: 'INVALID_SIGNATURE' };
  }

  const subtle = getSubtleCrypto();
  if (!subtle) {
    return { ok: false, error: 'UNSUPPORTED_CRYPTO' };
  }

  const cleanPub = sanitizePublicJwk(publicJwk, algorithm);
  if (!cleanPub) {
    return { ok: false, error: 'INVALID_SIGNATURE' };
  }

  if (signature.byteLength !== EXPECTED_SIGNATURE_BYTE_LENGTH) {
    return { ok: false, error: 'INVALID_SIGNATURE' };
  }

  const importParams: EcKeyImportParams | Algorithm =
    algorithm === 'ES256' ? { name: 'ECDSA', namedCurve: 'P-256' } : { name: 'Ed25519' };
  const verifyParams: EcdsaParams | AlgorithmIdentifier =
    algorithm === 'ES256' ? { name: 'ECDSA', hash: 'SHA-256' } : 'Ed25519';

  try {
    const publicKey = await subtle.importKey('jwk', cleanPub, importParams, false, ['verify']);
    const verified = await subtle.verify(verifyParams, publicKey, signature, signingInput);
    return verified ? { ok: true } : { ok: false, error: 'INVALID_SIGNATURE' };
  } catch (err: unknown) {
    if (isNotSupportedError(err)) {
      return { ok: false, error: 'UNSUPPORTED_CRYPTO' };
    }
    return { ok: false, error: 'INVALID_SIGNATURE' };
  }
}

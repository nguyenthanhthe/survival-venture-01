import { createHash } from 'node:crypto';

export type LicenseProduct = 'redactrail' | 'pipeguard' | 'suite';
export type LicenseTier = 'pro' | 'team';
export type LicenseAlgorithm = 'ES256' | 'EdDSA';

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

export interface GeneratedKeyPair {
  algorithm: LicenseAlgorithm;
  publicJwk: JsonWebKey;
  privateJwk: JsonWebKey;
}

export interface ForgedLicenseResult {
  key: string;
  algorithm: LicenseAlgorithm;
  publicJwk: JsonWebKey;
  payload: LicensePayload;
}

export interface DecodedLicenseParts {
  prefix: string;
  algorithm: LicenseAlgorithm | 'UNKNOWN';
  payloadB64: string;
  signatureB64: string;
  payload: LicensePayload;
  signatureBytes: Uint8Array;
}

export interface SyntheticEncryptedVault {
  v: 1;
  kdf: 'PBKDF2-SHA256';
  iterations: number;
  cipher: 'AES-256-GCM';
  saltB64: string;
  ivB64: string;
  ciphertextB64: string;
}

export type VaultCorruptionMode =
  | 'bitflip-ciphertext'
  | 'truncate-json'
  | 'empty-object'
  | 'invalid-json'
  | 'strip-fields'
  | 'wrong-kdf-iterations';

const BASE64URL_REGEX = /^[A-Za-z0-9_-]+$/;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

/**
 * Encodes bytes or UTF-8 string into strict unpadded RFC 4648 base64url.
 */
export function toBase64Url(input: Uint8Array | Buffer | string): string {
  const buf =
    typeof input === 'string'
      ? Buffer.from(input, 'utf8')
      : Buffer.isBuffer(input)
        ? input
        : Buffer.from(input.buffer, input.byteOffset, input.byteLength);
  return buf.toString('base64url');
}

/**
 * Decodes strict unpadded RFC 4648 base64url. Rejects invalid characters/padding
 * that Node's raw Buffer.from(..., 'base64url') would silently ignore.
 */
export function fromBase64Url(str: string): Uint8Array<ArrayBuffer> {
  if (typeof str !== 'string' || str.length === 0 || !BASE64URL_REGEX.test(str)) {
    throw new Error('Invalid base64url encoding');
  }
  if (str.length % 4 === 1) {
    throw new Error('Invalid base64url encoding length');
  }
  const decoded = Buffer.from(str, 'base64url');
  const out = new Uint8Array(new ArrayBuffer(decoded.byteLength));
  out.set(decoded);
  return out;
}

/**
 * Deterministic recursive lexicographical JSON serializer (zero whitespace).
 */
export function canonicalJsonStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value
      .map((item) =>
        item === undefined || typeof item === 'function' || typeof item === 'symbol'
          ? 'null'
          : canonicalJsonStringify(item),
      )
      .join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const pairs: string[] = [];
  for (const key of keys) {
    const val = obj[key];
    if (val === undefined) {
      continue;
    }
    pairs.push(`${JSON.stringify(key)}:${canonicalJsonStringify(val)}`);
  }
  return `{${pairs.join(',')}}`;
}

/**
 * Generates an ephemeral test-only WebCrypto keypair (ECDSA P-256 or Ed25519).
 */
export async function generateTestKeyPair(
  algorithm: LicenseAlgorithm = 'ES256',
): Promise<GeneratedKeyPair> {
  const keyAlgo: EcKeyGenParams | AlgorithmIdentifier =
    algorithm === 'ES256'
      ? { name: 'ECDSA', namedCurve: 'P-256' }
      : { name: 'Ed25519' };

  const pair = (await crypto.subtle.generateKey(keyAlgo, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;

  const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  return { algorithm, publicJwk, privateJwk };
}

/**
 * Signs a Contract #3 LicensePayload into `ZS1.<payload>.<sig>` (ES256) or
 * `ZS1E.<payload>.<sig>` (EdDSA) using Node 22 WebCrypto (exact 64-byte raw sig).
 */
export async function signTestLicensePayload(
  payload: LicensePayload,
  privateJwk: JsonWebKey,
  algorithm: LicenseAlgorithm = 'ES256',
): Promise<string> {
  const prefix = algorithm === 'ES256' ? 'ZS1' : 'ZS1E';
  const payloadB64 = toBase64Url(canonicalJsonStringify(payload));
  const signingBytes = textEncoder.encode(`${prefix}.${payloadB64}`);

  const importAlgo: EcKeyImportParams | AlgorithmIdentifier =
    algorithm === 'ES256'
      ? { name: 'ECDSA', namedCurve: 'P-256' }
      : { name: 'Ed25519' };

  const privateKey = await crypto.subtle.importKey(
    'jwk',
    privateJwk,
    importAlgo,
    false,
    ['sign'],
  );

  const signAlgo: EcdsaParams | AlgorithmIdentifier =
    algorithm === 'ES256'
      ? { name: 'ECDSA', hash: { name: 'SHA-256' } }
      : { name: 'Ed25519' };

  const sigBuffer = await crypto.subtle.sign(signAlgo, privateKey, signingBytes);
  const sigBytes = new Uint8Array(sigBuffer);
  if (sigBytes.byteLength !== 64) {
    throw new Error(
      `Expected 64-byte raw signature for ${algorithm}, got ${sigBytes.byteLength}`,
    );
  }

  return `${prefix}.${payloadB64}.${toBase64Url(sigBytes)}`;
}

/**
 * Locally verifies a test-minted ZS1 / ZS1E license key against a given publicJwk
 * (used by verify-harness.mjs self-tests for both ES256 and EdDSA).
 */
export async function verifyTestLicenseLocally(
  key: string,
  publicJwk: JsonWebKey,
): Promise<{
  valid: boolean;
  algorithm?: LicenseAlgorithm;
  payload?: LicensePayload;
  error?: string;
}> {
  const parts = key.split('.');
  if (parts.length !== 3) {
    return { valid: false, error: 'INVALID_FORMAT' };
  }
  const [prefix, payloadB64, sigB64] = parts;
  if (!prefix || !payloadB64 || !sigB64) {
    return { valid: false, error: 'INVALID_FORMAT' };
  }

  let algorithm: LicenseAlgorithm;
  if (prefix === 'ZS1') {
    algorithm = 'ES256';
  } else if (prefix === 'ZS1E') {
    algorithm = 'EdDSA';
  } else {
    return { valid: false, error: 'INVALID_FORMAT' };
  }

  let payload: LicensePayload;
  let sigBytes: Uint8Array<ArrayBuffer>;
  try {
    const payloadBytes = fromBase64Url(payloadB64);
    payload = JSON.parse(textDecoder.decode(payloadBytes)) as LicensePayload;
    sigBytes = fromBase64Url(sigB64);
  } catch {
    return { valid: false, algorithm, error: 'MALFORMED_PAYLOAD' };
  }

  if (sigBytes.byteLength !== 64) {
    return { valid: false, algorithm, error: 'INVALID_SIGNATURE' };
  }

  const importAlgo: EcKeyImportParams | AlgorithmIdentifier =
    algorithm === 'ES256'
      ? { name: 'ECDSA', namedCurve: 'P-256' }
      : { name: 'Ed25519' };

  const publicKey = await crypto.subtle.importKey(
    'jwk',
    publicJwk,
    importAlgo,
    false,
    ['verify'],
  );

  const verifyAlgo: EcdsaParams | AlgorithmIdentifier =
    algorithm === 'ES256'
      ? { name: 'ECDSA', hash: { name: 'SHA-256' } }
      : { name: 'Ed25519' };

  const signingBytes = textEncoder.encode(`${prefix}.${payloadB64}`);
  const ok = await crypto.subtle.verify(verifyAlgo, publicKey, sigBytes, signingBytes);
  if (!ok) {
    return { valid: false, algorithm, payload, error: 'INVALID_SIGNATURE' };
  }
  return { valid: true, algorithm, payload };
}

/**
 * Decodes segments of a ZS1/ZS1E license key without verifying the signature.
 */
export function decodeLicenseKeyUnsafe(key: string): DecodedLicenseParts {
  const parts = key.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new Error('Malformed license key: expected 3 dot-separated segments');
  }
  const [prefix, payloadB64, signatureB64] = parts;
  const algorithm: LicenseAlgorithm | 'UNKNOWN' =
    prefix === 'ZS1' ? 'ES256' : prefix === 'ZS1E' ? 'EdDSA' : 'UNKNOWN';
  const payload = JSON.parse(
    textDecoder.decode(fromBase64Url(payloadB64)),
  ) as LicensePayload;
  const signatureBytes = fromBase64Url(signatureB64);

  return {
    prefix,
    algorithm,
    payloadB64,
    signatureB64,
    payload,
    signatureBytes,
  };
}

function buildDefaultPayload(
  kid: string,
  overrides?: Partial<LicensePayload>,
): LicensePayload {
  const now = Math.floor(Date.now() / 1000);
  return {
    v: 1,
    iss: 'survival-venture-01',
    kid,
    prod: 'suite',
    tier: 'pro',
    seats: 5,
    sub: 'untrusted-e2e-test@example.invalid',
    iat: now,
    exp: null,
    ...overrides,
  };
}

/**
 * Generates an untrusted ECDSA P-256 (`ZS1.*`) license key signed by a fresh ephemeral keypair.
 */
export async function forgedP256Key(
  overrides?: Partial<LicensePayload>,
): Promise<ForgedLicenseResult> {
  const pair = await generateTestKeyPair('ES256');
  const payload = buildDefaultPayload('untrusted-p256-test', overrides);
  const key = await signTestLicensePayload(payload, pair.privateJwk, 'ES256');
  return { key, algorithm: 'ES256', publicJwk: pair.publicJwk, payload };
}

/**
 * Generates an untrusted Ed25519 (`ZS1E.*`) license key signed by a fresh ephemeral keypair.
 */
export async function forgedEd25519Key(
  overrides?: Partial<LicensePayload>,
): Promise<ForgedLicenseResult> {
  const pair = await generateTestKeyPair('EdDSA');
  const payload = buildDefaultPayload('untrusted-ed25519-test', overrides);
  const key = await signTestLicensePayload(payload, pair.privateJwk, 'EdDSA');
  return { key, algorithm: 'EdDSA', publicJwk: pair.publicJwk, payload };
}

/**
 * Mutates the JSON payload of any real or forged license key while keeping the original
 * prefix and cryptographic signature intact (guarantees INVALID_SIGNATURE rejection).
 */
export function tamperLicensePayload(
  key: string,
  mutator: (payload: LicensePayload) => LicensePayload,
): string {
  const decoded = decodeLicenseKeyUnsafe(key);
  const cloned = JSON.parse(JSON.stringify(decoded.payload)) as LicensePayload;
  const mutated = mutator(cloned);
  const newPayloadB64 = toBase64Url(canonicalJsonStringify(mutated));
  return `${decoded.prefix}.${newPayloadB64}.${decoded.signatureB64}`;
}

/**
 * Flips a single bit in the 64-byte signature of any real or forged license key
 * while preserving exact 64-byte length and original payload.
 */
export function tamperLicenseSignature(key: string, byteIndex = 0): string {
  const decoded = decodeLicenseKeyUnsafe(key);
  const sigCopy = new Uint8Array(decoded.signatureBytes);
  if (sigCopy.length === 0) {
    throw new Error('Cannot tamper empty signature');
  }
  const idx = ((byteIndex % sigCopy.length) + sigCopy.length) % sigCopy.length;
  sigCopy[idx] = (sigCopy[idx] ?? 0) ^ 0x01;
  return `${decoded.prefix}.${decoded.payloadB64}.${toBase64Url(sigCopy)}`;
}

/**
 * Mints an expired license key (24h in the past) with an untrusted test keypair.
 */
export async function expiredLicenseKey(
  algorithm: LicenseAlgorithm = 'ES256',
  overrides?: Partial<LicensePayload>,
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const res =
    algorithm === 'ES256'
      ? await forgedP256Key({
          iat: now - 172_800,
          exp: now - 86_400,
          ...overrides,
        })
      : await forgedEd25519Key({
          iat: now - 172_800,
          exp: now - 86_400,
          ...overrides,
        });
  return res.key;
}

/**
 * Mints a product-restricted license key (e.g. 'pipeguard' when testing RedacTrail)
 * with an untrusted test keypair.
 */
export async function wrongProductLicenseKey(
  algorithm: LicenseAlgorithm,
  prod: LicenseProduct,
  overrides?: Partial<LicensePayload>,
): Promise<string> {
  const res =
    algorithm === 'ES256'
      ? await forgedP256Key({ prod, ...overrides })
      : await forgedEd25519Key({ prod, ...overrides });
  return res.key;
}

/**
 * Returns 14 deterministic malformed license key adversarial test cases.
 */
export function malformedLicenseKeys(): ReadonlyArray<{
  name: string;
  key: string;
  reason: string;
}> {
  const validPayloadB64 = toBase64Url(
    canonicalJsonStringify(buildDefaultPayload('dev-test-p256-v1')),
  );
  const fakeSig64B = toBase64Url(new Uint8Array(64).fill(0xab));
  const truncatedSig32B = toBase64Url(new Uint8Array(32).fill(0xcd));
  const nonJsonB64 = toBase64Url('not-valid-json{{{');
  const missingFieldsB64 = toBase64Url(JSON.stringify({ v: 1 }));
  const wrongVersionB64 = toBase64Url(
    JSON.stringify({ ...buildDefaultPayload('dev-test-p256-v1'), v: 99 }),
  );

  return [
    { name: 'empty', key: '', reason: 'Empty string' },
    { name: 'whitespaceOnly', key: '   \n\t  ', reason: 'Whitespace only' },
    { name: 'missingSegmentsOne', key: 'ZS1', reason: 'Single segment without dots' },
    { name: 'missingSegmentsTwo', key: `ZS1.${validPayloadB64}`, reason: 'Missing signature segment' },
    {
      name: 'extraSegment',
      key: `ZS1.${validPayloadB64}.${fakeSig64B}.extra`,
      reason: 'Four segments instead of three',
    },
    {
      name: 'unknownPrefix',
      key: `ZS2.${validPayloadB64}.${fakeSig64B}`,
      reason: 'Unrecognized algorithm prefix ZS2',
    },
    {
      name: 'badBase64UrlPayload',
      key: `ZS1.!!!not-base64!!!.${fakeSig64B}`,
      reason: 'Invalid base64url characters in payload',
    },
    {
      name: 'badBase64UrlSig',
      key: `ZS1.${validPayloadB64}.@@@invalid-sig@@@`,
      reason: 'Invalid base64url characters in signature',
    },
    {
      name: 'nonJsonPayload',
      key: `ZS1.${nonJsonB64}.${fakeSig64B}`,
      reason: 'Base64url payload is not JSON',
    },
    {
      name: 'truncatedSig32Bytes',
      key: `ZS1.${validPayloadB64}.${truncatedSig32B}`,
      reason: 'Signature truncated to 32 bytes instead of 64 bytes',
    },
    {
      name: 'missingRequiredFields',
      key: `ZS1.${missingFieldsB64}.${fakeSig64B}`,
      reason: 'Payload JSON missing required Contract #3 fields',
    },
    {
      name: 'wrongVersion',
      key: `ZS1.${wrongVersionB64}.${fakeSig64B}`,
      reason: 'Unsupported payload version v: 99',
    },
    {
      name: 'hugeGarbage100KB',
      key: `ZS1.${'A'.repeat(100_000)}.${fakeSig64B}`,
      reason: 'Oversized 100KB payload stress input',
    },
    {
      name: 'xssPayloadInKey',
      key: 'ZS1.<script>window.__xss=1</script>.AAAA',
      reason: 'Active XSS string inside license key input',
    },
  ];
}

/**
 * Computes lowercase 64-character SHA-256 hex digest using Node crypto.
 */
export function sha256Hex(input: string | Uint8Array | Buffer): string {
  return createHash('sha256').update(input).digest('hex');
}

async function deriveVaultAesKey(
  passphrase: string,
  salt: Uint8Array<ArrayBuffer>,
  iterations: number,
  usage: 'encrypt' | 'decrypt',
): Promise<CryptoKey> {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt,
      iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    [usage],
  );
}

/**
 * Builds a real WebCrypto PBKDF2-SHA256 (default 600,000 iterations) + AES-256-GCM
 * synthetic encrypted reversible vault.
 */
export async function buildSyntheticEncryptedVault(
  entries: Record<string, string>,
  passphrase: string,
  opts?: { iterations?: number },
): Promise<SyntheticEncryptedVault> {
  const iterations = opts?.iterations ?? 600_000;
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aesKey = await deriveVaultAesKey(passphrase, salt, iterations, 'encrypt');
  const plaintext = textEncoder.encode(JSON.stringify(entries));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, plaintext),
  );

  return {
    v: 1,
    kdf: 'PBKDF2-SHA256',
    iterations,
    cipher: 'AES-256-GCM',
    saltB64: Buffer.from(salt).toString('base64'),
    ivB64: Buffer.from(iv).toString('base64'),
    ciphertextB64: Buffer.from(ciphertext).toString('base64'),
  };
}

/**
 * Decrypts a SyntheticEncryptedVault using WebCrypto PBKDF2-SHA256 + AES-256-GCM.
 * Rejects on wrong passphrase or tampered ciphertext/IV/salt.
 */
export async function decryptSyntheticEncryptedVault(
  vault: SyntheticEncryptedVault,
  passphrase: string,
): Promise<Record<string, string>> {
  const toArrayBufferBytes = (b64: string): Uint8Array<ArrayBuffer> => {
    const buf = Buffer.from(b64, 'base64');
    const out = new Uint8Array(new ArrayBuffer(buf.byteLength));
    out.set(buf);
    return out;
  };
  const salt = toArrayBufferBytes(vault.saltB64);
  const iv = toArrayBufferBytes(vault.ivB64);
  const ciphertext = toArrayBufferBytes(vault.ciphertextB64);
  const aesKey = await deriveVaultAesKey(
    passphrase,
    salt,
    vault.iterations,
    'decrypt',
  );
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    aesKey,
    ciphertext,
  );
  return JSON.parse(textDecoder.decode(plaintext)) as Record<string, string>;
}

function flipMiddleCharInSameAlphabet(str: string): string {
  if (str.length === 0) return 'A';
  // Prefer a character in the middle away from base64 '=' padding at the tail.
  const usableLen = str.replace(/=+$/, '').length || str.length;
  const idx = Math.floor(usableLen / 2);
  const ch = str[idx] ?? 'A';

  let replacement: string;
  if (/^[0-9a-fA-F]+$/.test(str)) {
    replacement = ch.toLowerCase() === 'a' ? 'b' : 'a';
  } else if (ch === 'A') {
    replacement = 'B';
  } else if (/[A-Za-z0-9]/.test(ch)) {
    replacement = 'A';
  } else {
    replacement = 'Q';
  }
  return `${str.slice(0, idx)}${replacement}${str.slice(idx + 1)}`;
}

/**
 * Schema-agnostic corruptor for real app-exported `.vault.json` files (G4).
 * Works regardless of internal JSON key names by locating the longest string leaf
 * (ciphertext + GCM tag) and flipping a middle character in its own encoding alphabet.
 */
export function corruptVaultJson(
  exportedVaultJson: string,
  mode: VaultCorruptionMode,
): string {
  switch (mode) {
    case 'invalid-json':
      return '{"v":1, broken-json';
    case 'empty-object':
      return '{}';
    case 'truncate-json': {
      const cut = Math.max(1, Math.floor(exportedVaultJson.length * 0.55));
      return exportedVaultJson.slice(0, cut);
    }
    case 'strip-fields': {
      const parsed = JSON.parse(exportedVaultJson) as unknown;
      const CRYPTO_FIELD_REGEX = /cipher|ct|payload|data|enc|iv|nonce|salt|tag/i;
      let deletedCount = 0;

      const stripCryptoFields = (node: unknown): void => {
        if (!node || typeof node !== 'object') return;
        if (Array.isArray(node)) {
          for (const item of node) {
            stripCryptoFields(item);
          }
          return;
        }
        const rec = node as Record<string, unknown>;
        for (const key of Object.keys(rec)) {
          if (CRYPTO_FIELD_REGEX.test(key)) {
            delete rec[key];
            deletedCount += 1;
          } else {
            stripCryptoFields(rec[key]);
          }
        }
      };

      stripCryptoFields(parsed);

      if (
        deletedCount === 0 &&
        parsed &&
        typeof parsed === 'object' &&
        !Array.isArray(parsed)
      ) {
        const rec = parsed as Record<string, unknown>;
        const keys = Object.keys(rec);
        if (keys.length > 0) {
          for (const k of keys.slice(Math.floor(keys.length / 2))) {
            delete rec[k];
          }
        }
      }
      return JSON.stringify(parsed);
    }
    case 'wrong-kdf-iterations': {
      const parsed = JSON.parse(exportedVaultJson) as unknown;
      const mutateIterations = (node: unknown): boolean => {
        if (!node || typeof node !== 'object') return false;
        if (Array.isArray(node)) {
          return node.some((item) => mutateIterations(item));
        }
        const rec = node as Record<string, unknown>;
        let changed = false;
        for (const [k, v] of Object.entries(rec)) {
          if (/iter/i.test(k) && typeof v === 'number') {
            rec[k] = v + 1;
            changed = true;
          } else if (typeof v === 'object' && v !== null) {
            if (mutateIterations(v)) changed = true;
          }
        }
        return changed;
      };
      if (!mutateIterations(parsed) && parsed && typeof parsed === 'object') {
        (parsed as Record<string, unknown>).iterations = 1;
      }
      return JSON.stringify(parsed);
    }
    case 'bitflip-ciphertext': {
      const parsed = JSON.parse(exportedVaultJson) as unknown;
      type LeafRef = {
        parent: Record<string, unknown> | unknown[];
        key: string | number;
        value: string;
      };
      const PRIMARY_KEY_REGEX = /cipher|ct|payload|data|enc|tag|mac/i;
      let bestPrimary: LeafRef | null = null;
      let bestFallback: LeafRef | null = null;

      const consider = (candidate: LeafRef, isPrimary: boolean): void => {
        if (candidate.value.length === 0) return;
        if (isPrimary) {
          if (!bestPrimary || candidate.value.length > bestPrimary.value.length) {
            bestPrimary = candidate;
          }
        } else if (!bestFallback || candidate.value.length > bestFallback.value.length) {
          bestFallback = candidate;
        }
      };

      const visit = (node: unknown): void => {
        if (!node || typeof node !== 'object') return;
        if (Array.isArray(node)) {
          for (let i = 0; i < node.length; i += 1) {
            const val = node[i];
            if (typeof val === 'string') {
              consider({ parent: node, key: i, value: val }, false);
            } else {
              visit(val);
            }
          }
          return;
        }
        const rec = node as Record<string, unknown>;
        for (const [k, val] of Object.entries(rec)) {
          if (typeof val === 'string') {
            consider({ parent: rec, key: k, value: val }, PRIMARY_KEY_REGEX.test(k));
          } else {
            visit(val);
          }
        }
      };

      visit(parsed);
      const target = (bestPrimary ?? bestFallback) as LeafRef | null;
      if (!target) {
        throw new Error('corruptVaultJson: no non-empty string leaf found to bitflip');
      }
      const mutated = flipMiddleCharInSameAlphabet(target.value);
      if (Array.isArray(target.parent)) {
        target.parent[target.key as number] = mutated;
      } else {
        target.parent[target.key as string] = mutated;
      }
      return JSON.stringify(parsed);
    }
  }
}

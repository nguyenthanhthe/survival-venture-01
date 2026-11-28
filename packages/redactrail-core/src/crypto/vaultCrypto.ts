import { decodeBase64UrlStrict, encodeBase64Url, utf8ToBytes } from './bytes.js';
import { parseVault, serializeVault } from '../vault/vault.js';
import type {
  EncryptedVaultEnvelope,
  ReversibleVault,
  VaultCryptoErrorCode,
} from '../types.js';

export const VAULT_ENVELOPE_FORMAT = 'redactrail-vault' as const;
export const VAULT_ENVELOPE_VERSION = 1 as const;
export const VAULT_KDF = 'PBKDF2-SHA256' as const;
export const VAULT_ITERATIONS = 600_000 as const;
export const VAULT_CIPHER = 'AES-256-GCM' as const;
export const VAULT_SALT_BYTES = 16 as const;
export const VAULT_IV_BYTES = 12 as const;
export const VAULT_TAG_BYTES = 16 as const;

const ENVELOPE_REQUIRED_KEYS: readonly string[] = Object.freeze([
  'format',
  'version',
  'kdf',
  'iterations',
  'cipher',
  'salt',
  'iv',
  'ciphertext',
]);

const TEXT_DECODER_FATAL = new TextDecoder('utf-8', { fatal: true });

export class VaultCryptoError extends Error {
  readonly code: VaultCryptoErrorCode;

  constructor(code: VaultCryptoErrorCode, message: string) {
    super(message);
    this.name = 'VaultCryptoError';
    this.code = code;
  }
}

function getSubtleCrypto(): { crypto: Crypto; subtle: SubtleCrypto } {
  const c = globalThis.crypto;
  if (!c || typeof c.getRandomValues !== 'function' || !c.subtle) {
    throw new VaultCryptoError(
      'UNSUPPORTED_CRYPTO',
      'WebCrypto API (globalThis.crypto.subtle) is not available in this runtime.',
    );
  }
  return { crypto: c, subtle: c.subtle };
}

function assertValidPassphrase(passphrase: string): void {
  if (typeof passphrase !== 'string' || passphrase.trim().length === 0) {
    throw new VaultCryptoError(
      'EMPTY_PASSPHRASE',
      'A non-empty passphrase is required to encrypt or decrypt a vault.',
    );
  }
}

/**
 * Canonical AAD binding every non-ciphertext header and nonce field of the envelope.
 */
export function buildVaultAad(header: {
  format: string;
  version: number;
  kdf: string;
  iterations: number;
  cipher: string;
  salt: string;
  iv: string;
}): Uint8Array<ArrayBuffer> {
  const canonical = `${header.format}|v${header.version}|${header.kdf}|${header.iterations}|${header.cipher}|${header.salt}|${header.iv}`;
  return utf8ToBytes(canonical);
}

interface ParsedEnvelopeInternal {
  envelope: EncryptedVaultEnvelope;
  saltBytes: Uint8Array<ArrayBuffer>;
  ivBytes: Uint8Array<ArrayBuffer>;
  ciphertextBytes: Uint8Array<ArrayBuffer>;
}

function parseEnvelopeInternal(input: unknown): ParsedEnvelopeInternal {
  let raw: unknown = input;
  if (typeof raw === 'string') {
    try {
      raw = JSON.parse(raw);
    } catch {
      throw new VaultCryptoError('INVALID_ENVELOPE', 'Vault file is not valid JSON.');
    }
  }

  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new VaultCryptoError('INVALID_ENVELOPE', 'Encrypted vault envelope must be a JSON object.');
  }

  const obj = raw as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length !== ENVELOPE_REQUIRED_KEYS.length) {
    throw new VaultCryptoError(
      'INVALID_ENVELOPE',
      'Encrypted vault envelope must contain exact canonical v1 fields.',
    );
  }
  for (let i = 0; i < ENVELOPE_REQUIRED_KEYS.length; i += 1) {
    const reqKey = ENVELOPE_REQUIRED_KEYS[i];
    if (!reqKey || !Object.prototype.hasOwnProperty.call(obj, reqKey)) {
      throw new VaultCryptoError('INVALID_ENVELOPE', `Encrypted vault envelope is missing "${reqKey ?? ''}".`);
    }
  }

  if (obj['format'] !== VAULT_ENVELOPE_FORMAT) {
    throw new VaultCryptoError('INVALID_ENVELOPE', 'Unsupported encrypted vault format identifier.');
  }
  if (obj['version'] !== VAULT_ENVELOPE_VERSION) {
    throw new VaultCryptoError('INVALID_ENVELOPE', 'Unsupported encrypted vault envelope version.');
  }
  if (obj['kdf'] !== VAULT_KDF) {
    throw new VaultCryptoError('INVALID_ENVELOPE', 'Unsupported encrypted vault KDF algorithm.');
  }
  if (obj['iterations'] !== VAULT_ITERATIONS) {
    throw new VaultCryptoError(
      'INVALID_ENVELOPE',
      `Encrypted vault PBKDF2 iterations must equal ${VAULT_ITERATIONS}.`,
    );
  }
  if (obj['cipher'] !== VAULT_CIPHER) {
    throw new VaultCryptoError('INVALID_ENVELOPE', 'Unsupported encrypted vault cipher algorithm.');
  }

  const salt = obj['salt'];
  const iv = obj['iv'];
  const ciphertext = obj['ciphertext'];
  if (typeof salt !== 'string' || typeof iv !== 'string' || typeof ciphertext !== 'string') {
    throw new VaultCryptoError('INVALID_ENVELOPE', 'Envelope salt, iv, and ciphertext must be base64url strings.');
  }

  const saltBytes = decodeBase64UrlStrict(salt);
  if (!saltBytes || saltBytes.byteLength !== VAULT_SALT_BYTES) {
    throw new VaultCryptoError('INVALID_ENVELOPE', 'Envelope salt must decode to exactly 16 bytes.');
  }
  const ivBytes = decodeBase64UrlStrict(iv);
  if (!ivBytes || ivBytes.byteLength !== VAULT_IV_BYTES) {
    throw new VaultCryptoError('INVALID_ENVELOPE', 'Envelope IV must decode to exactly 12 bytes.');
  }
  const ciphertextBytes = decodeBase64UrlStrict(ciphertext);
  if (!ciphertextBytes || ciphertextBytes.byteLength < VAULT_TAG_BYTES) {
    throw new VaultCryptoError('INVALID_ENVELOPE', 'Envelope ciphertext is malformed or truncated.');
  }

  return {
    envelope: {
      format: VAULT_ENVELOPE_FORMAT,
      version: VAULT_ENVELOPE_VERSION,
      kdf: VAULT_KDF,
      iterations: VAULT_ITERATIONS,
      cipher: VAULT_CIPHER,
      salt,
      iv,
      ciphertext,
    },
    saltBytes,
    ivBytes,
    ciphertextBytes,
  };
}

export function parseEncryptedVaultEnvelope(input: unknown): EncryptedVaultEnvelope {
  return parseEnvelopeInternal(input).envelope;
}

export function isEncryptedVaultEnvelope(input: unknown): input is EncryptedVaultEnvelope {
  try {
    parseEnvelopeInternal(input);
    return true;
  } catch {
    return false;
  }
}

export function serializeEncryptedVault(envelope: EncryptedVaultEnvelope): string {
  const validated = parseEncryptedVaultEnvelope(envelope);
  return `${JSON.stringify(validated, null, 2)}\n`;
}

async function deriveVaultKey(
  subtle: SubtleCrypto,
  passphrase: string,
  saltBytes: Uint8Array<ArrayBuffer>,
  usage: 'encrypt' | 'decrypt',
): Promise<CryptoKey> {
  const passBytes = utf8ToBytes(passphrase);
  try {
    const baseKey = await subtle.importKey('raw', passBytes, 'PBKDF2', false, ['deriveKey']);
    return await subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: saltBytes,
        iterations: VAULT_ITERATIONS,
        hash: 'SHA-256',
      },
      baseKey,
      {
        name: 'AES-GCM',
        length: 256,
      },
      false,
      [usage],
    );
  } catch (err) {
    if (err instanceof Error && err.name === 'NotSupportedError') {
      throw new VaultCryptoError(
        'UNSUPPORTED_CRYPTO',
        'WebCrypto PBKDF2-SHA256 / AES-256-GCM is not supported in this runtime.',
      );
    }
    throw new VaultCryptoError(
      'UNSUPPORTED_CRYPTO',
      'Failed to derive encryption key via WebCrypto PBKDF2.',
    );
  }
}

/**
 * Encrypts a ReversibleVault using WebCrypto PBKDF2 (600,000 iterations, SHA-256, 16-byte salt)
 * + AES-256-GCM (12-byte IV, 128-bit auth tag, canonical AAD binding all envelope fields).
 */
export async function encryptVault(
  vault: ReversibleVault,
  passphrase: string,
): Promise<EncryptedVaultEnvelope> {
  assertValidPassphrase(passphrase);
  const validatedVault = parseVault(vault);
  const { crypto: webCrypto, subtle } = getSubtleCrypto();

  const saltBytes = new Uint8Array(new ArrayBuffer(VAULT_SALT_BYTES));
  const ivBytes = new Uint8Array(new ArrayBuffer(VAULT_IV_BYTES));
  webCrypto.getRandomValues(saltBytes);
  webCrypto.getRandomValues(ivBytes);

  const salt = encodeBase64Url(saltBytes);
  const iv = encodeBase64Url(ivBytes);
  const aad = buildVaultAad({
    format: VAULT_ENVELOPE_FORMAT,
    version: VAULT_ENVELOPE_VERSION,
    kdf: VAULT_KDF,
    iterations: VAULT_ITERATIONS,
    cipher: VAULT_CIPHER,
    salt,
    iv,
  });

  const aesKey = await deriveVaultKey(subtle, passphrase, saltBytes, 'encrypt');
  const plaintext = utf8ToBytes(serializeVault(validatedVault));

  let encryptedBuf: ArrayBuffer;
  try {
    encryptedBuf = await subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: ivBytes,
        additionalData: aad,
        tagLength: VAULT_TAG_BYTES * 8,
      },
      aesKey,
      plaintext,
    );
  } catch {
    throw new VaultCryptoError('UNSUPPORTED_CRYPTO', 'WebCrypto AES-256-GCM encryption failed.');
  }

  const ciphertext = encodeBase64Url(new Uint8Array(encryptedBuf));
  return {
    format: VAULT_ENVELOPE_FORMAT,
    version: VAULT_ENVELOPE_VERSION,
    kdf: VAULT_KDF,
    iterations: VAULT_ITERATIONS,
    cipher: VAULT_CIPHER,
    salt,
    iv,
    ciphertext,
  };
}

/**
 * Decrypts and strictly validates an encrypted `.vault.json` envelope.
 * Validation precedence:
 * 1. EMPTY_PASSPHRASE
 * 2. INVALID_ENVELOPE (validated BEFORE PBKDF2 to prevent DoS via tampered iteration counts)
 * 3. UNSUPPORTED_CRYPTO
 * 4. PBKDF2(600,000, SHA-256) + AES-256-GCM decrypt (INVALID_PASSPHRASE_OR_TAMPERED)
 * 5. Fatal UTF-8 + ReversibleVault v1 schema validation
 */
export async function decryptVault(
  envelopeOrJson: EncryptedVaultEnvelope | string,
  passphrase: string,
): Promise<ReversibleVault> {
  assertValidPassphrase(passphrase);
  const parsed = parseEnvelopeInternal(envelopeOrJson);
  const { subtle } = getSubtleCrypto();

  const aesKey = await deriveVaultKey(subtle, passphrase, parsed.saltBytes, 'decrypt');
  const aad = buildVaultAad(parsed.envelope);

  let plaintextBuf: ArrayBuffer;
  try {
    plaintextBuf = await subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: parsed.ivBytes,
        additionalData: aad,
        tagLength: VAULT_TAG_BYTES * 8,
      },
      aesKey,
      parsed.ciphertextBytes,
    );
  } catch {
    throw new VaultCryptoError(
      'INVALID_PASSPHRASE_OR_TAMPERED',
      'Unable to decrypt vault: incorrect passphrase or tampered envelope.',
    );
  }

  let jsonText: string;
  try {
    jsonText = TEXT_DECODER_FATAL.decode(new Uint8Array(plaintextBuf));
  } catch {
    throw new VaultCryptoError(
      'INVALID_ENVELOPE',
      'Decrypted vault payload is not valid UTF-8.',
    );
  }

  try {
    return parseVault(jsonText);
  } catch {
    throw new VaultCryptoError(
      'INVALID_ENVELOPE',
      'Decrypted payload is not a valid RedacTrail v1 vault.',
    );
  }
}

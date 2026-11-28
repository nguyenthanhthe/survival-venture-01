import { beforeAll, describe, expect, it } from 'vitest';
import {
  buildVaultAad,
  createVault,
  decodeBase64UrlStrict,
  decryptVault,
  encodeBase64Url,
  encryptVault,
  isEncryptedVaultEnvelope,
  parseEncryptedVaultEnvelope,
  serializeEncryptedVault,
  utf8ToBytes,
  VAULT_CIPHER,
  VAULT_ENVELOPE_FORMAT,
  VAULT_ENVELOPE_VERSION,
  VAULT_ITERATIONS,
  VAULT_KDF,
  VaultCryptoError,
  type EncryptedVaultEnvelope,
  type ReversibleVault,
} from '../src/index.js';

function flipFirstBitBase64Url(b64: string): string {
  const bytes = decodeBase64UrlStrict(b64)!;
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  copy[0] = (copy[0] ?? 0) ^ 0x01;
  return encodeBase64Url(copy);
}

describe('RT-12: WebCrypto PBKDF2(600,000, SHA-256) + AES-256-GCM Encrypted Vault', () => {
  const sampleVault: ReversibleVault = createVault('2026-11-27T12:00:00.000Z');
  sampleVault.counters['EMAIL'] = 1;
  sampleVault.counters['SECRET'] = 2;
  sampleVault.entries.push(
    {
      token: '[EMAIL_01]',
      type: 'EMAIL',
      category: 'pii',
      original: 'maya.chen@meridian-pay.io',
      count: 2,
    },
    {
      token: '[SECRET_01]',
      type: 'SECRET',
      category: 'secret',
      original: '__proto__ constructor toString $&',
      count: 1,
    },
  );

  const passphrase = 'correct-horse-battery-staple-🔒-秘密';
  let sharedEnvelope: EncryptedVaultEnvelope;

  beforeAll(async () => {
    sharedEnvelope = await encryptVault(sampleVault, passphrase);
  }, 15_000);

  it('produces canonical v1 PBKDF2(600k, SHA-256) + AES-256-GCM envelope with zero plaintext leakage', () => {
    expect(sharedEnvelope.format).toBe(VAULT_ENVELOPE_FORMAT);
    expect(sharedEnvelope.version).toBe(VAULT_ENVELOPE_VERSION);
    expect(sharedEnvelope.kdf).toBe(VAULT_KDF);
    expect(sharedEnvelope.iterations).toBe(600_000);
    expect(sharedEnvelope.iterations).toBe(VAULT_ITERATIONS);
    expect(sharedEnvelope.cipher).toBe(VAULT_CIPHER);

    expect(decodeBase64UrlStrict(sharedEnvelope.salt)?.byteLength).toBe(16);
    expect(decodeBase64UrlStrict(sharedEnvelope.iv)?.byteLength).toBe(12);
    expect(isEncryptedVaultEnvelope(sharedEnvelope)).toBe(true);

    const serialized = serializeEncryptedVault(sharedEnvelope);
    expect(serialized).not.toContain('maya.chen@meridian-pay.io');
    expect(serialized).not.toContain('[EMAIL_01]');
    expect(serialized).not.toContain('__proto__');
    expect(parseEncryptedVaultEnvelope(serialized)).toEqual(sharedEnvelope);
  });

  it('round-trips vault faithfully with Unicode passphrase and uses fresh random salt/IV per encrypt', async () => {
    const restored = await decryptVault(serializeEncryptedVault(sharedEnvelope), passphrase);
    expect(restored).toEqual(sampleVault);

    const secondEnvelope = await encryptVault(sampleVault, passphrase);
    expect(secondEnvelope.salt).not.toBe(sharedEnvelope.salt);
    expect(secondEnvelope.iv).not.toBe(sharedEnvelope.iv);
    expect(secondEnvelope.ciphertext).not.toBe(sharedEnvelope.ciphertext);
  }, 15_000);

  it('deterministically rejects wrong passphrase and single-bit flips in ciphertext, iv, and salt', async () => {
    await expect(decryptVault(sharedEnvelope, 'wrong-passphrase')).rejects.toMatchObject({
      name: 'VaultCryptoError',
      code: 'INVALID_PASSPHRASE_OR_TAMPERED',
    });

    await expect(
      decryptVault({ ...sharedEnvelope, ciphertext: flipFirstBitBase64Url(sharedEnvelope.ciphertext) }, passphrase),
    ).rejects.toMatchObject({ code: 'INVALID_PASSPHRASE_OR_TAMPERED' });

    await expect(
      decryptVault({ ...sharedEnvelope, iv: flipFirstBitBase64Url(sharedEnvelope.iv) }, passphrase),
    ).rejects.toMatchObject({ code: 'INVALID_PASSPHRASE_OR_TAMPERED' });

    await expect(
      decryptVault({ ...sharedEnvelope, salt: flipFirstBitBase64Url(sharedEnvelope.salt) }, passphrase),
    ).rejects.toMatchObject({ code: 'INVALID_PASSPHRASE_OR_TAMPERED' });
  }, 15_000);

  it('binds all header fields via AES-GCM AAD (verified directly against WebCrypto)', async () => {
    const saltBytes = decodeBase64UrlStrict(sharedEnvelope.salt)!;
    const ivBytes = decodeBase64UrlStrict(sharedEnvelope.iv)!;
    const ctBytes = decodeBase64UrlStrict(sharedEnvelope.ciphertext)!;

    const baseKey = await globalThis.crypto.subtle.importKey('raw', utf8ToBytes(passphrase), 'PBKDF2', false, [
      'deriveKey',
    ]);
    const aesKey = await globalThis.crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: saltBytes, iterations: 600_000, hash: 'SHA-256' },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt'],
    );

    const tamperedAad = buildVaultAad({ ...sharedEnvelope, version: 2 });
    await expect(
      globalThis.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: ivBytes, additionalData: tamperedAad, tagLength: 128 },
        aesKey,
        ctBytes,
      ),
    ).rejects.toThrow();
  }, 15_000);

  it('instantly rejects empty passphrases and tampered envelope fields BEFORE invoking PBKDF2', async () => {
    const start = performance.now();

    await expect(encryptVault(sampleVault, '')).rejects.toMatchObject({ code: 'EMPTY_PASSPHRASE' });
    await expect(encryptVault(sampleVault, '   ')).rejects.toMatchObject({ code: 'EMPTY_PASSPHRASE' });
    await expect(decryptVault(sharedEnvelope, '')).rejects.toMatchObject({ code: 'EMPTY_PASSPHRASE' });

    const invalidEnvelopes: unknown[] = [
      'not-json',
      null,
      [],
      { ...sharedEnvelope, format: 'other-vault' },
      { ...sharedEnvelope, version: 2 },
      { ...sharedEnvelope, kdf: 'PBKDF2-SHA512' },
      { ...sharedEnvelope, iterations: 1000 },
      { ...sharedEnvelope, iterations: 600_001 },
      { ...sharedEnvelope, cipher: 'AES-128-GCM' },
      { ...sharedEnvelope, extraField: 'unexpected' },
      { ...sharedEnvelope, salt: `${sharedEnvelope.salt}=` }, // padded base64url rejected
      { ...sharedEnvelope, salt: encodeBase64Url(new Uint8Array(8)) }, // short salt
      { ...sharedEnvelope, iv: encodeBase64Url(new Uint8Array(8)) }, // short iv
    ];

    for (const env of invalidEnvelopes) {
      await expect(decryptVault(env as EncryptedVaultEnvelope, passphrase)).rejects.toMatchObject({
        code: 'INVALID_ENVELOPE',
      });
    }

    // Must complete in milliseconds (0 PBKDF2 executions!)
    expect(performance.now() - start).toBeLessThan(100);
  });

  it('throws UNSUPPORTED_CRYPTO when WebCrypto subtle is unavailable', async () => {
    const originalCrypto = globalThis.crypto;
    Object.defineProperty(globalThis, 'crypto', {
      value: undefined,
      configurable: true,
    });
    try {
      await expect(encryptVault(sampleVault, passphrase)).rejects.toBeInstanceOf(VaultCryptoError);
      await expect(encryptVault(sampleVault, passphrase)).rejects.toMatchObject({
        code: 'UNSUPPORTED_CRYPTO',
      });
    } finally {
      Object.defineProperty(globalThis, 'crypto', {
        value: originalCrypto,
        configurable: true,
      });
    }
  });
});

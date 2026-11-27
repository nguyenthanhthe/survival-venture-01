const BASE64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

const BASE64URL_DECODE_TABLE = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE64URL_ALPHABET.length; i += 1) {
  BASE64URL_DECODE_TABLE[BASE64URL_ALPHABET.charCodeAt(i)] = i;
}

/**
 * Pure-JS RFC 4648 §5 base64url encoder (no "=" padding, zero Buffer/atob/btoa dependency).
 */
export function encodeBase64Url(bytes: Uint8Array): string {
  const len = bytes.length;
  if (len === 0) return '';

  const chunks: string[] = [];
  let i = 0;
  for (; i + 2 < len; i += 3) {
    const b0 = bytes[i] ?? 0;
    const b1 = bytes[i + 1] ?? 0;
    const b2 = bytes[i + 2] ?? 0;
    const triple = (b0 << 16) | (b1 << 8) | b2;
    chunks.push(
      BASE64URL_ALPHABET.charAt((triple >>> 18) & 0x3f) +
        BASE64URL_ALPHABET.charAt((triple >>> 12) & 0x3f) +
        BASE64URL_ALPHABET.charAt((triple >>> 6) & 0x3f) +
        BASE64URL_ALPHABET.charAt(triple & 0x3f),
    );
  }

  const rem = len - i;
  if (rem === 1) {
    const b0 = bytes[i] ?? 0;
    chunks.push(
      BASE64URL_ALPHABET.charAt((b0 >>> 2) & 0x3f) + BASE64URL_ALPHABET.charAt((b0 << 4) & 0x3f),
    );
  } else if (rem === 2) {
    const b0 = bytes[i] ?? 0;
    const b1 = bytes[i + 1] ?? 0;
    const pair = (b0 << 8) | b1;
    chunks.push(
      BASE64URL_ALPHABET.charAt((pair >>> 10) & 0x3f) +
        BASE64URL_ALPHABET.charAt((pair >>> 4) & 0x3f) +
        BASE64URL_ALPHABET.charAt((pair << 2) & 0x3f),
    );
  }

  return chunks.join('');
}

function decodeChar(str: string, index: number): number {
  const code = str.charCodeAt(index);
  if (code >= 128) return -1;
  return BASE64URL_DECODE_TABLE[code] ?? -1;
}

/**
 * Strict RFC 4648 §5 + §3.5 canonical base64url decoder.
 * Rejects empty input, "=" padding, "+"/"/", whitespace, non-ASCII, invalid length (len % 4 === 1),
 * and non-canonical non-zero trailing padding bits.
 * Returns a Uint8Array backed by a concrete ArrayBuffer for strict WebCrypto BufferSource compatibility.
 */
export function decodeBase64UrlStrict(input: string): Uint8Array<ArrayBuffer> | null {
  const len = input.length;
  if (len === 0) return null;

  const rem = len % 4;
  if (rem === 1) return null;

  const fullQuads = (len - rem) / 4;
  const outLen = fullQuads * 3 + (rem === 2 ? 1 : rem === 3 ? 2 : 0);
  const out = new Uint8Array(new ArrayBuffer(outLen));

  let inPos = 0;
  let outPos = 0;

  for (let q = 0; q < fullQuads; q += 1) {
    const v0 = decodeChar(input, inPos);
    const v1 = decodeChar(input, inPos + 1);
    const v2 = decodeChar(input, inPos + 2);
    const v3 = decodeChar(input, inPos + 3);
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
      return null;
    }
    const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out[outPos] = (triple >>> 16) & 0xff;
    out[outPos + 1] = (triple >>> 8) & 0xff;
    out[outPos + 2] = triple & 0xff;
    inPos += 4;
    outPos += 3;
  }

  if (rem === 2) {
    const v0 = decodeChar(input, inPos);
    const v1 = decodeChar(input, inPos + 1);
    if (v0 < 0 || v1 < 0) return null;
    // RFC 4648 §3.5: bottom 4 bits of final 6-bit group must be zero.
    if ((v1 & 0x0f) !== 0) return null;
    out[outPos] = ((v0 << 2) | (v1 >>> 4)) & 0xff;
  } else if (rem === 3) {
    const v0 = decodeChar(input, inPos);
    const v1 = decodeChar(input, inPos + 1);
    const v2 = decodeChar(input, inPos + 2);
    if (v0 < 0 || v1 < 0 || v2 < 0) return null;
    // RFC 4648 §3.5: bottom 2 bits of final 6-bit group must be zero.
    if ((v2 & 0x03) !== 0) return null;
    const triple = (v0 << 12) | (v1 << 6) | v2;
    out[outPos] = (triple >>> 10) & 0xff;
    out[outPos + 1] = (triple >>> 2) & 0xff;
  }

  return out;
}

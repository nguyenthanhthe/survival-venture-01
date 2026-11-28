const TEXT_ENCODER = new TextEncoder();

const BASE64_STD_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const BASE64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

const BASE64_STD_DECODE = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE64_STD_ALPHABET.length; i += 1) {
  BASE64_STD_DECODE[BASE64_STD_ALPHABET.charCodeAt(i)] = i;
}

const BASE64URL_DECODE = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE64URL_ALPHABET.length; i += 1) {
  BASE64URL_DECODE[BASE64URL_ALPHABET.charCodeAt(i)] = i;
}

/**
 * Copies any Uint8Array (including subarrays or SharedArrayBuffer views) into a
 * fresh Uint8Array backed by a concrete ArrayBuffer for strict TS 5.9 WebCrypto
 * and CompressionStream BufferSource compatibility.
 */
export function toConcreteBytes(input: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(input.byteLength));
  copy.set(input);
  return copy;
}

/**
 * Encodes a UTF-8 string into a concrete ArrayBuffer-backed Uint8Array.
 */
export function utf8ToBytes(text: string): Uint8Array<ArrayBuffer> {
  return toConcreteBytes(TEXT_ENCODER.encode(text));
}

/**
 * Pure-JS RFC 4648 §4 standard base64 encoder (zero Node-only or DOM btoa dependency).
 */
export function encodeBase64(bytes: Uint8Array): string {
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
      BASE64_STD_ALPHABET.charAt((triple >>> 18) & 0x3f) +
        BASE64_STD_ALPHABET.charAt((triple >>> 12) & 0x3f) +
        BASE64_STD_ALPHABET.charAt((triple >>> 6) & 0x3f) +
        BASE64_STD_ALPHABET.charAt(triple & 0x3f),
    );
  }

  const rem = len - i;
  if (rem === 1) {
    const b0 = bytes[i] ?? 0;
    chunks.push(
      BASE64_STD_ALPHABET.charAt((b0 >>> 2) & 0x3f) +
        BASE64_STD_ALPHABET.charAt((b0 << 4) & 0x3f) +
        '==',
    );
  } else if (rem === 2) {
    const b0 = bytes[i] ?? 0;
    const b1 = bytes[i + 1] ?? 0;
    const pair = (b0 << 8) | b1;
    chunks.push(
      BASE64_STD_ALPHABET.charAt((pair >>> 10) & 0x3f) +
        BASE64_STD_ALPHABET.charAt((pair >>> 4) & 0x3f) +
        BASE64_STD_ALPHABET.charAt((pair << 2) & 0x3f) +
        '=',
    );
  }

  return chunks.join('');
}

/**
 * Pure-JS tolerant standard base64 decoder (ignores ASCII whitespace; accepts optional "=" padding).
 * Returns null on malformed input. Zero Node-only or DOM atob dependency.
 */
export function decodeBase64(input: string): Uint8Array<ArrayBuffer> | null {
  const cleaned = input.replace(/[\r\n\t ]+/g, '');
  if (cleaned.length === 0) {
    return new Uint8Array(new ArrayBuffer(0));
  }

  let end = cleaned.length;
  let pad = 0;
  while (end > 0 && cleaned.charCodeAt(end - 1) === 0x3d /* '=' */) {
    end -= 1;
    pad += 1;
  }
  if (pad > 2) return null;
  const bodyLen = end;
  const rem = bodyLen % 4;
  if (rem === 1) return null;
  if (pad > 0 && (bodyLen + pad) % 4 !== 0) return null;

  const fullQuads = (bodyLen - rem) / 4;
  const outLen = fullQuads * 3 + (rem === 2 ? 1 : rem === 3 ? 2 : 0);
  const out = new Uint8Array(new ArrayBuffer(outLen));

  let inPos = 0;
  let outPos = 0;
  for (let q = 0; q < fullQuads; q += 1) {
    const c0 = cleaned.charCodeAt(inPos);
    const c1 = cleaned.charCodeAt(inPos + 1);
    const c2 = cleaned.charCodeAt(inPos + 2);
    const c3 = cleaned.charCodeAt(inPos + 3);
    if (c0 >= 128 || c1 >= 128 || c2 >= 128 || c3 >= 128) return null;
    const v0 = BASE64_STD_DECODE[c0] ?? -1;
    const v1 = BASE64_STD_DECODE[c1] ?? -1;
    const v2 = BASE64_STD_DECODE[c2] ?? -1;
    const v3 = BASE64_STD_DECODE[c3] ?? -1;
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) return null;
    const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out[outPos] = (triple >>> 16) & 0xff;
    out[outPos + 1] = (triple >>> 8) & 0xff;
    out[outPos + 2] = triple & 0xff;
    inPos += 4;
    outPos += 3;
  }

  if (rem === 2) {
    const c0 = cleaned.charCodeAt(inPos);
    const c1 = cleaned.charCodeAt(inPos + 1);
    if (c0 >= 128 || c1 >= 128) return null;
    const v0 = BASE64_STD_DECODE[c0] ?? -1;
    const v1 = BASE64_STD_DECODE[c1] ?? -1;
    if (v0 < 0 || v1 < 0) return null;
    out[outPos] = ((v0 << 2) | (v1 >>> 4)) & 0xff;
  } else if (rem === 3) {
    const c0 = cleaned.charCodeAt(inPos);
    const c1 = cleaned.charCodeAt(inPos + 1);
    const c2 = cleaned.charCodeAt(inPos + 2);
    if (c0 >= 128 || c1 >= 128 || c2 >= 128) return null;
    const v0 = BASE64_STD_DECODE[c0] ?? -1;
    const v1 = BASE64_STD_DECODE[c1] ?? -1;
    const v2 = BASE64_STD_DECODE[c2] ?? -1;
    if (v0 < 0 || v1 < 0 || v2 < 0) return null;
    const triple = (v0 << 12) | (v1 << 6) | v2;
    out[outPos] = (triple >>> 10) & 0xff;
    out[outPos + 1] = (triple >>> 2) & 0xff;
  }

  return out;
}

/**
 * Pure-JS RFC 4648 §5 unpadded base64url encoder (zero Node-only or DOM btoa dependency).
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

function decodeBase64UrlChar(str: string, index: number): number {
  const code = str.charCodeAt(index);
  if (code >= 128) return -1;
  return BASE64URL_DECODE[code] ?? -1;
}

/**
 * Strict RFC 4648 §5 + §3.5 canonical base64url decoder.
 * Rejects empty strings, "=" padding, "+"/"/", whitespace, non-ASCII,
 * invalid length (len % 4 === 1), and non-zero trailing padding bits.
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
    const v0 = decodeBase64UrlChar(input, inPos);
    const v1 = decodeBase64UrlChar(input, inPos + 1);
    const v2 = decodeBase64UrlChar(input, inPos + 2);
    const v3 = decodeBase64UrlChar(input, inPos + 3);
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) return null;
    const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out[outPos] = (triple >>> 16) & 0xff;
    out[outPos + 1] = (triple >>> 8) & 0xff;
    out[outPos + 2] = triple & 0xff;
    inPos += 4;
    outPos += 3;
  }

  if (rem === 2) {
    const v0 = decodeBase64UrlChar(input, inPos);
    const v1 = decodeBase64UrlChar(input, inPos + 1);
    if (v0 < 0 || v1 < 0) return null;
    if ((v1 & 0x0f) !== 0) return null;
    out[outPos] = ((v0 << 2) | (v1 >>> 4)) & 0xff;
  } else if (rem === 3) {
    const v0 = decodeBase64UrlChar(input, inPos);
    const v1 = decodeBase64UrlChar(input, inPos + 1);
    const v2 = decodeBase64UrlChar(input, inPos + 2);
    if (v0 < 0 || v1 < 0 || v2 < 0) return null;
    if ((v2 & 0x03) !== 0) return null;
    const triple = (v0 << 12) | (v1 << 6) | v2;
    out[outPos] = (triple >>> 10) & 0xff;
    out[outPos + 1] = (triple >>> 2) & 0xff;
  }

  return out;
}

/**
 * Pure-JS JWT base64url decoder (unpadded RFC 4648 §5; tolerates non-canonical trailing bits
 * occasionally produced by non-strict JWT libraries, while rejecting invalid chars and len%4===1).
 */
export function decodeBase64UrlJwt(input: string): Uint8Array<ArrayBuffer> | null {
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
    const v0 = decodeBase64UrlChar(input, inPos);
    const v1 = decodeBase64UrlChar(input, inPos + 1);
    const v2 = decodeBase64UrlChar(input, inPos + 2);
    const v3 = decodeBase64UrlChar(input, inPos + 3);
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) return null;
    const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out[outPos] = (triple >>> 16) & 0xff;
    out[outPos + 1] = (triple >>> 8) & 0xff;
    out[outPos + 2] = triple & 0xff;
    inPos += 4;
    outPos += 3;
  }

  if (rem === 2) {
    const v0 = decodeBase64UrlChar(input, inPos);
    const v1 = decodeBase64UrlChar(input, inPos + 1);
    if (v0 < 0 || v1 < 0) return null;
    out[outPos] = ((v0 << 2) | (v1 >>> 4)) & 0xff;
  } else if (rem === 3) {
    const v0 = decodeBase64UrlChar(input, inPos);
    const v1 = decodeBase64UrlChar(input, inPos + 1);
    const v2 = decodeBase64UrlChar(input, inPos + 2);
    if (v0 < 0 || v1 < 0 || v2 < 0) return null;
    const triple = (v0 << 12) | (v1 << 6) | v2;
    out[outPos] = (triple >>> 10) & 0xff;
    out[outPos + 1] = (triple >>> 2) & 0xff;
  }

  return out;
}

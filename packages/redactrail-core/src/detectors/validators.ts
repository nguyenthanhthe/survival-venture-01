import { isRedactedPlaceholder } from '../redaction/placeholders.js';

/**
 * Complete official SWIFT / ISO 13616 88-country IBAN length table.
 */
export const IBAN_COUNTRY_LENGTHS: Readonly<Record<string, number>> = Object.freeze({
  AD: 24,
  AE: 23,
  AL: 28,
  AT: 20,
  AZ: 28,
  BA: 20,
  BE: 16,
  BG: 22,
  BH: 22,
  BI: 27,
  BR: 29,
  BY: 28,
  CH: 21,
  CR: 22,
  CY: 28,
  CZ: 24,
  DE: 22,
  DJ: 27,
  DK: 18,
  DO: 28,
  EE: 20,
  EG: 29,
  ES: 24,
  FI: 18,
  FK: 18,
  FO: 18,
  FR: 27,
  GB: 22,
  GE: 22,
  GI: 23,
  GL: 18,
  GR: 27,
  GT: 28,
  HN: 28,
  HR: 21,
  HU: 28,
  IE: 22,
  IL: 23,
  IQ: 23,
  IS: 26,
  IT: 27,
  JO: 30,
  KW: 30,
  KZ: 20,
  LB: 28,
  LC: 32,
  LI: 21,
  LT: 20,
  LU: 20,
  LV: 21,
  LY: 25,
  MC: 27,
  MD: 24,
  ME: 22,
  MK: 19,
  MN: 20,
  MR: 27,
  MT: 31,
  MU: 30,
  NI: 28,
  NL: 18,
  NO: 15,
  OM: 23,
  PK: 24,
  PL: 28,
  PS: 29,
  PT: 25,
  QA: 29,
  RO: 24,
  RS: 22,
  RU: 33,
  SA: 24,
  SC: 31,
  SD: 18,
  SE: 24,
  SI: 19,
  SK: 24,
  SM: 27,
  SO: 23,
  ST: 25,
  SV: 28,
  TL: 23,
  TN: 24,
  TR: 26,
  UA: 29,
  VA: 22,
  VG: 24,
  XK: 20,
  YE: 30,
});

/**
 * Real Luhn Mod-10 checksum verification.
 * Accepts digit strings (or formatted card strings by stripping spaces/hyphens).
 */
export function isValidLuhn(input: string): boolean {
  const digits = input.replace(/[\s-]/g, '');
  if (!/^\d{13,19}$/.test(digits)) return false;
  // Reject all identical digits (e.g. 0000000000000000)
  if (/^(\d)\1+$/.test(digits)) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let digit = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

export const luhnCheck = isValidLuhn;

/**
 * Validates payment card IIN/BIN prefix and exact network digit length.
 */
export function isValidCardIinAndLength(digits: string): boolean {
  const len = digits.length;
  // Visa: 4, len 13 | 16 | 19
  if (digits.startsWith('4')) {
    return len === 13 || len === 16 || len === 19;
  }
  // Mastercard: 51-55 or 2221-2720, len 16
  if (/^(?:5[1-5]|222[1-9]|22[3-9]\d|2[3-6]\d{2}|27[01]\d|2720)/.test(digits)) {
    return len === 16;
  }
  // American Express: 34 | 37, len 15
  if (/^3[47]/.test(digits)) {
    return len === 15;
  }
  // Discover: 6011, 65, 644-649, 622126-622925, len 16 | 19
  if (/^(?:6011|65|64[4-9]|622(?:12[6-9]|1[3-9]\d|[2-8]\d{2}|9[01]\d|92[0-5]))/.test(digits)) {
    return len === 16 || len === 19;
  }
  // Diners Club: 300-305, 3095, 36, 38, 39, len 14..19
  if (/^(?:30[0-5]|3095|36|38|39)/.test(digits)) {
    return len >= 14 && len <= 19;
  }
  // JCB: 3528-3589, len 16..19
  if (/^35(?:2[89]|[3-8]\d)/.test(digits)) {
    return len >= 16 && len <= 19;
  }
  // UnionPay: 62, len 16..19
  if (digits.startsWith('62')) {
    return len >= 16 && len <= 19;
  }
  // Maestro: 50, 56-58, 67, len 13..19
  if (/^(?:50|5[6-8]|67)/.test(digits)) {
    return len >= 13 && len <= 19;
  }
  // Mir: 2200-2204, len 16..19
  if (/^220[0-4]/.test(digits)) {
    return len >= 16 && len <= 19;
  }
  // RuPay: 60, 6521, 6522, 81, 82, 508, len 16
  if (/^(?:60|6521|6522|81|82|508)/.test(digits)) {
    return len === 16;
  }
  return false;
}

/**
 * Validates IBAN via ISO 13616 country length table + piecewise ISO 7064 Mod-97-10 checksum.
 */
export function isValidIban(input: string): boolean {
  const compact = input.replace(/\s+/g, '').toUpperCase();
  if (compact.length < 15 || compact.length > 34) return false;
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(compact)) return false;

  const country = compact.slice(0, 2);
  const expectedLen = IBAN_COUNTRY_LENGTHS[country];
  if (expectedLen === undefined || compact.length !== expectedLen) {
    return false;
  }

  const checkDigits = Number(compact.slice(2, 4));
  if (checkDigits < 2 || checkDigits > 98) return false;

  // Piecewise ISO 7064 Mod-97 (max intermediate value 9635 -> zero float precision loss)
  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let rem = 0;
  for (let i = 0; i < rearranged.length; i += 1) {
    const c = rearranged.charCodeAt(i);
    if (c >= 48 && c <= 57) {
      rem = (rem * 10 + (c - 48)) % 97;
    } else if (c >= 65 && c <= 90) {
      rem = (rem * 100 + (c - 55)) % 97;
    } else {
      return false;
    }
  }
  return rem === 1;
}

/**
 * Validates US Social Security Number against official SSA area/group/serial rules:
 * - Area (first 3 digits): 001..899 excluding 666
 * - Group (middle 2 digits): 01..99
 * - Serial (last 4 digits): 0001..9999
 */
export function isValidUsSsn(input: string): boolean {
  const digits = input.replace(/[\s-]/g, '');
  if (!/^\d{9}$/.test(digits)) return false;
  const area = Number(digits.slice(0, 3));
  const group = Number(digits.slice(3, 5));
  const serial = Number(digits.slice(5, 9));
  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0) return false;
  if (serial === 0) return false;
  return true;
}

/**
 * Validates dotted-quad IPv4 address (each octet 0..255, no leading zeros on multi-digit octets).
 */
export function isValidIpv4(raw: string): boolean {
  const parts = raw.split('.');
  if (parts.length !== 4) return false;
  for (let i = 0; i < 4; i += 1) {
    const p = parts[i];
    if (!p || p.length === 0 || p.length > 3 || !/^\d+$/.test(p)) return false;
    if (p.length > 1 && p.charCodeAt(0) === 0x30 /* '0' */) return false;
    const val = Number(p);
    if (val < 0 || val > 255) return false;
  }
  return true;
}

/**
 * Strict RFC 4291 structural IPv6 validator (handles compressed `::`, IPv4-mapped `::ffff:192.0.2.1`,
 * rejects timestamps `12:34:56`, MAC addresses, `::`, `:::`, double `::`, and CSS/C++ `::fade`/`cafe::`).
 */
export function isValidIpv6(raw: string): boolean {
  if (raw.length < 3 || raw.length > 45) return false;
  if (raw.includes(':::')) return false;
  if (raw.startsWith(':') && !raw.startsWith('::')) return false;
  if (raw.endsWith(':') && !raw.endsWith('::')) return false;

  const parts = raw.split('::');
  if (parts.length > 2) return false;

  const isCompressed = parts.length === 2;
  const leftStr = parts[0] ?? '';
  const rightStr = parts[1] ?? '';

  const left = leftStr.length > 0 ? leftStr.split(':') : [];
  const right = rightStr.length > 0 ? rightStr.split(':') : [];

  if (left.length === 0 && right.length === 0) return false; // bare "::"

  let ipv4Weight = 0;
  if (right.length > 0) {
    const last = right[right.length - 1] ?? '';
    if (last.includes('.')) {
      if (!isValidIpv4(last)) return false;
      right.pop();
      ipv4Weight = 2;
    }
  } else if (!isCompressed && left.length > 0) {
    const last = left[left.length - 1] ?? '';
    if (last.includes('.')) {
      if (!isValidIpv4(last)) return false;
      left.pop();
      ipv4Weight = 2;
    }
  }

  for (const g of left) {
    if (!/^[0-9A-Fa-f]{1,4}$/.test(g)) return false;
  }
  for (const g of right) {
    if (!/^[0-9A-Fa-f]{1,4}$/.test(g)) return false;
  }

  const totalGroups = left.length + right.length + ipv4Weight;
  if (isCompressed) {
    if (totalGroups > 7) return false;
    // Guard against C++/Rust/CSS tokens like `::fade`, `cafe::`, `::bad`
    if (totalGroups === 1 && ipv4Weight === 0) {
      const single = left[0] ?? right[0] ?? '';
      if (!/\d/.test(single)) return false;
    }
  } else {
    if (totalGroups !== 8) return false;
  }

  return true;
}

const ASCII_FREQ_SCRATCH = new Int32Array(128);

/**
 * Exact Shannon entropy H(X) = -sum(p_i * log2(p_i)) in bits per UTF-16 code unit.
 */
export function shannonEntropy(str: string): number {
  const len = str.length;
  if (len <= 1) return 0;

  ASCII_FREQ_SCRATCH.fill(0);
  let nonAscii: Map<number, number> | null = null;

  for (let i = 0; i < len; i += 1) {
    const c = str.charCodeAt(i);
    if (c < 128) {
      ASCII_FREQ_SCRATCH[c] = (ASCII_FREQ_SCRATCH[c] ?? 0) + 1;
    } else {
      if (!nonAscii) nonAscii = new Map<number, number>();
      nonAscii.set(c, (nonAscii.get(c) ?? 0) + 1);
    }
  }

  let entropy = 0;
  for (let i = 0; i < 128; i += 1) {
    const count = ASCII_FREQ_SCRATCH[i] ?? 0;
    if (count > 0) {
      const p = count / len;
      entropy -= p * Math.log2(p);
    }
  }
  if (nonAscii) {
    for (const count of nonAscii.values()) {
      const p = count / len;
      entropy -= p * Math.log2(p);
    }
  }
  return entropy;
}

const BENIGN_PLACEHOLDER_SUBSTR_RE =
  /(?:your[_-]?key(?:[_-]?here)?|your[_-]?api[_-]?key|your[_-]?secret(?:[_-]?here)?|your[_-]?token(?:[_-]?here)?|your[_-]?password(?:[_-]?here)?|change[_-]?me|placeholder|replace[_-]?me|replace[_-]?with|insert[_-]?here|not[_-]?a[_-]?secret|redacted|sanitized)/i;

const BENIGN_EXACT_RE =
  /^(?:example|sample|dummy|test|fake|mock|demo|none|null|undefined|true|false|default|secret|password|token|apikey|api_key)$/i;

const BENIGN_PREFIX_RE = /^(?:test|fake|mock|sample|demo|dummy|example)[_-]/i;

const TEMPLATE_VAR_RE = /^(?:\$\{[^}]+\}|\{\{[^}]+\}\}|<[^>]+>|\$[A-Z_][A-Z0-9_]*)$/;

export function isAlreadyMaskedOrBenign(val: string): boolean {
  const trimmed = val.trim();
  if (trimmed.length === 0) return true;
  if (isRedactedPlaceholder(trimmed)) return true;
  if (/^\*{3,}$/.test(trimmed)) return true;
  if (TEMPLATE_VAR_RE.test(trimmed)) return true;
  if (BENIGN_EXACT_RE.test(trimmed)) return true;
  if (BENIGN_PLACEHOLDER_SUBSTR_RE.test(trimmed)) return true;
  if (BENIGN_PREFIX_RE.test(trimmed)) return true;
  if (/\bexample\b/i.test(trimmed)) return true;
  return false;
}

import type { ZipErrorCode } from '../types.js';

export class ZipError extends Error {
  readonly code: ZipErrorCode;

  constructor(code: ZipErrorCode, message: string) {
    super(message);
    this.name = 'ZipError';
    this.code = code;
  }
}

const textDecoder = new TextDecoder('utf-8', { fatal: false });
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const WINDOWS_DRIVE_RE = /^[A-Za-z]:/;

export interface ValidatedZipPath {
  path: string;
  isDirectory: boolean;
}

/**
 * Strictly validates a raw ZIP entry path against Zip-Slip traversal, NUL/control
 * characters, backslashes, leading `/`, Windows drive prefixes, empty interior
 * segments, and `..` / interior `.` segments.
 */
export function validateZipEntryPath(
  rawNameBytes: Uint8Array,
  isDirHint: boolean,
): ValidatedZipPath {
  // 1. Reject raw NUL bytes before decoding
  for (let i = 0; i < rawNameBytes.length; i += 1) {
    if (rawNameBytes[i] === 0x00) {
      throw new ZipError('ZIP_SLIP', 'ZIP entry path contains NUL byte.');
    }
  }

  const decoded = textDecoder.decode(rawNameBytes);
  return validateSafeArchivePathString(decoded, isDirHint);
}

export function validateSafeArchivePathString(
  rawPath: string,
  isDirHint = false,
): ValidatedZipPath {
  if (CONTROL_CHAR_RE.test(rawPath)) {
    throw new ZipError('ZIP_SLIP', 'Archive entry path contains control characters.');
  }

  if (rawPath.includes('\\')) {
    throw new ZipError('ZIP_SLIP', `Archive entry path contains backslash: "${rawPath}".`);
  }

  if (rawPath.startsWith('/')) {
    throw new ZipError('ZIP_SLIP', `Archive entry path must be relative, got "${rawPath}".`);
  }

  if (WINDOWS_DRIVE_RE.test(rawPath)) {
    throw new ZipError('ZIP_SLIP', `Archive entry path contains Windows drive prefix: "${rawPath}".`);
  }

  const endsWithSlash = rawPath.endsWith('/');
  const isDirectory = isDirHint || endsWithSlash;

  // Strip a single harmless leading `./` prefix only after drive check, then re-check drive
  let normalized = rawPath;
  while (normalized.startsWith('./')) {
    normalized = normalized.slice(2);
  }

  if (WINDOWS_DRIVE_RE.test(normalized)) {
    throw new ZipError('ZIP_SLIP', `Archive entry path contains Windows drive prefix: "${rawPath}".`);
  }

  if (endsWithSlash) {
    normalized = normalized.slice(0, -1);
  }

  if (normalized.length === 0) {
    throw new ZipError('ZIP_SLIP', 'Archive entry path is empty.');
  }

  const segments = normalized.split('/');
  for (const seg of segments) {
    if (seg.length === 0) {
      throw new ZipError('ZIP_SLIP', `Archive entry path contains empty segment: "${rawPath}".`);
    }
    if (seg === '..') {
      throw new ZipError('ZIP_SLIP', `Archive entry path attempts directory traversal: "${rawPath}".`);
    }
    if (seg === '.') {
      throw new ZipError('ZIP_SLIP', `Archive entry path contains interior dot segment: "${rawPath}".`);
    }
    if (WINDOWS_DRIVE_RE.test(seg)) {
      throw new ZipError('ZIP_SLIP', `Archive entry path segment contains drive letter: "${rawPath}".`);
    }
  }

  return {
    path: segments.join('/'),
    isDirectory,
  };
}

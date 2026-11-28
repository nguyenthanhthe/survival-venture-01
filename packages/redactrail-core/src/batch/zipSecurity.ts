import type { ZipLimits } from '../types.js';

export type ZipErrorCode =
  | 'INVALID_ARCHIVE'
  | 'UNSUPPORTED_ZIP64'
  | 'UNSUPPORTED_MULTIDISK'
  | 'UNSUPPORTED_COMPRESSION'
  | 'ENCRYPTED_ENTRY'
  | 'UNSAFE_PATH'
  | 'UNSAFE_SYMLINK'
  | 'DUPLICATE_PATH'
  | 'OVERLAPPING_ENTRIES'
  | 'TOO_MANY_ENTRIES'
  | 'ENTRY_TOO_LARGE'
  | 'TOTAL_SIZE_EXCEEDED'
  | 'ZIP_BOMB_RATIO'
  | 'CRC_MISMATCH'
  | 'SIZE_MISMATCH'
  | 'HEADER_MISMATCH'
  | 'DECOMPRESS_FAILED'
  | 'ARCHIVE_TOO_LARGE';

export class ZipError extends Error {
  readonly code: ZipErrorCode;
  readonly entryPath?: string;

  constructor(code: ZipErrorCode, message: string, entryPath?: string) {
    super(message);
    this.name = 'ZipError';
    this.code = code;
    if (entryPath !== undefined) {
      this.entryPath = entryPath;
    }
  }
}

export const ZIP_SAFETY_LIMITS: Readonly<ZipLimits> = Object.freeze({
  maxArchiveBytes: 50 * 1024 * 1024, // 50 MiB
  maxEntries: 500,
  maxEntryUncompressedBytes: 10 * 1024 * 1024, // 10 MiB
  maxTotalUncompressedBytes: 50 * 1024 * 1024, // 50 MiB
  maxCompressionRatio: 100,
  ratioThresholdBytes: 64 * 1024, // 64 KiB grace threshold
});

export function resolveZipLimits(overrides?: Partial<ZipLimits>): ZipLimits {
  return {
    maxArchiveBytes: overrides?.maxArchiveBytes ?? ZIP_SAFETY_LIMITS.maxArchiveBytes,
    maxEntries: overrides?.maxEntries ?? ZIP_SAFETY_LIMITS.maxEntries,
    maxEntryUncompressedBytes:
      overrides?.maxEntryUncompressedBytes ?? ZIP_SAFETY_LIMITS.maxEntryUncompressedBytes,
    maxTotalUncompressedBytes:
      overrides?.maxTotalUncompressedBytes ?? ZIP_SAFETY_LIMITS.maxTotalUncompressedBytes,
    maxCompressionRatio: overrides?.maxCompressionRatio ?? ZIP_SAFETY_LIMITS.maxCompressionRatio,
    ratioThresholdBytes: overrides?.ratioThresholdBytes ?? ZIP_SAFETY_LIMITS.ratioThresholdBytes,
  };
}

/**
 * Strict Zip-Slip validator for both ZIP reader and ZIP writer entry paths.
 * Rejects empty paths, >1024 chars, NUL/C0/DEL chars, backslashes, leading slashes,
 * Windows drive prefixes (`C:...`), `:` in segment 0, empty segments (`a//b`),
 * `.` or `..` segments, and nesting depth > 64.
 */
export function validateZipEntryPath(rawPath: string, allowTrailingSlash = false): string {
  if (typeof rawPath !== 'string' || rawPath.length === 0 || rawPath.length > 1024) {
    throw new ZipError('UNSAFE_PATH', 'ZIP entry path is empty or exceeds 1024 characters.', rawPath);
  }

  for (let i = 0; i < rawPath.length; i += 1) {
    const code = rawPath.charCodeAt(i);
    if (
      code <= 0x1f ||
      code === 0x7f ||
      (code >= 0x80 && code <= 0x9f) ||
      (code >= 0x202a && code <= 0x202e) ||
      (code >= 0x2066 && code <= 0x2069) ||
      code === 0xfeff
    ) {
      throw new ZipError(
        'UNSAFE_PATH',
        'ZIP entry path contains NUL, control, BOM, or bidirectional override characters.',
        rawPath,
      );
    }
  }

  if (rawPath.includes('\\')) {
    throw new ZipError('UNSAFE_PATH', 'ZIP entry path must not contain backslashes.', rawPath);
  }

  if (rawPath.startsWith('/')) {
    throw new ZipError('UNSAFE_PATH', 'ZIP entry path must not be absolute (leading "/").', rawPath);
  }

  if (/^[A-Za-z]:/.test(rawPath)) {
    throw new ZipError('UNSAFE_PATH', 'ZIP entry path must not contain a drive letter.', rawPath);
  }

  const isDir = allowTrailingSlash && rawPath.endsWith('/');
  const body = isDir ? rawPath.slice(0, -1) : rawPath;
  if (body.length === 0) {
    throw new ZipError('UNSAFE_PATH', 'ZIP directory entry path is empty.', rawPath);
  }

  const segments = body.split('/');
  if (segments.length > 64) {
    throw new ZipError('UNSAFE_PATH', 'ZIP entry path exceeds maximum depth of 64 segments.', rawPath);
  }

  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i];
    if (seg === undefined || seg.length === 0 || seg === '.' || seg === '..') {
      throw new ZipError(
        'UNSAFE_PATH',
        `ZIP entry path contains forbidden segment "${seg ?? ''}".`,
        rawPath,
      );
    }
    if (seg !== seg.trim() || seg.endsWith('.')) {
      throw new ZipError(
        'UNSAFE_PATH',
        `ZIP entry path segment "${seg}" has leading/trailing whitespace or a trailing dot.`,
        rawPath,
      );
    }
    if (i === 0 && seg.includes(':')) {
      throw new ZipError('UNSAFE_PATH', 'ZIP entry path contains ":" in root segment.', rawPath);
    }
  }

  return isDir ? `${segments.join('/')}/` : segments.join('/');
}

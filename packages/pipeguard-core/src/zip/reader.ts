import { toArrayBufferBytes } from '../crypto.js';
import type { ZipArchiveEntry, ZipReadLimits } from '../types.js';
import { crc32 } from './crc32.js';
import { ZipError, validateZipEntryPath } from './path.js';

const EOCD_SIG = 0x06054b50;
const CD_HEADER_SIG = 0x02014b50;
const LFH_SIG = 0x04034b50;

const DEFAULT_MAX_FILES = 500;
const DEFAULT_MAX_FILE_BYTES = 5 * 1024 * 1024;
const DEFAULT_MAX_TOTAL_BYTES = 25 * 1024 * 1024;
const DEFAULT_MAX_COMPRESSION_RATIO = 100;
const DEFAULT_MIN_RATIO_CHECK_BYTES = 16 * 1024;
const STREAM_CHUNK_BYTES = 16 * 1024;

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function findEocdOffset(view: DataView, byteLength: number): number {
  const minPos = Math.max(0, byteLength - 22 - 65535);
  for (let pos = byteLength - 22; pos >= minPos; pos -= 1) {
    if (view.getUint32(pos, true) !== EOCD_SIG) continue;
    const commentLen = view.getUint16(pos + 20, true);
    if (pos + 22 + commentLen === byteLength) {
      return pos;
    }
  }
  return -1;
}

async function inflateDeflateRawStreaming(
  compressed: Uint8Array,
  declaredUncompSize: number,
  runningTotalBytes: number,
  limits: {
    maxFileBytes: number;
    maxTotalBytes: number;
    maxCompressionRatio: number;
    minRatioCheckBytes: number;
  },
): Promise<Uint8Array> {
  if (typeof DecompressionStream !== 'function' || typeof ReadableStream !== 'function') {
    throw new ZipError(
      'UNSUPPORTED_FEATURE',
      'DecompressionStream("deflate-raw") is unavailable in this runtime.',
    );
  }

  const compSize = compressed.byteLength;
  const chunks: Uint8Array[] = [];
  let entryBytes = 0;
  let feedOffset = 0;

  // Pull-based ReadableStream avoids floating writer.write() unhandled rejections on abort!
  const sourceStream = new ReadableStream<Uint8Array<ArrayBuffer>>({
    pull(controller) {
      if (feedOffset >= compressed.byteLength) {
        controller.close();
        return;
      }
      const nextEnd = Math.min(feedOffset + STREAM_CHUNK_BYTES, compressed.byteLength);
      const slice = toArrayBufferBytes(compressed.subarray(feedOffset, nextEnd));
      feedOffset = nextEnd;
      controller.enqueue(slice);
    },
  });

  const ds = new DecompressionStream('deflate-raw');
  const decompressedStream = sourceStream.pipeThrough(
    ds as unknown as ReadableWritablePair<Uint8Array, Uint8Array<ArrayBuffer>>,
  );
  const reader = decompressedStream.getReader();

  try {
    while (true) {
      let readResult: ReadableStreamReadResult<Uint8Array>;
      try {
        readResult = await reader.read();
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throw new ZipError('DECOMPRESSION_FAILED', `DEFLATE decompression failed: ${msg}`);
      }

      if (readResult.done) break;
      const chunk = readResult.value;
      if (!chunk || chunk.byteLength === 0) continue;

      entryBytes += chunk.byteLength;

      // Immediate streaming Zip-Bomb & lying-header guards
      if (entryBytes > limits.maxFileBytes) {
        await reader.cancel('File size limit exceeded').catch(() => {});
        throw new ZipError(
          'ZIP_BOMB',
          `Decompressed entry exceeds maxFileBytes (${limits.maxFileBytes}).`,
        );
      }
      if (runningTotalBytes + entryBytes > limits.maxTotalBytes) {
        await reader.cancel('Total archive size limit exceeded').catch(() => {});
        throw new ZipError(
          'ZIP_BOMB',
          `Total decompressed archive bytes exceed maxTotalBytes (${limits.maxTotalBytes}).`,
        );
      }
      if (
        entryBytes >= limits.minRatioCheckBytes &&
        (compSize === 0 || entryBytes / compSize > limits.maxCompressionRatio)
      ) {
        await reader.cancel('Compression ratio limit exceeded').catch(() => {});
        throw new ZipError(
          'ZIP_BOMB',
          `Entry compression ratio exceeds maxCompressionRatio (${limits.maxCompressionRatio}:1).`,
        );
      }
      if (entryBytes > declaredUncompSize) {
        await reader.cancel('Decompressed size exceeds declared header size').catch(() => {});
        throw new ZipError(
          'SIZE_MISMATCH',
          `Decompressed stream (${entryBytes} bytes) exceeded declared size (${declaredUncompSize} bytes).`,
        );
      }

      chunks.push(chunk);
    }
  } finally {
    reader.releaseLock();
  }

  const output = new Uint8Array(entryBytes);
  let outOffset = 0;
  for (const c of chunks) {
    output.set(c, outOffset);
    outOffset += c.byteLength;
  }
  return output;
}

/**
 * Pure-TS hardened streaming ZIP reader (zero Node built-ins; supports STORE & DEFLATE).
 * Defends against Zip-Slip, symlinks/special files, duplicate shadowing, LFH/CD differentials,
 * encrypted/ZIP64/multi-disk archives, lying-header DEFLATE zip bombs, and CRC-32 corruption.
 */
export async function readZipArchive(
  input: Uint8Array | ArrayBuffer,
  limits?: ZipReadLimits,
): Promise<ZipArchiveEntry[]> {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  const maxFiles = limits?.maxFiles ?? DEFAULT_MAX_FILES;
  const maxFileBytes = limits?.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const maxTotalBytes = limits?.maxTotalBytes ?? DEFAULT_MAX_TOTAL_BYTES;
  const maxCompressionRatio = limits?.maxCompressionRatio ?? DEFAULT_MAX_COMPRESSION_RATIO;
  const minRatioCheckBytes = limits?.minRatioCheckBytes ?? DEFAULT_MIN_RATIO_CHECK_BYTES;

  if (bytes.byteLength < 22) {
    throw new ZipError('INVALID_ARCHIVE', 'Archive is too small to contain a valid ZIP EOCD record.');
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const eocdPos = findEocdOffset(view, bytes.byteLength);
  if (eocdPos < 0) {
    throw new ZipError('INVALID_ARCHIVE', 'Missing or invalid ZIP End of Central Directory (EOCD).');
  }

  const diskNum = view.getUint16(eocdPos + 4, true);
  const cdStartDisk = view.getUint16(eocdPos + 6, true);
  const entriesOnDisk = view.getUint16(eocdPos + 8, true);
  const totalEntries = view.getUint16(eocdPos + 10, true);
  const cdSize = view.getUint32(eocdPos + 12, true);
  const cdOffset = view.getUint32(eocdPos + 16, true);

  if (
    entriesOnDisk === 0xffff ||
    totalEntries === 0xffff ||
    cdSize === 0xffffffff ||
    cdOffset === 0xffffffff
  ) {
    throw new ZipError('UNSUPPORTED_FEATURE', 'ZIP64 archives are not supported.');
  }

  if (diskNum !== 0 || cdStartDisk !== 0 || entriesOnDisk !== totalEntries) {
    throw new ZipError('UNSUPPORTED_FEATURE', 'Multi-disk ZIP archives are not supported.');
  }

  if (cdOffset + cdSize > eocdPos) {
    throw new ZipError('INVALID_ARCHIVE', 'Central Directory bounds exceed archive EOCD offset.');
  }

  if (totalEntries > maxFiles * 2) {
    throw new ZipError('ZIP_BOMB', `Archive central directory declares too many entries (${totalEntries}).`);
  }

  const entries: ZipArchiveEntry[] = [];
  const seenFilePaths = new Set<string>();
  let runningTotalBytes = 0;
  let cdCursor = cdOffset;
  const cdEnd = cdOffset + cdSize;

  for (let idx = 0; idx < totalEntries; idx += 1) {
    if (cdCursor + 46 > cdEnd) {
      throw new ZipError('INVALID_ARCHIVE', 'Truncated Central Directory file header.');
    }
    if (view.getUint32(cdCursor, true) !== CD_HEADER_SIG) {
      throw new ZipError('INVALID_ARCHIVE', 'Invalid Central Directory file header signature.');
    }

    const flags = view.getUint16(cdCursor + 8, true);
    const method = view.getUint16(cdCursor + 10, true);
    const expectedCrc = view.getUint32(cdCursor + 16, true);
    const compSize = view.getUint32(cdCursor + 20, true);
    const uncompSize = view.getUint32(cdCursor + 24, true);
    const nameLen = view.getUint16(cdCursor + 28, true);
    const extraLen = view.getUint16(cdCursor + 30, true);
    const commentLen = view.getUint16(cdCursor + 32, true);
    const externalAttr = view.getUint32(cdCursor + 38, true);
    const localHeaderOffset = view.getUint32(cdCursor + 42, true);

    const nameStart = cdCursor + 46;
    const nextCdCursor = nameStart + nameLen + extraLen + commentLen;
    if (nextCdCursor > cdEnd) {
      throw new ZipError('INVALID_ARCHIVE', 'Central Directory entry extends past CD end.');
    }

    if ((flags & 0x0001) !== 0) {
      throw new ZipError('UNSUPPORTED_FEATURE', 'Encrypted ZIP entries are not supported.');
    }

    if (method !== 0 && method !== 8) {
      throw new ZipError(
        'UNSUPPORTED_FEATURE',
        `Unsupported ZIP compression method (${method}); only STORE (0) and DEFLATE (8) are supported.`,
      );
    }

    // Unix symlink & special file defense (upper 16 bits of external file attributes)
    const unixMode = (externalAttr >>> 16) & 0o170000;
    if (unixMode === 0o120000) {
      throw new ZipError('SYMLINK_REJECTED', 'Symbolic links inside ZIP archives are rejected.');
    }
    if (
      unixMode === 0o010000 ||
      unixMode === 0o020000 ||
      unixMode === 0o060000 ||
      unixMode === 0o140000
    ) {
      throw new ZipError('UNSUPPORTED_FEATURE', 'Special Unix device/FIFO/socket ZIP entries are rejected.');
    }

    const rawCdName = bytes.subarray(nameStart, nameStart + nameLen);
    const isUnixDir = unixMode === 0o040000;
    const isDosDir = (externalAttr & 0x10) !== 0;
    const hasDirBit = isUnixDir || isDosDir;
    const endsWithSlash = rawCdName.length > 0 && rawCdName[rawCdName.length - 1] === 0x2f;

    if ((hasDirBit || endsWithSlash) && (uncompSize > 0 || compSize > 0)) {
      throw new ZipError(
        'INVALID_ARCHIVE',
        'Directory-flagged ZIP entry must not carry a non-zero file payload.',
      );
    }

    const validated = validateZipEntryPath(rawCdName, hasDirBit);

    cdCursor = nextCdCursor;

    if (validated.isDirectory && uncompSize === 0 && compSize === 0) {
      continue;
    }

    if (entries.length >= maxFiles) {
      throw new ZipError('ZIP_BOMB', `Archive exceeds maximum allowed file count (${maxFiles}).`);
    }

    if (seenFilePaths.has(validated.path)) {
      throw new ZipError(
        'INVALID_ARCHIVE',
        `Duplicate file path "${validated.path}" detected in ZIP archive.`,
      );
    }
    seenFilePaths.add(validated.path);

    // Local File Header validation
    if (localHeaderOffset + 30 > cdOffset) {
      throw new ZipError('INVALID_ARCHIVE', 'Local File Header offset is out of bounds.');
    }
    if (view.getUint32(localHeaderOffset, true) !== LFH_SIG) {
      throw new ZipError('INVALID_ARCHIVE', 'Invalid Local File Header signature.');
    }

    const lfhFlags = view.getUint16(localHeaderOffset + 6, true);
    const lfhMethod = view.getUint16(localHeaderOffset + 8, true);
    const lfhCrc = view.getUint32(localHeaderOffset + 14, true);
    const lfhCompSize = view.getUint32(localHeaderOffset + 18, true);
    const lfhUncompSize = view.getUint32(localHeaderOffset + 22, true);
    const lfhNameLen = view.getUint16(localHeaderOffset + 26, true);
    const lfhExtraLen = view.getUint16(localHeaderOffset + 28, true);

    if ((lfhFlags & 0x0001) !== 0) {
      throw new ZipError('UNSUPPORTED_FEATURE', 'Encrypted ZIP entries are not supported.');
    }

    if (lfhMethod !== method) {
      throw new ZipError('INVALID_ARCHIVE', 'LFH and Central Directory compression methods mismatch.');
    }

    const lfhNameStart = localHeaderOffset + 30;
    const dataStart = lfhNameStart + lfhNameLen + lfhExtraLen;
    if (dataStart > cdOffset || dataStart + compSize > cdOffset) {
      throw new ZipError('INVALID_ARCHIVE', 'ZIP entry payload extends past Central Directory.');
    }

    const rawLfhName = bytes.subarray(lfhNameStart, lfhNameStart + lfhNameLen);
    if (!bytesEqual(rawCdName, rawLfhName)) {
      throw new ZipError('INVALID_ARCHIVE', 'LFH and Central Directory filenames do not match.');
    }

    // When bit 3 (data descriptor) is NOT set, LFH CRC/sizes must match CD
    if ((lfhFlags & 0x0008) === 0) {
      if (lfhCrc !== expectedCrc || lfhCompSize !== compSize || lfhUncompSize !== uncompSize) {
        throw new ZipError('INVALID_ARCHIVE', 'LFH metadata does not match Central Directory.');
      }
    }

    // Pre-decompression Zip-Bomb Gate
    if (uncompSize > maxFileBytes) {
      throw new ZipError('ZIP_BOMB', `Entry "${validated.path}" exceeds maxFileBytes (${maxFileBytes}).`);
    }
    if (runningTotalBytes + uncompSize > maxTotalBytes) {
      throw new ZipError('ZIP_BOMB', `Archive exceeds maxTotalBytes (${maxTotalBytes}).`);
    }

    const payload = bytes.subarray(dataStart, dataStart + compSize);
    let data: Uint8Array;

    if (method === 0) {
      if (compSize !== uncompSize) {
        throw new ZipError('SIZE_MISMATCH', `STORE entry "${validated.path}" has mismatched sizes.`);
      }
      data = new Uint8Array(payload); // detached copy
    } else {
      if (
        uncompSize >= minRatioCheckBytes &&
        (compSize === 0 || uncompSize / compSize > maxCompressionRatio)
      ) {
        throw new ZipError(
          'ZIP_BOMB',
          `Entry "${validated.path}" declared compression ratio exceeds ${maxCompressionRatio}:1.`,
        );
      }

      data = await inflateDeflateRawStreaming(payload, uncompSize, runningTotalBytes, {
        maxFileBytes,
        maxTotalBytes,
        maxCompressionRatio,
        minRatioCheckBytes,
      });
    }

    // Post-decompression exact size & CRC-32 verification
    if (data.byteLength !== uncompSize) {
      throw new ZipError(
        'SIZE_MISMATCH',
        `Entry "${validated.path}" decompressed to ${data.byteLength} bytes, expected ${uncompSize}.`,
      );
    }

    const actualCrc = crc32(data);
    if (actualCrc !== expectedCrc) {
      throw new ZipError(
        'CRC_MISMATCH',
        `CRC-32 mismatch for "${validated.path}": expected 0x${expectedCrc.toString(16)}, got 0x${actualCrc.toString(16)}.`,
      );
    }

    runningTotalBytes += data.byteLength;
    entries.push({
      path: validated.path,
      data,
      compressedSize: compSize,
      uncompressedSize: uncompSize,
      crc32: expectedCrc,
      compressionMethod: method,
    });
  }

  return entries;
}

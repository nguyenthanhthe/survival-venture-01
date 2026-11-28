import { toConcreteBytes, utf8ToBytes } from '../crypto/bytes.js';
import type { ZipEntry, ZipLimits, ZipWriteEntry } from '../types.js';
import { crc32 } from './crc32.js';
import { resolveZipLimits, validateZipEntryPath, ZipError } from './zipSecurity.js';

const EOCD_SIG = 0x06054b50;
const ZIP64_EOCD_LOCATOR_SIG = 0x07064b50;
const CD_SIG = 0x02014b50;
const LFH_SIG = 0x04034b50;

const TEXT_DECODER_FATAL = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const DEFAULT_DOS_DATE = new Date('2026-01-01T00:00:00.000Z');
const STREAM_CHUNK_SIZE = 16 * 1024;

interface ParsedCdEntry {
  path: string;
  rawNameBytes: Uint8Array;
  isDirectory: boolean;
  compressionMethod: 0 | 8;
  gpFlag: number;
  crc32: number;
  compressedSize: number;
  uncompressedSize: number;
  localHeaderOffset: number;
  dataStart: number;
  dataEnd: number;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function hasZip64ExtraField(extra: Uint8Array): boolean {
  let pos = 0;
  while (pos + 4 <= extra.byteLength) {
    const tag = (extra[pos] ?? 0) | ((extra[pos + 1] ?? 0) << 8);
    const sz = (extra[pos + 2] ?? 0) | ((extra[pos + 3] ?? 0) << 8);
    if (tag === 0x0001) return true;
    pos += 4 + sz;
  }
  return false;
}

function decodeEntryName(rawBytes: Uint8Array, gpFlag: number): string {
  // Always decode strictly as UTF-8 when bit 11 is set or bytes contain high-bit chars
  if ((gpFlag & 0x0800) !== 0) {
    try {
      return TEXT_DECODER_FATAL.decode(rawBytes);
    } catch {
      throw new ZipError('UNSAFE_PATH', 'ZIP entry filename is not valid UTF-8.');
    }
  }
  let hasHighBit = false;
  for (let i = 0; i < rawBytes.byteLength; i += 1) {
    if ((rawBytes[i] ?? 0) >= 0x80) {
      hasHighBit = true;
      break;
    }
  }
  if (hasHighBit) {
    try {
      return TEXT_DECODER_FATAL.decode(rawBytes);
    } catch {
      throw new ZipError('UNSAFE_PATH', 'ZIP entry filename contains invalid non-UTF-8 bytes.');
    }
  }
  let out = '';
  for (let i = 0; i < rawBytes.byteLength; i += 1) {
    out += String.fromCharCode(rawBytes[i] ?? 0);
  }
  return out;
}

async function inflateRawBounded(
  compressed: Uint8Array,
  limits: ZipLimits,
  currentTotalBytes: number,
  entryPath: string,
): Promise<Uint8Array<ArrayBuffer>> {
  if (typeof DecompressionStream !== 'function') {
    throw new ZipError(
      'DECOMPRESS_FAILED',
      'DecompressionStream("deflate-raw") is not available in this runtime.',
      entryPath,
    );
  }

  let ds: DecompressionStream;
  try {
    ds = new DecompressionStream('deflate-raw');
  } catch {
    throw new ZipError(
      'DECOMPRESS_FAILED',
      'Runtime does not support "deflate-raw" DecompressionStream.',
      entryPath,
    );
  }

  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();

  let aborted = false;
  let writerError: unknown = null;

  const writePromise = (async () => {
    try {
      for (let off = 0; off < compressed.byteLength; off += STREAM_CHUNK_SIZE) {
        if (aborted) return;
        const end = Math.min(compressed.byteLength, off + STREAM_CHUNK_SIZE);
        const chunk = toConcreteBytes(compressed.subarray(off, end));
        await writer.write(chunk);
      }
      if (!aborted) {
        await writer.close();
      }
    } catch (err) {
      writerError = err;
    }
  })();

  const chunks: Uint8Array[] = [];
  let outBytes = 0;

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      outBytes += value.byteLength;

      if (outBytes > limits.maxEntryUncompressedBytes) {
        aborted = true;
        await reader.cancel().catch(() => {});
        await writer.abort().catch(() => {});
        await writePromise;
        throw new ZipError(
          'ENTRY_TOO_LARGE',
          `ZIP entry "${entryPath}" exceeded max uncompressed size (${limits.maxEntryUncompressedBytes} bytes) during inflation.`,
          entryPath,
        );
      }

      if (currentTotalBytes + outBytes > limits.maxTotalUncompressedBytes) {
        aborted = true;
        await reader.cancel().catch(() => {});
        await writer.abort().catch(() => {});
        await writePromise;
        throw new ZipError(
          'TOTAL_SIZE_EXCEEDED',
          `ZIP archive exceeded total uncompressed size limit (${limits.maxTotalUncompressedBytes} bytes).`,
          entryPath,
        );
      }

      if (
        outBytes > limits.ratioThresholdBytes &&
        outBytes / Math.max(1, compressed.byteLength) > limits.maxCompressionRatio
      ) {
        aborted = true;
        await reader.cancel().catch(() => {});
        await writer.abort().catch(() => {});
        await writePromise;
        throw new ZipError(
          'ZIP_BOMB_RATIO',
          `ZIP entry "${entryPath}" exceeded max compression ratio (${limits.maxCompressionRatio}:1) during inflation.`,
          entryPath,
        );
      }

      chunks.push(value);
    }
  } catch (err) {
    aborted = true;
    await reader.cancel().catch(() => {});
    await writer.abort().catch(() => {});
    await writePromise;
    if (err instanceof ZipError) throw err;
    throw new ZipError(
      'DECOMPRESS_FAILED',
      `Failed to inflate ZIP entry "${entryPath}".`,
      entryPath,
    );
  }

  await writePromise;
  if (writerError && !aborted) {
    throw new ZipError(
      'DECOMPRESS_FAILED',
      `DEFLATE stream write error for ZIP entry "${entryPath}".`,
      entryPath,
    );
  }

  const outBuf = new ArrayBuffer(outBytes);
  const out = new Uint8Array(outBuf);
  let pos = 0;
  for (let i = 0; i < chunks.length; i += 1) {
    const ch = chunks[i];
    if (!ch) continue;
    out.set(ch, pos);
    pos += ch.byteLength;
  }
  return out;
}

async function deflateRawSafe(data: Uint8Array): Promise<Uint8Array<ArrayBuffer> | null> {
  if (typeof CompressionStream !== 'function') return null;
  let cs: CompressionStream;
  try {
    cs = new CompressionStream('deflate-raw');
  } catch {
    return null;
  }

  const writer = cs.writable.getWriter();
  const reader = cs.readable.getReader();

  let writeFailed = false;
  const writePromise = (async () => {
    try {
      for (let off = 0; off < data.byteLength; off += STREAM_CHUNK_SIZE) {
        const end = Math.min(data.byteLength, off + STREAM_CHUNK_SIZE);
        await writer.write(toConcreteBytes(data.subarray(off, end)));
      }
      await writer.close();
    } catch {
      writeFailed = true;
    }
  })();

  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        chunks.push(value);
        total += value.byteLength;
      }
    }
  } catch {
    await writer.abort().catch(() => {});
    await writePromise;
    return null;
  }

  await writePromise;
  if (writeFailed) return null;

  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (let i = 0; i < chunks.length; i += 1) {
    const ch = chunks[i];
    if (!ch) continue;
    out.set(ch, offset);
    offset += ch.byteLength;
  }
  return out;
}

/**
 * Pure-TS zero-dependency hardened ZIP archive reader.
 * Enforces Zip-Slip rejection, Unix symlink/device rejection, duplicate path rejection,
 * header-vs-CD spoofing checks, Fifield overlapping-entry detection, streaming bounded DEFLATE
 * decompression (anti-zip-bomb), CRC-32 verification, and rejects ZIP64/encrypted/multi-disk archives.
 */
export async function readZipArchive(
  bytes: Uint8Array,
  limitsOverride?: Partial<ZipLimits>,
): Promise<ZipEntry[]> {
  const limits = resolveZipLimits(limitsOverride);
  if (!(bytes instanceof Uint8Array)) {
    throw new ZipError('INVALID_ARCHIVE', 'ZIP archive input must be a Uint8Array.');
  }
  if (bytes.byteLength > limits.maxArchiveBytes) {
    throw new ZipError(
      'ARCHIVE_TOO_LARGE',
      `ZIP archive (${bytes.byteLength} bytes) exceeds max archive size (${limits.maxArchiveBytes} bytes).`,
    );
  }
  if (bytes.byteLength < 22) {
    throw new ZipError('INVALID_ARCHIVE', 'ZIP archive is too small (< 22 bytes).');
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  // 1. Backward EOCD search
  const minEocdPos = Math.max(0, bytes.byteLength - 65557);
  let eocdPos = -1;
  for (let pos = bytes.byteLength - 22; pos >= minEocdPos; pos -= 1) {
    if (view.getUint32(pos, true) === EOCD_SIG) {
      const commentLen = view.getUint16(pos + 20, true);
      if (pos + 22 + commentLen === bytes.byteLength) {
        eocdPos = pos;
        break;
      }
    }
  }
  if (eocdPos < 0) {
    throw new ZipError('INVALID_ARCHIVE', 'End of Central Directory (EOCD) signature not found.');
  }

  // 2. Reject multi-disk & ZIP64
  const diskNum = view.getUint16(eocdPos + 4, true);
  const cdDisk = view.getUint16(eocdPos + 6, true);
  const diskEntries = view.getUint16(eocdPos + 8, true);
  const totalEntries = view.getUint16(eocdPos + 10, true);
  const cdSize = view.getUint32(eocdPos + 12, true);
  const cdOffset = view.getUint32(eocdPos + 16, true);

  if (diskNum !== 0 || cdDisk !== 0 || diskEntries !== totalEntries) {
    throw new ZipError('UNSUPPORTED_MULTIDISK', 'Multi-disk ZIP archives are not supported.');
  }

  if (
    totalEntries === 0xffff ||
    cdSize === 0xffffffff ||
    cdOffset === 0xffffffff ||
    (eocdPos >= 20 && view.getUint32(eocdPos - 20, true) === ZIP64_EOCD_LOCATOR_SIG)
  ) {
    throw new ZipError('UNSUPPORTED_ZIP64', 'ZIP64 archives are not supported.');
  }

  if (cdOffset + cdSize !== eocdPos) {
    throw new ZipError('INVALID_ARCHIVE', 'Central Directory does not align strictly with EOCD.');
  }
  if (totalEntries === 0 && (eocdPos > 0 || cdOffset !== 0 || cdSize !== 0)) {
    throw new ZipError(
      'INVALID_ARCHIVE',
      'Empty ZIP archive must not contain leading data or non-zero Central Directory offsets.',
    );
  }

  if (totalEntries > limits.maxEntries) {
    throw new ZipError(
      'TOO_MANY_ENTRIES',
      `ZIP archive has ${totalEntries} entries, exceeding maximum of ${limits.maxEntries}.`,
    );
  }

  // 3. Parse Central Directory & validate Local File Headers
  const cdEntries: ParsedCdEntry[] = [];
  const seenPaths = new Set<string>();
  let declaredTotalBytes = 0;
  let cdCursor = cdOffset;
  const cdEnd = cdOffset + cdSize;

  for (let i = 0; i < totalEntries; i += 1) {
    if (cdCursor + 46 > cdEnd) {
      throw new ZipError('INVALID_ARCHIVE', 'Truncated Central Directory entry.');
    }
    if (view.getUint32(cdCursor, true) !== CD_SIG) {
      throw new ZipError('INVALID_ARCHIVE', 'Invalid Central Directory signature.');
    }

    const versionMadeBy = view.getUint16(cdCursor + 4, true);
    const gpFlag = view.getUint16(cdCursor + 8, true);
    const method = view.getUint16(cdCursor + 10, true);
    const entryCrc = view.getUint32(cdCursor + 16, true);
    const compSize = view.getUint32(cdCursor + 20, true);
    const uncompSize = view.getUint32(cdCursor + 24, true);
    const nameLen = view.getUint16(cdCursor + 28, true);
    const extraLen = view.getUint16(cdCursor + 30, true);
    const commentLen = view.getUint16(cdCursor + 32, true);
    const externalAttrs = view.getUint32(cdCursor + 38, true);
    const localHeaderOffset = view.getUint32(cdCursor + 42, true);

    const nextCd = cdCursor + 46 + nameLen + extraLen + commentLen;
    if (nextCd > cdEnd) {
      throw new ZipError('INVALID_ARCHIVE', 'Central Directory entry exceeds directory bounds.');
    }

    const rawNameBytes = bytes.subarray(cdCursor + 46, cdCursor + 46 + nameLen);
    const extraBytes = bytes.subarray(cdCursor + 46 + nameLen, cdCursor + 46 + nameLen + extraLen);

    const rawPath = decodeEntryName(rawNameBytes, gpFlag);
    const validatedPath = validateZipEntryPath(rawPath, true);
    const isDirectory = validatedPath.endsWith('/');

    // Reject encrypted entries
    if ((gpFlag & 0x0001) !== 0 || (gpFlag & 0x0040) !== 0 || method === 99) {
      throw new ZipError('ENCRYPTED_ENTRY', `Encrypted ZIP entry "${validatedPath}" is not supported.`, validatedPath);
    }

    // Reject ZIP64 entry sentinels or extra field 0x0001
    if (
      compSize === 0xffffffff ||
      uncompSize === 0xffffffff ||
      localHeaderOffset === 0xffffffff ||
      hasZip64ExtraField(extraBytes)
    ) {
      throw new ZipError('UNSUPPORTED_ZIP64', `ZIP64 entry "${validatedPath}" is not supported.`, validatedPath);
    }

    // Reject Unix symlinks, sockets, block/char devices, and FIFOs regardless of hostOs
    void versionMadeBy;
    const fileType = (externalAttrs >>> 16) & 0xf000;
    if (
      fileType === 0xa000 ||
      fileType === 0xc000 ||
      fileType === 0x6000 ||
      fileType === 0x2000 ||
      fileType === 0x1000
    ) {
      throw new ZipError(
        'UNSAFE_SYMLINK',
        `ZIP entry "${validatedPath}" is an unsafe symlink or special device.`,
        validatedPath,
      );
    }

    if (method !== 0 && method !== 8) {
      throw new ZipError(
        'UNSUPPORTED_COMPRESSION',
        `ZIP entry "${validatedPath}" uses unsupported compression method ${method}.`,
        validatedPath,
      );
    }

    const normalizedKey = (isDirectory ? validatedPath.slice(0, -1) : validatedPath)
      .normalize('NFC')
      .toLowerCase();
    if (seenPaths.has(normalizedKey)) {
      throw new ZipError('DUPLICATE_PATH', `Duplicate or case-colliding ZIP entry path "${validatedPath}".`, validatedPath);
    }
    seenPaths.add(normalizedKey);

    // Declared header size / ratio pre-checks
    if (uncompSize > limits.maxEntryUncompressedBytes) {
      throw new ZipError(
        'ENTRY_TOO_LARGE',
        `ZIP entry "${validatedPath}" declares ${uncompSize} bytes, exceeding limit ${limits.maxEntryUncompressedBytes}.`,
        validatedPath,
      );
    }
    declaredTotalBytes += uncompSize;
    if (declaredTotalBytes > limits.maxTotalUncompressedBytes) {
      throw new ZipError(
        'TOTAL_SIZE_EXCEEDED',
        `ZIP archive declares total uncompressed size ${declaredTotalBytes}, exceeding limit ${limits.maxTotalUncompressedBytes}.`,
        validatedPath,
      );
    }
    if (
      uncompSize > limits.ratioThresholdBytes &&
      uncompSize / Math.max(1, compSize) > limits.maxCompressionRatio
    ) {
      throw new ZipError(
        'ZIP_BOMB_RATIO',
        `ZIP entry "${validatedPath}" declares suspicious compression ratio.`,
        validatedPath,
      );
    }

    // Validate Local File Header at localHeaderOffset
    if (localHeaderOffset + 30 > cdOffset) {
      throw new ZipError('INVALID_ARCHIVE', `Local File Header for "${validatedPath}" is out of bounds.`, validatedPath);
    }
    if (view.getUint32(localHeaderOffset, true) !== LFH_SIG) {
      throw new ZipError('INVALID_ARCHIVE', `Invalid Local File Header signature for "${validatedPath}".`, validatedPath);
    }

    const lfhGpFlag = view.getUint16(localHeaderOffset + 6, true);
    const lfhMethod = view.getUint16(localHeaderOffset + 8, true);
    const lfhCrc = view.getUint32(localHeaderOffset + 14, true);
    const lfhCompSize = view.getUint32(localHeaderOffset + 18, true);
    const lfhUncompSize = view.getUint32(localHeaderOffset + 22, true);
    const lfhNameLen = view.getUint16(localHeaderOffset + 26, true);
    const lfhExtraLen = view.getUint16(localHeaderOffset + 28, true);

    if ((lfhGpFlag & 0x0001) !== 0 || (lfhGpFlag & 0x0040) !== 0) {
      throw new ZipError(
        'ENCRYPTED_ENTRY',
        `Encrypted Local File Header flag for "${validatedPath}" is not supported.`,
        validatedPath,
      );
    }
    if (lfhGpFlag !== gpFlag) {
      throw new ZipError(
        'HEADER_MISMATCH',
        `Local header general purpose flag mismatch for "${validatedPath}".`,
        validatedPath,
      );
    }
    if (lfhMethod !== method) {
      throw new ZipError('HEADER_MISMATCH', `Local header method mismatch for "${validatedPath}".`, validatedPath);
    }

    const dataStart = localHeaderOffset + 30 + lfhNameLen + lfhExtraLen;
    const dataEnd = dataStart + compSize;
    if (dataStart > cdOffset || dataEnd > cdOffset) {
      throw new ZipError('INVALID_ARCHIVE', `Payload for "${validatedPath}" extends beyond Central Directory.`, validatedPath);
    }

    const lfhNameBytes = bytes.subarray(localHeaderOffset + 30, localHeaderOffset + 30 + lfhNameLen);
    if (!bytesEqual(lfhNameBytes, rawNameBytes)) {
      throw new ZipError('HEADER_MISMATCH', `Local filename spoofed vs Central Directory for "${validatedPath}".`, validatedPath);
    }

    const lfhExtraBytes = bytes.subarray(localHeaderOffset + 30 + lfhNameLen, dataStart);
    if (hasZip64ExtraField(lfhExtraBytes)) {
      throw new ZipError(
        'UNSUPPORTED_ZIP64',
        `Local File Header ZIP64 extra field for "${validatedPath}" is not supported.`,
        validatedPath,
      );
    }

    if (lfhCompSize === 0xffffffff || lfhUncompSize === 0xffffffff) {
      throw new ZipError(
        'UNSUPPORTED_ZIP64',
        `Local File Header ZIP64 size sentinel for "${validatedPath}" is not supported.`,
        validatedPath,
      );
    }

    // When data descriptor bit 3 is NOT set, local sizes & CRC MUST match Central Directory.
    // When bit 3 IS set, local sizes & CRC MUST either all be 0 (spec-compliant data descriptor)
    // or match Central Directory verbatim (rejecting spoofed non-zero LFH values).
    if ((gpFlag & 0x0008) === 0) {
      if (lfhCrc !== entryCrc || lfhCompSize !== compSize || lfhUncompSize !== uncompSize) {
        throw new ZipError('HEADER_MISMATCH', `Local header metadata mismatch for "${validatedPath}".`, validatedPath);
      }
    } else {
      const allZero = lfhCrc === 0 && lfhCompSize === 0 && lfhUncompSize === 0;
      const exactMatch = lfhCrc === entryCrc && lfhCompSize === compSize && lfhUncompSize === uncompSize;
      if (!allZero && !exactMatch) {
        throw new ZipError(
          'HEADER_MISMATCH',
          `Local header data-descriptor metadata mismatch for "${validatedPath}".`,
          validatedPath,
        );
      }
    }

    cdEntries.push({
      path: validatedPath,
      rawNameBytes,
      isDirectory,
      compressionMethod: method,
      gpFlag,
      crc32: entryCrc,
      compressedSize: compSize,
      uncompressedSize: uncompSize,
      localHeaderOffset,
      dataStart,
      dataEnd,
    });

    cdCursor = nextCd;
  }

  if (cdCursor !== cdEnd) {
    throw new ZipError('INVALID_ARCHIVE', 'Central Directory contains trailing unparsed bytes.');
  }

  // 4. Fifield overlapping-interval anti-zip-bomb check
  const intervals = cdEntries
    .map((e) => ({ start: e.localHeaderOffset, end: e.dataEnd, path: e.path }))
    .sort((a, b) => a.start - b.start || a.end - b.end);
  for (let i = 1; i < intervals.length; i += 1) {
    const prev = intervals[i - 1];
    const curr = intervals[i];
    if (prev && curr && curr.start < prev.end) {
      throw new ZipError(
        'OVERLAPPING_ENTRIES',
        `Overlapping ZIP entry byte ranges detected ("${prev.path}" and "${curr.path}").`,
        curr.path,
      );
    }
  }

  // 5. Extract & verify entries
  const extracted: ZipEntry[] = [];
  let actualTotalBytes = 0;

  for (let i = 0; i < cdEntries.length; i += 1) {
    const entry = cdEntries[i];
    if (!entry || entry.isDirectory) continue;

    const compSlice = bytes.subarray(entry.dataStart, entry.dataEnd);
    let data: Uint8Array<ArrayBuffer>;

    if (entry.compressionMethod === 0) {
      if (entry.compressedSize !== entry.uncompressedSize) {
        throw new ZipError(
          'SIZE_MISMATCH',
          `STORE entry "${entry.path}" compressed size differs from uncompressed size.`,
          entry.path,
        );
      }
      data = toConcreteBytes(compSlice);
      if (actualTotalBytes + data.byteLength > limits.maxTotalUncompressedBytes) {
        throw new ZipError('TOTAL_SIZE_EXCEEDED', 'ZIP total uncompressed size limit exceeded.', entry.path);
      }
    } else {
      data = await inflateRawBounded(compSlice, limits, actualTotalBytes, entry.path);
      if (data.byteLength !== entry.uncompressedSize) {
        throw new ZipError(
          'SIZE_MISMATCH',
          `DEFLATE entry "${entry.path}" decompressed to ${data.byteLength} bytes, expected ${entry.uncompressedSize}.`,
          entry.path,
        );
      }
    }

    const actualCrc = crc32(data);
    if (actualCrc !== entry.crc32) {
      throw new ZipError(
        'CRC_MISMATCH',
        `CRC-32 mismatch for ZIP entry "${entry.path}".`,
        entry.path,
      );
    }

    actualTotalBytes += data.byteLength;
    extracted.push({
      path: entry.path,
      data,
      compressionMethod: entry.compressionMethod,
      compressedSize: entry.compressedSize,
      uncompressedSize: data.byteLength,
      crc32: actualCrc,
    });
  }

  return extracted;
}

function toDosTimeDate(date: Date): { dosTime: number; dosDate: number } {
  const year = Math.max(1980, Math.min(2107, date.getUTCFullYear()));
  const month = date.getUTCMonth() + 1;
  const day = date.getUTCDate();
  const hours = date.getUTCHours();
  const minutes = date.getUTCMinutes();
  const seconds = Math.floor(date.getUTCSeconds() / 2);
  const dosTime = ((hours & 0x1f) << 11) | ((minutes & 0x3f) << 5) | (seconds & 0x1f);
  const dosDate = (((year - 1980) & 0x7f) << 9) | ((month & 0x0f) << 5) | (day & 0x1f);
  return { dosTime, dosDate };
}

export interface ZipWriteOptions {
  compression?: 'deflate' | 'store';
}

/**
 * Pure-TS zero-dependency deterministic ZIP archive writer.
 * Uses DEFLATE via native CompressionStream('deflate-raw') when beneficial and supported,
 * gracefully falling back to STORE (method 0). Validates all output paths against Zip-Slip/duplicates.
 */
export async function writeZipArchive(
  entries: readonly ZipWriteEntry[],
  options?: ZipWriteOptions,
): Promise<Uint8Array<ArrayBuffer>> {
  const compressionMode = options?.compression ?? 'deflate';
  const seenPaths = new Set<string>();

  interface PreparedWriteEntry {
    nameBytes: Uint8Array<ArrayBuffer>;
    payload: Uint8Array<ArrayBuffer>;
    method: 0 | 8;
    crc: number;
    uncompressedSize: number;
    dosTime: number;
    dosDate: number;
    localHeaderOffset: number;
  }

  const prepared: PreparedWriteEntry[] = [];
  let totalLocalBytes = 0;
  let totalCdBytes = 0;

  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    if (!entry) continue;
    const safePath = validateZipEntryPath(entry.path, false);
    const dedupKey = safePath.normalize('NFC').toLowerCase();
    if (seenPaths.has(dedupKey)) {
      throw new ZipError('DUPLICATE_PATH', `Duplicate output ZIP entry path "${safePath}".`, safePath);
    }
    seenPaths.add(dedupKey);

    const nameBytes = utf8ToBytes(safePath);
    const rawData = typeof entry.data === 'string' ? utf8ToBytes(entry.data) : toConcreteBytes(entry.data);
    const entryCrc = crc32(rawData);

    let payload: Uint8Array<ArrayBuffer> = rawData;
    let method: 0 | 8 = 0;

    if (compressionMode === 'deflate' && rawData.byteLength > 64) {
      const deflated = await deflateRawSafe(rawData);
      if (deflated && deflated.byteLength < rawData.byteLength) {
        payload = deflated;
        method = 8;
      }
    }

    const { dosTime, dosDate } = toDosTimeDate(entry.mtime ?? DEFAULT_DOS_DATE);
    const localHeaderOffset = totalLocalBytes;
    totalLocalBytes += 30 + nameBytes.byteLength + payload.byteLength;
    totalCdBytes += 46 + nameBytes.byteLength;

    prepared.push({
      nameBytes,
      payload,
      method,
      crc: entryCrc,
      uncompressedSize: rawData.byteLength,
      dosTime,
      dosDate,
      localHeaderOffset,
    });
  }

  const totalBytes = totalLocalBytes + totalCdBytes + 22;
  const outBuf = new ArrayBuffer(totalBytes);
  const out = new Uint8Array(outBuf);
  const view = new DataView(outBuf);

  let pos = 0;

  // Write Local File Headers + Payloads
  for (let i = 0; i < prepared.length; i += 1) {
    const p = prepared[i];
    if (!p) continue;
    view.setUint32(pos, LFH_SIG, true);
    view.setUint16(pos + 4, 20, true); // version needed 2.0
    view.setUint16(pos + 6, 0x0800, true); // UTF-8 flag bit 11
    view.setUint16(pos + 8, p.method, true);
    view.setUint16(pos + 10, p.dosTime, true);
    view.setUint16(pos + 12, p.dosDate, true);
    view.setUint32(pos + 14, p.crc, true);
    view.setUint32(pos + 18, p.payload.byteLength, true);
    view.setUint32(pos + 22, p.uncompressedSize, true);
    view.setUint16(pos + 26, p.nameBytes.byteLength, true);
    view.setUint16(pos + 28, 0, true); // extra len
    pos += 30;
    out.set(p.nameBytes, pos);
    pos += p.nameBytes.byteLength;
    out.set(p.payload, pos);
    pos += p.payload.byteLength;
  }

  const cdStart = pos;

  // Write Central Directory
  for (let i = 0; i < prepared.length; i += 1) {
    const p = prepared[i];
    if (!p) continue;
    view.setUint32(pos, CD_SIG, true);
    view.setUint16(pos + 4, (3 << 8) | 20, true); // Unix + 2.0
    view.setUint16(pos + 6, 20, true);
    view.setUint16(pos + 8, 0x0800, true); // UTF-8
    view.setUint16(pos + 10, p.method, true);
    view.setUint16(pos + 12, p.dosTime, true);
    view.setUint16(pos + 14, p.dosDate, true);
    view.setUint32(pos + 16, p.crc, true);
    view.setUint32(pos + 20, p.payload.byteLength, true);
    view.setUint32(pos + 24, p.uncompressedSize, true);
    view.setUint16(pos + 28, p.nameBytes.byteLength, true);
    view.setUint16(pos + 30, 0, true); // extra len
    view.setUint16(pos + 32, 0, true); // comment len
    view.setUint16(pos + 34, 0, true); // disk start
    view.setUint16(pos + 36, 0, true); // internal attrs
    view.setUint32(pos + 38, (0o100644 << 16) >>> 0, true); // regular file permissions
    view.setUint32(pos + 42, p.localHeaderOffset, true);
    pos += 46;
    out.set(p.nameBytes, pos);
    pos += p.nameBytes.byteLength;
  }

  // Write EOCD
  view.setUint32(pos, EOCD_SIG, true);
  view.setUint16(pos + 4, 0, true);
  view.setUint16(pos + 6, 0, true);
  view.setUint16(pos + 8, prepared.length, true);
  view.setUint16(pos + 10, prepared.length, true);
  view.setUint32(pos + 12, totalCdBytes, true);
  view.setUint32(pos + 16, cdStart, true);
  view.setUint16(pos + 20, 0, true);

  return out;
}

export const readZip = readZipArchive;
export const createZip = writeZipArchive;

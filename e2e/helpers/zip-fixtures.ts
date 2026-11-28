import { deflateRawSync, inflateRawSync } from 'node:zlib';

export type ZipEntryInput =
  | Record<string, string | Buffer | Uint8Array>
  | ReadonlyArray<{ name: string; content: string | Buffer | Uint8Array }>;

export interface BuildZipOptions {
  /** false = STORE (method 0, default), true = DEFLATE (method 8 via zlib.deflateRawSync) */
  compress?: boolean;
}

export interface ParsedZipEntry {
  name: string;
  data: Buffer;
  compressionMethod: number;
  crc32: number;
  compressedSize: number;
  uncompressedSize: number;
}

export type CorruptZipKind =
  | 'empty-bytes'
  | 'invalid-magic'
  | 'truncated-header'
  | 'truncated-data'
  | 'bad-crc'
  | 'random-garbage';

const SIG_LFH = 0x04034b50;
const SIG_CDH = 0x02014b50;
const SIG_EOCD = 0x06054b50;
const UTF8_FLAG = 0x0800;
const DOS_TIME = 0x0000;
const DOS_DATE = 0x5421; // 2022-01-01

// Precomputed IEEE 802.3 CRC-32 lookup table (reflected polynomial 0xEDB88320).
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let j = 0; j < 8; j += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

/**
 * Computes standard IEEE 802.3 unsigned 32-bit CRC-32 checksum.
 * Standard check vector: crc32(Buffer.from('123456789')) === 0xcbf43926.
 */
export function crc32(data: Buffer | Uint8Array): number {
  let crc = 0xffffffff;
  for (let i = 0; i < data.length; i += 1) {
    const byte = data[i] ?? 0;
    crc = (CRC32_TABLE[(crc ^ byte) & 0xff] ?? 0) ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function toBuffer(content: string | Buffer | Uint8Array): Buffer {
  if (typeof content === 'string') {
    return Buffer.from(content, 'utf8');
  }
  if (Buffer.isBuffer(content)) {
    return content;
  }
  return Buffer.from(content.buffer, content.byteOffset, content.byteLength);
}

function normalizeEntries(
  entries: ZipEntryInput,
): Array<{ name: string; content: Buffer }> {
  if (Array.isArray(entries)) {
    return entries.map((e) => ({ name: e.name, content: toBuffer(e.content) }));
  }
  return Object.entries(entries).map(([name, content]) => ({
    name,
    content: toBuffer(content),
  }));
}

/**
 * Builds a spec-compliant ZIP archive supporting STORE (method 0) and DEFLATE (method 8)
 * with UTF-8 filename flag (0x0800) and valid DOS timestamps.
 */
export function buildZip(
  entries: ZipEntryInput,
  options: BuildZipOptions = {},
): Buffer {
  const compress = options.compress === true;
  const normalized = normalizeEntries(entries);

  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const entry of normalized) {
    const nameBytes = Buffer.from(entry.name, 'utf8');
    const uncompressed = entry.content;
    const checksum = crc32(uncompressed);

    const method = compress ? 8 : 0;
    const compressed = compress ? deflateRawSync(uncompressed) : uncompressed;

    // Local File Header (30 bytes + name)
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(SIG_LFH, 0);
    lfh.writeUInt16LE(20, 4); // version needed to extract (2.0)
    lfh.writeUInt16LE(UTF8_FLAG, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt16LE(DOS_TIME, 10);
    lfh.writeUInt16LE(DOS_DATE, 12);
    lfh.writeUInt32LE(checksum, 14);
    lfh.writeUInt32LE(compressed.length, 18);
    lfh.writeUInt32LE(uncompressed.length, 22);
    lfh.writeUInt16LE(nameBytes.length, 26);
    lfh.writeUInt16LE(0, 28); // extra field length

    localParts.push(lfh, nameBytes, compressed);

    // Central Directory Header (46 bytes + name)
    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(SIG_CDH, 0);
    cdh.writeUInt16LE(20, 4); // version made by
    cdh.writeUInt16LE(20, 6); // version needed
    cdh.writeUInt16LE(UTF8_FLAG, 8);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt16LE(DOS_TIME, 12);
    cdh.writeUInt16LE(DOS_DATE, 14);
    cdh.writeUInt32LE(checksum, 16);
    cdh.writeUInt32LE(compressed.length, 20);
    cdh.writeUInt32LE(uncompressed.length, 24);
    cdh.writeUInt16LE(nameBytes.length, 28);
    cdh.writeUInt16LE(0, 30); // extra length
    cdh.writeUInt16LE(0, 32); // comment length
    cdh.writeUInt16LE(0, 34); // disk number start
    cdh.writeUInt16LE(0, 36); // internal file attributes
    cdh.writeUInt32LE(0, 38); // external file attributes
    cdh.writeUInt32LE(offset, 42); // relative offset of local header

    centralParts.push(cdh, nameBytes);
    offset += lfh.length + nameBytes.length + compressed.length;
  }

  const centralDirBuffer = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(SIG_EOCD, 0);
  eocd.writeUInt16LE(0, 4); // disk number
  eocd.writeUInt16LE(0, 6); // start disk
  eocd.writeUInt16LE(normalized.length, 8); // entries on this disk
  eocd.writeUInt16LE(normalized.length, 10); // total entries
  eocd.writeUInt32LE(centralDirBuffer.length, 12); // central directory size
  eocd.writeUInt32LE(offset, 16); // central directory offset
  eocd.writeUInt16LE(0, 20); // comment length

  return Buffer.concat([...localParts, centralDirBuffer, eocd]);
}

/**
 * Authoritative EOCD -> Central Directory -> Local File Header ZIP parser.
 * Handles streaming ZIP writers that set bit-3 Data Descriptor (0x0008) leaving LFH sizes at 0.
 * Strictly validates sizes, offsets, and IEEE 802.3 CRC-32 checksums.
 */
export function parseZipEntries(buffer: Buffer): ParsedZipEntry[] {
  if (!Buffer.isBuffer(buffer) || buffer.length < 22) {
    throw new Error('Invalid ZIP: buffer too small to contain EOCD record');
  }

  const minEocdPos = Math.max(0, buffer.length - 65_557);
  let eocdPos = -1;
  for (let pos = buffer.length - 22; pos >= minEocdPos; pos -= 1) {
    if (buffer.readUInt32LE(pos) === SIG_EOCD) {
      const commentLen = buffer.readUInt16LE(pos + 20);
      if (pos + 22 + commentLen === buffer.length) {
        eocdPos = pos;
        break;
      }
    }
  }
  if (eocdPos === -1) {
    throw new Error('Invalid ZIP: End of Central Directory (EOCD) signature not found');
  }

  const totalEntries = buffer.readUInt16LE(eocdPos + 10);
  const cdSize = buffer.readUInt32LE(eocdPos + 12);
  const cdOffset = buffer.readUInt32LE(eocdPos + 16);

  if (cdOffset + cdSize > eocdPos) {
    throw new Error('Invalid ZIP: Central Directory bounds exceed EOCD offset');
  }

  const entries: ParsedZipEntry[] = [];
  let cursor = cdOffset;

  for (let i = 0; i < totalEntries; i += 1) {
    if (cursor + 46 > cdOffset + cdSize) {
      throw new Error(`Invalid ZIP: truncated Central Directory header at entry ${i}`);
    }
    if (buffer.readUInt32LE(cursor) !== SIG_CDH) {
      throw new Error(`Invalid ZIP: bad Central Directory signature at entry ${i}`);
    }

    const compressionMethod = buffer.readUInt16LE(cursor + 10);
    const expectedCrc = buffer.readUInt32LE(cursor + 16);
    const compressedSize = buffer.readUInt32LE(cursor + 20);
    const uncompressedSize = buffer.readUInt32LE(cursor + 24);
    const nameLen = buffer.readUInt16LE(cursor + 28);
    const extraLen = buffer.readUInt16LE(cursor + 30);
    const commentLen = buffer.readUInt16LE(cursor + 32);
    const localHeaderOffset = buffer.readUInt32LE(cursor + 42);

    const headerEnd = cursor + 46 + nameLen + extraLen + commentLen;
    if (headerEnd > cdOffset + cdSize) {
      throw new Error(`Invalid ZIP: Central Directory entry ${i} exceeds bounds`);
    }

    const name = buffer.subarray(cursor + 46, cursor + 46 + nameLen).toString('utf8');
    cursor = headerEnd;

    if (localHeaderOffset + 30 > buffer.length) {
      throw new Error(`Invalid ZIP: Local File Header out of bounds for "${name}"`);
    }
    if (buffer.readUInt32LE(localHeaderOffset) !== SIG_LFH) {
      throw new Error(`Invalid ZIP: bad Local File Header signature for "${name}"`);
    }

    const lfhNameLen = buffer.readUInt16LE(localHeaderOffset + 26);
    const lfhExtraLen = buffer.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + lfhNameLen + lfhExtraLen;
    const dataEnd = dataStart + compressedSize;
    if (dataEnd > buffer.length) {
      throw new Error(`Invalid ZIP: compressed payload truncated for "${name}"`);
    }

    const rawSlice = buffer.subarray(dataStart, dataEnd);
    let data: Buffer;
    if (compressionMethod === 0) {
      data = Buffer.from(rawSlice);
    } else if (compressionMethod === 8) {
      data = inflateRawSync(rawSlice);
    } else {
      throw new Error(
        `Unsupported ZIP compression method ${compressionMethod} for "${name}"`,
      );
    }

    if (data.length !== uncompressedSize) {
      throw new Error(
        `Invalid ZIP: uncompressed size mismatch for "${name}" (expected ${uncompressedSize}, got ${data.length})`,
      );
    }
    const actualCrc = crc32(data);
    if (actualCrc !== expectedCrc) {
      throw new Error(
        `Invalid ZIP: CRC-32 mismatch for "${name}" (expected 0x${expectedCrc.toString(16)}, got 0x${actualCrc.toString(16)})`,
      );
    }

    entries.push({
      name,
      data,
      compressionMethod,
      crc32: expectedCrc,
      compressedSize,
      uncompressedSize,
    });
  }

  return entries;
}

/**
 * Parses a ZIP buffer into a Map<filename, Buffer>, skipping pure directory entries.
 */
export function parseZip(buffer: Buffer): Map<string, Buffer> {
  const entries = parseZipEntries(buffer);
  const result = new Map<string, Buffer>();
  for (const entry of entries) {
    if (entry.name.endsWith('/') && entry.data.length === 0) {
      continue;
    }
    result.set(entry.name, entry.data);
  }
  return result;
}

/**
 * Generates deterministic corrupt ZIP archives across 6 distinct failure modes.
 */
export function buildCorruptZip(kind: CorruptZipKind): Buffer {
  const sample = buildZip(
    { 'sample.txt': 'hello world synthetic payload for corruption check' },
    { compress: false },
  );

  switch (kind) {
    case 'empty-bytes':
      return Buffer.alloc(0);
    case 'invalid-magic':
      return Buffer.from('NOT_A_ZIP_ARCHIVE_PAYLOAD_1234567890', 'utf8');
    case 'truncated-header':
      return Buffer.from(sample.subarray(0, 18));
    case 'truncated-data':
      return Buffer.from(sample.subarray(0, Math.floor(sample.length * 0.6)));
    case 'bad-crc': {
      const mutated = Buffer.from(sample);
      // LFH (30) + 'sample.txt' (10) = payload begins at offset 40.
      const payloadOffset = 30 + Buffer.byteLength('sample.txt', 'utf8');
      mutated[payloadOffset] = (mutated[payloadOffset] ?? 0) ^ 0xff;
      return mutated;
    }
    case 'random-garbage': {
      const buf = Buffer.alloc(256);
      let state = 0x12345678;
      for (let i = 0; i < buf.length; i += 1) {
        state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
        buf[i] = (state >>> 24) & 0xff;
      }
      return buf;
    }
  }
}

/**
 * Builds a structurally valid ZIP containing malicious zip-slip path traversal entries
 * alongside a safe file containing a runtime-assembled synthetic secret.
 */
export function buildPathTraversalZip(
  extraSafeEntries?: Record<string, string>,
): Buffer {
  const synthKey = ['AKIA', 'Q9W4M7R2', 'N6K8P3V5'].join('');
  const entries: Array<{ name: string; content: string }> = [
    { name: '../../evil.txt', content: 'zip-slip unix parent escape probe' },
    { name: '/etc/passwd', content: 'zip-slip absolute path probe' },
    { name: '..\\..\\win-escape.txt', content: 'zip-slip windows separator probe' },
    { name: 'nested/../../../escape.env', content: `ESCAPED_KEY=${synthKey}\n` },
    { name: 'safe/app.env', content: `AWS_ACCESS_KEY_ID=${synthKey}\nAPP_ENV=staging\n` },
  ];
  if (extraSafeEntries) {
    for (const [name, content] of Object.entries(extraSafeEntries)) {
      entries.push({ name, content });
    }
  }
  return buildZip(entries, { compress: false });
}

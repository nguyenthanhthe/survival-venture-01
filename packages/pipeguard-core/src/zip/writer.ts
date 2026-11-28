import type { ZipWriteInput } from '../types.js';
import { crc32 } from './crc32.js';
import { ZipError, validateSafeArchivePathString } from './path.js';

const LFH_SIG = 0x04034b50;
const CD_HEADER_SIG = 0x02014b50;
const EOCD_SIG = 0x06054b50;
const UTF8_FLAG = 0x0800;
const UNIX_REGULAR_FILE_ATTR = (0o100644 << 16) >>> 0;

const textEncoder = new TextEncoder();
const DEFAULT_MTIME = new Date(Date.UTC(2026, 0, 1, 0, 0, 0));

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

interface PreparedEntry {
  path: string;
  nameBytes: Uint8Array;
  dataBytes: Uint8Array;
  crc: number;
  localOffset: number;
}

/**
 * Pure-TS deterministic PKZIP 2.0 STORE archive writer (zero Node built-ins).
 * Enforces strict safe archive paths, rejects duplicates, sets UTF-8 flag bit 11,
 * and computes exact IEEE 802.3 CRC-32 checksums.
 */
export function createZipArchive(
  entries: readonly ZipWriteInput[],
  options?: { mtime?: Date },
): Uint8Array {
  const mtime = options?.mtime ?? DEFAULT_MTIME;
  const { dosTime, dosDate } = toDosTimeDate(mtime);

  const prepared: PreparedEntry[] = [];
  const seenPaths = new Set<string>();
  let offset = 0;

  for (const entry of entries) {
    const validated = validateSafeArchivePathString(entry.path, false);
    if (validated.isDirectory) {
      throw new ZipError('INVALID_ARCHIVE', `Cannot write directory path as file: "${entry.path}".`);
    }
    if (seenPaths.has(validated.path)) {
      throw new ZipError('INVALID_ARCHIVE', `Duplicate archive path: "${validated.path}".`);
    }
    seenPaths.add(validated.path);

    const nameBytes = textEncoder.encode(validated.path);
    const dataBytes =
      typeof entry.data === 'string' ? textEncoder.encode(entry.data) : entry.data;
    const checksum = crc32(dataBytes);

    prepared.push({
      path: validated.path,
      nameBytes,
      dataBytes,
      crc: checksum,
      localOffset: offset,
    });

    offset += 30 + nameBytes.byteLength + dataBytes.byteLength;
  }

  const cdOffset = offset;
  let cdSize = 0;
  for (const p of prepared) {
    cdSize += 46 + p.nameBytes.byteLength;
  }

  const totalSize = cdOffset + cdSize + 22;
  const out = new Uint8Array(totalSize);
  const view = new DataView(out.buffer);

  // 1. Local File Headers + Payloads
  let cursor = 0;
  for (const p of prepared) {
    view.setUint32(cursor, LFH_SIG, true);
    view.setUint16(cursor + 4, 20, true); // version needed: 2.0
    view.setUint16(cursor + 6, UTF8_FLAG, true);
    view.setUint16(cursor + 8, 0, true); // method: STORE
    view.setUint16(cursor + 10, dosTime, true);
    view.setUint16(cursor + 12, dosDate, true);
    view.setUint32(cursor + 14, p.crc, true);
    view.setUint32(cursor + 18, p.dataBytes.byteLength, true);
    view.setUint32(cursor + 22, p.dataBytes.byteLength, true);
    view.setUint16(cursor + 26, p.nameBytes.byteLength, true);
    view.setUint16(cursor + 28, 0, true); // extra length
    out.set(p.nameBytes, cursor + 30);
    out.set(p.dataBytes, cursor + 30 + p.nameBytes.byteLength);
    cursor += 30 + p.nameBytes.byteLength + p.dataBytes.byteLength;
  }

  // 2. Central Directory Headers
  for (const p of prepared) {
    view.setUint32(cursor, CD_HEADER_SIG, true);
    view.setUint16(cursor + 4, (3 << 8) | 20, true); // version made by: Unix (3), 2.0
    view.setUint16(cursor + 6, 20, true); // version needed: 2.0
    view.setUint16(cursor + 8, UTF8_FLAG, true);
    view.setUint16(cursor + 10, 0, true); // method: STORE
    view.setUint16(cursor + 12, dosTime, true);
    view.setUint16(cursor + 14, dosDate, true);
    view.setUint32(cursor + 16, p.crc, true);
    view.setUint32(cursor + 20, p.dataBytes.byteLength, true);
    view.setUint32(cursor + 24, p.dataBytes.byteLength, true);
    view.setUint16(cursor + 28, p.nameBytes.byteLength, true);
    view.setUint16(cursor + 30, 0, true); // extra length
    view.setUint16(cursor + 32, 0, true); // comment length
    view.setUint16(cursor + 34, 0, true); // disk number start
    view.setUint16(cursor + 36, 0, true); // internal attrs
    view.setUint32(cursor + 38, UNIX_REGULAR_FILE_ATTR, true);
    view.setUint32(cursor + 42, p.localOffset, true);
    out.set(p.nameBytes, cursor + 46);
    cursor += 46 + p.nameBytes.byteLength;
  }

  // 3. End of Central Directory (EOCD)
  view.setUint32(cursor, EOCD_SIG, true);
  view.setUint16(cursor + 4, 0, true); // disk number
  view.setUint16(cursor + 6, 0, true); // cd start disk
  view.setUint16(cursor + 8, prepared.length, true);
  view.setUint16(cursor + 10, prepared.length, true);
  view.setUint32(cursor + 12, cdSize, true);
  view.setUint32(cursor + 16, cdOffset, true);
  view.setUint16(cursor + 20, 0, true); // comment length

  return out;
}

import { describe, expect, it } from 'vitest';
import {
  crc32,
  exportSanitizedZip,
  processBatch,
  processZipArchive,
  readZipArchive,
  utf8ToBytes,
  validateZipEntryPath,
  verifyResidualRisk,
  writeZipArchive,
  ZipError,
  type BatchProgressEvent,
} from '../src/index.js';

const TOK_AWS = ['AKIA', '4R7Q9W2M8K5N3X6P'].join('');
const TOK_STRIPE = ['sk', 'live', '51N9xK2mQ8rV4wZ7pL3cT6bH1jF0yD9sA2eU4gW8nM3kP'].join('_');

/**
 * Helper to craft a raw ZIP binary bypassing writer path checks for adversarial reader testing.
 */
function buildRawTestZip(
  entries: Array<{
    name: string;
    localName?: string;
    data: Uint8Array;
    method?: number;
    gpFlag?: number;
    lfhGpFlag?: number;
    lfhExtra?: Uint8Array;
    versionMadeBy?: number;
    uncompressedSizeOverride?: number;
    crcOverride?: number;
    lfhCrcOverride?: number;
    lfhCompSizeOverride?: number;
    lfhUncompSizeOverride?: number;
    externalAttrs?: number;
    localOffsetOverride?: number;
  }>,
): Uint8Array {
  const enc = new TextEncoder();
  const localParts: Uint8Array[] = [];
  const cdParts: Uint8Array[] = [];
  let offset = 0;

  for (const e of entries) {
    const cdNameBytes = enc.encode(e.name);
    const lfhNameBytes = enc.encode(e.localName ?? e.name);
    const lfhExtraBytes = e.lfhExtra ?? new Uint8Array(0);
    const method = e.method ?? 0;
    const gpFlag = e.gpFlag ?? 0x0800;
    const lfhGpFlag = e.lfhGpFlag ?? gpFlag;
    const entryCrc = e.crcOverride ?? crc32(e.data);
    const uncompSize = e.uncompressedSizeOverride ?? e.data.byteLength;
    const compSize = e.data.byteLength;
    const localOffset = e.localOffsetOverride ?? offset;

    if (e.localOffsetOverride === undefined) {
      const lfh = new Uint8Array(30 + lfhNameBytes.byteLength + lfhExtraBytes.byteLength + compSize);
      const lv = new DataView(lfh.buffer);
      lv.setUint32(0, 0x04034b50, true);
      lv.setUint16(4, 20, true);
      lv.setUint16(6, lfhGpFlag, true);
      lv.setUint16(8, method, true);
      lv.setUint32(14, e.lfhCrcOverride ?? entryCrc, true);
      lv.setUint32(18, e.lfhCompSizeOverride ?? compSize, true);
      lv.setUint32(22, e.lfhUncompSizeOverride ?? uncompSize, true);
      lv.setUint16(26, lfhNameBytes.byteLength, true);
      lv.setUint16(28, lfhExtraBytes.byteLength, true);
      lfh.set(lfhNameBytes, 30);
      lfh.set(lfhExtraBytes, 30 + lfhNameBytes.byteLength);
      lfh.set(e.data, 30 + lfhNameBytes.byteLength + lfhExtraBytes.byteLength);
      localParts.push(lfh);
      offset += lfh.byteLength;
    }

    const cd = new Uint8Array(46 + cdNameBytes.byteLength);
    const cv = new DataView(cd.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, e.versionMadeBy ?? ((3 << 8) | 20), true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, gpFlag, true);
    cv.setUint16(10, method, true);
    cv.setUint32(16, entryCrc, true);
    cv.setUint32(20, compSize, true);
    cv.setUint32(24, uncompSize, true);
    cv.setUint16(28, cdNameBytes.byteLength, true);
    cv.setUint32(38, e.externalAttrs ?? ((0o100644 << 16) >>> 0), true);
    cv.setUint32(42, localOffset, true);
    cd.set(cdNameBytes, 46);
    cdParts.push(cd);
  }

  const cdStart = offset;
  const cdSize = cdParts.reduce((s, p) => s + p.byteLength, 0);
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, cdSize, true);
  ev.setUint32(16, cdStart, true);

  const total = cdStart + cdSize + 22;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of [...localParts, ...cdParts, eocd]) {
    out.set(p, pos);
    pos += p.byteLength;
  }
  return out;
}

describe('RT-10: Multi-File / ZIP Batch Processor, Pure-TS ZIP Codec & Adversarial Security', () => {
  it('computes canonical IEEE 802.3 CRC-32 test vectors', () => {
    expect(crc32(new Uint8Array(0))).toBe(0x00000000);
    expect(crc32(utf8ToBytes('123456789'))).toBe(0xcbf43926);
  });

  it('processes multi-file batches with monotonic progress, shared vault, binary skip, and clean sanitized-bundle.zip export', async () => {
    const progressEvents: BatchProgressEvent[] = [];
    const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]);

    const res = await processBatch(
      [
        { path: 'logs/app.log', content: `2026-11-27T10:00:00Z ERROR user=maya.chen@meridian-pay.io aws=${TOK_AWS}\n` },
        { path: 'config/prod.env', content: `STRIPE_KEY=${TOK_STRIPE}\nOWNER=maya.chen@meridian-pay.io\n` },
        { path: 'assets/logo.png', content: pngBytes },
      ],
      {
        mode: 'tokenize',
        onProgress: (ev) => progressEvents.push(ev),
      },
    );

    expect(res.totalFiles).toBe(3);
    expect(res.scannedFiles).toBe(2);
    expect(res.skippedBinaryFiles).toBe(1);
    expect(res.allResidualRiskPassed).toBe(true);
    expect(res.outputZipFileName).toBe('sanitized-bundle.zip');
    expect(res.outputZip).toBeDefined();

    // Monotonic progress ending at 100%
    expect(progressEvents.length).toBeGreaterThanOrEqual(3);
    for (let i = 1; i < progressEvents.length; i += 1) {
      expect(progressEvents[i]!.percent).toBeGreaterThanOrEqual(progressEvents[i - 1]!.percent);
    }
    expect(progressEvents[progressEvents.length - 1]?.percent).toBe(100);
    expect(progressEvents[progressEvents.length - 1]?.phase).toBe('done');

    // Consistent vault token reused across BOTH files for maya.chen@meridian-pay.io
    expect(res.files[0]?.sanitizedText).toContain('[EMAIL_01]');
    expect(res.files[1]?.sanitizedText).toContain('[EMAIL_01]');

    // Round-trip ZIP archive scan -> re-extract sanitized-bundle.zip -> 0 residual findings on every text file
    const extracted = await readZipArchive(res.outputZip!);
    expect(extracted.map((e) => e.path)).toEqual(['logs/app.log', 'config/prod.env', 'assets/logo.png']);
    for (const entry of extracted) {
      if (entry.path.endsWith('.png')) {
        expect(Array.from(entry.data)).toEqual(Array.from(pngBytes));
      } else {
        const text = new TextDecoder().decode(entry.data);
        expect(verifyResidualRisk(text).passed).toBe(true);
      }
    }

    // Standalone processZipArchive + exportSanitizedZip
    const inputZip = await writeZipArchive([
      { path: 'a.env', data: `AWS_KEY=${TOK_AWS}\n` },
      { path: 'b.txt', data: 'Clean harmless notes.\n'.repeat(20) },
    ]);
    const zipBatch = await processZipArchive(inputZip, { mode: 'mask' });
    expect(zipBatch.scannedFiles).toBe(2);
    expect(zipBatch.allResidualRiskPassed).toBe(true);

    const exportedZip = await exportSanitizedZip(zipBatch);
    const outEntries = await readZipArchive(exportedZip);
    const aText = new TextDecoder().decode(outEntries.find((e) => e.path === 'a.env')!.data);
    expect(aText).toBe('AWS_KEY=[REDACTED:AWS_ACCESS_KEY]\n');
  });

  it('rejects Zip-Slip traversal paths, symlinks, duplicates, and spoofed local filenames', async () => {
    const unsafePaths = [
      '../../etc/passwd',
      'a/../../b',
      'a\\..\\b',
      '/etc/shadow',
      'C:/Windows/System32/cmd.exe',
      'foo\u0000bar.txt',
      'a//b.txt',
      './secret.env',
    ];

    for (const p of unsafePaths) {
      expect(() => validateZipEntryPath(p)).toThrow(ZipError);
      const badZip = buildRawTestZip([{ name: p, data: utf8ToBytes('x') }]);
      await expect(readZipArchive(badZip)).rejects.toMatchObject({ code: 'UNSAFE_PATH' });
    }

    // Unix symlink (0o120777 << 16)
    const symlinkZip = buildRawTestZip([
      { name: 'link.txt', data: utf8ToBytes('/etc/passwd'), externalAttrs: (0o120777 << 16) >>> 0 },
    ]);
    await expect(readZipArchive(symlinkZip)).rejects.toMatchObject({ code: 'UNSAFE_SYMLINK' });

    // Duplicate path
    const dupZip = buildRawTestZip([
      { name: 'same.txt', data: utf8ToBytes('1') },
      { name: 'same.txt', data: utf8ToBytes('2') },
    ]);
    await expect(readZipArchive(dupZip)).rejects.toMatchObject({ code: 'DUPLICATE_PATH' });

    // Spoofed local filename vs Central Directory filename
    const spoofZip = buildRawTestZip([
      { name: 'safe.txt', localName: '../evil.txt', data: utf8ToBytes('x') },
    ]);
    await expect(readZipArchive(spoofZip)).rejects.toMatchObject({ code: 'HEADER_MISMATCH' });
  });

  it('rejects overlapping Fifield zip bombs, forged-header streaming DEFLATE zip bombs, CRC flips, encrypted entries, and unsupported methods', async () => {
    // 1. Genuine Fifield overlapping entry byte ranges:
    // Entry 2 has its own valid LFH ("b.txt") placed INSIDE Entry 1's declared payload span!
    const bNameBytes = utf8ToBytes('b.txt');
    const bData = utf8ToBytes('inner');
    const bLfh = new Uint8Array(30 + bNameBytes.byteLength + bData.byteLength);
    const blv = new DataView(bLfh.buffer);
    blv.setUint32(0, 0x04034b50, true);
    blv.setUint16(4, 20, true);
    blv.setUint16(6, 0x0800, true);
    blv.setUint16(8, 0, true);
    blv.setUint32(14, crc32(bData), true);
    blv.setUint32(18, bData.byteLength, true);
    blv.setUint32(22, bData.byteLength, true);
    blv.setUint16(26, bNameBytes.byteLength, true);
    bLfh.set(bNameBytes, 30);
    bLfh.set(bData, 30 + bNameBytes.byteLength);

    // Entry 1 ("a.txt") starts at offset 0; its payload literally contains bLfh starting at offset 35!
    const overlapZip = buildRawTestZip([
      { name: 'a.txt', data: bLfh },
      { name: 'b.txt', data: bData, localOffsetOverride: 35 },
    ]);
    await expect(readZipArchive(overlapZip)).rejects.toMatchObject({ code: 'OVERLAPPING_ENTRIES' });

    // 2. Forged-header streaming DEFLATE zip bomb: compress 512 KiB of zeros (ratio ~1000:1),
    // forge header uncompressedSize = 100 bytes -> streaming decompressor MUST abort mid-stream!
    const rawZeros = new Uint8Array(512 * 1024);
    const validDeflateZip = await writeZipArchive([{ path: 'bomb.txt', data: rawZeros }], { compression: 'deflate' });
    // Extract compressed slice from the valid ZIP and rebuild with forged tiny uncompressedSize (100 bytes)
    const dv = new DataView(validDeflateZip.buffer, validDeflateZip.byteOffset, validDeflateZip.byteLength);
    const lfhCompSize = dv.getUint32(18, true);
    const lfhNameLen = dv.getUint16(26, true);
    const lfhExtraLen = dv.getUint16(28, true);
    const compData = validDeflateZip.subarray(30 + lfhNameLen + lfhExtraLen, 30 + lfhNameLen + lfhExtraLen + lfhCompSize);

    const forgedBomb = buildRawTestZip([
      {
        name: 'bomb.txt',
        data: compData,
        method: 8,
        uncompressedSizeOverride: 100, // lies to bypass declared-size pre-check!
        crcOverride: crc32(rawZeros),
      },
    ]);
    await expect(readZipArchive(forgedBomb)).rejects.toMatchObject({ code: 'ZIP_BOMB_RATIO' });

    // 3. Declared entry count / entry size limits
    const validTiny = await writeZipArchive([{ path: 'a.txt', data: 'x'.repeat(200) }], { compression: 'store' });
    await expect(
      readZipArchive(validTiny, { maxEntryUncompressedBytes: 50 }),
    ).rejects.toMatchObject({ code: 'ENTRY_TOO_LARGE' });

    // 4. CRC-32 corruption
    const badCrcZip = buildRawTestZip([
      { name: 'corrupt.txt', data: utf8ToBytes('hello'), crcOverride: 0xdeadbeef },
    ]);
    await expect(readZipArchive(badCrcZip)).rejects.toMatchObject({ code: 'CRC_MISMATCH' });

    // 5. Encrypted entry flag
    const encZip = buildRawTestZip([
      { name: 'secret.txt', data: utf8ToBytes('hello'), gpFlag: 0x0801 },
    ]);
    await expect(readZipArchive(encZip)).rejects.toMatchObject({ code: 'ENCRYPTED_ENTRY' });

    // 6. Unsupported compression method (e.g., BZIP2 = 12)
    const bzipZip = buildRawTestZip([
      { name: 'bzip.txt', data: utf8ToBytes('hello'), method: 12 },
    ]);
    await expect(readZipArchive(bzipZip)).rejects.toMatchObject({ code: 'UNSUPPORTED_COMPRESSION' });

    // 7. Empty valid ZIP round-trip & directory entry handling
    const emptyZip = await writeZipArchive([]);
    expect(await readZipArchive(emptyZip)).toEqual([]);

    const dirZip = buildRawTestZip([
      { name: 'logs/', data: new Uint8Array(0) },
      { name: 'logs/a.txt', data: utf8ToBytes('ok') },
    ]);
    const dirEntries = await readZipArchive(dirZip);
    expect(dirEntries.map((e) => e.path)).toEqual(['logs/a.txt']);

    // Traversal directory entry MUST still be rejected!
    const badDirZip = buildRawTestZip([{ name: '../evil/', data: new Uint8Array(0) }]);
    await expect(readZipArchive(badDirZip)).rejects.toMatchObject({ code: 'UNSAFE_PATH' });

    // 8. ZIP64 sentinel & multi-disk rejection
    const zip64Eocd = new Uint8Array(22);
    const z64v = new DataView(zip64Eocd.buffer);
    z64v.setUint32(0, 0x06054b50, true);
    z64v.setUint16(8, 0xffff, true);
    z64v.setUint16(10, 0xffff, true);
    await expect(readZipArchive(zip64Eocd)).rejects.toMatchObject({ code: 'UNSUPPORTED_ZIP64' });

    const multiDiskEocd = new Uint8Array(22);
    const mdv = new DataView(multiDiskEocd.buffer);
    mdv.setUint32(0, 0x06054b50, true);
    mdv.setUint16(4, 1, true); // diskNum = 1
    await expect(readZipArchive(multiDiskEocd)).rejects.toMatchObject({ code: 'UNSUPPORTED_MULTIDISK' });

    // 9. Path allowlist skips matching file cleanly and preserves partition accounting invariant (D3)
    const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]);
    const allowRes = await processBatch(
      [
        { path: 'fixtures/dev-keys.ts', content: `key=${TOK_AWS}\n` },
        { path: 'src/prod.env', content: `KEY=${TOK_AWS}\n` },
        { path: 'assets/logo.png', content: pngBytes },
      ],
      {
        mode: 'mask',
        createOutputZip: false,
        policy: { version: 1, allowlist: { paths: ['fixtures/**'] } },
      },
    );
    expect(allowRes.totalFiles).toBe(3);
    expect(allowRes.scannedFiles).toBe(1);
    expect(allowRes.skippedBinaryFiles).toBe(1);
    expect(allowRes.skippedAllowlistedFiles).toBe(1);
    expect(allowRes.scannedFiles + allowRes.skippedBinaryFiles + allowRes.skippedAllowlistedFiles).toBe(
      allowRes.totalFiles,
    );
    expect(allowRes.files[0]?.status).toBe('skipped-allowlisted');
    expect(allowRes.files[0]?.sanitizedText).toContain(TOK_AWS);
    expect(allowRes.files[1]?.status).toBe('redacted');
    expect(allowRes.files[1]?.sanitizedText).not.toContain(TOK_AWS);
  });

  it('rejects LFH gpFlag spoof, LFH ZIP64 extra, hostOs-spoofed symlink & S_IFSOCK, path hygiene attacks, case/dir collisions, and EOCD comment smuggling (D3)', async () => {
    // 1. LFH encrypted gpFlag spoof (CD gpFlag = 0x0800, LFH gpFlag = 0x0801)
    const lfhEncSpoof = buildRawTestZip([
      { name: 'a.txt', data: utf8ToBytes('hello'), gpFlag: 0x0800, lfhGpFlag: 0x0801 },
    ]);
    await expect(readZipArchive(lfhEncSpoof)).rejects.toMatchObject({ code: 'ENCRYPTED_ENTRY' });

    // 2. LFH non-encrypted gpFlag disagreement
    const lfhFlagMismatch = buildRawTestZip([
      { name: 'a.txt', data: utf8ToBytes('hello'), gpFlag: 0x0800, lfhGpFlag: 0x0000 },
    ]);
    await expect(readZipArchive(lfhFlagMismatch)).rejects.toMatchObject({ code: 'HEADER_MISMATCH' });

    // 3. LFH ZIP64 extra field (tag 0x0001)
    const lfhZip64 = buildRawTestZip([
      {
        name: 'a.txt',
        data: utf8ToBytes('hello'),
        lfhExtra: new Uint8Array([0x01, 0x00, 0x00, 0x00]),
      },
    ]);
    await expect(readZipArchive(lfhZip64)).rejects.toMatchObject({ code: 'UNSUPPORTED_ZIP64' });

    // 4. Symlink with spoofed MS-DOS hostOs = 0 and Unix domain socket S_IFSOCK (0xc000)
    const dosSymlink = buildRawTestZip([
      {
        name: 'link.txt',
        data: utf8ToBytes('/etc/passwd'),
        versionMadeBy: (0 << 8) | 20,
        externalAttrs: (0o120777 << 16) >>> 0,
      },
    ]);
    await expect(readZipArchive(dosSymlink)).rejects.toMatchObject({ code: 'UNSAFE_SYMLINK' });

    const unixSocket = buildRawTestZip([
      {
        name: 'sock',
        data: new Uint8Array(0),
        versionMadeBy: (3 << 8) | 20,
        externalAttrs: (0o140755 << 16) >>> 0,
      },
    ]);
    await expect(readZipArchive(unixSocket)).rejects.toMatchObject({ code: 'UNSAFE_SYMLINK' });

    // 5. Path hygiene: leading/trailing whitespace, trailing dot, C1 controls, BIDI override
    const hygienePaths = [
      ' evil.txt',
      'evil.txt ',
      'dir /file.txt',
      'evil.txt.',
      'safe\u202etxt.exe',
      'a/\u0085b.txt',
    ];
    for (const p of hygienePaths) {
      expect(() => validateZipEntryPath(p)).toThrow(ZipError);
      const badZip = buildRawTestZip([{ name: p, data: utf8ToBytes('x') }]);
      await expect(readZipArchive(badZip)).rejects.toMatchObject({ code: 'UNSAFE_PATH' });
    }
    // Legitimate dotfiles like `.env` remain allowed
    expect(validateZipEntryPath('.env')).toBe('.env');
    expect(validateZipEntryPath('config/.env.prod')).toBe('config/.env.prod');

    // 6. Case-insensitive path collision & directory/file collision
    const caseCollision = buildRawTestZip([
      { name: 'a/Secret.txt', data: utf8ToBytes('1') },
      { name: 'a/secret.txt', data: utf8ToBytes('2') },
    ]);
    await expect(readZipArchive(caseCollision)).rejects.toMatchObject({ code: 'DUPLICATE_PATH' });

    const dirFileCollision = buildRawTestZip([
      { name: 'foo/', data: new Uint8Array(0) },
      { name: 'foo', data: utf8ToBytes('1') },
    ]);
    await expect(readZipArchive(dirFileCollision)).rejects.toMatchObject({ code: 'DUPLICATE_PATH' });

    // 7. EOCD comment smuggling (forged 22-byte empty EOCD appended after real ZIP)
    const realZip = await writeZipArchive([{ path: 'real.txt', data: 'secret' }]);
    const forgedEmptyEocd = new Uint8Array(22);
    new DataView(forgedEmptyEocd.buffer).setUint32(0, 0x06054b50, true);
    const smuggled = new Uint8Array(realZip.byteLength + forgedEmptyEocd.byteLength);
    smuggled.set(realZip, 0);
    smuggled.set(forgedEmptyEocd, realZip.byteLength);
    await expect(readZipArchive(smuggled)).rejects.toMatchObject({ code: 'INVALID_ARCHIVE' });
  });

  it('blocks aligned-cdOffset empty-EOCD smuggling, UTF-8 BOM path spoofing, NFC/NFD collisions, and bit-3 LFH ZIP64/spoofed headers while allowing valid empty & bit-3 ZIPs (Z1)', async () => {
    // 1. Aligned-cdOffset forged empty EOCD appended as ZIP comment (totalEntries=0, cdSize=0, cdOffset=forgedEocdPos)
    const realZip = await writeZipArchive([{ path: 'secret.env', data: `AWS_ACCESS_KEY_ID=${TOK_AWS}\n` }]);
    const forgedEocdPos = realZip.byteLength;
    const alignedEmptyEocd = new Uint8Array(22);
    const ev = new DataView(alignedEmptyEocd.buffer);
    ev.setUint32(0, 0x06054b50, true);
    ev.setUint16(8, 0, true);
    ev.setUint16(10, 0, true);
    ev.setUint32(12, 0, true);
    ev.setUint32(16, forgedEocdPos, true);
    const smuggledAligned = new Uint8Array(realZip.byteLength + 22);
    smuggledAligned.set(realZip, 0);
    smuggledAligned.set(alignedEmptyEocd, realZip.byteLength);
    // Patch original ZIP's EOCD commentLen to 22 so it's even a valid outer comment
    new DataView(smuggledAligned.buffer).setUint16(realZip.byteLength - 2, 22, true);
    await expect(readZipArchive(smuggledAligned)).rejects.toMatchObject({ code: 'INVALID_ARCHIVE' });

    // Legitimate empty ZIP remains valid
    const validEmptyZip = await writeZipArchive([]);
    expect(await readZipArchive(validEmptyZip)).toEqual([]);

    // 2. UTF-8 BOM filename preservation & rejection
    expect(() => validateZipEntryPath('\ufeffevil.txt')).toThrow(ZipError);
    const bomZip = buildRawTestZip([{ name: '\ufeffevil.txt', data: utf8ToBytes('hello') }]);
    await expect(readZipArchive(bomZip)).rejects.toMatchObject({ code: 'UNSAFE_PATH' });

    // 3. Unicode NFC vs NFD path collision
    const nfcNfdCollision = buildRawTestZip([
      { name: 'caf\u00e9.txt', data: utf8ToBytes('1') },
      { name: 'cafe\u0301.txt', data: utf8ToBytes('2') },
    ]);
    await expect(readZipArchive(nfcNfdCollision)).rejects.toMatchObject({ code: 'DUPLICATE_PATH' });

    // 4. Bit-3 LFH ZIP64 sentinels (0xffffffff) rejected with UNSUPPORTED_ZIP64
    const bit3Zip64 = buildRawTestZip([
      {
        name: 'a.txt',
        data: utf8ToBytes('hello'),
        gpFlag: 0x0808,
        lfhGpFlag: 0x0808,
        lfhCompSizeOverride: 0xffffffff,
        lfhUncompSizeOverride: 0xffffffff,
      },
    ]);
    await expect(readZipArchive(bit3Zip64)).rejects.toMatchObject({ code: 'UNSUPPORTED_ZIP64' });

    // 5. Bit-3 LFH spoofed non-zero mismatched fields rejected with HEADER_MISMATCH
    const bit3Spoof = buildRawTestZip([
      {
        name: 'a.txt',
        data: utf8ToBytes('hello'),
        gpFlag: 0x0808,
        lfhGpFlag: 0x0808,
        lfhCrcOverride: 0x12345678,
        lfhCompSizeOverride: 99,
        lfhUncompSizeOverride: 99,
      },
    ]);
    await expect(readZipArchive(bit3Spoof)).rejects.toMatchObject({ code: 'HEADER_MISMATCH' });

    // 6. Spec-compliant bit-3 all-zero LFH (streaming ZIP) remains accepted
    const bit3Valid = buildRawTestZip([
      {
        name: 'stream.txt',
        data: utf8ToBytes('hello'),
        gpFlag: 0x0808,
        lfhGpFlag: 0x0808,
        lfhCrcOverride: 0,
        lfhCompSizeOverride: 0,
        lfhUncompSizeOverride: 0,
      },
    ]);
    const extracted = await readZipArchive(bit3Valid);
    expect(extracted.length).toBe(1);
    expect(extracted[0]?.path).toBe('stream.txt');
  });

  it('rejects Unicode NFC/NFD duplicate batch paths up front before scanning (both createOutputZip false and true)', async () => {
    await expect(
      processBatch(
        [
          { path: 'caf\u00e9.txt', content: 'one' },
          { path: 'cafe\u0301.txt', content: 'two' },
        ],
        { createOutputZip: false },
      ),
    ).rejects.toMatchObject({ code: 'DUPLICATE_PATH' });

    const progressEvents: BatchProgressEvent[] = [];
    await expect(
      processBatch(
        [
          { path: 'CAF\u00c9.txt', content: 'one' },
          { path: 'cafe\u0301.txt', content: 'two' },
        ],
        {
          createOutputZip: true,
          onProgress: (ev) => progressEvents.push(ev),
        },
      ),
    ).rejects.toMatchObject({ code: 'DUPLICATE_PATH' });
    expect(progressEvents.length).toBe(0);
  });
});

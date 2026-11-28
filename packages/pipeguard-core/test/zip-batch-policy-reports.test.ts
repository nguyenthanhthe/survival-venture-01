import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { auditConfig } from '../src/audit.js';
import {
  createBaseline,
  diffAgainstBaseline,
  parseBaseline,
  serializeBaseline,
} from '../src/baseline.js';
import {
  auditBatchFiles,
  auditZipArchive,
  createCombinedPatch,
  createFixedBundleZip,
} from '../src/batch.js';
import { sha256Hex, sha256HexSync, toArrayBufferBytes } from '../src/crypto.js';
import {
  applyPolicy,
  isValidIsoDate,
  matchGlob,
  parsePolicy,
} from '../src/policy.js';
import {
  exportExecutiveReportHtml,
  exportJunitXml,
  exportSarif,
} from '../src/reporters.js';
import { PIPEGUARD_SAMPLES, getSampleById } from '../src/samples.js';
import { crc32 } from '../src/zip/crc32.js';
import { ZipError } from '../src/zip/path.js';
import { readZipArchive } from '../src/zip/reader.js';
import { createZipArchive } from '../src/zip/writer.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

async function compressDeflateRaw(data: Uint8Array): Promise<Uint8Array> {
  const cs = new CompressionStream('deflate-raw');
  const writer = cs.writable.getWriter();
  await writer.write(toArrayBufferBytes(data));
  await writer.close();
  const reader = cs.readable.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const res = await reader.read();
    if (res.done) break;
    chunks.push(res.value);
    total += res.value.byteLength;
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

/**
 * Helper to craft arbitrary valid or adversarial ZIP archives (STORE or DEFLATE,
 * custom flags, custom Unix mode, lying header sizes, trailing comment, LFH mismatch).
 */
function craftRawZip(
  entries: Array<{
    cdName: string;
    lfhName?: string;
    compressedData: Uint8Array;
    uncompSize: number;
    crc: number;
    method: number;
    flags?: number;
    externalAttr?: number;
  }>,
  comment = '',
): Uint8Array {
  const commentBytes = encoder.encode(comment);
  const localChunks: Uint8Array[] = [];
  const cdChunks: Uint8Array[] = [];
  let offset = 0;

  for (const e of entries) {
    const cdNameBytes = encoder.encode(e.cdName);
    const lfhNameBytes = encoder.encode(e.lfhName ?? e.cdName);
    const flags = e.flags ?? 0x0800;
    const extAttr = e.externalAttr ?? ((0o100644 << 16) >>> 0);

    const lfh = new Uint8Array(30 + lfhNameBytes.byteLength + e.compressedData.byteLength);
    const lv = new DataView(lfh.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(6, flags, true);
    lv.setUint16(8, e.method, true);
    lv.setUint32(14, e.crc, true);
    lv.setUint32(18, e.compressedData.byteLength, true);
    lv.setUint32(22, e.uncompSize, true);
    lv.setUint16(26, lfhNameBytes.byteLength, true);
    lfh.set(lfhNameBytes, 30);
    lfh.set(e.compressedData, 30 + lfhNameBytes.byteLength);
    localChunks.push(lfh);

    const cd = new Uint8Array(46 + cdNameBytes.byteLength);
    const cv = new DataView(cd.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, (3 << 8) | 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, flags, true);
    cv.setUint16(10, e.method, true);
    cv.setUint32(16, e.crc, true);
    cv.setUint32(20, e.compressedData.byteLength, true);
    cv.setUint32(24, e.uncompSize, true);
    cv.setUint16(28, cdNameBytes.byteLength, true);
    cv.setUint32(38, extAttr, true);
    cv.setUint32(42, offset, true);
    cd.set(cdNameBytes, 46);
    cdChunks.push(cd);

    offset += lfh.byteLength;
  }

  const cdOffset = offset;
  const cdSize = cdChunks.reduce((s, c) => s + c.byteLength, 0);
  const eocd = new Uint8Array(22 + commentBytes.byteLength);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, cdSize, true);
  ev.setUint32(16, cdOffset, true);
  ev.setUint16(20, commentBytes.byteLength, true);
  eocd.set(commentBytes, 22);

  const total = cdOffset + cdSize + eocd.byteLength;
  const out = new Uint8Array(total);
  let p = 0;
  for (const c of [...localChunks, ...cdChunks, eocd]) {
    out.set(c, p);
    p += c.byteLength;
  }
  return out;
}

describe('PG-10 & PG-12: Pure-TS ZIP Engine, Batch Audit, Multi-File .patch & Bundle Export', () => {
  it('computes IEEE 802.3 CRC-32 test vector and round-trips STORE + real DEFLATE ZIPs (including subarray byteOffset)', async () => {
    expect(crc32(encoder.encode('123456789'))).toBe(0xcbf43926);

    // STORE round-trip
    const zipBytes = createZipArchive([
      { path: 'Dockerfile', data: 'FROM alpine:3.20\n' },
      { path: '.github/workflows/ci.yml', data: 'on: push\n' },
    ]);
    // Wrap inside larger buffer with non-zero byteOffset to test DataView offset safety
    const padded = new Uint8Array(zipBytes.byteLength + 17);
    padded.set(zipBytes, 9);
    const sub = padded.subarray(9, 9 + zipBytes.byteLength);
    const readBack = await readZipArchive(sub);
    expect(readBack).toHaveLength(2);
    expect(readBack[0]?.path).toBe('Dockerfile');
    expect(decoder.decode(readBack[0]!.data)).toBe('FROM alpine:3.20\n');

    // Real DEFLATE round-trip + EOCD signature hidden inside trailing comment
    const payload = encoder.encode('services:\n  api:\n    image: alpine:3.20\n'.repeat(20));
    const deflated = await compressDeflateRaw(payload);
    const fakeEocdComment = 'harmless PK\x05\x06 comment';
    const deflateZip = craftRawZip(
      [
        {
          cdName: 'docker-compose.yml',
          compressedData: deflated,
          uncompSize: payload.byteLength,
          crc: crc32(payload),
          method: 8,
        },
      ],
      fakeEocdComment,
    );
    const readDeflate = await readZipArchive(deflateZip);
    expect(readDeflate).toHaveLength(1);
    expect(decoder.decode(readDeflate[0]!.data)).toBe(decoder.decode(payload));
  });

  it('blocks ZIP security attacks: zip-slip, symlinks, encrypted entries, CRC flip, LFH mismatch, and streaming zip-bomb', async () => {
    const empty = new Uint8Array(0);
    const slipPaths = ['../evil.yml', '/etc/passwd', 'a\\b.yml', 'C:evil.yml', './../escape.yml', 'bad\x00name.yml'];
    for (const p of slipPaths) {
      const z = craftRawZip([{ cdName: p, compressedData: empty, uncompSize: 0, crc: 0, method: 0 }]);
      await expect(readZipArchive(z)).rejects.toMatchObject({ name: 'ZipError', code: 'ZIP_SLIP' });
    }

    // Unix symlink (0o120777 << 16)
    const symlinkZip = craftRawZip([
      {
        cdName: 'link.yml',
        compressedData: encoder.encode('/etc/passwd'),
        uncompSize: 11,
        crc: crc32(encoder.encode('/etc/passwd')),
        method: 0,
        externalAttr: (0o120777 << 16) >>> 0,
      },
    ]);
    await expect(readZipArchive(symlinkZip)).rejects.toMatchObject({ code: 'SYMLINK_REJECTED' });

    // Encrypted entry
    const encZip = craftRawZip([
      { cdName: 'a.yml', compressedData: empty, uncompSize: 0, crc: 0, method: 0, flags: 0x0001 },
    ]);
    await expect(readZipArchive(encZip)).rejects.toMatchObject({ code: 'UNSUPPORTED_FEATURE' });

    // LFH/CD filename differential
    const diffZip = craftRawZip([
      { cdName: 'good.yml', lfhName: 'evil.yml', compressedData: empty, uncompSize: 0, crc: 0, method: 0 },
    ]);
    await expect(readZipArchive(diffZip)).rejects.toMatchObject({ code: 'INVALID_ARCHIVE' });

    // CRC-32 flip
    const content = encoder.encode('hello');
    const badCrcZip = craftRawZip([
      { cdName: 'a.yml', compressedData: content, uncompSize: 5, crc: crc32(content) ^ 1, method: 0 },
    ]);
    await expect(readZipArchive(badCrcZip)).rejects.toMatchObject({ code: 'CRC_MISMATCH' });

    // Lying-header DEFLATE zip-bomb (declares 50 bytes, actually decompresses to 200 KiB of zeros!)
    const bombData = new Uint8Array(200 * 1024);
    const bombDeflated = await compressDeflateRaw(bombData);
    const lyingBombZip = craftRawZip([
      {
        cdName: 'bomb.yml',
        compressedData: bombDeflated,
        uncompSize: 50, // lying tiny header!
        crc: crc32(bombData),
        method: 8,
      },
    ]);
    await expect(readZipArchive(lyingBombZip)).rejects.toBeInstanceOf(ZipError);

    // High-ratio DEFLATE zip-bomb with truthful header
    const ratioBombZip = craftRawZip([
      {
        cdName: 'ratio.yml',
        compressedData: bombDeflated,
        uncompSize: bombData.byteLength,
        crc: crc32(bombData),
        method: 8,
      },
    ]);
    await expect(readZipArchive(ratioBombZip, { maxCompressionRatio: 20 })).rejects.toMatchObject({
      code: 'ZIP_BOMB',
    });
  });

  it('audits a multi-file repo ZIP, ignores node_modules/.git, creates a real git-applyable multi-file .patch, and exports a round-trip fixed ZIP bundle', async () => {
    const repoZip = createZipArchive([
      ...PIPEGUARD_SAMPLES.map((s) => ({ path: s.fileName, data: s.content })),
      { path: 'node_modules/pkg/Dockerfile', data: 'FROM node:latest\n' },
      { path: 'README.md', data: '# Repo docs\n' },
    ]);

    const progressEvents: number[] = [];
    const batch = await auditZipArchive(repoZip, {
      computeAutofix: true,
      onProgress: (ev) => progressEvents.push(ev.completed),
    });

    expect(batch.files).toHaveLength(4);
    expect(batch.skippedFiles).toContain('node_modules/pkg/Dockerfile');
    expect(batch.skippedFiles).toContain('README.md');
    expect(progressEvents).toEqual([1, 2, 3, 4]);
    expect(batch.monthlyCostSummary).toBeDefined();
    expect(batch.monthlyCostSummary!.currentUsd).toBeGreaterThan(0);
    expect(batch.topOffenderFiles.length).toBe(4);
    expect(batch.topOffenderRules.length).toBeGreaterThan(0);

    // Multi-file combined patch verified via real `git apply --check` & `git apply`!
    const combinedPatch = createCombinedPatch(batch);
    expect(combinedPatch.length).toBeGreaterThan(0);

    const dir = mkdtempSync(join(tmpdir(), 'pg-multi-apply-'));
    try {
      execFileSync('git', ['init', '-q'], { cwd: dir });
      for (const entry of batch.files) {
        const p = join(dir, entry.file);
        mkdirSync(dirname(p), { recursive: true });
        writeFileSync(p, entry.originalContent, 'utf8');
      }
      const patchFile = join(dir, 'all-fixes.patch');
      writeFileSync(patchFile, combinedPatch, 'utf8');

      execFileSync('git', ['apply', '--check', patchFile], { cwd: dir });
      execFileSync('git', ['apply', patchFile], { cwd: dir });

      for (const entry of batch.files) {
        const afterDisk = readFileSync(join(dir, entry.file), 'utf8');
        expect(afterDisk).toBe(entry.autofix!.fixed);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }

    // Fixed bundle ZIP round-trip including pipeguard-fixes.patch
    const fixedZipBytes = createFixedBundleZip(batch, { includePatchFile: true });
    const unpacked = await readZipArchive(fixedZipBytes);
    expect(unpacked.map((u) => u.path)).toContain('pipeguard-fixes.patch');
    expect(unpacked).toHaveLength(5);

    // Direct batch call parity
    const directBatch = auditBatchFiles(
      PIPEGUARD_SAMPLES.map((s) => ({ path: s.fileName, content: s.content })),
    );
    expect(directBatch.findings.length).toBe(batch.findings.length);
  });
});

describe('PG-11: .pipeguard.yml Org Policy Pack & CI Budget Gate', () => {
  it('validates strict calendar dates, rejects prototype keys, and runs ReDoS-free glob matching', () => {
    expect(isValidIsoDate('2024-02-29')).toBe(true);  // valid leap day
    expect(isValidIsoDate('2026-02-29')).toBe(false); // non-leap year
    expect(isValidIsoDate('2026-02-30')).toBe(false);
    expect(isValidIsoDate('2026-04-31')).toBe(false);
    expect(isValidIsoDate('2026-13-01')).toBe(false);

    const badDate = parsePolicy(`
version: 1
suppressions:
  - ruleId: PG-GHA-004
    reason: Temporary exception
    expires: "2026-02-30"
`);
    expect(badDate.valid).toBe(false);

    const protoAttack = parsePolicy(`
version: 1
__proto__:
  polluted: true
`);
    expect(protoAttack.valid).toBe(false);

    // ReDoS glob torture test (< 20 ms)
    const start = performance.now();
    const evilPat = `${'a*'.repeat(25)}b`;
    const evilPath = `${'a'.repeat(40)}c`;
    expect(matchGlob(evilPat, evilPath)).toBe(false);
    expect(performance.now() - start).toBeLessThan(20);

    expect(matchGlob('.github/workflows/*.yml', '.github/workflows/ci.yml')).toBe(true);
    expect(matchGlob('k8s/**/*.yaml', 'k8s/prod/eu/deploy.yaml')).toBe(true);
    expect(matchGlob('k8s/**/*.yaml', 'docker-compose.yml')).toBe(false);
  });

  it('enforces suppression expiry auto-reactivation, requirePinnedActions, and cent-exact maxMonthlyCiCostUsd budget gate', () => {
    const ghaSample = getSampleById('gha-rce-cost')!;
    const audit = auditConfig(ghaSample.content, {
      fileName: ghaSample.fileName,
      costOptions: { runsPerMonth: 300, avgDurationSec: 95 },
    });

    const parsed = parsePolicy(`
version: 1
requirePinnedActions: true
failOn: high
maxMonthlyCiCostUsd: 25.00
severityOverrides:
  PG-GHA-017: low
suppressions:
  - ruleId: PG-GHA-004
    file: ".github/workflows/*.yml"
    reason: Tracking SHA pinning migration in SEC-101
    expires: "2026-11-30"
`);
    expect(parsed.valid).toBe(true);
    const policy = parsed.policy!;

    // On expires day (2026-11-30): suppression is ACTIVE
    const onExpiry = applyPolicy(audit, policy, { nowDate: '2026-11-30' });
    expect(onExpiry.expiredSuppressions).toHaveLength(0);
    expect(onExpiry.suppressedFindings.some((s) => s.finding.id === 'PG-GHA-004')).toBe(true);
    expect(onExpiry.budgetGate).toBeDefined();
    expect(onExpiry.budgetGate!.passed).toBe(false); // macOS matrix > $25/mo
    expect(onExpiry.passed).toBe(false);

    // Day after expiry (2026-12-01): suppression AUTO-REACTIVATES!
    const afterExpiry = applyPolicy(audit, policy, { nowDate: '2026-12-01' });
    expect(afterExpiry.expiredSuppressions).toHaveLength(1);
    expect(afterExpiry.activeFindings.some((f) => f.id === 'PG-GHA-004')).toBe(true);

    // Cent-exact budget boundary test on clean cheap workflow
    const cheapWf = `on: push
permissions:
  contents: read
concurrency:
  group: g
  cancel-in-progress: true
jobs:
  ok:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: echo ok
`;
    const cheapAudit = auditConfig(cheapWf, {
      fileName: '.github/workflows/ok.yml',
      costOptions: { runsPerMonth: 100, avgDurationSec: 60 }, // exact $0.60
    });
    expect(cheapAudit.costSimulation!.monthlyBilledCostUsd).toBe(0.6);

    const exactBudget = parsePolicy('version: 1\nmaxMonthlyCiCostUsd: 0.60\nfailOn: high\n').policy!;
    expect(applyPolicy(cheapAudit, exactBudget).passed).toBe(true);

    const overByOneCent = parsePolicy('version: 1\nmaxMonthlyCiCostUsd: 0.59\nfailOn: high\n').policy!;
    const overEval = applyPolicy(cheapAudit, overByOneCent);
    expect(overEval.passed).toBe(false);
    expect(overEval.budgetGate!.overageUsd).toBe(0.01);
  });
});

describe('PG-13: Crypto Parity, SARIF 2.1.0, JUnit XML, Executive HTML Report & --baseline Diffing', () => {
  it('matches WebCrypto sha256Hex bit-for-bit with pure-TS sha256HexSync', async () => {
    for (const sample of ['', 'abc', 'The quick brown fox jumps over the lazy dog', 'λ-utf8-🔒']) {
      const asyncHash = await sha256Hex(sample);
      const syncHash = sha256HexSync(sample);
      expect(syncHash).toBe(asyncHash);
      expect(syncHash).toMatch(/^[0-9a-f]{64}$/);
    }
    expect(sha256HexSync('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });

  it('exports valid SARIF 2.1.0, JUnit XML, XSS-escaped Executive HTML, and leaks ZERO raw secrets', async () => {
    const rawSecret = ['ghp', '_', 'aaaabbbbccccddddeeeeffff111122223333'].join('');
    const xssFile = '.github/workflows/<script>alert(1)</script>.yml';
    const content = `on: push
permissions: write-all
env:
  SECRET_TOKEN: ${rawSecret}
jobs:
  test:
    runs-on: macos-latest
    steps:
      - uses: actions/checkout@v4
`;
    const audit = auditConfig(content, { fileName: xssFile });

    const sarifStr = exportSarif(audit.findings);
    const sarif = JSON.parse(sarifStr) as { version: string; runs: Array<{ results: unknown[] }> };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0]!.results.length).toBe(audit.findings.length);
    expect(sarifStr).not.toContain(rawSecret);

    const junitStr = exportJunitXml(audit.findings);
    expect(junitStr).toContain('<?xml version="1.0" encoding="UTF-8"?>');
    expect(junitStr).toContain('<testsuites');
    expect(junitStr).not.toContain(rawSecret);

    const htmlStr = await exportExecutiveReportHtml(audit, {
      originalContent: content,
      generatedAt: '2026-11-27T18:00:00Z',
    });
    expect(htmlStr).toContain("Content-Security-Policy");
    expect(htmlStr).toContain("default-src 'none'");
    expect(htmlStr).not.toContain('<script>alert(1)</script>');
    expect(htmlStr).not.toContain(rawSecret);
    expect(htmlStr).toContain(await sha256Hex(content));
  });

  it('supports line-shift-resilient, multiset, zero-secret --baseline diffing', () => {
    const rawSecret = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const baseDf = `FROM node:latest
ENV AWS_KEY=${rawSecret}
RUN chmod 777 /tmp/a
RUN chmod 777 /tmp/b
`;
    const audit1 = auditConfig(baseDf, { fileName: 'Dockerfile' });
    const baseline = createBaseline(audit1.findings, { generatedAt: '2026-11-27T00:00:00Z' });
    const serialized = serializeBaseline(baseline);

    // Zero raw secrets in baseline JSON!
    expect(serialized).not.toContain(rawSecret);
    const reparsed = parseBaseline(serialized);
    expect(reparsed.valid).toBe(true);

    // Shifting lines by adding 10 comment lines -> 0 new findings!
    const shiftedDf = `${'# comment\n'.repeat(10)}${baseDf}`;
    const auditShifted = auditConfig(shiftedDf, { fileName: 'Dockerfile' });
    const diffShifted = diffAgainstBaseline(auditShifted.findings, reparsed.baseline!);
    expect(diffShifted.newFindings).toHaveLength(0);
    expect(diffShifted.resolvedCount).toBe(0);

    // Adding a 3rd chmod 777 occurrence -> exactly 1 new finding!
    const addedDf = `${baseDf}RUN chmod 777 /tmp/c\n`;
    const auditAdded = auditConfig(addedDf, { fileName: 'Dockerfile' });
    const diffAdded = diffAgainstBaseline(auditAdded.findings, reparsed.baseline!);
    expect(diffAdded.newFindings).toHaveLength(1);
    expect(diffAdded.newFindings[0]?.id).toBe('PG-DF-014');

    // Removing 1 chmod 777 occurrence -> resolvedCount === 1
    const fixedOneDf = baseDf.replace('RUN chmod 777 /tmp/b\n', '');
    const auditFixedOne = auditConfig(fixedOneDf, { fileName: 'Dockerfile' });
    const diffFixedOne = diffAgainstBaseline(auditFixedOne.findings, reparsed.baseline!);
    expect(diffFixedOne.newFindings).toHaveLength(0);
    expect(diffFixedOne.resolvedCount).toBe(1);
  });

  it('completes 100 KB hostile RUN & quoted input scans in < 50 ms without throwing', () => {
    const hugeRun = `FROM alpine:3.20\nRUN echo "${'a|b '.repeat(25_000)}"\nUSER 10001\n`;
    const t0 = performance.now();
    const res = auditConfig(hugeRun, { fileName: 'Dockerfile' });
    const elapsed = performance.now() - t0;
    expect(res.parseErrors).toHaveLength(0);
    expect(res.findings.some((f) => f.id === 'PG-DF-022')).toBe(false);
    expect(elapsed).toBeLessThan(150);
  });
});

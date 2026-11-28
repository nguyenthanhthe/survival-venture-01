import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { buildFrameworkCoverage } from '@suite/reporters';
import {
  buildComplianceReceipt,
  exportJunitXml,
  exportSarif,
  parsePolicy,
  processZipArchive,
  REDACTION_MODES,
  scanAndRedact,
  sha256Hex,
  shouldFailThreshold,
  toAuditFindings,
  writeZipArchive,
} from '../src/index.js';

const TOK_AWS = ['AKIA', '4R7Q9W2M8K5N3X6P'].join('');
const TOK_STRIPE = ['sk', 'live', '51N9xK2mQ8rV4wZ7pL3cT6bH1jF0yD9sA2eU4gW8nM3kP'].join('_');
const TOK_CUSTOM = ['ACME', '9xK4mN7vX2qW8pL5zJ3cF1hB'].join('_');

function listTsFiles(dir: string): string[] {
  const files: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      files.push(...listTsFiles(full));
    } else if (full.endsWith('.ts')) {
      files.push(full);
    }
  }
  return files;
}

describe('RT-13: Compliance Receipt, SARIF 2.1.0, JUnit XML, Zero-Raw-Secret Guarantee & Portability', () => {
  it('maps all 4 compliance frameworks (NIST 800-53, SOC 2 CC6.1, GDPR Art. 32, ISO 27001) and generates XSS-safe HTML + SARIF + JUnit', () => {
    const raw = `key=${TOK_AWS}\nemail=maya.chen@meridian-pay.io\ncard=4532-8910-4726-3810\n`;
    const xssFileName = '<script>alert("xss")</script>.log';
    const res = scanAndRedact(raw, { fileName: xssFileName, mode: 'mask' });

    const audits = toAuditFindings(res.findings, xssFileName);
    expect(audits.length).toBe(3);
    expect(audits.every((a) => a.tool === 'redactrail')).toBe(true);
    expect(audits.every((a) => a.standards.includes('NIST-800-53-SC-28'))).toBe(true);
    expect(audits.every((a) => a.standards.includes('SOC2-CC6.1'))).toBe(true);
    expect(audits.every((a) => a.standards.includes('GDPR-Art-32'))).toBe(true);
    expect(audits.every((a) => a.standards.includes('ISO-27001-A.8.11'))).toBe(true);

    const coverage = buildFrameworkCoverage('redactrail', audits);
    const ids = coverage.map((r) => r.id);
    expect(ids).toContain('nist-800-53');
    expect(ids).toContain('soc2-cc6-1');
    expect(ids).toContain('gdpr-art-32');
    expect(ids).toContain('iso-27001');
    for (const id of ['nist-800-53', 'soc2-cc6-1', 'gdpr-art-32', 'iso-27001']) {
      expect(coverage.find((r) => r.id === id)?.findingCount).toBe(3);
    }

    const receiptBundle = buildComplianceReceipt(
      [
        {
          name: xssFileName,
          original: raw,
          sanitized: res.sanitized,
          findings: res.findings,
        },
      ],
      { generatedAt: '2026-11-27T12:00:00.000Z' },
    );

    expect(receiptBundle.receipt.files[0]?.inputSha256).toBe(sha256Hex(raw));
    expect(receiptBundle.receipt.files[0]?.outputSha256).toBe(sha256Hex(res.sanitized));
    expect(receiptBundle.html).toContain("default-src 'none'");
    expect(receiptBundle.html).not.toContain('<script>alert');
    expect(receiptBundle.html).toContain('&lt;script&gt;');

    const sarif = JSON.parse(exportSarif(audits)) as {
      version: string;
      runs: Array<{ results: unknown[]; tool: { driver: { rules: unknown[] } } }>;
    };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0]?.results.length).toBe(3);
    expect(sarif.runs[0]?.tool.driver.rules.length).toBe(3);

    const junit = exportJunitXml(audits);
    expect(junit).toContain('<?xml version="1.0" encoding="UTF-8"?>');
    expect(junit).toContain('<testsuites');
    expect(junit).not.toContain('<script>alert');

    // shouldFailThreshold deterministic checks
    expect(shouldFailThreshold(audits, 'critical')).toBe(true);
    expect(shouldFailThreshold(audits, 'high')).toBe(true);
    expect(shouldFailThreshold(audits, 'none')).toBe(false);
    expect(shouldFailThreshold([{ severity: 'low' }], 'high')).toBe(false);
    expect(shouldFailThreshold([{ severity: 'low' }], 'low')).toBe(true);
  });

  it('guarantees ZERO raw secret leakage across multi-secret same-line findings, auditFindings, JSON receipt, HTML receipt, SARIF, and JUnit XML', () => {
    const policy = parsePolicy(`
version: 1
customRules:
  - id: 'CUSTOM-ACME-LEAK'
    name: 'ACME Secret'
    pattern: '\\bACME_[A-Za-z0-9]{20,30}\\b'
    severity: critical
    tokenType: 'ACME_SECRET'
`).compiled!;

    const rawSecrets = [
      TOK_AWS,
      TOK_STRIPE,
      '4532-8910-4726-3810',
      '482-73-9104',
      'maya.chen@meridian-pay.io',
      TOK_CUSTOM,
    ];

    // ALL 6 secrets on ONE single line (adversarial neighbor-excerpt leak test!)
    const singleLine = `AWS=${TOK_AWS} STRIPE=${TOK_STRIPE} CC=4532-8910-4726-3810 SSN=482-73-9104 EMAIL=maya.chen@meridian-pay.io CUSTOM=${TOK_CUSTOM}`;

    const res = scanAndRedact(singleLine, { fileName: 'single-line.log', mode: 'mask', policy });
    expect(res.findings.length).toBe(6);

    // Public RedactionFinding must NEVER carry a rawValue property
    for (const f of res.findings) {
      expect('rawValue' in f).toBe(false);
    }

    const receipt = buildComplianceReceipt([
      {
        name: 'single-line.log',
        original: singleLine,
        sanitized: res.sanitized,
        findings: res.findings,
      },
    ]);
    const sarifStr = exportSarif(res.auditFindings);
    const junitStr = exportJunitXml(res.auditFindings);

    const allOutputs = [
      JSON.stringify(res.findings),
      JSON.stringify(res.auditFindings),
      receipt.json,
      receipt.html,
      sarifStr,
      junitStr,
    ];

    for (const rawSecret of rawSecrets) {
      for (const artifact of allOutputs) {
        expect(artifact, `Raw secret "${rawSecret}" leaked into report artifact!`).not.toContain(rawSecret);
      }
    }
  });

  it('guarantees ZERO multiline PEM or custom multiline secret tail leakage into neighboring maskedExcerpts and all exported reports across all 4 modes', () => {
    const pemBody = ['MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/', 'ygWyF8PbnGy0AHB7MhgwW8s+6n3zQ8vX'].join('');
    const pemHeader = ['-----BEGIN RSA ', 'PRIVATE KEY-----'].join('');
    const pemFooter = ['-----END RSA ', 'PRIVATE KEY-----'].join('');
    const pemWithNeighbor = `${pemHeader}\n${pemBody}${pemFooter} owner=ceo.victim@acme-corp.io\n`;

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(pemWithNeighbor, { format: 'text', mode, fileName: 'key.log' });
      expect(res.findings.length).toBe(2);
      expect(res.residualRisk.passed).toBe(true);

      const receipt = buildComplianceReceipt([
        { name: 'key.log', original: pemWithNeighbor, sanitized: res.sanitized, findings: res.findings },
      ]);
      const artifacts = [
        JSON.stringify(res.findings),
        JSON.stringify(res.auditFindings),
        receipt.json,
        receipt.html,
        exportSarif(res.auditFindings),
        exportJunitXml(res.auditFindings),
      ];
      for (const artifact of artifacts) {
        expect(artifact, `PEM body leaked in mode=${mode}`).not.toContain(pemBody);
        expect(artifact, `PEM footer leaked in mode=${mode}`).not.toContain(pemFooter);
        expect(artifact, `Neighbor email leaked in mode=${mode}`).not.toContain('ceo.victim@acme-corp.io');
      }
    }

    // Also test a custom multiline policy rule spanning lines 1..2 with a neighbor on line 2
    const mlTail = ['TAIL_SUPER_SECRET_', '987654321'].join('');
    const customPolicy = parsePolicy(`
version: 1
customRules:
  - id: 'CUSTOM-ML-001'
    name: 'Multiline Secret'
    pattern: 'BEGIN_ML_SECRET\\nTAIL_SUPER_SECRET_[0-9]{9}'
    severity: critical
    tokenType: 'ML_SECRET'
`).compiled!;
    const mlInput = `BEGIN_ML_SECRET\n${mlTail} owner=maya.chen@meridian-pay.io\n`;

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(mlInput, { format: 'text', mode, policy: customPolicy });
      expect(res.findings.length).toBe(2);
      expect(res.residualRisk.passed).toBe(true);
      const receipt = buildComplianceReceipt([
        { name: 'ml.log', original: mlInput, sanitized: res.sanitized, findings: res.findings },
      ]);
      const artifacts = [
        JSON.stringify(res.findings),
        JSON.stringify(res.auditFindings),
        receipt.json,
        receipt.html,
        exportSarif(res.auditFindings),
        exportJunitXml(res.auditFindings),
      ];
      for (const artifact of artifacts) {
        expect(artifact, `Custom multiline tail leaked in mode=${mode}`).not.toContain(mlTail);
        expect(artifact, `Neighbor email leaked in mode=${mode}`).not.toContain('maya.chen@meridian-pay.io');
      }
    }
  });

  it('supports precomputed inputSha256/outputSha256 directly from processZipArchive() and scrubs standards in prebuilt auditFindings', async () => {
    const rawEnv = `AWS_KEY=${TOK_AWS}\n`;
    const zipBytes = await writeZipArchive([
      { path: 'prod.env', data: rawEnv },
      { path: 'logo.png', data: new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]) },
    ]);
    const batch = await processZipArchive(zipBytes, { mode: 'mask' });

    const receipt = buildComplianceReceipt(
      batch.files.map((f) => ({
        name: f.path,
        inputSha256: f.inputSha256,
        outputSha256: f.outputSha256,
        findings: f.findings,
        auditFindings: f.auditFindings.map((a) => ({
          ...a,
          standards: [...a.standards, `CUSTOM-${TOK_AWS}`],
        })),
      })),
    );

    expect(receipt.receipt.files.length).toBe(2);
    expect(receipt.receipt.files[0]?.inputSha256).toBe(sha256Hex(rawEnv));
    expect(receipt.receipt.files[0]?.outputSha256).toBe(batch.files[0]?.outputSha256);
    expect(receipt.receipt.files[1]?.inputSha256).toBe(batch.files[1]?.inputSha256);
    expect(receipt.receipt.files[1]?.outputSha256).toBe(batch.files[1]?.outputSha256);
    expect(receipt.json).not.toContain(TOK_AWS);
    expect(receipt.html).not.toContain(TOK_AWS);

    // H5: materializeFindingsFromSpans & HAR sanitizer scrub findings[i].standards consistently with auditFindings
    const policyWithSecretStd = parsePolicy(`
version: 1
customRules:
  - id: 'CUSTOM-STD-001'
    name: 'Org Marker'
    pattern: 'ORG_MARK_[0-9]{6}'
    severity: high
    tokenType: 'ORG_MARK'
    standards:
      - 'STD-${TOK_AWS}'
`).compiled!;
    const textRes = scanAndRedact('hit=ORG_MARK_123456', {
      format: 'text',
      mode: 'mask',
      policy: policyWithSecretStd,
    });
    expect(textRes.findings[0]?.standards[0]).not.toContain(TOK_AWS);
    expect(textRes.auditFindings[0]?.standards[0]).not.toContain(TOK_AWS);
    expect(textRes.findings[0]?.standards).toEqual(textRes.auditFindings[0]?.standards);

    const harRes = scanAndRedact(
      JSON.stringify({
        log: {
          version: '1.2',
          comment: 'hit=ORG_MARK_123456',
          entries: [],
        },
      }),
      { format: 'har', mode: 'mask', policy: policyWithSecretStd },
    );
    expect(harRes.findings[0]?.standards[0]).not.toContain(TOK_AWS);
    expect(harRes.auditFindings[0]?.standards[0]).not.toContain(TOK_AWS);
  });

  it('enforces 100% browser Web Worker & Node 22 portability (zero node:* imports, Buffer, process, __dirname, require in src/)', () => {
    const srcDir = fileURLToPath(new URL('../src', import.meta.url));
    const tsFiles = listTsFiles(srcDir);
    expect(tsFiles.length).toBeGreaterThanOrEqual(20);

    const forbiddenRe = /from\s+['"]node:|\brequire\s*\(|\bBuffer\b|\bprocess\b|\b__dirname\b/;
    for (const file of tsFiles) {
      const content = readFileSync(file, 'utf8');
      expect(forbiddenRe.test(content), `Forbidden Node-only API found in ${file}`).toBe(false);
    }
  });
});

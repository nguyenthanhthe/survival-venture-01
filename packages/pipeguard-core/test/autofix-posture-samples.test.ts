import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { auditConfig } from '../src/audit.js';
import { autofixConfig } from '../src/autofix/index.js';
import {
  computeBatchPostureScore,
  computePostureScore,
  filterFindings,
} from '../src/posture.js';
import {
  PIPEGUARD_SAMPLES,
  getSampleById,
  parsePresetHash,
  serializePresetHash,
} from '../src/samples.js';

function verifyRealGitApply(fileName: string, original: string, diff: string, expectedFixed: string): void {
  const dir = mkdtempSync(join(tmpdir(), 'pg-git-apply-'));
  try {
    execFileSync('git', ['init', '-q'], { cwd: dir });
    const fullPath = join(dir, fileName);
    mkdirSync(dirname(fullPath), { recursive: true });
    writeFileSync(fullPath, original, 'utf8');
    const patchPath = join(dir, 'fix.patch');
    writeFileSync(patchPath, diff, 'utf8');

    execFileSync('git', ['apply', '--check', patchPath], { cwd: dir });
    execFileSync('git', ['apply', patchPath], { cwd: dir });

    const applied = readFileSync(fullPath, 'utf8');
    expect(applied).toBe(expectedFixed);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe('PG-07, PG-08, PG-09: Auto-Fix, Posture Score, Standards Filter & Synthetic Samples', () => {
  it('verifies all 4 PG-09 built-in samples parse cleanly, satisfy 1:1 fixable elimination, strict finding reduction, pass-2 idempotency, and real git apply', () => {
    expect(PIPEGUARD_SAMPLES).toHaveLength(4);

    for (const sample of PIPEGUARD_SAMPLES) {
      expect(getSampleById(sample.id)?.id).toBe(sample.id);

      // Push-protection hygiene: samples MUST NOT embed valid provider token prefixes
      expect(sample.content).not.toMatch(/\b(?:ghp_|AKIA|sk_live_)/);

      const before = auditConfig(sample.content, { fileName: sample.fileName });
      expect(before.parseErrors).toHaveLength(0);
      expect(before.artifactType).toBe(sample.artifactType);
      expect(before.findings.length).toBeGreaterThan(0);

      const fixableBefore = before.findings.filter((f) => f.fixable === true);
      expect(fixableBefore.length).toBeGreaterThan(0);

      // Pass 1 auto-fix
      const pass1 = autofixConfig(sample.content, { fileName: sample.fileName });
      expect(pass1.parseErrors).toHaveLength(0);
      expect(pass1.changed).toBe(true);
      expect(pass1.appliedFixes.length).toBeGreaterThan(0);
      expect(pass1.diff).toContain(`--- a/${sample.fileName}`);
      expect(pass1.diff).toContain(`+++ b/${sample.fileName}`);

      // Re-audit after Pass 1: 0 parse errors, strictly fewer findings, ZERO fixable findings left!
      const after = auditConfig(pass1.fixed, { fileName: sample.fileName });
      expect(after.parseErrors).toHaveLength(0);
      expect(after.findings.length).toBeLessThan(before.findings.length);
      const fixableAfter = after.findings.filter((f) => f.fixable === true);
      expect(
        fixableAfter,
        `Sample ${sample.id} still has unfixed fixable rules: ${fixableAfter.map((f) => f.id).join(', ')}`,
      ).toHaveLength(0);

      // Pass 2 strict byte-exact idempotency
      const pass2 = autofixConfig(pass1.fixed, { fileName: sample.fileName });
      expect(pass2.parseErrors).toHaveLength(0);
      expect(pass2.changed).toBe(false);
      expect(pass2.fixed).toBe(pass1.fixed);
      expect(pass2.diff).toBe('');
      expect(pass2.appliedFixes).toHaveLength(0);

      // Real git apply --check & git apply byte-exact verification
      verifyRealGitApply(sample.fileName, sample.content, pass1.diff, pass1.fixed);
    }
  });

  it('handles tricky PG-07 edge cases: GHA reusable job & job write-all & with: null, Dockerfile heredoc/CRLF/inline #, K8s high requests & ServiceAccount, Compose env ports', () => {
    // 1. GHA: reusable caller must NOT get timeout-minutes; job write-all & with: null MUST be fixed
    const ghaEdge = `on: push
jobs:
  caller:
    uses: org/repo/.github/workflows/r.yml@b4ffde65f46336ab88eb53be808477a3936bae11
  worker:
    runs-on: ubuntu-latest
    permissions: write-all
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        with: null
`;
    const ghaFix = autofixConfig(ghaEdge, { fileName: '.github/workflows/edge.yml' });
    expect(ghaFix.changed).toBe(true);
    expect(ghaFix.fixed).not.toContain('write-all');
    const ghaAfter = auditConfig(ghaFix.fixed, { fileName: '.github/workflows/edge.yml' });
    expect(ghaAfter.findings.filter((f) => f.fixable)).toHaveLength(0);
    // Ensure caller job did NOT receive timeout-minutes
    expect(ghaFix.fixed).toMatch(/caller:\n\s+uses:[^\n]+\n\s+worker:/);
    expect(autofixConfig(ghaFix.fixed, { fileName: '.github/workflows/edge.yml' }).changed).toBe(false);

    // 2. Dockerfile: CRLF + heredoc apt-get + inline # comment + multi-stage builder preserved
    const dfEdge = [
      'FROM ubuntu:24.04 AS builder',
      'RUN apt-get update && apt-get install -y curl # inline comment',
      'RUN <<EOF',
      'apt-get update && apt-get install -y git',
      'EOF',
      '',
      'FROM alpine:3.20',
      'RUN apk add curl',
      'ADD local.txt /app/local.txt',
      'CMD ["sh"]',
      '',
    ].join('\r\n');
    const dfFix = autofixConfig(dfEdge, { fileName: 'Dockerfile' });
    expect(dfFix.changed).toBe(true);
    expect(dfFix.fixed).toContain('\r\n');
    expect(dfFix.fixed).toContain('&& rm -rf /var/lib/apt/lists/* # inline comment');
    expect(dfFix.fixed).toContain('rm -rf /var/lib/apt/lists/*\r\nEOF');
    expect(dfFix.fixed).toContain('apk add --no-cache curl');
    expect(dfFix.fixed).toContain('COPY local.txt /app/local.txt');
    expect(dfFix.fixed).toContain('USER 10001:10001\r\nCMD ["sh"]');
    const dfAfter = auditConfig(dfFix.fixed, { fileName: 'Dockerfile' });
    expect(dfAfter.findings.filter((f) => f.fixable)).toHaveLength(0);
    expect(autofixConfig(dfFix.fixed, { fileName: 'Dockerfile' }).changed).toBe(false);

    // 3. K8s: existing requests > default limits (admission validity guard!) + ServiceAccount
    const k8sEdge = `apiVersion: v1
kind: ServiceAccount
metadata:
  name: my-sa
  namespace: prod
---
apiVersion: v1
kind: Pod
metadata:
  name: heavy
  namespace: prod
spec:
  containers:
    - name: worker
      image: alpine:3.20
      resources:
        requests:
          cpu: "2"
          memory: "2Gi"
`;
    const k8sFix = autofixConfig(k8sEdge, { fileName: 'k8s/heavy.yaml' });
    expect(k8sFix.changed).toBe(true);
    // limits must be >= requests ("2" and "2Gi"), NOT default "500m" / "512Mi"!
    expect(k8sFix.fixed).toContain('cpu: "2"');
    expect(k8sFix.fixed).toContain('memory: 2Gi');
    const k8sAfter = auditConfig(k8sFix.fixed, { fileName: 'k8s/heavy.yaml' });
    expect(k8sAfter.findings.filter((f) => f.fixable)).toHaveLength(0);
    expect(autofixConfig(k8sFix.fixed, { fileName: 'k8s/heavy.yaml' }).changed).toBe(false);

    // 4. Compose: env default port `${PG_PORT:-5432}:5432` + long-form port + no-new-privileges:false + YAML merge keys
    const composeEdge = `x-base: &base
  privileged: true
  cap_add:
    - SYS_ADMIN
  ports:
    - "5432:5432"

services:
  db:
    <<: *base
    image: postgres:16.4
    security_opt:
      - no-new-privileges:false
    ports:
      - "\${PG_PORT:-5432}:5432"
      - target: 6379
        published: 6379
`;
    const composeFix = autofixConfig(composeEdge, { fileName: 'docker-compose.yml' });
    expect(composeFix.changed).toBe(true);
    expect(composeFix.fixed).toContain('127.0.0.1:${PG_PORT:-5432}:5432');
    expect(composeFix.fixed).toContain('host_ip: 127.0.0.1');
    expect(composeFix.fixed).not.toContain('no-new-privileges:false');
    expect(composeFix.fixed).toContain('no-new-privileges:true');
    const composeAfter = auditConfig(composeFix.fixed, { fileName: 'docker-compose.yml' });
    expect(composeAfter.findings.filter((f) => f.fixable)).toHaveLength(0);
    expect(autofixConfig(composeFix.fixed, { fileName: 'docker-compose.yml' }).changed).toBe(false);
  });

  it('preserves clean files byte-for-byte with changed: false and rejects malformed inputs safely', () => {
    const brokenYaml = 'on: push\njobs:\n  build: [unclosed';
    const brokenFix = autofixConfig(brokenYaml, { fileName: '.github/workflows/bad.yml' });
    expect(brokenFix.changed).toBe(false);
    expect(brokenFix.fixed).toBe(brokenYaml);
    expect(brokenFix.parseErrors.length).toBeGreaterThan(0);

    const unknownFix = autofixConfig('hello world');
    expect(unknownFix.artifactType).toBe('unknown');
    expect(unknownFix.changed).toBe(false);
  });

  it('PG-08: computes weighted posture score, batch severity ceiling, and multi-axis filterFindings', () => {
    const ghaSample = getSampleById('gha-rce-cost')!;
    const audit = auditConfig(ghaSample.content, { fileName: ghaSample.fileName });

    expect(audit.posture.score).toBeGreaterThanOrEqual(0);
    expect(audit.posture.score).toBeLessThanOrEqual(100);
    expect(audit.posture.bySeverity.critical).toBeGreaterThan(0);

    // Batch rollup ceiling: 1 critical file + 10 perfect files MUST cap grade at <= 69 (D)
    const cleanPostures = Array.from({ length: 10 }, () => computePostureScore([]));
    const rolled = computeBatchPostureScore([audit.posture, ...cleanPostures], audit.findings);
    expect(rolled.score).toBeLessThanOrEqual(69);
    expect(['D', 'F']).toContain(rolled.grade);

    // Multi-axis filter (non-mutating)
    const origLen = audit.findings.length;
    const owaspCritical = filterFindings(audit.findings, {
      severities: ['critical'],
      standards: ['OWASP-CICD'],
    });
    expect(audit.findings).toHaveLength(origLen);
    expect(owaspCritical.length).toBeGreaterThan(0);
    expect(owaspCritical.every((f) => f.severity === 'critical')).toBe(true);

    const fixableOnly = filterFindings(audit.findings, { fixableOnly: true });
    expect(fixableOnly.every((f) => f.fixable === true)).toBe(true);

    const finopsOnly = filterFindings(audit.findings, { categories: ['cost'], standards: ['FINOPS'] });
    expect(finopsOnly.length).toBeGreaterThan(0);
  });

  it('PG-09: allowlists safe preset URL hash codec and never serializes or parses arbitrary user input', () => {
    const hash = serializePresetHash({
      sample: 'gha-rce-cost',
      runs: 500,
      duration: 120,
      severity: 'high',
      standard: 'OWASP-CICD',
    });
    expect(hash).toBe('#sample=gha-rce-cost&runs=500&duration=120&severity=high&standard=OWASP-CICD');
    expect(parsePresetHash(hash)).toEqual({
      sample: 'gha-rce-cost',
      runs: 500,
      duration: 120,
      severity: 'high',
      standard: 'OWASP-CICD',
    });

    // Unknown/hostile keys dropped; oversized hash (>512 chars) rejected
    const hostile = parsePresetHash(
      '#sample=gha-rce-cost&content=SECRET_YAML&yaml=foo&__proto__=polluted&standard=INVALID',
    );
    expect(hostile).toEqual({ sample: 'gha-rce-cost' });
    expect(parsePresetHash(`#sample=gha-rce-cost&pad=${'a'.repeat(520)}`)).toEqual({});
  });
});

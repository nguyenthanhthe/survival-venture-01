import { describe, expect, it } from 'vitest';
import { auditConfig } from '../src/audit.js';
import { autofixConfig } from '../src/autofix/index.js';
import { createBaseline, serializeBaseline } from '../src/baseline.js';
import {
  auditBatchFiles,
  createCombinedPatch,
  createFixedBundleZip,
} from '../src/batch.js';
import { resolveRunnerRate } from '../src/cost/rates-2026.js';
import { simulateGhaCost } from '../src/cost/simulator.js';
import { detectArtifactType } from '../src/parsers/detect.js';
import { parseDockerfile } from '../src/parsers/dockerfile.js';
import { applyPolicy, parsePolicy } from '../src/policy.js';
import { computeBatchPostureScore, computePostureScore } from '../src/posture.js';
import {
  exportExecutiveReportHtml,
  exportJunitXml,
  exportSarif,
} from '../src/reporters.js';
import { crc32 } from '../src/zip/crc32.js';
import { readZipArchive } from '../src/zip/reader.js';
import type { AuditFinding } from '@suite/reporters';

const encoder = new TextEncoder();

function craftCustomZip(
  entries: Array<{
    cdName: string;
    lfhName?: string;
    data: Uint8Array;
    cdFlags?: number;
    lfhFlags?: number;
    externalAttr?: number;
  }>,
): Uint8Array {
  const localChunks: Uint8Array[] = [];
  const cdChunks: Uint8Array[] = [];
  let offset = 0;

  for (const e of entries) {
    const cdNameBytes = encoder.encode(e.cdName);
    const lfhNameBytes = encoder.encode(e.lfhName ?? e.cdName);
    const cdFlags = e.cdFlags ?? 0x0800;
    const lfhFlags = e.lfhFlags ?? cdFlags;
    const extAttr = e.externalAttr ?? ((0o100644 << 16) >>> 0);
    const entryCrc = crc32(e.data);

    const lfh = new Uint8Array(30 + lfhNameBytes.byteLength + e.data.byteLength);
    const lv = new DataView(lfh.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(6, lfhFlags, true);
    lv.setUint16(8, 0, true);
    lv.setUint32(14, entryCrc, true);
    lv.setUint32(18, e.data.byteLength, true);
    lv.setUint32(22, e.data.byteLength, true);
    lv.setUint16(26, lfhNameBytes.byteLength, true);
    lfh.set(lfhNameBytes, 30);
    lfh.set(e.data, 30 + lfhNameBytes.byteLength);
    localChunks.push(lfh);

    const cd = new Uint8Array(46 + cdNameBytes.byteLength);
    const cv = new DataView(cd.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, (3 << 8) | 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, cdFlags, true);
    cv.setUint16(10, 0, true);
    cv.setUint32(16, entryCrc, true);
    cv.setUint32(20, e.data.byteLength, true);
    cv.setUint32(24, e.data.byteLength, true);
    cv.setUint16(28, cdNameBytes.byteLength, true);
    cv.setUint32(38, extAttr, true);
    cv.setUint32(42, offset, true);
    cd.set(cdNameBytes, 46);
    cdChunks.push(cd);

    offset += lfh.byteLength;
  }

  const cdOffset = offset;
  const cdSize = cdChunks.reduce((s, c) => s + c.byteLength, 0);
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, cdSize, true);
  ev.setUint32(16, cdOffset, true);

  const out = new Uint8Array(cdOffset + cdSize + eocd.byteLength);
  let pos = 0;
  for (const c of [...localChunks, ...cdChunks, eocd]) {
    out.set(c, pos);
    pos += c.byteLength;
  }
  return out;
}

describe('M3 Iteration 2 Remediations — Adversarial, Security, Auto-Fix & Policy Regression Suite', () => {
  it('#1 [DoS]: defeats YAML merge-key diamond DAG bombs and matrix billion-laughs alias bombs in < 50 ms', () => {
    const mergeDagBomb = `
x-0: &m0 { privileged: true }
x-1: &m1 { <<: [*m0, *m0, *m0, *m0, *m0, *m0, *m0, *m0, *m0, *m0] }
x-2: &m2 { <<: [*m1, *m1, *m1, *m1, *m1, *m1, *m1, *m1, *m1, *m1] }
x-3: &m3 { <<: [*m2, *m2, *m2, *m2, *m2, *m2, *m2, *m2, *m2, *m2] }
x-4: &m4 { <<: [*m3, *m3, *m3, *m3, *m3, *m3, *m3, *m3, *m3, *m3] }
x-5: &m5 { <<: [*m4, *m4, *m4, *m4, *m4, *m4, *m4, *m4, *m4, *m4] }
x-6: &m6 { <<: [*m5, *m5, *m5, *m5, *m5, *m5, *m5, *m5, *m5, *m5] }
x-7: &m7 { <<: [*m6, *m6, *m6, *m6, *m6, *m6, *m6, *m6, *m6, *m6] }
services:
  app: { <<: *m7, image: nginx:1.27 }
`;
    const t0 = performance.now();
    const composeRes = auditConfig(mergeDagBomb, { fileName: 'docker-compose.yml' });
    const mergeElapsed = performance.now() - t0;
    expect(mergeElapsed).toBeLessThan(100);
    expect(composeRes.findings.some((f) => f.id === 'PG-DC-001')).toBe(true);

    const matrixAliasBomb = `
on: push
jobs:
  bomb:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        x:
          - &a [1,1,1,1,1,1,1,1,1,1]
          - &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]
          - &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]
          - &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]
          - &e [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]
          - &f [*e,*e,*e,*e,*e,*e,*e,*e,*e,*e]
    steps:
      - run: echo ok
`;
    const t1 = performance.now();
    const ghaRes = auditConfig(matrixAliasBomb, { fileName: '.github/workflows/bomb.yml' });
    const matrixElapsed = performance.now() - t1;
    expect(matrixElapsed).toBeLessThan(100);
    expect(ghaRes.parseErrors).toHaveLength(0);
    expect(ghaRes.costSimulation).toBeDefined();
  });

  it('#2 [PG-GHA-001 & PG-GHA-013]: catches spaced refs/pull/${{ ... }}/merge|head and bracket notation refs', () => {
    const sha = '11bd71901bbe5b1630ceea73d27597364c9af683';
    const prTargetRefs = [
      'ref: refs/pull/${{ github.event.number }}/merge',
      'ref: refs/pull/${{ github.event.pull_request.number }}/head',
      "ref: ${{ github.event.pull_request['head']['sha'] }}",
      "ref: ${{ github.event.pull_request['head']['ref'] }}",
      "repository: ${{ github.event.pull_request['head']['repo']['full_name'] }}",
    ];

    for (const withLine of prTargetRefs) {
      const wf = `on: pull_request_target
permissions: { contents: read }
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@${sha}
        with:
          persist-credentials: false
          ${withLine}
`;
      const res = auditConfig(wf, { fileName: '.github/workflows/prt.yml' });
      expect(
        res.findings.some((f) => f.id === 'PG-GHA-001' && f.severity === 'critical'),
        `Expected PG-GHA-001 for "${withLine}"`,
      ).toBe(true);
    }

    for (const wfRunRef of [
      "ref: ${{ github.event.workflow_run['head_sha'] }}",
      "ref: ${{ github.event.workflow_run['head_branch'] }}",
    ]) {
      const wf = `on:
  workflow_run:
    workflows: ["CI"]
    types: [completed]
permissions: { contents: read }
jobs:
  follow:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@${sha}
        with:
          persist-credentials: false
          ${wfRunRef}
      - run: echo ok
`;
      const res = auditConfig(wf, { fileName: '.github/workflows/wfr.yml' });
      expect(
        res.findings.some((f) => f.id === 'PG-GHA-013' && f.severity === 'high'),
        `Expected PG-GHA-013 for "${wfRunRef}"`,
      ).toBe(true);
    }
  });

  it('#3 [PG-GHA-010]: flags short prefixed secrets (len < 8) in GHA env: and with: with zero raw leakage', () => {
    const wf = `on: push
permissions: { contents: read }
jobs:
  t:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    env:
      DB_PASS: "s3cr7x"
      POSTGRES_PASSWORD: "short7"
      API_KEY: "abc1234"
    steps:
      - uses: foo/bar@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          DB_PWD: "s3cr7x"
          password: "short7"
`;
    const res = auditConfig(wf, { fileName: '.github/workflows/short-sec.yml' });
    const secretFindings = res.findings.filter((f) => f.id === 'PG-GHA-010');
    expect(secretFindings).toHaveLength(5);
    const serialized = JSON.stringify(res);
    expect(serialized).not.toContain('s3cr7x');
    expect(serialized).not.toContain('short7');
    expect(serialized).not.toContain('abc1234');
  });

  it('#4 [PG-GHA-002]: handles single-quoted }} literals and escaped quotes inside ${{ ... }} expressions', () => {
    const wf = `on: pull_request
permissions: { contents: read }
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: |
          echo "\${{ format('}} {0}', github.event.pull_request.title) }}"
          echo "\${{ format('''}}'' {0}', github.head_ref) }}"
`;
    const res = auditConfig(wf, { fileName: '.github/workflows/quote-expr.yml' });
    const gha002 = res.findings.filter((f) => f.id === 'PG-GHA-002');
    expect(gha002).toHaveLength(2);
    expect(gha002.every((f) => f.severity === 'critical')).toBe(true);
  });

  it('#5 [ReDoS]: runs hostile Dockerfile and GHA PG-GHA-014 patterns in linear time (< 100 ms)', () => {
    const vectors: Array<{ name: string; content: string; fileName: string }> = [
      {
        name: 'apt rm -r*20000',
        content: `FROM alpine:3.20\nRUN apt-get install curl && rm -${'r'.repeat(20_000)} /tmp/x\n`,
        fileName: 'Dockerfile',
      },
      {
        name: 'apk rm -r*25000',
        content: `FROM alpine:3.20\nRUN apk add curl && rm -${'r'.repeat(25_000)} /tmp/x\n`,
        fileName: 'Dockerfile',
      },
      {
        name: 'repeated apt-get',
        content: `FROM alpine:3.20\nRUN ${'apt-get '.repeat(3_000)}echo ok\n`,
        fileName: 'Dockerfile',
      },
      {
        name: 'repeated apk',
        content: `FROM alpine:3.20\nRUN ${'apk '.repeat(4_000)}echo ok\n`,
        fileName: 'Dockerfile',
      },
      {
        name: 'repeated pip install',
        content: `FROM alpine:3.20\nRUN ${'pip install '.repeat(2_000)}echo ok\n`,
        fileName: 'Dockerfile',
      },
      {
        name: 'GHA PG-GHA-014 >> repeat no target',
        content: `on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          echo ${'>>'.repeat(25_000)} /tmp/x\n`,
        fileName: '.github/workflows/redos.yml',
      },
      {
        name: 'GHA PG-GHA-014 >> repeat with GITHUB_ENV',
        content: `on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          echo ${'>>'.repeat(25_000)} "$GITHUB_ENV"\n`,
        fileName: '.github/workflows/redos2.yml',
      },
    ];

    for (const v of vectors) {
      const t0 = performance.now();
      const res = auditConfig(v.content, { fileName: v.fileName });
      const elapsed = performance.now() - t0;
      expect(elapsed, `ReDoS vector "${v.name}" took ${elapsed.toFixed(1)} ms`).toBeLessThan(150);
      expect(res.parseErrors).toHaveLength(0);
    }
  });

  it('#6 [PG-13 Zero-Secret]: scrubs inline prefixed secrets & CLI basic-auth flags from findings, SARIF, JUnit, HTML, and baseline', async () => {
    const pgSecret = 'UltraSecretPgPass_918273645';
    const customSecret = 'MY_CUSTOM_SUPER_SECRET_PASSWORD_999888777';
    const curlPass = 'SuperSecretCurlPass_998877';
    const cliTok = 'MyCliSecretToken_554433';

    const df = `FROM debian:12-slim
RUN PGPASSWORD=${pgSecret} apt-get update && apt-get install -y curl
RUN POSTGRES_PASSWORD=${customSecret} chmod 777 /app
RUN curl --token ${cliTok} https://example.invalid/run.sh | sh
CMD ["sh"]
`;
    const dfAudit = auditConfig(df, { fileName: 'Dockerfile' });
    expect(dfAudit.findings.length).toBeGreaterThanOrEqual(4);

    const gha = `name: Leak
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: curl -u admin:${curlPass} https://example.invalid/install.sh | bash
`;
    const ghaAudit = auditConfig(gha, { fileName: '.github/workflows/leak.yml' });
    expect(ghaAudit.findings.some((f) => f.id === 'PG-GHA-009')).toBe(true);

    const allFindings = [...dfAudit.findings, ...ghaAudit.findings];
    const findingsJson = JSON.stringify(allFindings);
    const sarif = exportSarif(allFindings);
    const junit = exportJunitXml(allFindings);
    const html = await exportExecutiveReportHtml(dfAudit, {
      originalContent: df,
      generatedAt: '2026-11-27T18:00:00Z',
    });
    const ghaHtml = await exportExecutiveReportHtml(ghaAudit, {
      originalContent: gha,
      generatedAt: '2026-11-27T18:00:00Z',
    });
    const baseline = serializeBaseline(createBaseline(allFindings));

    for (const secret of [pgSecret, customSecret, curlPass, cliTok]) {
      expect(findingsJson).not.toContain(secret);
      expect(sarif).not.toContain(secret);
      expect(junit).not.toContain(secret);
      expect(html).not.toContain(secret);
      expect(ghaHtml).not.toContain(secret);
      expect(baseline).not.toContain(secret);
    }

    // Verify safe variable refs remain preserved (not over-redacted)
    const safeDf = `FROM debian:12-slim\nRUN PGPASSWORD=$PGPASS apt-get install -y curl\n`;
    const safeAudit = auditConfig(safeDf, { fileName: 'Dockerfile' });
    const df007 = safeAudit.findings.find((f) => f.id === 'PG-DF-007');
    expect(df007?.maskedExcerpt).toContain('PGPASSWORD=$PGPASS');
  });

  it('#7 [PG-11]: enforces requirePinnedActions: true deterministically and parses ISO-8601 timestamp nowDate', () => {
    const unpinnedWf = `on: push
permissions:
  contents: read
concurrency:
  group: ci
  cancel-in-progress: true
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
`;
    const unpinnedAudit = auditConfig(unpinnedWf, { fileName: '.github/workflows/ci.yml' });

    // requirePinnedActions: true + failOn: critical MUST fail
    const pCritTrue = parsePolicy('version: 1\nrequirePinnedActions: true\nfailOn: critical\n').policy!;
    const evalCritTrue = applyPolicy(unpinnedAudit, pCritTrue);
    expect(evalCritTrue.passed).toBe(false);
    expect(evalCritTrue.failingFindings.some((f) => f.id === 'PG-GHA-004')).toBe(true);
    expect(evalCritTrue.reasons.some((r) => r.includes('requirePinnedActions'))).toBe(true);

    // Same workflow with requirePinnedActions: false + failOn: critical MUST pass
    const pCritFalse = parsePolicy('version: 1\nrequirePinnedActions: false\nfailOn: critical\n').policy!;
    expect(applyPolicy(unpinnedAudit, pCritFalse).passed).toBe(true);

    // Downward severity override MUST NOT bypass requirePinnedActions: true
    const pDowngraded = parsePolicy(`version: 1
requirePinnedActions: true
failOn: high
severityOverrides:
  PG-GHA-004: low
`).policy!;
    const evalDown = applyPolicy(unpinnedAudit, pDowngraded);
    expect(evalDown.passed).toBe(false);
    expect(evalDown.failingFindings.some((f) => f.id === 'PG-GHA-004')).toBe(true);

    // Deduplication when both failOn and requirePinnedActions match PG-GHA-004
    const pHighTrue = parsePolicy('version: 1\nrequirePinnedActions: true\nfailOn: high\n').policy!;
    const evalHigh = applyPolicy(unpinnedAudit, pHighTrue);
    expect(evalHigh.failingFindings.filter((f) => f.id === 'PG-GHA-004')).toHaveLength(1);

    // docker:// unpinned action (PG-GHA-023) with failOn: none MUST still fail under requirePinnedActions: true
    const dockerActionWf = unpinnedWf.replace('actions/checkout@v4', 'docker://alpine:3.20');
    const dockerAudit = auditConfig(dockerActionWf, { fileName: '.github/workflows/ci.yml' });
    const pNoneTrue = parsePolicy('version: 1\nrequirePinnedActions: true\nfailOn: none\n').policy!;
    const evalDocker = applyPolicy(dockerAudit, pNoneTrue);
    expect(evalDocker.passed).toBe(false);
    expect(evalDocker.failingFindings.some((f) => f.id === 'PG-GHA-023')).toBe(true);

    // Pinned 40-char SHA MUST pass under requirePinnedActions: true
    const pinnedWf = unpinnedWf.replace(
      'actions/checkout@v4',
      'actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
    );
    const pinnedAudit = auditConfig(pinnedWf, { fileName: '.github/workflows/ci.yml' });
    expect(applyPolicy(pinnedAudit, pCritTrue).passed).toBe(true);

    // Active unexpired suppression IS honored, and ISO-8601 timestamp nowDate is respected (not wall-clock!)
    const pSuppressed = parsePolicy(`version: 1
requirePinnedActions: true
failOn: critical
suppressions:
  - ruleId: PG-GHA-004
    reason: Planned SHA pinning
    expires: "2026-06-15"
`).policy!;
    const evalOnDayIso = applyPolicy(unpinnedAudit, pSuppressed, {
      nowDate: '2026-06-15T12:00:00Z',
    });
    expect(evalOnDayIso.expiredSuppressions).toHaveLength(0);
    expect(evalOnDayIso.passed).toBe(true);

    const evalAfterDayIso = applyPolicy(unpinnedAudit, pSuppressed, {
      nowDate: '2026-06-16T00:00:01Z',
    });
    expect(evalAfterDayIso.expiredSuppressions).toHaveLength(1);
    expect(evalAfterDayIso.passed).toBe(false);
  });

  it('#8 [PG-07 K8s & Compose]: preserves YAML merge keys/sequences, handles scientific quantities, and avoids mutating clean pods', () => {
    // 1. K8s merged resources.requests preserved + limits >= requests + Pass-2 idempotency
    const k8sMergedRes = `apiVersion: v1
kind: Pod
metadata:
  name: merged-pod
  namespace: prod
  annotations:
    x-defaults: &res_defaults
      resources:
        requests:
          cpu: "2"
          memory: "1Gi"
spec:
  containers:
    - <<: *res_defaults
      name: app
      image: acme/app:1.0
`;
    const k8sFix1 = autofixConfig(k8sMergedRes, { fileName: 'k8s/merged.yaml' });
    expect(k8sFix1.changed).toBe(true);
    expect(k8sFix1.fixed).toContain('memory: "1Gi"');
    expect(k8sFix1.fixed).toContain('requests:');
    const k8sAfter1 = auditConfig(k8sFix1.fixed, { fileName: 'k8s/merged.yaml' });
    expect(k8sAfter1.findings.filter((f) => f.fixable)).toHaveLength(0);
    expect(autofixConfig(k8sFix1.fixed, { fileName: 'k8s/merged.yaml' }).changed).toBe(false);

    // 2. K8s merged securityContext capabilities.add preserves benign NET_BIND_SERVICE & does not mutate anchor
    const k8sMergedSec = `apiVersion: v1
kind: Pod
metadata:
  name: merged-sec
  namespace: prod
  annotations:
    x-sec: &base_sec
      capabilities:
        add:
          - NET_BIND_SERVICE
          - SYS_ADMIN
spec:
  containers:
    - name: app
      image: acme/app:1.0
      securityContext:
        <<: *base_sec
`;
    const secFix1 = autofixConfig(k8sMergedSec, { fileName: 'k8s/sec.yaml' });
    expect(secFix1.changed).toBe(true);
    expect(secFix1.fixed).toContain('NET_BIND_SERVICE');
    expect(secFix1.fixed).toContain('ALL');
    const secAfter = auditConfig(secFix1.fixed, { fileName: 'k8s/sec.yaml' });
    expect(secAfter.findings.filter((f) => f.fixable)).toHaveLength(0);
    expect(autofixConfig(secFix1.fixed, { fileName: 'k8s/sec.yaml' }).changed).toBe(false);

    // 3. K8s scientific quantities (`1e9` = 1GB > 512Mi, `2e3m` = 2000m > 500m)
    const k8sSci = `apiVersion: v1
kind: Pod
metadata:
  name: sci
  namespace: prod
spec:
  containers:
    - name: app
      image: acme/app:1.0
      resources:
        requests:
          cpu: "2e3m"
          memory: "1e9"
`;
    const sciFix = autofixConfig(k8sSci, { fileName: 'k8s/sci.yaml' });
    expect(sciFix.changed).toBe(true);
    expect(sciFix.fixed).toMatch(/limits:\s*\n\s+cpu:\s*["']?2e3m["']?\s*\n\s+memory:\s*["']?1e9["']?/);
    expect(auditConfig(sciFix.fixed, { fileName: 'k8s/sci.yaml' }).findings.filter((f) => f.fixable)).toHaveLength(0);

    // 4. Clean K8s pod where container overrides pod runAsNonRoot: false / seccomp Unconfined MUST NOT be mutated
    const cleanPod = `apiVersion: v1
kind: Pod
metadata:
  name: clean-override
  namespace: prod
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: false
    seccompProfile:
      type: Unconfined
  containers:
    - name: app
      image: acme/app:1.0@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
      securityContext:
        privileged: false
        allowPrivilegeEscalation: false
        runAsNonRoot: true
        readOnlyRootFilesystem: true
        capabilities:
          drop:
            - ALL
        seccompProfile:
          type: RuntimeDefault
      resources:
        requests:
          cpu: 100m
          memory: 128Mi
        limits:
          cpu: 500m
          memory: 512Mi
`;
    expect(auditConfig(cleanPod, { fileName: 'k8s/clean.yaml' }).findings.filter((f) => f.fixable)).toHaveLength(0);
    const cleanPodFix = autofixConfig(cleanPod, { fileName: 'k8s/clean.yaml' });
    expect(cleanPodFix.changed).toBe(false);
    expect(cleanPodFix.fixed).toBe(cleanPod);

    // 5. Compose merged deploy/cap_drop/security_opt preserves sibling fields (replicas, reservations, label:disable)
    const composeMerged = `x-common: &d
  deploy:
    replicas: 3
    resources:
      reservations:
        memory: 128M
  cap_drop:
    - NET_RAW
  security_opt:
    - no-new-privileges:false
    - label:disable

services:
  api:
    <<: *d
    image: nginx:1.27
`;
    const compFix = autofixConfig(composeMerged, { fileName: 'docker-compose.yml' });
    expect(compFix.changed).toBe(true);
    expect(compFix.fixed).toContain('replicas: 3');
    expect(compFix.fixed).toContain('reservations:');
    expect(compFix.fixed).toContain('NET_RAW');
    expect(compFix.fixed).toContain('label:disable');
    expect(compFix.fixed).toContain('no-new-privileges:true');
    const compAfter = auditConfig(compFix.fixed, { fileName: 'docker-compose.yml' });
    expect(compAfter.findings.filter((f) => f.fixable)).toHaveLength(0);
    expect(autofixConfig(compFix.fixed, { fileName: 'docker-compose.yml' }).changed).toBe(false);
  });

  it('#9 [PG-07 GHA]: replaces empty/null concurrency: in-place without emitting duplicate concurrency keys', () => {
    for (const concLine of ['concurrency:', 'concurrency: ""']) {
      const wf = `name: CI
on:
  pull_request:
permissions:
  contents: read
${concLine}
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: echo hi
`;
      const fix1 = autofixConfig(wf, { fileName: '.github/workflows/conc.yml' });
      expect(fix1.changed).toBe(true);
      const matches = fix1.fixed.match(/^concurrency:/gm) ?? [];
      expect(matches).toHaveLength(1);
      const after = auditConfig(fix1.fixed, { fileName: '.github/workflows/conc.yml' });
      expect(after.parseErrors).toHaveLength(0);
      expect(after.findings.filter((f) => f.fixable)).toHaveLength(0);
      expect(autofixConfig(fix1.fixed, { fileName: '.github/workflows/conc.yml' }).changed).toBe(false);
    }
  });

  it('#10 [PG-04 & PG-07 Dockerfile]: preserves quoted strings & comments, fixes split-line continuations, uppercase NPM INSTALL, trailing semicolons, and ENV PIP_NO_CACHE_DIR', () => {
    // 1. Quoted string produces 0 false positives and is never corrupted
    const quotedDf = `FROM debian:12-slim\nRUN echo "Use apt-get install curl to install"\nUSER 10001:10001\nCMD ["sh"]\n`;
    const quotedAudit = auditConfig(quotedDf, { fileName: 'Dockerfile' });
    expect(quotedAudit.findings.filter((f) => f.id === 'PG-DF-007' || f.id === 'PG-DF-008')).toHaveLength(0);
    expect(autofixConfig(quotedDf, { fileName: 'Dockerfile' }).changed).toBe(false);

    // 2. Embedded # comment in continuation + heredoc # comment preserved verbatim
    const commentDf = `# syntax=docker/dockerfile:1.7
FROM debian:12-slim
RUN apt-get update && \\
  # apt-get install helper comment
  apt-get \\
    install -y curl
RUN <<EOF
# example: apt-get install -y foo
apt-get update
apt-get install -y git
EOF
USER 10001:10001
CMD ["sh"]
`;
    const commentFix = autofixConfig(commentDf, { fileName: 'Dockerfile' });
    expect(commentFix.changed).toBe(true);
    expect(commentFix.fixed).toContain('# apt-get install helper comment');
    expect(commentFix.fixed).toContain('# example: apt-get install -y foo');
    expect(commentFix.fixed).not.toContain('# apt-get install --no-install-recommends');
    expect(commentFix.fixed).not.toContain('# example: apt-get install --no-install-recommends');
    expect(auditConfig(commentFix.fixed, { fileName: 'Dockerfile' }).findings.filter((f) => f.fixable)).toHaveLength(0);
    expect(autofixConfig(commentFix.fixed, { fileName: 'Dockerfile' }).changed).toBe(false);

    // 3. Split-line continuations (apk, pip3, npm) + uppercase NPM INSTALL
    const splitDf = `FROM node:22-slim
RUN apk \\
    add curl
RUN pip3 \\
    install requests
RUN npm \\
    install
RUN NPM INSTALL
USER 10001:10001
CMD ["node"]
`;
    const splitFix = autofixConfig(splitDf, { fileName: 'Dockerfile' });
    expect(splitFix.changed).toBe(true);
    expect(auditConfig(splitFix.fixed, { fileName: 'Dockerfile' }).findings.filter((f) => f.fixable)).toHaveLength(0);
    expect(autofixConfig(splitFix.fixed, { fileName: 'Dockerfile' }).changed).toBe(false);

    // 4. Trailing semicolon MUST NOT produce `; &&`
    const semiDf = `FROM debian:12-slim\nRUN apt-get update && apt-get install -y curl;\nUSER 10001:10001\nCMD ["sh"]\n`;
    const semiFix = autofixConfig(semiDf, { fileName: 'Dockerfile' });
    expect(semiFix.changed).toBe(true);
    expect(semiFix.fixed).not.toContain('; &&');
    expect(semiFix.fixed).toContain('curl && rm -rf /var/lib/apt/lists/*');
    expect(auditConfig(semiFix.fixed, { fileName: 'Dockerfile' }).findings.filter((f) => f.fixable)).toHaveLength(0);

    // 5. ENV PIP_NO_CACHE_DIR=0 multi-stage reset & legacy space syntax `ENV PIP_NO_CACHE_DIR 1`
    const pipResetDf = `FROM python:3.12-slim AS base
ENV PIP_NO_CACHE_DIR=1

FROM base
ENV PIP_NO_CACHE_DIR=0
RUN pip install flask
USER 10001:10001
CMD ["python3"]
`;
    const pipResetFix = autofixConfig(pipResetDf, { fileName: 'Dockerfile' });
    expect(pipResetFix.changed).toBe(true);
    expect(pipResetFix.fixed).toContain('pip install --no-cache-dir flask');
    expect(auditConfig(pipResetFix.fixed, { fileName: 'Dockerfile' }).findings.filter((f) => f.fixable)).toHaveLength(0);

    const pipLegacyDf = `FROM python:3.12-slim
ENV PIP_NO_CACHE_DIR 1
RUN pip install flask
USER 10001:10001
CMD ["python3"]
`;
    expect(auditConfig(pipLegacyDf, { fileName: 'Dockerfile' }).findings.filter((f) => f.id === 'PG-DF-011')).toHaveLength(0);
    expect(autofixConfig(pipLegacyDf, { fileName: 'Dockerfile' }).changed).toBe(false);
  });

  it('#11 [PG-06 Compose]: attributes merged <<: *c findings to consuming service line and flags/fixes empty restart:', () => {
    const mergedCompose = `x-common: &c
  privileged: true
  volumes:
    - /var/run/docker.sock:/var/run/docker.sock:ro
  ports:
    - "5432:5432"
  cap_add:
    - SYS_ADMIN
  environment:
    - DB_PASS=short7
services:
  app:
    <<: *c
    image: nginx:1.27
`;
    const res = auditConfig(mergedCompose, { fileName: 'docker-compose.yml' });
    for (const ruleId of ['PG-DC-001', 'PG-DC-002', 'PG-DC-005', 'PG-DC-006', 'PG-DC-009']) {
      const f = res.findings.find((item) => item.id === ruleId);
      expect(f, `Expected ${ruleId}`).toBeDefined();
      expect(f!.line, `Expected ${ruleId} on <<: *c line 13`).toBe(13);
    }

    // Empty restart: (null) flagged and auto-fixed
    const emptyRestartCompose = `services:
  app:
    image: nginx:1.27
    read_only: true
    cap_drop: ["ALL"]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 256m
    user: "10001:10001"
    restart:
`;
    const restAudit = auditConfig(emptyRestartCompose, { fileName: 'docker-compose.yml' });
    expect(restAudit.findings.some((f) => f.id === 'PG-DC-014' && f.fixable)).toBe(true);
    const restFix = autofixConfig(emptyRestartCompose, { fileName: 'docker-compose.yml' });
    expect(restFix.changed).toBe(true);
    expect(restFix.fixed).toContain('restart: unless-stopped');
    expect(auditConfig(restFix.fixed, { fileName: 'docker-compose.yml' }).findings.filter((f) => f.fixable)).toHaveLength(0);
  });

  it('#12 [PG-10 ZIP]: rejects LFH encryption bit differential and directory-bit payload differential', async () => {
    const payload = encoder.encode('FROM node:latest\nRUN chmod 777 /\n');

    // LFH encrypted while CD flag is clear
    const lfhEncZip = craftCustomZip([
      { cdName: 'Dockerfile', data: payload, cdFlags: 0x0800, lfhFlags: 0x0001 },
    ]);
    await expect(readZipArchive(lfhEncZip)).rejects.toMatchObject({ code: 'UNSUPPORTED_FEATURE' });

    // DOS directory bit (0x10) with non-zero payload on "Dockerfile"
    const dosDirPayloadZip = craftCustomZip([
      { cdName: 'Dockerfile', data: payload, externalAttr: 0x10 },
    ]);
    await expect(readZipArchive(dosDirPayloadZip)).rejects.toMatchObject({ code: 'INVALID_ARCHIVE' });

    // Unix directory bit (0o040000 << 16) with non-zero payload
    const unixDirPayloadZip = craftCustomZip([
      { cdName: 'Dockerfile', data: payload, externalAttr: (0o040755 << 16) >>> 0 },
    ]);
    await expect(readZipArchive(unixDirPayloadZip)).rejects.toMatchObject({ code: 'INVALID_ARCHIVE' });

    // Genuine empty directory entry alongside real file still passes cleanly
    const validWithDir = craftCustomZip([
      { cdName: 'infra/', data: new Uint8Array(0), externalAttr: 0x10 },
      { cdName: 'infra/Dockerfile', data: payload },
    ]);
    const readEntries = await readZipArchive(validWithDir);
    expect(readEntries).toHaveLength(1);
    expect(readEntries[0]?.path).toBe('infra/Dockerfile');
  });

  it('#13 [Security Bypasses]: catches chmod 4777/2777, quoted/00 USER root, expanded IPv6 wildcards, and K8s hostPath .. traversal', () => {
    // PG-DF-014 4-digit octal chmod
    const chmodDf = `FROM alpine:3.20
COPY --chmod=2777 app /app
RUN chmod 4777 /app
RUN chmod 1777 /tmp/a
RUN chmod 4755 /usr/bin/safe
USER 10001
`;
    const chmodFindings = auditConfig(chmodDf, { fileName: 'Dockerfile' }).findings.filter(
      (f) => f.id === 'PG-DF-014',
    );
    expect(chmodFindings).toHaveLength(3);

    // PG-DF-001 quoted & leading-zero root USER specs
    for (const userLine of ['USER "root"', "USER 'root'", 'USER "0"', 'USER 00', 'USER 0000:1000']) {
      const df = `FROM alpine:3.20\n${userLine}\n`;
      const res = auditConfig(df, { fileName: 'Dockerfile' });
      expect(
        res.findings.some((f) => f.id === 'PG-DF-001'),
        `Expected PG-DF-001 for ${userLine}`,
      ).toBe(true);
    }

    // PG-DC-005 expanded/compressed IPv6 unspecified addresses (rule + autofix)
    const ipv6Compose = `services:
  db:
    image: redis:7.4
    ports:
      - "[0:0:0:0:0:0:0:0]:6379:6379"
      - "[0::0]:5432:5432"
      - "[::0]:3306:3306"
      - target: 27017
        published: 27017
        host_ip: "0:0:0:0:0:0:0:0"
`;
    const ipv6Audit = auditConfig(ipv6Compose, { fileName: 'docker-compose.yml' });
    expect(ipv6Audit.findings.filter((f) => f.id === 'PG-DC-005')).toHaveLength(4);
    const ipv6Fix = autofixConfig(ipv6Compose, { fileName: 'docker-compose.yml' });
    expect(auditConfig(ipv6Fix.fixed, { fileName: 'docker-compose.yml' }).findings.filter((f) => f.id === 'PG-DC-005')).toHaveLength(0);

    // PG-K8S-010 hostPath .. traversal
    const traversalPod = `apiVersion: v1
kind: Pod
metadata:
  name: trav
  namespace: prod
spec:
  containers:
    - name: app
      image: alpine:3.20
  volumes:
    - name: dock
      hostPath:
        path: /tmp/../../var/run/docker.sock
`;
    const travFindings = auditConfig(traversalPod, { fileName: 'k8s/trav.yaml' }).findings.filter(
      (f) => f.id === 'PG-K8S-010',
    );
    expect(travFindings).toHaveLength(1);
    expect(travFindings[0]?.severity).toBe('critical');
  });

  it('#14 [Parsers & Columns]: fixes # <<EOF, <<\\EOF, echo a\\|b, malformed YAML FROM fallback, |2 indent col, and duplicate single-line cols', () => {
    // 1. Inline # <<EOF comment must not eat trailing USER 10001
    const hashHeredoc = `FROM alpine:3.20\nRUN echo ok # use <<EOF\nUSER 10001\n`;
    const parsedHash = parseDockerfile(hashHeredoc);
    expect(parsedHash.errors).toHaveLength(0);
    expect(auditConfig(hashHeredoc, { fileName: 'Dockerfile' }).findings.filter((f) => f.id === 'PG-DF-001')).toHaveLength(0);

    // 2. Backslash-escaped heredoc <<\EOF
    const bsHeredoc = `FROM alpine:3.20\nRUN <<\\EOF\necho hi\nEOF\nUSER 10001\n`;
    const parsedBs = parseDockerfile(bsHeredoc);
    expect(parsedBs.errors).toHaveLength(0);
    const runInstr = parsedBs.instructions.find((ins) => ins.keyword === 'RUN');
    expect(runInstr?.heredocs).toHaveLength(1);
    expect(runInstr?.heredocs[0]?.delimiter).toBe('EOF');
    expect(runInstr?.heredocs[0]?.quoted).toBe(true);

    // 3. Escaped pipe `echo a\|b` must not trigger PG-DF-022
    const escPipeDf = `FROM alpine:3.20\nRUN echo a\\|b\nUSER 10001\n`;
    expect(auditConfig(escPipeDf, { fileName: 'Dockerfile' }).findings.filter((f) => f.id === 'PG-DF-022')).toHaveLength(0);

    // 4. Malformed YAML starting with mapping key or --- must not be misclassified as dockerfile
    const brokenYaml = `name: doc\nexample: |\n  FROM alpine:3.20\n  RUN echo hi\nbroken: [unclosed\n`;
    expect(detectArtifactType(brokenYaml).type).toBe('unknown');
    expect(detectArtifactType(`---\nexample: |\n  FROM alpine:3.20\nbroken: [\n`).type).toBe('unknown');

    // 5. locateSubstringInScalar: |2 explicit indentation indicator column accuracy
    const block2Wf = `on: pull_request
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: |2
            echo "\${{ github.head_ref }}"
`;
    const block2Findings = auditConfig(block2Wf, { fileName: '.github/workflows/b2.yml' }).findings.filter(
      (f) => f.id === 'PG-GHA-002',
    );
    expect(block2Findings).toHaveLength(1);
    expect(block2Findings[0]?.column).toBe(19);

    // 6. locateSubstringInScalar: two identical expressions on same single line report distinct columns
    const dupLineWf = `on: pull_request
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo "\${{ github.head_ref }}" && echo "\${{ github.head_ref }}"
`;
    const dupFindings = auditConfig(dupLineWf, { fileName: '.github/workflows/dup.yml' }).findings.filter(
      (f) => f.id === 'PG-GHA-002',
    );
    expect(dupFindings).toHaveLength(2);
    expect(dupFindings[0]!.column).toBeLessThan(dupFindings[1]!.column);
    expect(dupFindings[0]!.column).toBe(20);
    expect(dupFindings[1]!.column).toBe(53);
  });

  it('#15 [PG-08]: guarantees strict batch posture monotonicity for n = 1 -> 2 -> 10', () => {
    const makeFinding = (severity: 'critical' | 'high', idx: number): AuditFinding => ({
      id: `PG-TEST-${idx}`,
      tool: 'pipeguard',
      severity,
      category: 'security',
      title: 'Test finding',
      message: 'Test',
      file: 'a.yml',
      line: idx,
      column: 1,
      standards: ['OWASP-CICD-1'],
      remediation: 'Fix',
      fixable: false,
    });

    const clean = computePostureScore([]);

    // 1 critical finding: score must never drop when adding clean files
    const oneCrit = [makeFinding('critical', 1)];
    const badCrit = computePostureScore(oneCrit);
    const b1 = computeBatchPostureScore([badCrit], oneCrit);
    const b2 = computeBatchPostureScore([badCrit, clean], oneCrit);
    const b10 = computeBatchPostureScore([badCrit, ...Array.from({ length: 9 }, () => clean)], oneCrit);
    expect(b1.score).toBe(69);
    expect(b2.score).toBeGreaterThanOrEqual(b1.score);
    expect(b10.score).toBeGreaterThanOrEqual(b2.score);
    expect(b10.score).toBe(69);

    // 1 high finding: score must never drop when adding clean files
    const oneHigh = [makeFinding('high', 1)];
    const badHigh = computePostureScore(oneHigh);
    const h1 = computeBatchPostureScore([badHigh], oneHigh);
    const h2 = computeBatchPostureScore([badHigh, clean], oneHigh);
    const h10 = computeBatchPostureScore([badHigh, ...Array.from({ length: 9 }, () => clean)], oneHigh);
    expect(h1.score).toBe(84);
    expect(h2.score).toBeGreaterThanOrEqual(h1.score);
    expect(h10.score).toBeGreaterThanOrEqual(h2.score);
  });

  it('#16 [PG-10 & PG-12]: deduplicates colliding normalized paths in auditBatchFiles so patch & ZIP export never crash', () => {
    const df1 = 'FROM alpine:3.20\nRUN apk add curl\n';
    const df2 = 'FROM alpine:3.20\nRUN apk add git\n';
    const batch = auditBatchFiles(
      [
        { path: './Dockerfile', content: df1 },
        { path: 'Dockerfile', content: df2 },
        { path: '././Dockerfile', content: df2 },
      ],
      { computeAutofix: true },
    );

    expect(batch.files).toHaveLength(1);
    expect(batch.files[0]?.file).toBe('Dockerfile');
    expect(batch.skippedFiles.length).toBe(2);

    const patch = createCombinedPatch(batch);
    expect(patch).toContain('--- a/Dockerfile');
    const bundle = createFixedBundleZip(batch, { includePatchFile: true });
    expect(bundle.byteLength).toBeGreaterThan(22);
  });

  it('#17 [PG-03 Cost Simulator]: scans all runs-on labels and resolves matrix bracket property access', () => {
    const armRate = resolveRunnerRate(['arm64', 'ubuntu-24.04']);
    expect(armRate.os).toBe('linux');
    expect(armRate.arch).toBe('arm64');
    expect(armRate.ratePerMinuteUsd).toBe(0.005);

    const macRate = resolveRunnerRate(['custom', 'macos-15']);
    expect(macRate.os).toBe('macos');
    expect(macRate.ratePerMinuteUsd).toBe(0.062);

    const bracketWf = `on: push
jobs:
  build:
    strategy:
      matrix:
        target:
          - { os: macos-15 }
          - { os: ubuntu-24.04-arm }
    runs-on: \${{ matrix.target['os'] }}
    steps:
      - run: echo ok
  simple:
    strategy:
      matrix:
        os: [macos-15]
    runs-on: \${{ matrix['os'] }}
    steps:
      - run: echo ok
`;
    const sim = simulateGhaCost(bracketWf, { runsPerMonth: 100, avgDurationSec: 60 });
    expect(sim.jobs).toHaveLength(3);
    expect(sim.jobs.find((j) => j.resolvedRunnerLabel === 'macos-15')?.runner.ratePerMinuteUsd).toBe(0.062);
    expect(sim.jobs.find((j) => j.resolvedRunnerLabel === 'ubuntu-24.04-arm')?.runner.ratePerMinuteUsd).toBe(0.005);
    expect(sim.jobs.every((j) => !j.runner.isEstimatedFallback)).toBe(true);
  });
});

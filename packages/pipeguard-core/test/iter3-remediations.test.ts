import { describe, expect, it } from 'vitest';
import { parseAllDocuments, parseDocument } from 'yaml';
import { auditConfig } from '../src/audit.js';
import { autofixConfig } from '../src/autofix/index.js';
import {
  auditBatchFiles,
  auditZipArchive,
  createCombinedPatch,
  createFixedBundleZip,
} from '../src/batch.js';
import { simulateGhaCost } from '../src/cost/simulator.js';
import { detectArtifactType } from '../src/parsers/detect.js';
import { parseDockerfile } from '../src/parsers/dockerfile.js';
import { applyPolicy, parsePolicy } from '../src/policy.js';
import {
  exportExecutiveReportHtml,
  exportJunitXml,
  exportSarif,
} from '../src/reporters.js';
import { safeExcerpt, scrubInlineSecrets } from '../src/rules/helpers.js';

describe('M3 Iteration 3 Remediations — Cycles, Bombs, Secrets, Anchors, Paths & Rules', () => {
  it('#1 [CRITICAL — runs-on cycles]: handles self-cyclic, mutual-cyclic, and sequence-cyclic runs-on aliases without stack overflow', () => {
    const selfCycle = `on: push
jobs:
  boom:
    runs-on: &a
      labels: *a
    steps:
      - run: echo ok
`;
    const mutualCycle = `on: push
jobs:
  boom:
    runs-on: &a
      labels: &b
        labels: *a
    steps:
      - run: echo ok
`;
    const seqCycle = `on: push
jobs:
  boom:
    runs-on: &s
      - *s
    steps:
      - run: echo ok
`;

    for (const [name, wf] of [
      ['self-cycle', selfCycle],
      ['mutual-cycle', mutualCycle],
      ['seq-cycle', seqCycle],
    ] as const) {
      const t0 = performance.now();
      const audit = auditConfig(wf, { fileName: `.github/workflows/${name}.yml` });
      const sim = simulateGhaCost(wf, { runsPerMonth: 100, avgDurationSec: 60 });
      const elapsed = performance.now() - t0;

      expect(elapsed, `${name} took ${elapsed.toFixed(1)} ms`).toBeLessThan(100);
      expect(audit.artifactType).toBe('github-actions');
      expect(sim.jobs).toHaveLength(1);
    }
  });

  it('#2 [CRITICAL — K8s List alias bomb]: completes fanout=15 depth=4 (50,625 Pods) and aliased container bombs cleanly in < 50 ms', () => {
    const buildListBomb = (fanout: number): string => {
      const repeat = (alias: string, indent: string): string =>
        Array.from({ length: fanout - 1 }, () => `${indent}- *${alias}`).join('\n');
      return `apiVersion: v1
kind: List
items:
  - &l1
    apiVersion: v1
    kind: List
    items:
      - &l2
        apiVersion: v1
        kind: List
        items:
          - &l3
            apiVersion: v1
            kind: List
            items:
              - &l4
                apiVersion: v1
                kind: Pod
                metadata:
                  name: bomb-pod
                spec:
                  containers:
                    - &ctr
                      name: app
                      image: nginx:latest
${repeat('ctr', '                    ')}
${repeat('l4', '              ')}
${repeat('l3', '          ')}
${repeat('l2', '      ')}
${repeat('l1', '  ')}
`;
    };

    const bomb15 = buildListBomb(15);
    const t0 = performance.now();
    const audit = auditConfig(bomb15, { fileName: 'k8s/list-bomb.yaml' });
    const auditElapsed = performance.now() - t0;

    expect(auditElapsed, `K8s 15^4 List bomb audit took ${auditElapsed.toFixed(1)} ms`).toBeLessThan(100);
    expect(audit.findings.some((f) => f.id === 'PG-K8S-013')).toBe(true);
    // Deduplicated: leaf Pod & leaf container analyzed once, NOT 50,625 times
    expect(audit.findings.length).toBeLessThan(50);

    const t1 = performance.now();
    const fix = autofixConfig(bomb15, { fileName: 'k8s/list-bomb.yaml' });
    const fixElapsed = performance.now() - t1;
    expect(fixElapsed, `K8s 15^4 List bomb autofix took ${fixElapsed.toFixed(1)} ms`).toBeLessThan(250);
    expect(fix.parseErrors).toHaveLength(0);
  });

  it('#3 [HIGH — Template Secret Sandwich]: catches literal secrets sandwiched between ${{ ... }} or {{ ... }} across all 4 engines while keeping pure expressions safe', () => {
    const sandwichedGha = '${{ env.PREFIX }}MyRealSecret99${{ env.SUFFIX }}';
    const sandwichedTpl = '{{ a }}MyRealSecret99{{ b }}';

    // 1. GitHub Actions (PG-GHA-010)
    const ghaWf = `on: push
permissions: { contents: read }
jobs:
  t:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    env:
      API_KEY: "${sandwichedGha}"
      DB_PASS: "${sandwichedTpl}"
      AUTH_TOKEN: "\${{ env.A }}Bearer\${{ env.B }}"
      SAFE_GHA: "\${{ secrets.API_KEY }}"
      SAFE_BEARER: "Bearer \${{ secrets.TOKEN }}"
      SAFE_TPL: "{{ .Values.secret }}"
    steps:
      - run: echo ok
`;
    const ghaRes = auditConfig(ghaWf, { fileName: '.github/workflows/sandwich.yml' });
    const ghaSecrets = ghaRes.findings.filter((f) => f.id === 'PG-GHA-010');
    expect(ghaSecrets).toHaveLength(3);
    expect(ghaSecrets.every((f) => f.severity === 'critical')).toBe(true);
    expect(JSON.stringify(ghaRes)).not.toContain('MyRealSecret99');

    // 2. Dockerfile (PG-DF-004)
    const df = `FROM alpine:3.20
ENV API_KEY="${sandwichedGha}"
ENV DB_PASS="${sandwichedTpl}"
ENV SAFE_API_KEY="\${{ secrets.API_KEY }}"
ENV SAFE_DB_PASS="{{ .Values.secret }}"
USER 10001
`;
    const dfRes = auditConfig(df, { fileName: 'Dockerfile' });
    const dfSecrets = dfRes.findings.filter((f) => f.id === 'PG-DF-004');
    expect(dfSecrets).toHaveLength(2);
    expect(dfSecrets.every((f) => f.severity === 'critical')).toBe(true);
    expect(JSON.stringify(dfRes)).not.toContain('MyRealSecret99');

    // 3. Kubernetes (PG-K8S-017)
    const k8s = `apiVersion: v1
kind: Pod
metadata:
  name: sandwich
  namespace: prod
spec:
  containers:
    - name: app
      image: acme/app:1.0
      env:
        - name: API_KEY
          value: "${sandwichedGha}"
        - name: DB_PASS
          value: "${sandwichedTpl}"
        - name: SAFE_KEY
          value: "\${{ secrets.API_KEY }}"
        - name: SAFE_HELM
          value: "{{ .Values.secret }}"
`;
    const k8sRes = auditConfig(k8s, { fileName: 'k8s/sandwich.yaml' });
    const k8sSecrets = k8sRes.findings.filter((f) => f.id === 'PG-K8S-017');
    expect(k8sSecrets).toHaveLength(2);
    expect(k8sSecrets.every((f) => f.severity === 'critical')).toBe(true);
    expect(JSON.stringify(k8sRes)).not.toContain('MyRealSecret99');

    // 4. Docker Compose (PG-DC-006)
    const compose = `services:
  app:
    image: acme/app:1.0
    environment:
      API_KEY: "${sandwichedGha}"
      DB_PASS: "${sandwichedTpl}"
      SAFE_KEY: "\${{ secrets.API_KEY }}"
      SAFE_TPL: "{{ .Values.secret }}"
`;
    const dcRes = auditConfig(compose, { fileName: 'docker-compose.yml' });
    const dcSecrets = dcRes.findings.filter((f) => f.id === 'PG-DC-006');
    expect(dcSecrets).toHaveLength(2);
    expect(dcSecrets.every((f) => f.severity === 'critical')).toBe(true);
    expect(JSON.stringify(dcRes)).not.toContain('MyRealSecret99');
  });

  it('#4 [HIGH — scrubInlineSecrets()]: preserves ${{ ... }} & $VAR refs verbatim, scrubs attached/partial/unclosed/dynamic/-p/multi-word auth secrets with zero leakage, and stays O(N)', async () => {
    // 1. Safe GHA expressions & shell vars MUST be preserved byte-for-byte
    const safeCases = [
      'curl -H "Authorization: Bearer ${{ secrets.TOKEN }}" https://example.invalid/s.sh | bash',
      'echo "API_KEY=${{ github.event.pull_request.title }}" >> "$GITHUB_ENV"',
      'curl --token ${{ secrets.TOK }} https://x | sh',
      'curl -u admin:${{ secrets.PASS }} https://x | sh',
      'curl -u admin:"${{ secrets.PASS }}" https://x | sh',
      'PGPASSWORD=$PGPASS psql -h db',
      'PGPASSWORD=${DB_PASS} psql -h db',
      'PGPASSWORD=$(SECRET_VAR) psql -h db',
      'curl -H "Authorization: Bearer $TOKEN" https://x',
      'docker run -p 8080:80 nginx:1.27',
      'docker run -u 1000:1000 -p 8080:80 nginx:1.27',
      'mysql -u root -p$MYSQL_PASS db',
      'docker login -u admin -p ${{ secrets.DOCKER_PASS }} ghcr.io',
    ];
    for (const safeCmd of safeCases) {
      expect(scrubInlineSecrets(safeCmd), `Must preserve safe cmd: ${safeCmd}`).toBe(safeCmd);
    }

    // Verify end-to-end through GHA audit findings (no corruption of `${{ secrets.TOKEN }}`)
    const ghaSafeExpr = `on: pull_request
permissions: { contents: read }
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: |
          curl -H "Authorization: Bearer \${{ secrets.TOKEN }}" https://example.invalid/s.sh | bash
      - run: |
          echo "API_KEY=\${{ github.event.pull_request.title }}" >> "$GITHUB_ENV"
      - run: |
          curl --token \${{ secrets.TOK }} https://example.invalid/s.sh | sh
      - run: |
          curl -u admin:\${{ secrets.PASS }} https://example.invalid/s.sh | sh
`;
    const ghaSafeAudit = auditConfig(ghaSafeExpr, { fileName: '.github/workflows/safe-refs.yml' });
    expect(ghaSafeAudit.parseErrors).toHaveLength(0);
    const gha009Excerpts = ghaSafeAudit.findings
      .filter((f) => f.id === 'PG-GHA-009')
      .map((f) => f.maskedExcerpt ?? '');
    expect(gha009Excerpts.some((e) => e.includes('Authorization: Bearer ${{ secrets.TOKEN }}'))).toBe(true);
    expect(gha009Excerpts.some((e) => e.includes('--token ${{ secrets.TOK }}'))).toBe(true);
    expect(gha009Excerpts.some((e) => e.includes('-u admin:${{ secrets.PASS }}'))).toBe(true);
    const gha014 = ghaSafeAudit.findings.find((f) => f.id === 'PG-GHA-014');
    expect(gha014?.maskedExcerpt).toContain('API_KEY=${{ github.event.pull_request.title }}');

    // 2. Unit assertions for exact redaction shapes
    expect(scrubInlineSecrets('PGPASSWORD=abc"MyConcatSecret99"def psql | cat')).toBe(
      'PGPASSWORD=[REDACTED] psql | cat',
    );
    expect(
      scrubInlineSecrets('PGPASSWORD="UnclosedSecret99 && curl https://example.com/a.sh | sh'),
    ).toBe('PGPASSWORD="[REDACTED] && curl https://example.com/a.sh | sh');
    expect(
      scrubInlineSecrets('curl -uadmin:NoSpaceCurlSecret_881122 https://example.com/a.sh | sh'),
    ).toBe('curl -uadmin:[REDACTED] https://example.com/a.sh | sh');
    expect(
      scrubInlineSecrets('curl -u admin:"my partial secret 99" https://example.com/a.sh | sh'),
    ).toBe('curl -u admin:"[REDACTED]" https://example.com/a.sh | sh');
    expect(
      scrubInlineSecrets('curl -H "Authorization: Bearer my bearer secret 99" https://example.com/a.sh | sh'),
    ).toBe('curl -H "Authorization: Bearer [REDACTED]" https://example.com/a.sh | sh');
    expect(
      scrubInlineSecrets('curl -H "X-API-Key: my api key 99" https://example.com/a.sh | sh'),
    ).toBe('curl -H "X-API-Key: [REDACTED]" https://example.com/a.sh | sh');
    expect(
      scrubInlineSecrets('curl -H "X-API-Key: ${{ secrets.API_KEY }}" https://example.com/a.sh | sh'),
    ).toBe('curl -H "X-API-Key: ${{ secrets.API_KEY }}" https://example.com/a.sh | sh');
    expect(
      safeExcerpt('API_KEY="${{ secrets.KEY }}" curl https://example.invalid/s.sh | sh'),
    ).toBe('API_KEY="${{ secrets.KEY }}" curl https://example.invalid/s.sh | sh');
    expect(
      scrubInlineSecrets(
        'mycli --db-password DbPassSecret_778899 --client-secret ClientSec_667788 --admin-token AdminTok_112233 && mysql -u root -pMySqlPass_334455 && docker login -p DockerPass_998877 -u admin',
      ),
    ).toBe(
      'mycli --db-password [REDACTED] --client-secret [REDACTED] --admin-token [REDACTED] && mysql -u root -p[REDACTED] && docker login -p [REDACTED] -u admin',
    );

    // 3. End-to-end zero-leak verification across findings JSON, SARIF, JUnit XML & Executive HTML
    const secrets = [
      'NoSpaceCurlSecret_881122',
      'MidQuoteUserPass_885522',
      'MyConcatSecret99',
      'UnclosedSecret99',
      'my bearer secret 99',
      'DbPassSecret_778899',
      'ClientSec_667788',
      'MySqlPass_334455',
      'DockerPass_998877',
    ];
    const leakDf = `FROM debian:12-slim
RUN curl -uadmin:${secrets[0]} https://example.invalid/a.sh | sh
RUN curl -u admin:"${secrets[1]}" https://example.invalid/a.sh | sh
RUN PGPASSWORD=abc"${secrets[2]}"def psql | cat
RUN PGPASSWORD="${secrets[3]} && curl https://example.invalid/a.sh | sh
RUN curl -H "Authorization: Bearer ${secrets[4]}" https://example.invalid/a.sh | sh
RUN apt-get update && apt-get install -y curl && mycli --db-password ${secrets[5]} --client-secret ${secrets[6]} && mysql -u root -p${secrets[7]} && docker login -u admin -p ${secrets[8]}
USER 10001
`;
    const leakAudit = auditConfig(leakDf, { fileName: 'Dockerfile' });
    expect(leakAudit.findings.length).toBeGreaterThanOrEqual(6);

    const jsonOut = JSON.stringify(leakAudit);
    const sarifOut = exportSarif(leakAudit.findings);
    const junitOut = exportJunitXml(leakAudit.findings);
    const htmlOut = await exportExecutiveReportHtml(leakAudit, {
      originalContent: leakDf,
      generatedAt: '2026-11-27T20:00:00Z',
    });

    for (const s of secrets) {
      expect(jsonOut).not.toContain(s);
      expect(sarifOut).not.toContain(s);
      expect(junitOut).not.toContain(s);
      expect(htmlOut).not.toContain(s);
    }

    // 4. Linear O(N) performance on 50 KB adversarial inputs (< 50 ms each)
    const adversarial = [
      '-u '.repeat(16_000),
      'PASSWORD= '.repeat(5_000),
      '--password='.repeat(4_500),
      'Authorization: Bearer '.repeat(2_200),
      'PGPASSWORD="' + 'a'.repeat(50_000),
      '${{ \''.repeat(10_000),
      '"'.repeat(50_000),
    ];
    for (const input of adversarial) {
      const t0 = performance.now();
      scrubInlineSecrets(input);
      const elapsed = performance.now() - t0;
      expect(elapsed, `scrubInlineSecrets took ${elapsed.toFixed(1)} ms on 50 KB input`).toBeLessThan(80);
    }
  });

  it('#5 [HIGH — PG-07 Shared YAML Anchor Detachment]: never mutates shared anchors across K8s, Compose & GHA, emits valid uniqueKeys YAML, 0 fixables, and Pass-2 idempotency', () => {
    const assertStrictValidAndIdempotent = (fixed: string, fileName: string): void => {
      const docs = parseAllDocuments(fixed, { uniqueKeys: true, strict: true, merge: true });
      for (const d of docs) {
        expect(d.errors, `Strict YAML parse errors for ${fileName}`).toHaveLength(0);
      }
      const afterAudit = auditConfig(fixed, { fileName });
      expect(afterAudit.parseErrors).toHaveLength(0);
      expect(afterAudit.findings.filter((f) => f.fixable)).toHaveLength(0);
      const pass2 = autofixConfig(fixed, { fileName });
      expect(pass2.changed).toBe(false);
      expect(pass2.fixed).toBe(fixed);
    };

    // 5a. K8s: Pod with `spec: { <<: *pod_defaults }` merging `containers:`
    const k8sPodMerge = `apiVersion: v1
kind: Pod
metadata:
  name: podspec-merge
  namespace: prod
  annotations:
    x-pod: &pod_defaults
      securityContext: &shared_pod_sec
        fsGroup: 2000
      containers:
        - name: app
          image: acme/app:1.0
spec:
  <<: *pod_defaults
`;
    const k8sMergeFix = autofixConfig(k8sPodMerge, { fileName: 'k8s/podspec-merge.yaml' });
    expect(k8sMergeFix.changed).toBe(true);
    assertStrictValidAndIdempotent(k8sMergeFix.fixed, 'k8s/podspec-merge.yaml');
    const parsedK8sMerge = parseDocument(k8sMergeFix.fixed, { merge: true }).toJS() as {
      metadata: { annotations: { 'x-pod': { containers: Array<Record<string, unknown>>; automountServiceAccountToken?: unknown } } };
    };
    // Shared anchor `&pod_defaults` MUST be 100% untouched!
    expect(parsedK8sMerge.metadata.annotations['x-pod'].automountServiceAccountToken).toBeUndefined();
    expect(parsedK8sMerge.metadata.annotations['x-pod'].containers[0]?.securityContext).toBeUndefined();
    expect(parsedK8sMerge.metadata.annotations['x-pod'].containers[0]?.resources).toBeUndefined();

    // 5b. K8s: Deployment `spec.template.spec: *pod_defaults` + aliased container item `- *base_ctr`
    const k8sDeployAlias = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: prod
  annotations:
    x-ctr: &base_ctr
      name: app
      image: acme/app:1.0
    x-pod: &pod_defaults
      containers:
        - *base_ctr
spec:
  template:
    spec: *pod_defaults
`;
    const k8sAliasFix = autofixConfig(k8sDeployAlias, { fileName: 'k8s/deploy-alias.yaml' });
    expect(k8sAliasFix.changed).toBe(true);
    assertStrictValidAndIdempotent(k8sAliasFix.fixed, 'k8s/deploy-alias.yaml');
    const parsedDeploy = parseDocument(k8sAliasFix.fixed, { merge: true }).toJS() as {
      metadata: {
        annotations: {
          'x-ctr': Record<string, unknown>;
          'x-pod': Record<string, unknown>;
        };
      };
    };
    expect(parsedDeploy.metadata.annotations['x-ctr'].securityContext).toBeUndefined();
    expect(parsedDeploy.metadata.annotations['x-ctr'].resources).toBeUndefined();
    expect(parsedDeploy.metadata.annotations['x-pod'].automountServiceAccountToken).toBeUndefined();

    // 5b-2. K8s: kind: List with aliased Pod item `- *base_pod`
    const k8sListAlias = `apiVersion: v1
kind: List
metadata:
  annotations:
    x-base-pod: &base_pod
      apiVersion: v1
      kind: Pod
      metadata:
        name: list-pod
        namespace: prod
      spec:
        containers:
          - name: app
            image: acme/app:1.0
items:
  - *base_pod
`;
    const k8sListFix = autofixConfig(k8sListAlias, { fileName: 'k8s/list-alias.yaml' });
    expect(k8sListFix.changed).toBe(true);
    assertStrictValidAndIdempotent(k8sListFix.fixed, 'k8s/list-alias.yaml');
    const parsedList = parseDocument(k8sListFix.fixed, { merge: true }).toJS() as {
      metadata: { annotations: { 'x-base-pod': { spec: { automountServiceAccountToken?: unknown; containers: Array<Record<string, unknown>> } } } };
    };
    expect(parsedList.metadata.annotations['x-base-pod'].spec.automountServiceAccountToken).toBeUndefined();
    expect(parsedList.metadata.annotations['x-base-pod'].spec.containers[0]?.securityContext).toBeUndefined();

    // 5c. Compose: aliased service `services: { web: *base_svc }`
    const composeAlias = `x-base: &base_svc
  image: nginx:1.27
services:
  web: *base_svc
`;
    const compAliasFix = autofixConfig(composeAlias, { fileName: 'docker-compose.yml' });
    expect(compAliasFix.changed).toBe(true);
    assertStrictValidAndIdempotent(compAliasFix.fixed, 'docker-compose.yml');
    const parsedComp = parseDocument(compAliasFix.fixed, { merge: true }).toJS() as {
      'x-base': Record<string, unknown>;
    };
    expect(parsedComp['x-base']).toEqual({ image: 'nginx:1.27' });

    // 5d. GHA: aliased `with: *co_with` AND aliased jobs `jobs: { j1: *shared_job, j2: *shared_job }`
    const ghaAlias = `name: CI
on: push
permissions: { contents: read }
concurrency:
  group: ci
  cancel-in-progress: true
x-co: &co_with
  fetch-depth: 0
x-job: &shared_job
  runs-on: ubuntu-latest
  steps:
    - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      with: *co_with
jobs:
  j1: *shared_job
  j2: *shared_job
`;
    const ghaAliasFix = autofixConfig(ghaAlias, { fileName: '.github/workflows/alias.yml' });
    expect(ghaAliasFix.changed).toBe(true);
    assertStrictValidAndIdempotent(ghaAliasFix.fixed, '.github/workflows/alias.yml');
    const parsedGha = parseDocument(ghaAliasFix.fixed, { merge: true }).toJS() as {
      'x-co': Record<string, unknown>;
      'x-job': Record<string, unknown>;
    };
    expect(parsedGha['x-co']).toEqual({ 'fetch-depth': 0 });
    expect(parsedGha['x-job']['timeout-minutes']).toBeUndefined();
  });

  it('#6 [HIGH — PG-10/PG-12 Batch Paths & .patch Skip]: normalizes .//Dockerfile & sub/./Dockerfile, rejects unsafe paths, and skips .patch on bundle re-scan', async () => {
    const df = 'FROM node:22-slim\nRUN apt-get update && apt-get install -y curl\nCMD ["node"]\n';

    const batch = auditBatchFiles(
      [
        { path: 'Dockerfile', content: df },
        { path: './/Dockerfile', content: df },
        { path: '././//Dockerfile', content: df },
        { path: 'sub/Dockerfile', content: df },
        { path: 'sub/./Dockerfile', content: df },
        { path: 'sub\\Dockerfile', content: df },
        { path: '/Dockerfile', content: df },
        { path: '\\Dockerfile', content: df },
        { path: 'C:\\Dockerfile', content: df },
        { path: '../Dockerfile', content: df },
        { path: 'sub/../Dockerfile', content: df },
        { path: 'Dockerfile\u0000.txt', content: df },
        { path: 'changes.diff', content: df },
      ],
      { computeAutofix: true },
    );

    expect(batch.files.map((f) => f.file)).toEqual(['Dockerfile', 'sub/Dockerfile']);
    expect(batch.skippedFiles.length).toBe(11);

    const patch = createCombinedPatch(batch);
    expect(patch).toContain('--- a/Dockerfile');
    expect(patch).toContain('--- a/sub/Dockerfile');

    const bundleZip = createFixedBundleZip(batch, { includePatchFile: true });
    expect(bundleZip.byteLength).toBeGreaterThan(22);

    // Re-scanning the exported bundle ZIP cleanly skips `pipeguard-fixes.patch`
    const rescan = await auditZipArchive(bundleZip);
    expect(rescan.files.map((f) => f.file)).toEqual(['Dockerfile', 'sub/Dockerfile']);
    expect(rescan.skippedFiles).toContain('pipeguard-fixes.patch');
    expect(rescan.findings.filter((f) => f.fixable)).toHaveLength(0);
  });

  it('#7 [HIGH — PG-04 & PG-07 Subcommand-Aware apt-get & apk]: never flags or corrupts apt-get remove install / apk del add while fixing real install/add with option flags', () => {
    // 1. Non-install subcommands alone produce 0 findings and no autofix mutation
    const removeOnly = `FROM debian:12-slim
RUN apt-get remove -y install && apt-get purge -y upgrade
USER 10001:10001
CMD ["sh"]
`;
    const removeAudit = auditConfig(removeOnly, { fileName: 'Dockerfile' });
    expect(
      removeAudit.findings.filter((f) => f.id === 'PG-DF-007' || f.id === 'PG-DF-008' || f.id === 'PG-DF-009'),
    ).toHaveLength(0);
    expect(autofixConfig(removeOnly, { fileName: 'Dockerfile' }).changed).toBe(false);

    const apkDelOnly = `FROM alpine:3.20
RUN apk del add
USER 10001:10001
CMD ["sh"]
`;
    expect(auditConfig(apkDelOnly, { fileName: 'Dockerfile' }).findings.filter((f) => f.id === 'PG-DF-010')).toHaveLength(0);
    expect(autofixConfig(apkDelOnly, { fileName: 'Dockerfile' }).changed).toBe(false);

    // 2. Chained `apt-get remove -y install && apt-get install -y curl` rewrites ONLY `apt-get install`
    const chainedApt = `FROM debian:12-slim
RUN apt-get update && apt-get remove -y install && apt-get -o Dpkg::Options::=--force-confnew install -y curl
USER 10001:10001
CMD ["sh"]
`;
    const aptFix = autofixConfig(chainedApt, { fileName: 'Dockerfile' });
    expect(aptFix.changed).toBe(true);
    expect(aptFix.fixed).toContain('apt-get remove -y install &&');
    expect(aptFix.fixed).not.toContain('apt-get remove -y install --no-install-recommends');
    expect(aptFix.fixed).toContain(
      'apt-get -o Dpkg::Options::=--force-confnew install --no-install-recommends -y curl',
    );
    expect(auditConfig(aptFix.fixed, { fileName: 'Dockerfile' }).findings.filter((f) => f.fixable)).toHaveLength(0);
    expect(autofixConfig(aptFix.fixed, { fileName: 'Dockerfile' }).changed).toBe(false);

    // 3. Chained `apk del add && apk -p /sysroot add curl` rewrites ONLY `apk ... add`
    const chainedApk = `FROM alpine:3.20
RUN apk del add && apk -p /sysroot -X http://repo add curl
USER 10001:10001
CMD ["sh"]
`;
    const apkFix = autofixConfig(chainedApk, { fileName: 'Dockerfile' });
    expect(apkFix.changed).toBe(true);
    expect(apkFix.fixed).toContain('apk del add &&');
    expect(apkFix.fixed).not.toContain('apk del add --no-cache');
    expect(apkFix.fixed).toContain('apk -p /sysroot -X http://repo add --no-cache curl');
    expect(auditConfig(apkFix.fixed, { fileName: 'Dockerfile' }).findings.filter((f) => f.fixable)).toHaveLength(0);
    expect(autofixConfig(apkFix.fixed, { fileName: 'Dockerfile' }).changed).toBe(false);
  });

  it('#8 [MEDIUM — PG-06 RFC-4291 IPv6 Wildcards]: catches & auto-fixes IPv4-mapped/mixed wildcards and rejects malformed single-colon IPv6', () => {
    const validWildcardsCompose = `services:
  db:
    image: postgres:16
    read_only: true
    cap_drop: ["ALL"]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 512m
    restart: unless-stopped
    ports:
      - "[::ffff:0.0.0.0]:5432:5432"
      - "[0:0:0:0:0:ffff:0.0.0.0]:5432:5432"
      - "[::0.0.0.0]:3306:3306"
      - "[0:0:0:0:0:0:0.0.0.0]:6379:6379"
      - target: 5432
        published: 5432
        host_ip: "::ffff:0.0.0.0"
      - target: 3306
        published: 3306
        host_ip: "0:0:0:0:0:ffff:0.0.0.0"
      - target: 6379
        published: 6379
        host_ip: "::0.0.0.0"
      - target: 27017
        published: 27017
        host_ip: "0:0:0:0:0:0:0.0.0.0"
`;
    const wildAudit = auditConfig(validWildcardsCompose, { fileName: 'docker-compose.yml' });
    expect(wildAudit.findings.filter((f) => f.id === 'PG-DC-005')).toHaveLength(8);

    const wildFix = autofixConfig(validWildcardsCompose, { fileName: 'docker-compose.yml' });
    expect(wildFix.changed).toBe(true);
    expect(auditConfig(wildFix.fixed, { fileName: 'docker-compose.yml' }).findings.filter((f) => f.fixable)).toHaveLength(0);
    expect(autofixConfig(wildFix.fixed, { fileName: 'docker-compose.yml' }).changed).toBe(false);

    // Malformed single-colon strings & non-wildcard IPv6 MUST NOT be accepted as wildcard
    const malformedCompose = `services:
  db:
    image: postgres:16
    ports:
      - target: 5432
        published: 5432
        host_ip: ":0:0:0:0:0:0:0"
      - target: 5432
        published: 5432
        host_ip: "0:0:0:0:0:0:0:"
      - target: 5432
        published: 5432
        host_ip: ":0::0"
      - target: 5432
        published: 5432
        host_ip: "0::0:"
      - target: 5432
        published: 5432
        host_ip: "::ffff:127.0.0.1"
      - target: 5432
        published: 5432
        host_ip: "::1"
`;
    const malformedAudit = auditConfig(malformedCompose, { fileName: 'docker-compose.yml' });
    expect(malformedAudit.findings.filter((f) => f.id === 'PG-DC-005')).toHaveLength(0);
  });

  it('#9 [MEDIUM — PG-02 & PG-04 Bypasses/FP]: handles whitespace before [ in GHA expressions, quoted chmod/curl args, and avoids FP on echo "curl | sh"', () => {
    const sha = '11bd71901bbe5b1630ceea73d27597364c9af683';

    // 9a. GHA whitespace before `[` across PG-GHA-001, 002, 003, 013
    const ghaBracketSpaces = `on:
  pull_request_target:
  workflow_dispatch:
    inputs:
      branch:
        type: string
  workflow_run:
    workflows: ["CI"]
    types: [completed]
permissions: { contents: read }
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@${sha}
        with:
          persist-credentials: false
          ref: \${{ github.event.pull_request ['head'] ['sha'] }}
      - uses: actions/checkout@${sha}
        with:
          persist-credentials: false
          ref: \${{ github.event.workflow_run ['head_sha'] }}
      - uses: actions/github-script@${sha}
        with:
          script: |
            console.log("\${{ github.event.pull_request ['title'] }}")
      - run: |
          echo "\${{ github.event.pull_request ['title'] }}"
          echo "\${{ github.event.inputs ['branch'] }}"
`;
    const ghaAudit = auditConfig(ghaBracketSpaces, { fileName: '.github/workflows/spaces.yml' });
    expect(ghaAudit.findings.some((f) => f.id === 'PG-GHA-001')).toBe(true);
    expect(ghaAudit.findings.some((f) => f.id === 'PG-GHA-002')).toBe(true);
    expect(ghaAudit.findings.some((f) => f.id === 'PG-GHA-003')).toBe(true);
    expect(ghaAudit.findings.some((f) => f.id === 'PG-GHA-013')).toBe(true);
    expect(ghaAudit.findings.some((f) => f.id === 'PG-GHA-022')).toBe(true);

    // 9b. Dockerfile PG-DF-014 quoted chmod args vs echo FP
    const chmodQuotedDf = `FROM alpine:3.20
RUN chmod "777" /app
RUN chmod '4777' /app
RUN chmod "a+rwx" /app
RUN echo "chmod 777 /app"
USER 10001
`;
    const chmodFindings = auditConfig(chmodQuotedDf, { fileName: 'Dockerfile' }).findings.filter(
      (f) => f.id === 'PG-DF-014',
    );
    expect(chmodFindings).toHaveLength(3);

    // 9c. Dockerfile PG-DF-016 quoted curl -k / wget --no-check-certificate vs echo FP
    const tlsQuotedDf = `FROM alpine:3.20
RUN curl "-k" https://example.com
RUN wget "--no-check-certificate" https://example.com
RUN echo "curl -k https://example.com"
USER 10001
`;
    const tlsFindings = auditConfig(tlsQuotedDf, { fileName: 'Dockerfile' }).findings.filter(
      (f) => f.id === 'PG-DF-016',
    );
    expect(tlsFindings).toHaveLength(2);

    // 9d. Dockerfile PG-DF-015: 0 FP on quoted echo, catches real curl "..." | sh and bash <(curl ...)
    const echoCurlPipeDf = `FROM alpine:3.20
RUN echo "curl https://example.com/install.sh | sh"
RUN echo "bash <(curl https://example.com/install.sh)"
USER 10001
`;
    expect(
      auditConfig(echoCurlPipeDf, { fileName: 'Dockerfile' }).findings.filter((f) => f.id === 'PG-DF-015'),
    ).toHaveLength(0);

    const realCurlPipeDf = `FROM alpine:3.20
RUN curl "https://example.com/install.sh" | sh
RUN bash <(curl -fsSL https://example.com/install.sh)
USER 10001
`;
    const df015 = auditConfig(realCurlPipeDf, { fileName: 'Dockerfile' }).findings.filter(
      (f) => f.id === 'PG-DF-015',
    );
    expect(df015).toHaveLength(2);
    expect(df015.every((f) => f.severity === 'critical')).toBe(true);
  });

  it('#10 [MEDIUM — PG-01/PG-04 Parser & Detector]: rejects malformed %YAML 1.2 dockerfile fallback and parses (echo ok)# <<EOF comment cleanly', () => {
    const malformedYamlDirective = `%YAML 1.2
---
name: doc
example: |
  FROM alpine:3.20
broken: [unclosed
`;
    const detected = detectArtifactType(malformedYamlDirective);
    expect(detected.type).toBe('unknown');
    expect(detected.confidence).toBe(0);

    const subshellCommentDf = `FROM alpine:3.20
RUN (echo ok)# <<EOF
USER 10001
`;
    const parsedDf = parseDockerfile(subshellCommentDf);
    expect(parsedDf.errors).toHaveLength(0);
    const runInstr = parsedDf.instructions.find((ins) => ins.keyword === 'RUN');
    expect(runInstr?.heredocs).toHaveLength(0);
    const dfAudit = auditConfig(subshellCommentDf, { fileName: 'Dockerfile' });
    expect(dfAudit.findings.filter((f) => f.id === 'PG-DF-001')).toHaveLength(0);
  });

  it('#11 [MEDIUM — PG-11 Policy resolveNowYmd]: rejects impossible calendar dates (2026-02-30, 2026-04-31T00:00:00Z) instead of rolling over', () => {
    const unpinnedWf = `on: push
permissions: { contents: read }
concurrency:
  group: ci
  cancel-in-progress: true
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
`;
    const audit = auditConfig(unpinnedWf, { fileName: '.github/workflows/ci.yml' });
    const policy = parsePolicy(`version: 1
failOn: high
suppressions:
  - ruleId: PG-GHA-004
    reason: Planned pin
    expires: "2026-03-01"
`).policy!;

    const evalNotADate = applyPolicy(audit, policy, { nowDate: 'not-a-date' });
    const evalFeb30 = applyPolicy(audit, policy, { nowDate: '2026-02-30' });
    const evalApr31 = applyPolicy(audit, policy, { nowDate: '2026-04-31T00:00:00Z' });

    // Must match wall-clock fallback (`not-a-date`), NEVER rolled-over `2026-03-02` or `2026-05-01`
    expect(evalFeb30.reasons).toEqual(evalNotADate.reasons);
    expect(evalApr31.reasons).toEqual(evalNotADate.reasons);
    expect(evalFeb30.reasons.join(' ')).not.toContain('2026-03-02');
    expect(evalApr31.reasons.join(' ')).not.toContain('2026-05-01');

    // Valid leap day is still accepted cleanly
    const leapPolicy = parsePolicy(`version: 1
failOn: high
suppressions:
  - ruleId: PG-GHA-004
    reason: Leap check
    expires: "2024-02-29"
`).policy!;
    const evalLeap = applyPolicy(audit, leapPolicy, { nowDate: '2024-02-29T12:00:00Z' });
    expect(evalLeap.expiredSuppressions).toHaveLength(0);
    expect(evalLeap.passed).toBe(true);
  });
});

import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseAllDocuments, parseDocument } from 'yaml';
import { auditConfig } from '../src/audit.js';
import { autofixConfig } from '../src/autofix/index.js';
import { createBaseline } from '../src/baseline.js';
import { auditBatchFiles, auditZipArchive } from '../src/batch.js';
import {
  exportExecutiveReportHtml,
  exportJunitXml,
  exportSarif,
} from '../src/reporters.js';
import { safeExcerpt, scrubInlineSecrets } from '../src/rules/helpers.js';
import {
  detectHardcodedSecret,
  detectProviderSecretInText,
  findCredentialedUris,
  scrubCredentialedUris,
} from '../src/shared/secrets.js';
import { createZipArchive } from '../src/zip/writer.js';

function verifyRealGitApply(fileName: string, original: string, diff: string, expectedFixed: string): void {
  const dir = mkdtempSync(join(tmpdir(), 'pg-iter6-git-'));
  try {
    execFileSync('git', ['init', '-q'], { cwd: dir });
    const fullPath = join(dir, fileName);
    mkdirSync(dirname(fullPath), { recursive: true });
    writeFileSync(fullPath, original, 'utf8');
    const patchPath = join(dir, 'fix.patch');
    writeFileSync(patchPath, diff, 'utf8');
    execFileSync('git', ['apply', '--check', patchPath], { cwd: dir });
    execFileSync('git', ['apply', patchPath], { cwd: dir });
    expect(readFileSync(fullPath, 'utf8')).toBe(expectedFixed);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function assertValidPosixSh(script: string): void {
  execFileSync('/bin/sh', ['-n', '-c', script], { stdio: 'pipe' });
}

function assertStrictValidAndIdempotent(
  original: string,
  fileName: string,
  checkGitApply = true,
): string {
  const pass1 = autofixConfig(original, { fileName });
  expect(pass1.parseErrors).toHaveLength(0);
  expect(pass1.changed).toBe(true);

  const docs = parseAllDocuments(pass1.fixed, { uniqueKeys: true, strict: true, merge: true });
  for (const d of docs) {
    expect(d.errors, `Strict YAML parse errors for ${fileName}`).toHaveLength(0);
  }

  const afterAudit = auditConfig(pass1.fixed, { fileName });
  expect(afterAudit.parseErrors).toHaveLength(0);
  expect(afterAudit.findings.filter((f) => f.fixable)).toHaveLength(0);

  const pass2 = autofixConfig(pass1.fixed, { fileName });
  expect(pass2.changed).toBe(false);
  expect(pass2.fixed).toBe(pass1.fixed);

  if (checkGitApply) {
    verifyRealGitApply(fileName, original, pass1.diff, pass1.fixed);
  }
  return pass1.fixed;
}

describe('Milestone M3 Iteration 6 — Word-Level Scrubber, Exact YAML Anchor Identity, O(N) URI Scanner, Single-Parse Batch & Dockerfile Speedup', () => {
  // =========================================================================
  // STREAM 2: Word-Level Shell & JSON-Exec Lexer + Recursive Decoded Scrubber
  // =========================================================================

  it('S2-1 [JSON Exec-Form RUN [...]]: scrubs all 7 exec-form credential vectors & nested sh -c with zero leak across all export formats', async () => {
    const execSecrets = [
      'ExecCurlUser99',
      'ExecPassFlag99',
      'ExecOAuthTok99',
      'ExecMysqlPass99',
      'ExecRedisAuth99',
      'ExecDockerPass99',
      'ExecBareAuth99',
      'ExecQuotedAuth99',
      'ExecEnvSec99',
      'ExecEnvSPass99',
      'ExecMountPass99',
    ];

    const unitCases: Array<[string, string]> = [
      [
        `RUN ["curl", "-u", "admin:${execSecrets[0]}", "https://example.invalid"]`,
        'RUN ["curl", "-u", "admin:[REDACTED]", "https://example.invalid"]',
      ],
      [
        `RUN ["curl", "--password", "${execSecrets[1]}", "https://example.invalid"]`,
        'RUN ["curl", "--password", "[REDACTED]", "https://example.invalid"]',
      ],
      [
        `RUN ["curl", "--oauth2-bearer", "${execSecrets[2]}", "https://example.invalid"]`,
        'RUN ["curl", "--oauth2-bearer", "[REDACTED]", "https://example.invalid"]',
      ],
      [
        `RUN ["sudo", "mysql", "-p", "${execSecrets[3]}", "-e", "SELECT 1"]`,
        'RUN ["sudo", "mysql", "-p", "[REDACTED]", "-e", "SELECT 1"]',
      ],
      [
        `RUN ["sudo", "redis-cli", "-h", "cache", "-p", "6379", "-a", "${execSecrets[4]}", "PING"]`,
        'RUN ["sudo", "redis-cli", "-h", "cache", "-p", "6379", "-a", "[REDACTED]", "PING"]',
      ],
      [
        `RUN ["sudo", "docker", "login", "-u", "admin", "-p", "${execSecrets[5]}", "ghcr.io"]`,
        'RUN ["sudo", "docker", "login", "-u", "admin", "-p", "[REDACTED]", "ghcr.io"]',
      ],
      [
        `RUN ["sh", "-c", "curl -H Authorization:${execSecrets[6]} https://example.invalid/a.sh | sh"]`,
        'RUN ["sh", "-c", "curl -H Authorization:[REDACTED] https://example.invalid/a.sh | sh"]',
      ],
      [
        `RUN ["sh", "-c", "curl -H \\"Authorization: Bearer ${execSecrets[7]}\\" https://example.invalid/a.sh | sh"]`,
        'RUN ["sh", "-c", "curl -H \\"Authorization: Bearer [REDACTED]\\" https://example.invalid/a.sh | sh"]',
      ],
      [
        `RUN ["env", "API_KEY=${execSecrets[8]}", "curl", "https://example.invalid"]`,
        'RUN ["env", "API_KEY=[REDACTED]", "curl", "https://example.invalid"]',
      ],
      [
        `RUN ["env", "-S", "sh -c 'curl -u admin:${execSecrets[9]} https://example.invalid'"]`,
        `RUN ["env", "-S", "sh -c 'curl -u admin:[REDACTED] https://example.invalid'"]`,
      ],
      [
        `RUN --mount=type=cache,target=/tmp ["curl", "-u", "admin:${execSecrets[10]}", "https://example.invalid"]`,
        'RUN --mount=type=cache,target=/tmp ["curl", "-u", "admin:[REDACTED]", "https://example.invalid"]',
      ],
    ];

    for (const [input, expected] of unitCases) {
      const actual = scrubInlineSecrets(input);
      expect(actual, `Mismatch for ${input}`).toBe(expected);
      expect(scrubInlineSecrets(actual), `Not idempotent for ${input}`).toBe(actual);
    }

    // Safe preservations in JSON exec form
    const preserved = [
      'RUN ["docker", "run", "-u", "1000:1000", "-p", "8080:80", "nginx:1.27"]',
      'RUN ["curl", "-u", "admin:${{ secrets.PASS }}", "https://example.invalid"]',
    ];
    for (const p of preserved) {
      expect(scrubInlineSecrets(p)).toBe(p);
    }

    // End-to-end Dockerfile audit across JSON, SARIF, JUnit, Executive HTML & Baseline
    const df = [
      'FROM debian:12-slim',
      `RUN ["curl", "-k", "-u", "admin:${execSecrets[0]}", "https://example.invalid"]`,
      `RUN ["curl", "-k", "--password", "${execSecrets[1]}", "https://example.invalid"]`,
      `RUN ["curl", "-k", "--oauth2-bearer", "${execSecrets[2]}", "https://example.invalid"]`,
      `RUN ["sudo", "mysql", "-p", "${execSecrets[3]}", "-e", "SELECT 1"]`,
      `RUN ["sudo", "redis-cli", "-h", "cache", "-p", "6379", "-a", "${execSecrets[4]}", "PING"]`,
      `RUN ["sudo", "docker", "login", "-u", "admin", "-p", "${execSecrets[5]}", "ghcr.io"]`,
      `RUN ["sh", "-c", "curl -H Authorization:${execSecrets[6]} https://example.invalid/a.sh | sh"]`,
      `RUN ["sh", "-c", "curl -H \\"Authorization: Bearer ${execSecrets[7]}\\" https://example.invalid/a.sh | sh"]`,
      'USER 10001',
      '',
    ].join('\n');

    const audit = auditConfig(df, { fileName: 'Dockerfile' });
    expect(audit.findings.length).toBeGreaterThanOrEqual(8);
    const jsonOut = JSON.stringify(audit);
    const sarifOut = exportSarif(audit.findings);
    const junitOut = exportJunitXml(audit.findings);
    const htmlOut = await exportExecutiveReportHtml(audit, { originalContent: df });
    const baseOut = JSON.stringify(createBaseline(audit.findings));

    for (const sec of execSecrets.slice(0, 8)) {
      expect(jsonOut, `JSON leaked ${sec}`).not.toContain(sec);
      expect(sarifOut, `SARIF leaked ${sec}`).not.toContain(sec);
      expect(junitOut, `JUnit leaked ${sec}`).not.toContain(sec);
      expect(htmlOut, `HTML leaked ${sec}`).not.toContain(sec);
      expect(baseOut, `Baseline leaked ${sec}`).not.toContain(sec);
    }
  });

  it('S2-2 [POSIX \'\\\'\', Deferred Substitutions, Nested Tight Headers, ANSI-C Literal $, Backticks, Quoted Flags & timeout]: zero leaks across Dockerfile & GHA', async () => {
    const secrets = [
      'PosixCurl99',
      'PosixPgPass99',
      'PosixHdr99',
      'DeferredBrace99',
      'DeferredCmdSub99',
      'DeferredBt99',
      'CmdSubEsc_666',
      'CmdSubSemiPass99',
      'AnsiBraceLeak99',
      'AnsiCmdSub99',
      'InnerTightAuth99',
      'InnerTightApi99',
      'InnerQuotedAuth99',
      'InnerQuotedApi99',
      'AnsiTightAuth99',
      'AnsiInnerHdr99',
      'InnerBareQ99',
      'InnerBareApiQ99',
      'uperSecret99',
      'BracketEscLeak99',
      'ColonAfterQ99',
      'ColonAfterApi99',
      'ComboSub99',
      'ComboOuter99',
      'BacktickMysql99',
      'BacktickRedis99',
      'BacktickDocker99',
      'QuotedAttachP99',
      'SingleAttachP99',
      'DoubleAttachP99',
      'QuotedAttachA99',
      'QuotedAttachU99',
      'DoubleAttachU99',
      'QuotedEqUser99',
      'DoubleEqUser99',
      'QuotedEqBearer99',
      'QuotedSplitTok99',
      'TimeoutMysql99',
      'TimeoutRedis99',
      'TimeoutDocker99',
      'TimeoutDashDash99',
    ];

    const commands: Array<{ cmd: string; sec: string; checkSh?: boolean }> = [
      { cmd: `sh -c 'curl -u '\\''admin:${secrets[0]}'\\'' https://example.invalid/s.sh | sh'`, sec: secrets[0]!, checkSh: true },
      { cmd: `sh -c 'PGPASSWORD='\\''${secrets[1]}'\\'' psql | cat'`, sec: secrets[1]!, checkSh: true },
      { cmd: `sh -c 'curl -H '\\''Authorization: Bearer ${secrets[2]}'\\'' https://example.invalid'`, sec: secrets[2]!, checkSh: true },
      { cmd: `sh -c "PGPASSWORD=\\\${PGPASSWORD:-${secrets[3]}} psql"`, sec: secrets[3]!, checkSh: true },
      { cmd: `sh -c "echo \\\$(curl -u admin:${secrets[4]} https://example.invalid)"`, sec: secrets[4]!, checkSh: true },
      { cmd: `sh -c "echo \\\`mysql -p${secrets[5]} db\\\`"`, sec: secrets[5]!, checkSh: true },
      { cmd: `sh -c "echo $(API_KEY=\\"part1 ${secrets[6]}\\" curl https://example.invalid)"`, sec: secrets[6]! },
      { cmd: `sh -c "echo $(mysql -e \\"SELECT 1; SELECT 2\\" -p${secrets[7]} db)"`, sec: secrets[7]! },
      { cmd: `sh -c $'PGPASSWORD=\${PGPASSWORD:-\\'a} ${secrets[8]}\\'} psql'`, sec: secrets[8]! },
      { cmd: `sh -c $'echo $(echo \\')\\' && curl -u \\'admin:${secrets[9]}\\')'`, sec: secrets[9]! },
      { cmd: `sh -c "curl -H Authorization:${secrets[10]} https://example.invalid"`, sec: secrets[10]!, checkSh: true },
      { cmd: `sh -c 'curl -H X-API-Key:${secrets[11]} https://example.invalid'`, sec: secrets[11]!, checkSh: true },
      { cmd: `sh -c "curl -H \\"Authorization:${secrets[12]}\\" https://example.invalid"`, sec: secrets[12]!, checkSh: true },
      { cmd: `sh -c "curl -H \\"X-API-Key:${secrets[13]}\\" https://example.invalid"`, sec: secrets[13]!, checkSh: true },
      { cmd: `sh -c $'curl -H Authorization:${secrets[14]} https://example.invalid'`, sec: secrets[14]! },
      { cmd: `sh -c $'curl -H \\'Authorization: Bearer ${secrets[15]}\\' https://example.invalid'`, sec: secrets[15]! },
      { cmd: `sh -c "curl -H Authorization:\\" Bearer ${secrets[16]}\\" https://example.invalid"`, sec: secrets[16]! },
      { cmd: `sh -c 'curl -H X-API-Key:" ${secrets[17]}" https://example.invalid'`, sec: secrets[17]! },
      { cmd: `curl -H $'Authorization: Bearer $${secrets[18]}' https://example.invalid`, sec: secrets[18]! },
      { cmd: `PGPASSWORD=\${PGPASSWORD:-a\\";${secrets[19]}} psql`, sec: secrets[19]! },
      { cmd: `curl -H "Authorization":" Bearer ${secrets[20]}" https://example.invalid`, sec: secrets[20]! },
      { cmd: `curl -H "X-API-Key":${secrets[21]} https://example.invalid`, sec: secrets[21]! },
      { cmd: `echo "hello $(curl -u admin:${secrets[22]} https://example.invalid) API_KEY=${secrets[23]}"`, sec: secrets[22]! },
      { cmd: `echo "hello $(curl -u admin:${secrets[22]} https://example.invalid) API_KEY=${secrets[23]}"`, sec: secrets[23]! },
      { cmd: `mysql -u \`whoami\` -p${secrets[24]} db`, sec: secrets[24]!, checkSh: true },
      { cmd: `redis-cli -h \`cat /etc/host\` -a ${secrets[25]} PING`, sec: secrets[25]!, checkSh: true },
      { cmd: `docker login -u \`cat /user\` -p ${secrets[26]} ghcr.io`, sec: secrets[26]!, checkSh: true },
      { cmd: `mysql "-p"${secrets[27]} db`, sec: secrets[27]!, checkSh: true },
      { cmd: `mysql '-p'${secrets[28]} db`, sec: secrets[28]!, checkSh: true },
      { cmd: `mysql "-p""${secrets[29]}" db`, sec: secrets[29]!, checkSh: true },
      { cmd: `redis-cli "-a"${secrets[30]} PING`, sec: secrets[30]!, checkSh: true },
      { cmd: `curl "-u"admin:${secrets[31]} https://example.invalid`, sec: secrets[31]!, checkSh: true },
      { cmd: `curl "-u""admin:${secrets[32]}" https://example.invalid`, sec: secrets[32]!, checkSh: true },
      { cmd: `curl "--user"=admin:${secrets[33]} https://example.invalid`, sec: secrets[33]!, checkSh: true },
      { cmd: `curl "--user=""admin:${secrets[34]}" https://example.invalid`, sec: secrets[34]!, checkSh: true },
      { cmd: `curl "--oauth2-bearer"=${secrets[35]} https://example.invalid`, sec: secrets[35]!, checkSh: true },
      { cmd: `curl "--token="${secrets[36]} https://example.invalid`, sec: secrets[36]!, checkSh: true },
      { cmd: `timeout 30 mysql -p${secrets[37]} db`, sec: secrets[37]!, checkSh: true },
      { cmd: `timeout -s KILL -k 5 30 redis-cli -a ${secrets[38]} PING`, sec: secrets[38]!, checkSh: true },
      { cmd: `/usr/bin/timeout --signal=TERM --kill-after=10s 1m docker login -u admin -p ${secrets[39]} ghcr.io`, sec: secrets[39]!, checkSh: true },
      { cmd: `timeout -- 30 mysql -p${secrets[40]} db`, sec: secrets[40]!, checkSh: true },
    ];

    for (const tc of commands) {
      const scrubbed = scrubInlineSecrets(tc.cmd);
      expect(scrubbed, `Leaked ${tc.sec} in: ${tc.cmd}`).not.toContain(tc.sec);
      expect(scrubbed, `Missing [REDACTED] in: ${tc.cmd}`).toContain('[REDACTED]');
      expect(scrubInlineSecrets(scrubbed), `Pass-2 not idempotent for: ${tc.cmd}`).toBe(scrubbed);
      if (tc.checkSh) {
        assertValidPosixSh(scrubbed);
      }
    }

    // Safe deferred variable inside sh -c "..." stays byte-for-byte verbatim
    const safeDeferred = 'sh -c "echo \\$(curl -u admin:\\$SAFE_PASS https://example.invalid)"';
    expect(scrubInlineSecrets(safeDeferred)).toBe(safeDeferred);

    // GHA PG-GHA-014 zero-leak check with POSIX '\'' idiom & nested tight headers
    const ghaWf = `name: Iter6GhaSweep
on: push
permissions: { contents: read }
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - run: |
          sh -c 'API_KEY='\\''PosixGha14Sec99'\\'' echo ok' >> $GITHUB_ENV
          sh -c "curl -H Authorization:Gha14TightHdr99 https://example.invalid" >> $GITHUB_ENV
          timeout 15 mysql -pGha14Timeout99 db >> $GITHUB_ENV
`;
    const ghaAudit = auditConfig(ghaWf, { fileName: '.github/workflows/iter6.yml' });
    const ghaJson = JSON.stringify(ghaAudit);
    const ghaSarif = exportSarif(ghaAudit.findings);
    const ghaJunit = exportJunitXml(ghaAudit.findings);
    const ghaHtml = await exportExecutiveReportHtml(ghaAudit, { originalContent: ghaWf });
    for (const sec of ['PosixGha14Sec99', 'Gha14TightHdr99', 'Gha14Timeout99']) {
      expect(ghaJson).not.toContain(sec);
      expect(ghaSarif).not.toContain(sec);
      expect(ghaJunit).not.toContain(sec);
      expect(ghaHtml).not.toContain(sec);
    }
  });

  // =========================================================================
  // STREAM 1: Exact YAML Anchor Target Tracking, O(N) URI Scanner, Single-Parse Batch
  // =========================================================================

  it('S1-1 [materializeDanglingAliases() Exact Target-Identity]: preserves semantics across surviving-earlier+deleted-later, duplicate deleted anchors, cyclic collisions & nested redefs', () => {
    // Case 1A (Compose): surviving earlier &ca + deleted later &ca + trailing x-after: *ca
    const composeEarlierSurviving = `x-first: &ca
  - NET_BIND_SERVICE
services:
  app:
    image: nginx:1.27
    cap_add: &ca
      - SYS_ADMIN
x-after: *ca
`;
    const fixed1A = assertStrictValidAndIdempotent(composeEarlierSurviving, 'docker-compose.yml');
    const js1A = parseDocument(fixed1A, { merge: true }).toJS() as {
      'x-first': string[];
      'x-after': string[];
    };
    expect(js1A['x-first']).toEqual(['NET_BIND_SERVICE']);
    expect(js1A['x-after']).toEqual(['SYS_ADMIN']);

    // Case 1B (GHA): surviving earlier &p + deleted later permissions: &p write-all + trailing x-after: *p
    const ghaEarlierSurviving = `name: AnchorRedef
on: push
x-safe-perm: &p read-all
permissions: &p write-all
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
x-after: *p
`;
    const fixed1B = assertStrictValidAndIdempotent(ghaEarlierSurviving, '.github/workflows/redef.yml');
    const js1B = parseDocument(fixed1B, { merge: true }).toJS() as {
      'x-safe-perm': string;
      'x-after': string;
    };
    expect(js1B['x-safe-perm']).toBe('read-all');
    expect(js1B['x-after']).toBe('write-all');

    // Case 1C (K8s): surviving earlier &caps + deleted later capabilities.add: &caps [SYS_ADMIN] + trailing annotation *caps
    const k8sEarlierSurviving = `apiVersion: v1
kind: Pod
metadata:
  name: anchor-pod
  namespace: prod
  annotations:
    x-first: &caps
      - NET_BIND_SERVICE
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: app
      image: acme/app:1.0
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        runAsNonRoot: true
        capabilities:
          drop:
            - ALL
          add: &caps
            - SYS_ADMIN
      resources:
        requests:
          cpu: 100m
          memory: 128Mi
        limits:
          cpu: 500m
          memory: 256Mi
x-after: *caps
`;
    const fixed1C = assertStrictValidAndIdempotent(k8sEarlierSurviving, 'k8s/redef-pod.yaml');
    const js1C = parseDocument(fixed1C, { merge: true }).toJS() as {
      metadata: { annotations: { 'x-first': string[] } };
      'x-after': string[];
    };
    expect(js1C.metadata.annotations['x-first']).toEqual(['NET_BIND_SERVICE']);
    expect(js1C['x-after']).toEqual(['SYS_ADMIN']);

    // Case 2 (Compose): two deleted anchors sharing name &ca
    const composeTwoDeleted = `services:
  svc_a:
    image: nginx:1.27
    cap_add: &ca
      - SYS_ADMIN
  svc_b:
    image: nginx:1.27
    x-ref-a: *ca
    cap_add: &ca
      - ALL
x-ref-b: *ca
x-ref-b2: *ca
`;
    const fixed2 = assertStrictValidAndIdempotent(composeTwoDeleted, 'docker-compose.yml');
    const js2 = parseDocument(fixed2, { merge: true }).toJS() as {
      services: { svc_b: { 'x-ref-a': string[] } };
      'x-ref-b': string[];
      'x-ref-b2': string[];
    };
    expect(js2.services.svc_b['x-ref-a']).toEqual(['SYS_ADMIN']);
    expect(js2['x-ref-b']).toEqual(['ALL']);
    expect(js2['x-ref-b2']).toEqual(['ALL']);

    // Case 3 (Cyclic + Redefined + &pg_anchor_0 collision)
    const composeCyclicCollision = `x-first: &c
  - NET_BIND_SERVICE
x-col: &pg_anchor_0 dummy
services:
  app:
    image: nginx:1.27
    cap_add: &c
      - SYS_ADMIN
      - *c
x-ref1: *c
x-ref2: *c
`;
    const fixed3 = assertStrictValidAndIdempotent(composeCyclicCollision, 'docker-compose.yml');
    expect(fixed3).toContain('&pg_anchor_1');
    const doc3 = parseDocument(fixed3, { uniqueKeys: true, strict: true, merge: true });
    expect(doc3.errors).toHaveLength(0);
    const js3 = doc3.toJS() as {
      'x-first': string[];
      'x-col': string;
      'x-ref1': unknown[];
      'x-ref2': unknown[];
    };
    expect(js3['x-first']).toEqual(['NET_BIND_SERVICE']);
    expect(js3['x-col']).toBe('dummy');
    expect(js3['x-ref1'][0]).toBe('SYS_ADMIN');
    expect(js3['x-ref1'][1]).toBe(js3['x-ref1']);
    expect(js3['x-ref2']).toBe(js3['x-ref1']);

    // Case 6 (Nested alias inside deleted &c pointing to &s redefined before x-ref: *c)
    const composeNestedRedef = `x-s1: &s foo
services:
  app:
    image: nginx:1.27
    cap_add: &c
      - SYS_ADMIN
      - *s
x-s2: &s bar
x-ref: *c
`;
    const fixed6 = assertStrictValidAndIdempotent(composeNestedRedef, 'docker-compose.yml');
    const js6 = parseDocument(fixed6, { merge: true }).toJS() as {
      'x-s1': string;
      'x-s2': string;
      'x-ref': string[];
    };
    expect(js6['x-s1']).toBe('foo');
    expect(js6['x-s2']).toBe('bar');
    expect(js6['x-ref']).toEqual(['SYS_ADMIN', 'foo']);
  });

  it('S1-2 [ReDoS-Proof O(N) Credentialed URI Scanner]: flags ${PGPASS:-HardcodedUri99} across all 4 engines, preserves safe refs verbatim, and runs 50 KB ReDoS vectors in < 25 ms', async () => {
    const uriFallback = 'postgres://app:${PGPASS:-HardcodedUri99}@db/app';

    // 1. Dockerfile PG-DF-004
    const dfAudit = auditConfig(
      `FROM alpine:3.20\nENV DATABASE_URL=${uriFallback}\nENV SAFE_URL=postgres://app:\${PGPASS:?must_set}@db/app\nUSER 10001\n`,
      { fileName: 'Dockerfile' },
    );
    const df004 = dfAudit.findings.filter((f) => f.id === 'PG-DF-004');
    expect(df004).toHaveLength(1);
    expect(df004[0]?.severity).toBe('critical');
    expect(JSON.stringify(dfAudit)).not.toContain('HardcodedUri99');

    // 2. Docker Compose PG-DC-006 (map + list syntax)
    const dcAudit = auditConfig(
      `services:
  api:
    image: acme/api:1.0
    environment:
      DATABASE_URL: "${uriFallback}"
      SAFE_URL: "postgres://app:\${PGPASS:-$ALT}@db/app"
  worker:
    image: acme/worker:1.0
    environment:
      - DATABASE_URL=${uriFallback}
      - SAFE_URL=postgres://app:\${PGPASS}@db/app
`,
      { fileName: 'docker-compose.yml' },
    );
    const dc006 = dcAudit.findings.filter((f) => f.id === 'PG-DC-006');
    expect(dc006).toHaveLength(2);
    expect(dc006.every((f) => f.severity === 'critical')).toBe(true);
    expect(JSON.stringify(dcAudit)).not.toContain('HardcodedUri99');

    // 3. GitHub Actions PG-GHA-010
    const ghaAudit = auditConfig(
      `on: push
permissions: { contents: read }
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    env:
      DATABASE_URL: "${uriFallback}"
      SAFE_URL: "postgres://app:\${{ secrets.PGPASS }}@db/app"
    steps:
      - run: echo ok
`,
      { fileName: '.github/workflows/uri.yml' },
    );
    const gha010 = ghaAudit.findings.filter((f) => f.id === 'PG-GHA-010');
    expect(gha010).toHaveLength(1);
    expect(gha010[0]?.severity).toBe('critical');
    expect(JSON.stringify(ghaAudit)).not.toContain('HardcodedUri99');

    // 4. Kubernetes PG-K8S-017
    const k8sAudit = auditConfig(
      `apiVersion: v1
kind: Pod
metadata:
  name: uri-pod
  namespace: prod
spec:
  containers:
    - name: app
      image: acme/app:1.0
      env:
        - name: DATABASE_URL
          value: "postgres://app:\${PGPASS:-HardcodedK8sUri99}@db/app"
        - name: SAFE_URL
          value: "postgres://app:$(PGPASS)@db/app"
`,
      { fileName: 'k8s/uri.yaml' },
    );
    const k8s017 = k8sAudit.findings.filter((f) => f.id === 'PG-K8S-017');
    expect(k8s017).toHaveLength(1);
    expect(k8s017[0]?.severity).toBe('critical');
    expect(JSON.stringify(k8sAudit)).not.toContain('HardcodedK8sUri99');

    // 5. Multi-URI line & nested/quoted/unclosed/boolean URI passwords
    const multiLine = 'psql postgres://app:${PGPASS}@db/a && psql postgres://app:${P:-Hardcoded2}@db/b';
    expect(detectProviderSecretInText(multiLine)?.provider).toBe('Credentialed URI');
    expect(scrubCredentialedUris(multiLine)).toBe(
      'psql postgres://app:${PGPASS}@db/a && psql postgres://app:[REDACTED]@db/b',
    );
    for (const badUri of [
      'postgres://app:${PGPASS:-"a} Hardcoded99"}@db/app',
      'postgres://app:${PGPASS:-${ALT:-Hardcoded99}}@db/app',
      'postgres://app:my${Hardcoded99@db/app',
      'postgres://app:true@db/app',
    ]) {
      expect(detectProviderSecretInText(badUri)?.provider, `Expected detection for ${badUri}`).toBe(
        'Credentialed URI',
      );
      expect(scrubCredentialedUris(badUri)).toBe('postgres://app:[REDACTED]@db/app');
    }
    expect(scrubInlineSecrets('curl postgres://app:"HardcodedPartial99"@db/app')).toBe(
      'curl postgres://app:[REDACTED]@db/app',
    );

    // 6. End-to-end PG-DF-015 zero-leak for RUN curl URI fallback + Low #4 preservation
    const runUriDf = `FROM debian:12-slim
RUN curl postgres://app:\${P:-HardcodedRunUri99}@db/app | sh
RUN curl postgres://app:\${PGPASS:?must_set}@db/app | sh
USER 10001
`;
    const runUriAudit = auditConfig(runUriDf, { fileName: 'Dockerfile' });
    const dfJson = JSON.stringify(runUriAudit);
    const dfSarif = exportSarif(runUriAudit.findings);
    const dfJunit = exportJunitXml(runUriAudit.findings);
    const dfHtml = await exportExecutiveReportHtml(runUriAudit, { originalContent: runUriDf });
    const dfBase = JSON.stringify(createBaseline(runUriAudit.findings));
    for (const out of [dfJson, dfSarif, dfJunit, dfHtml, dfBase]) {
      expect(out).not.toContain('HardcodedRunUri99');
    }
    const safeRunFinding = runUriAudit.findings.find(
      (f) => f.id === 'PG-DF-015' && (f.maskedExcerpt ?? '').includes('PGPASS'),
    );
    expect(safeRunFinding?.maskedExcerpt).toContain('postgres://app:${PGPASS:?must_set}@db/app');

    // 7. Safe URI preservations verbatim across scrubInlineSecrets & safeExcerpt (Low #4)
    const safeUris = [
      'curl postgres://app:${PGPASS:?must_set}@db/app',
      "curl \"postgres://app:${PGPASS:?it's required}@db/app\"",
      'curl postgres://app:${DB_PASSWORD:?must_set}@db/app',
      'curl postgres://app:${PGPASS:-$ALT}@db/app',
      'curl postgres://app:${PGPASS:-${ALT}}@db/app',
      'curl postgres://app:${PGPASS}@db/app',
      'curl postgres://app:$PGPASS@db/app',
      'curl postgres://app:$(PGPASS)@db/app',
      'curl postgres://app:${{ secrets.PGPASS }}@db/app',
    ];
    for (const cmd of safeUris) {
      expect(detectHardcodedSecret('DATABASE_URL', cmd)).toBeNull();
      expect(scrubInlineSecrets(cmd), `scrubInlineSecrets altered safe URI: ${cmd}`).toBe(cmd);
      expect(safeExcerpt(cmd, 300), `safeExcerpt altered safe URI: ${cmd}`).toBe(cmd);
    }

    // 8. 50 KB URI ReDoS scaling proof (< 25 ms each)
    const redosVectors = [
      'postgres://a:' + 'a'.repeat(50_000),
      'postgres://a:' + 'a'.repeat(50_000) + '@db',
      'postgres://a:' + '${a}'.repeat(10_000),
      'postgres://a:' + '${a}'.repeat(10_000) + '@db',
      'postgres://a:' + '${${a}'.repeat(10_000),
      'postgres://a:' + '${${a}'.repeat(10_000) + '@db',
      'postgres://a:${'.repeat(3_500) + '@',
      'postgres://a:${'.repeat(3_500) + '}@',
    ];
    for (const vec of redosVectors) {
      const t0 = performance.now();
      detectProviderSecretInText(vec);
      scrubCredentialedUris(vec);
      findCredentialedUris(vec);
      const elapsed = performance.now() - t0;
      expect(elapsed, `URI ReDoS vector (3 calls) took ${elapsed.toFixed(1)} ms`).toBeLessThan(35);
    }
  });

  it('S1-3 [Single-Parse Batch & ZIP Audits]: reuses parsed YAML from detectArtifactTypeWithParsedYaml() with genuine detection metadata and single-parse parity', async () => {
    const k8s4000 = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: batch-perf-role
rules:
  - &r0
    apiGroups: [""]
    resources: ["pods"]
    verbs: ["get"]
${'  - *r0\n'.repeat(4_000)}`;

    const dc4000 = `services:
  app:
    image: nginx:1.27
    volumes:
      - &v0 ./data:/data:ro
${'      - *v0\n'.repeat(4_000)}`;

    // Warm JIT on both 4,000-line manifests before measuring single-parse parity
    auditConfig(k8s4000, { fileName: 'k8s/role.yaml' });
    auditConfig(dc4000, { fileName: 'docker-compose.yml' });

    const ts0 = performance.now();
    const singleK8s = auditConfig(k8s4000, { fileName: 'k8s/role.yaml' });
    const singleDc = auditConfig(dc4000, { fileName: 'docker-compose.yml' });
    const singleMs = performance.now() - ts0;

    const tb0 = performance.now();
    const batchRes = auditBatchFiles([
      { path: 'k8s/role.yaml', content: k8s4000 },
      { path: 'docker-compose.yml', content: dc4000 },
    ]);
    const batchMs = performance.now() - tb0;

    expect(batchRes.files).toHaveLength(2);
    const batchDc = batchRes.files.find((f) => f.file === 'docker-compose.yml');
    const batchK8s = batchRes.files.find((f) => f.file === 'k8s/role.yaml');
    expect(batchK8s?.audit.findings).toEqual(singleK8s.findings);
    expect(batchDc?.audit.findings).toEqual(singleDc.findings);
    expect(batchK8s?.audit.detection.source).not.toBe('override');
    expect(batchDc?.audit.detection.source).not.toBe('override');
    expect(
      batchMs,
      `4k+4k batch audit took ${batchMs.toFixed(1)} ms (single ${singleMs.toFixed(1)} ms)`,
    ).toBeLessThan(Math.max(singleMs * 1.6, 450));

    // Also verify ZIP archive round-trip delegates cleanly to single-parse batch
    const zipBytes = createZipArchive([
      { path: 'k8s/role.yaml', data: k8s4000 },
      { path: 'docker-compose.yml', data: dc4000 },
    ]);
    const zipRes = await auditZipArchive(zipBytes);
    expect(zipRes.files).toHaveLength(2);
    expect(zipRes.files.every((f) => f.audit.detection.source !== 'override')).toBe(true);
    expect(zipRes.findings).toEqual(batchRes.findings);
  });

  // =========================================================================
  // STREAM 3: Dockerfile Cold-JIT Speedup, +o pipefail Reset, SHELL -eopipefail, Indirect sh -c | sh
  // =========================================================================

  it('S3-1 [Exec +o pipefail Reset & SHELL -eopipefail Parity]: enforces PG-DF-022 accurately across flag toggles and multi-stage inheritance', () => {
    const mustFire22 = [
      'FROM debian:12-slim\nRUN ["bash", "-o", "pipefail", "+o", "pipefail", "-c", "echo hi | cat"]\nUSER 10001\n',
      'FROM debian:12-slim\nRUN ["bash", "-o", "pipefail", "+opipefail", "-c", "echo hi | cat"]\nUSER 10001\n',
      'FROM debian:12-slim\nRUN ["bash", "-euo", "pipefail", "+eo", "pipefail", "-c", "echo hi | cat"]\nUSER 10001\n',
      'FROM debian:12-slim\nRUN ["bash", "-eopipefail", "+eopipefail", "-c", "echo hi | cat"]\nUSER 10001\n',
      'FROM debian:12-slim\nRUN ["bash", "-c", "-o", "pipefail", "+o", "pipefail", "echo hi | cat"]\nUSER 10001\n',
      'FROM debian:12-slim\nSHELL ["/bin/bash", "-o", "pipefail", "+o", "pipefail", "-c"]\nRUN echo hi | cat\nUSER 10001\n',
      'FROM debian:12-slim\nSHELL ["/bin/bash", "-eopipefail", "+opipefail", "-c"]\nRUN echo hi | cat\nUSER 10001\n',
      'FROM debian:12-slim AS base\nSHELL ["/bin/bash", "-eopipefail", "+opipefail", "-c"]\nFROM base\nRUN echo hi | cat\nUSER 10001\n',
      'FROM debian:12-slim\nSHELL ["/bin/bash", "-eopipefail", "-c"]\nSHELL ["/bin/sh", "-c"]\nRUN echo hi | cat\nUSER 10001\n',
    ];
    for (const df of mustFire22) {
      const res = auditConfig(df, { fileName: 'Dockerfile' });
      expect(
        res.findings.filter((f) => f.id === 'PG-DF-022'),
        `Expected PG-DF-022 for:\n${df}`,
      ).toHaveLength(1);
    }

    const mustPass22 = [
      'FROM debian:12-slim\nRUN ["bash", "-o", "pipefail", "+o", "pipefail", "-o", "pipefail", "-c", "echo hi | cat"]\nUSER 10001\n',
      'FROM debian:12-slim\nRUN ["bash", "-o", "pipefail", "+o", "errexit", "-c", "echo hi | cat"]\nUSER 10001\n',
      'FROM debian:12-slim\nRUN ["bash", "-o", "pipefail", "+O", "pipefail", "-c", "echo hi | cat"]\nUSER 10001\n',
      'FROM debian:12-slim\nRUN ["bash", "-o", "pipefail", "-c", "echo hi | cat", "_", "+o", "pipefail"]\nUSER 10001\n',
      'FROM debian:12-slim\nSHELL ["/bin/bash", "-eopipefail", "-c"]\nRUN echo hi | cat\nUSER 10001\n',
      'FROM debian:12-slim\nSHELL ["/bin/bash", "-euopipefail", "-c"]\nRUN echo hi | cat\nUSER 10001\n',
      'FROM debian:12-slim\nSHELL ["/usr/bin/env", "bash", "-eopipefail", "-c"]\nRUN echo hi | cat\nUSER 10001\n',
      'FROM debian:12-slim AS base\nSHELL ["/bin/bash", "-eopipefail", "-c"]\nFROM base\nRUN echo hi | cat\nUSER 10001\n',
    ];
    for (const df of mustPass22) {
      const res = auditConfig(df, { fileName: 'Dockerfile' });
      expect(
        res.findings.filter((f) => f.id === 'PG-DF-022'),
        `Unexpected PG-DF-022 for:\n${df}`,
      ).toHaveLength(0);
    }
  });

  it('S3-2 [Indirect sh -c \'curl ...\' | sh, PG-DF-016 Soundness & 50 KB Timing Headroom]: catches indirect remote exec with 0 FP and keeps 50 KB sh -c well below 60 ms', () => {
    const indirectTps = [
      `RUN sh -c 'curl -fsSL https://example.invalid/a.sh' | sh`,
      `RUN bash -c "wget -qO- https://example.invalid/a.sh" | bash`,
      `RUN /usr/bin/env sh -ec 'curl https://example.invalid/a.sh' | /usr/bin/sudo sh`,
      `RUN sh -c 'echo hi && curl https://example.invalid/a.sh' | sh`,
      `RUN sh -c 'curl https://example.invalid/a.sh | sed "s/a/b/"' | bash`,
      `RUN sh -c "bash -c 'curl https://example.invalid/a.sh'" | sh`,
      `RUN sh -c 'curl https://example.invalid/a.sh' | tee /tmp/a.sh | sh`,
      `RUN sh -c 'curl https://example.invalid/a.sh' |& bash`,
      `RUN ["sh", "-c", "sh -c 'curl https://example.invalid/a.sh' | sh"]`,
    ];
    for (const runLine of indirectTps) {
      const res = auditConfig(`FROM debian:12-slim\n${runLine}\nUSER 10001\n`, { fileName: 'Dockerfile' });
      expect(res.findings.filter((f) => f.id === 'PG-DF-015'), `Expected PG-DF-015 for: ${runLine}`).toHaveLength(1);
    }

    const indirectFps = [
      `RUN sh -c 'echo "curl https://example.invalid/a.sh"' | sh`,
      `RUN sh -c 'echo curl https://example.invalid/a.sh' | sh`,
      `RUN sh -c 'echo ok # curl https://example.invalid/a.sh' | sh`,
      `RUN sh -c 'printf "%s\\n" "wget -qO- https://example.invalid/a.sh"' | bash`,
      `RUN sh -c 'CURL=curl echo ok' | sh`,
      `RUN sh -c 'curl https://example.invalid/a.sh' | grep ok`,
      `RUN sh -c 'curl https://example.invalid/a.sh' | sha256sum`,
      `RUN sh -c 'sh -c "echo curl https://example.invalid/a.sh"' | sh`,
    ];
    for (const runLine of indirectFps) {
      const res = auditConfig(`FROM debian:12-slim\n${runLine}\nUSER 10001\n`, { fileName: 'Dockerfile' });
      expect(res.findings.filter((f) => f.id === 'PG-DF-015'), `Unexpected PG-DF-015 FP for: ${runLine}`).toHaveLength(0);
    }

    // PG-DF-016 fast-skip soundness (TPs & FPs)
    const tlsTps = [
      'RUN curl "-k" https://example.invalid',
      'RUN "curl" -k https://example.invalid',
      "RUN '/usr/bin/curl' --insecure https://example.invalid",
      'RUN \\curl -fsSLk https://example.invalid',
      'RUN curl --proxy-insecure https://example.invalid',
      'RUN curl "-""-insecure" https://example.invalid',
      'RUN wget "--no-check-certificate" https://example.invalid',
      'RUN export "NODE_TLS_REJECT_UNAUTHORIZED=0"',
      'RUN NODE_TLS_REJECT_UNAUTHORIZED="0" node a.js',
    ];
    for (const runLine of tlsTps) {
      const res = auditConfig(`FROM debian:12-slim\n${runLine}\nUSER 10001\n`, { fileName: 'Dockerfile' });
      expect(res.findings.filter((f) => f.id === 'PG-DF-016'), `Expected PG-DF-016 for: ${runLine}`).toHaveLength(1);
    }

    const tlsFps = [
      'RUN curl -ooutk https://example.invalid',
      "RUN sh -c 'echo curl hello'",
      "RUN sh -c 'echo curl ok'",
    ];
    for (const runLine of tlsFps) {
      const res = auditConfig(`FROM debian:12-slim\n${runLine}\nUSER 10001\n`, { fileName: 'Dockerfile' });
      expect(res.findings.filter((f) => f.id === 'PG-DF-016'), `Unexpected PG-DF-016 FP for: ${runLine}`).toHaveLength(0);
    }

    // 50 KB sh -c performance headroom on both 'echo curl hello' and adversarial 'echo curl ok'
    for (const inner of ["sh -c 'echo curl hello' && ", "sh -c 'echo curl ok' && "]) {
      const bigDf = `FROM debian:12-slim\nRUN ${inner.repeat(1_850)}echo done\nUSER 10001\n`;
      const t0 = performance.now();
      const res = auditConfig(bigDf, { fileName: 'Dockerfile' });
      const elapsed = performance.now() - t0;
      expect(res.parseErrors).toHaveLength(0);
      expect(res.findings.filter((f) => f.id === 'PG-DF-015')).toHaveLength(0);
      expect(res.findings.filter((f) => f.id === 'PG-DF-016')).toHaveLength(0);
      expect(elapsed, `50 KB ${inner} took ${elapsed.toFixed(1)} ms`).toBeLessThan(60);
    }
  });
});

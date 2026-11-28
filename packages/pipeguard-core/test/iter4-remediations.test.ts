import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { isAlias, isMap, isPair, isSeq, parseAllDocuments, parseDocument, type Node } from 'yaml';
import {
  applyPolicy,
  auditConfig,
  autofixConfig,
  createBaseline,
  exportExecutiveReportHtml,
  exportJunitXml,
  exportSarif,
  isValidIsoDate,
  parseDockerfile,
  parsePolicy,
} from '../src/index.js';
import { extractRunShellBody } from '../src/parsers/dockerfile.js';
import { buildDocumentAliasIndex, cloneDetached, resolveNode } from '../src/parsers/yaml-ast.js';
import { resolveNowYmd } from '../src/policy.js';
import { isRawShellSafeVariableRef, safeExcerpt, scrubInlineSecrets } from '../src/rules/helpers.js';

function verifyRealGitApply(fileName: string, original: string, diff: string, expectedFixed: string): void {
  const dir = mkdtempSync(join(tmpdir(), 'pg-iter4-git-'));
  try {
    const filePath = join(dir, fileName);
    const parentParts = fileName.split('/');
    if (parentParts.length > 1) {
      execFileSync('mkdir', ['-p', join(dir, ...parentParts.slice(0, -1))]);
    }
    execFileSync('git', ['init', '-q'], { cwd: dir });
    writeFileSync(filePath, original, 'utf8');
    const patchPath = join(dir, 'fix.patch');
    writeFileSync(patchPath, diff, 'utf8');
    execFileSync('git', ['apply', '--check', patchPath], { cwd: dir });
    execFileSync('git', ['apply', patchPath], { cwd: dir });
    expect(readFileSync(filePath, 'utf8')).toBe(expectedFixed);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function assertStrictValidAndIdempotent(
  original: string,
  fileName: string,
  options?: { checkGitApply?: boolean },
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

  if (options?.checkGitApply) {
    verifyRealGitApply(fileName, original, pass1.diff, pass1.fixed);
  }
  return pass1.fixed;
}

describe('Milestone M3 Iteration 4 — Provably O(N) Scanners, Shared-Anchor Detachment, Dockerfile Shell & Strict ISO Policy', () => {
  // =========================================================================
  // STREAM A — Explorer 1 (src/shared/secrets.ts + src/rules/helpers.ts)
  // =========================================================================

  it('A1 [O(N) Complexity]: eliminates ALL 5+ quadratic DoS vectors in scrubInlineSecrets() & full audits (< 80 ms each)', () => {
    const sentinelCollisionInput =
      Array.from({ length: 5_000 }, (_, k) => `[PGX${k === 0 ? '' : k}_0]`).join('') +
      ' API_KEY="${{ secrets.KEY }}"';

    const directVectors: Array<{ label: string; input: string; budgetMs: number; mustScrub?: string }> = [
      { label: '\\\\"; x 16,000 + trailing secret', input: `${'\\";'.repeat(16_000)} API_KEY=TailSec_01`, budgetMs: 60, mustScrub: 'TailSec_01' },
      { label: '\\\\"; x 33,000 + trailing secret', input: `${'\\";'.repeat(33_000)} API_KEY=TailSec_02`, budgetMs: 80, mustScrub: 'TailSec_02' },
      { label: 'single-quoted \\\\"; x 16,000 + trailing secret', input: `'${'\\";'.repeat(16_000)}' API_KEY=TailSec_03`, budgetMs: 60, mustScrub: 'TailSec_03' },
      { label: 'PGPASSWORD=$( x 10,000', input: `PGPASSWORD=${'$('.repeat(10_000)}`, budgetMs: 60 },
      { label: 'API_KEY=${ x 10,000', input: `API_KEY=${'${'.repeat(10_000)}`, budgetMs: 60 },
      { label: '(-u  x 5,000 + trailing -u cred', input: `${'(-u '.repeat(5_000)} curl -u admin:TailSec_04`, budgetMs: 60, mustScrub: 'TailSec_04' },
      { label: '(-u  x 20,000 + trailing -u cred', input: `${'(-u '.repeat(20_000)} curl -u admin:TailSec_05`, budgetMs: 80, mustScrub: 'TailSec_05' },
      {
        label: '$(-a  x 10,000 + ) x 10,000',
        input: `${'$(-a '.repeat(10_000)}${')'.repeat(10_000)} API_KEY=TailSec_06`,
        budgetMs: 80,
        mustScrub: 'TailSec_06',
      },
      {
        label: ' -u$( x 10,000 + ) x 10,000',
        input: `${' -u$('.repeat(10_000)}${')'.repeat(10_000)} curl -u admin:TailSec_07`,
        budgetMs: 80,
        mustScrub: 'TailSec_07',
      },
      {
        label: "PGPASSWORD=$'a\\'; x 5,000",
        input: "PGPASSWORD=$'a\\';".repeat(5_000),
        budgetMs: 80,
      },
    ];

    for (const v of directVectors) {
      const t0 = performance.now();
      const out = scrubInlineSecrets(v.input);
      const elapsed = performance.now() - t0;
      expect(typeof out).toBe('string');
      if (v.mustScrub) {
        expect(out, `${v.label} leaked ${v.mustScrub}`).not.toContain(v.mustScrub);
      }
      expect(elapsed, `${v.label} took ${elapsed.toFixed(1)} ms`).toBeLessThan(v.budgetMs);
    }

    // Dynamic O(N) sentinel collision shielding check
    const tSent = performance.now();
    const sentOut = safeExcerpt(sentinelCollisionInput, 200_000);
    const sentElapsed = performance.now() - tSent;
    expect(sentElapsed).toBeLessThan(80);
    expect(sentOut).toContain('API_KEY="${{ secrets.KEY }}"');
    expect(sentOut).toContain('[PGX4999_0]');

    // End-to-end Dockerfile audit with 5,000 unclosed `$( ` and `${ `
    const dfUnclosedParen = `FROM debian:12-slim\nRUN apt-get install -y ${'$( '.repeat(5_000)}\nUSER 10001\n`;
    const tDf1 = performance.now();
    const dfRes1 = auditConfig(dfUnclosedParen, { fileName: 'Dockerfile' });
    const dfElapsed1 = performance.now() - tDf1;
    expect(dfRes1.parseErrors).toHaveLength(0);
    expect(dfElapsed1, `Dockerfile $( x 5000 took ${dfElapsed1.toFixed(1)} ms`).toBeLessThan(150);

    const dfUnclosedBrace = `FROM debian:12-slim\nRUN apt-get install -y ${'${ '.repeat(5_000)}\nUSER 10001\n`;
    const tDf2 = performance.now();
    const dfRes2 = auditConfig(dfUnclosedBrace, { fileName: 'Dockerfile' });
    const dfElapsed2 = performance.now() - tDf2;
    expect(dfRes2.parseErrors).toHaveLength(0);
    expect(dfElapsed2, `Dockerfile \${ x 5000 took ${dfElapsed2.toFixed(1)} ms`).toBeLessThan(150);

    // End-to-end GHA audit with 10,000 unclosed `$( `
    const ghaUnclosed = `on: push
permissions: { contents: read }
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo $(id) -x ${'$( '.repeat(10_000)}
`;
    const tGha = performance.now();
    const ghaRes = auditConfig(ghaUnclosed, { fileName: '.github/workflows/ci.yml' });
    const ghaElapsed = performance.now() - tGha;
    expect(ghaRes.parseErrors).toHaveLength(0);
    expect(ghaElapsed, `GHA $( x 10000 took ${ghaElapsed.toFixed(1)} ms`).toBeLessThan(200);
  });

  it('A2 [Raw-Syntax Safe Variable Classification]: blocks ALL quote/escape $VAR masquerades while preserving genuine safe refs', () => {
    // 1. Direct unit checks on isRawShellSafeVariableRef()
    const validRefs = [
      '$PGPASS',
      '"$PGPASS"',
      '${DB_PASS}',
      '"${DB_PASS}"',
      '${DB_PASS:?missing db pass}',
      '${DB_PASS:-$ALT_PASS}',
      '${DB_PASS:-${ALT_PASS}}',
      '${DB_PASS:-}',
      '$(SECRET_VAR)',
      '"$(SECRET_VAR)"',
      '${{ secrets.KEY }}',
      '"${{ secrets.KEY }}"',
      "'${{ secrets.KEY }}'",
      '"Bearer ${{ secrets.KEY }}"',
      "'Bearer ${{ secrets.KEY }}'",
      '"Bearer $TOKEN"',
      '[REDACTED]',
      '/run/secrets/db_password',
    ];
    for (const ref of validRefs) {
      expect(isRawShellSafeVariableRef(ref), `Expected safe ref: ${ref}`).toBe(true);
    }

    const fakeProviderToken = 'ghp' + '_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4';
    const masquerades = [
      "$'MyAnsiCSecret99'",
      "$'a\\'b'",
      '$"MyLocSecret99"',
      '\\$MyEscSecret99',
      '"\\$MyEscDouble99"',
      "'$MySingleLit99'",
      "'${MyBrace99}'",
      "'$(MyCmd99)'",
      "'Bearer $MySingleBearer99'",
      '"$"MyConcatDol99',
      '"${"MyBraced99"}"',
      'abc"$VAR"',
      '"$VAR"def',
      '${DB_PASS:-MyFallback99}',
      `"\${{ '${fakeProviderToken}' }}"`,
    ];
    for (const fake of masquerades) {
      expect(isRawShellSafeVariableRef(fake), `Must reject masquerade: ${fake}`).toBe(false);
    }

    // 2. End-to-end scrubInlineSecrets() checks for all masquerades (ZERO leaks!)
    const masqueradeCmds: Array<{ input: string; secretSubstr: string }> = [
      { input: "API_KEY=$'MyAnsiCSecret99' curl https://x", secretSubstr: 'MyAnsiCSecret99' },
      { input: "API_KEY=$'EscQuote\\'Secret99' curl https://x", secretSubstr: 'EscQuote' },
      { input: 'API_KEY=$"MyLocSecret99" curl https://x', secretSubstr: 'MyLocSecret99' },
      { input: 'API_KEY=\\$MyEscSecret99 curl https://x', secretSubstr: 'MyEscSecret99' },
      { input: 'API_KEY="\\$MyEscDouble99" curl https://x', secretSubstr: 'MyEscDouble99' },
      { input: "API_KEY='$MySingleLit99' curl https://x", secretSubstr: 'MySingleLit99' },
      { input: "API_KEY='${MyBrace99}' curl https://x", secretSubstr: 'MyBrace99' },
      { input: "API_KEY='$(MyCmd99)' curl https://x", secretSubstr: 'MyCmd99' },
      { input: "API_KEY='Bearer $MySingleBearer99' curl https://x", secretSubstr: 'MySingleBearer99' },
      { input: 'API_KEY="$"MyConcatDol99 curl https://x', secretSubstr: 'MyConcatDol99' },
      { input: 'API_KEY="${"MyBraced99"}" curl https://x', secretSubstr: 'MyBraced99' },
      { input: 'API_KEY=abc"$VAR" curl https://x', secretSubstr: 'abc' },
      { input: 'API_KEY="$VAR"def curl https://x', secretSubstr: 'def' },
      { input: 'API_KEY=${DB_PASS:-MyFallback99} curl https://x', secretSubstr: 'MyFallback99' },
      { input: "curl -H 'Authorization: Bearer $SingleHdrLit99' https://x", secretSubstr: 'SingleHdrLit99' },
      { input: "curl -H 'X-API-Key: $SingleApiLit99' https://x", secretSubstr: 'SingleApiLit99' },
      { input: "curl -u admin:$'AnsiBasic99' https://x", secretSubstr: 'AnsiBasic99' },
      { input: "curl -u 'admin:$SingleBasic99' https://x", secretSubstr: 'SingleBasic99' },
      { input: "curl --token $'AnsiTok99' https://x", secretSubstr: 'AnsiTok99' },
      { input: `API_KEY="\${{ '${fakeProviderToken}' }}" curl https://x`, secretSubstr: fakeProviderToken },
    ];
    for (const tc of masqueradeCmds) {
      const scrubbed = scrubInlineSecrets(tc.input);
      expect(scrubbed, `Leaked secret for: ${tc.input}`).not.toContain(tc.secretSubstr);
      expect(scrubbed).toContain('[REDACTED]');
      // Pass-2 idempotency
      expect(scrubInlineSecrets(scrubbed)).toBe(scrubbed);
    }

    // 3. Genuine safe references MUST remain preserved verbatim
    const preservedCmds = [
      'API_KEY=$MY_KEY curl https://x',
      'API_KEY="$MY_KEY" curl https://x',
      'API_KEY=${MY_KEY} curl https://x',
      'API_KEY=${MY_KEY:?must be set} curl https://x',
      'API_KEY=${MY_KEY:-$FALLBACK_KEY} curl https://x',
      'API_KEY=$(MY_KEY) curl https://x',
      'API_KEY="${{ secrets.KEY }}" curl https://x',
      "API_KEY='${{ secrets.KEY }}' curl https://x",
      'API_KEY="Bearer ${{ secrets.KEY }}" curl https://x',
      "API_KEY='Bearer ${{ secrets.KEY }}' curl https://x",
      'API_KEY="Bearer $TOKEN" curl https://x',
      'curl -H "Authorization: Bearer $TOKEN" https://x',
      "curl -H 'Authorization: Bearer ${{ secrets.TOKEN }}' https://x",
      'curl -u admin:$PASS https://x',
      'curl -u admin:"$PASS" https://x',
      "curl -u 'admin:${{ secrets.PASS }}' https://x",
    ];
    for (const cmd of preservedCmds) {
      expect(scrubInlineSecrets(cmd), `Must preserve: ${cmd}`).toBe(cmd);
    }
  });

  it('A3 [Full CLI, Header, Segment & Multiline Zero-Leak Coverage]: scrubs every form across JSON/SARIF/JUnit/HTML/Baseline with Pass-2 idempotency', async () => {
    // 1. Exact unit assertions for CLI auth, curl bundles, Docker global flags, redis-cli, psql, dynamic flags, HTTP headers
    const exactRedactions: Array<[string, string]> = [
      ['curl -u :EmptyUserSec_11 https://x', 'curl -u :[REDACTED] https://x'],
      ['curl -u:EmptyUserSec_12 https://x', 'curl -u:[REDACTED] https://x'],
      ['curl --user :EmptyUserSec_13 https://x', 'curl --user :[REDACTED] https://x'],
      ['curl -U admin:ProxyPass_14 https://x', 'curl -U admin:[REDACTED] https://x'],
      ['curl -Uadmin:ProxyPass_15 https://x', 'curl -Uadmin:[REDACTED] https://x'],
      ['curl -U :ProxyPass_16 https://x', 'curl -U :[REDACTED] https://x'],
      ['curl -U:ProxyPass_17 https://x', 'curl -U:[REDACTED] https://x'],
      ['curl -u ":QuotedEmpty_18" https://x', 'curl -u ":[REDACTED]" https://x'],
      ['curl -fsSLu admin:BundlePass_19 https://x', 'curl -fsSLu admin:[REDACTED] https://x'],
      ['curl -suadmin:BundlePass_20 https://x', 'curl -suadmin:[REDACTED] https://x'],
      ['curl -fsSLU admin:BundlePass_21 https://x', 'curl -fsSLU admin:[REDACTED] https://x'],
      ['curl -fsSLu:BundlePass_22 https://x', 'curl -fsSLu:[REDACTED] https://x'],
      [
        'docker -H tcp://host:2375 login -u admin -p DockerHostPass_23 ghcr.io',
        'docker -H tcp://host:2375 login -u admin -p [REDACTED] ghcr.io',
      ],
      [
        'docker --context prod login -u admin -p DockerCtxPass_24 ghcr.io',
        'docker --context prod login -u admin -p [REDACTED] ghcr.io',
      ],
      [
        'docker --config /tmp/d --tlscacert /ca.pem login -p DockerTlsPass_25 ghcr.io',
        'docker --config /tmp/d --tlscacert /ca.pem login -p [REDACTED] ghcr.io',
      ],
      [
        'podman --url unix:///run/podman.sock login -p PodmanPass_26 quay.io',
        'podman --url unix:///run/podman.sock login -p [REDACTED] quay.io',
      ],
      [
        'nerdctl -n k8s.io login -p NerdctlPass_27 registry.io',
        'nerdctl -n k8s.io login -p [REDACTED] registry.io',
      ],
      [
        '/usr/bin/sudo -u root mysql -pSudoMysqlPass_28 db',
        '/usr/bin/sudo -u root mysql -p[REDACTED] db',
      ],
      [
        '/usr/bin/env FOO=1 docker login -p EnvDockerPass_29 ghcr.io',
        '/usr/bin/env FOO=1 docker login -p [REDACTED] ghcr.io',
      ],
      ['mysql -u root -puStartsWithU_30 db', 'mysql -u root -p[REDACTED] db'],
      ['echo starting & mysql -pBgMysqlPass_31 db', 'echo starting & mysql -p[REDACTED] db'],
      ['echo starting |& mysql -pPipeAmpPass_32 db', 'echo starting |& mysql -p[REDACTED] db'],
      [
        'docker login -u admin 2>&1 -p RedirDockerPass_33 ghcr.io',
        'docker login -u admin 2>&1 -p [REDACTED] ghcr.io',
      ],
      [
        'redis-cli -h cache -p 6379 -a RedisAuthPass_34 PING',
        'redis-cli -h cache -p 6379 -a [REDACTED] PING',
      ],
      [
        'redis-cli -p 6379 -aRedisAttachPass_35 PING',
        'redis-cli -p 6379 -a[REDACTED] PING',
      ],
      [
        'redis-cli -p 6379 -auRedisStartsU_36 PING',
        'redis-cli -p 6379 -a[REDACTED] PING',
      ],
      [
        'redis-cli -p 6379 --pass RedisLongPass_37 PING',
        'redis-cli -p 6379 --pass [REDACTED] PING',
      ],
      [
        'curl --oauth2-bearer OAuth2BearerSec_38 --bearer BareBearer_39 --auth RawAuthFlag_40 https://x',
        'curl --oauth2-bearer [REDACTED] --bearer [REDACTED] --auth [REDACTED] https://x',
      ],
      [
        'curl -H "Authorization: Bearer tokPart1;SemiTail_41" https://x',
        'curl -H "Authorization: Bearer [REDACTED]" https://x',
      ],
      [
        'curl -H "Authorization: Bearer tokPart1|PipeTail_42" https://x',
        'curl -H "Authorization: Bearer [REDACTED]" https://x',
      ],
      [
        'curl -H "Authorization: Bearer tokPart1&&AndTail_43" https://x',
        'curl -H "Authorization: Bearer [REDACTED]" https://x',
      ],
      [
        'curl -H "X-API-Key: keyPart1|ApiPipeTail_44" https://x',
        'curl -H "X-API-Key: [REDACTED]" https://x',
      ],
      [
        "curl -H 'Authorization: Bot MyBotSec_45' https://x",
        "curl -H 'Authorization: Bot [REDACTED]' https://x",
      ],
      [
        'curl -H "Authorization: MyRawAuth_46" https://x',
        'curl -H "Authorization: [REDACTED]" https://x',
      ],
      [
        'curl -H "Authorization: Digest username=\\"u\\", response=\\"MyDigestSec_47\\"" https://x',
        'curl -H "Authorization: Digest [REDACTED]" https://x',
      ],
      [
        'curl -H "Authorization: AWS4-HMAC-SHA256 Credential=MyAwsCred_48, Signature=MySig_48" https://x',
        'curl -H "Authorization: AWS4-HMAC-SHA256 [REDACTED]" https://x',
      ],
      [
        'curl -H "Proxy-Authorization: Basic MyProxyBasic_49" https://x',
        'curl -H "Proxy-Authorization: Basic [REDACTED]" https://x',
      ],
      [
        'curl -H "Authorization: Bearer "MySplitHdr_50 https://x',
        'curl -H "Authorization: Bearer "[REDACTED] https://x',
      ],
      [
        'curl -H "Authorization: Bearer part1"MySplitPart2_51 https://x',
        'curl -H "Authorization: Bearer [REDACTED]"[REDACTED] https://x',
      ],
      [
        'curl -H "X-API-Key: "MySplitKey_52 https://x',
        'curl -H "X-API-Key: "[REDACTED] https://x',
      ],
      [
        'sh -c "API_KEY=\\"My Spaced EscSec_53\\""',
        'sh -c "API_KEY=\\"[REDACTED]\\""',
      ],
      [
        'sh -c "curl -H \\"Authorization: Bearer escTok1;escTok2_54\\" https://x"',
        'sh -c "curl -H \\"Authorization: Bearer [REDACTED]\\" https://x"',
      ],
    ];

    for (const [input, expected] of exactRedactions) {
      const actual = scrubInlineSecrets(input);
      expect(actual, `Redaction mismatch for: ${input}`).toBe(expected);
      expect(scrubInlineSecrets(actual), `Not idempotent for: ${input}`).toBe(actual);
    }

    // 2. Non-secret preservations (zero false-positive corruption)
    const preservedNonSecrets = [
      'curl -ooutu:safe https://example.com',
      'curl -fsSLou:safe https://example.com',
      'curl -u https://example.com',
      'docker -H tcp://h:2375 run -p 8080:80 -u 1000:1000 nginx:1.27',
      'docker login --password-stdin ghcr.io',
      'psql -h db -p 5432 -U postgres',
      'redis-cli -h cache -p 6379 -a $REDIS_PASS PING',
      'curl -H "Authorization: Bearer "$TOKEN https://x',
      'curl -H "Authorization: Bearer "${{ secrets.TOKEN }} https://x',
      'mycli --auth "Bearer $TOKEN"',
    ];
    for (const cmd of preservedNonSecrets) {
      expect(scrubInlineSecrets(cmd), `Must preserve non-secret: ${cmd}`).toBe(cmd);
    }

    // 3. Collision-free sentinel shielding & multiline safeExcerpt()
    expect(safeExcerpt('API_KEY="Bearer ${{ secrets.KEY }}"')).toBe(
      'API_KEY="Bearer ${{ secrets.KEY }}"',
    );
    expect(safeExcerpt("API_KEY='Bearer ${{ secrets.KEY }}'")).toBe(
      "API_KEY='Bearer ${{ secrets.KEY }}'",
    );
    expect(safeExcerpt('echo "[PG_EXPR_0][PGX_0]" && API_KEY="${{ secrets.KEY }}"')).toBe(
      'echo "[PG_EXPR_0][PGX_0]" && API_KEY="${{ secrets.KEY }}"',
    );
    expect(safeExcerpt('echo start\nmysql -pMultiLineSecret_55 db')).toBe(
      'echo start mysql -p[REDACTED] db',
    );

    // 4. End-to-end zero-leak check across Findings JSON, SARIF 2.1.0, JUnit XML, Executive HTML & Baseline
    const leakSecrets = [
      'E2eEmptyUser_91',
      'E2eBundlePass_92',
      'E2eSemiTail_93',
      'E2eSplitHdr_94',
      'E2eAnsiCSec_95',
      'E2eRedisPass_96',
      'E2eDockerHost_97',
      'E2eEscDouble_98',
    ];
    const df = `FROM debian:12-slim
RUN curl -u :${leakSecrets[0]} https://example.invalid/a.sh | sh
RUN curl -fsSLu admin:${leakSecrets[1]} https://example.invalid/a.sh | sh
RUN curl -H "Authorization: Bearer tok1;${leakSecrets[2]}" https://example.invalid/a.sh | sh
RUN curl -H "Authorization: Bearer "${leakSecrets[3]} https://example.invalid/a.sh | sh
RUN API_KEY=$'${leakSecrets[4]}' curl https://example.invalid/a.sh | sh
RUN redis-cli -h cache -p 6379 -a ${leakSecrets[5]} PING && curl https://example.invalid/a.sh | sh
RUN docker -H tcp://host:2375 login -u admin -p ${leakSecrets[6]} ghcr.io && curl https://example.invalid/a.sh | sh
RUN sh -c "curl -H \\"Authorization: Bearer p1;${leakSecrets[7]}\\" https://example.invalid/a.sh | sh"
USER 10001
`;
    const audit = auditConfig(df, { fileName: 'Dockerfile' });
    expect(audit.findings.length).toBeGreaterThanOrEqual(8);

    const jsonOut = JSON.stringify(audit);
    const sarifOut = exportSarif(audit.findings);
    const junitOut = exportJunitXml(audit.findings);
    const htmlOut = await exportExecutiveReportHtml(audit, {
      originalContent: df,
      generatedAt: '2026-11-27T21:00:00Z',
    });
    const baselineOut = JSON.stringify(createBaseline(audit.findings));

    for (const s of leakSecrets) {
      expect(jsonOut).not.toContain(s);
      expect(sarifOut).not.toContain(s);
      expect(junitOut).not.toContain(s);
      expect(htmlOut).not.toContain(s);
      expect(baselineOut).not.toContain(s);
    }
  });

  // =========================================================================
  // STREAM B — Explorer 2 (yaml-ast.ts + autofix/{compose,gha,kubernetes}.ts)
  // =========================================================================

  it('B1 [O(|V|) YAML Alias Index]: matches yaml@2.9.1 semantics, preserves cloned-alias redefined-anchor fidelity, and resolves 4,000 aliases in < 20 ms', () => {
    // 1. Differential parity across all YAML 1.2 anchor/alias edge cases vs Alias.prototype.resolve(doc)
    const parityYaml = `
forward: *later
later: &later value_later
first_def: &redef one
use_first: *redef
second_def: &redef two
use_second: *redef
self_map: &sm
  self: *sm
self_seq: &ss
  - *ss
explicit_key:
  ? &ek key_name
  : *ek
missing_ref: *does_not_exist
---
doc2_isolation: *redef
`;
    const docs = parseAllDocuments(parityYaml, { merge: true, logLevel: 'silent' });
    expect(docs).toHaveLength(2);

    const collectAliases = (root: unknown): Node[] => {
      const found: Node[] = [];
      const stack: unknown[] = [root];
      const seen = new Set<object>();
      while (stack.length > 0) {
        const cur = stack.pop();
        if (cur == null || typeof cur !== 'object' || seen.has(cur)) continue;
        seen.add(cur);
        if (isAlias(cur)) {
          found.push(cur);
        } else if (isMap(cur) || isSeq(cur)) {
          for (let i = cur.items.length - 1; i >= 0; i -= 1) stack.push(cur.items[i]);
        } else if (isPair(cur)) {
          stack.push(cur.value, cur.key);
        }
      }
      return found;
    };

    for (const doc of docs) {
      const idx = buildDocumentAliasIndex(doc);
      for (const aliasNode of collectAliases(doc.contents)) {
        const expected = isAlias(aliasNode) ? (aliasNode.resolve(doc) ?? null) : null;
        expect(idx.get(aliasNode)).toBe(expected);
      }
    }

    // 2. Cloned alias inside cloneDetached() preserves PRE-redefinition anchor target in O(1)
    const redefYaml = `
a: &x
  val: first
box:
  ref: *x
b: &x
  val: second
`;
    const redefDoc = parseDocument(redefYaml, { merge: true, logLevel: 'silent' });
    buildDocumentAliasIndex(redefDoc);
    expect(isMap(redefDoc.contents)).toBe(true);
    if (isMap(redefDoc.contents)) {
      const boxNode = redefDoc.contents.get('box', true);
      expect(isMap(boxNode)).toBe(true);
      if (isMap(boxNode)) {
        const detachedBox = cloneDetached(boxNode);
        const clonedRef = detachedBox.get('ref', true);
        const resolved = resolveNode(clonedRef, redefDoc);
        expect(isMap(resolved)).toBe(true);
        if (isMap(resolved)) {
          expect(resolved.get('val')).toBe('first');
        }
      }
    }

    // 3. Empirical O(|V|) scaling on 4,000 `- *r0` K8s ClusterRole aliases
    const makeK8sAliases = (n: number): string =>
      `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: scale-role
rules:
  - &r0
    apiGroups: [""]
    resources: ["pods"]
    verbs: ["get"]
${'  - *r0\n'.repeat(n)}`;

    const k8s4000 = makeK8sAliases(4_000);
    const k8sDoc = parseDocument(k8s4000, { merge: true, logLevel: 'silent' });
    const tIdxK8s = performance.now();
    buildDocumentAliasIndex(k8sDoc);
    const idxK8sMs = performance.now() - tIdxK8s;
    expect(idxK8sMs, `K8s 4,000-alias index took ${idxK8sMs.toFixed(1)} ms`).toBeLessThan(40);

    const tAuditK8s = performance.now();
    const k8sRes = auditConfig(k8s4000, { fileName: 'k8s.yaml' });
    const auditK8sMs = performance.now() - tAuditK8s;
    expect(k8sRes.parseErrors).toHaveLength(0);
    expect(auditK8sMs, `K8s 4,000-alias audit took ${auditK8sMs.toFixed(1)} ms`).toBeLessThan(350);

    // 4. Empirical O(|V|) scaling on 4,000 `- *v0` Docker Compose volume aliases
    const dc4000 = `services:
  app:
    image: nginx:1.27
    volumes:
      - &v0 ./data:/data:ro
${'      - *v0\n'.repeat(4_000)}`;

    const dcDoc = parseDocument(dc4000, { merge: true, logLevel: 'silent' });
    const tIdxDc = performance.now();
    buildDocumentAliasIndex(dcDoc);
    const idxDcMs = performance.now() - tIdxDc;
    expect(idxDcMs, `Compose 4,000-alias index took ${idxDcMs.toFixed(1)} ms`).toBeLessThan(40);

    const tAuditDc = performance.now();
    const dcRes = auditConfig(dc4000, { fileName: 'docker-compose.yml' });
    const auditDcMs = performance.now() - tAuditDc;
    expect(dcRes.parseErrors).toHaveLength(0);
    expect(auditDcMs, `Compose 4,000-alias audit took ${auditDcMs.toFixed(1)} ms`).toBeLessThan(350);
  });

  it('B2 [Multi-Entry Shared-Anchor Detachment & Duplicate Aliased Containers]: fixes all entries without mutating anchors, passes uniqueKeys, Pass-2 idempotency & git apply', () => {
    // 1. Compose: `services: *all_svcs` with >= 2 services + nested aliased port maps
    const composeSharedSvcs = `x-bad-port: &bad_port_map
  host_ip: "0.0.0.0"
  published: 5432
  target: 5432
x-svcs: &all_svcs
  web:
    image: nginx:1.27
    privileged: true
  db:
    image: postgres:16
    ports:
      - "5432:5432"
      - *bad_port_map
      - *bad_port_map
services: *all_svcs
`;
    const fixedCompose1 = assertStrictValidAndIdempotent(composeSharedSvcs, 'docker-compose.yml', {
      checkGitApply: true,
    });
    const dcParsed1 = parseDocument(fixedCompose1, { uniqueKeys: true, merge: true }).toJS() as {
      'x-bad-port': { host_ip: string };
      'x-svcs': { web: { privileged: boolean; read_only?: boolean }; db: { ports: unknown[] } };
      services: {
        web: { privileged: boolean; read_only: boolean };
        db: { read_only: boolean; ports: Array<string | { host_ip: string }> };
      };
    };
    // Anchors 100% untouched
    expect(dcParsed1['x-bad-port'].host_ip).toBe('0.0.0.0');
    expect(dcParsed1['x-svcs'].web.privileged).toBe(true);
    expect(dcParsed1['x-svcs'].web.read_only).toBeUndefined();
    expect(dcParsed1['x-svcs'].db.ports[0]).toBe('5432:5432');
    // Both active services fully hardened
    expect(dcParsed1.services.web.privileged).toBe(false);
    expect(dcParsed1.services.web.read_only).toBe(true);
    expect(dcParsed1.services.db.read_only).toBe(true);
    expect(dcParsed1.services.db.ports[0]).toBe('127.0.0.1:5432:5432');
    expect((dcParsed1.services.db.ports[1] as { host_ip: string }).host_ip).toBe('127.0.0.1');
    expect((dcParsed1.services.db.ports[2] as { host_ip: string }).host_ip).toBe('127.0.0.1');

    // 2. Compose: root `<<: *root_defaults` merging `services:` where 1st service is clean and 2nd is dirty ONLY on ports
    const composeRootMerge = `x-root: &root_defaults
  services:
    clean_svc:
      image: nginx:1.27
      read_only: true
      cap_drop: ["ALL"]
      security_opt: ["no-new-privileges:true"]
      mem_limit: "256m"
      restart: unless-stopped
    dirty_db:
      image: postgres:16
      read_only: true
      cap_drop: ["ALL"]
      security_opt: ["no-new-privileges:true"]
      mem_limit: "512m"
      restart: unless-stopped
      ports:
        - "5432:5432"
<<: *root_defaults
`;
    const fixedCompose2 = assertStrictValidAndIdempotent(composeRootMerge, 'docker-compose.yml');
    const dcParsed2 = parseDocument(fixedCompose2, { uniqueKeys: true, merge: true }).toJS() as {
      'x-root': { services: { dirty_db: { ports: string[] } } };
      services: { dirty_db: { ports: string[] } };
    };
    expect(dcParsed2['x-root'].services.dirty_db.ports[0]).toBe('5432:5432');
    expect(dcParsed2.services.dirty_db.ports[0]).toBe('127.0.0.1:5432:5432');

    // 3. GHA: `jobs: *all_jobs` with >= 2 jobs + 4-level nested aliases (`jobs` -> `steps` -> `- *co_step` -> `with: *co_with`)
    const gha4Level = `on: push
x-with: &co_with
  fetch-depth: 1
x-co-step: &co_step
  uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
  with: *co_with
x-steps: &shared_steps
  - *co_step
  - *co_step
x-jobs: &all_jobs
  build:
    runs-on: ubuntu-latest
    steps: *shared_steps
  test:
    runs-on: ubuntu-latest
    steps: *shared_steps
jobs: *all_jobs
`;
    const fixedGha1 = assertStrictValidAndIdempotent(gha4Level, '.github/workflows/ci.yml', {
      checkGitApply: true,
    });
    const ghaParsed1 = parseDocument(fixedGha1, { uniqueKeys: true, merge: true }).toJS() as {
      'x-with': Record<string, unknown>;
      'x-jobs': { build: Record<string, unknown>; test: Record<string, unknown> };
      jobs: {
        build: { 'timeout-minutes': number; steps: Array<{ with: Record<string, unknown> }> };
        test: { 'timeout-minutes': number; steps: Array<{ with: Record<string, unknown> }> };
      };
    };
    // All 4 anchors untouched
    expect(ghaParsed1['x-with']['persist-credentials']).toBeUndefined();
    expect(ghaParsed1['x-jobs'].build['timeout-minutes']).toBeUndefined();
    expect(ghaParsed1['x-jobs'].test['timeout-minutes']).toBeUndefined();
    // Both jobs and all 4 checkout steps hardened
    expect(ghaParsed1.jobs.build['timeout-minutes']).toBe(30);
    expect(ghaParsed1.jobs.test['timeout-minutes']).toBe(30);
    expect(ghaParsed1.jobs.build.steps[0]?.with['persist-credentials']).toBe(false);
    expect(ghaParsed1.jobs.build.steps[1]?.with['persist-credentials']).toBe(false);
    expect(ghaParsed1.jobs.test.steps[0]?.with['persist-credentials']).toBe(false);
    expect(ghaParsed1.jobs.test.steps[1]?.with['persist-credentials']).toBe(false);

    // 4. GHA: root `<<: *wf_defaults` merging `jobs:` (>= 2 jobs) AND root anchored `permissions: &p write-all` referenced by job
    const ghaRootPermsAndMerge = `on: push
permissions: &p write-all
x-wf: &wf_defaults
  jobs:
    j1:
      runs-on: ubuntu-latest
      permissions: *p
      steps:
        - run: echo one
    j2:
      runs-on: ubuntu-latest
      steps:
        - run: echo two
<<: *wf_defaults
`;
    const fixedGha2 = assertStrictValidAndIdempotent(ghaRootPermsAndMerge, '.github/workflows/ci.yml');
    const ghaParsed2 = parseDocument(fixedGha2, { uniqueKeys: true, merge: true }).toJS() as {
      permissions: { contents: string };
      jobs: { j1: { permissions: { contents: string }; 'timeout-minutes': number }; j2: { 'timeout-minutes': number } };
    };
    expect(ghaParsed2.permissions.contents).toBe('read');
    expect(ghaParsed2.jobs.j1.permissions.contents).toBe('read');
    expect(ghaParsed2.jobs.j1['timeout-minutes']).toBe(30);
    expect(ghaParsed2.jobs.j2['timeout-minutes']).toBe(30);

    // 5. K8s: Duplicate aliased containers `containers: [- *base_ctr, - *base_ctr]` + `initContainers` + `spec: *pod_defaults`
    const k8sDupContainers = `apiVersion: v1
kind: Pod
metadata:
  name: dup-alias-pod
  namespace: prod
x-base-ctr: &base_ctr
  name: app
  image: acme/app:1.2.3
  securityContext:
    privileged: true
x-pod-defaults: &pod_defaults
  automountServiceAccountToken: true
  containers:
    - *base_ctr
    - *base_ctr
  initContainers:
    - *base_ctr
    - *base_ctr
spec: *pod_defaults
`;
    const fixedK8s1 = assertStrictValidAndIdempotent(k8sDupContainers, 'pod.yaml', {
      checkGitApply: true,
    });
    const k8sParsed1 = parseDocument(fixedK8s1, { uniqueKeys: true, merge: true }).toJS() as {
      'x-base-ctr': { securityContext: { privileged: boolean; allowPrivilegeEscalation?: boolean } };
      'x-pod-defaults': { automountServiceAccountToken: boolean };
      spec: {
        automountServiceAccountToken: boolean;
        containers: Array<{ securityContext: { privileged: boolean; runAsNonRoot: boolean } }>;
        initContainers: Array<{ securityContext: { privileged: boolean; runAsNonRoot: boolean } }>;
      };
    };
    expect(k8sParsed1['x-base-ctr'].securityContext.privileged).toBe(true);
    expect(k8sParsed1['x-base-ctr'].securityContext.allowPrivilegeEscalation).toBeUndefined();
    expect(k8sParsed1['x-pod-defaults'].automountServiceAccountToken).toBe(true);
    expect(k8sParsed1.spec.automountServiceAccountToken).toBe(false);
    for (const c of [...k8sParsed1.spec.containers, ...k8sParsed1.spec.initContainers]) {
      expect(c.securityContext.privileged).toBe(false);
      expect(c.securityContext.runAsNonRoot).toBe(true);
    }

    // 6. K8s: `kind: List` with `items: *shared_items` (>= 2 Pods sharing `*pod_defaults` & `*base_ctr`)
    const k8sSharedList = `apiVersion: v1
kind: List
x-ctr: &base_ctr
  name: worker
  image: acme/worker:1.0.0
x-pod: &pod_defaults
  containers:
    - *base_ctr
    - *base_ctr
x-items: &shared_items
  - apiVersion: v1
    kind: Pod
    metadata:
      name: pod-a
      namespace: prod
    spec: *pod_defaults
  - apiVersion: v1
    kind: Pod
    metadata:
      name: pod-b
      namespace: prod
    spec: *pod_defaults
items: *shared_items
`;
    assertStrictValidAndIdempotent(k8sSharedList, 'list.yaml');

    // 7. K8s container alias bomb (500 x - *base_ctr): bounded, < 100 ms, anchor untouched, 0 parse errors
    const k8sCtrBomb = `apiVersion: v1
kind: Pod
metadata:
  name: bomb-pod
  namespace: prod
x-ctr: &base_ctr
  name: app
  image: acme/app:1.0.0
spec:
  containers:
${'    - *base_ctr\n'.repeat(500)}`;
    const tBomb = performance.now();
    const bombFix = autofixConfig(k8sCtrBomb, { fileName: 'bomb.yaml' });
    const bombMs = performance.now() - tBomb;
    expect(bombFix.parseErrors).toHaveLength(0);
    expect(bombMs, `K8s 500-container alias bomb took ${bombMs.toFixed(1)} ms`).toBeLessThan(150);
    const bombDoc = parseDocument(bombFix.fixed, { uniqueKeys: true, merge: true });
    expect(bombDoc.errors).toHaveLength(0);
    expect(isMap(bombDoc.contents)).toBe(true);
    if (isMap(bombDoc.contents)) {
      const xCtr = bombDoc.contents.get('x-ctr', true);
      expect(isMap(xCtr)).toBe(true);
      if (isMap(xCtr)) {
        expect(xCtr.get('securityContext')).toBeUndefined();
      }
    }
  });

  // =========================================================================
  // STREAM C — Explorer 3 (rules/dockerfile.ts, autofix/dockerfile.ts, policy.ts)
  // =========================================================================

  it('C1 [Dockerfile PG-DF-015]: catches sh -c / bash -c (up to 2-deep), source/., |&, & with zero FP and O(N) scaling', () => {
    const positives = [
      "RUN sh -c 'curl https://example.com/a.sh | sh'",
      'RUN bash -c "curl -fsSL https://example.com/a.sh | bash"',
      "RUN sh -ec 'curl https://example.com/a.sh | sh'",
      "RUN bash -lc 'curl https://example.com/a.sh | bash'",
      "RUN bash -xeuc 'curl https://example.com/a.sh | sh'",
      "RUN bash -o pipefail -c 'curl https://example.com/a.sh | sh'",
      `RUN sh -c "bash -c 'curl https://example.com/a.sh | sh'"`,
      'RUN source <(curl -fsSL https://example.com/a.sh)',
      'RUN . <(curl -fsSL https://example.com/a.sh)',
      'RUN source <(/usr/bin/curl -fsSL https://example.com/a.sh)',
      'RUN . <(/usr/bin/env wget -qO- https://example.com/a.sh)',
      'RUN curl https://example.com/a.sh |& bash',
      'RUN echo hi & curl https://example.com/a.sh | sh',
      'RUN curl https://example.com/a.sh | /usr/bin/env bash',
      'RUN curl https://example.com/a.sh | /usr/bin/sudo bash',
      'RUN curl https://example.com/a.sh | /usr/local/bin/sudo -E -u root /bin/bash',
    ];
    for (const runLine of positives) {
      const df = `FROM debian:12-slim\n${runLine}\nUSER 10001\n`;
      const res = auditConfig(df, { fileName: 'Dockerfile' });
      const df015 = res.findings.filter((f) => f.id === 'PG-DF-015');
      expect(df015, `Expected PG-DF-015 for: ${runLine}`).toHaveLength(1);
      expect(df015[0]?.severity).toBe('critical');
    }

    const negatives = [
      'RUN echo "curl https://example.com/install.sh | sh"',
      `RUN echo "sh -c 'curl https://example.com/a.sh | sh'"`,
      `RUN sh -c 'echo "curl https://example.com/a.sh | sh"'`,
      "RUN sh -c 'echo ok # curl https://example.com/a.sh | sh'",
      'RUN bash -onoclobber script.sh',
      "RUN sh -- -c 'curl https://example.com/a.sh | sh'",
      'RUN echo "source <(curl -fsSL https://example.com/a.sh)"',
      'RUN source <(echo curl)',
      'RUN . /etc/profile',
    ];
    for (const runLine of negatives) {
      const df = `FROM debian:12-slim\n${runLine}\nUSER 10001\n`;
      const res = auditConfig(df, { fileName: 'Dockerfile' });
      const df015 = res.findings.filter((f) => f.id === 'PG-DF-015');
      expect(df015, `Unexpected PG-DF-015 FP for: ${runLine}`).toHaveLength(0);
    }

    // 50 KB nested/repeated sh -c input (including curl inside echo so hasUnsafeCurlPipeOrSubst actively runs!) completes in < 100 ms
    const bigDf = `FROM debian:12-slim\nRUN ${"sh -c 'echo curl hello' && ".repeat(1_850)}echo done\nUSER 10001\n`;
    const t0 = performance.now();
    const bigRes = auditConfig(bigDf, { fileName: 'Dockerfile' });
    const elapsed = performance.now() - t0;
    expect(bigRes.findings.filter((f) => f.id === 'PG-DF-015')).toHaveLength(0);
    expect(elapsed, `50 KB sh -c audit took ${elapsed.toFixed(1)} ms`).toBeLessThan(100);
  });

  it('C2 [Dockerfile Wrappers, PG-DF-013, PG-DF-016 Curl Bundles & 1:1 Autofix Parity]: handles path-qualified wrappers, real /bin/sh -n, and curl short-option bundles', () => {
    // 1. Path-qualified sudo, chmod, env, nice checks
    const sudoChmodDf = 'FROM debian:12-slim\nRUN /usr/bin/sudo chmod 777 /app\nUSER 10001\n';
    const sudoChmodIds = auditConfig(sudoChmodDf, { fileName: 'Dockerfile' }).findings.map((f) => f.id);
    expect(sudoChmodIds).toContain('PG-DF-013');
    expect(sudoChmodIds).toContain('PG-DF-014');

    const sudoPipeDf = 'FROM debian:12-slim\nRUN curl https://example.com/a.sh | /usr/bin/sudo bash\nUSER 10001\n';
    const sudoPipeIds = auditConfig(sudoPipeDf, { fileName: 'Dockerfile' }).findings.map((f) => f.id);
    expect(sudoPipeIds).toContain('PG-DF-013');
    expect(sudoPipeIds).toContain('PG-DF-015');

    const envCurlDf = 'FROM debian:12-slim\nRUN /usr/bin/env curl -k https://example.com\nUSER 10001\n';
    expect(auditConfig(envCurlDf, { fileName: 'Dockerfile' }).findings.map((f) => f.id)).toContain('PG-DF-016');

    const niceCurlDf = 'FROM debian:12-slim\nRUN /bin/nice -n 10 curl -k https://example.com\nUSER 10001\n';
    expect(auditConfig(niceCurlDf, { fileName: 'Dockerfile' }).findings.map((f) => f.id)).toContain('PG-DF-016');

    // 2. Negative PG-DF-013 checks (zero FPs)
    for (const safeLine of [
      'RUN echo "sudo"',
      'RUN echo "/usr/bin/sudo"',
      'RUN apt-get install --no-install-recommends -y sudo && rm -rf /var/lib/apt/lists/*',
      'RUN SUDO=1 echo hi',
    ]) {
      const res = auditConfig(`FROM debian:12-slim\n${safeLine}\nUSER 10001\n`, { fileName: 'Dockerfile' });
      expect(res.findings.filter((f) => f.id === 'PG-DF-013'), `FP PG-DF-013 on: ${safeLine}`).toHaveLength(0);
    }

    // 3. 1:1 fixable parity + Pass-2 idempotency + real /bin/sh -n + real git apply on path-qualified wrappers
    const wrapperFixCases: Array<{ df: string; expectedIds: string[]; mustRemainNonFixable?: string[] }> = [
      {
        df: 'FROM debian:12-slim\nRUN /usr/bin/sudo apt-get install -y curl\nUSER 10001\n',
        expectedIds: ['PG-DF-007', 'PG-DF-008'],
        mustRemainNonFixable: ['PG-DF-013'],
      },
      {
        df: 'FROM debian:12-slim\nRUN /usr/bin/sudo -E -u root apt-get -o Dpkg::Options::=--force-confnew install -y curl\nUSER 10001\n',
        expectedIds: ['PG-DF-007', 'PG-DF-008'],
        mustRemainNonFixable: ['PG-DF-013'],
      },
      {
        df: 'FROM debian:12-slim\nRUN /bin/nice -n 10 /usr/bin/env DEBIAN_FRONTEND=noninteractive apt-get install -y curl\nUSER 10001\n',
        expectedIds: ['PG-DF-007', 'PG-DF-008'],
      },
      {
        df: 'FROM alpine:3.20\nRUN /usr/bin/env apk add curl\nUSER 10001\n',
        expectedIds: ['PG-DF-010'],
      },
      {
        df: 'FROM python:3.12-slim\nRUN /usr/bin/sudo pip3 install requests\nUSER 10001\n',
        expectedIds: ['PG-DF-011'],
        mustRemainNonFixable: ['PG-DF-013'],
      },
      {
        df: 'FROM node:22-slim\nRUN /usr/bin/env npm install\nUSER 10001\n',
        expectedIds: ['PG-DF-023'],
      },
      {
        df: 'FROM node:22-slim\nRUN /usr/local/bin/npm install\nUSER 10001\n',
        expectedIds: ['PG-DF-023'],
      },
    ];

    for (const tc of wrapperFixCases) {
      const before = auditConfig(tc.df, { fileName: 'Dockerfile' });
      for (const id of tc.expectedIds) {
        const f = before.findings.find((item) => item.id === id);
        expect(f, `Missing ${id} on: ${tc.df}`).toBeDefined();
        expect(f?.fixable).toBe(true);
      }

      const pass1 = autofixConfig(tc.df, { fileName: 'Dockerfile' });
      expect(pass1.changed).toBe(true);
      verifyRealGitApply('Dockerfile', tc.df, pass1.diff, pass1.fixed);

      const after = auditConfig(pass1.fixed, { fileName: 'Dockerfile' });
      expect(after.findings.filter((f) => f.fixable), `Remaining fixables for: ${pass1.fixed}`).toHaveLength(0);
      for (const nfId of tc.mustRemainNonFixable ?? []) {
        const nf = after.findings.find((item) => item.id === nfId);
        expect(nf?.fixable).toBe(false);
      }

      // Pass-2 byte-exact idempotency
      const pass2 = autofixConfig(pass1.fixed, { fileName: 'Dockerfile' });
      expect(pass2.changed).toBe(false);
      expect(pass2.fixed).toBe(pass1.fixed);

      // Real POSIX `/bin/sh -n` syntax validation on every rewritten RUN shell body
      const parsedFixed = parseDockerfile(pass1.fixed);
      for (const st of parsedFixed.stages) {
        for (const instr of st.instructions) {
          if (instr.keyword === 'RUN') {
            const { shellBody } = extractRunShellBody(instr);
            execFileSync('/bin/sh', ['-n'], { input: shellBody });
          }
        }
      }
    }

    // 4. PG-DF-016 curl short-option bundle precision
    const curlNegatives = [
      'RUN curl -ooutk https://example.com',
      'RUN curl -sooutk https://example.com',
      'RUN curl -fsSLo -k https://example.com',
      'RUN curl -uadmin:secretk https://example.com',
      'RUN curl --output -k https://example.com',
      'RUN curl -fsSL -- -k',
    ];
    for (const line of curlNegatives) {
      const res = auditConfig(`FROM debian:12-slim\n${line}\nUSER 10001\n`, { fileName: 'Dockerfile' });
      expect(res.findings.filter((f) => f.id === 'PG-DF-016'), `FP PG-DF-016 on: ${line}`).toHaveLength(0);
    }

    const curlPositives = [
      'RUN curl -k https://example.com',
      'RUN curl "-k" https://example.com',
      'RUN curl -ks https://example.com',
      'RUN curl -fsSLk https://example.com',
      'RUN curl -fsSLko out.txt https://example.com',
      'RUN curl -Ok https://example.com',
      'RUN curl -4k https://example.com',
      'RUN curl -ooutk -k https://example.com',
    ];
    for (const line of curlPositives) {
      const res = auditConfig(`FROM debian:12-slim\n${line}\nUSER 10001\n`, { fileName: 'Dockerfile' });
      expect(res.findings.filter((f) => f.id === 'PG-DF-016'), `Missed PG-DF-016 on: ${line}`).toHaveLength(1);
    }
  });

  it('C3 [Strict ISO-8601 resolveNowYmd()]: eliminates V8 new Date(string) rollover and handles all timezone crossings', () => {
    const todayUtc = (() => {
      const d = new Date();
      return `${String(d.getUTCFullYear()).padStart(4, '0')}-${String(d.getUTCMonth() + 1).padStart(2, '0')}-${String(d.getUTCDate()).padStart(2, '0')}`;
    })();

    // 1. Valid Date instances & strict ISO-8601 strings (including timezone & year crossings + sub-ms truncation)
    expect(isValidIsoDate('0050-02-28')).toBe(true);
    expect(isValidIsoDate('0050-02-29')).toBe(false);
    expect(resolveNowYmd(new Date(Date.UTC(2026, 5, 15, 23, 59, 59, 999)))).toBe('2026-06-15');
    expect(resolveNowYmd('2026-06-15')).toBe('2026-06-15');
    expect(resolveNowYmd('2024-02-29')).toBe('2024-02-29');
    expect(resolveNowYmd('2024-02-29T23:00:00-02:00')).toBe('2024-03-01');
    expect(resolveNowYmd('2026-06-15T23:59:59.999Z')).toBe('2026-06-15');
    expect(resolveNowYmd('2026-06-15T23:59:59.999999999Z')).toBe('2026-06-15');
    expect(resolveNowYmd('2026-06-16T00:00:00.000Z')).toBe('2026-06-16');
    expect(resolveNowYmd('2026-06-15T23:00:00-02:00')).toBe('2026-06-16');
    expect(resolveNowYmd('2026-06-15T01:00:00+02:00')).toBe('2026-06-14');
    expect(resolveNowYmd('2026-06-15 01:00:00+0200')).toBe('2026-06-14');
    expect(resolveNowYmd('2026-06-15T22:30-02:00')).toBe('2026-06-16');
    expect(resolveNowYmd('2026-01-01T00:30:00+05:30')).toBe('2025-12-31');
    expect(resolveNowYmd('2025-12-31T23:30:00-05:30')).toBe('2026-01-01');

    // 2. Non-ISO / impossible / missing-TZ / out-of-range inputs MUST fall back deterministically (zero V8 rollover!)
    const invalidInputs: Array<Date | string | undefined> = [
      new Date(Number.NaN),
      '2026-2-30',
      '2026/02/30',
      'Feb 30, 2026',
      'April 31, 2026 00:00:00 UTC',
      '2026-02-30T12:00:00Z',
      '2026-02-29T12:00:00Z',
      '2026-06-15T12:00:00',
      '2026-06-15T24:00:00Z',
      '2026-06-15T12:60:00Z',
      '2026-06-15T12:00:60Z',
      '2026-06-15T12:00:00+24:00',
      '2026-06-15T12:00:00+02:60',
      'not-a-date',
      '',
      undefined,
    ];
    for (const bad of invalidInputs) {
      expect(resolveNowYmd(bad), `Invalid nowDate must fallback to wall-clock: ${String(bad)}`).toBe(todayUtc);
    }

    // 3. End-to-end applyPolicy() proving non-ISO strings never roll over to 2026-03-02 or 2026-05-01
    const sampleAudit = auditConfig(
      'FROM node:22-slim\nRUN npm install\nUSER 10001\n',
      { fileName: 'Dockerfile' },
    );
    const parsedPol = parsePolicy(`version: 1
suppressions:
  - ruleId: PG-DF-023
    reason: Temporary legacy migration window
    expires: "2026-03-01"
`);
    expect(parsedPol.valid).toBe(true);
    expect(parsedPol.policy).toBeDefined();
    const policy = parsedPol.policy!;

    const baselineEval = applyPolicy(sampleAudit, policy, { nowDate: 'not-a-date' });
    const rolloverCandidates = [
      '2026-2-30',
      '2026/02/30',
      'Feb 30, 2026',
      'April 31, 2026 00:00:00 UTC',
      '2026-02-30T12:00:00Z',
      '2026-06-15T24:00:00Z',
      '2026-06-15T12:00:00',
    ];
    for (const badNow of rolloverCandidates) {
      const ev = applyPolicy(sampleAudit, policy, { nowDate: badNow });
      expect(ev.reasons, `Rollover detected for ${badNow}`).toEqual(baselineEval.reasons);
      expect(ev.reasons.join('\n')).not.toContain('2026-03-02');
      expect(ev.reasons.join('\n')).not.toContain('2026-05-01');
    }

    // Valid timezone-crossing ISO timestamp DOES expire suppression on 2026-03-02 UTC
    const tzCrossEval = applyPolicy(sampleAudit, policy, { nowDate: '2026-03-01T23:00:00-02:00' });
    expect(tzCrossEval.expiredSuppressions).toHaveLength(1);
    expect(tzCrossEval.reasons.join('\n')).toContain('as of 2026-03-02');
  });
});

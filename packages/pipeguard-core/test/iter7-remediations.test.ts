import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { describe, expect, it } from 'vitest';
import { auditConfig } from '../src/audit.js';
import { autofixConfig } from '../src/autofix/index.js';
import { createBaseline } from '../src/baseline.js';
import {
  exportExecutiveReportHtml,
  exportJunitXml,
  exportSarif,
} from '../src/reporters.js';
import { safeExcerpt, scrubInlineSecrets } from '../src/rules/helpers.js';
import {
  detectHardcodedSecret,
  findCredentialedUris,
  scrubCredentialedUris,
} from '../src/shared/secrets.js';

async function assertZeroLeakAcrossAllFormats(
  content: string,
  fileName: string,
  secrets: readonly string[],
  expectedMinFindings = 1,
): Promise<ReturnType<typeof auditConfig>> {
  const result = auditConfig(content, { fileName });
  expect(result.findings.length).toBeGreaterThanOrEqual(expectedMinFindings);

  const findingsJson = JSON.stringify(result.findings);
  const sarif = exportSarif(result.findings);
  const junit = exportJunitXml(result.findings);
  const html = await exportExecutiveReportHtml(result, { originalContent: content });
  const baselineJson = JSON.stringify(createBaseline(result.findings));

  for (const secret of secrets) {
    expect(findingsJson, `Findings JSON leaked ${secret}`).not.toContain(secret);
    expect(sarif, `SARIF leaked ${secret}`).not.toContain(secret);
    expect(junit, `JUnit XML leaked ${secret}`).not.toContain(secret);
    expect(html, `Executive HTML leaked ${secret}`).not.toContain(secret);
    expect(baselineJson, `Baseline JSON leaked ${secret}`).not.toContain(secret);
  }
  return result;
}

function assertValidPosixSh(script: string): void {
  execFileSync('/bin/sh', ['-n', '-c', script], { stdio: 'pipe' });
}

function verifyRealGitApply(fileName: string, original: string, diff: string, expectedFixed: string): void {
  const dir = mkdtempSync(join(tmpdir(), 'pg-iter7-git-'));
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

describe('Milestone M3 Iteration 7 — O(N) URI/Shell/Dockerfile Hardening & Complete Secret-Scrubbing Closure', () => {
  // =========================================================================
  // STREAM 1: O(N) URI Scanner, Apostrophe/Quote Tracking & Balanced Usernames
  // =========================================================================

  it('S1-1 [O(N) URI Scanner]: processes all 6 adversarial 50 KB ${, $(, ${{, parity, username & quote URI vectors linearly', () => {
    const vectors: Array<{ name: string; input: string }> = [
      { name: 'unclosed-${', input: ('http://a:' + '${'.repeat(250) + '}@ ').repeat(100) },
      { name: 'unclosed-$(', input: ('http://a:' + '$('.repeat(250) + ')@ ').repeat(100) },
      { name: 'single-brace-${{', input: ('http://a:' + '${{'.repeat(165) + '}a@ ').repeat(100) },
      { name: 'parity-trapped-${{', input: ('http://a:' + "${{''".repeat(90) + "'}}@ ").repeat(100) },
      { name: 'username-unclosed-$(', input: ('http://' + '$('.repeat(60) + '):a@ ').repeat(400) },
      { name: '250-quotes-in-${', input: ('http://a:${' + "'".repeat(250) + '}@ ').repeat(100) },
    ];

    // Warm JIT once on small representative sample, then measure full 50 KB payloads
    findCredentialedUris('http://a:${${}@ http://a:$($()@ http://a:${{a}}@');

    for (const v of vectors) {
      const t0 = performance.now();
      const matches = findCredentialedUris(v.input);
      const elapsed = performance.now() - t0;
      expect(elapsed, `${v.name} exceeded linear O(N) budget (${elapsed.toFixed(2)}ms)`).toBeLessThan(60);
      expect(Array.isArray(matches)).toBe(true);
    }
  });

  it('S1-2 [Apostrophe & Quote URI Handling]: flags ${PGPASS:-o\'reilly99} & $(echo "a)Pass99") across all 4 engines while preserving ${PGPASS:?it\'s required} verbatim', async () => {
    // 1. Direct URI scanner & scrubber checks
    const apostUri = "postgres://app:${PGPASS:-o'reilly99}@db/app";
    const apostMatches = findCredentialedUris(apostUri);
    expect(apostMatches).toHaveLength(1);
    expect(apostMatches[0]?.password).toBe("${PGPASS:-o'reilly99}");
    expect(apostMatches[0]?.isSafe).toBe(false);
    expect(scrubCredentialedUris(apostUri)).toBe('postgres://app:[REDACTED]@db/app');

    // Safe error-op with apostrophe preserved verbatim
    const safeErrUri = "postgres://app:${PGPASS:?it's required}@db/app";
    const safeErrMatches = findCredentialedUris(safeErrUri);
    expect(safeErrMatches).toHaveLength(1);
    expect(safeErrMatches[0]?.password).toBe("${PGPASS:?it's required}");
    expect(safeErrMatches[0]?.isSafe).toBe(true);
    expect(scrubCredentialedUris(safeErrUri)).toBe(safeErrUri);
    expect(scrubInlineSecrets(`curl "${safeErrUri}"`)).toBe(`curl "${safeErrUri}"`);
    expect(safeExcerpt(`RUN curl "${safeErrUri}"`)).toContain("${PGPASS:?it's required}");

    // Multi-URI apostrophe line: scrubs BOTH independently without corrupting `&& psql`
    const multiApost =
      'psql "postgres://app:${PGPASS:-o\'reilly99}@db/a" && psql "postgres://app:${PGPASS2:-o\'connor88}@db/b"';
    expect(scrubCredentialedUris(multiApost)).toBe(
      'psql "postgres://app:[REDACTED]@db/a" && psql "postgres://app:[REDACTED]@db/b"',
    );

    // Unpaired `"`, paired `'a} Hardcoded99'`, paired `"a} Hardcoded99"`, nested unclosed `${`
    expect(scrubCredentialedUris('postgres://app:${PGPASS:-pass"word99}@db/app')).toBe(
      'postgres://app:[REDACTED]@db/app',
    );
    expect(scrubCredentialedUris("postgres://app:${PGPASS:-'a} Hardcoded99'}@db/app")).toBe(
      'postgres://app:[REDACTED]@db/app',
    );
    expect(scrubCredentialedUris('postgres://app:${PGPASS:-"a} Hardcoded99"}@db/app')).toBe(
      'postgres://app:[REDACTED]@db/app',
    );
    expect(scrubCredentialedUris('postgres://app:my${${PGPASS:-Secret99}@db/app')).toBe(
      'postgres://app:[REDACTED]@db/app',
    );

    // Paired quotes inside `$(...)` & nested `$(...)` inside `"..."`
    expect(scrubCredentialedUris('postgres://app:$(echo "a)Pass99")@db/app')).toBe(
      'postgres://app:[REDACTED]@db/app',
    );
    expect(scrubCredentialedUris("postgres://app:$(echo 'a)Pass99')@db/app")).toBe(
      'postgres://app:[REDACTED]@db/app',
    );
    expect(scrubCredentialedUris('postgres://app:$(echo "$(printf "a)b")Pass99")@db/app')).toBe(
      'postgres://app:[REDACTED]@db/app',
    );
    expect(scrubCredentialedUris('postgres://app:$(PGPASS)@db/app')).toBe(
      'postgres://app:$(PGPASS)@db/app',
    );

    // 2. All 4 engines: PG-DF-004, PG-DC-006 (map + list), PG-GHA-010, PG-K8S-017
    const dfApost = [
      'FROM alpine:3.20@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      `ENV DATABASE_URL=${apostUri} OTHER=1`,
      'USER 10001',
    ].join('\n');
    const dfApostRes = await assertZeroLeakAcrossAllFormats(dfApost, 'Dockerfile', ["o'reilly99", 'reilly99']);
    expect(dfApostRes.findings.filter((f) => f.id === 'PG-DF-004')).toHaveLength(1);

    const dfSafeErr = [
      'FROM alpine:3.20@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      `ENV DATABASE_URL=${safeErrUri} OTHER=1`,
      'USER 10001',
    ].join('\n');
    expect(auditConfig(dfSafeErr, { fileName: 'Dockerfile' }).findings.filter((f) => f.id === 'PG-DF-004')).toHaveLength(0);

    // Cross-file §4.1: unquoted & single-quoted Dockerfile ENV with $(echo "a)Pass99") and multi-ENV apostrophes
    const dfCmdSubUnq = [
      'FROM alpine:3.20@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      'ENV DATABASE_URL=postgres://app:$(echo "a)Pass99")@db/app',
      'USER 10001',
    ].join('\n');
    const dfCmdSubRes = await assertZeroLeakAcrossAllFormats(dfCmdSubUnq, 'Dockerfile', ['a)Pass99', 'Pass99']);
    expect(dfCmdSubRes.findings.filter((f) => f.id === 'PG-DF-004')).toHaveLength(1);

    const dfCmdSubSq = [
      'FROM alpine:3.20@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      "ENV DATABASE_URL='postgres://app:$(echo \"a)Pass99\")@db/app'",
      'USER 10001',
    ].join('\n');
    expect(auditConfig(dfCmdSubSq, { fileName: 'Dockerfile' }).findings.filter((f) => f.id === 'PG-DF-004')).toHaveLength(1);

    const dfTwoApostEnvs = [
      'FROM alpine:3.20@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      "ENV A=postgres://app:${PGPASS:-o'reilly99}@db/a B=postgres://app:${PGPASS2:-o'connor88}@db/b",
      'USER 10001',
    ].join('\n');
    const dfTwoRes = await assertZeroLeakAcrossAllFormats(dfTwoApostEnvs, 'Dockerfile', ['reilly99', 'connor88']);
    expect(dfTwoRes.findings.filter((f) => f.id === 'PG-DF-004')).toHaveLength(2);

    // Docker Compose (map + list)
    const composeApost = [
      'services:',
      '  api:',
      '    image: alpine:3.20',
      '    environment:',
      `      DATABASE_URL: "${apostUri}"`,
      '  worker:',
      '    image: alpine:3.20',
      '    environment:',
      `      - DATABASE_URL=${apostUri}`,
    ].join('\n');
    const composeRes = await assertZeroLeakAcrossAllFormats(composeApost, 'docker-compose.yml', ["o'reilly99", 'reilly99']);
    expect(composeRes.findings.filter((f) => f.id === 'PG-DC-006')).toHaveLength(2);

    const composeSafe = [
      'services:',
      '  api:',
      '    image: alpine:3.20',
      '    environment:',
      `      DATABASE_URL: "${safeErrUri}"`,
    ].join('\n');
    expect(auditConfig(composeSafe, { fileName: 'docker-compose.yml' }).findings.filter((f) => f.id === 'PG-DC-006')).toHaveLength(0);

    // GitHub Actions (PG-GHA-010)
    const ghaApost = [
      'name: ci',
      'on: push',
      'permissions: read-all',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    env:',
      `      DATABASE_URL: "${apostUri}"`,
      '    steps:',
      '      - run: echo ok',
    ].join('\n');
    const ghaRes = await assertZeroLeakAcrossAllFormats(ghaApost, '.github/workflows/ci.yml', ["o'reilly99", 'reilly99']);
    expect(ghaRes.findings.filter((f) => f.id === 'PG-GHA-010')).toHaveLength(1);

    const ghaSafe = ghaApost.replace(apostUri, safeErrUri);
    expect(auditConfig(ghaSafe, { fileName: '.github/workflows/ci.yml' }).findings.filter((f) => f.id === 'PG-GHA-010')).toHaveLength(0);

    // Kubernetes (PG-K8S-017)
    const k8sApost = [
      'apiVersion: v1',
      'kind: Pod',
      'metadata:',
      '  name: app',
      '  namespace: prod',
      'spec:',
      '  containers:',
      '    - name: app',
      '      image: alpine:3.20',
      '      env:',
      '        - name: DATABASE_URL',
      `          value: "${apostUri}"`,
    ].join('\n');
    const k8sRes = await assertZeroLeakAcrossAllFormats(k8sApost, 'k8s.yaml', ["o'reilly99", 'reilly99']);
    expect(k8sRes.findings.filter((f) => f.id === 'PG-K8S-017')).toHaveLength(1);

    const k8sSafe = k8sApost.replace(apostUri, safeErrUri);
    expect(auditConfig(k8sSafe, { fileName: 'k8s.yaml' }).findings.filter((f) => f.id === 'PG-K8S-017')).toHaveLength(0);

    // RUN curl scrubbing with apostrophe & $(echo "a)Pass99") across all 5 formats
    const runUris = [
      'FROM alpine:3.20',
      `RUN curl "${apostUri}" | sh`,
      'RUN curl postgres://app:$(echo "a)Pass99")@db/app | sh',
      "RUN curl postgres://app:$(echo 'a)Pass88')@db/app | sh",
      'RUN curl -k "postgres://app:$(echo \\"a)Pass77\\")@db/app"',
      'USER 10001',
    ].join('\n');
    await assertZeroLeakAcrossAllFormats(runUris, 'Dockerfile', [
      "o'reilly99",
      'reilly99',
      'Pass99',
      'Pass88',
      'Pass77',
    ]);
  });

  it('S1-3 [Balanced-Span URI Usernames]: catches $(mysql -p...) and ${{ vars.DB_USER }} usernames with 0 FPs and disjoint password+sub scrubbing', async () => {
    // Disjoint password + embedded username `$(...)` scrubbing across all 5 formats
    const dfUserSub = [
      'FROM alpine:3.20',
      'RUN curl -k "postgres://$(mysql -pWithSpaceUser44 db):BadPass11@db/app"',
      'RUN curl -k "postgres://user:BadPass22@db/app/$(mysql -pPathSubInsideUri99 db)"',
      'USER 10001',
    ].join('\n');
    await assertZeroLeakAcrossAllFormats(dfUserSub, 'Dockerfile', [
      'WithSpaceUser44',
      'BadPass11',
      'BadPass22',
      'PathSubInsideUri99',
    ]);

    expect(
      scrubInlineSecrets('curl -k "postgres://$(mysql -pWithSpaceUser44 db):BadPass11@db/app"'),
    ).toBe('curl -k "postgres://$(mysql -p[REDACTED] db):[REDACTED]@db/app"');

    // GHA & POSIX expansion usernames
    expect(scrubCredentialedUris('postgres://${{ vars.DB_USER }}:BadPass11@db/app')).toBe(
      'postgres://${{ vars.DB_USER }}:[REDACTED]@db/app',
    );
    expect(scrubCredentialedUris('postgres://${PGUSER:-app}:BadPass11@db/app')).toBe(
      'postgres://${PGUSER:-app}:[REDACTED]@db/app',
    );
    expect(
      scrubCredentialedUris('postgres://${{ vars.DB_USER }}:${{ secrets.DB_PASS }}@db/app'),
    ).toBe('postgres://${{ vars.DB_USER }}:${{ secrets.DB_PASS }}@db/app');
    expect(
      detectHardcodedSecret('DATABASE_URL', 'postgres://${{ vars.DB_USER }}:${{ secrets.DB_PASS }}@db/app'),
    ).toBeNull();

    // Nested URI inside username command substitution: BOTH scrubbed
    expect(scrubCredentialedUris('postgres://$(curl http://u:InnerPass99@h):OuterPass11@db/app')).toBe(
      'postgres://$(curl http://u:[REDACTED]@h):[REDACTED]@db/app',
    );

    // Negative FP checks
    expect(findCredentialedUris('https://example.com:8080/path')).toHaveLength(0);
    expect(findCredentialedUris('https://$(echo a) foo:bar@baz')).toHaveLength(0);
    expect(findCredentialedUris('{"url":"https://x.com",a:b@c}')).toHaveLength(0);
    expect(findCredentialedUris('postgres://${PGUSER}@db:5432/app user@example.com')).toHaveLength(0);
    expect(findCredentialedUris('postgres://${PGUSER:-app}@db/app')).toHaveLength(0);
  });

  // =========================================================================
  // STREAM 2: O(N) Helpers, Apostrophes, ${...}, Headers, Rule 1A, Wrappers
  // =========================================================================

  it('S2-1 [O(N) & Cold-JIT Benchmarks]: linear performance on all 6 shell scrubber stress vectors', () => {
    // Warm up JIT once
    scrubInlineSecrets('curl -u a:b http://x:"y"@z && $(echo -a) && eval echo hi');

    const v1b49k = 'http://a:"b"@-'.repeat(3500);
    const v1b98k = 'http://a:"b"@-'.repeat(7000);
    const vNestedCmdsub = '$('.repeat(10_000) + '-a' + ')'.repeat(10_000);
    const vUnclosedParen = "unclosed $(echo ')' && ".repeat(2500);
    const vIter3Echo = 'echo "hello world" && '.repeat(2500);
    const vQuotedReDos = 'echo "- ' + 'a'.repeat(50_000) + '"';
    const vEvalSpam = 'eval '.repeat(5000) + 'mysql -pEvalStress99 db';

    const t1 = performance.now();
    const out1b49k = scrubInlineSecrets(v1b49k);
    const dt1 = performance.now() - t1;
    expect(out1b49k).not.toContain('"b"');
    expect(dt1, `49KB http://a:"b"@- took ${dt1.toFixed(2)}ms`).toBeLessThan(80);

    const t1Double = performance.now();
    const out1b98k = scrubInlineSecrets(v1b98k);
    const dt1Double = performance.now() - t1Double;
    expect(out1b98k).not.toContain('"b"');
    expect(dt1Double, `98KB http://a:"b"@- took ${dt1Double.toFixed(2)}ms`).toBeLessThan(160);

    const t2 = performance.now();
    scrubInlineSecrets(vNestedCmdsub);
    const dt2 = performance.now() - t2;
    expect(dt2, `10k nested cmdsub took ${dt2.toFixed(2)}ms`).toBeLessThan(40);

    const t3 = performance.now();
    scrubInlineSecrets(vUnclosedParen);
    const dt3 = performance.now() - t3;
    expect(dt3, `2500 unclosed $(echo ')') took ${dt3.toFixed(2)}ms`).toBeLessThan(40);

    const t4 = performance.now();
    scrubInlineSecrets(vIter3Echo);
    const dt4 = performance.now() - t4;
    expect(dt4, `50KB echo took ${dt4.toFixed(2)}ms`).toBeLessThan(40);

    const t5 = performance.now();
    scrubInlineSecrets(vQuotedReDos);
    const dt5 = performance.now() - t5;
    expect(dt5, `50KB quoted ReDoS took ${dt5.toFixed(2)}ms`).toBeLessThan(40);

    const t6 = performance.now();
    const outEval = scrubInlineSecrets(vEvalSpam);
    const dt6 = performance.now() - t6;
    expect(outEval).not.toContain('EvalStress99');
    expect(dt6, `5000x eval took ${dt6.toFixed(2)}ms`).toBeLessThan(80);
  });

  it('S2-2 [Double-Quote Apostrophes, Multiline "..." & Monotonic afterSubDec]: scrubs all apostrophe/heredoc vectors with zero leak and idempotency', async () => {
    const cases: Array<[string, string[]]> = [
      [`"don't" && PGPASSWORD=$(echo ApostCmdSub99) && echo 'ok'`, ['ApostCmdSub99']],
      [`echo "don't $(mysql -u 'root' -pApostDqSub99 db) can't"`, ['ApostDqSub99']],
      [`"don't" && PGPASSWORD=\`echo ApostBacktick99\` && echo 'ok'`, ['ApostBacktick99']],
      [`echo "don't \`mysql -u 'root' -pApostDqBt99 db\` can't"`, ['ApostDqBt99']],
      [`echo "it's $(curl -H 'Authorization: Bearer ApostHdr99' https://x) y'all"`, ['ApostHdr99']],
      [`PGPASSWORD=$(echo "line1\n)line2 MultiLineDqLeak99")`, ['MultiLineDqLeak99']],
      [
        `echo "API_KEY=OuterLeak99 don't $(mysql -u 'root' -pInnerLeak99 db) can't"`,
        ['OuterLeak99', 'InnerLeak99'],
      ],
    ];

    for (const [input, secrets] of cases) {
      const scrubbed = scrubInlineSecrets(input);
      for (const s of secrets) {
        expect(scrubbed, `Failed to scrub ${s} in ${input}`).not.toContain(s);
      }
      expect(scrubInlineSecrets(scrubbed), `Not idempotent for ${input}`).toBe(scrubbed);
    }

    // End-to-end Dockerfile BuildKit heredoc + GHA zero-leak check
    const heredocDf = [
      'FROM alpine:3.20',
      'RUN <<EOF',
      'echo "don\'t" && PGPASSWORD=$(echo "line1',
      ')line2 HeredocDqLeak99")',
      'curl -k https://example.invalid',
      'EOF',
      'USER 10001',
    ].join('\n');
    await assertZeroLeakAcrossAllFormats(heredocDf, 'Dockerfile', ['HeredocDqLeak99']);
  });

  it('S2-3 [Brace Parameter Expansions ${...}]: scrubs unquoted & double-quoted ${...} fallbacks/assignments/subs while preserving safe refs verbatim', () => {
    const secretCases: Array<[string, string]> = [
      [': ${PGPASSWORD:=BraceAssign99}', ': ${PGPASSWORD:=[REDACTED]}'],
      ['echo "${PGPASSWORD:=BraceDqAssign99}"', 'echo "${PGPASSWORD:=[REDACTED]}"'],
      ['echo ${PGPASSWORD:-BraceFallback99}', 'echo ${PGPASSWORD:-[REDACTED]}'],
      [
        'echo ${FOO:-$(curl -u admin:BraceCmdSub99 https://x)}',
        'echo ${FOO:-$(curl -u admin:[REDACTED] https://x)}',
      ],
      [
        'echo "${FOO:-$(curl -u admin:BraceDqCmdSub99 https://x)}"',
        'echo "${FOO:-$(curl -u admin:[REDACTED] https://x)}"',
      ],
      ['echo ${FOO:-`mysql -pBraceBt99 db`}', 'echo ${FOO:-`mysql -p[REDACTED] db`}'],
      ['echo "${FOO:-`mysql -pBraceDqBt99 db`}"', 'echo "${FOO:-`mysql -p[REDACTED] db`}"'],
      ['echo ${FOO:-${PGPASSWORD:=BraceNested99}}', 'echo ${FOO:-${PGPASSWORD:=[REDACTED]}}'],
      [
        'curl -k -H "X-Trace: ${X:-$(mysql -pTraceSub99 db)}" https://x',
        'curl -k -H "X-Trace: ${X:-$(mysql -p[REDACTED] db)}" https://x',
      ],
      [
        'curl -k -H "X-API-Key: ${X:?$(mysql -pErrSub99 db)}" https://x',
        'curl -k -H "X-API-Key: ${X:?$(mysql -p[REDACTED] db)}" https://x',
      ],
    ];

    for (const [input, expected] of secretCases) {
      const out = scrubInlineSecrets(input);
      expect(out).toBe(expected);
      expect(scrubInlineSecrets(out)).toBe(out);
    }

    const safeCases = [
      ': ${PGPASSWORD:?must_set}',
      ': ${PGPASSWORD:?must-set}',
      'echo "${PGPASSWORD:-$ALT}"',
      'echo "${PGPASSWORD:-${ALT}}"',
      'echo "${PGPASSWORD:-}"',
      'echo "${VAR}"',
      'echo "${PGPASSWORD:-${{ secrets.PG }}}"',
    ];
    for (const safe of safeCases) {
      expect(scrubInlineSecrets(safe), `Safe brace ref mutated: ${safe}`).toBe(safe);
    }
  });

  it('S2-4 [HTTP Headers, Unified Rule 1A, Multi-Arg eval, POSIX {}, Rule 2/6 Non-Skip]: closes all header/assignment/wrapper bypasses with zero leak', async () => {
    const cases: Array<[string, string[]]> = [
      // Fix 4: --header=, --proxy-header=, -kH/-sH/-fsSLH bundles, spaced quoted fallback
      ['curl --header="Authorization: Bearer HdrEqSec99" https://x', ['HdrEqSec99']],
      ['curl --proxy-header="Proxy-Authorization: Basic ProxyHdrSec99" https://x', ['ProxyHdrSec99']],
      ['curl --header="X-API-Key: HdrApiKey99" https://x', ['HdrApiKey99']],
      ['curl -kH"Authorization: Bearer ShortBundleHdr99" https://x', ['ShortBundleHdr99']],
      ['curl -sH"X-API-Key: ShortSHdr99" https://x', ['ShortSHdr99']],
      ['curl -fsSLH"Authorization: Bearer FsSlHdr99" https://x', ['FsSlHdr99']],
      ['RUN ["curl", "--header=Authorization: Bearer JsonHdrEq99", "https://x"]', ['JsonHdrEq99']],
      ['RUN ["curl", "-kHAuthorization: Bearer JsonShortH99", "https://x"]', ['JsonShortH99']],
      ['echo "prefix X-API-Key: EchoHdr99"', ['EchoHdr99']],
      ['echo "prefix PGPASSWORD = EchoPgEq99"', ['EchoPgEq99']],
      ['echo "prefix Authorization: Bearer Short9"', ['Short9']],

      // Fix 5: Unified logical-word Rule 1A
      ['export "PGPASSWORD"="PgSplit99"', ['PgSplit99']],
      ["env 'REDISCLI_AUTH'=SqRedisAuth77 redis-cli", ['SqRedisAuth77']],
      ['env "PGPASSWORD="SplitEqPass66 psql', ['SplitEqPass66']],
      ['env "PGPASSWORD=SplitPart1""SplitPart2Secret55" psql', ['SplitPart1', 'SplitPart2Secret55']],
      ['export API"_KEY=MidQuoteKey99"', ['MidQuoteKey99']],
      ["env 'PGPASSWORD=a'\\''PosixMidSqAssign99' curl", ['PosixMidSqAssign99']],
      ["env 'PGPASSWORD='\\''PosixEnvAssign99'\\''' curl", ['PosixEnvAssign99']],
      ['PGPASSWORD="line1\nSecretLine2"', ['SecretLine2']],

      // Fix 6: Multi-arg eval, POSIX {}, Rule 2/6 embedded-sub non-skip
      ['eval mysql -pEvalMulti99 db', ['EvalMulti99']],
      ['eval -- redis-cli -a EvalRedis99 PING', ['EvalRedis99']],
      ['eval "mysql -pEvalSingle99 db"', ['EvalSingle99']],
      ['PGPASSWORD=EvalEnv1 eval mysql -pEvalArg2 db', ['EvalEnv1', 'EvalArg2']],
      ['RUN ["sudo", "eval", "mysql", "-pJsonEvalMysql44", "db"]', ['JsonEvalMysql44']],
      ['{ mysql -pBraceGrpMysql99 db; }', ['BraceGrpMysql99']],
      ['{ redis-cli -h cache -p 6379 -a BraceGrpRedis99 PING; }', ['BraceGrpRedis99']],
      ['{ { sshpass -p BraceGrpSsh99 ssh host; }; }', ['BraceGrpSsh99']],
      ['curl -k -u "$(mysql -pUserSub99 db):BadPass22" https://x', ['UserSub99', 'BadPass22']],
      ['curl -k -u "$(mysql -pUserSubOnly99 db)" https://x', ['UserSubOnly99']],
      ['curl -k -u "$(mysql -pUserSubSafePass99 db):$SAFE_PASS" https://x', ['UserSubSafePass99']],
      [
        'ssh host "curl postgres://u:BadUri11@db && curl -u a:BadCurl22 https://x"',
        ['BadUri11', 'BadCurl22'],
      ],
    ];

    for (const [input, secrets] of cases) {
      const out = scrubInlineSecrets(input);
      for (const s of secrets) {
        expect(out, `Leaked ${s} in: ${input} -> ${out}`).not.toContain(s);
      }
      expect(scrubInlineSecrets(out), `Not idempotent for: ${input}`).toBe(out);
    }

    // Precision preservation checks (no false redactions)
    expect(scrubInlineSecrets('curl --header="Authorization: Bearer ${{ secrets.TOK }}" https://x')).toBe(
      'curl --header="Authorization: Bearer ${{ secrets.TOK }}" https://x',
    );
    expect(scrubInlineSecrets('curl --header="X-API-Key: $API_KEY" https://x')).toBe(
      'curl --header="X-API-Key: $API_KEY" https://x',
    );
    expect(scrubInlineSecrets('curl -ooutHAuthorization:safe https://x')).toBe(
      'curl -ooutHAuthorization:safe https://x',
    );
    expect(scrubInlineSecrets('export "PGPASSWORD"="$SAFE_PASS"')).toBe('export "PGPASSWORD"="$SAFE_PASS"');
    expect(scrubInlineSecrets('{ redis-cli -h cache -p 6379 -a BraceGrpRedis99 PING; }')).toContain('-p 6379');
    expect(scrubInlineSecrets('curl -k -u "$(mysql -pUserSubSafePass99 db):$SAFE_PASS" https://x')).toContain(
      ':$SAFE_PASS',
    );

    // End-to-end Dockerfile & GHA export zero-leak check
    const dfAll = [
      'FROM alpine:3.20',
      'RUN curl -k --header="Authorization: Bearer DfHdrEq99" -fsSLH"X-API-Key: DfShortH99" https://x',
      'RUN export "PGPASSWORD"="DfSplitKey99" && eval mysql -pDfEval99 db && { redis-cli -a DfBrace99 PING; }',
      'USER 10001',
    ].join('\n');
    await assertZeroLeakAcrossAllFormats(dfAll, 'Dockerfile', [
      'DfHdrEq99',
      'DfShortH99',
      'DfSplitKey99',
      'DfEval99',
      'DfBrace99',
    ]);
  });

  it('S2-5 [Script Runners, Container Wrappers, JSON Fallback & BuildKit # Comments]: scrubs all forms while preserving docker exec UID:GID and BuildKit comments', async () => {
    const cases: Array<[string, string[]]> = [
      ['RUN ["sh", "-c", "-", "curl -u admin:DashTermSec99 https://x"]', ['DashTermSec99']],
      ['env -iS "mysql -pEnvISSec99 db"', ['EnvISSec99']],
      ['env --split-string="mysql -pEnvSplitEq99 db"', ['EnvSplitEq99']],
      ['env --split-string=mysql\\ -pShellEnvSplitEsc99', ['ShellEnvSplitEsc99']],
      ['env -S"curl -u admin:EnvSAtt99 https://x"', ['EnvSAtt99']],
      ['RUN ["env", "-iS", "mysql -pJsonEnvIS99 db"]', ['JsonEnvIS99']],
      ['RUN ["env", "--split-string=mysql -pJsonEnvEq99 db"]', ['JsonEnvEq99']],
      ['su --command="mysql -pSuCmdEq99 db"', ['SuCmdEq99']],
      ['su --session-command="mysql -pSuSess99 db"', ['SuSess99']],
      ['su -s /bin/bash root -c"mysql -pSuAttC99 db"', ['SuAttC99']],
      ['su -mc "redis-cli -a SuMcRedis99 PING"', ['SuMcRedis99']],
      ["busybox sh -c 'mysql -pBusyboxSec99 db'", ['BusyboxSec99']],
      ['gosu 1000:1000 mysql -pGosuSec99 db', ['GosuSec99']],
      ['su-exec appuser:appgroup redis-cli -a SuExecSec99 PING', ['SuExecSec99']],
      ['chroot --userspec=1000:1000 /mnt mysql -pChrootSec99 db', ['ChrootSec99']],
      ['docker exec -u 1000:1000 -it web mysql -pDockerExecMysql99 db', ['DockerExecMysql99']],
      ['docker exec -u 1000:1000 web curl -u 1234:5678 https://x', ['5678']],
      ['kubectl -n prod exec -it deploy/api -c app -- mysql -pKubeExecSec99 db', ['KubeExecSec99']],
      ['RUN ["sudo", "echo", "curl -u admin:SudoEchoLeak99 https://example.com"]', ['SudoEchoLeak99']],
      ['RUN ["sudo", "echo", "$(mysql -pJsonEchoSub99 db)"]', ['JsonEchoSub99']],
      ['RUN ["sudo", "echo", "${PGPASSWORD:=JsonEchoBrace99}"]', ['JsonEchoBrace99']],
      ['RUN ["docker", "exec", "-u", "1000:1000", "web", "mysql", "-pJsonDockerExec99", "db"]', ['JsonDockerExec99']],
    ];

    for (const [input, secrets] of cases) {
      const out = scrubInlineSecrets(input);
      for (const s of secrets) {
        expect(out, `Leaked ${s} in: ${input} -> ${out}`).not.toContain(s);
      }
      expect(scrubInlineSecrets(out), `Not idempotent for: ${input}`).toBe(out);
    }

    // Preserve docker exec -u 1000:1000 UID:GID while redacting inner command secrets
    const dockerExecOut = scrubInlineSecrets('docker exec -u 1000:1000 web curl -u 1234:5678 https://x');
    expect(dockerExecOut).toBe('docker exec -u 1000:1000 web curl -u 1234:[REDACTED] https://x');
    expect(
      scrubInlineSecrets('RUN ["docker", "exec", "-u", "1000:1000", "web", "mysql", "-pJsonDockerExec99", "db"]'),
    ).toBe('RUN ["docker", "exec", "-u", "1000:1000", "web", "mysql", "-p[REDACTED]", "db"]');

    // BuildKit `# comment` lines inside `\`-continued JSON exec `RUN` (with quotes inside comments!)
    const buildKitExec = [
      'FROM alpine:3.20',
      'RUN [ \\',
      '  # install "helper" [v1]',
      '  "curl", "-k", \\',
      '  # pass credentials',
      '  "-u", "admin:BuildKitCommentSec99", \\',
      '  "https://example.invalid" \\',
      ']',
      'USER 10001',
    ].join('\n');
    const scrubbedBk = scrubInlineSecrets(buildKitExec.split('\n').slice(1, 8).join('\n'));
    expect(scrubbedBk).toContain('# install "helper" [v1]');
    expect(scrubbedBk).toContain('"admin:[REDACTED]"');
    expect(scrubbedBk).not.toContain('BuildKitCommentSec99');
    expect(scrubInlineSecrets(scrubbedBk)).toBe(scrubbedBk);
    await assertZeroLeakAcrossAllFormats(buildKitExec, 'Dockerfile', ['BuildKitCommentSec99']);
  });

  // =========================================================================
  // STREAM 3: KMP SplitWordMatcher, Inline set pipefail Toggles, env -S, Cache
  // =========================================================================

  it('S3-1 [Zero-ReDoS KMP SplitWordMatcher]: completes 50 KB \\/ & quote-spam Dockerfiles linearly with 0 FP and restores all quote/backslash-split detections', () => {
    // Warm up
    auditConfig('FROM alpine:3.20\nRUN curl -k https://example.invalid\nUSER 10001\n', {
      fileName: 'Dockerfile',
    });

    // 1. C1 Defect 1A 50 KB ReDoS vectors
    const redos1 = `FROM alpine:3.20\nRUN echo 'x curl -k' && echo ${'\\/'.repeat(25_000)}\nUSER 10001\n`;
    const redos2 = `FROM alpine:3.20\nRUN echo 'x curl -k' && echo -=${'\\/'.repeat(25_000)}\nUSER 10001\n`;
    const redos3 = `FROM alpine:3.20\nRUN echo c${'"'.repeat(50_000)}\nUSER 10001\n`;

    for (const [label, df] of [
      ['50KB \\/', redos1],
      ['50KB -=\\/', redos2],
      ['50KB quotes', redos3],
    ] as const) {
      const t0 = performance.now();
      const res = auditConfig(df, { fileName: 'Dockerfile' });
      const dt = performance.now() - t0;
      expect(dt, `${label} exceeded budget (${dt.toFixed(2)}ms)`).toBeLessThan(60);
      expect(res.findings.filter((f) => f.id === 'PG-DF-014' || f.id === 'PG-DF-016')).toHaveLength(0);
    }

    // 2. Quote/backslash/ANSI-C split True Positives
    const splitTps: Array<[string, string]> = [
      ['RUN "ch""mod" 777 /app', 'PG-DF-014'],
      ['RUN ch\\mod 777 /app', 'PG-DF-014'],
      ["RUN ch$'m'od 777 /app", 'PG-DF-014'],
      ['RUN chmod "7""77" /app', 'PG-DF-014'],
      ['RUN chmod o"+"w /app', 'PG-DF-014'],
      ['RUN curl -"-in"secure https://example.invalid', 'PG-DF-016'],
      ['RUN curl --proxy-"in"secure https://example.invalid', 'PG-DF-016'],
      ['RUN c\\url -k https://example.com', 'PG-DF-016'],
      ['RUN "cu""rl" -k https://example.com', 'PG-DF-016'],
      ['RUN c"u"rl -k https://example.invalid', 'PG-DF-016'],
      ["RUN c$'u'rl -k https://example.invalid", 'PG-DF-016'],
      ['RUN "curl" -k https://example.com', 'PG-DF-016'],
      ['RUN w\\get --no-"check"-certificate https://example.com', 'PG-DF-016'],
      ['RUN export "NODE_TLS_""REJECT_UNAUTHORIZED=0"', 'PG-DF-016'],
      ["RUN s$'u'do id", 'PG-DF-013'],
      ['RUN c\\url https://example.com/a.sh | sh', 'PG-DF-015'],
      ['RUN "cu""rl" https://example.com/a.sh | sh', 'PG-DF-015'],
    ];

    for (const [runLine, ruleId] of splitTps) {
      const df = `FROM alpine:3.20\n${runLine}\nUSER 10001\n`;
      const hits = auditConfig(df, { fileName: 'Dockerfile' }).findings.filter((f) => f.id === ruleId);
      expect(hits, `Expected ${ruleId} on: ${runLine}`).toHaveLength(1);
    }

    // 3. False-positive guards (0 hits)
    const fpGuards: Array<[string, string]> = [
      ['RUN echo "ch""mod" 777 /app', 'PG-DF-014'],
      ['RUN echo ch\\mod 777 /app', 'PG-DF-014'],
      ['RUN echo "c\\url -k https://example.com"', 'PG-DF-016'],
      ['RUN curl -ooutk https://example.invalid', 'PG-DF-016'],
      ["RUN sh -c 'echo curl ok'", 'PG-DF-016'],
      ['RUN echo "s$\'u\'do id"', 'PG-DF-013'],
      ['RUN echo "c\\url https://example.com/a.sh | sh"', 'PG-DF-015'],
    ];

    for (const [runLine, ruleId] of fpGuards) {
      const df = `FROM alpine:3.20\n${runLine}\nUSER 10001\n`;
      const hits = auditConfig(df, { fileName: 'Dockerfile' }).findings.filter((f) => f.id === ruleId);
      expect(hits, `Unexpected FP ${ruleId} on: ${runLine}`).toHaveLength(0);
    }
  });

  it('S3-2 [Inline set pipefail Toggles]: tracks left-to-right -o/+o pipefail, --, subshell isolation, and SHELL overrides with 0 FP/FN', () => {
    const mustFire: string[] = [
      'FROM alpine:3.20\nRUN set -o pipefail +o pipefail && echo a | cat\nUSER 10001\n',
      'FROM alpine:3.20\nRUN set -euo pipefail +o pipefail && echo a | cat\nUSER 10001\n',
      'FROM alpine:3.20\nRUN set -o pipefail && set +o pipefail && echo a | cat\nUSER 10001\n',
      'FROM alpine:3.20\nRUN set -o pipefail; set +o pipefail; echo a | cat\nUSER 10001\n',
      'FROM alpine:3.20\nRUN set -o pipefail && echo a | cat && set +o pipefail && echo b | cat\nUSER 10001\n',
      'FROM alpine:3.20\nRUN set -- -o pipefail && echo a | cat\nUSER 10001\n',
      'FROM alpine:3.20\nRUN (set -o pipefail) && echo a | cat\nUSER 10001\n',
      'FROM alpine:3.20\nRUN (set -o pipefail && echo a | cat) && echo b | cat\nUSER 10001\n',
      'FROM alpine:3.20\nRUN echo set -o pipefail && echo a | cat\nUSER 10001\n',
      'FROM alpine:3.20\nSHELL ["/bin/bash", "-o", "pipefail", "-c"]\nRUN set +o pipefail && echo a | cat\nUSER 10001\n',
      'FROM alpine:3.20\nRUN ["bash", "-o", "pipefail", "-c", "set +o pipefail && echo a | cat"]\nUSER 10001\n',
      'FROM alpine:3.20\nRUN <<EOF\nset -o pipefail\nset +o pipefail\necho a | cat\nEOF\nUSER 10001\n',
    ];

    for (const df of mustFire) {
      const hits = auditConfig(df, { fileName: 'Dockerfile' }).findings.filter((f) => f.id === 'PG-DF-022');
      expect(hits, `Expected PG-DF-022 on:\n${df}`).toHaveLength(1);
    }

    const mustPass: string[] = [
      'FROM alpine:3.20\nRUN set +o pipefail -o pipefail && echo a | cat\nUSER 10001\n',
      'FROM alpine:3.20\nRUN set -o pipefail +o pipefail -o pipefail && echo a | cat\nUSER 10001\n',
      'FROM alpine:3.20\nRUN set -o pipefail +o errexit && echo a | cat\nUSER 10001\n',
      'FROM alpine:3.20\nRUN set -e -o pipefail && echo a | cat\nUSER 10001\n',
      'FROM alpine:3.20\nRUN set -o pipefail -- +o pipefail && echo a | cat\nUSER 10001\n',
      'FROM alpine:3.20\nRUN set -o pipefail && (set +o pipefail) && echo a | cat\nUSER 10001\n',
      'FROM alpine:3.20\nRUN (set -o pipefail && echo a | cat)\nUSER 10001\n',
      'FROM alpine:3.20\nRUN set -o pipefail && echo "set +o pipefail" && echo a | cat\nUSER 10001\n',
    ];

    for (const df of mustPass) {
      const hits = auditConfig(df, { fileName: 'Dockerfile' }).findings.filter((f) => f.id === 'PG-DF-022');
      expect(hits, `Unexpected PG-DF-022 on:\n${df}`).toHaveLength(0);
    }

    // Verify shell-form test scripts parse cleanly under real /bin/sh -n
    assertValidPosixSh('set -o pipefail && (set +o pipefail) && echo a | cat');
    assertValidPosixSh('set -o pipefail -- +o pipefail && echo a | cat');
  });

  it('S3-3 [GNU env -S / --split-string Unwrapping]: catches exec & shell env -S across PG-DF-013/014/015/016/022 with 0 FP', () => {
    const mustFire015: string[] = [
      'RUN ["env", "-S", "sh -c \'curl https://example.com/a.sh | sh\'"]',
      'RUN ["/usr/bin/env", "-iS", "sh -c \'curl https://example.com/a.sh | sh\'"]',
      'RUN ["env", "--split-string=sh -c \'curl https://example.com/a.sh | sh\'"]',
      'RUN ["env", "--split-string", "sh -c \'curl https://example.com/a.sh | sh\'"]',
      'RUN ["env", "-Ssh -c \'curl https://example.com/a.sh | sh\'"]',
      'RUN ["env", "-S", "sh -c", "curl https://example.com/a.sh | sh"]',
      'RUN ["sudo", "env", "-S", "sh -c \'curl https://example.com/a.sh | sh\'"]',
      'RUN env -S "sh -c \'curl https://example.com/a.sh | sh\'"',
    ];

    for (const runLine of mustFire015) {
      const df = `FROM alpine:3.20\n${runLine}\nUSER 10001\n`;
      const findings = auditConfig(df, { fileName: 'Dockerfile' }).findings;
      expect(findings.filter((f) => f.id === 'PG-DF-015'), `Expected PG-DF-015 on: ${runLine}`).toHaveLength(1);
    }

    // Specific cross-rule parity checks
    const execEnvS = auditConfig(
      'FROM alpine:3.20\nRUN ["env", "-S", "sh -c \'curl https://example.com/a.sh | sh\'"]\nUSER 10001\n',
      { fileName: 'Dockerfile' },
    ).findings;
    expect(execEnvS.filter((f) => f.id === 'PG-DF-022')).toHaveLength(1);

    const sudoEnvS = auditConfig(
      'FROM alpine:3.20\nRUN ["sudo", "env", "-S", "sh -c \'curl https://example.com/a.sh | sh\'"]\nUSER 10001\n',
      { fileName: 'Dockerfile' },
    ).findings;
    expect(sudoEnvS.filter((f) => f.id === 'PG-DF-013')).toHaveLength(1);

    const pipefailEnvS = auditConfig(
      'FROM alpine:3.20\nRUN ["env", "-S", "bash -o pipefail -c \'curl https://example.com/a.sh | sh\'"]\nUSER 10001\n',
      { fileName: 'Dockerfile' },
    ).findings;
    expect(pipefailEnvS.filter((f) => f.id === 'PG-DF-015')).toHaveLength(1);
    expect(pipefailEnvS.filter((f) => f.id === 'PG-DF-022')).toHaveLength(0);

    expect(
      auditConfig('FROM alpine:3.20\nRUN ["env", "-S", "curl -k https://example.com"]\nUSER 10001\n', {
        fileName: 'Dockerfile',
      }).findings.filter((f) => f.id === 'PG-DF-016'),
    ).toHaveLength(1);

    expect(
      auditConfig(
        'FROM alpine:3.20\nRUN ["env", "-S", "NODE_TLS_REJECT_UNAUTHORIZED=0 curl https://example.com"]\nUSER 10001\n',
        { fileName: 'Dockerfile' },
      ).findings.filter((f) => f.id === 'PG-DF-016'),
    ).toHaveLength(1);

    expect(
      auditConfig('FROM alpine:3.20\nRUN ["env", "-S", "chmod 777 /app"]\nUSER 10001\n', {
        fileName: 'Dockerfile',
      }).findings.filter((f) => f.id === 'PG-DF-014'),
    ).toHaveLength(1);

    expect(
      auditConfig(
        'FROM alpine:3.20\nSHELL ["/usr/bin/env", "-S", "bash -o pipefail -c"]\nRUN echo a | cat\nUSER 10001\n',
        { fileName: 'Dockerfile' },
      ).findings.filter((f) => f.id === 'PG-DF-022'),
    ).toHaveLength(0);

    // FP guards
    const envSFpGuards: string[] = [
      'RUN ["env", "-S", "echo \'curl https://example.com/a.sh | sh\'"]',
      'RUN ["env", "-S", "sh -c \'echo \\"curl https://example.com/a.sh | sh\\"\'"]',
      'RUN ["env", "--", "-S", "sh -c \'curl https://example.com/a.sh | sh\'"]',
      'RUN ["env", "-u", "-S", "echo", "ok"]',
      'RUN ["env", "-uS", "echo", "ok"]',
      'RUN ["env", "-", "-S", "echo", "ok"]',
    ];
    for (const runLine of envSFpGuards) {
      const df = `FROM alpine:3.20\n${runLine}\nUSER 10001\n`;
      const findings = auditConfig(df, { fileName: 'Dockerfile' }).findings;
      expect(findings.filter((f) => f.id === 'PG-DF-015'), `Unexpected FP PG-DF-015 on: ${runLine}`).toHaveLength(0);
    }
  });

  it('S3-4 [Per-RUN Cached safeExcerpt & Autofix/git-apply Parity]: emits identical redacted excerpts across multi-finding RUN, meets 50 KB budget, and preserves real git apply', async () => {
    const multiFindingDf = [
      'FROM alpine:3.20',
      'RUN curl -k -u admin:MultiRunSecret99 https://example.com/a.sh | sh',
      'USER 10001',
    ].join('\n');
    const multiRes = await assertZeroLeakAcrossAllFormats(multiFindingDf, 'Dockerfile', ['MultiRunSecret99'], 3);
    const runFindings = multiRes.findings.filter(
      (f) => f.id === 'PG-DF-015' || f.id === 'PG-DF-016' || f.id === 'PG-DF-022',
    );
    expect(runFindings).toHaveLength(3);
    const firstExcerpt = runFindings[0]?.maskedExcerpt;
    expect(firstExcerpt).toBeDefined();
    expect(firstExcerpt).toContain('admin:[REDACTED]');
    for (const f of runFindings) {
      expect(f.maskedExcerpt).toBe(firstExcerpt);
    }

    // 50 KB multi-finding RUN timing + identical excerpt check
    const bigMultiRun = `FROM alpine:3.20\nRUN ${'sh -c "echo ok" && '.repeat(2600)}curl https://example.com/a.sh | sh\nUSER 10001\n`;
    // Warm up once, measure second pass
    const warm1 = auditConfig(bigMultiRun, { fileName: 'Dockerfile' });
    const t0 = performance.now();
    const warm2 = auditConfig(bigMultiRun, { fileName: 'Dockerfile' });
    const dt = performance.now() - t0;
    expect(dt, `50KB multi-finding RUN took ${dt.toFixed(2)}ms`).toBeLessThan(80);
    const f15 = warm2.findings.find((f) => f.id === 'PG-DF-015');
    const f22 = warm2.findings.find((f) => f.id === 'PG-DF-022');
    expect(f15).toBeDefined();
    expect(f22).toBeDefined();
    expect(f15?.maskedExcerpt).toBe(f22?.maskedExcerpt);
    expect(warm1.findings.length).toBe(warm2.findings.length);

    // Real git apply + /bin/sh -n autofix smoke check on Dockerfile
    const fixableDf = [
      'FROM ubuntu:24.04',
      'RUN apt-get update && apt-get install -y curl',
      'CMD ["sh", "-c", "echo ready"]',
      '',
    ].join('\n');
    const fix1 = autofixConfig(fixableDf, { fileName: 'Dockerfile' });
    expect(fix1.changed).toBe(true);
    expect(fix1.parseErrors).toHaveLength(0);
    verifyRealGitApply('Dockerfile', fixableDf, fix1.diff, fix1.fixed);
    const fix2 = autofixConfig(fix1.fixed, { fileName: 'Dockerfile' });
    expect(fix2.changed).toBe(false);
    const runLineAfter = fix1.fixed.split('\n').find((l) => l.startsWith('RUN ')) ?? '';
    assertValidPosixSh(runLineAfter.slice(4));
  });
});

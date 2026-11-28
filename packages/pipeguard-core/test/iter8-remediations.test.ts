import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { describe, expect, it } from 'vitest';
import { auditConfig } from '../src/audit.js';
import { autofixConfig } from '../src/autofix/index.js';
import { createBaseline } from '../src/baseline.js';
import { applyPolicy, parsePolicy } from '../src/policy.js';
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
  isSafeUriPassword,
  scrubCredentialedUris,
} from '../src/shared/secrets.js';

async function assertZeroLeakAcrossAllFormats(
  content: string,
  fileName: string,
  secrets: readonly string[],
  expectedMinFindings = 1,
): Promise<ReturnType<typeof auditConfig>> {
  const result = auditConfig(content, { fileName });
  expect(result.findings.length, `Expected >= ${expectedMinFindings} finding(s) for ${fileName}`).toBeGreaterThanOrEqual(
    expectedMinFindings,
  );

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
  const dir = mkdtempSync(join(tmpdir(), 'pg-iter8-git-'));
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

describe('Milestone M3 Iteration 8 — Nested URIs, Quote-Scope Splitters, Complete Scrubber Hardening, Policy Alias & O(N) Stability', () => {
  // =========================================================================
  // ITEM 1: Nested Credentialed URIs Inside Safe ${VAR:?...} / ${{ ... }} & Overlapping Window Reuse
  // =========================================================================

  it('Item 1a [Nested Credentialed URIs Across All 4 Engines]: detects and scrubs URIs inside ${VAR:?...} and ${{ ... }} while keeping benign URLs safe', async () => {
    const nestedCases: Array<{ uri: string; secret: string }> = [
      { uri: 'postgres://app:${PGPASS:?http://u:ErrUriLeak99@h}@db/app', secret: 'ErrUriLeak99' },
      { uri: 'postgres://app:${PGPASS:?see http://u:ErrUriSpaced99@h}@db/app', secret: 'ErrUriSpaced99' },
      { uri: "postgres://app:${{ secrets.X || 'http://u:GhaInnerUri99@h' }}@db/app", secret: 'GhaInnerUri99' },
      { uri: "postgres://user:${{ 'http://admin:GhaExprUri99@internal' }}@db/app", secret: 'GhaExprUri99' },
    ];

    for (const { uri, secret } of nestedCases) {
      expect(detectProviderSecretInText(uri), `detectProviderSecretInText missed ${secret}`).not.toBeNull();
      expect(detectHardcodedSecret('DATABASE_URL', uri), `detectHardcodedSecret missed ${secret}`).not.toBeNull();
      const scrubbed = scrubCredentialedUris(uri);
      expect(scrubbed, `scrubCredentialedUris leaked ${secret}`).not.toContain(secret);
      expect(scrubbed).toContain('[REDACTED]');

      const pwdSlice = uri.slice(uri.indexOf(':', 11) + 1, uri.lastIndexOf('@'));
      expect(isSafeUriPassword(pwdSlice), `isSafeUriPassword wrongly accepted ${secret}`).toBe(false);

      // 1. Dockerfile (PG-DF-004)
      const df = `FROM alpine:3.20\nENV DATABASE_URL="${uri}"\nUSER 10001\n`;
      const dfRes = await assertZeroLeakAcrossAllFormats(df, 'Dockerfile', [secret], 1);
      expect(dfRes.findings.some((f) => f.id === 'PG-DF-004')).toBe(true);

      // 2. Docker Compose (PG-DC-006)
      const dc = `services:\n  app:\n    image: alpine:3.20\n    environment:\n      DATABASE_URL: "${uri}"\n`;
      const dcRes = await assertZeroLeakAcrossAllFormats(dc, 'docker-compose.yml', [secret], 1);
      expect(dcRes.findings.some((f) => f.id === 'PG-DC-006')).toBe(true);

      // 3. GitHub Actions (PG-GHA-010)
      const gha = [
        'name: CI',
        'on: push',
        'permissions: { contents: read }',
        'env:',
        `  DATABASE_URL: "${uri}"`,
        'jobs:',
        '  build:',
        '    runs-on: ubuntu-latest',
        '    timeout-minutes: 10',
        '    steps:',
        '      - run: echo ok',
      ].join('\n');
      const ghaRes = await assertZeroLeakAcrossAllFormats(gha, '.github/workflows/ci.yml', [secret], 1);
      expect(ghaRes.findings.some((f) => f.id === 'PG-GHA-010')).toBe(true);

      // 4. Kubernetes (PG-K8S-017)
      const k8s = [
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
        `          value: "${uri}"`,
      ].join('\n');
      const k8sRes = await assertZeroLeakAcrossAllFormats(k8s, 'pod.yaml', [secret], 1);
      expect(k8sRes.findings.some((f) => f.id === 'PG-K8S-017')).toBe(true);

      // Inline shell / JSON exec scrubbing (zero leak, zero duplicate corruption)
      const inlineCmd = `RUN curl -k "${uri}"`;
      const inlineScrubbed = scrubInlineSecrets(inlineCmd);
      expect(inlineScrubbed).not.toContain(secret);
      const jsonCmd = `RUN ["curl", "-k", "${uri}"]`;
      const jsonScrubbed = scrubInlineSecrets(jsonCmd);
      expect(jsonScrubbed).not.toContain(secret);
      expect(jsonScrubbed).toContain('@db/app"');
    }

    // Benign URIs with zero credentials in error message / template expression MUST remain 0 FP
    const benignUris = [
      'postgres://app:${PGPASS:?must_set}@db/app',
      'postgres://app:${PGPASS:?see https://docs.example.com}@db/app',
      'postgres://app:${PGPASS:?see https://docs.example.com:8443/help}@db/app',
      "postgres://app:${{ secrets.X || 'https://docs.example.com' }}@db/app",
    ];
    for (const safeUri of benignUris) {
      expect(detectProviderSecretInText(safeUri)).toBeNull();
      expect(detectHardcodedSecret('DATABASE_URL', safeUri)).toBeNull();
      expect(scrubCredentialedUris(safeUri)).toBe(safeUri);
      const df = `FROM alpine:3.20\nENV DATABASE_URL="${safeUri}"\nUSER 10001\n`;
      expect(auditConfig(df, { fileName: 'Dockerfile' }).findings.filter((f) => f.id === 'PG-DF-004')).toHaveLength(0);
    }
  });

  it('Item 1b [Overlapping URI Window Reuse]: meets strict O(N) budgets on v7 and packed 50 KB URI windows', () => {
    const v7 = 'postgres://a:${'.repeat(3_500) + '}@';
    const packedA = ('http://a:${'.repeat(45) + '}@ ').repeat(100);
    const packedB = ('http://:${ '.repeat(45) + '}@ ').repeat(100);

    // Warm up JIT across Sparkplug/Maglev so tier-up pauses do not distort 2-vCPU parallel Vitest runs
    findCredentialedUris(packedA);
    findCredentialedUris(packedA);
    detectProviderSecretInText(v7);

    const tV7 = performance.now();
    detectProviderSecretInText(v7);
    scrubCredentialedUris(v7);
    findCredentialedUris(v7);
    const dtV7 = performance.now() - tV7;
    expect(dtV7, `v7 (3 calls) took ${dtV7.toFixed(2)}ms`).toBeLessThan(10);

    const tA = performance.now();
    const resA = findCredentialedUris(packedA);
    const dtA = performance.now() - tA;
    expect(resA).toHaveLength(100);
    expect(dtA, `packed http://a:\${ x45x100 took ${dtA.toFixed(2)}ms`).toBeLessThan(15);

    const tB = performance.now();
    const resB = findCredentialedUris(packedB);
    const dtB = performance.now() - tB;
    expect(resB).toHaveLength(100);
    expect(dtB, `packed http://:\${ x45x100 took ${dtB.toFixed(2)}ms`).toBeLessThan(15);
  });

  // =========================================================================
  // ITEM 2: Nested "$(echo "don't")" Quote-Splitter & bigMultiRun Optimization
  // =========================================================================

  it('Item 2a [Nested "$(echo "don\'t")" Quote-Splitter]: fires all 5 Dockerfile shell RUN rules on valid POSIX nested double-quoted substitutions', () => {
    const cases: Array<{ ruleId: string; runLine: string; shellCheck: string }> = [
      {
        ruleId: 'PG-DF-013',
        runLine: `RUN echo "$(echo "don't")" && sudo echo hi`,
        shellCheck: `echo "$(echo "don't")" && sudo echo hi`,
      },
      {
        ruleId: 'PG-DF-014',
        runLine: `RUN echo "$(echo "don't")" && chmod 777 /app`,
        shellCheck: `echo "$(echo "don't")" && chmod 777 /app`,
      },
      {
        ruleId: 'PG-DF-015',
        runLine: `RUN echo "$(echo "don't")" && curl https://example.com/a.sh | sh`,
        shellCheck: `echo "$(echo "don't")" && curl https://example.com/a.sh | sh`,
      },
      {
        ruleId: 'PG-DF-016',
        runLine: `RUN echo "$(echo "don't")" && curl -k https://example.com`,
        shellCheck: `echo "$(echo "don't")" && curl -k https://example.com`,
      },
      {
        ruleId: 'PG-DF-016',
        runLine: `RUN curl "$(echo "don't")" -k https://example.com`,
        shellCheck: `curl "$(echo "don't")" -k https://example.com`,
      },
      {
        ruleId: 'PG-DF-022',
        runLine: `RUN echo "$(echo "don't")" && echo a | cat`,
        shellCheck: `echo "$(echo "don't")" && echo a | cat`,
      },
    ];

    for (const c of cases) {
      assertValidPosixSh(c.shellCheck);
      const df = `FROM alpine:3.20\n${c.runLine}\nUSER 10001\n`;
      const findings = auditConfig(df, { fileName: 'Dockerfile' }).findings;
      expect(
        findings.some((f) => f.id === c.ruleId),
        `Expected ${c.ruleId} on: ${c.runLine}`,
      ).toBe(true);
    }
  });

  it('Item 2b [bigMultiRun & KMP Anchor Fast-Path]: meets < 40 ms warm budget on 52 KB bigMultiRun with zero split-word false negatives', () => {
    const bigMultiRun = `FROM alpine:3.20\nRUN ${'sh -c "echo ok" && '.repeat(2600)}curl https://example.com/a.sh | sh\nUSER 10001\n`;
    const warm1 = auditConfig(bigMultiRun, { fileName: 'Dockerfile' });
    const t0 = performance.now();
    const warm2 = auditConfig(bigMultiRun, { fileName: 'Dockerfile' });
    const dt = performance.now() - t0;
    expect(dt, `bigMultiRun warm pass took ${dt.toFixed(2)}ms`).toBeLessThan(40);
    const f15 = warm2.findings.find((f) => f.id === 'PG-DF-015');
    const f22 = warm2.findings.find((f) => f.id === 'PG-DF-022');
    expect(f15).toBeDefined();
    expect(f22).toBeDefined();
    expect(f15?.maskedExcerpt).toBe(f22?.maskedExcerpt);
    expect(warm1.findings.length).toBe(warm2.findings.length);

    // Split-word KMP soundness checks after adding anchor pre-filters
    const splitChecks: Array<[string, string]> = [
      ['PG-DF-013', `RUN s$'u'do echo hi`],
      ['PG-DF-014', `RUN "ch""mod" 777 /app`],
      ['PG-DF-016', `RUN c\\url -k https://example.com`],
      ['PG-DF-016', `RUN w\\get --no-"check"-certificate https://example.com`],
    ];
    for (const [ruleId, runLine] of splitChecks) {
      const df = `FROM alpine:3.20\n${runLine}\nUSER 10001\n`;
      expect(auditConfig(df, { fileName: 'Dockerfile' }).findings.some((f) => f.id === ruleId)).toBe(true);
    }
  });

  // =========================================================================
  // ITEM 3: Quoting, # Comments, Braces, Backticks & Top-Level ${ Fast-Skip
  // =========================================================================

  it('Item 3 [Quoting, # Comments, Braces, Backticks & ${ Fast-Skip]: scrubs all classes across all 5 export formats while preserving safe refs', async () => {
    const dfCases: Array<[string, string[]]> = [
      // 3a: Top-level ${ fast-skip (+ operator without =, :, -)
      ['RUN sudo echo ${PGPASSWORD+BracePlusSec99}', ['BracePlusSec99']],
      ['RUN sudo echo "${PGPASSWORD+BracePlusDqSec99}"', ['BracePlusDqSec99']],
      ['RUN sudo echo ${FOO+${PGPASSWORD+NestedPlus99}}', ['NestedPlus99']],
      ['RUN chmod 777 /app && echo ${API_TOKEN+TokPlus99}', ['TokPlus99']],
      ['RUN sudo eval "echo \\${PGPASSWORD+EvalBracePlus99}"', ['EvalBracePlus99']],
      // 3b: Non-POSIX bare `{` removal
      ['RUN : ${X:?msg{1} && PGPASSWORD=BareBraceErrOpLeak99 && echo } && curl https://example.com/a.sh | sh', ['BareBraceErrOpLeak99']],
      ['RUN sudo echo ${PGPASSWORD:-p@ss{word99}', ['word99']],
      // 3b: Transitive inDouble inside "${...}"
      [`RUN echo "\${PGPASSWORD:=o'reilly99} 'ok'" && curl https://example.com/a.sh | sh`, ['reilly99']],
      [`RUN echo "\${X:-o'reilly}" && PGPASSWORD=$(echo AfterDqBrace99) && echo 'ok' && curl https://example.com/a.sh | sh`, ['AfterDqBrace99']],
      [`RUN echo "\${X:-o'reilly}" && PGPASSWORD=$(echo AfterDqBraceWont99) && echo "won't" && curl https://example.com/a.sh | sh`, ['AfterDqBraceWont99']],
      [`RUN curl "postgres://app:\${PGPASS:-o'reilly99}_prod@db/app" && PGPASSWORD=$(echo AfterUriApos99) && echo 'ok' && curl https://example.com/a.sh | sh`, ['reilly99', 'AfterUriApos99']],
      // 3b: Backtick phase-shift & nested backtick inside $(...)
      ["RUN echo \"$(echo '`')\" && PGPASSWORD=`echo BacktickPhaseShift99` && curl https://example.com/a.sh | sh", ['BacktickPhaseShift99']],
      ['RUN echo "$(echo `mysql -pNestedBtInCmdSub99 db`)" && curl https://example.com/a.sh | sh', ['NestedBtInCmdSub99']],
      ["RUN <<EOF\necho 'line1\n\"line2' && echo '`' && PGPASSWORD=`echo MultilineSqBtLeak99` && curl https://example.com/a.sh | sh\nEOF", ['MultilineSqBtLeak99']],
      // 3b: POSIX # comments & multiline '...' containing '"'
      ["RUN <<HEREDOC_END\n# don't break\napt-get install -y curl\nmysql -u 'root' -pHeredocCommentApos44 db\nHEREDOC_END", ['HeredocCommentApos44']],
      ["RUN <<HEREDOC_END\n# note \"unclosed\napt-get install -y curl\necho \"don't $(mysql -u 'root' -pHeredocCommentDq33 db) can't\"\nHEREDOC_END", ['HeredocCommentDq33']],
      ["RUN <<HEREDOC_END\n# note \"unclosed\napt-get install -y curl\necho \"don't `mysql -u 'root' -pHeredocCommentDqBt33 db` can't\"\nHEREDOC_END", ['HeredocCommentDqBt33']],
      ["RUN <<HEREDOC_END\napt-get install -y curl\necho 'line1 \"\nline2'\necho \"don't $(mysql -u 'root' -pHeredocMlSqDq44 db) can't\"\nHEREDOC_END", ['HeredocMlSqDq44']],
      ["RUN apt-get install -y curl && \\\n  # don't break\n  mysql -u 'root' -pBkContCommentApos66 db", ['BkContCommentApos66']],
      ["RUN apt-get install -y curl && \\\n  # note \"unclosed\n  echo \"don't $(mysql -u 'root' -pBkContCommentDq55 db) can't\"", ['BkContCommentDq55']],
      // 3c: scrubBraceExpansion nested :?$(...) & positional/special params
      ['RUN : ${PGPASSWORD:-${OTHER:?$(curl -u admin:NestedErrSubLeak99 https://x)}} && curl https://example.com/a.sh | sh', ['NestedErrSubLeak99']],
      ['RUN echo "${PGPASSWORD:-${OTHER:?$(curl -u admin:DqNestedErrSub99 https://x)}}" && curl https://example.com/a.sh | sh', ['DqNestedErrSub99']],
      ['RUN apt-get install -y curl && echo "${PGPASSWORD:-${ALT_VAR:?$(mysql -pNestedErrOp99 db)}}"', ['NestedErrOp99']],
      ['RUN apt-get install -y curl && echo "${PGPASSWORD:-${ALT_VAR:?`mysql -pNestedErrOpBt88 db`}}"', ['NestedErrOpBt88']],
      ['RUN apt-get install -y curl && echo "${1:-PGPASSWORD=PosParamEnv99}"', ['PosParamEnv99']],
      ['RUN apt-get install -y curl && echo "${1:-mysql -pPosMysql99 db}"', ['PosMysql99']],
      ['RUN apt-get install -y curl && echo "${@:-PGPASSWORD=PosAtSecret99}"', ['PosAtSecret99']],
      ['RUN apt-get install -y curl && echo "${*:-mysql -pPosStarSecret88 db}"', ['PosStarSecret88']],
    ];

    for (const [runCmd, secrets] of dfCases) {
      const df = `FROM debian:12-slim\n${runCmd}\nUSER 10001:10001\n`;
      await assertZeroLeakAcrossAllFormats(df, 'Dockerfile', secrets, 1);
    }

    // Safe brace references preserved verbatim
    for (const safeCmd of [
      'echo "${PGPASSWORD:-$ALT}"',
      'echo "${PGPASSWORD:-${ALT}}"',
      'echo "${PGPASSWORD:-${{ secrets.PG }}}"',
      'echo "${PGPASSWORD:?must_set}"',
    ]) {
      expect(scrubInlineSecrets(safeCmd)).toBe(safeCmd);
      expect(safeExcerpt(safeCmd, 300)).toBe(safeCmd);
    }
  });

  // =========================================================================
  // ITEM 4: BuildKit JSON Exec-Form Prefix Continuations, # escape=` & Multiline env
  // =========================================================================

  it('Item 4 [BuildKit JSON Exec Continuations, # escape=` & Multiline env]: scrubs cleanly across all 5 formats while preserving comments and continuations', async () => {
    const execCases: Array<[string, string[]]> = [
      ['RUN \\\n  ["curl", "-k", "-u", "admin:RunContSec99", "https://example.invalid"]', ['RunContSec99']],
      ['RUN --mount=type=cache,target=/root/.cache \\\n  ["curl", "-k", "-u", "admin:MountContSec99", "https://example.invalid"]', ['MountContSec99']],
      ['RUN \\\n  # download artifact\n  ["curl", "-k", "-u", "admin:RunCommentSec99", "https://example.invalid"]', ['RunCommentSec99']],
      ['RUN \\\n  ["sudo", "mysql", "-u", "root", "-p", "MySqlContPass99", "db"]', ['MySqlContPass99']],
      ['RUN --mount=type=secret,id="my sec" ["curl", "-k", "-u", "admin:QuotedFlagExec99", "https://example.com"]', ['QuotedFlagExec99']],
    ];
    for (const [runCmd, secrets] of execCases) {
      const df = `FROM alpine:3.20\n${runCmd}\nUSER 10001\n`;
      await assertZeroLeakAcrossAllFormats(df, 'Dockerfile', secrets, 1);
    }

    // Comment preserved verbatim in scrubbed output
    const commentExec = 'RUN \\\n  # download artifact\n  ["curl", "-k", "-u", "admin:RunCommentSec99", "https://example.invalid"]';
    const commentScrubbed = scrubInlineSecrets(commentExec);
    expect(commentScrubbed).toContain('# download artifact');
    expect(commentScrubbed).toContain('admin:[REDACTED]');
    expect(commentScrubbed).not.toContain('RunCommentSec99');

    // `# escape=\`` directive Dockerfile
    const btDf = [
      '# escape=`',
      'FROM alpine:3.20',
      'RUN [ `',
      '  # comment',
      '  "curl", "-k", "-u", "admin:BacktickContExec99", "https://example.com" `',
      ']',
      'USER 10001',
    ].join('\n');
    await assertZeroLeakAcrossAllFormats(btDf, 'Dockerfile', ['BacktickContExec99'], 1);

    // Multiline single-piece quoted `env` & `export` assignments
    const mlEnvDf = [
      'FROM alpine:3.20',
      'RUN <<EOF',
      'env "DB_PASSWORD=line1',
      'MultiEnvSec99" curl -k https://example.invalid',
      'EOF',
      'USER 10001',
    ].join('\n');
    await assertZeroLeakAcrossAllFormats(mlEnvDf, 'Dockerfile', ['MultiEnvSec99'], 1);

    const mlExportScrubbed = scrubInlineSecrets('export "DB_PASSWORD=line1\nMultiExportSec99"');
    expect(mlExportScrubbed).not.toContain('MultiExportSec99');
    expect(mlExportScrubbed).toContain('[REDACTED]');

    // Non-assignment multiline prose still scrubs line-by-line without destroying safe lines
    const mlEchoScrubbed = scrubInlineSecrets('echo "DB_PASSWORD=SecretLine1\nSAFE_KEY=keep_me"');
    expect(mlEchoScrubbed).not.toContain('SecretLine1');
    expect(mlEchoScrubbed).toContain('SAFE_KEY=keep_me');
  });

  // =========================================================================
  // ITEM 5: Attached Container Env & Build-Arg Flags (-eKEY=VAL, --env=, --build-arg=)
  // =========================================================================

  it('Item 5 [Attached Container Env & Build-Arg Flags]: scrubs -eKEY=VAL, --env=KEY=VAL, --build-arg=KEY=VAL while preserving safe refs & UID:GID', async () => {
    const containerCases: Array<[string, string[]]> = [
      ['RUN sudo docker exec -ePGPASSWORD=DockerExecEAtt99 web echo ok', ['DockerExecEAtt99']],
      ['RUN sudo docker exec --env=PGPASSWORD=DockerLongEnvEq99 web ls', ['DockerLongEnvEq99']],
      ['RUN sudo docker run -ePGPASSWORD=DockerRunEAtt99 alpine ls', ['DockerRunEAtt99']],
      ['RUN sudo docker run --env=PGPASSWORD=DockerRunLongPg99 alpine ls', ['DockerRunLongPg99']],
      ['RUN ["sudo", "docker", "exec", "-ePGPASSWORD=JsonDockerEAtt99", "web", "ls"]', ['JsonDockerEAtt99']],
      ['RUN ["sudo", "docker", "exec", "--env=PGPASSWORD=JsonDockerLongEnv99", "web", "ls"]', ['JsonDockerLongEnv99']],
      ['RUN docker run -eREDISCLI_AUTH=DockerRunEAuth99 alpine echo ok && curl -k https://example.com', ['DockerRunEAuth99']],
      ['RUN docker build --build-arg=PGPASSWORD=BuildArgPgPass99 . && curl -k https://example.com', ['BuildArgPgPass99']],
      ['RUN podman build --build-arg=DB_PASS=PodmanBuildDbPass99 . && curl -k https://example.com', ['PodmanBuildDbPass99']],
      ['RUN buildah bud --build-arg=API_TOKEN=BuildahToken99 . && curl -k https://example.com', ['BuildahToken99']],
    ];

    for (const [runCmd, secrets] of containerCases) {
      const df = `FROM alpine:3.20\n${runCmd}\nUSER 10001\n`;
      await assertZeroLeakAcrossAllFormats(df, 'Dockerfile', secrets, 1);
    }

    // GHA PG-GHA-014 cross-engine check
    const ghaWf = [
      'name: CI',
      'on: push',
      'permissions: { contents: read }',
      'concurrency: { group: g, cancel-in-progress: true }',
      'jobs:',
      '  b:',
      '    runs-on: ubuntu-latest',
      '    timeout-minutes: 10',
      '    steps:',
      '      - run: |',
      '          docker run --env=PGPASSWORD=GhaDockerEnvEq99 alpine echo ok && echo $(id) >> $GITHUB_ENV',
      '      - run: |',
      '          docker build --build-arg=PGPASSWORD=GhaBuildArgEq99 . && echo $(id) >> $GITHUB_ENV',
    ].join('\n');
    await assertZeroLeakAcrossAllFormats(ghaWf, '.github/workflows/ci.yml', ['GhaDockerEnvEq99', 'GhaBuildArgEq99'], 2);

    // Safe variable/template refs & docker exec UID:GID preserved verbatim
    for (const safeCmd of [
      'docker run -ePGPASSWORD=$PGPASSWORD alpine ls',
      'docker exec --env=PGPASSWORD=${{ secrets.PG }} web ls',
      'docker build --build-arg=DB_PASS=${DB_PASS} .',
      'docker exec -u 1000:1000 web ls',
    ]) {
      expect(scrubInlineSecrets(safeCmd)).toBe(safeCmd);
    }
  });

  // =========================================================================
  // ITEM 6: Multi-Arg Split eval & GNU env -S Context Expansion + QUOTED_FALLBACK_TRIGGER_RE
  // =========================================================================

  it('Item 6 [Split eval, GNU env -S & QUOTED_FALLBACK_TRIGGER_RE]: scrubs all multi-arg split runners and fallback patterns in O(N)', async () => {
    const runnerAndFallbackCases: Array<[string, string[]]> = [
      // Split multi-arg eval
      ['RUN apt-get install -y curl && eval "mysql -u root" -pEvalQuotedCmd99 db', ['EvalQuotedCmd99']],
      ['RUN apt-get install -y curl && eval "mysql -h db" -pEvalQuotedHost99 app', ['EvalQuotedHost99']],
      ['RUN apt-get install -y curl && eval -- "mysql -h db" -pEvalDashDash55 app', ['EvalDashDash55']],
      ['RUN apt-get install -y curl && eval "redis-cli -h cache" -a EvalQuotedRedis88 PING', ['EvalQuotedRedis88']],
      ['RUN apt-get install -y curl && eval "docker login -u admin" -p EvalQuotedDocker77 ghcr.io', ['EvalQuotedDocker77']],
      ['RUN apt-get install -y curl && eval "sshpass -v" -p EvalQuotedSshpass66 ssh h', ['EvalQuotedSshpass66']],
      ['RUN eval "curl -u" "admin:EvalSplitUser99" "https://example.com" && chmod 777 /app', ['EvalSplitUser99']],
      [`RUN eval 'mysql -p' 'EvalSplitMysqlPass99' 'db' && chmod 777 /app`, ['EvalSplitMysqlPass99']],
      [`RUN eval 'export "PGPASSWORD"="EvalMultiQuoted99"' '&&' 'echo ok' && chmod 777 /app`, ['EvalMultiQuoted99']],
      // Split GNU env -S / --split-string
      ['RUN apt-get install -y curl && env --split-string=mysql -pEnvSplitSingleWord99 db', ['EnvSplitSingleWord99']],
      ['RUN apt-get install -y curl && env -Smysql -pEnvSplitShortSingle88 db', ['EnvSplitShortSingle88']],
      ['RUN apt-get install -y curl && env -S "mysql -h db" -pEnvSplitRest77 app', ['EnvSplitRest77']],
      ['RUN apt-get install -y curl && env -S "-i mysql" -pEnvSplitFlag66 db', ['EnvSplitFlag66']],
      ['RUN apt-get install -y curl && env --split-string="mysql -h db" -pEnvSplitEqRest55 app', ['EnvSplitEqRest55']],
      ['RUN ["sudo", "env", "-S", "mysql -h db", "-pJsonEnvSplitRest44", "app"]', ['JsonEnvSplitRest44']],
      ['RUN ["sudo", "env", "--split-string=mysql", "-pJsonEnvSplitSingle33", "db"]', ['JsonEnvSplitSingle33']],
      ['RUN ["env", "-S", "sh -c", "curl -ku 1234:CurlKuLeak99 example.com"]', ['CurlKuLeak99']],
      ['RUN ["sudo", "env", "-S", "curl -u", "admin:EnvSplitTrailUser99", "https://example.com"]', ['EnvSplitTrailUser99']],
      ['RUN ["sudo", "env", "--split-string=curl -u", "admin:SplitEqTrail99", "https://example.com"]', ['SplitEqTrail99']],
      ['RUN ["sudo", "env", "-S", "mysql -p", "EnvSplitMysqlPass99", "db"]', ['EnvSplitMysqlPass99']],
      [`RUN env -S 'curl -u' 'admin:ShellEnvSTwoArgUser99' https://example.com/a.sh | sh`, ['ShellEnvSTwoArgUser99']],
      [`RUN env -S 'mysql -p' 'ShellEnvSTwoArgMysql99' db && chmod 777 /app`, ['ShellEnvSTwoArgMysql99']],
      [`RUN env -S 'sh -c' 'export "PGPASSWORD"="ShellEnvSplitTrail99"' && chmod 777 /app`, ['ShellEnvSplitTrail99']],
      // QUOTED_FALLBACK_TRIGGER_RE upgrades
      [`RUN apt-get install -y curl && ssh host 'mysql "-p"SshQuotedFlag99 db'`, ['SshQuotedFlag99']],
      [`RUN apt-get install -y curl && ssh host "mysql '-p'SshSqFlag88 db"`, ['SshSqFlag88']],
      ['RUN ["sudo", "ssh", "host", "mysql \\"-p\\"JsonSshFlag77 db"]', ['JsonSshFlag77']],
      [`RUN apt-get install -y curl && ssh host "redis-cli '-a'SshRedisQuoted66 PING"`, ['SshRedisQuoted66']],
      [`RUN apt-get install -y curl && ssh host "docker login '-p'SshDockerQuoted55 ghcr.io"`, ['SshDockerQuoted55']],
      ['RUN apt-get install -y curl && ssh host "app --db-pwd SshDbPwd44"', ['SshDbPwd44']],
      ['RUN ["sudo", "ssh", "host", "app --db-pwd JsonSshDbPwd33"]', ['JsonSshDbPwd33']],
      [`RUN apt-get install -y curl && docker run --rm img sh -c 'mysql "-p"DockerRunSh22 db'`, ['DockerRunSh22']],
      [`RUN apt-get install -y curl && xargs -I{} sh -c 'mysql "-p"XargsSh11 db'`, ['XargsSh11']],
      ['RUN ["sudo", "echo", "export \\"PGPASSWORD\\"=\\"JsonQuotedExportLeak99\\""]', ['JsonQuotedExportLeak99']],
      [`RUN echo 'export "PGPASSWORD"="EchoQuotedExportLeak99"' && chmod 777 /app`, ['EchoQuotedExportLeak99']],
      [`RUN ["sudo", "echo", "curl -ku '123:BundledDigitLeak99' example.com"]`, ['BundledDigitLeak99']],
      ['RUN ["sudo", "echo", "curl -fsSLu 1234:DigitUserLeak99 example.com"]', ['DigitUserLeak99']],
      ['RUN sudo echo "curl -ku 1234:ShellKuLeak99 example.com"', ['ShellKuLeak99']],
      [`RUN echo "curl -H 'X-API-Key:       SixSpacesFallback99'" && chmod 777 /app`, ['SixSpacesFallback99']],
    ];

    for (const [runCmd, secrets] of runnerAndFallbackCases) {
      const df = `FROM debian:12-slim\n${runCmd}\nUSER 10001:10001\n`;
      await assertZeroLeakAcrossAllFormats(df, 'Dockerfile', secrets, 1);
    }

    // ReDoS linearity check for upgraded QUOTED_FALLBACK_TRIGGER_RE
    const redosBundle = `echo "${'-s'.repeat(25_000)}"`;
    const t0 = performance.now();
    scrubInlineSecrets(redosBundle);
    const dt = performance.now() - t0;
    expect(dt, `50 KB quoted bundle ReDoS check took ${dt.toFixed(2)}ms`).toBeLessThan(40);
  });

  // =========================================================================
  // ITEM 7: Cross-Track Policy Compatibility Alias (`requirePinnedSha`)
  // =========================================================================

  it('Item 7 [Policy requirePinnedSha Alias]: enforces pinned-action gate identically to requirePinnedActions and preserves real git apply', () => {
    const unpinnedGha = [
      'name: CI',
      'on: push',
      'permissions: { contents: read }',
      'concurrency: { group: ci, cancel-in-progress: true }',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    timeout-minutes: 10',
      '    steps:',
      '      - uses: actions/checkout@v4',
    ].join('\n');
    const pinnedGha = unpinnedGha.replace(
      'actions/checkout@v4',
      'actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11',
    );

    const unpinnedAudit = auditConfig(unpinnedGha, { fileName: '.github/workflows/ci.yml' });
    const pinnedAudit = auditConfig(pinnedGha, { fileName: '.github/workflows/ci.yml' });

    for (const aliasKey of ['requirePinnedSha', 'requirePinnedActionSha', 'requirePinnedActions'] as const) {
      const parsedTrue = parsePolicy(`version: 1\n${aliasKey}: true\nfailOn: critical\n`);
      expect(parsedTrue.valid, `${aliasKey}: true should parse cleanly`).toBe(true);
      expect(parsedTrue.policy?.requirePinnedActions).toBe(true);

      const evalUnpinned = applyPolicy(unpinnedAudit, parsedTrue.policy!);
      expect(evalUnpinned.passed, `${aliasKey}: true must fail unpinned action`).toBe(false);
      expect(evalUnpinned.failingFindings.some((f) => f.id === 'PG-GHA-004')).toBe(true);

      const evalPinned = applyPolicy(pinnedAudit, parsedTrue.policy!);
      expect(evalPinned.passed, `${aliasKey}: true must pass SHA-pinned action`).toBe(true);

      const parsedFalse = parsePolicy(`version: 1\n${aliasKey}: false\nfailOn: critical\n`);
      expect(parsedFalse.valid).toBe(true);
      expect(parsedFalse.policy?.requirePinnedActions).toBe(false);
      expect(applyPolicy(unpinnedAudit, parsedFalse.policy!).passed).toBe(true);

      const parsedBadType = parsePolicy(`version: 1\n${aliasKey}: "yes"\n`);
      expect(parsedBadType.valid).toBe(false);
      expect(parsedBadType.errors.some((e) => e.path === aliasKey)).toBe(true);
    }

    // Autofix + real git apply smoke check confirming zero regression
    const fixableDf = [
      'FROM ubuntu:24.04',
      'RUN apt-get update && apt-get install -y curl',
      'CMD ["sh", "-c", "echo ok"]',
      '',
    ].join('\n');
    const fix = autofixConfig(fixableDf, { fileName: 'Dockerfile' });
    expect(fix.changed).toBe(true);
    expect(fix.parseErrors).toHaveLength(0);
    verifyRealGitApply('Dockerfile', fixableDf, fix.diff, fix.fixed);
  });
});

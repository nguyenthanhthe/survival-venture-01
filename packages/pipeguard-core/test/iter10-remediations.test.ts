import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { afterAll, describe, expect, it } from 'vitest';
import { auditConfig } from '../src/audit.js';
import { autofixConfig } from '../src/autofix/index.js';
import { createBaseline } from '../src/baseline.js';
import * as rootExports from '../src/index.js';
import { extractRunShellBody, parseDockerfile } from '../src/parsers/dockerfile.js';
import * as parserIndexExports from '../src/parsers/index.js';
import {
  exportExecutiveReportHtml,
  exportJunitXml,
  exportSarif,
} from '../src/reporters.js';
import { scrubInlineSecrets } from '../src/rules/helpers.js';
import {
  detectHardcodedSecret,
  detectProviderSecretInText,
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
  expect(
    result.findings.length,
    `Expected >= ${expectedMinFindings} finding(s) for ${fileName}`,
  ).toBeGreaterThanOrEqual(expectedMinFindings);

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

function assertValidBash(script: string): void {
  execFileSync('/bin/bash', ['-n', '-c', script], { stdio: 'pipe' });
}

let sharedGitDir: string | null = null;

function getSharedGitDir(): string {
  if (sharedGitDir === null) {
    sharedGitDir = mkdtempSync(join(tmpdir(), 'pg-iter10-git-'));
    execFileSync('git', ['init', '-q'], { cwd: sharedGitDir });
  }
  return sharedGitDir;
}

afterAll(() => {
  if (sharedGitDir !== null) {
    rmSync(sharedGitDir, { recursive: true, force: true });
    sharedGitDir = null;
  }
});

function verifyRealGitApply(
  fileName: string,
  original: string,
  diff: string,
  expectedFixed: string,
): void {
  const dir = getSharedGitDir();
  const fullPath = join(dir, fileName);
  mkdirSync(dirname(fullPath), { recursive: true });
  writeFileSync(fullPath, original, 'utf8');
  const patchPath = join(dir, 'fix.patch');
  writeFileSync(patchPath, diff, 'utf8');
  execFileSync('git', ['apply', '--check', patchPath], { cwd: dir });
  execFileSync('git', ['apply', patchPath], { cwd: dir });
  expect(readFileSync(fullPath, 'utf8')).toBe(expectedFixed);
}

function verifyDockerfileAutofixParity(
  dockerfile: string,
  expectedInitialRuleIds: readonly string[],
  syntaxCheck: 'sh' | 'bash' = 'sh',
): string {
  const initial = auditConfig(dockerfile, { fileName: 'Dockerfile' });
  for (const ruleId of expectedInitialRuleIds) {
    expect(
      initial.findings.some((f) => f.id === ruleId),
      `Expected ${ruleId} on:\n${dockerfile}`,
    ).toBe(true);
  }

  const fix1 = autofixConfig(dockerfile, { fileName: 'Dockerfile' });
  expect(fix1.changed, `Expected autofix to modify:\n${dockerfile}`).toBe(true);
  expect(fix1.diff.length).toBeGreaterThan(0);

  verifyRealGitApply('Dockerfile', dockerfile, fix1.diff, fix1.fixed);

  // Pass-2 idempotency + 0 remaining fixables
  const after = auditConfig(fix1.fixed, { fileName: 'Dockerfile' });
  const remainingFixables = after.findings.filter((f) => f.fixable === true);
  expect(
    remainingFixables.map((f) => f.id),
    `Remaining fixables after autofix:\n${fix1.fixed}`,
  ).toEqual([]);

  const fix2 = autofixConfig(fix1.fixed, { fileName: 'Dockerfile' });
  expect(fix2.changed).toBe(false);
  expect(fix2.fixed).toBe(fix1.fixed);

  const parsed = parseDockerfile(fix1.fixed);
  expect(parsed.errors).toEqual([]);
  for (const stage of parsed.stages) {
    for (const instr of stage.instructions) {
      if (instr.keyword === 'RUN' && instr.form !== 'exec') {
        const { shellBody } = extractRunShellBody(instr);
        if (syntaxCheck === 'bash') {
          assertValidBash(shellBody);
        } else {
          assertValidPosixSh(shellBody);
        }
      }
    }
  }

  return fix1.fixed;
}

// ============================================================================
// STREAM 1: `src/rules/helpers.ts`
// ============================================================================

describe('Iter 10 Stream 1 — Trailing-backslash termination, Smi case/backtick bracket map, env -S, Bash indirect/subst, bundled -p', () => {
  it('S1-1 [CRITICAL]: terminates in O(1) with zero hang on trailing backslashes across lexNextSegment, splitSimpleArgWords, eval, sh -c, env -S, and auditConfig', () => {
    const inputs = [
      'a=b\\',
      'PGPASSWORD=TrailSecret99\\',
      'eval "a=b\\\\"',
      'sh -c "a=b\\\\"',
      "env -S 'a=b\\'",
      'env -S "foo\\\\"',
      "env -S 'mysql\\_-p\\_TrailUnd99\\'",
      'RUN chmod 777 /app && echo a=b\\',
    ];

    for (const input of inputs) {
      const t0 = performance.now();
      const out = scrubInlineSecrets(input);
      const elapsed = performance.now() - t0;
      expect(elapsed, `Possible hang on ${input}`).toBeLessThan(50);
      expect(typeof out).toBe('string');
    }

    expect(scrubInlineSecrets('a=b\\')).toBe('a=b\\');
    expect(scrubInlineSecrets('PGPASSWORD=TrailSecret99\\')).toBe('PGPASSWORD=[REDACTED]');
    expect(scrubInlineSecrets("env -S 'mysql\\_-p\\_TrailUnd99\\'")).not.toContain('TrailUnd99');

    const t0 = performance.now();
    const audit = auditConfig('FROM alpine:3.20\nRUN chmod 777 /app && echo a=b\\\nUSER 10001\n', {
      fileName: 'Dockerfile',
    });
    expect(performance.now() - t0).toBeLessThan(100);
    expect(audit.findings.some((f) => f.id === 'PG-DF-014')).toBe(true);
  });

  it('S1-2 [Smi buildBracketEndMap]: handles POSIX/Bash case...in...esac inside $(...) and paired backticks inside "${...}" without leaks across all 5 formats', async () => {
    const caseCases: Array<{ cmd: string; secrets: string[] }> = [
      {
        cmd: 'echo "$(case a in a) echo "don\'t" && PGPASSWORD=CaseDqLeak99;; esac)" && chmod 777 /app',
        secrets: ['CaseDqLeak99'],
      },
      {
        cmd: 'echo "$(case a in a) echo ok;; esac)" && PGPASSWORD=AfterCaseLeak99 && chmod 777 /app',
        secrets: ['AfterCaseLeak99'],
      },
      {
        cmd: 'echo "$(case "$x" in a|b) echo \'`\' && PGPASSWORD=`echo BtPhaseLeak99`;; esac)" && chmod 777 /app',
        secrets: ['BtPhaseLeak99'],
      },
      {
        cmd: 'echo "$(case a in (a|b) echo ok;; esac && mysql -pOptParenLeak99 db)" && chmod 777 /app',
        secrets: ['OptParenLeak99'],
      },
      {
        cmd: 'echo "$(case a in a) echo 1;& b) echo 2;;& esac && PGPASSWORD=FallCase99)" && chmod 777 /app',
        secrets: ['FallCase99'],
      },
      {
        cmd: 'echo "$(case a in a) case b in b) echo ok;; esac;; esac && PGPASSWORD=NestedCase99)" && chmod 777 /app',
        secrets: ['NestedCase99'],
      },
      {
        cmd: 'echo "$(f() { case a in a) echo hi;; esac; } && mysql -pFuncCase99 db)" && chmod 777 /app',
        secrets: ['FuncCase99'],
      },
      {
        cmd: 'echo "$(f() case a in a) echo hi;; esac && mysql -pFuncDirect99 db)" && chmod 777 /app',
        secrets: ['FuncDirect99'],
      },
      {
        cmd: 'echo "$(function f { case a in a) echo hi;; esac; } && mysql -pBashFunc99 db)" && chmod 777 /app',
        secrets: ['BashFunc99'],
      },
      {
        cmd: 'echo "$(time case a in a) echo hi;; esac && mysql -pTimeCase99 db)" && chmod 777 /app',
        secrets: ['TimeCase99'],
      },
      {
        cmd: 'echo "$(time -p -- case a in a) echo hi;; esac && mysql -pTimePCase99 db)" && chmod 777 /app',
        secrets: ['TimePCase99'],
      },
      {
        cmd: 'echo "$(case a in\n  a) echo hi # comment )\nesac && PGPASSWORD=CommentCase99)" && chmod 777 /app',
        secrets: ['CommentCase99'],
      },
      {
        cmd: 'echo "${PGPASSWORD:-$( { echo hi; } && echo BraceCmdLeak99 )}" && chmod 777 /app',
        secrets: ['BraceCmdLeak99'],
      },
      {
        cmd: 'echo "$(echo "${X:-)}" && mysql -pCrossPopLeak99 db)" && chmod 777 /app',
        secrets: ['CrossPopLeak99'],
      },
      {
        cmd: 'echo "${PGPASSWORD:-`echo \'}\' && echo BtPgLeak99`}" && chmod 777 /app',
        secrets: ['BtPgLeak99'],
      },
      {
        cmd: 'echo "${X:-`echo \'}\' && mysql -pBtMysqlLeak99 db`}" && chmod 777 /app',
        secrets: ['BtMysqlLeak99'],
      },
    ];

    for (const tc of caseCases) {
      const scrubbed = scrubInlineSecrets(tc.cmd);
      for (const s of tc.secrets) {
        expect(scrubbed, `scrubInlineSecrets leaked ${s} in ${tc.cmd}`).not.toContain(s);
      }
      // Pass-2 idempotency
      expect(scrubInlineSecrets(scrubbed)).toBe(scrubbed);
    }

    // Cross-format zero-leak checks (Dockerfile heredoc, JSON exec, GHA PG-GHA-014)
    const dfHeredoc = [
      'FROM alpine:3.20',
      'RUN <<EOF',
      'echo "$(case a in a) echo "don\'t" && PGPASSWORD=HeredocCase99;; esac)"',
      'echo "${PGPASSWORD:-`echo \'}\' && echo HeredocBt99`}"',
      'chmod 777 /app',
      'EOF',
      'USER 10001',
    ].join('\n');
    await assertZeroLeakAcrossAllFormats(dfHeredoc, 'Dockerfile', ['HeredocCase99', 'HeredocBt99']);

    const dfJsonExec =
      'FROM alpine:3.20\nRUN ["sh", "-c", "echo \\"$(case a in a) echo hi;; esac && mysql -pJsonCase99 db)\\" && chmod 777 /app"]\nUSER 10001\n';
    await assertZeroLeakAcrossAllFormats(dfJsonExec, 'Dockerfile', ['JsonCase99']);

    const gha = [
      'name: CI',
      'on: push',
      'permissions: read-all',
      'jobs:',
      '  test:',
      '    runs-on: ubuntu-latest',
      '    timeout-minutes: 5',
      '    steps:',
      '      - run: |',
      '          echo "${PGPASSWORD:-`echo \'}\' && echo GhaBtLeak99`}"',
      '          echo "$(case "$X" in a|b) mysql -pGhaCaseLeak99 db;; esac)"',
      '          curl -k https://example.com',
    ].join('\n');
    await assertZeroLeakAcrossAllFormats(gha, '.github/workflows/ci.yml', [
      'GhaBtLeak99',
      'GhaCaseLeak99',
    ]);
  });

  it('S1-3 [env -S completeness]: scrubs eval virtual-prefix boundaries, multiline container -e, and GNU \\_ separators while preserving neighbors', async () => {
    const envSEvalCases: Array<{ cmd: string; secret: string; keep?: string }> = [
      { cmd: 'env -S "eval mysql -p" "EvalBound99" "db"', secret: 'EvalBound99', keep: '"db"' },
      { cmd: 'env -S "eval \'mysql -p\'" "EvalQuot99" "db"', secret: 'EvalQuot99', keep: '"db"' },
      { cmd: "env -S 'eval mysql' '-p' 'EvalSplit99'", secret: 'EvalSplit99', keep: "'-p'" },
      { cmd: "env -S 'eval redis-cli' '-a' 'EvalRedis99'", secret: 'EvalRedis99', keep: "'-a'" },
      { cmd: "env -S 'eval docker exec' '-ePGPASSWORD=EvalDocker99' 'web' 'ok'", secret: 'EvalDocker99', keep: "'web'" },
      { cmd: "env -S 'eval su -' '--command=PGPASSWORD=EvalSu99'", secret: 'EvalSu99' },
      { cmd: "env -S 'eval echo ok && mysql' '-p' 'EvalComp99' 'db'", secret: 'EvalComp99', keep: "'db'" },
      { cmd: 'env -S "env -S \'eval mysql -p\'" "EvalDepth299" "db"', secret: 'EvalDepth299', keep: '"db"' },
      { cmd: "env -S 'eval mysql -p' EvalPlain99 db", secret: 'EvalPlain99', keep: 'db' },
      { cmd: "env -S 'eval\\_mysql\\_-p' 'EvalUnd99' 'db'", secret: 'EvalUnd99', keep: "'db'" },
    ];

    for (const tc of envSEvalCases) {
      const out = scrubInlineSecrets(tc.cmd);
      expect(out, `Leaked ${tc.secret} in ${tc.cmd}`).not.toContain(tc.secret);
      if (tc.keep) {
        expect(out, `Corrupted neighbor ${tc.keep} in ${out}`).toContain(tc.keep);
      }
      expect(scrubInlineSecrets(out)).toBe(out);
    }

    // JSON exec env -S eval & \_
    const jsonEval = 'RUN ["sudo", "env", "-S", "eval mysql -p", "JsonEvalBound99", "db"]';
    const scrubbedJsonEval = scrubInlineSecrets(jsonEval);
    expect(scrubbedJsonEval).not.toContain('JsonEvalBound99');
    expect(scrubbedJsonEval).toContain('"db"');

    const jsonUnd = 'RUN ["sudo", "env", "-S", "mysql\\\\_-p\\\\_JsonUnd99", "db"]';
    const scrubbedJsonUnd = scrubInlineSecrets(jsonUnd);
    expect(scrubbedJsonUnd).not.toContain('JsonUnd99');
    expect(scrubbedJsonUnd).toContain('\\\\_-p\\\\_');
    expect(scrubbedJsonUnd).toContain('"db"');

    // GNU env -S \_ separator preservation
    const undSimple = scrubInlineSecrets("env -S 'mysql\\_-p\\_EnvSUnd99'");
    expect(undSimple).toBe("env -S 'mysql\\_-p\\_[REDACTED]'");

    const undQuoted = scrubInlineSecrets('env -S \'mysql\\_-p\\_"Sec\\_Ret99"\\_db\'');
    expect(undQuoted).toBe('env -S \'mysql\\_-p\\_"[REDACTED]"\\_db\'');

    // Multiline container -e / --build-arg via env -S
    const multilineCases = [
      "env -S 'docker run -e' 'PGPASSWORD=MultiLineA1\nMultiLineA2' alpine ok",
      "env -S 'docker run -ite' 'PGPASSWORD=MultiLineB1\nMultiLineB2' alpine ok",
      "env -S 'docker build --build-arg' 'NPM_TOKEN=MultiLineC1\nMultiLineC2' .",
      "env -S 'docker exec -e' 'PGPASSWORD=MultiLineD1\nMultiLineD2' web ok",
      "env -S 'docker\\_run\\_-e' 'PGPASSWORD=MultiLineE1\nMultiLineE2' alpine ok",
    ];
    for (const mc of multilineCases) {
      const out = scrubInlineSecrets(mc);
      expect(out, `Leaked line 1 in ${mc}`).not.toContain('MultiLine');
      expect(out).toContain('[REDACTED]');
    }

    const dfEnvS = [
      'FROM alpine:3.20',
      'RUN <<EOF',
      "env -S 'docker run -e' 'PGPASSWORD=MultiHeredoc1\nMultiHeredoc2' alpine ok",
      "env -S 'mysql\\_-p\\_HeredocUnd99'",
      'chmod 777 /app',
      'EOF',
      'USER 10001',
    ].join('\n');
    await assertZeroLeakAcrossAllFormats(dfEnvS, 'Dockerfile', [
      'MultiHeredoc1',
      'MultiHeredoc2',
      'HeredocUnd99',
    ]);
  });

  it('S1-4 [Bash ${!REF}, ${VAR/pat/rep}, & bundled -Bp/-sNp/-vp]: redacts secrets across shell, JSON exec, and GHA with zero benign FPs', async () => {
    // Bash indirect ${!REF:-...}
    expect(scrubInlineSecrets('echo "${!REF:-PGPASSWORD=IndirectEnv99}"')).not.toContain('IndirectEnv99');
    expect(scrubInlineSecrets('echo "${!REF:-mysql -pIndirectMysql99 db}"')).not.toContain('IndirectMysql99');
    expect(scrubInlineSecrets('echo "${!1:-PGPASSWORD=IndirectPos99}"')).not.toContain('IndirectPos99');
    expect(scrubInlineSecrets('echo "${!REF:?http://u:IndirectUri99@h}"')).not.toContain('IndirectUri99');
    expect(scrubInlineSecrets('echo "${!:-PGPASSWORD=PidFallback99}"')).not.toContain('PidFallback99');
    // Benign indirect untouched
    expect(scrubInlineSecrets('echo "${!REF:-benign}"')).toBe('echo "${!REF:-benign}"');

    // Bash pattern substitution ${VAR/pat/rep}
    expect(scrubInlineSecrets('echo "${X/foo/PGPASSWORD=BashSubstLeak99}"')).not.toContain('BashSubstLeak99');
    expect(scrubInlineSecrets('echo "${X//foo/PGPASSWORD=GlobalSubst99}"')).not.toContain('GlobalSubst99');
    expect(scrubInlineSecrets('echo "${X/#foo/PGPASSWORD=PreSubst99}"')).not.toContain('PreSubst99');
    expect(scrubInlineSecrets('echo "${X/%foo/PGPASSWORD=SufSubst99}"')).not.toContain('SufSubst99');
    expect(scrubInlineSecrets('echo "${X/foo\\/bar/PGPASSWORD=EscSubst99}"')).not.toContain('EscSubst99');
    expect(scrubInlineSecrets('echo "${X/foo/Authorization: Bearer SubstTok99}"')).not.toContain('SubstTok99');
    expect(scrubInlineSecrets('echo "${X/$(PGPASSWORD=PatNested99)/ok}"')).not.toContain('PatNested99');
    // Benign pattern substitutions untouched
    expect(scrubInlineSecrets('echo "${SECRET_PATH/dev/prod}"')).toBe('echo "${SECRET_PATH/dev/prod}"');
    expect(scrubInlineSecrets('echo "${DIR/a/b}"')).toBe('echo "${DIR/a/b}"');

    // Bundled mysql/mariadb (-Bp, -sNp) & sshpass (-vp)
    expect(scrubInlineSecrets('mysql -BpMysqlB99 db')).toBe('mysql -Bp[REDACTED] db');
    expect(scrubInlineSecrets('mysql -sNpMysqlSn99 db')).toBe('mysql -sNp[REDACTED] db');
    expect(scrubInlineSecrets('mariadb -BpMariaB99 db')).toBe('mariadb -Bp[REDACTED] db');
    expect(scrubInlineSecrets('sshpass -vp SshSpaced99 ssh h')).toBe('sshpass -vp [REDACTED] ssh h');
    expect(scrubInlineSecrets('sshpass -vpSshAttach99 ssh h')).toBe('sshpass -vp[REDACTED] ssh h');
    expect(scrubInlineSecrets('echo "mysql -BpQuotedB99 db"')).not.toContain('QuotedB99');
    expect(scrubInlineSecrets('RUN ["sudo", "mysql", "-BpJsonMysql99", "db"]')).not.toContain('JsonMysql99');
    expect(scrubInlineSecrets('RUN ["sudo", "sshpass", "-vp", "JsonSsh99", "ssh", "h"]')).not.toContain('JsonSsh99');

    // Benign bundled flags untouched (command-gated)
    expect(scrubInlineSecrets('mysql -hprod db')).toBe('mysql -hprod db');
    expect(scrubInlineSecrets('sshpass -fpassfile ssh h')).toBe('sshpass -fpassfile ssh h');
    expect(scrubInlineSecrets('tar -Bp archive.tar')).toBe('tar -Bp archive.tar');
    expect(scrubInlineSecrets('docker login -Bp registry.local')).toBe('docker login -Bp registry.local');

    // GHA PG-GHA-014 cross-format zero-leak
    const gha = [
      'name: CI',
      'on: push',
      'permissions: read-all',
      'jobs:',
      '  run:',
      '    runs-on: ubuntu-latest',
      '    timeout-minutes: 5',
      '    steps:',
      '      - run: |',
      '          echo "${!REF:-PGPASSWORD=GhaIndirect99}"',
      '          echo "${X/foo/PGPASSWORD=GhaSubst99}"',
      '          mysql -sNpGhaBundled99 db',
      '          curl -k https://example.com',
    ].join('\n');
    await assertZeroLeakAcrossAllFormats(gha, '.github/workflows/ci.yml', [
      'GhaIndirect99',
      'GhaSubst99',
      'GhaBundled99',
    ]);
  });
});

// ============================================================================
// STREAM 2: `src/shared/secrets.ts`
// ============================================================================

describe('Iter 10 Stream 2 — Context-aware single-quoted credentialed URI boundaries (R9-03 FP + C1 1C FN)', () => {
  it('S2-1 [Zero-FP R9-03 & C1 Low #1]: emits 0 findings and preserves benign URLs verbatim across all 4 engines and direct APIs', () => {
    const benignInputs = [
      "'see https://docs.example.com:8443'=='foo@bar'",
      '"see https://docs.example.com:8443"=="foo@bar"',
      "'prefix https://docs.example.com:8443'+'@x'",
      '"prefix https://docs.example.com:8443"+"@x"',
      "'https://docs.example.com:8443'",
      "'https://docs.example.com:8443' || 'user@example.com'",
      "'prefix https://docs.example.com:8443'||'user@example.com'",
      "'see https://docs.example.com:8443'.indexOf('@')",
      "{'see https://docs.example.com':'user@example.com'}",
      "${{ 'see https://docs.example.com'=='mailto:user@example.com' }}",
      "${{ 'see https://docs.example.com:8443'''=='foo@bar' }}",
      "line1\nsee https://docs.example.com:8443'=='foo@bar'",
      "python3 -c \"print('see https://docs.example.com:8443'=='foo@bar')\"",
      "postgres://app:${PGPASS:?it's required}@db/app",
      '${X:?see https://docs.example.com}',
      'postgres://app:${PGPASS:?see https://docs.example.com:8443}@db/app',
      'https://docs.example.com:8443/path?email=user@example.com',
    ];

    for (const s of benignInputs) {
      expect(findCredentialedUris(s).filter((m) => !m.isSafe), `FP URI in ${s}`).toEqual([]);
      expect(detectProviderSecretInText(s), `FP provider secret in ${s}`).toBeNull();
      expect(detectHardcodedSecret('DOCS', s), `FP detectHardcodedSecret in ${s}`).toBeNull();
      expect(scrubCredentialedUris(s), `scrubCredentialedUris corrupted ${s}`).toBe(s);
      expect(scrubInlineSecrets(s), `scrubInlineSecrets corrupted ${s}`).toBe(s);
    }

    // All 4 engines on R9-03 and C1 Low #1
    const gha = [
      'name: Docs',
      'on: push',
      'permissions: read-all',
      'env:',
      '  DOCS_EQ: "${{ \'see https://docs.example.com:8443\'==\'foo@bar\' }}"',
      '  DOCS_ADD: "${{ \'prefix https://docs.example.com:8443\'+\'@x\' }}"',
      'jobs:',
      '  check:',
      '    runs-on: ubuntu-latest',
      '    timeout-minutes: 5',
      '    steps:',
      '      - run: |',
      '          echo "${{ \'see https://docs.example.com:8443\'==\'foo@bar\' }}"',
      '          python3 -c "print(\'see https://docs.example.com:8443\'==\'foo@bar\')"',
    ].join('\n');
    expect(auditConfig(gha, { fileName: '.github/workflows/docs.yml' }).findings.filter((f) => f.id === 'PG-GHA-010')).toEqual([]);

    const df = [
      'FROM alpine:3.20',
      'ENV DOCS_EQ="\'see https://docs.example.com:8443\'==\'foo@bar\'"',
      'ENV DOCS_ADD="\'prefix https://docs.example.com:8443\'+\'@x\'"',
      "ENV DOCS_STRIPPED='see https://docs.example.com:8443'=='foo@bar'",
      'USER 10001',
    ].join('\n');
    expect(auditConfig(df, { fileName: 'Dockerfile' }).findings.filter((f) => f.id === 'PG-DF-004')).toEqual([]);

    const compose = [
      'services:',
      '  app:',
      '    image: alpine:3.20',
      '    read_only: true',
      '    cap_drop: [ALL]',
      '    environment:',
      '      DOCS_EQ: "\'see https://docs.example.com:8443\'==\'foo@bar\'"',
      '      DOCS_ADD: "\'prefix https://docs.example.com:8443\'+\'@x\'"',
      '  worker:',
      '    image: alpine:3.20',
      '    read_only: true',
      '    cap_drop: [ALL]',
      '    environment:',
      '      - "DOCS_LIST=\'see https://docs.example.com:8443\'==\'foo@bar\'"',
    ].join('\n');
    expect(auditConfig(compose, { fileName: 'docker-compose.yml' }).findings.filter((f) => f.id === 'PG-DC-006')).toEqual([]);

    const k8s = [
      'apiVersion: v1',
      'kind: Pod',
      'metadata:',
      '  name: docs',
      '  namespace: app',
      'spec:',
      '  containers:',
      '    - name: web',
      '      image: alpine:3.20',
      '      env:',
      '        - name: DOCS_EQ',
      '          value: "\'see https://docs.example.com:8443\'==\'foo@bar\'"',
      '        - name: DOCS_ADD',
      '          value: "\'prefix https://docs.example.com:8443\'+\'@x\'"',
    ].join('\n');
    expect(auditConfig(k8s, { fileName: 'k8s.yaml' }).findings.filter((f) => f.id === 'PG-K8S-017')).toEqual([]);
  });

  it('S2-2 [Zero-FN C1 1C & Apostrophes]: catches and redacts apostrophe-containing credentialed URIs across all 4 engines and all 5 formats', async () => {
    const tpCases: Array<{ text: string; secret: string }> = [
      { text: 'RUN : "${X:?see \'http://u:o\'reilly99@h\'}"', secret: "o'reilly99" },
      { text: 'RUN : "${X:?http://u:o\'reilly99@h}"', secret: "o'reilly99" },
      { text: "DATABASE_URL=postgres://app:${PGPASS:-o'reilly99}@db/app", secret: "o'reilly99" },
      { text: "postgres://app:o'reilly99@db/app", secret: "o'reilly99" },
      { text: 'ENV DSN="see \'http://u:o\'reilly99@h\'"', secret: "o'reilly99" },
      { text: "${{ 'http://u:o''reilly99@h' }}", secret: "o''reilly99" },
      { text: "http://u:pass'@h", secret: "pass'" },
      { text: 'ENV DSN="see \'http://u:pass\'@h\'"', secret: "pass'" },
      { text: "'see http://u:p@h'=='foo@bar'", secret: 'u:p@h' },
      { text: "${{ 'see https://docs.example.com:8443'=='http://u:o''reilly99@h' }}", secret: "o''reilly99" },
      { text: "postgres://app:p'=123@db/app", secret: "p'=123" },
      { text: "postgres://app:p'+123@db/app", secret: "p'+123" },
    ];

    for (const tc of tpCases) {
      const matches = findCredentialedUris(tc.text).filter((m) => !m.isSafe);
      expect(matches.length, `Missed credentialed URI in ${tc.text}`).toBeGreaterThanOrEqual(1);
      const scrubbed = scrubCredentialedUris(tc.text);
      expect(scrubbed, `Failed to scrub ${tc.secret} in ${tc.text}`).not.toContain(tc.secret);
      expect(scrubCredentialedUris(scrubbed)).toBe(scrubbed);
    }

    // Multi-piece shell-concatenated URIs must still scrub cleanly in scrubInlineSecrets()
    expect(scrubInlineSecrets("echo 'http://u:o'\\''reilly99@h'")).not.toContain('reilly99');
    expect(scrubInlineSecrets("echo 'http://u':'ConcatPass99'@h")).not.toContain('ConcatPass99');
    expect(scrubInlineSecrets('echo http://u:"DqConcatPass99"@h')).not.toContain('DqConcatPass99');
    expect(scrubInlineSecrets("echo 'http://u:EndPass99'@h")).not.toContain('EndPass99');

    // 4-engine + 5-format zero-leak checks on C1 1C (`see 'http://u:o'reilly99@h'`)
    const dfRun = 'FROM alpine:3.20\nRUN : "${X:?see \'http://u:o\'reilly99@h\'}" && curl -k https://example.com\nUSER 10001\n';
    await assertZeroLeakAcrossAllFormats(dfRun, 'Dockerfile', ["o'reilly99"]);

    const dfEnv = 'FROM alpine:3.20\nENV DSN="see \'http://u:o\'reilly99@h\'"\nUSER 10001\n';
    const dfRes = await assertZeroLeakAcrossAllFormats(dfEnv, 'Dockerfile', ["o'reilly99"]);
    expect(dfRes.findings.some((f) => f.id === 'PG-DF-004')).toBe(true);

    const gha = [
      'name: Deploy',
      'on: push',
      'permissions: read-all',
      'env:',
      '  DSN: "see \'http://u:o\'reilly99@h\'"',
      '  GHA_EXPR: "${{ \'http://u:o\'\'reilly99@h\' }}"',
      'jobs:',
      '  deploy:',
      '    runs-on: ubuntu-latest',
      '    timeout-minutes: 5',
      '    steps:',
      '      - run: echo ok',
    ].join('\n');
    const ghaRes = await assertZeroLeakAcrossAllFormats(gha, '.github/workflows/deploy.yml', [
      "o'reilly99",
      "o''reilly99",
    ]);
    expect(ghaRes.findings.some((f) => f.id === 'PG-GHA-010')).toBe(true);

    const compose = [
      'services:',
      '  api:',
      '    image: alpine:3.20',
      '    environment:',
      '      DSN: "see \'http://u:o\'reilly99@h\'"',
    ].join('\n');
    const dcRes = await assertZeroLeakAcrossAllFormats(compose, 'docker-compose.yml', ["o'reilly99"]);
    expect(dcRes.findings.some((f) => f.id === 'PG-DC-006')).toBe(true);

    const k8s = [
      'apiVersion: v1',
      'kind: Pod',
      'metadata:',
      '  name: api',
      '  namespace: prod',
      'spec:',
      '  containers:',
      '    - name: api',
      '      image: alpine:3.20',
      '      env:',
      '        - name: DSN',
      '          value: "see \'http://u:o\'reilly99@h\'"',
    ].join('\n');
    const k8sRes = await assertZeroLeakAcrossAllFormats(k8s, 'pod.yaml', ["o'reilly99"]);
    expect(k8sRes.findings.some((f) => f.id === 'PG-K8S-017')).toBe(true);
  });
});

// ============================================================================
// STREAM 3: Dockerfile Parser, Rules & Autofix Completeness
// ============================================================================

describe('Iter 10 Stream 3 — Unified \\x01 sentinel, buildSameLengthCodeView parity, ShellScopeStack completeness, tokenizeKeyValuePairs', () => {
  it('S3-1 [R1 #2 & R2 B2]: achieves 100% PG-04 <-> PG-07 parity on # comments inside "$(...)" and single-quoted flags inside ${...}', () => {
    const cases: Array<{ df: string; rules: string[] }> = [
      {
        df: 'FROM debian:12\nRUN <<EOF\nFOO="$(echo hi # don\'t\n)" apt-get install -y curl\nEOF\nUSER 10001\n',
        rules: ['PG-DF-007', 'PG-DF-008'],
      },
      {
        df: 'FROM alpine:3.20\nRUN <<EOF\nFOO="$(echo hi # "\n)" apk add curl\nEOF\nUSER 10001\n',
        rules: ['PG-DF-010'],
      },
      {
        df: 'FROM python:3.12-slim\nRUN <<EOF\nFOO="$(echo hi # don\'t\n)" pip install requests\nEOF\nUSER 10001\n',
        rules: ['PG-DF-011'],
      },
      {
        df: 'FROM node:20-alpine\nRUN <<EOF\nFOO="$(echo hi # don\'t\n)" npm install\nEOF\nUSER 10001\n',
        rules: ['PG-DF-023'],
      },
      {
        df: 'FROM debian:12\nRUN FOO="$(echo hi \\\n# comment with ) and "\n)" apt-get install curl\nUSER 10001\n',
        rules: ['PG-DF-007', 'PG-DF-008'],
      },
      {
        df: "FROM alpine:3.20\nRUN apk add ${X:-'--no-cache'} curl\nUSER 10001\n",
        rules: ['PG-DF-010'],
      },
      {
        df: "FROM python:3.12-slim\nRUN pip install ${X:-'--no-cache-dir'} requests\nUSER 10001\n",
        rules: ['PG-DF-011'],
      },
    ];

    for (const tc of cases) {
      verifyDockerfileAutofixParity(tc.df, tc.rules);
    }
  });

  it('S3-2 [R9-02 Class 1]: detects and deterministically autofixes all 10+ partially-quoted flag & env-prefix bypasses with zero benign FPs', () => {
    const bypassCases: Array<{ df: string; rules: string[] }> = [
      {
        df: 'FROM debian:12\nRUN apt-get update && apt-get -o Dpkg::Options::="--force-confnew" install -y curl\nUSER 10001\n',
        rules: ['PG-DF-007', 'PG-DF-008'],
      },
      {
        df: "FROM debian:12\nRUN apt-get update && apt-get -o Dpkg::Options::='--force-confnew' install -y curl\nUSER 10001\n",
        rules: ['PG-DF-007', 'PG-DF-008'],
      },
      {
        df: 'FROM debian:12\nRUN apt-get update && apt-get --option="Dpkg::Options::=--force-confnew" install -y curl\nUSER 10001\n',
        rules: ['PG-DF-007', 'PG-DF-008'],
      },
      {
        df: 'FROM debian:12\nRUN apt-get -o=Dpkg::Options::="--force-confnew" install -y curl\nUSER 10001\n',
        rules: ['PG-DF-007', 'PG-DF-008'],
      },
      {
        df: 'FROM debian:12\nRUN apt-get --option Dpkg::Options::="--force-confnew" install -y curl\nUSER 10001\n',
        rules: ['PG-DF-007', 'PG-DF-008'],
      },
      {
        df: 'FROM debian:12\nRUN apt-get update && apt-get -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" install -y curl\nUSER 10001\n',
        rules: ['PG-DF-007', 'PG-DF-008'],
      },
      {
        df: 'FROM debian:12\nRUN DEBIAN_FRONTEND="non"interactive apt-get install -y curl\nUSER 10001\n',
        rules: ['PG-DF-007', 'PG-DF-008'],
      },
      {
        df: 'FROM debian:12\nRUN DEBIAN_FRONTEND=${FE:-"noninteractive"} apt-get install -y curl\nUSER 10001\n',
        rules: ['PG-DF-007', 'PG-DF-008'],
      },
      {
        df: 'FROM debian:12\nRUN FOO=${X:- #foo} apt-get install -y curl\nUSER 10001\n',
        rules: ['PG-DF-007', 'PG-DF-008'],
      },
      {
        df: 'FROM alpine:3.20\nRUN apk -p /mnt/"root" add curl\nUSER 10001\n',
        rules: ['PG-DF-010'],
      },
      {
        df: 'FROM alpine:3.20\nRUN FOO=${X:-"don\'t"} apk add curl\nUSER 10001\n',
        rules: ['PG-DF-010'],
      },
      {
        df: 'FROM python:3.12-slim\nRUN FOO=${X:-"don\'t"} pip install requests\nUSER 10001\n',
        rules: ['PG-DF-011'],
      },
      {
        df: 'FROM node:20-alpine\nRUN FOO=${X:-"don\'t"} npm install\nUSER 10001\n',
        rules: ['PG-DF-023'],
      },
      {
        df: 'FROM node:20-alpine\nRUN npm install --prefix /app/"my app"\nUSER 10001\n',
        rules: ['PG-DF-023'],
      },
    ];

    for (const tc of bypassCases) {
      verifyDockerfileAutofixParity(tc.df, tc.rules);
    }

    // FP guards: APT::Install-Recommends="false" + rm cleanup with quoted env prefix; npm install positional package
    const aptSafe =
      'FROM debian:12\nRUN apt-get -o APT::Install-Recommends="false" install -y curl && FOO="a b" rm -rf /var/lib/apt/lists/*\nUSER 10001\n';
    const aptSafeIds = auditConfig(aptSafe, { fileName: 'Dockerfile' }).findings.map((f) => f.id);
    expect(aptSafeIds).not.toContain('PG-DF-007');
    expect(aptSafeIds).not.toContain('PG-DF-008');

    const npmPos = 'FROM node:20-alpine\nRUN npm install ${PKG:-lodash} && npm install "express"\nUSER 10001\n';
    expect(auditConfig(npmPos, { fileName: 'Dockerfile' }).findings.map((f) => f.id)).not.toContain('PG-DF-023');
  });

  it('S3-3 [C1 2A/2B/2C & R9-02 Class 2]: handles backticks in "...", f(){ case }, function/time case, and top-level multi-arch case across all RUN rules & autofix', () => {
    // Backticks inside "..." across all RUN rules + heredoc + autofix
    const btBase = 'echo "`echo "don\'t"`" && ';
    expect(
      auditConfig(`FROM debian:12\nRUN ${btBase}sudo echo hi\nUSER 10001\n`, { fileName: 'Dockerfile' }).findings.some(
        (f) => f.id === 'PG-DF-013',
      ),
    ).toBe(true);
    expect(
      auditConfig(`FROM alpine:3.20\nRUN ${btBase}chmod 777 /app\nUSER 10001\n`, { fileName: 'Dockerfile' }).findings.some(
        (f) => f.id === 'PG-DF-014',
      ),
    ).toBe(true);
    expect(
      auditConfig(`FROM alpine:3.20\nRUN ${btBase}curl https://example.com/a.sh | sh\nUSER 10001\n`, {
        fileName: 'Dockerfile',
      }).findings.some((f) => f.id === 'PG-DF-015'),
    ).toBe(true);
    expect(
      auditConfig(`FROM alpine:3.20\nRUN ${btBase}curl -k https://example.com\nUSER 10001\n`, {
        fileName: 'Dockerfile',
      }).findings.some((f) => f.id === 'PG-DF-016'),
    ).toBe(true);
    expect(
      auditConfig(`FROM alpine:3.20\nRUN ${btBase}echo a | cat\nUSER 10001\n`, {
        fileName: 'Dockerfile',
      }).findings.some((f) => f.id === 'PG-DF-022'),
    ).toBe(true);
    expect(
      auditConfig(`FROM alpine:3.20\nRUN ${btBase}sh <<EOF\nchmod 777 /app\nEOF\nUSER 10001\n`, {
        fileName: 'Dockerfile',
      }).findings.some((f) => f.id === 'PG-DF-014'),
    ).toBe(true);

    verifyDockerfileAutofixParity(`FROM debian:12\nRUN ${btBase}apt-get install -y curl\nUSER 10001\n`, [
      'PG-DF-007',
      'PG-DF-008',
    ]);
    verifyDockerfileAutofixParity(`FROM alpine:3.20\nRUN ${btBase}apk add curl\nUSER 10001\n`, ['PG-DF-010']);

    // f() { case }, f () { case }, function f { case }, time case, time -p case inside "$(...)"
    const caseIntroducers: Array<{ prefix: string; shell: 'sh' | 'bash' }> = [
      { prefix: 'echo "$(f() { case a in a) echo "don\'t";; esac; })" && ', shell: 'sh' },
      { prefix: 'echo "$(f () { case a in a) echo "don\'t";; esac; })" && ', shell: 'sh' },
      { prefix: 'echo "$(function f { case a in a) echo "don\'t";; esac; })" && ', shell: 'bash' },
      { prefix: 'echo "$(time case a in a) echo "don\'t";; esac)" && ', shell: 'bash' },
      { prefix: 'echo "$(time -p case a in a) echo "don\'t";; esac)" && ', shell: 'bash' },
    ];
    for (const ci of caseIntroducers) {
      expect(
        auditConfig(`FROM alpine:3.20\nRUN ${ci.prefix}chmod 777 /app\nUSER 10001\n`, {
          fileName: 'Dockerfile',
        }).findings.some((f) => f.id === 'PG-DF-014'),
        `Missed PG-DF-014 for ${ci.prefix}`,
      ).toBe(true);
      verifyDockerfileAutofixParity(
        `FROM alpine:3.20\nRUN ${ci.prefix}apk add curl\nUSER 10001\n`,
        ['PG-DF-010'],
        ci.shell,
      );
    }

    // Multi-arch case PG-DF-022 FP guards (0 PG-DF-022 FPs)
    const multiArchSafe = [
      'FROM alpine:3.20\nRUN case "$TARGETARCH" in amd64|arm64) echo ok;; esac\nUSER 10001\n',
      "FROM alpine:3.20\nRUN sh <<'EOF'\ncase \"$TARGETARCH\" in\n  amd64|arm64) echo ok;;\nesac\nEOF\nUSER 10001\n",
      'FROM alpine:3.20\nRUN echo $(case "$TARGETARCH" in amd64|arm64) echo ok;; esac)\nUSER 10001\n',
      'FROM alpine:3.20\nRUN case "$TARGETARCH" in @(amd64|arm64)) echo ok;; esac\nUSER 10001\n',
      'FROM alpine:3.20\nRUN case "$TARGETARCH" in amd64|x86_64) set -o pipefail && echo hi | cat;; esac\nUSER 10001\n',
    ];
    for (const df of multiArchSafe) {
      expect(
        auditConfig(df, { fileName: 'Dockerfile' }).findings.filter((f) => f.id === 'PG-DF-022'),
        `PG-DF-022 FP on:\n${df}`,
      ).toEqual([]);
    }

    // Multi-arch case TP detection + autofix parity (including RUN --mount=...)
    const multiArchApt = verifyDockerfileAutofixParity(
      'FROM debian:12\nRUN case "$TARGETARCH" in amd64|x86_64) apt-get install -y curl;; esac\nUSER 10001\n',
      ['PG-DF-007', 'PG-DF-008'],
    );
    expect(auditConfig(multiArchApt, { fileName: 'Dockerfile' }).findings.filter((f) => f.id === 'PG-DF-022')).toEqual([]);

    const multiArchMount = verifyDockerfileAutofixParity(
      'FROM debian:12\nRUN --mount=type=tmpfs,target=/tmp case "$TARGETARCH" in amd64|arm64) apt-get install -y curl;; esac\nUSER 10001\n',
      ['PG-DF-007', 'PG-DF-008'],
    );
    expect(multiArchMount).toContain('--no-install-recommends');

    verifyDockerfileAutofixParity(
      'FROM alpine:3.20\nRUN case "$TARGETARCH" in amd64|x86_64) apk add curl;; esac\nUSER 10001\n',
      ['PG-DF-010'],
    );

    // Detection of security rules inside top-level case arms + subshell isolation + non-case guard
    expect(
      auditConfig('FROM alpine:3.20\nRUN case "$TARGETARCH" in amd64) sudo echo hi;; esac\nUSER 10001\n', {
        fileName: 'Dockerfile',
      }).findings.some((f) => f.id === 'PG-DF-013'),
    ).toBe(true);
    expect(
      auditConfig('FROM alpine:3.20\nRUN case "$TARGETARCH" in amd64) chmod 777 /app;; esac\nUSER 10001\n', {
        fileName: 'Dockerfile',
      }).findings.some((f) => f.id === 'PG-DF-014'),
    ).toBe(true);
    expect(
      auditConfig('FROM alpine:3.20\nRUN case "$TARGETARCH" in amd64) curl https://example.com/a.sh | sh;; esac\nUSER 10001\n', {
        fileName: 'Dockerfile',
      }).findings.some((f) => f.id === 'PG-DF-015'),
    ).toBe(true);
    expect(
      auditConfig('FROM alpine:3.20\nRUN case "$TARGETARCH" in amd64) curl -k https://example.com;; esac\nUSER 10001\n', {
        fileName: 'Dockerfile',
      }).findings.some((f) => f.id === 'PG-DF-016'),
    ).toBe(true);
    expect(
      auditConfig('FROM alpine:3.20\nRUN case "$TARGETARCH" in amd64|arm64) echo hi | cat;; esac\nUSER 10001\n', {
        fileName: 'Dockerfile',
      }).findings.some((f) => f.id === 'PG-DF-022'),
    ).toBe(true);
    expect(
      auditConfig('FROM alpine:3.20\nRUN ( case a in a) set -o pipefail;; esac ); echo a | cat\nUSER 10001\n', {
        fileName: 'Dockerfile',
      }).findings.some((f) => f.id === 'PG-DF-022'),
    ).toBe(true);
    expect(
      auditConfig('FROM alpine:3.20\nRUN echo $(foo) case a in a|b) cat\nUSER 10001\n', {
        fileName: 'Dockerfile',
      }).findings.some((f) => f.id === 'PG-DF-022'),
    ).toBe(true);
  });

  it('S3-4 [C1 Low #2]: tokenizeKeyValuePairs() handles mid-word apostrophes and nested expansion quotes without swallowing subsequent ENV pairs', async () => {
    const envCases: Array<{ line: string; expectedRule: string; secret?: string }> = [
      {
        line: "ENV GREETING=don't SECRET_KEY=HardcodedEnvSecret99",
        expectedRule: 'PG-DF-004',
        secret: 'HardcodedEnvSecret99',
      },
      {
        line: "ENV NOTE=it's_ok NODE_TLS_REJECT_UNAUTHORIZED=0",
        expectedRule: 'PG-DF-016',
      },
      {
        line: 'ENV A="${X:-"don\'t"}" SECRET_KEY=HardcodedEnvBraceDq99',
        expectedRule: 'PG-DF-004',
        secret: 'HardcodedEnvBraceDq99',
      },
      {
        line: 'ENV A="$(echo "don\'t")" SECRET_KEY=HardcodedEnvCmdSub99',
        expectedRule: 'PG-DF-004',
        secret: 'HardcodedEnvCmdSub99',
      },
      {
        line: 'ENV A="`echo "don\'t"`" SECRET_KEY=HardcodedEnvBt99',
        expectedRule: 'PG-DF-004',
        secret: 'HardcodedEnvBt99',
      },
      {
        line: "ENV A=${X:-don't} B=${Y:-can't} SECRET_KEY=HardcodedEnvBrace99",
        expectedRule: 'PG-DF-004',
        secret: 'HardcodedEnvBrace99',
      },
    ];

    for (const tc of envCases) {
      const df = `FROM alpine:3.20\n${tc.line}\nUSER 10001\n`;
      if (tc.secret) {
        const res = await assertZeroLeakAcrossAllFormats(df, 'Dockerfile', [tc.secret]);
        expect(
          res.findings.some((f) => f.id === tc.expectedRule),
          `Expected ${tc.expectedRule} for ${tc.line}`,
        ).toBe(true);
      } else {
        const res = auditConfig(df, { fileName: 'Dockerfile' });
        expect(
          res.findings.some((f) => f.id === tc.expectedRule),
          `Expected ${tc.expectedRule} for ${tc.line}`,
        ).toBe(true);
      }
    }

    // Preserve existing paired-quote ENV forms & URI apostrophe pairs
    const uriEnv =
      "FROM alpine:3.20\nENV A=postgres://app:${PGPASS:-o'reilly99}@db/a B=postgres://app:${PGPASS2:-o'connor88}@db/b\nUSER 10001\n";
    const uriRes = await assertZeroLeakAcrossAllFormats(uriEnv, 'Dockerfile', ["o'reilly99", "o'connor88"]);
    expect(uriRes.findings.filter((f) => f.id === 'PG-DF-004').length).toBeGreaterThanOrEqual(2);

    const braceQuotedClose = "FROM alpine:3.20\nENV A=${PGPASS:-'a} Hardcoded99'}\nUSER 10001\n";
    await assertZeroLeakAcrossAllFormats(braceQuotedClose, 'Dockerfile', ['Hardcoded99']);
  });

  it('S3-5 [Encapsulation & O(N) Budgets]: keeps ShellScopeStack strictly internal and enforces linear latency on 50 KB adversarial inputs', () => {
    // Public API encapsulation check
    expect('ShellScopeStack' in rootExports).toBe(false);
    expect('ShellScopeStack' in parserIndexExports).toBe(false);

    // 50 KB unclosed backtick inside "${X:-`...}" (with `}` so buildBracketEndMap runs)
    const unclosedBt50k = `echo "\${X:-\`${'a'.repeat(50_000)}}"`;
    scrubInlineSecrets(unclosedBt50k); // warm JIT
    const tBt = performance.now();
    scrubInlineSecrets(unclosedBt50k);
    expect(performance.now() - tBt).toBeLessThan(100);

    // 50 KB repeated `"${X:-` + `}` (3,600 nested backtick spans)
    const repeatedBt50k = `${'"${X:-`'.repeat(7200)}}`;
    scrubInlineSecrets(repeatedBt50k); // warm JIT
    const tRepBt = performance.now();
    scrubInlineSecrets(repeatedBt50k);
    expect(performance.now() - tRepBt).toBeLessThan(150);

    // 50 KB nested "$(case a in a) "
    const nestedCase50k = `${'"$(case a in a) '.repeat(3200)})`;
    scrubInlineSecrets(nestedCase50k); // warm JIT
    const tCase = performance.now();
    scrubInlineSecrets(nestedCase50k);
    expect(performance.now() - tCase).toBeLessThan(80);

    // 50 KB quoted bundled flags
    const quotedBundles50k = `echo "${'-BsNrvfiqtHXEG '.repeat(3400)}"`;
    scrubInlineSecrets(quotedBundles50k); // warm JIT
    const tBundle = performance.now();
    scrubInlineSecrets(quotedBundles50k);
    expect(performance.now() - tBundle).toBeLessThan(80);

    // 50 KB single-quoted R9-03 URLs (both multiline and single-line)
    const sqMultiline50k = "'see https://docs.example.com:8443'=='foo@bar'\n".repeat(1100);
    findCredentialedUris(sqMultiline50k);
    const tSq1 = performance.now();
    expect(findCredentialedUris(sqMultiline50k)).toEqual([]);
    expect(performance.now() - tSq1).toBeLessThan(80);

    const sqSingleLine50k = "'prefix https://docs.example.com:8443'+'@x' ".repeat(1200);
    findCredentialedUris(sqSingleLine50k);
    const tSq2 = performance.now();
    expect(findCredentialedUris(sqSingleLine50k)).toEqual([]);
    expect(performance.now() - tSq2).toBeLessThan(80);

    const sqLeading50k = `${"'".repeat(49_950)}http://u:o'reilly99@h`;
    const tSq3 = performance.now();
    const mSq3 = findCredentialedUris(sqLeading50k);
    expect(mSq3.length).toBe(1);
    expect(mSq3[0]?.password).toBe("o'reilly99");
    expect(performance.now() - tSq3).toBeLessThan(80);

    // 50 KB bigMultiRun Dockerfile (0 ShellScopeStack allocations on hot path)
    const bigMultiRun = `FROM alpine:3.20\nRUN ${'sh -c "echo ok" && '.repeat(2600)}curl https://example.com/a.sh | sh\nUSER 10001\n`;
    auditConfig(bigMultiRun, { fileName: 'Dockerfile' }); // warm JIT
    const tBig = performance.now();
    const bigRes = auditConfig(bigMultiRun, { fileName: 'Dockerfile' });
    expect(performance.now() - tBig).toBeLessThan(150);
    expect(bigRes.findings.some((f) => f.id === 'PG-DF-015')).toBe(true);
  });
});

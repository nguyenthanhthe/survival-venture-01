import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { describe, expect, it } from 'vitest';
import { auditConfig } from '../src/audit.js';
import { autofixConfig } from '../src/autofix/index.js';
import { createBaseline } from '../src/baseline.js';
import { extractRunShellBody, parseDockerfile } from '../src/parsers/dockerfile.js';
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

function verifyRealGitApply(
  fileName: string,
  original: string,
  diff: string,
  expectedFixed: string,
): void {
  const dir = mkdtempSync(join(tmpdir(), 'pg-iter9-git-'));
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

function verifyDockerfileAutofixParity(
  dockerfile: string,
  expectedInitialRuleIds: readonly string[],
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

  // Verify every RUN instruction body in the fixed Dockerfile is valid POSIX /bin/sh
  const parsed = parseDockerfile(fix1.fixed);
  expect(parsed.errors).toEqual([]);
  for (const stage of parsed.stages) {
    for (const instr of stage.instructions) {
      if (instr.keyword === 'RUN' && instr.form !== 'exec') {
        const { shellBody } = extractRunShellBody(instr);
        assertValidPosixSh(shellBody);
      }
    }
  }
  return fix1.fixed;
}

function wrapGhaScriptInjection(scriptLine: string): string {
  return [
    'name: CI',
    'on: push',
    'permissions: { contents: read }',
    'jobs:',
    '  build:',
    '    runs-on: ubuntu-latest',
    '    timeout-minutes: 10',
    '    steps:',
    '      - run: |',
    `          ${scriptLine}`,
    '          echo "${{ github.event.issue.title }}"',
  ].join('\n');
}

describe('Milestone M3 Iteration 9 — Full Remediations (Streams 1, 2 & 3)', () => {
  // =========================================================================
  // STREAM 1: resolveExpandedSubContext, Multi-Arg POSIX eval-Join, Container Bundled -e & QUOTED_FALLBACK_TRIGGER_RE
  // =========================================================================

  it('Stream 1a [resolveExpandedSubContext Remapping]: remaps depth-2 pendingFlagTarget, envSplitString, and trailing script prefixLen without corrupting neighbors', async () => {
    const directCases: Array<{
      input: string;
      secrets: string[];
      mustKeep?: string[];
    }> = [
      {
        input: `env -S "env -S 'mysql -p'" EnvDoublePending99 db`,
        secrets: ['EnvDoublePending99'],
        mustKeep: [' db'],
      },
      {
        input: `env --split-string="env -S 'mysql -p'" EnvEqDoublePending99 db`,
        secrets: ['EnvEqDoublePending99'],
        mustKeep: [' db'],
      },
      {
        input: `env -S "env -S 'curl -u'" "admin:EnvDoubleUser99" https://x`,
        secrets: ['EnvDoubleUser99'],
        mustKeep: ['admin:[REDACTED]', 'https://x'],
      },
      {
        input: `RUN ["sudo", "-u", "root", "env", "-S", "env -S 'mysql -p'", "JsonSudoUEnvDouble99", "db"]`,
        secrets: ['JsonSudoUEnvDouble99'],
        mustKeep: ['"-S"', '"db"'],
      },
      {
        input: `RUN ["sudo", "-u", "root", "env", "-S", "env -S 'curl -u'", "admin:JsonSudoUUser99", "https://x"]`,
        secrets: ['JsonSudoUUser99'],
        mustKeep: ['"admin:[REDACTED]"', '"https://x"'],
      },
      {
        input: `RUN ["env", "-S", "sudo env -S 'mysql -p'", "JsonSudoInnerEnvS99", "db"]`,
        secrets: ['JsonSudoInnerEnvS99'],
        mustKeep: ['"db"'],
      },
      {
        input: `env -S 'su -' '--command=PGPASSWORD=EnvSSuLongCmd99'`,
        secrets: ['EnvSSuLongCmd99'],
        mustKeep: ['--command=PGPASSWORD=[REDACTED]'],
      },
      {
        input: `RUN ["sudo", "env", "-S", "su -", "--command=PGPASSWORD=JsonEnvSSuLong99"]`,
        secrets: ['JsonEnvSSuLong99'],
        mustKeep: ['"--command=PGPASSWORD=[REDACTED]"'],
      },
      {
        input: `env -S 'su -' '--session-command=PGPASSWORD=EnvSSuSessCmd99'`,
        secrets: ['EnvSSuSessCmd99'],
        mustKeep: ['--session-command=PGPASSWORD=[REDACTED]'],
      },
      {
        input: `env -S 'su -' '-cPGPASSWORD=EnvSSuShortCmd99'`,
        secrets: ['EnvSSuShortCmd99'],
        mustKeep: ['-cPGPASSWORD=[REDACTED]'],
      },
      {
        input: `env -S 'su -' '-mcPGPASSWORD=EnvSSuMc99'`,
        secrets: ['EnvSSuMc99'],
        mustKeep: ['-mcPGPASSWORD=[REDACTED]'],
      },
      {
        input: `env -S 'env' '--split-string=PGPASSWORD=NestedEnvSplitEq99'`,
        secrets: ['NestedEnvSplitEq99'],
        mustKeep: ['--split-string=PGPASSWORD=[REDACTED]'],
      },
      {
        input: `env -S "env -i" "--split-string=PGPASSWORD=NestedEnvISplitEq99"`,
        secrets: ['NestedEnvISplitEq99'],
        mustKeep: ['--split-string=PGPASSWORD=[REDACTED]'],
      },
    ];

    for (const tc of directCases) {
      const scrubbed = scrubInlineSecrets(tc.input);
      for (const s of tc.secrets) {
        expect(scrubbed, `scrubInlineSecrets leaked ${s} in: ${tc.input}`).not.toContain(s);
      }
      if (tc.mustKeep) {
        for (const keep of tc.mustKeep) {
          expect(scrubbed, `Expected ${keep} preserved in: ${scrubbed}`).toContain(keep);
        }
      }
      // Pass-2 idempotency
      expect(scrubInlineSecrets(scrubbed)).toBe(scrubbed);
    }

    // Payload-internal pending flag must NOT corrupt unrelated trailing arg
    const internalPending = `env -S "env -S 'mysql -p' db" "arg"`;
    const scrubbedInternal = scrubInlineSecrets(internalPending);
    expect(scrubbedInternal).toContain('"arg"');
    expect(scrubInlineSecrets(scrubbedInternal)).toBe(scrubbedInternal);

    // End-to-end across all 5 export formats (Dockerfile + GHA PG-GHA-014)
    const df = [
      'FROM alpine:3.20',
      `RUN sudo env -S "env -S 'mysql -p'" DfDepth2Pending99 db`,
      `RUN ["sudo", "-u", "root", "env", "-S", "env -S 'mysql -p'", "DfJsonDepth2Pending99", "db"]`,
      `RUN sudo env -S 'su -' '--command=PGPASSWORD=DfEnvSSuCmd99'`,
      'USER 10001',
    ].join('\n');
    await assertZeroLeakAcrossAllFormats(
      df,
      'Dockerfile',
      ['DfDepth2Pending99', 'DfJsonDepth2Pending99', 'DfEnvSSuCmd99'],
      3,
    );

    const gha = wrapGhaScriptInjection(
      `env -S "env -S 'mysql -p'" GhaDepth2Pending99 db && env -S 'su -' '--command=PGPASSWORD=GhaEnvSSuCmd99'`,
    );
    await assertZeroLeakAcrossAllFormats(
      gha,
      '.github/workflows/ci.yml',
      ['GhaDepth2Pending99', 'GhaEnvSSuCmd99'],
      1,
    );
  });

  it('Stream 1b [Structural Multi-Arg POSIX eval-Join & Back-Mapping]: scrubs all multi-arg, chained, escaped, cross-operand, outer-sub, and JSON exec eval forms', async () => {
    const evalCases: Array<{
      input: string;
      secrets: string[];
      mustKeep?: string[];
      exact?: string;
    }> = [
      {
        input: `eval "mysql" "-h db -pEvalSecondArg99" app`,
        secrets: ['EvalSecondArg99'],
        mustKeep: ['"mysql"', 'app'],
      },
      {
        input: `eval "mysql" "-h db -p" "EvalSecondArgMysql99" "mydb"`,
        secrets: ['EvalSecondArgMysql99'],
        mustKeep: ['"mydb"'],
      },
      {
        input: `eval "curl" "-k -u" "admin:EvalSecondArgCurl99" "https://example.com"`,
        secrets: ['EvalSecondArgCurl99'],
        mustKeep: ['admin:[REDACTED]', 'https://example.com'],
      },
      {
        input: `eval "redis-cli" "-h cache -a EvalRedis2nd88" PING`,
        secrets: ['EvalRedis2nd88'],
        mustKeep: ['PING'],
      },
      {
        input: `eval "docker" "login -p EvalDocker2nd77 ghcr.io"`,
        secrets: ['EvalDocker2nd77'],
        mustKeep: ['ghcr.io'],
      },
      {
        input: `eval "docker" "run -ePGPASSWORD=EvalDocker2ndE99 alpine"`,
        secrets: ['EvalDocker2ndE99'],
        mustKeep: ['alpine'],
      },
      {
        input: `eval "sshpass" "-v -p EvalSshpass2nd66 ssh h"`,
        secrets: ['EvalSshpass2nd66'],
      },
      {
        input: `eval "echo ok && mysql" -pEvalAfterAnd99 db`,
        secrets: ['EvalAfterAnd99'],
        mustKeep: ['db'],
      },
      {
        input: `eval "echo ok ; mysql" -pEvalAfterSemi99 db`,
        secrets: ['EvalAfterSemi99'],
      },
      {
        input: `eval "echo ok | mysql" -pEvalAfterPipe99 db`,
        secrets: ['EvalAfterPipe99'],
      },
      {
        input: `eval "echo ok || mysql" -pEvalAfterOr99 db`,
        secrets: ['EvalAfterOr99'],
      },
      {
        input: `eval echo ok '&&' mysql -p EvalChainMysqlPass99`,
        secrets: ['EvalChainMysqlPass99'],
      },
      {
        input: `eval "env -S 'curl -u'" "admin:EvalEnvSCurl99" "https://example.com"`,
        secrets: ['EvalEnvSCurl99'],
      },
      {
        input: `eval "env -S 'mysql -h db'" -pEvalNestedEnvS99 app`,
        secrets: ['EvalNestedEnvS99'],
      },
      {
        input: `eval "env -S 'mysql -p'" EvalDoublePending99 db`,
        secrets: ['EvalDoublePending99'],
        mustKeep: [' db'],
      },
      {
        input: `eval 'su -' '--command=PGPASSWORD=EvalSuLongCmd99'`,
        secrets: ['EvalSuLongCmd99'],
        mustKeep: ['--command=PGPASSWORD=[REDACTED]'],
      },
      {
        input: `eval echo \\$\{PGPASSWORD+EscUnq99}`,
        secrets: ['EscUnq99'],
        exact: `eval echo \\$\{PGPASSWORD+[REDACTED]}`,
      },
      {
        input: `eval "PGPASSWORD='line1" "CrossOpSecret99'"`,
        secrets: ['CrossOpSecret99'],
      },
      {
        input: `eval "echo 'start $(mysql -pOuterSub11 db)" "PGPASSWORD=InnerEval22'"`,
        secrets: ['OuterSub11', 'InnerEval22'],
      },
      {
        input: `RUN ["sudo", "eval", "mysql", "-pJsonEvalMysql44", "db"]`,
        secrets: ['JsonEvalMysql44'],
        mustKeep: ['"db"'],
      },
      {
        input: `RUN ["sudo", "eval", "mysql", "-h db -pJsonEval2nd99", "app"]`,
        secrets: ['JsonEval2nd99'],
        mustKeep: ['"app"'],
      },
      {
        input: `PGPASSWORD=EvalEnv1 eval mysql -pEvalArg2 db`,
        secrets: ['EvalEnv1', 'EvalArg2'],
        mustKeep: ['PGPASSWORD=[REDACTED]', 'db'],
      },
      {
        input: `eval PGPASSWORD=NestedEvalEnv1 eval mysql -pNestedEvalArg2 db`,
        secrets: ['NestedEvalEnv1', 'NestedEvalArg2'],
        mustKeep: ['PGPASSWORD=[REDACTED]', 'db'],
      },
    ];

    for (const tc of evalCases) {
      const scrubbed = scrubInlineSecrets(tc.input);
      for (const s of tc.secrets) {
        expect(scrubbed, `scrubInlineSecrets leaked ${s} in: ${tc.input}`).not.toContain(s);
      }
      if (tc.exact !== undefined) {
        expect(scrubbed).toBe(tc.exact);
      }
      if (tc.mustKeep) {
        for (const keep of tc.mustKeep) {
          expect(scrubbed, `Expected ${keep} preserved in: ${scrubbed}`).toContain(keep);
        }
      }
      // Pass-2 idempotency
      expect(scrubInlineSecrets(scrubbed), `Not idempotent on: ${tc.input}`).toBe(scrubbed);
    }

    // Safe reference preservation inside multi-arg eval
    const safeEvalCases = [
      `eval "mysql" "-h db -p" "$DB_PASS" "mydb"`,
      `eval "mysql" "-h db -p" "\${{ secrets.DB_PASS }}" "mydb"`,
    ];
    for (const safe of safeEvalCases) {
      expect(scrubInlineSecrets(safe)).toBe(safe);
    }

    // End-to-end zero-leak across all 5 export formats
    const df = [
      'FROM alpine:3.20',
      `RUN sudo eval "mysql" "-h db -pDfEval2nd99" app`,
      `RUN sudo eval echo ok '&&' mysql -p DfEvalChain99`,
      `RUN ["sudo", "eval", "mysql", "-h db -pDfJsonEval2nd99", "app"]`,
      'USER 10001',
    ].join('\n');
    await assertZeroLeakAcrossAllFormats(
      df,
      'Dockerfile',
      ['DfEval2nd99', 'DfEvalChain99', 'DfJsonEval2nd99'],
      3,
    );
  });

  it('Stream 1c [Container Bundled -e/-e=/Compose/Kaniko, Multiline -ite & QUOTED_FALLBACK_TRIGGER_RE]: scrubs all bundled/quoted variants while preserving safe refs', async () => {
    const containerCases: Array<{ input: string; secret: string; mustKeep?: string[] }> = [
      { input: `docker run -iePGPASSWORD=DockIe99 alpine ls`, secret: 'DockIe99' },
      { input: `docker run -dePGPASSWORD=DockDe99 alpine ls`, secret: 'DockDe99' },
      { input: `docker run -itePGPASSWORD=DockIte99 alpine ls`, secret: 'DockIte99' },
      { input: `docker run -e=PGPASSWORD=DockEq99 alpine ls`, secret: 'DockEq99' },
      { input: `docker run -ite=PGPASSWORD=DockIteEq99 alpine ls`, secret: 'DockIteEq99' },
      { input: `docker run -TePGPASSWORD=DockTe99 alpine ls`, secret: 'DockTe99' },
      { input: `docker exec -iePGPASSWORD=ExecIe99 web ls`, secret: 'ExecIe99' },
      { input: `docker exec -itePGPASSWORD=ExecIte99 web ls`, secret: 'ExecIte99' },
      {
        input: `RUN ["sudo", "docker", "exec", "-itePGPASSWORD=JsonExecIte99", "web", "ls"]`,
        secret: 'JsonExecIte99',
        mustKeep: ['"web"', '"ls"'],
      },
      { input: `podman run -iePGPASSWORD=PodmanIe99 alpine ls`, secret: 'PodmanIe99' },
      { input: `nerdctl run -iePGPASSWORD=NerdctlIe99 alpine ls`, secret: 'NerdctlIe99' },
      {
        input: `docker-compose run --env=PGPASSWORD=ComposeEnv99 app echo ok`,
        secret: 'ComposeEnv99',
      },
      {
        input: `podman-compose run -ePGPASSWORD=PodmanComposeE99 app echo ok`,
        secret: 'PodmanComposeE99',
      },
      {
        input: `/kaniko/executor --build-arg=NPM_TOKEN=KanikoExecArg99 --dockerfile=Dockerfile`,
        secret: 'KanikoExecArg99',
        mustKeep: ['--dockerfile=Dockerfile'],
      },
      {
        input: `docker run -ite "PGPASSWORD=line1\nDockerIteMl99" alpine ls`,
        secret: 'DockerIteMl99',
      },
      {
        input: `docker run -ie 'PGPASSWORD=line1\nDockerIeMl99' alpine`,
        secret: 'DockerIeMl99',
      },
      {
        input: `docker run -de 'PGPASSWORD=line1\nDockerDeMl99' alpine`,
        secret: 'DockerDeMl99',
      },
      {
        input: `echo 'docker run -ePGPASSWORD=QuotedEFlag99 alpine ls'`,
        secret: 'QuotedEFlag99',
      },
      {
        input: `RUN ["sudo", "echo", "docker run -ePGPASSWORD=JsonEchoEFlag99 alpine ls"]`,
        secret: 'JsonEchoEFlag99',
      },
      {
        input: `ssh host 'docker run -ePGPASSWORD=SshEFlag99 alpine ls'`,
        secret: 'SshEFlag99',
      },
      {
        input: `echo 'curl -HAuthorization:BasicSecret99 example.com'`,
        secret: 'BasicSecret99',
      },
      {
        input: `RUN ["sudo", "echo", "curl -HAuthorization:BasicSecret99 example.com"]`,
        secret: 'BasicSecret99',
      },
      {
        input: `echo 'curl -kHAuthorization:BasicKhSecret99 example.com'`,
        secret: 'BasicKhSecret99',
      },
    ];

    for (const tc of containerCases) {
      const scrubbed = scrubInlineSecrets(tc.input);
      expect(scrubbed, `scrubInlineSecrets leaked ${tc.secret} in: ${tc.input}`).not.toContain(
        tc.secret,
      );
      if (tc.mustKeep) {
        for (const keep of tc.mustKeep) {
          expect(scrubbed).toContain(keep);
        }
      }
      expect(scrubInlineSecrets(scrubbed)).toBe(scrubbed);
    }

    // Safe reference & non-sensitive flag preservation
    const safeContainerCases = [
      `docker run -itePGPASSWORD=$PGPASSWORD alpine ls`,
      `docker run -e=PGPASSWORD=\${{ secrets.PG }} alpine ls`,
      `/kaniko/executor --build-arg=NPM_TOKEN=\${NPM_TOKEN}`,
      `docker exec -u 1000:1000 web ls`,
      `docker run -eNODE_ENV=production alpine ls`,
    ];
    for (const safe of safeContainerCases) {
      expect(scrubInlineSecrets(safe)).toBe(safe);
    }

    // End-to-end 5-format zero-leak check
    const df = [
      'FROM alpine:3.20',
      'RUN <<EOF',
      'sudo docker run -ite "PGPASSWORD=line1',
      'HeredocIteMl99" alpine ls',
      'sudo /kaniko/executor --build-arg=NPM_TOKEN=HeredocKaniko99 --dockerfile=Dockerfile',
      `sudo echo 'curl -kHAuthorization:HeredocKhAuth99 example.com'`,
      'EOF',
      'USER 10001',
    ].join('\n');
    await assertZeroLeakAcrossAllFormats(
      df,
      'Dockerfile',
      ['HeredocIteMl99', 'HeredocKaniko99', 'HeredocKhAuth99'],
      1,
    );
  });

  // =========================================================================
  // STREAM 2: # Inside ${...}, buildBacktickEndMap, Standalone RFC 3986 ' URIs & sawCrossPop Cache
  // =========================================================================

  it('Stream 2a [POSIX # Suppression & Transitive inDoubleBrace Inside ${...}]: scrubs all # and apostrophe expansions while restoring # inside nested $(...)', async () => {
    const braceHashCases: Array<{ runLine: string; secret: string; shCheck?: string }> = [
      {
        runLine: `RUN apt-get install -y curl && echo \${FOO:-a # $(mysql -pBraceHashLeak99 db)}`,
        secret: 'BraceHashLeak99',
        shCheck: `echo \${FOO:-a # $(echo ok)}`,
      },
      {
        runLine: `RUN apt-get install -y curl && echo \${FOO:-a # \`mysql -pBraceHashBt99 db\`}`,
        secret: 'BraceHashBt99',
        shCheck: `echo \${FOO:-a # \`echo ok\`}`,
      },
      {
        runLine: `RUN apt-get install -y curl && echo "\${FOO:-a # $(mysql -pDqBraceHash99 db)}"`,
        secret: 'DqBraceHash99',
        shCheck: `echo "\${FOO:-a # $(echo ok)}"`,
      },
      {
        runLine: `RUN apt-get install -y curl && echo \${PGPASSWORD:-\${ALT:? # $(mysql -pNestedHashLeak99 db)}}`,
        secret: 'NestedHashLeak99',
      },
      {
        runLine: `RUN apt-get install -y curl && echo \${FOO:-a # PGPASSWORD=BraceHashEnv99}`,
        secret: 'BraceHashEnv99',
      },
      {
        runLine: `RUN apt-get install -y curl && echo "\${FOO:-o'reilly $(mysql -u 'root' -pAposBreak99 db)}"`,
        secret: 'AposBreak99',
        shCheck: `echo "\${FOO:-o'reilly $(echo ok)}"`,
      },
      {
        runLine: `RUN apt-get install -y curl && echo "\${A:-\${B:-o'reilly $(mysql -u 'root' -pNestedDqApos99 db)}}"`,
        secret: 'NestedDqApos99',
        shCheck: `echo "\${A:-\${B:-o'reilly $(echo ok)}}"`,
      },
    ];

    for (const tc of braceHashCases) {
      if (tc.shCheck) assertValidPosixSh(tc.shCheck);
      const scrubbed = scrubInlineSecrets(tc.runLine);
      expect(scrubbed, `scrubInlineSecrets leaked ${tc.secret}`).not.toContain(tc.secret);
      expect(scrubInlineSecrets(scrubbed)).toBe(scrubbed);

      const df = `FROM alpine:3.20\n${tc.runLine}\nUSER 10001\n`;
      await assertZeroLeakAcrossAllFormats(df, 'Dockerfile', [tc.secret], 1);
    }

    // Nested $(...) inside ${...} MUST restore shell comment parsing so `# don't break` does NOT swallow next line
    const nestedCmdSubHash = [
      'FROM alpine:3.20',
      'RUN <<EOF',
      `apt-get install -y curl && echo \${FOO:-$( # don't break`,
      'mysql -pInBraceCmdSubHash99 db )}',
      'EOF',
      'USER 10001',
    ].join('\n');
    await assertZeroLeakAcrossAllFormats(
      nestedCmdSubHash,
      'Dockerfile',
      ['InBraceCmdSubHash99'],
      1,
    );

    // Infinite-loop guard verification on `"${FOO:-$'a'}"` (allowSingleQuotes = false with `$'` and `'`)
    const ansiInsideDqBrace = `echo "\${FOO:-\$'a' $(mysql -pNoHangGuard99 db)}"`;
    const scrubbedNoHang = scrubInlineSecrets(ansiInsideDqBrace);
    expect(scrubbedNoHang).not.toContain('NoHangGuard99');
    expect(scrubInlineSecrets(scrubbedNoHang)).toBe(scrubbedNoHang);
  });

  it('Stream 2b [buildBacktickEndMap Complete ${...} Scope Tracking]: prevents desync and phase-shift on "${X:-"don\'t"}" and "${X:-"a # b"}"', async () => {
    const btCases: Array<{ df: string; secret: string; shCheck?: string }> = [
      {
        df: `FROM alpine:3.20\nRUN sudo echo "\${X:-"don't"}" && PGPASSWORD=\`echo BtInnerDqApos99\` && echo 'ok'\nUSER 10001\n`,
        secret: 'BtInnerDqApos99',
        shCheck: `echo "\${X:-"don't"}" && PGPASSWORD=\`echo ok\` && echo 'ok'`,
      },
      {
        df: `FROM alpine:3.20\nRUN apt-get install -y curl && echo "\${X:-"don't"}" && PGPASSWORD=\`echo AptBtInnerDq99\` && echo 'ok'\nUSER 10001\n`,
        secret: 'AptBtInnerDq99',
      },
      {
        df: `FROM alpine:3.20\nRUN sudo echo "\${X:+"don't"}" && PGPASSWORD=\`echo PlusNestedDqBt99\` && echo 'ok'\nUSER 10001\n`,
        secret: 'PlusNestedDqBt99',
        shCheck: `echo "\${X:+"don't"}" && PGPASSWORD=\`echo ok\` && echo 'ok'`,
      },
      {
        df: `FROM alpine:3.20\nRUN <<EOF\nsudo echo "\${X:-"a # b"}" && PGPASSWORD=\`echo SpaceHashNestedDq99\`\necho ok\nEOF\nUSER 10001\n`,
        secret: 'SpaceHashNestedDq99',
      },
      {
        df: `FROM alpine:3.20\nRUN sudo echo "\${X:-"a" o'reilly}" && PGPASSWORD=\`echo AfterInnerDqApos99\` && echo 'ok'\nUSER 10001\n`,
        secret: 'AfterInnerDqApos99',
        shCheck: `echo "\${X:-"a" o'reilly}" && PGPASSWORD=\`echo ok\` && echo 'ok'`,
      },
      {
        df: `FROM alpine:3.20\nRUN sudo echo "\${X:-\${Y:-"don't"}}" && PGPASSWORD=\`echo DoubleNestedDqBrace99\` && echo 'ok'\nUSER 10001\n`,
        secret: 'DoubleNestedDqBrace99',
        shCheck: `echo "\${X:-\${Y:-"don't"}}" && PGPASSWORD=\`echo ok\` && echo 'ok'`,
      },
    ];

    for (const tc of btCases) {
      if (tc.shCheck) assertValidPosixSh(tc.shCheck);
      await assertZeroLeakAcrossAllFormats(tc.df, 'Dockerfile', [tc.secret], 1);
    }

    // GHA PG-GHA-014 phase-shift regression
    const ghaPhaseShift = wrapGhaScriptInjection(
      `echo "\${X:-"don't"}" && echo '\`' && PGPASSWORD=\`echo GhaDqBracePhaseShift99\` && echo $(id) >> $GITHUB_ENV`,
    );
    await assertZeroLeakAcrossAllFormats(
      ghaPhaseShift,
      '.github/workflows/ci.yml',
      ['GhaDqBracePhaseShift99'],
      1,
    );
  });

  it("Stream 2c [Standalone ${X:?http://u:o'reilly99@h} & RFC 3986 Apostrophe URIs]: detects & scrubs across all 4 engines and 5 formats with zero benign FPs", async () => {
    // Direct scrubInlineSecrets assertions
    expect(scrubInlineSecrets(': ${X:?http://u:Plain99@h}')).toBe(': ${X:?http://u:[REDACTED]@h}');
    expect(scrubInlineSecrets(`: "\${X:?http://u:o'reilly99@h}"`)).toBe(
      `: "\${X:?http://u:[REDACTED]@h}"`,
    );
    expect(scrubInlineSecrets(': ${X:?see https://docs.example.com}')).toBe(
      ': ${X:?see https://docs.example.com}',
    );
    expect(scrubInlineSecrets(': "${X:?see https://docs.example.com}"')).toBe(
      ': "${X:?see https://docs.example.com}"',
    );
    // Pass-2 idempotency
    const once = scrubInlineSecrets(`: "\${X:?http://u:o'reilly99@h}"`);
    expect(scrubInlineSecrets(once)).toBe(once);

    // End-to-end Dockerfile RUN across all 5 formats
    const runDf = `FROM alpine:3.20\nRUN : "\${X:?http://u:o'reilly99@h}" && curl -k https://example.com\nUSER 10001\n`;
    await assertZeroLeakAcrossAllFormats(runDf, 'Dockerfile', ["o'reilly99"], 1);

    // All 4 engines (PG-DF-004, PG-DC-006, PG-GHA-010, PG-K8S-017) for apostrophe & GHA '' URIs
    const uriCases: Array<{ uri: string; secret: string }> = [
      { uri: `postgres://app:\${PGPASS:?http://u:o'reilly99@h}@db/app`, secret: "o'reilly99" },
      {
        uri: `postgres://app:\${{ secrets.X || 'http://u:o''reilly99@h' }}@db/app`,
        secret: "o''reilly99",
      },
    ];

    for (const { uri, secret } of uriCases) {
      expect(detectProviderSecretInText(uri)).not.toBeNull();
      expect(detectHardcodedSecret('DATABASE_URL', uri)).not.toBeNull();
      expect(scrubCredentialedUris(uri)).not.toContain(secret);
      const pwdSlice = uri.slice(uri.indexOf(':', 11) + 1, uri.lastIndexOf('@'));
      expect(isSafeUriPassword(pwdSlice)).toBe(false);

      const df = `FROM alpine:3.20\nENV DATABASE_URL="${uri}"\nUSER 10001\n`;
      const dfRes = await assertZeroLeakAcrossAllFormats(df, 'Dockerfile', [secret], 1);
      expect(dfRes.findings.some((f) => f.id === 'PG-DF-004')).toBe(true);

      const dc = `services:\n  app:\n    image: alpine:3.20\n    environment:\n      DATABASE_URL: "${uri}"\n`;
      const dcRes = await assertZeroLeakAcrossAllFormats(dc, 'docker-compose.yml', [secret], 1);
      expect(dcRes.findings.some((f) => f.id === 'PG-DC-006')).toBe(true);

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
      const ghaRes = await assertZeroLeakAcrossAllFormats(
        gha,
        '.github/workflows/ci.yml',
        [secret],
        1,
      );
      expect(ghaRes.findings.some((f) => f.id === 'PG-GHA-010')).toBe(true);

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
    }

    // Benign non-regression (ZERO FPs)
    const benignCases = [
      `postgres://app:\${{ secrets.X || 'https://docs.example.com:8443' }}@db/app`,
      `postgres://app:\${PGPASS:?see https://docs.example.com:8443}@db/app`,
      `echo 'https://docs.example.com:8443' && echo user@example.com`,
    ];
    for (const benign of benignCases) {
      expect(detectProviderSecretInText(benign)).toBeNull();
      expect(scrubCredentialedUris(benign)).toBe(benign);
      expect(scrubInlineSecrets(benign)).toBe(benign);
    }
  });

  it('Stream 2d [Formally Proved sawCrossPop UriSpanCache]: rejects unsound cross-pop cache reuse on constructive counterexamples', () => {
    const ce1 = 'http://u:$(http://v:${a)b}@h';
    const ce2 = 'http://u:${http://v:$(a}b)@h';

    expect(detectProviderSecretInText(ce1)).not.toBeNull();
    expect(detectProviderSecretInText(ce2)).not.toBeNull();
    expect(scrubCredentialedUris(ce1)).toBe('http://u:$(http://v:[REDACTED]@h');
    expect(scrubCredentialedUris(ce2)).toBe('http://u:${http://v:[REDACTED]@h');
  });

  // =========================================================================
  // STREAM 3: Single Shared 7-Bit Smi ShellScopeStack Across All Dockerfile Scanners + Autofix
  // =========================================================================

  it('Stream 3a [ShellScopeStack: Nested "${...}" Inside "..." Across All Dockerfile Rules & Autofix]: detects every rule and maintains PG-04 <-> PG-07 parity', () => {
    const ruleCases: Array<{ ruleId: string; runLine: string; shCheck: string }> = [
      {
        ruleId: 'PG-DF-013',
        runLine: `RUN echo "\${X:-"don't"}" && sudo echo hi`,
        shCheck: `echo "\${X:-"don't"}" && sudo echo hi`,
      },
      {
        ruleId: 'PG-DF-014',
        runLine: `RUN echo "\${X:-"don't"}" && chmod 777 /app`,
        shCheck: `echo "\${X:-"don't"}" && chmod 777 /app`,
      },
      {
        ruleId: 'PG-DF-015',
        runLine: `RUN echo "\${X:-"don't"}" && curl https://example.com/a.sh | sh`,
        shCheck: `echo "\${X:-"don't"}" && curl https://example.com/a.sh | sh`,
      },
      {
        ruleId: 'PG-DF-022',
        runLine: `RUN echo "\${X:-"don't"}" && curl https://example.com/a.sh | sh`,
        shCheck: `echo "\${X:-"don't"}" && curl https://example.com/a.sh | sh`,
      },
      {
        ruleId: 'PG-DF-016',
        runLine: `RUN echo "\${X:-"don't"}" && curl -k https://example.com`,
        shCheck: `echo "\${X:-"don't"}" && curl -k https://example.com`,
      },
      {
        ruleId: 'PG-DF-016',
        runLine: `RUN curl "\${X:-"don't"}" -k https://example.com`,
        shCheck: `curl "\${X:-"don't"}" -k https://example.com`,
      },
      {
        ruleId: 'PG-DF-022',
        runLine: `RUN echo "\${X:-"don't"}" && echo a | cat`,
        shCheck: `echo "\${X:-"don't"}" && echo a | cat`,
      },
      {
        ruleId: 'PG-DF-014',
        runLine: `RUN echo "\${X:-o'reilly}" && chmod 777 /app`,
        shCheck: `echo "\${X:-o'reilly}" && chmod 777 /app`,
      },
      {
        ruleId: 'PG-DF-014',
        runLine: `RUN echo "\${A:-"\${B:-"don't"}"}" && chmod 777 /app`,
        shCheck: `echo "\${A:-"\${B:-"don't"}"}" && chmod 777 /app`,
      },
      {
        ruleId: 'PG-DF-014',
        runLine: `RUN echo "\${A:-\${B:-o'reilly}}" && chmod 777 /app`,
        shCheck: `echo "\${A:-\${B:-o'reilly}}" && chmod 777 /app`,
      },
      {
        ruleId: 'PG-DF-014',
        runLine: `RUN echo "\${X:-}" && chmod 777 /app`,
        shCheck: `echo "\${X:-}" && chmod 777 /app`,
      },
      {
        ruleId: 'PG-DF-014',
        runLine: `RUN echo "\${X:-"}"}" && chmod 777 /app`,
        shCheck: `echo "\${X:-"}"}" && chmod 777 /app`,
      },
      {
        ruleId: 'PG-DF-014',
        runLine: `RUN echo "\${X:-"a\\"b"}" && chmod 777 /app`,
        shCheck: `echo "\${X:-"a\\"b"}" && chmod 777 /app`,
      },
      {
        ruleId: 'PG-DF-014',
        runLine: `RUN echo "\${X:-\\"}" && chmod 777 /app`,
        shCheck: `echo "\${X:-\\"}" && chmod 777 /app`,
      },
      {
        ruleId: 'PG-DF-015',
        runLine: `RUN eval "\${X:-$(curl https://example.com/a.sh)}"`,
        shCheck: `eval "\${X:-$(curl https://example.com/a.sh)}"`,
      },
      {
        ruleId: 'PG-DF-022',
        runLine: `RUN ( set -o pipefail; echo "\${X:-"don't"}" ); echo a | cat`,
        shCheck: `( set -o pipefail; echo "\${X:-"don't"}" ); echo a | cat`,
      },
    ];

    for (const tc of ruleCases) {
      assertValidPosixSh(tc.shCheck);
      const df = `FROM alpine:3.20\n${tc.runLine}\nUSER 10001\n`;
      const res = auditConfig(df, { fileName: 'Dockerfile' });
      expect(
        res.findings.some((f) => f.id === tc.ruleId),
        `Expected ${tc.ruleId} on: ${tc.runLine}`,
      ).toBe(true);
    }

    // Heredoc detection after `"${X:-"don't"}"`
    const heredocDf = [
      'FROM alpine:3.20',
      `RUN echo "\${X:-"don't"}" && cat <<EOF`,
      'hello',
      'EOF',
      'USER 10001',
    ].join('\n');
    const parsedHeredoc = parseDockerfile(heredocDf);
    expect(parsedHeredoc.errors).toEqual([]);
    const runHeredoc = parsedHeredoc.stages[0]?.instructions.find((i) => i.keyword === 'RUN');
    expect(runHeredoc?.form).toBe('heredoc');

    // Autofix parity + real git apply + /bin/sh -n
    verifyDockerfileAutofixParity(
      `FROM debian:12-slim\nRUN echo "\${X:-"don't"}" && apt-get update && apt-get install -y curl\nUSER 10001\n`,
      ['PG-DF-007', 'PG-DF-008'],
    );
    verifyDockerfileAutofixParity(
      `FROM alpine:3.20\nRUN echo "\${X:-"don't"}" && apk add curl\nUSER 10001\n`,
      ['PG-DF-010'],
    );

    // Unclosed malformed input: zero crash, zero hang
    const malformed = auditConfig(`FROM alpine:3.20\nRUN echo "\${X:-abc\nUSER 10001\n`, {
      fileName: 'Dockerfile',
    });
    expect(Array.isArray(malformed.findings)).toBe(true);
  });

  it('Stream 3b [ShellScopeStack: # and Operators Inside Unquoted ${...}]: detects rules after ${X:- #foo}, prevents false splits/FPs, and splices autofix outside ${...}', () => {
    const positiveCases: Array<{ ruleId: string; runLine: string; shCheck: string }> = [
      {
        ruleId: 'PG-DF-013',
        runLine: `RUN echo \${X:- #foo} && sudo echo hi`,
        shCheck: `echo \${X:- #foo} && sudo echo hi`,
      },
      {
        ruleId: 'PG-DF-014',
        runLine: `RUN echo \${X:- #foo} && chmod 777 /app`,
        shCheck: `echo \${X:- #foo} && chmod 777 /app`,
      },
      {
        ruleId: 'PG-DF-015',
        runLine: `RUN echo \${X:- #foo} && curl https://example.com/a.sh | sh`,
        shCheck: `echo \${X:- #foo} && curl https://example.com/a.sh | sh`,
      },
      {
        ruleId: 'PG-DF-022',
        runLine: `RUN echo \${X:- #foo} && curl https://example.com/a.sh | sh`,
        shCheck: `echo \${X:- #foo} && curl https://example.com/a.sh | sh`,
      },
      {
        ruleId: 'PG-DF-016',
        runLine: `RUN echo \${X:- #foo} && curl -k https://example.com`,
        shCheck: `echo \${X:- #foo} && curl -k https://example.com`,
      },
      {
        ruleId: 'PG-DF-016',
        runLine: `RUN curl \${X:- #foo} -k https://example.com`,
        shCheck: `curl \${X:- #foo} -k https://example.com`,
      },
      {
        ruleId: 'PG-DF-022',
        runLine: `RUN echo \${X:- #foo} && echo a | cat`,
        shCheck: `echo \${X:- #foo} && echo a | cat`,
      },
      {
        ruleId: 'PG-DF-014',
        runLine: `RUN echo \${X:-a;b} && chmod 777 /app`,
        shCheck: `echo \${X:-a;b} && chmod 777 /app`,
      },
      {
        ruleId: 'PG-DF-015',
        runLine: `RUN echo \${X:-a&b} && curl https://example.com/a.sh | sh`,
        shCheck: `echo \${X:-a&b} && curl https://example.com/a.sh | sh`,
      },
    ];

    for (const tc of positiveCases) {
      assertValidPosixSh(tc.shCheck);
      const df = `FROM alpine:3.20\n${tc.runLine}\nUSER 10001\n`;
      const res = auditConfig(df, { fileName: 'Dockerfile' });
      expect(
        res.findings.some((f) => f.id === tc.ruleId),
        `Expected ${tc.ruleId} on: ${tc.runLine}`,
      ).toBe(true);
    }

    // Zero-FP checks: bare `{` does NOT push brace depth; `;`, `|`, `)` inside `${...}` do NOT split or close subshells
    const bareBraceCommentDf = `FROM alpine:3.20\nRUN echo \${X:-{a} # real comment && sudo echo hi\nUSER 10001\n`;
    assertValidPosixSh(`echo \${X:-{a} # real comment && sudo echo hi`);
    expect(
      auditConfig(bareBraceCommentDf, { fileName: 'Dockerfile' }).findings.filter(
        (f) => f.id === 'PG-DF-013',
      ),
    ).toHaveLength(0);

    const semiInsideBraceDf = `FROM alpine:3.20\nRUN echo \${X:-a;chmod 777 /app}\nUSER 10001\n`;
    assertValidPosixSh(`echo \${X:-a;chmod 777 /app}`);
    expect(
      auditConfig(semiInsideBraceDf, { fileName: 'Dockerfile' }).findings.filter(
        (f) => f.id === 'PG-DF-014',
      ),
    ).toHaveLength(0);

    const pipeInsideBraceDf = `FROM alpine:3.20\nRUN echo \${X:-a|b}\nUSER 10001\n`;
    assertValidPosixSh(`echo \${X:-a|b}`);
    expect(
      auditConfig(pipeInsideBraceDf, { fileName: 'Dockerfile' }).findings.filter(
        (f) => f.id === 'PG-DF-022',
      ),
    ).toHaveLength(0);

    const parenInsideBraceSubshellDf = `FROM alpine:3.20\nRUN ( set -o pipefail; echo \${X:-a)b}; echo a | cat )\nUSER 10001\n`;
    expect(
      auditConfig(parenInsideBraceSubshellDf, { fileName: 'Dockerfile' }).findings.filter(
        (f) => f.id === 'PG-DF-022',
      ),
    ).toHaveLength(0);

    // Heredoc detection after `${X:- #foo}`
    const heredocBraceDf = [
      'FROM alpine:3.20',
      `RUN echo \${X:- #foo} && cat <<EOF`,
      'hello',
      'EOF',
      'USER 10001',
    ].join('\n');
    const parsedHeredoc = parseDockerfile(heredocBraceDf);
    expect(parsedHeredoc.errors).toEqual([]);
    const runHeredoc = parsedHeredoc.stages[0]?.instructions.find((i) => i.keyword === 'RUN');
    expect(runHeredoc?.form).toBe('heredoc');

    // Autofix parity + cleanup splicing strictly AFTER `}` (never inside `${X:- #foo}`)
    verifyDockerfileAutofixParity(
      `FROM debian:12-slim\nRUN echo \${X:- #foo} && apt-get install -y curl\nUSER 10001\n`,
      ['PG-DF-007', 'PG-DF-008'],
    );
    const fixedAfterBrace = verifyDockerfileAutofixParity(
      `FROM debian:12-slim\nRUN apt-get install -y curl && echo \${X:- #foo}\nUSER 10001\n`,
      ['PG-DF-007', 'PG-DF-008'],
    );
    expect(fixedAfterBrace).toContain(`echo \${X:- #foo} && rm -rf /var/lib/apt/lists/*`);

    verifyDockerfileAutofixParity(
      `FROM alpine:3.20\nRUN echo \${X:- #foo} && apk add curl\nUSER 10001\n`,
      ['PG-DF-010'],
    );
  });

  it('Stream 3c [ShellScopeStack: POSIX case ... in ... esac Inside "$(...)"] : handles all POSIX/Bash case variants across all rules & autofix', () => {
    const caseCases: Array<{
      ruleIds: string[];
      runLine: string;
      shCheck?: string;
      bashCheck?: string;
    }> = [
      {
        ruleIds: ['PG-DF-014'],
        runLine: `RUN echo "$(case a in a) echo "don't";; esac)" && chmod 777 /app`,
        shCheck: `echo "$(case a in a) echo "don't";; esac)" && chmod 777 /app`,
      },
      {
        ruleIds: ['PG-DF-013', 'PG-DF-015', 'PG-DF-016', 'PG-DF-022'],
        runLine: `RUN echo "$(case a in a) echo "don't";; esac)" && sudo curl -k https://example.com/a.sh | sh`,
        shCheck: `echo "$(case a in a) echo "don't";; esac)" && sudo curl -k https://example.com/a.sh | sh`,
      },
      {
        ruleIds: ['PG-DF-013', 'PG-DF-015', 'PG-DF-016', 'PG-DF-022'],
        runLine: `RUN echo "$(case a in (a) echo "don't";; esac)" && sudo curl -k https://example.com/a.sh | sh`,
        shCheck: `echo "$(case a in (a) echo "don't";; esac)" && sudo curl -k https://example.com/a.sh | sh`,
      },
      {
        ruleIds: ['PG-DF-016'],
        runLine: `RUN curl "$(case a in a) echo "don't";; esac)" -k https://example.com`,
        shCheck: `curl "$(case a in a) echo "don't";; esac)" -k https://example.com`,
      },
      {
        ruleIds: ['PG-DF-014'],
        runLine: `RUN echo "$( (case a in a) echo ok;; esac) ; echo "can't" )" && chmod 777 /app`,
        shCheck: `echo "$( (case a in a) echo ok;; esac) ; echo "can't" )" && chmod 777 /app`,
      },
      {
        ruleIds: ['PG-DF-014'],
        runLine: `RUN echo "$(case a in a) (echo "don't");; b) echo "won't";; esac)" && chmod 777 /app`,
        shCheck: `echo "$(case a in a) (echo "don't");; b) echo "won't";; esac)" && chmod 777 /app`,
      },
      {
        ruleIds: ['PG-DF-014'],
        runLine: `RUN echo "$(case a in a) case b in b) echo "don't";; esac;; esac)" && chmod 777 /app`,
        shCheck: `echo "$(case a in a) case b in b) echo "don't";; esac;; esac)" && chmod 777 /app`,
      },
      {
        ruleIds: ['PG-DF-014'],
        runLine: `RUN echo "$(if true; then case a in a) echo "don't";; esac; fi)" && chmod 777 /app`,
        shCheck: `echo "$(if true; then case a in a) echo "don't";; esac; fi)" && chmod 777 /app`,
      },
      {
        ruleIds: ['PG-DF-014'],
        runLine: `RUN echo "$(echo case)" && chmod 777 /app`,
        shCheck: `echo "$(echo case)" && chmod 777 /app`,
      },
      {
        ruleIds: ['PG-DF-014'],
        runLine: `RUN echo "$(case a in a) echo esac;; b) echo "don't";; esac)" && chmod 777 /app`,
        shCheck: `echo "$(case a in a) echo esac;; b) echo "don't";; esac)" && chmod 777 /app`,
      },
      {
        ruleIds: ['PG-DF-014'],
        runLine: `RUN echo "$(case esac in *) echo "don't";; esac)" && chmod 777 /app`,
        shCheck: `echo "$(case esac in *) echo "don't";; esac)" && chmod 777 /app`,
      },
      {
        ruleIds: ['PG-DF-014'],
        runLine: `RUN echo "$(case a in esac)" && chmod 777 /app`,
        shCheck: `echo "$(case a in esac)" && chmod 777 /app`,
      },
      {
        ruleIds: ['PG-DF-014'],
        runLine: `RUN echo "$(case a in a) echo "don't"; esac)" && chmod 777 /app`,
        shCheck: `echo "$(case a in a) echo "don't"; esac)" && chmod 777 /app`,
      },
      {
        ruleIds: ['PG-DF-014'],
        runLine: `RUN echo "$(case a in(a) echo "don't";; esac)" && chmod 777 /app`,
        shCheck: `echo "$(case a in(a) echo "don't";; esac)" && chmod 777 /app`,
      },
      {
        ruleIds: ['PG-DF-014'],
        runLine: `RUN echo "\${X:-$(case a in a) echo "don't";; esac)}" && chmod 777 /app`,
        shCheck: `echo "\${X:-$(case a in a) echo "don't";; esac)}" && chmod 777 /app`,
      },
      {
        ruleIds: ['PG-DF-014'],
        runLine: `RUN echo "$(case a in a) echo hi;& b) echo "don't";; esac)" && chmod 777 /app`,
        bashCheck: `echo "$(case a in a) echo hi;& b) echo "don't";; esac)" && chmod 777 /app`,
      },
      {
        ruleIds: ['PG-DF-014'],
        runLine: `RUN echo "$(case a in a) echo hi;;& b) echo "don't";; esac)" && chmod 777 /app`,
        bashCheck: `echo "$(case a in a) echo hi;;& b) echo "don't";; esac)" && chmod 777 /app`,
      },
      {
        ruleIds: ['PG-DF-014'],
        runLine: `RUN echo "$(echo ok)" && chmod 777 /app`,
        shCheck: `echo "$(echo ok)" && chmod 777 /app`,
      },
      {
        ruleIds: ['PG-DF-014'],
        runLine: `RUN echo "$( (echo hi) )" && chmod 777 /app`,
        shCheck: `echo "$( (echo hi) )" && chmod 777 /app`,
      },
      {
        ruleIds: ['PG-DF-014'],
        runLine: `RUN echo "$((1 + 2))" && chmod 777 /app`,
        shCheck: `echo "$((1 + 2))" && chmod 777 /app`,
      },
    ];

    for (const tc of caseCases) {
      if (tc.shCheck) assertValidPosixSh(tc.shCheck);
      if (tc.bashCheck) assertValidBash(tc.bashCheck);
      const df = `FROM alpine:3.20\n${tc.runLine}\nUSER 10001\n`;
      const findings = auditConfig(df, { fileName: 'Dockerfile' }).findings;
      for (const id of tc.ruleIds) {
        expect(
          findings.some((f) => f.id === id),
          `Expected ${id} on: ${tc.runLine}`,
        ).toBe(true);
      }
    }

    // Comment with `)` inside multiline heredoc case
    const caseCommentScript = `echo "$(case a in a) echo hi # comment )\nesac)" && chmod 777 /app`;
    assertValidPosixSh(caseCommentScript);
    const caseCommentDf = `FROM alpine:3.20\nRUN <<EOF\n${caseCommentScript}\nEOF\nUSER 10001\n`;
    expect(
      auditConfig(caseCommentDf, { fileName: 'Dockerfile' }).findings.some(
        (f) => f.id === 'PG-DF-014',
      ),
    ).toBe(true);

    // Autofix parity on `case ... esac` + `apk add`
    verifyDockerfileAutofixParity(
      `FROM alpine:3.20\nRUN echo "$(case a in a) echo "don't";; esac)" && apk add curl\nUSER 10001\n`,
      ['PG-DF-010'],
    );

    // Unclosed malformed case: zero crash, zero hang
    const unclosedCase = auditConfig(
      `FROM alpine:3.20\nRUN echo "$(case a in a) echo hi\nUSER 10001\n`,
      { fileName: 'Dockerfile' },
    );
    expect(Array.isArray(unclosedCase.findings)).toBe(true);
  });

  // =========================================================================
  // STREAM 4: Strict O(N) Performance Budgets Across All Iteration 9 Stress Vectors
  // =========================================================================

  it('Performance [O(N) Budgets]: meets strict warm latency budgets across all Iteration 9 stress vectors', () => {
    const bigMultiRun = `FROM alpine:3.20\nRUN ${'sh -c "echo ok" && '.repeat(2600)}curl https://example.com/a.sh | sh\nUSER 10001\n`;
    const nestedCmdSub = `FROM alpine:3.20\nRUN ${'"$(echo '.repeat(4000)}\nUSER 10001\n`;
    const nestedBrace = `FROM alpine:3.20\nRUN ${'"${X:-'.repeat(8000)}\nUSER 10001\n`;
    const nestedCase = `FROM alpine:3.20\nRUN ${'"$(case a in a) '.repeat(3125)}\nUSER 10001\n`;
    const mixedUri100 = ('http://a:${$( '.repeat(35) + ')}@ ').repeat(100);
    const mixedUri200 = ('http://a:${$( '.repeat(35) + ')}@ ').repeat(200);
    const eval5000 = `${'eval '.repeat(5000)}mysql -pEvalStress99 db`;
    const eval12k = `eval ${'arg '.repeat(12000)}-a`;
    const quotedBundles50k = [
      `echo '${' -itdPTe'.repeat(6250)}'`,
      `echo '${' -kHAuthorization'.repeat(2940)}'`,
      `echo '${' -ePGPASSWORD'.repeat(3840)}'`,
      `echo '${'-s'.repeat(25000)}'`,
    ];

    // Warm up JIT across Sparkplug/Maglev/TurboFan (2 passes) so tier-up pauses do not distort 2-vCPU Vitest runs
    for (let w = 0; w < 2; w += 1) {
      auditConfig(bigMultiRun, { fileName: 'Dockerfile' });
      auditConfig(nestedCmdSub, { fileName: 'Dockerfile' });
      auditConfig(nestedBrace, { fileName: 'Dockerfile' });
      auditConfig(nestedCase, { fileName: 'Dockerfile' });
      findCredentialedUris(mixedUri100);
      scrubInlineSecrets(eval5000);
      scrubInlineSecrets(eval12k);
      scrubInlineSecrets(quotedBundles50k[0] ?? '');
    }

    const tBig = performance.now();
    const bigRes = auditConfig(bigMultiRun, { fileName: 'Dockerfile' });
    const dtBig = performance.now() - tBig;
    expect(bigRes.findings.some((f) => f.id === 'PG-DF-015')).toBe(true);
    expect(dtBig, `bigMultiRun took ${dtBig.toFixed(2)}ms`).toBeLessThan(40);

    for (const [label, df] of [
      ['nestedCmdSub', nestedCmdSub],
      ['nestedBrace', nestedBrace],
      ['nestedCase', nestedCase],
    ] as const) {
      const t0 = performance.now();
      auditConfig(df, { fileName: 'Dockerfile' });
      const dt = performance.now() - t0;
      expect(dt, `${label} took ${dt.toFixed(2)}ms`).toBeLessThan(40);
    }

    const tM100 = performance.now();
    const m100 = findCredentialedUris(mixedUri100);
    const dtM100 = performance.now() - tM100;
    expect(m100.length).toBeGreaterThanOrEqual(100);
    expect(dtM100, `mixedUri100 took ${dtM100.toFixed(2)}ms`).toBeLessThan(30);

    const tM200 = performance.now();
    const m200 = findCredentialedUris(mixedUri200);
    const dtM200 = performance.now() - tM200;
    expect(m200.length).toBeGreaterThanOrEqual(200);
    expect(dtM200, `mixedUri200 took ${dtM200.toFixed(2)}ms`).toBeLessThan(50);

    const tEval5k = performance.now();
    const outEval5k = scrubInlineSecrets(eval5000);
    const dtEval5k = performance.now() - tEval5k;
    expect(outEval5k).not.toContain('EvalStress99');
    expect(dtEval5k, `5000x eval took ${dtEval5k.toFixed(2)}ms`).toBeLessThan(40);

    const tEval12k = performance.now();
    scrubInlineSecrets(eval12k);
    const dtEval12k = performance.now() - tEval12k;
    expect(dtEval12k, `12k-word eval took ${dtEval12k.toFixed(2)}ms`).toBeLessThan(50);

    for (let idx = 0; idx < quotedBundles50k.length; idx += 1) {
      const sample = quotedBundles50k[idx] ?? '';
      const t0 = performance.now();
      scrubInlineSecrets(sample);
      const dt = performance.now() - t0;
      expect(dt, `quotedBundle[${idx}] took ${dt.toFixed(2)}ms`).toBeLessThan(25);
    }
  });
});

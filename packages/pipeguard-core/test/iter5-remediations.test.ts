import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseDocument } from 'yaml';
import { describe, expect, it } from 'vitest';
import {
  auditBatchFiles,
  auditConfig,
  autofixConfig,
  createBaseline,
  createCombinedPatch,
  exportExecutiveReportHtml,
  exportJunitXml,
  exportSarif,
} from '../src/index.js';
import {
  buildDocumentAliasIndex,
  materializeDanglingAliases,
} from '../src/parsers/yaml-ast.js';
import { detectArtifactTypeWithParsedYaml } from '../src/parsers/detect.js';
import { extractRunShellBody, parseDockerfile } from '../src/parsers/dockerfile.js';
import { scrubInlineSecrets } from '../src/rules/helpers.js';
import { detectHardcodedSecret, isSensitiveEnvKey } from '../src/shared/secrets.js';

function verifyGitApplyExact(fileName: string, original: string, fixed: string, diff: string): void {
  const dir = mkdtempSync(join(tmpdir(), 'pg-iter5-git-'));
  try {
    execFileSync('git', ['init', '-q'], { cwd: dir });
    const subDir = fileName.includes('/') ? fileName.slice(0, fileName.lastIndexOf('/')) : '';
    if (subDir) {
      execFileSync('mkdir', ['-p', join(dir, subDir)]);
    }
    const targetPath = join(dir, fileName);
    const patchPath = join(dir, 'fix.patch');
    writeFileSync(targetPath, original, 'utf8');
    writeFileSync(patchPath, diff, 'utf8');
    execFileSync('git', ['apply', '--check', patchPath], { cwd: dir, stdio: 'pipe' });
    execFileSync('git', ['apply', patchPath], { cwd: dir, stdio: 'pipe' });
    const applied = readFileSync(targetPath, 'utf8');
    expect(applied).toBe(fixed);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function assertDockerfileShellSyntaxValid(
  dockerfileText: string,
  shellBin: '/bin/sh' | 'bash' = '/bin/sh',
): void {
  const parsed = parseDockerfile(dockerfileText);
  expect(parsed.errors).toHaveLength(0);
  for (const instr of parsed.instructions) {
    if (instr.keyword !== 'RUN' || instr.form === 'exec') continue;
    const { shellBody } = extractRunShellBody(instr);
    execFileSync(shellBin, ['-n'], { input: shellBody, stdio: 'pipe' });
  }
}

describe('Milestone M3 Iteration 5 — Dangling Alias Re-Homing, Dockerfile Exec/Subshell/FP Fixes & Zero-Secret Hardening', () => {
  // =========================================================================
  // ITEM 1: materializeDanglingAliases() Re-Homing & safeSerializeYamlDoc()
  // =========================================================================

  it('Item 1: re-homes dangling YAML anchors (> 64 refs, cyclic anchors, redefined anchors) and never crashes on undefined/forward aliases', () => {
    // 1a. GHA with 70 dangling `*p` refs after replacing `permissions: &p write-all`
    const refs70 = Array.from({ length: 70 }, () => '  - *p').join('\n');
    const gha70 = `name: CI
on: push
permissions: &p write-all
concurrency: { group: c, cancel-in-progress: true }
x-refs:
${refs70}
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - run: echo ok
`;
    const ghaFix = autofixConfig(gha70, { fileName: '.github/workflows/ci.yml', type: 'github-actions' });
    expect(ghaFix.parseErrors).toHaveLength(0);
    expect(ghaFix.changed).toBe(true);
    // Single re-homed anchor + 69 aliases -> compact output, zero bloat
    expect(ghaFix.fixed.match(/&p\b/g)?.length).toBe(1);
    expect(ghaFix.fixed.match(/\*p\b/g)?.length).toBe(69);
    const ghaParsed = parseDocument(ghaFix.fixed, { uniqueKeys: true, merge: true }).toJS() as {
      permissions: { contents: string };
      'x-refs': string[];
    };
    expect(ghaParsed.permissions.contents).toBe('read');
    expect(ghaParsed['x-refs']).toHaveLength(70);
    expect(ghaParsed['x-refs'].every((v) => v === 'write-all')).toBe(true);
    // 0 remaining fixables, Pass-2 idempotent, real git apply
    const ghaAfter = auditConfig(ghaFix.fixed, { fileName: '.github/workflows/ci.yml' });
    expect(ghaAfter.findings.filter((f) => f.fixable)).toHaveLength(0);
    const ghaPass2 = autofixConfig(ghaFix.fixed, { fileName: '.github/workflows/ci.yml', type: 'github-actions' });
    expect(ghaPass2.changed).toBe(false);
    expect(ghaPass2.fixed).toBe(ghaFix.fixed);
    verifyGitApplyExact('.github/workflows/ci.yml', gha70, ghaFix.fixed, ghaFix.diff);

    // 1b. Compose with 70 dangling `*ca` refs after deleting `cap_add: &ca [SYS_ADMIN]`
    const caRefs70 = Array.from({ length: 70 }, () => '  - *ca').join('\n');
    const compose70 = `x-refs:
  dummy: ok
services:
  app:
    image: nginx:1.27
    cap_add: &ca
      - SYS_ADMIN
    cap_drop: ["ALL"]
    read_only: true
    security_opt: ["no-new-privileges:true"]
    mem_limit: "256m"
    restart: unless-stopped
x-after:
${caRefs70}
`;
    const dcFix = autofixConfig(compose70, { fileName: 'docker-compose.yml', type: 'compose' });
    expect(dcFix.parseErrors).toHaveLength(0);
    expect(dcFix.changed).toBe(true);
    const dcParsed = parseDocument(dcFix.fixed, { uniqueKeys: true, merge: true }).toJS() as {
      'x-after': string[][];
    };
    expect(dcParsed['x-after']).toHaveLength(70);
    expect(dcParsed['x-after'].every((arr) => arr[0] === 'SYS_ADMIN')).toBe(true);
    expect(auditConfig(dcFix.fixed, { fileName: 'docker-compose.yml' }).findings.filter((f) => f.fixable)).toHaveLength(0);
    expect(autofixConfig(dcFix.fixed, { fileName: 'docker-compose.yml', type: 'compose' }).changed).toBe(false);
    verifyGitApplyExact('docker-compose.yml', compose70, dcFix.fixed, dcFix.diff);

    // 1c. Kubernetes with 70 dangling `*ca` refs after deleting `capabilities.add: &ca [SYS_ADMIN]`
    const k8s70 = `apiVersion: v1
kind: Pod
metadata:
  name: app-pod
  namespace: prod
spec:
  automountServiceAccountToken: false
  containers:
    - name: app
      image: acme/app:1.2.3
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        runAsNonRoot: true
        capabilities:
          drop: ["ALL"]
          add: &ca ["SYS_ADMIN"]
      resources:
        requests: { cpu: "100m", memory: "128Mi" }
        limits: { cpu: "200m", memory: "256Mi" }
x-after:
${caRefs70}
`;
    const k8sFix = autofixConfig(k8s70, { fileName: 'k8s/pod.yaml', type: 'kubernetes' });
    expect(k8sFix.parseErrors).toHaveLength(0);
    expect(k8sFix.changed).toBe(true);
    expect(auditConfig(k8sFix.fixed, { fileName: 'k8s/pod.yaml' }).findings.filter((f) => f.fixable)).toHaveLength(0);
    expect(autofixConfig(k8sFix.fixed, { fileName: 'k8s/pod.yaml', type: 'kubernetes' }).changed).toBe(false);

    // 1d. Cyclic dangling anchor: Compose `cap_add: &c [SYS_ADMIN, *c]` + `x-ref: *c`
    const composeCyclic = `services:
  app:
    image: nginx:1.27
    cap_add: &c [SYS_ADMIN, *c]
    cap_drop: ["ALL"]
    read_only: true
    security_opt: ["no-new-privileges:true"]
    mem_limit: "256m"
    restart: unless-stopped
x-ref: *c
`;
    const cyclicFix = autofixConfig(composeCyclic, { fileName: 'docker-compose.yml', type: 'compose' });
    expect(cyclicFix.parseErrors).toHaveLength(0);
    expect(cyclicFix.changed).toBe(true);
    expect(cyclicFix.fixed).toContain('&c');
    expect(cyclicFix.fixed).toContain('*c');
    expect(auditConfig(cyclicFix.fixed, { fileName: 'docker-compose.yml' }).findings.filter((f) => f.fixable)).toHaveLength(0);
    expect(autofixConfig(cyclicFix.fixed, { fileName: 'docker-compose.yml', type: 'compose' }).changed).toBe(false);

    // 1e. Redefined dangling anchor: 70 pre-redefinition `*p` + later `&p read-only` + post-redefinition `*p`
    const ghaRedef70 = `name: CI
on: push
permissions: &p write-all
concurrency: { group: c, cancel-in-progress: true }
x-before:
${refs70}
x-redef: &p read-only
x-after: *p
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - run: echo ok
`;
    const redefFix = autofixConfig(ghaRedef70, { fileName: '.github/workflows/ci.yml', type: 'github-actions' });
    expect(redefFix.parseErrors).toHaveLength(0);
    expect(redefFix.changed).toBe(true);
    const redefParsed = parseDocument(redefFix.fixed, { uniqueKeys: true, merge: true }).toJS() as {
      permissions: { contents: string };
      'x-before': string[];
      'x-redef': string;
      'x-after': string;
    };
    expect(redefParsed.permissions.contents).toBe('read');
    expect(redefParsed['x-before']).toHaveLength(70);
    expect(redefParsed['x-before'].every((v) => v === 'write-all')).toBe(true);
    expect(redefParsed['x-redef']).toBe('read-only');
    expect(redefParsed['x-after']).toBe('read-only');
    expect(autofixConfig(redefFix.fixed, { fileName: '.github/workflows/ci.yml', type: 'github-actions' }).changed).toBe(false);

    // 1f. Batch audit + combined patch on 70-alias files + broken undefined/forward alias files never throw
    const ghaUndefinedAlias = `name: CI
on: push
permissions: write-all
x-bad: *never_defined
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
`;
    const ghaForwardAlias = `name: CI
on: push
permissions: write-all
x-fwd: *later
later: &later foo
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
`;
    const composeUndefinedAlias = `services:
  app:
    image: nginx:1.27
    privileged: true
x-bad: *never_defined
`;
    const k8sUndefinedAlias = `apiVersion: v1
kind: Pod
metadata:
  name: bad-pod
spec:
  containers:
    - name: app
      image: acme/app:1.2.3
x-bad: *never_defined
`;
    for (const [content, fileName, type] of [
      [ghaUndefinedAlias, '.github/workflows/bad.yml', 'github-actions'],
      [ghaForwardAlias, '.github/workflows/fwd.yml', 'github-actions'],
      [composeUndefinedAlias, 'docker-compose.yml', 'compose'],
      [k8sUndefinedAlias, 'k8s/bad.yaml', 'kubernetes'],
    ] as const) {
      const res = autofixConfig(content, { fileName, type });
      expect(res.changed).toBe(false);
      expect(res.fixed).toBe(content);
      expect(res.appliedFixes).toHaveLength(0);
      expect(res.parseErrors.length).toBeGreaterThan(0);
    }

    const batch = auditBatchFiles(
      [
        { path: '.github/workflows/ci.yml', content: gha70 },
        { path: '.github/workflows/bad.yml', content: ghaUndefinedAlias },
        { path: 'docker-compose.yml', content: compose70 },
      ],
      { computeAutofix: true },
    );
    expect(batch.files).toHaveLength(3);
    const patch = createCombinedPatch(batch);
    expect(patch).toContain('--- a/.github/workflows/ci.yml');
    expect(patch).toContain('--- a/docker-compose.yml');
    expect(patch).not.toContain('bad.yml');

    // 1g. Root-level alias frame update guard in materializeDanglingAliases()
    const rootAliasDoc = parseDocument('*missing_root\n', { logLevel: 'silent' });
    buildDocumentAliasIndex(rootAliasDoc);
    expect(() => materializeDanglingAliases(rootAliasDoc)).not.toThrow();
  });

  // =========================================================================
  // ITEM 2: PG-DF-015 Single-Quoted $(curl ...) FP, --proxy-insecure, pipefail, ANSI-C
  // =========================================================================

  it('Item 2: eliminates PG-DF-015 single-quote FPs, detects --proxy-insecure, honors exec-form pipefail, and handles ANSI-C quotes in Dockerfile splitters', () => {
    // 2a. 4 textbook safe single-quoted $(curl ...) commands MUST emit 0 PG-DF-015
    const safeRuns = [
      `RUN sh -c 'VERSION=$(curl -fsSL https://example.com/version) && echo "$VERSION"'`,
      `RUN bash -c 'SHA=$(curl -fsSL https://example.com/app.sha256) && echo "$SHA  /tmp/app" | sha256sum -c -'`,
      `RUN bash -c 'echo "$(curl -fsSL https://example.com/status)"'`,
      `RUN python3 -c 'print("$(curl https://example.com)")'`,
    ];
    for (const runLine of safeRuns) {
      const df = `FROM alpine:3.20\n${runLine}\nUSER 10001\n`;
      const res = auditConfig(df, { fileName: 'Dockerfile' });
      expect(res.findings.filter((f) => f.id === 'PG-DF-015'), `Unexpected FP on: ${runLine}`).toHaveLength(0);
    }

    // 2b. Dangerous curl substitution variants MUST still fire PG-DF-015
    const unsafeRuns = [
      'RUN sh -c "$(curl -fsSL https://example.com/a.sh)"',
      `RUN bash -c 'eval "$(curl -fsSL https://example.com/a.sh)"'`,
      `RUN eval '$(curl -fsSL https://example.com/a.sh)'`,
      `RUN eval $'$(curl -fsSL https://example.com/a.sh)'`,
    ];
    for (const runLine of unsafeRuns) {
      const df = `FROM alpine:3.20\n${runLine}\nUSER 10001\n`;
      const res = auditConfig(df, { fileName: 'Dockerfile' });
      expect(res.findings.filter((f) => f.id === 'PG-DF-015'), `Expected TP on: ${runLine}`).toHaveLength(1);
    }

    // 2c. PG-DF-016: curl --proxy-insecure
    const proxyInsecureDf = 'FROM alpine:3.20\nRUN curl --proxy-insecure https://example.com\nUSER 10001\n';
    expect(auditConfig(proxyInsecureDf, { fileName: 'Dockerfile' }).findings.filter((f) => f.id === 'PG-DF-016')).toHaveLength(1);

    // 2d. PG-DF-022: exec-form RUN with -o pipefail flag satisfies pipefail
    const execPipefailOk = [
      'RUN ["bash", "-o", "pipefail", "-c", "curl -fsSL https://example.com | grep ok"]',
      'RUN ["bash", "-euo", "pipefail", "-c", "curl -fsSL https://example.com | grep ok"]',
      'RUN ["bash", "-opipefail", "-c", "curl -fsSL https://example.com | grep ok"]',
      'RUN ["/usr/bin/env", "bash", "-o", "pipefail", "-c", "curl -fsSL https://example.com | grep ok"]',
    ];
    for (const runLine of execPipefailOk) {
      const df = `FROM debian:12-slim\n${runLine}\nUSER 10001\n`;
      const res = auditConfig(df, { fileName: 'Dockerfile' });
      expect(res.findings.filter((f) => f.id === 'PG-DF-022'), `Unexpected PG-DF-022 on: ${runLine}`).toHaveLength(0);
    }
    // `-o pipefail` AFTER the script operand is positional arg ($1/$2), NOT a shell flag!
    const execPipefailAfterScript =
      'FROM debian:12-slim\nRUN ["bash", "-c", "echo hi | grep hi", "_", "-o", "pipefail"]\nUSER 10001\n';
    expect(
      auditConfig(execPipefailAfterScript, { fileName: 'Dockerfile' }).findings.filter((f) => f.id === 'PG-DF-022'),
    ).toHaveLength(1);

    // 2e. ANSI-C $'...' quote handling in Dockerfile shell splitters
    const ansiCurlPipe = `FROM debian:12-slim\nRUN echo $'it\\'s ok' && curl https://example.invalid/s.sh | sh\nUSER 10001\n`;
    expect(auditConfig(ansiCurlPipe, { fileName: 'Dockerfile' }).findings.filter((f) => f.id === 'PG-DF-015')).toHaveLength(1);

    const ansiCurlTls = `FROM debian:12-slim\nRUN echo $'it\\'s ok' && curl -k https://example.invalid\nUSER 10001\n`;
    expect(auditConfig(ansiCurlTls, { fileName: 'Dockerfile' }).findings.filter((f) => f.id === 'PG-DF-016')).toHaveLength(1);

    const ansiBashDashC = `FROM debian:12-slim\nRUN bash -c $'echo \\'ok\\' && curl https://example.invalid/s.sh | sh'\nUSER 10001\n`;
    expect(auditConfig(ansiBashDashC, { fileName: 'Dockerfile' }).findings.filter((f) => f.id === 'PG-DF-015')).toHaveLength(1);

    const ansiApt = `FROM debian:12-slim\nRUN echo $'it\\'s ok' && apt-get install -y curl\nUSER 10001\n`;
    const ansiAptIds = auditConfig(ansiApt, { fileName: 'Dockerfile' }).findings.map((f) => f.id);
    expect(ansiAptIds).toContain('PG-DF-007');
    expect(ansiAptIds).toContain('PG-DF-008');
    const ansiAptFix = autofixConfig(ansiApt, { fileName: 'Dockerfile' });
    expect(ansiAptFix.changed).toBe(true);
    expect(ansiAptFix.fixed).toContain('apt-get install --no-install-recommends -y curl && rm -rf /var/lib/apt/lists/*');
    expect(auditConfig(ansiAptFix.fixed, { fileName: 'Dockerfile' }).findings.filter((f) => f.fixable)).toHaveLength(0);
    assertDockerfileShellSyntaxValid(ansiAptFix.fixed, 'bash');
  });

  // =========================================================================
  // ITEM 3: Exec-Form RUN Wrapper Skipping & POSIX -c Extraction
  // =========================================================================

  it('Item 3: unifies extractRunShellBody() for exec-form combined flags (-ce/-ceu), --, /usr/bin/env, and /usr/bin/sudo', () => {
    const cases: Array<{ run: string; expectedIds: string[]; absentIds?: string[] }> = [
      {
        run: 'RUN ["sh", "-ce", "curl https://example.com/a.sh | sh"]',
        expectedIds: ['PG-DF-015', 'PG-DF-022'],
      },
      {
        run: 'RUN ["sh", "-ceu", "curl https://example.com/a.sh | sh"]',
        expectedIds: ['PG-DF-015', 'PG-DF-022'],
      },
      {
        run: 'RUN ["sh", "-c", "--", "curl https://example.com/a.sh | sh"]',
        expectedIds: ['PG-DF-015', 'PG-DF-022'],
      },
      {
        run: 'RUN ["/usr/bin/env", "sh", "-c", "curl https://example.com/a.sh | sh"]',
        expectedIds: ['PG-DF-015'],
      },
      {
        run: 'RUN ["/usr/bin/sudo", "sh", "-c", "curl https://example.com/a.sh | sh"]',
        expectedIds: ['PG-DF-013', 'PG-DF-015'],
      },
      {
        run: 'RUN ["sh", "-ce", "chmod 777 /app"]',
        expectedIds: ['PG-DF-014'],
      },
      {
        run: 'RUN ["sh", "-ce", "curl -k https://example.com"]',
        expectedIds: ['PG-DF-016'],
      },
      {
        run: 'RUN ["sh", "-ce", "apt-get install -y curl"]',
        expectedIds: ['PG-DF-007', 'PG-DF-008'],
      },
      {
        run: 'RUN ["/usr/bin/env", "NODE_TLS_REJECT_UNAUTHORIZED=0", "sh", "-c", "curl https://example.com"]',
        expectedIds: ['PG-DF-016'],
      },
      {
        run: 'RUN ["echo", "curl https://example.com/a.sh | sh"]',
        expectedIds: [],
        absentIds: ['PG-DF-015'],
      },
    ];

    for (const c of cases) {
      const df = `FROM alpine:3.20\n${c.run}\nUSER 10001\n`;
      const res = auditConfig(df, { fileName: 'Dockerfile' });
      const ids = res.findings.map((f) => f.id);
      for (const expectedId of c.expectedIds) {
        expect(ids, `Expected ${expectedId} for ${c.run}`).toContain(expectedId);
      }
      for (const absentId of c.absentIds ?? []) {
        expect(ids, `Unexpected ${absentId} for ${c.run}`).not.toContain(absentId);
      }
    }
  });

  // =========================================================================
  // ITEM 4: Dockerfile Subshell Grouping & Trailing `&` Auto-Fix
  // =========================================================================

  it('Item 4: preserves subshell grouping delimiters and handles trailing background & with valid /bin/sh -n and git apply', () => {
    const subshellCases: Array<{ input: string; expectedSubstring: string }> = [
      {
        input: 'FROM node:22-slim\nWORKDIR /app\nCOPY package*.json ./\nRUN (cd /app && npm install)\nUSER 10001:10001\nCMD ["node"]\n',
        expectedSubstring: 'RUN (cd /app && npm ci)',
      },
      {
        input: 'FROM node:22-slim\nWORKDIR /app\nCOPY package*.json ./\nRUN (cd /app && npm i)\nUSER 10001:10001\n',
        expectedSubstring: 'RUN (cd /app && npm ci)',
      },
      {
        input: 'FROM node:22-slim\nWORKDIR /app\nCOPY package*.json ./\nRUN (npm install)\nUSER 10001:10001\n',
        expectedSubstring: 'RUN (npm ci)',
      },
      {
        input: 'FROM debian:12-slim\nRUN (apt-get update && apt-get install)\nUSER 10001:10001\n',
        expectedSubstring: 'RUN (apt-get update && apt-get install --no-install-recommends) && rm -rf /var/lib/apt/lists/*',
      },
      {
        input: 'FROM python:3.12-slim\nRUN (pip3 install)\nUSER 10001:10001\n',
        expectedSubstring: 'RUN (pip3 install --no-cache-dir)',
      },
      {
        input: 'FROM python:3.12-slim\nRUN (python3 -m pip install)\nUSER 10001:10001\n',
        expectedSubstring: 'RUN (python3 -m pip install --no-cache-dir)',
      },
      {
        input: 'FROM alpine:3.20\nRUN (apk add)\nUSER 10001:10001\n',
        expectedSubstring: 'RUN (apk add --no-cache)',
      },
      {
        input: 'FROM debian:12-slim\nRUN apt-get install -y curl &\nUSER 10001:10001\n',
        expectedSubstring: 'RUN apt-get install --no-install-recommends -y curl & wait && rm -rf /var/lib/apt/lists/*',
      },
      {
        input: 'FROM debian:12-slim\nRUN apt-get install -y curl & # bg install\nUSER 10001:10001\n',
        expectedSubstring: 'RUN apt-get install --no-install-recommends -y curl & wait && rm -rf /var/lib/apt/lists/* # bg install',
      },
      {
        input: 'FROM debian:12-slim\nRUN apt-get install -y curl 2>&1\nUSER 10001:10001\n',
        expectedSubstring: 'RUN apt-get install --no-install-recommends -y curl 2>&1 && rm -rf /var/lib/apt/lists/*',
      },
    ];

    for (const tc of subshellCases) {
      const fix1 = autofixConfig(tc.input, { fileName: 'Dockerfile', type: 'dockerfile' });
      expect(fix1.parseErrors).toHaveLength(0);
      expect(fix1.changed).toBe(true);
      expect(fix1.fixed).toContain(tc.expectedSubstring);
      assertDockerfileShellSyntaxValid(fix1.fixed);
      const afterFixable = auditConfig(fix1.fixed, { fileName: 'Dockerfile' }).findings.filter((f) => f.fixable);
      expect(afterFixable, `Remaining fixables on:\n${fix1.fixed}`).toHaveLength(0);
      const fix2 = autofixConfig(fix1.fixed, { fileName: 'Dockerfile', type: 'dockerfile' });
      expect(fix2.changed).toBe(false);
      expect(fix2.fixed).toBe(fix1.fixed);
      verifyGitApplyExact('Dockerfile', tc.input, fix1.fixed, fix1.diff);
    }
  });

  // =========================================================================
  // ITEM 5: Zero-Secret Guarantee Across All Round-4 Leak Paths + Provable O(N)
  // =========================================================================

  it('Item 5: eliminates ALL Round-4 inline secret leaks across JSON, SARIF, JUnit, HTML & Baseline while preserving safe refs and O(N) scaling', async () => {
    // 5a-5e Dockerfile end-to-end leak sweep
    const dfSecrets = [
      'AnsiDfLeak_9911',
      'AnsiDfLeak_9922',
      'AnsiDfLeak_9933',
      'MyAnsiCUser99',
      'E2eEscLeak_7733',
      'EscHdrLeak_7744',
      'MySplitEscHdr99',
      'MySplitEscApi99',
      'MidSegEscPass99',
      'MyBareApi99',
      'MyBareAuth99',
      'MyBareQ99',
      'MyBareApiQ99',
      'DesyncSecret1',
      'DesyncSecret2',
      'LeakSemiPart99',
      'LeakPipePart99',
      'LeakAmpPart99',
      'MyBraceLeak99',
      'BacktickMysqlPass123',
      'BacktickRedisPass456',
      'BacktickDockerPass789',
      'BacktickAssignSec99',
      'TimeFlagMysqlPass111',
      'TimeFmtMysqlPass222',
      'SudoBundledPass333',
      'EnvSMysqlPass444',
      'QuotedUFlagPass123',
      'QuotedPFlagPass456',
      'QuotedAFlagPass789',
      'RedisEnvPass222',
      'RedisAuthPass333',
      'SshPassSecret123',
      'Http10Pass123',
      'Http11Pass124',
      'ProgressBarPass125',
      'MyDepth3Api99',
      'MyMixDepth4Leak99',
      'Depth4CmdSubPass123',
    ];

    const dfPayload = [
      'FROM debian:12-slim',
      `RUN apt-get install -y curl && echo $'it\\'s ok' && curl -u 'admin:AnsiDfLeak_9911' https://example.invalid`,
      `RUN apt-get install -y curl && echo $'it\\'s ok' && curl --token 'AnsiDfLeak_9922' https://example.invalid`,
      `RUN apt-get install -y curl && echo $'foo\\'bar' && API_KEY='AnsiDfLeak_9933' curl https://example.invalid`,
      `RUN sh -c $'curl -u admin:\\'MyAnsiCUser99\\' https://example.invalid/a.sh | sh'`,
      `RUN sh -c "API_KEY=\\"part1\\\\\\" E2eEscLeak_7733\\" && curl https://example.invalid/s.sh | sh"`,
      `RUN sh -c "curl -H \\"Authorization: Bearer tok1\\\\\\" EscHdrLeak_7744\\" https://example.invalid/s.sh | sh"`,
      `RUN sh -c "curl -H \\"Authorization: Bearer \\"MySplitEscHdr99 https://example.invalid/a.sh | sh"`,
      `RUN sh -c "curl -H \\"X-API-Key: \\"MySplitEscApi99 https://example.invalid/a.sh | sh"`,
      `RUN apt-get install -y curl && sh -c "mysql -e \\"SELECT 1; SELECT 2\\" -pMidSegEscPass99 db"`,
      `RUN curl -H X-API-Key:MyBareApi99 -H Authorization:MyBareAuth99 https://example.invalid/a.sh | sh`,
      `RUN curl -H Authorization:" Bearer MyBareQ99" -H X-API-Key:" MyBareApiQ99" https://example.invalid/a.sh | sh`,
      `RUN apt-get install -y curl && echo $(echo ')' && curl -H 'Authorization: Bearer DesyncSecret1 DesyncSecret2' https://example.invalid)`,
      `RUN PGPASSWORD=\${PGPASSWORD:-MySemi;LeakSemiPart99} psql | cat`,
      `RUN PGPASSWORD=\${PGPASSWORD:-MyPipe|LeakPipePart99} psql | cat`,
      `RUN PGPASSWORD=\${PGPASSWORD:-MyAmp&LeakAmpPart99} psql | cat`,
      `RUN PGPASSWORD=\${PGPASSWORD:-"a} MyBraceLeak99"} psql | cat`,
      `RUN apt-get install -y curl && echo \`mysql -pBacktickMysqlPass123 -e "SELECT 1"\``,
      `RUN apt-get install -y curl && echo \`redis-cli -h cache -p 6379 -a BacktickRedisPass456 PING\``,
      `RUN apt-get install -y curl && echo \`docker login -u admin -p BacktickDockerPass789 ghcr.io\``,
      `RUN PGPASSWORD=\`echo BacktickAssignSec99\` psql | cat`,
      `RUN apt-get install -y curl && time -p mysql -pTimeFlagMysqlPass111 -e "SELECT 1"`,
      `RUN apt-get install -y curl && /usr/bin/time -f "%e" mysql -pTimeFmtMysqlPass222 -e "SELECT 1"`,
      `RUN apt-get install -y curl && sudo -Eu root mysql -pSudoBundledPass333 -e "SELECT 1"`,
      `RUN apt-get install -y curl && env -S mysql -pEnvSMysqlPass444 -e "SELECT 1"`,
      `RUN apt-get install -y curl && curl "-u" "admin:QuotedUFlagPass123" https://example.invalid`,
      `RUN apt-get install -y curl && mysql "-pQuotedPFlagPass456" -e "SELECT 1"`,
      `RUN apt-get install -y curl && redis-cli "-a" "QuotedAFlagPass789" PING`,
      `RUN apt-get install -y curl && REDISCLI_AUTH=RedisEnvPass222 redis-cli -h cache -p 6379 PING`,
      `RUN apt-get install -y curl && REDIS_AUTH=RedisAuthPass333 redis-cli -h cache -p 6379 PING`,
      `RUN apt-get install -y sshpass && sshpass -p SshPassSecret123 ssh user@host id`,
      `RUN apt-get install -y curl && curl -0u admin:Http10Pass123 -1u admin:Http11Pass124 -#u admin:ProgressBarPass125 https://example.invalid`,
      `RUN echo $(echo $(echo $(curl -H "X-API-Key: MyDepth3Api99" https://example.invalid))) | sh`,
      `RUN sh -c "bash -c 'sh -c \\"$(echo PGPASSWORD=MyMixDepth4Leak99)\\"'" | cat`,
      `RUN apt-get install -y curl && echo $(echo $(echo $(echo $(mysql -pDepth4CmdSubPass123))))`,
      'USER 10001',
      '',
    ].join('\n');

    const dfAudit = auditConfig(dfPayload, { fileName: 'Dockerfile' });
    expect(dfAudit.findings.length).toBeGreaterThan(20);
    const dfJson = JSON.stringify(dfAudit);
    const dfSarif = exportSarif(dfAudit.findings);
    const dfJunit = exportJunitXml(dfAudit.findings);
    const dfHtml = await exportExecutiveReportHtml(dfAudit, { originalContent: dfPayload });
    const dfBaseline = JSON.stringify(createBaseline(dfAudit.findings));

    for (const secret of dfSecrets) {
      expect(dfJson, `Dockerfile JSON leaked ${secret}`).not.toContain(secret);
      expect(dfSarif, `Dockerfile SARIF leaked ${secret}`).not.toContain(secret);
      expect(dfJunit, `Dockerfile JUnit leaked ${secret}`).not.toContain(secret);
      expect(dfHtml, `Dockerfile HTML leaked ${secret}`).not.toContain(secret);
      expect(dfBaseline, `Dockerfile Baseline leaked ${secret}`).not.toContain(secret);
    }

    // Also verify GHA PG-GHA-009 & PG-GHA-014 zero-leak across JSON/SARIF/JUnit/HTML
    const ghaSecrets = [
      'MyGhaBareApi99',
      'MyGhaBareAuth99',
      'MyGhaBareQ99',
      'MyGha14AnsiC99',
      'MyGha14EscSplit99',
      'MyGha14Semi99',
      'MyGha14Depth399',
    ];
    const ghaPayload = `name: SecretSweep
on: push
permissions: { contents: read }
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - run: |
          curl -H X-API-Key:MyGhaBareApi99 -H Authorization:MyGhaBareAuth99 -H Authorization:" Bearer MyGhaBareQ99" https://example.invalid/s.sh | sh
          sh -c $'API_KEY=\\'MyGha14AnsiC99\\' && echo $(id)' >> $GITHUB_ENV
          sh -c "curl -H \\"Authorization: Bearer \\"MyGha14EscSplit99 https://example.invalid" >> $GITHUB_ENV
          PGPASSWORD=\${PGPASSWORD:-a;MyGha14Semi99} echo ok >> $GITHUB_ENV
          echo $(echo $(echo $(curl -H "X-API-Key: MyGha14Depth399" https://example.invalid))) >> $GITHUB_ENV
`;
    const ghaAudit = auditConfig(ghaPayload, { fileName: '.github/workflows/sweep.yml' });
    const ghaJson = JSON.stringify(ghaAudit);
    const ghaSarif = exportSarif(ghaAudit.findings);
    const ghaJunit = exportJunitXml(ghaAudit.findings);
    const ghaHtml = await exportExecutiveReportHtml(ghaAudit, { originalContent: ghaPayload });
    for (const secret of ghaSecrets) {
      expect(ghaJson, `GHA JSON leaked ${secret}`).not.toContain(secret);
      expect(ghaSarif, `GHA SARIF leaked ${secret}`).not.toContain(secret);
      expect(ghaJunit, `GHA JUnit leaked ${secret}`).not.toContain(secret);
      expect(ghaHtml, `GHA HTML leaked ${secret}`).not.toContain(secret);
    }

    // Verify safe reference preservation & non-FP behavior
    expect(scrubInlineSecrets('curl -H Authorization:" Bearer ${{ secrets.TOKEN }}" https://x')).toBe(
      'curl -H Authorization:" Bearer ${{ secrets.TOKEN }}" https://x',
    );
    expect(scrubInlineSecrets('curl -H X-API-Key:" ${{ secrets.API_KEY }}" https://x')).toBe(
      'curl -H X-API-Key:" ${{ secrets.API_KEY }}" https://x',
    );
    expect(scrubInlineSecrets('curl -H X-API-Key:$API_KEY https://x')).toBe(
      'curl -H X-API-Key:$API_KEY https://x',
    );
    expect(scrubInlineSecrets('FROM ghcr.io/org/api-key:v1.2.3')).toBe(
      'FROM ghcr.io/org/api-key:v1.2.3',
    );
    expect(scrubInlineSecrets('echo `redis-cli -h cache -p 6379 -a SecretPass PING`')).toBe(
      'echo `redis-cli -h cache -p 6379 -a [REDACTED] PING`',
    );
    expect(scrubInlineSecrets('docker run "-u" "1000:1000" "-p" "8080:80" alpine')).toBe(
      'docker run "-u" "1000:1000" "-p" "8080:80" alpine',
    );
    expect(isSensitiveEnvKey('REDISCLI_AUTH')).toBe(true);
    expect(isSensitiveEnvKey('REDIS_AUTH')).toBe(true);
    expect(isSensitiveEnvKey('REDIS_AUTH_ENABLED')).toBe(false);
    expect(detectHardcodedSecret('API_KEY', '${API_KEY:-HardcodedFallbackSecret99}')).not.toBeNull();
    expect(detectHardcodedSecret('API_KEY', '${API_KEY:-$ALT_API_KEY}')).toBeNull();
    expect(detectHardcodedSecret('API_KEY', '${API_KEY:?must be set}')).toBeNull();

    // Verify strict O(N) scaling across old + Round-4 DoS payloads (< 100 ms each)
    const dosVectors: Array<{ label: string; input: string; mustScrub: string }> = [
      { label: 'unclosed $(echo \')\' x 2500', input: `${"$(echo ')' ".repeat(2500)}API_KEY=SecDoS1`, mustScrub: 'SecDoS1' },
      { label: 'unclosed ${ x 5000', input: `${'${ '.repeat(5000)}API_KEY=SecDoS2`, mustScrub: 'SecDoS2' },
      { label: 'escaped \\\\\\" x 8000', input: `sh -c "${'\\\\\\"'.repeat(8000)}" && API_KEY=SecDoS3`, mustScrub: 'SecDoS3' },
      { label: 'standalone $\'a\\\'; x 5000', input: `${"$'a\\';".repeat(5000)} API_KEY=SecDoS4`, mustScrub: 'SecDoS4' },
      { label: 'backticks x 5000', input: `${'`a` '.repeat(5000)}API_KEY=SecDoS5`, mustScrub: 'SecDoS5' },
    ];
    for (const v of dosVectors) {
      const t0 = performance.now();
      const scrubbed = scrubInlineSecrets(v.input);
      const elapsed = performance.now() - t0;
      expect(scrubbed, `${v.label} leaked ${v.mustScrub}`).not.toContain(v.mustScrub);
      expect(elapsed, `${v.label} took ${elapsed.toFixed(1)} ms`).toBeLessThan(100);
    }
  });

  // =========================================================================
  // ITEM 6: Single-Parse YAML Auto-Detection in auditConfig()
  // =========================================================================

  it('Item 6: avoids double-parsing YAML during auto-detection in auditConfig() with single-parse parity', () => {
    const k8s4000 = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: perf-role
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

    // Structural proof: detectArtifactTypeWithParsedYaml returns the already-parsed YAML stream
    const detectedK8s = detectArtifactTypeWithParsedYaml(k8s4000, 'k8s.yaml');
    expect(detectedK8s.detection.type).toBe('kubernetes');
    expect(detectedK8s.parsedYaml?.docs).toHaveLength(1);
    const detectedDc = detectArtifactTypeWithParsedYaml(dc4000, 'docker-compose.yml');
    expect(detectedDc.detection.type).toBe('compose');
    expect(detectedDc.parsedYaml?.docs).toHaveLength(1);

    // Warm JIT on smaller aliased docs, then verify auto-detect runs in single-parse time
    auditConfig(k8s4000, { fileName: 'k8s.yaml' });
    auditConfig(dc4000, { fileName: 'docker-compose.yml' });

    const tK8sAuto = performance.now();
    const resAutoK8s = auditConfig(k8s4000, { fileName: 'k8s.yaml' });
    const k8sAutoMs = performance.now() - tK8sAuto;
    const tK8sExp = performance.now();
    const resExplicitK8s = auditConfig(k8s4000, { fileName: 'k8s.yaml', type: 'kubernetes' });
    const k8sExpMs = performance.now() - tK8sExp;
    expect(resAutoK8s.parseErrors).toHaveLength(0);
    expect(resAutoK8s.findings).toEqual(resExplicitK8s.findings);
    expect(k8sAutoMs, `4,000-line K8s auto took ${k8sAutoMs.toFixed(1)} ms (explicit ${k8sExpMs.toFixed(1)} ms)`).toBeLessThan(200);

    const tDcAuto = performance.now();
    const resAutoDc = auditConfig(dc4000, { fileName: 'docker-compose.yml' });
    const dcAutoMs = performance.now() - tDcAuto;
    const tDcExp = performance.now();
    const resExplicitDc = auditConfig(dc4000, { fileName: 'docker-compose.yml', type: 'compose' });
    const dcExpMs = performance.now() - tDcExp;
    expect(resAutoDc.parseErrors).toHaveLength(0);
    expect(resAutoDc.findings).toEqual(resExplicitDc.findings);
    expect(dcAutoMs, `4,000-line Compose auto took ${dcAutoMs.toFixed(1)} ms (explicit ${dcExpMs.toFixed(1)} ms)`).toBeLessThan(200);
  });
});

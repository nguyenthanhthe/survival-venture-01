import { existsSync } from 'node:fs';
import type { Page } from '@playwright/test';
import {
  TEST_IDS,
  expect,
  gotoRoute,
  readFieldText,
  test,
} from '../../helpers/zero-egress';
import {
  parseCliFindingsJson,
  runPipeguard,
  withTempDir,
} from '../../helpers/cli';
import type { AuditFindingContract } from '../../helpers/cli';
import {
  PG_COMPOSE_VULNERABLE,
  PG_DOCKERFILE_HARDENED,
  PG_DOCKERFILE_VULNERABLE,
  PG_GHA_HARDENED,
  PG_GHA_VULNERABLE_RCE_COST,
  PG_K8S_VULNERABLE_MULTIDOC,
  XSS_PAYLOADS,
} from '../../helpers/data-fixtures';

function findingPrimaryText(f: AuditFindingContract): string {
  return `${f.id} ${f.title} ${f.message}`;
}

function matchingFindings(
  findings: readonly AuditFindingContract[],
  pattern: RegExp,
): AuditFindingContract[] {
  return findings.filter((f) => pattern.test(findingPrimaryText(f)));
}

async function readPostureScore(page: Page): Promise<number> {
  const raw = (await readFieldText(page.getByTestId(TEST_IDS.pgPostureScore))).trim();
  const match = raw.match(/-?\d+(?:\.\d+)?/);
  if (!match) {
    throw new Error(`Unable to parse numeric posture score from "${raw}"`);
  }
  const value = Number(match[0]);
  if (!Number.isFinite(value)) {
    throw new Error(`Posture score is non-finite: "${raw}"`);
  }
  return value;
}

function assertBasicYamlIntegrity(yamlText: string, label: string): void {
  expect(yamlText.trim().length, `${label}: empty YAML`).toBeGreaterThan(0);
  expect(yamlText, `${label}: YAML must not use leading tab indentation`).not.toMatch(/^\t/m);
  expect(yamlText, `${label}: corrupted JS stringification`).not.toMatch(
    /\[object Object\]|:\s*undefined\b|:\s*NaN\b/,
  );
}

function assertBasicDockerfileIntegrity(dfText: string, label: string): void {
  expect(dfText, `${label}: missing FROM instruction`).toMatch(/^\s*FROM\s+\S+/im);
  expect(dfText, `${label}: corrupted JS stringification`).not.toMatch(
    /\[object Object\]|\bundefined\b/,
  );
  const validInstructionRx =
    /^\s*(FROM|RUN|CMD|LABEL|MAINTAINER|EXPOSE|ENV|ADD|COPY|ENTRYPOINT|VOLUME|USER|WORKDIR|ARG|ONBUILD|STOPSIGNAL|HEALTHCHECK|SHELL)\b/i;
  const lines = dfText.split(/\r?\n/);
  let inContinuation = false;
  let heredocTag: string | null = null;
  for (const line of lines) {
    const trimmed = line.trim();
    if (heredocTag !== null) {
      if (trimmed === heredocTag) heredocTag = null;
      continue;
    }
    if (trimmed === '' || trimmed.startsWith('#')) {
      continue;
    }
    if (!inContinuation) {
      expect(trimmed, `${label}: invalid Dockerfile line "${trimmed}"`).toMatch(validInstructionRx);
      const hdMatch = trimmed.match(/<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?\s*$/);
      if (hdMatch && hdMatch[1]) {
        heredocTag = hdMatch[1];
        continue;
      }
    }
    inContinuation = trimmed.endsWith('\\');
  }
}

const GHA_XSS_AUTOFIX = [
  `# ${XSS_PAYLOADS.scriptTag}`,
  `name: 'CI ${XSS_PAYLOADS.imgOnerror}'`,
  'on: [push]',
  'permissions: write-all',
  'jobs:',
  '  build:',
  '    runs-on: ubuntu-latest',
  '    steps:',
  '      - uses: actions/checkout@v4',
  `      - run: 'echo "${XSS_PAYLOADS.scriptTag}"'`,
].join('\n');

test.describe('PG-07 Tier 2 — Auto-Fix Idempotency, No-Op, Mixed Findings, Multi-Doc & XSS Safety', () => {
  test('[PG-07] T2-1 Idempotency: Running --autofix twice produces byte-identical output on pass 2 (fix(fix(x)) === fix(x))', async () => {
    const cases: ReadonlyArray<readonly [string, string, string]> = [
      ['ci.yml', 'github-actions', PG_GHA_VULNERABLE_RCE_COST],
      ['Dockerfile', 'dockerfile', PG_DOCKERFILE_VULNERABLE],
      ['deploy.yaml', 'kubernetes', PG_K8S_VULNERABLE_MULTIDOC],
      ['docker-compose.yml', 'compose', PG_COMPOSE_VULNERABLE],
    ];

    await withTempDir(async (ws) => {
      for (const [filename, artifactType, content] of cases) {
        const origPath = await ws.writeFile(`orig/${filename}`, content);
        const fixed1Rel = `pass1/${filename}`;
        const fixed2Rel = `pass2/${filename}`;
        const fixed1Path = ws.resolve(fixed1Rel);
        const fixed2Path = ws.resolve(fixed2Rel);

        const pass1Res = await runPipeguard([
          'audit',
          origPath,
          '--type',
          artifactType,
          '--autofix',
          '--out',
          fixed1Path,
          '--fail-on',
          'none',
        ]);
        expect(pass1Res.exitCode, `[${artifactType}] pass 1 stderr: ${pass1Res.stderr}`).toBe(0);
        const pass1 = await ws.readFile(fixed1Rel);
        expect(pass1, `[${artifactType}] pass 1 must apply fixes`).not.toBe(content);

        const pass2Res = await runPipeguard([
          'audit',
          fixed1Path,
          '--type',
          artifactType,
          '--autofix',
          '--out',
          fixed2Path,
          '--fail-on',
          'none',
        ]);
        expect(pass2Res.exitCode, `[${artifactType}] pass 2 stderr: ${pass2Res.stderr}`).toBe(0);
        const pass2 = await ws.readFile(fixed2Rel);
        expect(pass2, `[${artifactType}] autofix must be byte-identical on pass 2`).toBe(pass1);

        const rescanRes = await runPipeguard([
          'audit',
          fixed2Path,
          '--type',
          artifactType,
          '--format',
          'json',
          '--fail-on',
          'none',
        ]);
        expect(rescanRes.exitCode, `[${artifactType}] pass 2 re-scan stderr: ${rescanRes.stderr}`).toBe(
          0,
        );
        parseCliFindingsJson(rescanRes.stdout);
      }
    });
  });

  test('[PG-07] T2-2 Already-hardened clean config produces no-op diff and leaves input unmodified', async ({
    page,
    pageErrors,
  }) => {
    await withTempDir(async (ws) => {
      for (const [filename, artifactType, cleanContent] of [
        ['clean.yml', 'github-actions', PG_GHA_HARDENED],
        ['Dockerfile.clean', 'dockerfile', PG_DOCKERFILE_HARDENED],
      ] as const) {
        const cleanPath = await ws.writeFile(filename, cleanContent);
        const outRel = `out-${filename}`;
        const outPath = ws.resolve(outRel);

        const res = await runPipeguard([
          'audit',
          cleanPath,
          '--type',
          artifactType,
          '--autofix',
          '--out',
          outPath,
          '--fail-on',
          'none',
        ]);
        expect(res.exitCode, `[${artifactType}] clean autofix stderr: ${res.stderr}`).toBe(0);
        expect(res.stdout).not.toMatch(/^@@\s/m);
        if (existsSync(outPath)) {
          expect(await ws.readFile(outRel)).toBe(cleanContent);
        }
        expect(await ws.readFile(filename)).toBe(cleanContent);
      }
    });

    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const autofixBtn = page.getByTestId(TEST_IDS.pgAutofixBtn);
    const diffView = page.getByTestId(TEST_IDS.pgAutofixDiff);

    await expect(pgInput).toBeVisible();
    // Seed vulnerable workflow + real @@ diff first so transitioning to PG_GHA_HARDENED proves genuine worker completion
    await pgInput.fill(PG_GHA_VULNERABLE_RCE_COST);
    await expect
      .poll(async () => readPostureScore(page), { timeout: 10_000 })
      .toBeLessThan(70);
    await autofixBtn.click();
    await expect
      .poll(async () => await readFieldText(diffView), { timeout: 10_000 })
      .toMatch(/^@@\s+-\d+/m);

    await pgInput.fill(PG_GHA_HARDENED);
    await expect
      .poll(async () => readPostureScore(page), { timeout: 10_000 })
      .toBeGreaterThanOrEqual(85);

    const assertNoDiffHunks = async (): Promise<void> => {
      await expect
        .poll(
          async () => {
            if (!(await diffView.isVisible())) return true;
            return !/^@@\s+-\d+/m.test(await readFieldText(diffView));
          },
          { timeout: 10_000, message: 'Clean hardened config must clear/produce zero @@ diff hunks' },
        )
        .toBe(true);
    };

    const applyBtn = page.getByTestId(TEST_IDS.pgAutofixApplyBtn);

    if (await autofixBtn.isDisabled()) {
      await expect(autofixBtn).toBeDisabled();
      await assertNoDiffHunks();
    } else {
      await autofixBtn.click();
      await assertNoDiffHunks();

      if (await applyBtn.isVisible()) {
        if (await applyBtn.isEnabled()) {
          await applyBtn.click();
          expect(await readFieldText(pgInput)).toBe(PG_GHA_HARDENED);
        } else {
          await expect(applyBtn).toBeDisabled();
        }
      } else {
        await expect(applyBtn).toBeHidden();
      }
      await assertNoDiffHunks();
    }

    expect(await readFieldText(pgInput)).toBe(PG_GHA_HARDENED);
    expect(pageErrors).toEqual([]);
  });

  test('[PG-07] T2-3 Non-fixable findings alongside fixable ones preserve valid YAML/Dockerfile syntax after auto-fix', async () => {
    await withTempDir(async (ws) => {
      // Case A: GHA mixed fixable (permissions/timeout/concurrency) + non-fixable (pull_request_target/injection/curl/secret)
      const ghaOrig = await ws.writeFile('gha.yml', PG_GHA_VULNERABLE_RCE_COST);
      const ghaFixed = ws.resolve('gha.fixed.yml');

      const ghaBeforeRes = await runPipeguard([
        'audit',
        ghaOrig,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(ghaBeforeRes.exitCode).toBe(0);
      const ghaBefore = parseCliFindingsJson(ghaBeforeRes.stdout);

      const ghaFixRes = await runPipeguard([
        'audit',
        ghaOrig,
        '--type',
        'github-actions',
        '--autofix',
        '--out',
        ghaFixed,
        '--fail-on',
        'none',
      ]);
      expect(ghaFixRes.exitCode, `GHA autofix stderr: ${ghaFixRes.stderr}`).toBe(0);
      const fixedYaml = await ws.readFile('gha.fixed.yml');
      assertBasicYamlIntegrity(fixedYaml, 'GHA mixed');
      expect(fixedYaml).toContain('pull_request_target');
      expect(fixedYaml).toContain('jobs:');

      const ghaAfterRes = await runPipeguard([
        'audit',
        ghaFixed,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(ghaAfterRes.exitCode, `GHA re-scan stderr: ${ghaAfterRes.stderr}`).toBe(0);
      const ghaAfter = parseCliFindingsJson(ghaAfterRes.stdout);
      expect(ghaAfter.length).toBeLessThan(ghaBefore.length);
      expect(ghaAfter.length).toBeGreaterThan(0);
      expect(
        matchingFindings(ghaAfter, /pull_request_target|injection|curl|secret/i).length,
      ).toBeGreaterThanOrEqual(1);

      // Case B: Dockerfile mixed fixable (USER/apt cleanup) + non-fixable (ADD/ARG/ENV/sudo/777)
      const dfOrig = await ws.writeFile('Dockerfile', PG_DOCKERFILE_VULNERABLE);
      const dfFixed = ws.resolve('Dockerfile.fixed');

      const dfBeforeRes = await runPipeguard([
        'audit',
        dfOrig,
        '--type',
        'dockerfile',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(dfBeforeRes.exitCode).toBe(0);
      const dfBefore = parseCliFindingsJson(dfBeforeRes.stdout);

      const dfFixRes = await runPipeguard([
        'audit',
        dfOrig,
        '--type',
        'dockerfile',
        '--autofix',
        '--out',
        dfFixed,
        '--fail-on',
        'none',
      ]);
      expect(dfFixRes.exitCode, `Dockerfile autofix stderr: ${dfFixRes.stderr}`).toBe(0);
      const fixedDf = await ws.readFile('Dockerfile.fixed');
      assertBasicDockerfileIntegrity(fixedDf, 'Dockerfile mixed');
      expect(fixedDf).toMatch(/AS\s+builder/i);
      expect(fixedDf).toMatch(/AS\s+runtime/i);
      expect(fixedDf).toMatch(/COPY\s+--from=builder/i);
      expect(fixedDf).toMatch(/EXPOSE\s+8080/i);
      expect(fixedDf).toMatch(/^\s*CMD\b/im);

      const dfAfterRes = await runPipeguard([
        'audit',
        dfFixed,
        '--type',
        'dockerfile',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(dfAfterRes.exitCode, `Dockerfile re-scan stderr: ${dfAfterRes.stderr}`).toBe(0);
      const dfAfter = parseCliFindingsJson(dfAfterRes.stdout);
      expect(dfAfter.length).toBeLessThan(dfBefore.length);
      expect(dfAfter.length).toBeGreaterThan(0);
      expect(
        matchingFindings(dfAfter, /add|secret|env|arg|sudo|777/i).length,
      ).toBeGreaterThanOrEqual(1);
    });
  });

  test('[PG-07] T2-4 Multi-doc K8s auto-fix preserves ALL --- documents without dropping sibling manifests', async () => {
    await withTempDir(async (ws) => {
      const origPath = await ws.writeFile('multidoc.yaml', PG_K8S_VULNERABLE_MULTIDOC);
      const fixedPath = ws.resolve('fixed.yaml');

      const beforeRes = await runPipeguard([
        'audit',
        origPath,
        '--type',
        'kubernetes',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(beforeRes.exitCode).toBe(0);
      const before = parseCliFindingsJson(beforeRes.stdout);

      const fixRes = await runPipeguard([
        'audit',
        origPath,
        '--type',
        'kubernetes',
        '--autofix',
        '--out',
        fixedPath,
        '--fail-on',
        'none',
      ]);
      expect(fixRes.exitCode, `K8s multidoc autofix stderr: ${fixRes.stderr}`).toBe(0);

      const fixedYaml = await ws.readFile('fixed.yaml');
      assertBasicYamlIntegrity(fixedYaml, 'K8s multidoc fixed');

      const docs = fixedYaml
        .split(/^---\s*$/m)
        .map((d) => d.trim())
        .filter((d) => d.length > 0);
      expect(docs).toHaveLength(3);

      const doc0 = docs[0];
      const doc1 = docs[1];
      const doc2 = docs[2];
      expect(doc0).toBeDefined();
      expect(doc1).toBeDefined();
      expect(doc2).toBeDefined();
      if (!doc0 || !doc1 || !doc2) {
        throw new Error('Expected 3 preserved YAML documents after K8s autofix');
      }

      expect(doc0).toContain('kind: Deployment');
      expect(doc0).toContain('payments-api');
      expect(doc1).toContain('kind: ClusterRole');
      expect(doc1).toContain('wildcard-admin-role');
      expect(doc2).toContain('kind: ClusterRoleBinding');
      expect(doc2).toContain('default-sa-cluster-admin');

      const afterRes = await runPipeguard([
        'audit',
        fixedPath,
        '--type',
        'kubernetes',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(afterRes.exitCode, `K8s multidoc re-scan stderr: ${afterRes.stderr}`).toBe(0);
      const after = parseCliFindingsJson(afterRes.stdout);
      expect(after.length).toBeLessThan(before.length);
      expect(matchingFindings(after, /wildcard|\*/i).length).toBeGreaterThanOrEqual(1);
      expect(matchingFindings(after, /cluster-admin/i).length).toBeGreaterThanOrEqual(1);
    });
  });

  test('[PG-07] T2-5 XSS payload inside YAML comments/values is escaped cleanly inside pg-autofix-diff', async ({
    page,
    pageErrors,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const diffView = page.getByTestId(TEST_IDS.pgAutofixDiff);

    await expect(pgInput).toBeVisible();
    await pgInput.fill(GHA_XSS_AUTOFIX);
    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(/permissions|write-all/i);

    await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
    await expect
      .poll(async () => await readFieldText(diffView), { timeout: 10_000 })
      .toMatch(/^@@\s+-\d+/m);

    const xssBeforeApply = await page.evaluate(
      () => (window as unknown as { __xss?: unknown }).__xss,
    );
    expect(xssBeforeApply).toBeUndefined();
    expect(await diffView.locator('script, img[onerror]').count()).toBe(0);

    await page.getByTestId(TEST_IDS.pgAutofixApplyBtn).click();
    await expect
      .poll(async () => await readFieldText(pgInput), { timeout: 10_000 })
      .not.toBe(GHA_XSS_AUTOFIX);

    const xssAfterApply = await page.evaluate(
      () => (window as unknown as { __xss?: unknown }).__xss,
    );
    expect(xssAfterApply).toBeUndefined();
    expect(pageErrors).toEqual([]);
  });
});

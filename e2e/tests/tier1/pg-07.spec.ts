import type { Locator, Page } from '@playwright/test';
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
import {
  PG_COMPOSE_VULNERABLE,
  PG_DOCKERFILE_VULNERABLE,
  PG_GHA_VULNERABLE_RCE_COST,
  PG_K8S_VULNERABLE_MULTIDOC,
} from '../../helpers/data-fixtures';

async function getRenderedFindings(listLocator: Locator): Promise<string[]> {
  return listLocator.evaluate((root) => {
    const severityRx = /\b(critical|high|medium|low|info)\b/i;
    const emptyStateRx =
      /^\s*(no\s+(?:matching\s+)?(?:findings|issues|results|vulnerabilities)|0\s+findings|all\s+clear|clean\s+config)/i;
    const summaryOnlyRx =
      /^\s*(?:\d+\s+(?:critical|high|medium|low|info)\b[\s·,•|/;-]*)+$/i;

    const collect = (els: Element[]): string[] =>
      els
        .map((el) => (el.textContent ?? '').replace(/\s+/g, ' ').trim())
        .filter(
          (t) =>
            t.length > 0 &&
            severityRx.test(t) &&
            !emptyStateRx.test(t) &&
            !summaryOnlyRx.test(t),
        );

    const trs = Array.from(root.querySelectorAll('tbody tr'));
    if (trs.length > 0) return collect(trs);

    const roleItems = Array.from(root.querySelectorAll('[role="listitem"]'));
    if (roleItems.length > 0) return collect(roleItems);

    const articles = Array.from(root.querySelectorAll('article'));
    if (articles.length > 0) return collect(articles);

    const listItems = Array.from(
      root.querySelectorAll(':scope > li, :scope > ul > li, :scope > ol > li'),
    );
    if (listItems.length > 0) return collect(listItems);

    const direct = Array.from(root.children);
    const [onlyChild] = direct;
    if (direct.length === 1 && onlyChild && onlyChild.children.length > 1) {
      return collect(Array.from(onlyChild.children));
    }
    return collect(direct);
  });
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

function assertUnifiedDiffStructure(diffText: string, label: string): void {
  expect(diffText, `${label}: missing unified diff "---" header`).toMatch(/^---\s+\S+/m);
  expect(diffText, `${label}: missing unified diff "+++" header`).toMatch(/^\+\+\+\s+\S+/m);
  expect(diffText, `${label}: missing unified diff "@@" hunk header`).toMatch(
    /^@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@/m,
  );
  expect(diffText, `${label}: missing added "+" line in diff`).toMatch(/^\+(?!\+\+)/m);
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

const K8S_SINGLE_DEPLOY_FIXABLE = [
  'apiVersion: apps/v1',
  'kind: Deployment',
  'metadata:',
  '  name: orders-api',
  '  namespace: orders-prod',
  'spec:',
  '  replicas: 2',
  '  selector:',
  '    matchLabels:',
  '      app: orders-api',
  '  template:',
  '    metadata:',
  '      labels:',
  '        app: orders-api',
  '    spec:',
  '      containers:',
  '        - name: orders',
  '          image: ghcr.io/acme/orders:latest',
  '          securityContext:',
  '            privileged: true',
  '            allowPrivilegeEscalation: true',
].join('\n');

test.describe('PG-07 Tier 1 — Deterministic Auto-Fix Generator & Side-by-Side Unified Diff', () => {
  test('[PG-07] T1-1 Auto-fixes GHA workflow (permissions, timeout-minutes, concurrency) showing unified diff (---/+++) and strictly fewer findings after apply', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    const diffView = page.getByTestId(TEST_IDS.pgAutofixDiff);

    await expect(pgInput).toBeVisible();
    await pgInput.fill(PG_GHA_VULNERABLE_RCE_COST);

    let beforeCount = 0;
    await expect
      .poll(
        async () => {
          beforeCount = (await getRenderedFindings(list)).length;
          return beforeCount;
        },
        { timeout: 10_000 },
      )
      .toBeGreaterThanOrEqual(3);
    const beforeScore = await readPostureScore(page);

    await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
    let diffText = '';
    await expect
      .poll(
        async () => {
          diffText = await readFieldText(diffView);
          return diffText;
        },
        { timeout: 10_000, message: 'Expected GHA unified diff hunk (@@) in pg-autofix-diff' },
      )
      .toMatch(/^@@\s+-\d+/m);
    assertUnifiedDiffStructure(diffText, 'GHA autofix');

    await page.getByTestId(TEST_IDS.pgAutofixApplyBtn).click();

    await expect
      .poll(async () => await readFieldText(pgInput), { timeout: 10_000 })
      .not.toBe(PG_GHA_VULNERABLE_RCE_COST);
    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBeLessThan(beforeCount);
    await expect
      .poll(async () => readPostureScore(page), { timeout: 10_000 })
      .toBeGreaterThan(beforeScore);

    const patched = await readFieldText(pgInput);
    assertBasicYamlIntegrity(patched, 'GHA patched');
    expect(patched).toMatch(/permissions:|timeout-minutes:|concurrency:/i);

    // Anti-bypass: verify original GHA workload structure is preserved
    expect(patched).toContain('jobs:');
    expect(patched).toContain('matrix-build:');
    expect(patched).toContain('release-helper:');
    expect(patched).toContain('actions/checkout');
    expect(patched).toContain('actions/setup-node');

    // Re-parse patched GHA YAML via CLI confirming valid YAML and strictly fewer findings
    await withTempDir(async (ws) => {
      const origPath = await ws.writeFile('orig.yml', PG_GHA_VULNERABLE_RCE_COST);
      const fixedPath = await ws.writeFile('fixed.yml', patched);
      const origRes = await runPipeguard([
        'audit',
        origPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(origRes.exitCode, `Orig GHA CLI stderr: ${origRes.stderr}`).toBe(0);
      const origCliFindings = parseCliFindingsJson(origRes.stdout);

      const fixedRes = await runPipeguard([
        'audit',
        fixedPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(fixedRes.exitCode, `Patched GHA CLI re-parse stderr: ${fixedRes.stderr}`).toBe(0);
      const fixedCliFindings = parseCliFindingsJson(fixedRes.stdout);
      expect(fixedCliFindings.length).toBeLessThan(origCliFindings.length);
    });
  });

  test('[PG-07] T1-2 Auto-fixes Dockerfile (non-root USER, apt cleanup/--no-install-recommends) strictly reducing findings', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/dockerfile-linter/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    const diffView = page.getByTestId(TEST_IDS.pgAutofixDiff);

    await expect(pgInput).toBeVisible();
    await pgInput.fill(PG_DOCKERFILE_VULNERABLE);

    let beforeCount = 0;
    await expect
      .poll(
        async () => {
          beforeCount = (await getRenderedFindings(list)).length;
          return beforeCount;
        },
        { timeout: 10_000 },
      )
      .toBeGreaterThanOrEqual(3);
    const beforeScore = await readPostureScore(page);

    await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
    let diffText = '';
    await expect
      .poll(
        async () => {
          diffText = await readFieldText(diffView);
          return diffText;
        },
        {
          timeout: 10_000,
          message: 'Expected Dockerfile unified diff hunk (@@) in pg-autofix-diff',
        },
      )
      .toMatch(/^@@\s+-\d+/m);
    assertUnifiedDiffStructure(diffText, 'Dockerfile autofix');

    await page.getByTestId(TEST_IDS.pgAutofixApplyBtn).click();

    await expect
      .poll(async () => await readFieldText(pgInput), { timeout: 10_000 })
      .not.toBe(PG_DOCKERFILE_VULNERABLE);
    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBeLessThan(beforeCount);
    await expect
      .poll(async () => readPostureScore(page), { timeout: 10_000 })
      .toBeGreaterThan(beforeScore);

    const patched = await readFieldText(pgInput);
    assertBasicDockerfileIntegrity(patched, 'Dockerfile patched');
    expect(
      /^\s*USER\s+(?!root\b|0\b)\S+/im.test(patched) ||
        /--no-install-recommends|rm\s+-rf\s+\/var\/lib\/apt\/lists/i.test(patched),
      'Expected mechanical Dockerfile hardening (non-root USER or apt optimization)',
    ).toBe(true);

    // Anti-bypass: verify multi-stage Dockerfile workload structure is preserved
    expect(patched).toMatch(/AS\s+builder/i);
    expect(patched).toMatch(/AS\s+runtime/i);
    expect(patched).toMatch(/COPY\s+--from=builder/i);
    expect(patched).toMatch(/EXPOSE\s+8080/i);
    expect(patched).toMatch(/^\s*CMD\b/im);
  });

  test('[PG-07] T1-3 Auto-fixes K8s Deployment (securityContext + resource limits) producing valid YAML with strictly fewer findings', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/k8s-hardening/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    const diffView = page.getByTestId(TEST_IDS.pgAutofixDiff);

    await expect(pgInput).toBeVisible();
    await pgInput.fill(K8S_SINGLE_DEPLOY_FIXABLE);

    let beforeCount = 0;
    await expect
      .poll(
        async () => {
          beforeCount = (await getRenderedFindings(list)).length;
          return beforeCount;
        },
        { timeout: 10_000 },
      )
      .toBeGreaterThanOrEqual(3);
    const beforeScore = await readPostureScore(page);

    await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
    let diffText = '';
    await expect
      .poll(
        async () => {
          diffText = await readFieldText(diffView);
          return diffText;
        },
        { timeout: 10_000, message: 'Expected K8s unified diff hunk (@@) in pg-autofix-diff' },
      )
      .toMatch(/^@@\s+-\d+/m);
    assertUnifiedDiffStructure(diffText, 'K8s autofix');

    await page.getByTestId(TEST_IDS.pgAutofixApplyBtn).click();

    await expect
      .poll(async () => await readFieldText(pgInput), { timeout: 10_000 })
      .not.toBe(K8S_SINGLE_DEPLOY_FIXABLE);
    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBeLessThan(beforeCount);
    await expect
      .poll(async () => readPostureScore(page), { timeout: 10_000 })
      .toBeGreaterThan(beforeScore);

    const patched = await readFieldText(pgInput);
    assertBasicYamlIntegrity(patched, 'K8s patched');
    expect(patched).toMatch(
      /runAsNonRoot|readOnlyRootFilesystem|allowPrivilegeEscalation:\s*false|capabilities|limits/i,
    );

    // Anti-bypass: verify original K8s Deployment anchors are preserved
    expect(patched).toContain('kind: Deployment');
    expect(patched).toContain('orders-api');
    expect(patched).toContain('orders-prod');
    expect(patched).toMatch(/replicas:\s*2\b/);
    expect(patched).toContain('ghcr.io/acme/orders:latest');

    // Verify patched YAML re-parses cleanly via CLI
    await withTempDir(async (ws) => {
      const fixedPath = await ws.writeFile('fixed.yaml', patched);
      const res = await runPipeguard([
        'audit',
        fixedPath,
        '--type',
        'kubernetes',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(res.exitCode, `Patched K8s CLI re-parse stderr: ${res.stderr}`).toBe(0);
      parseCliFindingsJson(res.stdout);
    });
  });

  test('[PG-07] T1-4 Auto-fixes Docker Compose (cap_drop, read_only, security_opt, loopback port) strictly reducing findings', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    const diffView = page.getByTestId(TEST_IDS.pgAutofixDiff);

    await expect(pgInput).toBeVisible();
    await page.getByTestId(TEST_IDS.pgTypeSelect).selectOption('compose');
    await pgInput.fill(PG_COMPOSE_VULNERABLE);

    let beforeCount = 0;
    await expect
      .poll(
        async () => {
          beforeCount = (await getRenderedFindings(list)).length;
          return beforeCount;
        },
        { timeout: 10_000 },
      )
      .toBeGreaterThanOrEqual(3);
    const beforeScore = await readPostureScore(page);

    await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
    let diffText = '';
    await expect
      .poll(
        async () => {
          diffText = await readFieldText(diffView);
          return diffText;
        },
        { timeout: 10_000, message: 'Expected Compose unified diff hunk (@@) in pg-autofix-diff' },
      )
      .toMatch(/^@@\s+-\d+/m);
    assertUnifiedDiffStructure(diffText, 'Compose autofix');

    await page.getByTestId(TEST_IDS.pgAutofixApplyBtn).click();

    await expect
      .poll(async () => await readFieldText(pgInput), { timeout: 10_000 })
      .not.toBe(PG_COMPOSE_VULNERABLE);
    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBeLessThan(beforeCount);
    await expect
      .poll(async () => readPostureScore(page), { timeout: 10_000 })
      .toBeGreaterThan(beforeScore);

    const patched = await readFieldText(pgInput);
    assertBasicYamlIntegrity(patched, 'Compose patched');
    expect(patched).toContain('services:');
    expect(patched).toMatch(/cap_drop|read_only|security_opt|127\.0\.0\.1:/i);

    // Anti-bypass: verify all original Compose services and ports are preserved
    expect(patched).toMatch(/^\s*api:/m);
    expect(patched).toMatch(/^\s*postgres:/m);
    expect(patched).toMatch(/^\s*redis:/m);
    expect(patched).toContain('5432');
    expect(patched).toContain('6379');

    await withTempDir(async (ws) => {
      const fixedPath = await ws.writeFile('fixed-compose.yml', patched);
      const res = await runPipeguard([
        'audit',
        fixedPath,
        '--type',
        'compose',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(res.exitCode, `Patched Compose CLI re-parse stderr: ${res.stderr}`).toBe(0);
      parseCliFindingsJson(res.stdout);
    });
  });

  test('[PG-07] T1-5 CLI pipeguard audit --autofix --out <fixed> produces patched file with strictly lower re-scan finding count', async () => {
    const cases: ReadonlyArray<
      readonly [string, string, string, ReadonlyArray<RegExp>]
    > = [
      [
        '.github/workflows/ci.yml',
        'github-actions',
        PG_GHA_VULNERABLE_RCE_COST,
        [/^\s*jobs:/m, /\bmatrix-build:/, /\brelease-helper:/, /actions\/checkout/],
      ],
      [
        'Dockerfile',
        'dockerfile',
        PG_DOCKERFILE_VULNERABLE,
        [/AS\s+builder/i, /AS\s+runtime/i, /COPY\s+--from=builder/i, /^\s*CMD\b/im],
      ],
      [
        'k8s/deploy.yaml',
        'kubernetes',
        PG_K8S_VULNERABLE_MULTIDOC,
        [/kind:\s*Deployment\b/, /kind:\s*ClusterRole\b/, /kind:\s*ClusterRoleBinding\b/],
      ],
      [
        'docker-compose.yml',
        'compose',
        PG_COMPOSE_VULNERABLE,
        [/^\s*services:/m, /^\s*api:/m, /^\s*postgres:/m, /^\s*redis:/m],
      ],
    ];

    await withTempDir(async (ws) => {
      for (const [relPath, artifactType, content, preservedAnchors] of cases) {
        const origPath = await ws.writeFile(relPath, content);
        const fixedRel = `fixed-${artifactType}.out`;
        const fixedPath = ws.resolve(fixedRel);

        const beforeRes = await runPipeguard([
          'audit',
          origPath,
          '--type',
          artifactType,
          '--format',
          'json',
          '--fail-on',
          'none',
        ]);
        expect(beforeRes.exitCode, `[${artifactType}] baseline stderr: ${beforeRes.stderr}`).toBe(0);
        const before = parseCliFindingsJson(beforeRes.stdout);
        expect(before.length, `[${artifactType}] expected baseline findings > 0`).toBeGreaterThan(0);

        const fixRes = await runPipeguard([
          'audit',
          origPath,
          '--type',
          artifactType,
          '--autofix',
          '--out',
          fixedPath,
          '--fail-on',
          'none',
        ]);
        expect(fixRes.exitCode, `[${artifactType}] autofix stderr: ${fixRes.stderr}`).toBe(0);

        const fixedContent = await ws.readFile(fixedRel);
        expect(fixedContent.length).toBeGreaterThan(0);
        expect(fixedContent, `[${artifactType}] fixed output must differ from original`).not.toBe(
          content,
        );
        for (const anchor of preservedAnchors) {
          expect(
            fixedContent,
            `[${artifactType}] autofix must preserve workload anchor ${anchor}`,
          ).toMatch(anchor);
        }

        const afterRes = await runPipeguard([
          'audit',
          fixedPath,
          '--type',
          artifactType,
          '--format',
          'json',
          '--fail-on',
          'none',
        ]);
        expect(afterRes.exitCode, `[${artifactType}] re-scan stderr: ${afterRes.stderr}`).toBe(0);
        const after = parseCliFindingsJson(afterRes.stdout);
        expect(
          after.length,
          `[${artifactType}] expected after (${after.length}) < before (${before.length})`,
        ).toBeLessThan(before.length);
      }
    });
  });
});

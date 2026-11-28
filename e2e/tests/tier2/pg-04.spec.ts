import type { Locator } from '@playwright/test';
import {
  TEST_IDS,
  expect,
  gotoRoute,
  test,
} from '../../helpers/zero-egress';
import {
  assertValidSarif,
  parseCliFindingsJson,
  resolveDemoLicenseKey,
  runPipeguard,
  withTempDir,
} from '../../helpers/cli';
import type { AuditFindingContract } from '../../helpers/cli';
import {
  PG_DOCKERFILE_HARDENED,
  PG_DOCKERFILE_VULNERABLE,
  SYNTHETIC_SECRETS,
} from '../../helpers/data-fixtures';

function findingPrimaryText(f: AuditFindingContract): string {
  return `${f.id} ${f.title} ${f.message}`;
}

interface RenderedFinding {
  text: string;
  severity: string | null;
}

async function readPostureScore(locator: Locator): Promise<number> {
  const raw = (await locator.innerText()).trim();
  const match = /\b(\d{1,3})\b/.exec(raw);
  return match ? Number(match[1]) : Number.NaN;
}

async function getRenderedFindings(list: Locator): Promise<RenderedFinding[]> {
  return list.evaluate((root) => {
    const severityRx = /\b(critical|high|medium|low|info)\b/i;
    const emptyStateRx =
      /^\s*(?:no\s+(?:(?:critical|high|medium|low|info|matching|active|security)(?:\s*(?:or|\/|,|&)\s*(?:critical|high|medium|low|info))*\s+)?(?:findings|issues|results|vulnerabilities|problems)\b|0\s+findings\b|all\s+clear\b|clean(?:\s+(?:config|workflow|manifest|file|audit|scan)\b|\s*[—–\-:!.]|\s*$)|nothing\s+found\b|passed(?:\s*[—–\-:!.]|\s+(?:all|with)\b|\s*$))/i;
    const summaryOnlyRx =
      /^\s*(?:\d+\s+(?:critical|high|medium|low|info)\b[\s·,•|/;-]*)+$/i;

    const collect = (els: Element[]): Array<{ text: string; severity: string | null }> => {
      const out: Array<{ text: string; severity: string | null }> = [];
      for (const el of els) {
        const text = (el.textContent ?? '').replace(/\s+/g, ' ').trim();
        if (text.length === 0 || emptyStateRx.test(text) || summaryOnlyRx.test(text)) {
          continue;
        }
        const ownSev = el.getAttribute('data-severity');
        const nestedSevs = ownSev === null ? el.querySelectorAll('[data-severity]') : null;
        const rawSev = (
          ownSev ??
          (nestedSevs && nestedSevs.length === 1
            ? nestedSevs[0]?.getAttribute('data-severity')
            : null) ??
          ''
        )
          .trim()
          .toLowerCase();
        const severity = /^(critical|high|medium|low|info)$/.test(rawSev) ? rawSev : null;
        if (severity !== null || severityRx.test(text)) {
          out.push({ text, severity });
        }
      }
      return out;
    };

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

    const dataItems = Array.from(root.querySelectorAll('[data-finding-id]'));
    if (dataItems.length > 0) return collect(dataItems);

    const direct = Array.from(root.children);
    const [onlyChild] = direct;
    if (direct.length === 1 && onlyChild && onlyChild.children.length > 1) {
      return collect(Array.from(onlyChild.children));
    }
    return collect(direct);
  });
}

function isSevereRenderedFinding(item: RenderedFinding): boolean {
  if (item.severity !== null) {
    return item.severity === 'critical' || item.severity === 'high';
  }
  return /\b(?:critical|high)\b/i.test(item.text);
}

const DF_ROOT_BUILDER_NONROOT_RUNTIME = [
  'FROM node:22.14.0-bookworm@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944 AS builder', // L1
  'WORKDIR /src',                                                                                                   // L2
  'RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ && rm -rf /var/lib/apt/lists/*', // L3
  'COPY package.json package-lock.json ./',                                                                         // L4
  'RUN npm ci --ignore-scripts',                                                                                    // L5
  'COPY src ./src',                                                                                                 // L6
  'RUN npm run build',                                                                                              // L7
  '',                                                                                                               // L8
  'FROM node:22.14.0-alpine3.21@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944 AS runtime', // L9
  'WORKDIR /app',                                                                                                   // L10
  'RUN addgroup -g 10001 app && adduser -D -u 10001 -G app app',                                                    // L11
  'COPY --from=builder --chown=10001:10001 /src/dist ./dist',                                                       // L12
  'USER app',                                                                                                       // L13
  'EXPOSE 8080',                                                                                                    // L14
  'HEALTHCHECK --interval=30s --timeout=3s CMD node -e "process.exit(0)"',                                          // L15
  'CMD ["node", "dist/index.js"]',                                                                                  // L16
].join('\n');

const DF_USER_ROOT = [
  'FROM node:22.14.0-alpine3.21@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944', // L1
  'WORKDIR /app',                                                                                         // L2
  'USER 10001:10001',                                                                                     // L3
  'COPY dist ./dist',                                                                                     // L4
  'USER root',                                                                                            // L5
  'HEALTHCHECK CMD node -e "process.exit(0)"',                                                            // L6
  'CMD ["node", "dist/index.js"]',                                                                        // L7
].join('\n');

const DF_USER_ZERO = [
  'FROM node:22.14.0-alpine3.21@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944', // L1
  'WORKDIR /app',                                                                                         // L2
  'USER app',                                                                                             // L3
  'COPY dist ./dist',                                                                                     // L4
  'USER 0',                                                                                               // L5
  'HEALTHCHECK CMD node -e "process.exit(0)"',                                                            // L6
  'CMD ["node", "dist/index.js"]',                                                                        // L7
].join('\n');

const DF_LOWERCASE_CONT = [
  '# lowercase Dockerfile directives with line continuations', // L1
  'from ubuntu:latest',                                        // L2
  'workdir /app',                                              // L3
  `env AWS_SECRET_ACCESS_KEY=${SYNTHETIC_SECRETS.awsSecretKey}`, // L4
  'run apt-get update && \\',                                  // L5
  '    apt-get install -y \\',                                 // L6
  '    curl \\',                                               // L7
  '    git',                                                   // L8
  'run sudo chmod 777 /app',                                   // L9
  'user root',                                                 // L10
  'cmd ["sleep", "infinity"]',                                 // L11
].join('\n');

test.describe('PG-04 Tier 2 — Dockerfile Precision Guards, Multi-Stage Scope, Lowercase & Secret Masking', () => {
  test('[PG-04] T2-1 Hardened multi-stage Dockerfile (digest base, cached deps, non-root USER, HEALTHCHECK, apt cleanup) passes with 0 high/critical findings (CLI exit 0)', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      // Positive contrast: vulnerable Dockerfile MUST fail --fail-on high with exit 1
      const vulnPath = await ws.writeFile('Dockerfile.vuln', PG_DOCKERFILE_VULNERABLE);
      const vulnRes = await runPipeguard([
        'audit',
        vulnPath,
        '--type',
        'dockerfile',
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);
      expect(vulnRes.timedOut).toBe(false);
      expect(vulnRes.exitCode, `Vulnerable contrast stderr: ${vulnRes.stderr}`).toBe(1);
      const vulnFindings = parseCliFindingsJson(vulnRes.stdout);
      expect(
        vulnFindings.filter((f) => f.severity === 'critical' || f.severity === 'high').length,
      ).toBeGreaterThan(0);

      const dfPath = await ws.writeFile('Dockerfile', PG_DOCKERFILE_HARDENED);
      const res = await runPipeguard([
        'audit',
        dfPath,
        '--type',
        'dockerfile',
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);

      expect(res.timedOut).toBe(false);
      expect(res.exitCode, `Hardened Dockerfile failed --fail-on high: ${res.stdout} ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      expect(findings.filter((f) => f.severity === 'critical' || f.severity === 'high')).toHaveLength(
        0,
      );
    });

    await gotoRoute(page, '/pipeguard/dockerfile-linter/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    const scoreEl = page.getByTestId(TEST_IDS.pgPostureScore);
    const gradeEl = page.getByTestId(TEST_IDS.pgPostureGrade);
    await expect(pgInput).toBeVisible();

    // Seed vulnerable baseline first so recovery to Grade A/B proves a genuine worker transition
    await pgInput.fill(PG_DOCKERFILE_VULNERABLE);
    await expect(list).toContainText(/sudo|777|latest/i);
    await expect(gradeEl).toHaveText(/\b[DEF]\b/);
    await expect.poll(() => readPostureScore(scoreEl)).toBeLessThan(80);

    await pgInput.fill(PG_DOCKERFILE_HARDENED);
    await expect.poll(() => readPostureScore(scoreEl)).toBeGreaterThanOrEqual(80);
    await expect(gradeEl).toHaveText(/\b[AB]\b/);
    await expect(list).not.toContainText(/sudo|777/i);
    await expect
      .poll(async () => {
        const items = await getRenderedFindings(list);
        return items.filter(isSevereRenderedFinding).length;
      })
      .toBe(0);
  });

  test('[PG-04] T2-2 Multi-stage Dockerfile with root build stage and non-root final runtime stage does NOT falsely flag missing USER', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const dfPath = await ws.writeFile('Dockerfile', DF_ROOT_BUILDER_NONROOT_RUNTIME);
      const res = await runPipeguard([
        'audit',
        dfPath,
        '--type',
        'dockerfile',
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);

      expect(res.exitCode, `Multi-stage Dockerfile stderr: ${res.stderr}`).toBe(0);
      const findings = parseCliFindingsJson(res.stdout);
      expect(
        findings.filter((f) =>
          /missing.*user|no.*user|run.*as.*root|non-root.*user/i.test(findingPrimaryText(f)),
        ),
        'Root builder stage with non-root runtime stage must NOT trigger missing USER',
      ).toHaveLength(0);
      expect(
        findings.filter((f) => /single-stage|heavy.*toolchain/i.test(findingPrimaryText(f))),
        'Multi-stage Dockerfile must NOT trigger single-stage heavy toolchain warning',
      ).toHaveLength(0);

      // Positive contrast: removing final-stage USER app MUST trigger missing-USER finding
      const missingUserContrast = DF_ROOT_BUILDER_NONROOT_RUNTIME.replace('USER app\n', '');
      const contrastPath = await ws.writeFile('Dockerfile.nouser', missingUserContrast);
      const contrastRes = await runPipeguard([
        'audit',
        contrastPath,
        '--type',
        'dockerfile',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(contrastRes.exitCode, `Missing USER contrast stderr: ${contrastRes.stderr}`).toBe(0);
      const contrastFindings = parseCliFindingsJson(contrastRes.stdout);
      expect(
        contrastFindings.some((f) =>
          /missing.*user|no.*user|run.*as.*root|non-root|\buser\b/i.test(findingPrimaryText(f)),
        ),
        'Expected removing final-stage USER app to trigger missing-USER finding',
      ).toBe(true);
    });

    await gotoRoute(page, '/pipeguard/dockerfile-linter/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    const scoreEl = page.getByTestId(TEST_IDS.pgPostureScore);
    const gradeEl = page.getByTestId(TEST_IDS.pgPostureGrade);
    await expect(pgInput).toBeVisible();

    // Seed vulnerable baseline first so recovery to Grade A/B proves a genuine worker transition
    await pgInput.fill(PG_DOCKERFILE_VULNERABLE);
    await expect(list).toContainText(/sudo|777|latest/i);
    await expect(gradeEl).toHaveText(/\b[DEF]\b/);
    await expect.poll(() => readPostureScore(scoreEl)).toBeLessThan(80);

    await pgInput.fill(DF_ROOT_BUILDER_NONROOT_RUNTIME);
    await expect.poll(() => readPostureScore(scoreEl)).toBeGreaterThanOrEqual(80);
    await expect(gradeEl).toHaveText(/\b[AB]\b/);
    await expect(list).not.toContainText(/sudo|777|missing.*user|run.*as.*root/i);
    await expect
      .poll(async () => {
        const items = await getRenderedFindings(list);
        return items.filter(isSevereRenderedFinding).length;
      })
      .toBe(0);
  });

  test('[PG-04] T2-3 Explicit USER root or USER 0 in final stage IS flagged as root execution', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      for (const [name, content] of [
        ['Dockerfile.root', DF_USER_ROOT],
        ['Dockerfile.zero', DF_USER_ZERO],
      ] as const) {
        const dfPath = await ws.writeFile(name, content);
        const res = await runPipeguard([
          'audit',
          dfPath,
          '--type',
          'dockerfile',
          '--format',
          'json',
          '--fail-on',
          'high',
        ]);

        expect(res.exitCode, `${name} MUST fail --fail-on high`).toBe(1);
        const findings = parseCliFindingsJson(res.stdout);
        const rootFinding = findings.find(
          (f) =>
            (f.severity === 'critical' || f.severity === 'high') &&
            /user|root|non-root|uid.*0/i.test(findingPrimaryText(f)),
        );
        expect(rootFinding, `${name} must report high/critical root execution finding`).toBeDefined();
        if (!rootFinding) {
          throw new Error(`${name} missing root execution finding`);
        }
        expect(rootFinding.line).toBeGreaterThanOrEqual(5);
      }
    });

    await gotoRoute(page, '/pipeguard/dockerfile-linter/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(DF_USER_ZERO);

    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(/user|root/i);
  });

  test('[PG-04] T2-4 Lowercase Dockerfile instructions (from, run, user, env) and backslash continuations analyze accurately', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const dfPath = await ws.writeFile('Dockerfile', DF_LOWERCASE_CONT);

      for (const mode of ['auto', 'dockerfile'] as const) {
        const res = await runPipeguard([
          'audit',
          dfPath,
          '--type',
          mode,
          '--format',
          'json',
          '--fail-on',
          'none',
        ]);
        expect(res.exitCode, `--type ${mode} stderr: ${res.stderr}`).toBe(0);

        const findings = parseCliFindingsJson(res.stdout);
        expect(
          findings.some((f) => f.line === 2 && /latest|unpinned|tag|digest/i.test(findingPrimaryText(f))),
          `[${mode}] Expected lowercase "from ubuntu:latest" on line 2`,
        ).toBe(true);
        expect(
          findings.some((f) => f.line === 4 && /secret|env|credential|aws/i.test(findingPrimaryText(f))),
          `[${mode}] Expected lowercase "env AWS_SECRET_ACCESS_KEY" on line 4`,
        ).toBe(true);
        expect(
          findings.some(
            (f) => f.line >= 5 && f.line <= 8 && /apt|recommends|cache|clean/i.test(findingPrimaryText(f)),
          ),
          `[${mode}] Expected apt-get continuation finding within lines 5..8`,
        ).toBe(true);
        expect(
          findings.some((f) => f.line === 9 && /sudo|777|chmod/i.test(findingPrimaryText(f))),
          `[${mode}] Expected post-continuation "run sudo chmod 777" on exact line 9`,
        ).toBe(true);
        expect(
          findings.some((f) => f.line === 10 && /user|root/i.test(findingPrimaryText(f))),
          `[${mode}] Expected lowercase "user root" on exact line 10`,
        ).toBe(true);
      }
    });

    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    await expect(pgInput).toBeVisible();
    await page.getByTestId(TEST_IDS.pgTypeSelect).selectOption('auto');
    await pgInput.fill(DF_LOWERCASE_CONT);

    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(list).toContainText(/latest|unpinned/i);
    await expect(list).toContainText(/sudo|777|chmod/i);
    await expect(list).toContainText(/root|user/i);
  });

  test('[PG-04] T2-5 Secret inside Dockerfile ENV never leaks raw secret verbatim in CLI JSON/SARIF output', async ({
    page,
  }) => {
    const demoKey = await resolveDemoLicenseKey({ page });

    await withTempDir(async (ws) => {
      const dfPath = await ws.writeFile('Dockerfile', PG_DOCKERFILE_VULNERABLE);

      // Free-tier JSON check
      const jsonRes = await runPipeguard([
        'audit',
        dfPath,
        '--type',
        'dockerfile',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(jsonRes.exitCode, `JSON stderr: ${jsonRes.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(jsonRes.stdout);
      expect(
        findings.some(
          (f) =>
            (f.line === 4 || f.line === 5) &&
            /secret|arg|env|credential|token|aws/i.test(findingPrimaryText(f)),
        ),
        'Expected secret detection on line 4 or 5',
      ).toBe(true);
      expect(jsonRes.stdout).not.toContain(SYNTHETIC_SECRETS.npmToken);
      expect(jsonRes.stdout).not.toContain(SYNTHETIC_SECRETS.awsSecretKey);

      // SARIF check with demo license key for Free/Pro resilience
      const sarifRes = await runPipeguard([
        'audit',
        dfPath,
        '--type',
        'dockerfile',
        '--format',
        'sarif',
        '--fail-on',
        'none',
        '--license-key',
        demoKey,
      ]);
      expect(sarifRes.exitCode, `SARIF stderr: ${sarifRes.stderr}`).toBe(0);
      assertValidSarif(sarifRes.stdout, {
        expectedTool: 'pipeguard',
        minResults: 1,
        forbiddenSecrets: [SYNTHETIC_SECRETS.npmToken, SYNTHETIC_SECRETS.awsSecretKey],
      });
    });

    await gotoRoute(page, '/pipeguard/dockerfile-linter/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(PG_DOCKERFILE_VULNERABLE);
    await expect(list).toContainText(/secret|token|credential|hardcoded|aws|env|arg/i);

    const rendered = await list.innerText();
    expect(rendered).not.toContain(SYNTHETIC_SECRETS.npmToken);
    expect(rendered).not.toContain(SYNTHETIC_SECRETS.awsSecretKey);
  });
});

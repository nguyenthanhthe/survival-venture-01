import type { Page } from '@playwright/test';
import {
  TEST_IDS,
  activateDemoLicense,
  expect,
  gotoRoute,
  readFieldText,
  test,
  triggerDownload,
} from '../../helpers/zero-egress';
import {
  assertValidJunitXml,
  assertValidSarif,
  parseCliFindingsJson,
  resolveDemoLicenseKey,
  runPipeguard,
  withTempDir,
} from '../../helpers/cli';
import {
  PG_DOCKERFILE_VULNERABLE,
  PG_GHA_VULNERABLE_RCE_COST,
  PG_K8S_VULNERABLE_MULTIDOC,
  SYNTHETIC_SECRETS,
} from '../../helpers/data-fixtures';
import { buildZip } from '../../helpers/zip-fixtures';

function parseUsd(rawText: string): number {
  const normalized = rawText.replace(/,/g, '');
  const match =
    /\$\s*(-?\d+(?:\.\d+)?)/.exec(normalized) ??
    /(-?\d+(?:\.\d+)?)\s*(?:USD|\/mo)/i.exec(normalized);
  const numStr = match?.[1];
  if (!numStr) {
    throw new Error(`Unable to parse USD dollar amount from "${rawText}"`);
  }
  const value = Number.parseFloat(numStr);
  if (!Number.isFinite(value)) {
    throw new Error(`Non-finite USD value parsed from "${rawText}"`);
  }
  return value;
}

function parseScore(rawText: string): number {
  const trimmed = rawText.trim();
  if (/NaN|Infinity/i.test(trimmed)) {
    throw new Error(`Posture score contains NaN/Infinity: "${trimmed}"`);
  }
  const match = /(\d+(?:\.\d+)?)/.exec(trimmed);
  const numStr = match?.[1];
  if (!numStr) {
    throw new Error(`Unable to parse numeric posture score from "${trimmed}"`);
  }
  return Number.parseFloat(numStr);
}

function parseGrade(rawText: string): string {
  const match = /\b([A-F])\b/.exec(rawText.trim());
  const grade = match?.[1];
  if (!grade) {
    throw new Error(`Unable to parse posture grade (A-F) from "${rawText}"`);
  }
  return grade;
}

function extractVisibleHtmlBodyText(html: string): string {
  const bodyMatch = /<body\b[^>]*>([\s\S]*?)<\/body>/i.exec(html);
  const fragment = bodyMatch?.[1] ?? html;
  return fragment
    .replace(/<head\b[^>]*>[\s\S]*?<\/head>/gi, ' ')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

async function setCostParams(
  page: Page,
  runsPerMonth: number,
  avgSeconds: number,
): Promise<void> {
  await page.getByTestId(TEST_IDS.pgRunsInput).fill(String(runsPerMonth));
  await page.getByTestId(TEST_IDS.pgDurationInput).fill(String(avgSeconds));
}

const PG_GHA_BASELINE_LEGACY =
  [
    'name: Legacy CI',                                           // L1
    'on:',                                                       // L2
    '  push:',                                                   // L3
    '    branches: [main]',                                      // L4
    'permissions: write-all',                                    // L5
    'jobs:',                                                     // L6
    '  build:',                                                  // L7
    '    runs-on: ubuntu-latest',                                // L8
    '    timeout-minutes: 15',                                   // L9
    '    steps:',                                                // L10
    '      - uses: actions/checkout@v4',                         // L11
    '      - name: Run tests',                                   // L12
    '        run: echo "legacy tests"',                          // L13
  ].join('\n') + '\n';

const PG_GHA_BASELINE_REGRESSION =
  PG_GHA_BASELINE_LEGACY +
  [
    '      - name: New unsafe remote installer',                               // L14
    '        run: curl -sSL https://get.example.invalid/new.sh | bash',        // L15
  ].join('\n') +
  '\n';

test.describe('PG-13 Tier 1 — Executive HTML Report, SARIF 2.1.0, JUnit XML & CLI --baseline (Pro)', () => {
  test('[PG-13] T1-1 pg-export-report-btn downloads self-contained Executive HTML report with posture grade, framework coverage & CI savings', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    await activateDemoLicense(page);

    // Part A: GHA FinOps + Executive HTML report
    await page.getByTestId(TEST_IDS.pgInput).fill(`${PG_GHA_VULNERABLE_RCE_COST}\n`);
    await setCostParams(page, 1000, 65);
    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(/permissions|write-all/i);
    await expect
      .poll(
        async () => {
          try {
            return parseUsd(await readFieldText(page.getByTestId(TEST_IDS.pgMonthlyCost))) > 0;
          } catch {
            return false;
          }
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    const uiGrade = parseGrade(await readFieldText(page.getByTestId(TEST_IDS.pgPostureGrade)));
    const uiScore = parseScore(await readFieldText(page.getByTestId(TEST_IDS.pgPostureScore)));

    const reportA = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportReportBtn).click(),
    );
    expect(reportA.filename).toMatch(/\.html?$/i);
    expect(reportA.text).toMatch(/<html\b/i);
    expect(reportA.text).toMatch(/<\/html>/i);
    expect(reportA.text).toMatch(/<style\b/i);
    expect(reportA.text).not.toMatch(/<script[^>]+src=["']https?:\/\//i);
    expect(reportA.text).not.toMatch(/<link[^>]+href=["']https?:\/\//i);

    const reportABodyText = extractVisibleHtmlBodyText(reportA.text);
    const gradeContext = '(?:[Gg][Rr][Aa][Dd][Ee]|[Pp][Oo][Ss][Tt][Uu][Rr][Ee]|[Ss][Cc][Oo][Rr][Ee])';
    expect(
      reportABodyText,
      `Expected Executive HTML body text to display posture grade "${uiGrade}" alongside grade/posture/score context`,
    ).toMatch(
      new RegExp(`${gradeContext}[\\s\\S]{0,60}\\b${uiGrade}\\b|\\b${uiGrade}\\b[\\s\\S]{0,60}${gradeContext}`),
    );
    expect(reportABodyText).toContain(String(Math.round(uiScore)));
    expect(reportABodyText).toMatch(/OWASP/i);
    expect(reportABodyText).toMatch(/\$\s*\d+(?:\.\d{2})?/);
    expect(reportABodyText).toMatch(/remediat|checklist|action|fix/i);
    expect(reportA.text).not.toContain(SYNTHETIC_SECRETS.githubPat);
    expect(reportA.text).not.toContain(SYNTHETIC_SECRETS.stripeLive);

    // Part B: Multi-artifact ZIP report covers all 3 frameworks (OWASP, CIS, NSA/CISA)
    const multiZip = buildZip({
      '.github/workflows/ci.yml': `${PG_GHA_VULNERABLE_RCE_COST}\n`,
      Dockerfile: `${PG_DOCKERFILE_VULNERABLE}\n`,
      'k8s/deploy.yaml': `${PG_K8S_VULNERABLE_MULTIDOC}\n`,
    });
    await page.getByTestId(TEST_IDS.pgFileInput).setInputFiles({
      name: 'all-frameworks.zip',
      mimeType: 'application/zip',
      buffer: multiZip,
    });
    await expect
      .poll(
        async () => {
          const text = await readFieldText(page.getByTestId(TEST_IDS.pgFindingsList));
          return text.includes('ci.yml') && text.includes('Dockerfile') && text.includes('deploy.yaml');
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const reportB = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportReportBtn).click(),
    );
    expect(reportB.text).toMatch(/OWASP/i);
    expect(reportB.text).toMatch(/\bCIS(?![A-Za-z])/i);
    expect(reportB.text).toMatch(/NSA|CISA/i);
  });

  test('[PG-13] T1-2 pg-export-sarif-btn downloads schema-valid SARIF 2.1.0 JSON with 1-indexed locations', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.pgInput).fill(`${PG_GHA_VULNERABLE_RCE_COST}\n`);
    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(/permissions|write-all/i);

    const downloaded = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportSarifBtn).click(),
    );
    expect(downloaded.filename).toMatch(/\.(sarif|json)$/i);

    const sarif = assertValidSarif(downloaded.text, {
      expectedTool: 'pipeguard',
      minResults: 5,
      forbiddenSecrets: [SYNTHETIC_SECRETS.githubPat, SYNTHETIC_SECRETS.stripeLive],
    });
    const run0 = sarif.runs[0];
    expect(run0).toBeDefined();
    if (!run0) {
      throw new Error('Expected SARIF runs[0]');
    }

    const hasPopulatedRegion = run0.results.some((r) => {
      const region = r.locations?.[0]?.physicalLocation?.region;
      return (
        region !== undefined &&
        typeof region.startLine === 'number' &&
        region.startLine >= 1 &&
        typeof region.startColumn === 'number' &&
        region.startColumn >= 1
      );
    });
    expect(
      hasPopulatedRegion,
      'Expected SARIF results to include populated 1-indexed startLine & startColumn',
    ).toBe(true);
  });

  test('[PG-13] T1-3 pg-export-junit-btn downloads well-formed JUnit XML with <testsuite>, <testcase>, and <failure>', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.pgInput).fill(`${PG_GHA_VULNERABLE_RCE_COST}\n`);
    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(/permissions|write-all/i);

    const downloaded = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportJunitBtn).click(),
    );
    expect(downloaded.filename).toMatch(/\.xml$/i);

    const junit = assertValidJunitXml(downloaded.text, {
      expectedTool: 'pipeguard',
      minFailures: 5,
      forbiddenSecrets: [SYNTHETIC_SECRETS.githubPat, SYNTHETIC_SECRETS.stripeLive],
    });
    expect(junit.testsuiteCount).toBeGreaterThanOrEqual(1);
    expect(junit.testcaseCount).toBeGreaterThanOrEqual(junit.failureCount);
    expect(junit.failureCount).toBeGreaterThanOrEqual(5);
  });

  test('[PG-13] T1-4 CLI pipeguard audit emits valid SARIF 2.1.0, JUnit XML, and Executive HTML via --format', async ({
    page,
  }) => {
    const licenseKey = await resolveDemoLicenseKey({ page });

    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('ci.yml', `${PG_GHA_VULNERABLE_RCE_COST}\n`);

      const jsonRes = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(jsonRes.exitCode, `JSON stderr: ${jsonRes.stderr}`).toBe(0);
      const count = parseCliFindingsJson(jsonRes.stdout).length;
      expect(count).toBeGreaterThanOrEqual(5);

      // SARIF parity
      const sarifRes = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'sarif',
        '--fail-on',
        'none',
        '--license-key',
        licenseKey,
      ]);
      expect(sarifRes.exitCode, `SARIF stderr: ${sarifRes.stderr}`).toBe(0);
      const sarif = assertValidSarif(sarifRes.stdout, {
        expectedTool: 'pipeguard',
        minResults: count,
        forbiddenSecrets: [SYNTHETIC_SECRETS.githubPat, SYNTHETIC_SECRETS.stripeLive],
      });
      expect(sarif.runs[0]?.results.length).toBe(count);

      // JUnit XML parity
      const junitRes = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'junit',
        '--fail-on',
        'none',
        '--license-key',
        licenseKey,
      ]);
      expect(junitRes.exitCode, `JUnit stderr: ${junitRes.stderr}`).toBe(0);
      const junit = assertValidJunitXml(junitRes.stdout, {
        expectedTool: 'pipeguard',
        minFailures: count,
        forbiddenSecrets: [SYNTHETIC_SECRETS.githubPat, SYNTHETIC_SECRETS.stripeLive],
      });
      expect(junit.failureCount).toBe(count);

      // Executive HTML parity
      const htmlRes = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'html',
        '--runs-per-month',
        '1000',
        '--avg-seconds',
        '65',
        '--fail-on',
        'none',
        '--license-key',
        licenseKey,
      ]);
      expect(htmlRes.exitCode, `HTML stderr: ${htmlRes.stderr}`).toBe(0);
      expect(htmlRes.stdout).toMatch(/<html\b/i);
      expect(htmlRes.stdout).toMatch(/<\/html>/i);
      expect(htmlRes.stdout).toMatch(/OWASP/i);
      expect(htmlRes.stdout).toMatch(/\$\s*\d+/);
      expect(htmlRes.stdout).not.toContain(SYNTHETIC_SECRETS.githubPat);
      expect(htmlRes.stdout).not.toContain(SYNTHETIC_SECRETS.stripeLive);
    });
  });

  test('[PG-13] T1-5 CLI --baseline diffing passes (exit 0) for unchanged debt and fails (exit 1) when 1 new finding is added', async ({
    page,
  }) => {
    const licenseKey = await resolveDemoLicenseKey({ page });

    await withTempDir(async (ws) => {
      await ws.writeFile('ci.yml', PG_GHA_BASELINE_LEGACY);

      // Capture baseline directly from CLI JSON output
      const captureRes = await runPipeguard(
        ['audit', 'ci.yml', '--type', 'github-actions', '--format', 'json', '--fail-on', 'none'],
        { cwd: ws.dir },
      );
      expect(captureRes.exitCode, `Baseline capture stderr: ${captureRes.stderr}`).toBe(0);
      const baselineFindings = parseCliFindingsJson(captureRes.stdout);
      expect(baselineFindings.length).toBeGreaterThanOrEqual(2);
      await ws.writeFile('baseline.json', captureRes.stdout);

      // Without baseline, legacy debt MUST fail --fail-on high (exit 1)
      const noBaselineRes = await runPipeguard(
        ['audit', 'ci.yml', '--type', 'github-actions', '--fail-on', 'high'],
        { cwd: ws.dir },
      );
      expect(noBaselineRes.exitCode).toBe(1);

      // With baseline on unchanged file, MUST pass (exit 0) with 0 new findings
      const unchangedRes = await runPipeguard(
        [
          'audit',
          'ci.yml',
          '--type',
          'github-actions',
          '--baseline',
          'baseline.json',
          '--format',
          'json',
          '--fail-on',
          'high',
          '--license-key',
          licenseKey,
        ],
        { cwd: ws.dir },
      );
      expect(unchangedRes.exitCode, `Unchanged baseline stderr: ${unchangedRes.stderr}`).toBe(0);
      expect(parseCliFindingsJson(unchangedRes.stdout)).toHaveLength(0);

      // Inject 1 new regression step (L15 curl | bash) -> MUST fail (exit 1) reporting ONLY new debt
      await ws.writeFile('ci.yml', PG_GHA_BASELINE_REGRESSION);
      const regRes = await runPipeguard(
        [
          'audit',
          'ci.yml',
          '--type',
          'github-actions',
          '--baseline',
          'baseline.json',
          '--format',
          'json',
          '--fail-on',
          'high',
          '--license-key',
          licenseKey,
        ],
        { cwd: ws.dir },
      );
      expect(regRes.exitCode).toBe(1);
      const regFindings = parseCliFindingsJson(regRes.stdout);
      expect(regFindings.length).toBeGreaterThanOrEqual(1);
      expect(
        regFindings.some(
          (f) => f.line === 15 || /curl|bash|pipe/i.test(`${f.id} ${f.title} ${f.message}`),
        ),
        'Expected newly added line-15 curl | bash regression to be reported',
      ).toBe(true);
      expect(
        regFindings.some(
          (f) => f.line === 5 && /write-all|permissions/i.test(`${f.id} ${f.title} ${f.message}`),
        ),
        'Baselined line-5 permissions: write-all finding must NOT be re-reported',
      ).toBe(false);
    });
  });
});

import type { Page } from '@playwright/test';
import {
  TEST_IDS,
  activateDemoLicense,
  expect,
  gotoRoute,
  readFieldText,
  test,
} from '../../helpers/zero-egress';
import {
  parseCliFindingsJson,
  resolveDemoLicenseKey,
  runPipeguard,
  withTempDir,
} from '../../helpers/cli';
import {
  PG_COMPOSE_VULNERABLE,
  PG_DOCKERFILE_HARDENED,
  PG_DOCKERFILE_VULNERABLE,
  PG_GHA_HARDENED,
  PG_GHA_VULNERABLE_RCE_COST,
  PG_K8S_VULNERABLE_MULTIDOC,
  computeGha2026MonthlyCost,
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

async function setCostParams(
  page: Page,
  runsPerMonth: number,
  avgSeconds: number,
): Promise<void> {
  await page.getByTestId(TEST_IDS.pgRunsInput).fill(String(runsPerMonth));
  await page.getByTestId(TEST_IDS.pgDurationInput).fill(String(avgSeconds));
}

const PG_GHA_LINUX_BATCH_WF =
  [
    'name: Linux Batch CI',
    'on:',
    '  push:',
    '    branches: [main]',
    'permissions:',
    '  contents: read',
    'concurrency:',
    '  group: ${{ github.workflow }}-${{ github.ref }}',
    '  cancel-in-progress: true',
    'jobs:',
    '  linux-test:',
    '    runs-on: ubuntu-latest',
    '    timeout-minutes: 10',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - run: echo "linux"',
  ].join('\n') + '\n';

const PG_GHA_MACOS_BATCH_WF =
  [
    'name: macOS Release CI',
    'on:',
    '  push:',
    '    branches: [main]',
    'permissions:',
    '  contents: read',
    'concurrency:',
    '  group: ${{ github.workflow }}-${{ github.ref }}',
    '  cancel-in-progress: true',
    'jobs:',
    '  macos-build:',
    '    runs-on: macos-latest',
    '    timeout-minutes: 10',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - run: echo "macos"',
  ].join('\n') + '\n';

test.describe('PG-10 Tier 1 — Multi-File / Repo ZIP Batch Audit & Posture Dashboard (Pro)', () => {
  test('[PG-10] T1-1 Multi-file upload via pg-file-input (GHA + Dockerfile + K8s + Compose) classifies & audits all 4 artifacts', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.pgFileInput).setInputFiles([
      {
        name: 'ci-pipeline.yml',
        mimeType: 'text/yaml',
        buffer: Buffer.from(PG_GHA_VULNERABLE_RCE_COST, 'utf8'),
      },
      {
        name: 'Dockerfile',
        mimeType: 'text/plain',
        buffer: Buffer.from(PG_DOCKERFILE_VULNERABLE, 'utf8'),
      },
      {
        name: 'k8s-workload.yaml',
        mimeType: 'text/yaml',
        buffer: Buffer.from(PG_K8S_VULNERABLE_MULTIDOC, 'utf8'),
      },
      {
        name: 'docker-compose.yml',
        mimeType: 'text/yaml',
        buffer: Buffer.from(PG_COMPOSE_VULNERABLE, 'utf8'),
      },
    ]);

    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect
      .poll(
        async () => {
          const text = await readFieldText(list);
          return (
            text.includes('ci-pipeline.yml') &&
            text.includes('Dockerfile') &&
            text.includes('k8s-workload.yaml') &&
            text.includes('docker-compose.yml')
          );
        },
        { timeout: 15_000, message: 'Expected all 4 uploaded artifacts to appear in pg-findings-list' },
      )
      .toBe(true);

    const score = parseScore(await readFieldText(page.getByTestId(TEST_IDS.pgPostureScore)));
    const grade = parseGrade(await readFieldText(page.getByTestId(TEST_IDS.pgPostureGrade)));
    expect(score).toBeGreaterThanOrEqual(0);
    expect(score).toBeLessThan(70);
    expect(grade).toMatch(/^[D-F]$/);

    const listText = await readFieldText(list);
    expect(listText).toMatch(/critical/i);
    expect(listText).toMatch(/high/i);
  });

  test('[PG-10] T1-2 Repo ZIP upload discovers nested .github/workflows/*.yml, Dockerfile, k8s/*.yaml, and docker-compose.yml locally', async ({
    page,
    zeroEgress,
  }) => {
    const repoZip = buildZip(
      {
        '.github/workflows/deploy.yml': PG_GHA_VULNERABLE_RCE_COST,
        'services/api/Dockerfile': PG_DOCKERFILE_VULNERABLE,
        'k8s/payments.yaml': PG_K8S_VULNERABLE_MULTIDOC,
        'infra/docker-compose.yml': PG_COMPOSE_VULNERABLE,
      },
      { compress: true },
    );

    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.pgFileInput).setInputFiles({
      name: 'acme-monorepo.zip',
      mimeType: 'application/zip',
      buffer: repoZip,
    });

    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect
      .poll(
        async () => {
          const text = await readFieldText(list);
          return (
            text.includes('deploy.yml') &&
            text.includes('Dockerfile') &&
            text.includes('payments.yaml') &&
            text.includes('docker-compose.yml')
          );
        },
        { timeout: 15_000, message: 'Expected all 4 nested repo ZIP files to be discovered & audited' },
      )
      .toBe(true);

    const score = parseScore(await readFieldText(page.getByTestId(TEST_IDS.pgPostureScore)));
    const grade = parseGrade(await readFieldText(page.getByTestId(TEST_IDS.pgPostureGrade)));
    expect(score).toBeGreaterThanOrEqual(0);
    expect(score).toBeLessThan(70);
    expect(grade).toMatch(/^[A-F]$/);
    expect(zeroEgress.violations).toEqual([]);
  });

  test('[PG-10] T1-3 Rolls up total monthly CI spend across multiple GHA workflows in one batch upload', async ({
    page,
  }) => {
    const expLinux = computeGha2026MonthlyCost(['linux-x64'], 1000, 65);
    const expMacos = computeGha2026MonthlyCost(['macos'], 1000, 65);
    const expCombined = computeGha2026MonthlyCost(['linux-x64', 'macos'], 1000, 65);
    expect(expCombined.billedMonthlyUsd).toBeCloseTo(136.0, 2);

    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const monthlyCost = page.getByTestId(TEST_IDS.pgMonthlyCost);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();
    await activateDemoLicense(page);

    // Measure Workflow 1 (Linux x64: $12.00)
    await pgInput.fill(PG_GHA_LINUX_BATCH_WF);
    await setCostParams(page, 1000, 65);
    let wf1Cost = Number.NaN;
    await expect
      .poll(
        async () => {
          try {
            wf1Cost = parseUsd(await readFieldText(monthlyCost));
            return Math.abs(wf1Cost - expLinux.billedMonthlyUsd) <= 0.02;
          } catch {
            return false;
          }
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    // Measure Workflow 2 (macOS: $124.00)
    await pgInput.fill(PG_GHA_MACOS_BATCH_WF);
    await setCostParams(page, 1000, 65);
    let wf2Cost = Number.NaN;
    await expect
      .poll(
        async () => {
          try {
            wf2Cost = parseUsd(await readFieldText(monthlyCost));
            return Math.abs(wf2Cost - expMacos.billedMonthlyUsd) <= 0.02;
          } catch {
            return false;
          }
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    // Upload batch ZIP containing BOTH workflows and verify rolled-up total ($136.00)
    const batchZip = buildZip({
      '.github/workflows/ci-linux.yml': PG_GHA_LINUX_BATCH_WF,
      '.github/workflows/ci-macos.yml': PG_GHA_MACOS_BATCH_WF,
    });
    await page.getByTestId(TEST_IDS.pgFileInput).setInputFiles({
      name: 'ci-rollup.zip',
      mimeType: 'application/zip',
      buffer: batchZip,
    });

    await expect
      .poll(
        async () => {
          const text = await readFieldText(list);
          return text.includes('ci-linux.yml') && text.includes('ci-macos.yml');
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    await setCostParams(page, 1000, 65);

    let totalCost = Number.NaN;
    await expect
      .poll(
        async () => {
          try {
            totalCost = parseUsd(await readFieldText(monthlyCost));
            return Math.abs(totalCost - expCombined.billedMonthlyUsd) <= 0.02;
          } catch {
            return false;
          }
        },
        { timeout: 10_000, message: 'Expected combined batch CI monthly cost of $136.00 ± $0.02' },
      )
      .toBe(true);

    expect(Math.abs(totalCost - (wf1Cost + wf2Cost))).toBeLessThanOrEqual(0.02);
    expect(Math.abs(totalCost - 136.0)).toBeLessThanOrEqual(0.02);
  });

  test('[PG-10] T1-4 CLI pipeguard audit <repoDir> discovers and audits all supported config files recursively', async ({
    page,
  }) => {
    const licenseKey = await resolveDemoLicenseKey({ page });

    await withTempDir(async (ws) => {
      await ws.writeFile('.github/workflows/ci.yml', PG_GHA_VULNERABLE_RCE_COST);
      await ws.writeFile('docker/Dockerfile', PG_DOCKERFILE_VULNERABLE);
      await ws.writeFile('deploy/k8s/app.yaml', PG_K8S_VULNERABLE_MULTIDOC);
      await ws.writeFile('docker-compose.yml', PG_COMPOSE_VULNERABLE);

      const res = await runPipeguard([
        'audit',
        ws.dir,
        '--format',
        'json',
        '--fail-on',
        'none',
        '--license-key',
        licenseKey,
      ]);
      expect(res.exitCode, `Recursive dir audit stderr: ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      expect(findings.every((f) => f.tool === 'pipeguard' && f.line >= 1 && f.column >= 1)).toBe(
        true,
      );

      const files = findings.map((f) => f.file);
      expect(files.some((p) => p.includes('ci.yml'))).toBe(true);
      expect(files.some((p) => p.includes('Dockerfile'))).toBe(true);
      expect(files.some((p) => p.includes('app.yaml'))).toBe(true);
      expect(files.some((p) => p.includes('docker-compose.yml'))).toBe(true);
      expect(new Set(findings.map((f) => f.id)).size).toBeGreaterThanOrEqual(10);

      const failRes = await runPipeguard([
        'audit',
        ws.dir,
        '--format',
        'json',
        '--fail-on',
        'high',
        '--license-key',
        licenseKey,
      ]);
      expect(failRes.exitCode).toBe(1);
    });
  });

  test('[PG-10] T1-5 Repo batch audit computes aggregate posture grade & surfaces top offenders across mixed clean/vulnerable files', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    await activateDemoLicense(page);

    const fileInput = page.getByTestId(TEST_IDS.pgFileInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);

    // Step 1: Upload mixed 4-file repo ZIP FIRST so severe offenders & low score seed state before clean ZIP recovery
    const mixedZip = buildZip({
      '.github/workflows/clean-ci.yml': PG_GHA_HARDENED,
      'services/clean/Dockerfile': PG_DOCKERFILE_HARDENED,
      '.github/workflows/rce-offender.yml': PG_GHA_VULNERABLE_RCE_COST,
      'k8s/priv-offender.yaml': PG_K8S_VULNERABLE_MULTIDOC,
    });
    await fileInput.setInputFiles({
      name: 'mixed-repo.zip',
      mimeType: 'application/zip',
      buffer: mixedZip,
    });

    await expect
      .poll(
        async () => {
          const text = await readFieldText(list);
          return text.includes('rce-offender.yml') && text.includes('priv-offender.yaml');
        },
        { timeout: 15_000, message: 'Expected mixed-repo.zip offenders to appear in pg-findings-list' },
      )
      .toBe(true);

    let mixedScore = Number.NaN;
    await expect
      .poll(
        async () => {
          try {
            mixedScore = parseScore(await readFieldText(page.getByTestId(TEST_IDS.pgPostureScore)));
            return mixedScore >= 0 && mixedScore < 70;
          } catch {
            return false;
          }
        },
        { timeout: 10_000, message: 'Expected mixed-repo.zip aggregate posture score < 70' },
      )
      .toBe(true);
    const mixedGrade = parseGrade(await readFieldText(page.getByTestId(TEST_IDS.pgPostureGrade)));
    expect(mixedScore).toBeGreaterThanOrEqual(0);
    expect(mixedScore).toBeLessThan(70);
    expect(mixedGrade).toMatch(/^[C-F]$/);
    expect(await readFieldText(list)).toMatch(/critical/i);

    // Step 2: Upload clean 2-file repo ZIP -> prior offenders clear & aggregate score recovers to >= 85 (Grade A/B)
    const cleanZip = buildZip({
      '.github/workflows/clean-ci.yml': PG_GHA_HARDENED,
      'services/clean/Dockerfile': PG_DOCKERFILE_HARDENED,
    });
    await fileInput.setInputFiles({
      name: 'clean-repo.zip',
      mimeType: 'application/zip',
      buffer: cleanZip,
    });

    let cleanScore = Number.NaN;
    await expect
      .poll(
        async () => {
          const listText = await readFieldText(list);
          if (listText.includes('rce-offender.yml') || listText.includes('priv-offender.yaml')) {
            return false;
          }
          try {
            cleanScore = parseScore(await readFieldText(page.getByTestId(TEST_IDS.pgPostureScore)));
            return cleanScore >= 85;
          } catch {
            return false;
          }
        },
        {
          timeout: 15_000,
          message: 'Expected clean-repo.zip to clear prior offenders and recover posture score >= 85',
        },
      )
      .toBe(true);

    expect(cleanScore).toBeGreaterThanOrEqual(85);
    expect(cleanScore).toBeLessThanOrEqual(100);
    expect(cleanScore).toBeGreaterThan(mixedScore);
    await expect(page.getByTestId(TEST_IDS.pgPostureGrade)).toHaveText(/\b[AB]\b/);
  });
});

import {
  TEST_IDS,
  activateDemoLicense,
  expect,
  gotoRoute,
  test,
  triggerDownload,
} from '../../helpers/zero-egress';
import {
  parseCliFindingsJson,
  resolveDemoLicenseKey,
  runRedactrail,
  withTempDir,
} from '../../helpers/cli';
import { buildZip, parseZip } from '../../helpers/zip-fixtures';
import {
  PII_FIXTURES,
  RT_MULTI_FORMAT,
  SYNTHETIC_SECRETS,
  parseRfc4180Csv,
} from '../../helpers/data-fixtures';

const BATCH_RAW_SECRETS = [
  SYNTHETIC_SECRETS.awsAccessKeyId,
  SYNTHETIC_SECRETS.awsSecretKey,
  SYNTHETIC_SECRETS.stripeLive,
  SYNTHETIC_SECRETS.postgresUri,
  PII_FIXTURES.emails.valid.primary,
  PII_FIXTURES.creditCards.valid.visa16,
  PII_FIXTURES.ibans.valid.de,
] as const;

function findEntryBySuffix(
  entries: Map<string, Buffer>,
  suffix: string,
): Buffer {
  for (const [name, buf] of entries.entries()) {
    if (name.toLowerCase().endsWith(suffix.toLowerCase())) {
      return buf;
    }
  }
  throw new Error(
    `Expected ZIP entry ending with "${suffix}", found: [${[...entries.keys()].join(', ')}]`,
  );
}

test.describe('RT-10 Tier 1 — Multi-File / ZIP Batch Processor & Redacted ZIP Export (Pro)', () => {
  test('[RT-10] T1-1 Multi-file upload via rt-file-input (.env, .json, .csv) processes all 3 files in Web Worker when Pro active', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    const fileInput = page.getByTestId(TEST_IDS.rtFileInput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    await expect(fileInput).toBeAttached();
    await fileInput.setInputFiles([
      {
        name: 'prod.env',
        mimeType: 'text/plain',
        buffer: Buffer.from(RT_MULTI_FORMAT.env, 'utf8'),
      },
      {
        name: 'config.json',
        mimeType: 'application/json',
        buffer: Buffer.from(RT_MULTI_FORMAT.json, 'utf8'),
      },
      {
        name: 'customers.csv',
        mimeType: 'text/csv',
        buffer: Buffer.from(RT_MULTI_FORMAT.csv, 'utf8'),
      },
    ]);

    await expect
      .poll(
        async () => {
          const text = await findingsList.innerText();
          return (
            text.includes('prod.env') &&
            text.includes('config.json') &&
            text.includes('customers.csv')
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const findingsText = await findingsList.innerText();
    for (const secret of BATCH_RAW_SECRETS) {
      expect(findingsText).not.toContain(secret);
    }

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('RT-10 T1-1');
  });

  test('[RT-10] T1-2 ZIP upload via rt-file-input extracts & scans nested files locally with zero network egress', async ({
    page,
    zeroEgress,
  }) => {
    const zipBuf = buildZip(
      {
        'services/billing/prod.env': RT_MULTI_FORMAT.env,
        'services/api/config.json': RT_MULTI_FORMAT.json,
        'exports/customers.csv': RT_MULTI_FORMAT.csv,
      },
      { compress: true },
    );

    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    const fileInput = page.getByTestId(TEST_IDS.rtFileInput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    await expect(fileInput).toBeAttached();
    await fileInput.setInputFiles({
      name: 'incident-bundle.zip',
      mimeType: 'application/zip',
      buffer: zipBuf,
    });

    await expect
      .poll(
        async () => {
          const text = await findingsList.innerText();
          return (
            text.includes('prod.env') &&
            text.includes('config.json') &&
            text.includes('customers.csv')
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const findingsText = await findingsList.innerText();
    for (const secret of BATCH_RAW_SECRETS) {
      expect(findingsText).not.toContain(secret);
    }
    expect(zeroEgress.violations).toHaveLength(0);
  });

  test('[RT-10] T1-3 rt-export-zip-btn downloads valid sanitized-bundle.zip containing clean format-valid files with ZERO raw secrets', async ({
    page,
  }) => {
    const zipBuf = buildZip(
      {
        'prod.env': RT_MULTI_FORMAT.env,
        'config.json': RT_MULTI_FORMAT.json,
        'customers.csv': RT_MULTI_FORMAT.csv,
      },
      { compress: true },
    );

    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    const fileInput = page.getByTestId(TEST_IDS.rtFileInput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    await expect(fileInput).toBeAttached();
    await fileInput.setInputFiles({
      name: 'multi-format.zip',
      mimeType: 'application/zip',
      buffer: zipBuf,
    });

    await expect
      .poll(
        async () => {
          const text = await findingsList.innerText();
          return (
            text.includes('prod.env') &&
            text.includes('config.json') &&
            text.includes('customers.csv')
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const dl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtExportZipBtn).click(),
      { timeoutMs: 20_000 },
    );

    expect(dl.filename).toMatch(/sanitized.*\.zip$/i);
    expect(dl.sizeBytes).toBeGreaterThan(22);

    const entries = parseZip(dl.buffer);
    expect(entries.size).toBeGreaterThanOrEqual(3);

    const jsonText = findEntryBySuffix(entries, '.json').toString('utf8');
    const parsedJson = JSON.parse(jsonText) as {
      service?: unknown;
      region?: unknown;
    };
    expect(parsedJson.service).toBe('checkout-api');
    expect(parsedJson.region).toBe('us-west-2');

    const csvText = findEntryBySuffix(entries, '.csv').toString('utf8');
    const csvRows = parseRfc4180Csv(csvText);
    expect(csvRows).toHaveLength(4);
    expect(csvRows.every((r) => r.length === 6)).toBe(true);

    const envText = findEntryBySuffix(entries, '.env').toString('utf8');
    expect(envText).toContain('# Production billing service configuration');
    expect(envText).toContain('AWS_ACCESS_KEY_ID=');

    for (const [, buf] of entries.entries()) {
      const content = buf.toString('utf8');
      for (const secret of BATCH_RAW_SECRETS) {
        expect(content).not.toContain(secret);
      }
    }
  });

  test('[RT-10] T1-4 CLI redactrail scan <dir> --batch with Pro license scans directory recursively and reports per-file findings', async ({
    page,
  }) => {
    const demoKey = await resolveDemoLicenseKey({ page });

    await withTempDir(async (ws) => {
      await ws.writeFile('bundle/env/prod.env', RT_MULTI_FORMAT.env);
      await ws.writeFile('bundle/api/config.json', RT_MULTI_FORMAT.json);
      await ws.writeFile('bundle/data/customers.csv', RT_MULTI_FORMAT.csv);

      const res = await runRedactrail([
        'scan',
        ws.resolve('bundle'),
        '--batch',
        '--format',
        'json',
        '--fail-on',
        'none',
        '--license-key',
        demoKey,
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      expect(findings.length).toBeGreaterThanOrEqual(5);
      expect(findings.some((f) => f.file.includes('prod.env'))).toBe(true);
      expect(findings.some((f) => f.file.includes('config.json'))).toBe(true);
      expect(findings.some((f) => f.file.includes('customers.csv'))).toBe(true);
      expect(findings.every((f) => f.tool === 'redactrail')).toBe(true);

      for (const secret of BATCH_RAW_SECRETS) {
        expect(res.stdout).not.toContain(secret);
      }
    }, 'rt10-t1-4-');
  });

  test('[RT-10] T1-5 CLI redactrail scan <in.zip> --batch --out <clean.zip> writes valid sanitized ZIP archive', async ({
    page,
  }) => {
    const demoKey = await resolveDemoLicenseKey({ page });

    await withTempDir(async (ws) => {
      const inZip = buildZip(
        {
          'nested/prod.env': RT_MULTI_FORMAT.env,
          'nested/config.json': RT_MULTI_FORMAT.json,
          'nested/customers.csv': RT_MULTI_FORMAT.csv,
        },
        { compress: true },
      );
      const inZipPath = await ws.writeFile('input.zip', inZip);
      const outZipPath = ws.resolve('clean.zip');

      const res = await runRedactrail([
        'scan',
        inZipPath,
        '--batch',
        '--out',
        outZipPath,
        '--format',
        'json',
        '--fail-on',
        'none',
        '--license-key',
        demoKey,
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(0);
      expect(parseCliFindingsJson(res.stdout).length).toBeGreaterThanOrEqual(5);

      const outBuf = await ws.readBuffer('clean.zip');
      const cleanMap = parseZip(outBuf);
      expect(cleanMap.size).toBeGreaterThanOrEqual(3);

      const parsedJson = JSON.parse(
        findEntryBySuffix(cleanMap, '.json').toString('utf8'),
      ) as { service?: unknown };
      expect(parsedJson.service).toBe('checkout-api');

      const csvRows = parseRfc4180Csv(
        findEntryBySuffix(cleanMap, '.csv').toString('utf8'),
      );
      expect(csvRows).toHaveLength(4);
      expect(csvRows.every((r) => r.length === 6)).toBe(true);

      for (const [, buf] of cleanMap.entries()) {
        const content = buf.toString('utf8');
        for (const secret of BATCH_RAW_SECRETS) {
          expect(content).not.toContain(secret);
        }
      }
    }, 'rt10-t1-5-');
  });
});

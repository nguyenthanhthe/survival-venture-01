import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import type { Page } from '@playwright/test';
import {
  TEST_IDS,
  activateDemoLicense,
  assertProActionGated,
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
  runRedactrail,
  withTempDir,
} from '../../helpers/cli';
import { sha256Hex } from '../../helpers/crypto-fixtures';
import { buildZip, parseZip } from '../../helpers/zip-fixtures';
import {
  ENTROPY_FIXTURES,
  PII_FIXTURES,
  RT_MULTI_FORMAT,
  SYNTHETIC_JWT,
  SYNTHETIC_SECRETS,
  parseRfc4180Csv,
} from '../../helpers/data-fixtures';

const POSITIVE_RESIDUAL_REGEX =
  /(?:residual(?:\s+(?:risk|findings?|leaks?|count))?\s*[:=-]\s*[1-9]\d*|[1-9]\d*\s+(?:enabled\s+)?residual)/i;

async function expectZeroResidualBadge(page: Page): Promise<string> {
  const badge = page.getByTestId(TEST_IDS.rtResidualBadge);
  await expect(badge).toBeVisible();
  let lastText = '';
  await expect
    .poll(
      async () => {
        lastText = (await readFieldText(badge)).replace(/\s+/g, ' ').trim();
        return /\b0\b/.test(lastText) && !POSITIVE_RESIDUAL_REGEX.test(lastText);
      },
      { timeout: 10_000 },
    )
    .toBe(true);
  return lastText;
}

async function closeLicenseModalIfVisible(page: Page): Promise<void> {
  const modal = page.getByTestId(TEST_IDS.licenseModal);
  if (!(await modal.isVisible().catch(() => false))) {
    return;
  }
  await page.keyboard.press('Escape');
  if (await modal.isVisible().catch(() => false)) {
    const closeBtn = modal
      .locator(
        'button[aria-label*="close" i], button:has-text("Close"), button:has-text("×"), button:has-text("Done")',
      )
      .first();
    if (await closeBtn.isVisible().catch(() => false)) {
      await closeBtn.click();
    }
  }
  if (await modal.isVisible().catch(() => false)) {
    await page.getByTestId(TEST_IDS.licenseStatusBtn).click();
  }
  await expect(modal).toBeHidden({ timeout: 5_000 });
}

function findEntryBySuffix(entries: Map<string, Buffer>, suffix: string): Buffer {
  const lower = suffix.toLowerCase();
  for (const [key, val] of entries.entries()) {
    if (key.toLowerCase().endsWith(lower)) {
      return val;
    }
  }
  throw new Error(
    `Archive missing entry ending with "${suffix}". Available: ${Array.from(entries.keys()).join(', ')}`,
  );
}

function collectFilesRecursively(rootDir: string, currentDir = rootDir): Map<string, Buffer> {
  const result = new Map<string, Buffer>();
  for (const entry of readdirSync(currentDir, { withFileTypes: true })) {
    const fullPath = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      for (const [rel, buf] of collectFilesRecursively(rootDir, fullPath)) {
        result.set(rel, buf);
      }
    } else if (entry.isFile()) {
      const rel = path.relative(rootDir, fullPath).split(path.sep).join('/');
      result.set(rel, readFileSync(fullPath));
    }
  }
  return result;
}

function buildSixEntryOutageHar(): string {
  const har = {
    log: {
      version: '1.2',
      creator: { name: 'IncidentHarCollector', version: '2.0.0' },
      entries: [
        {
          startedDateTime: '2026-11-27T11:00:00.000Z',
          time: 14,
          request: {
            method: 'GET',
            url: 'https://api.acmecorp.invalid/v1/health',
            httpVersion: 'HTTP/1.1',
            headers: [{ name: 'Accept', value: 'application/json' }],
            queryString: [],
            cookies: [],
            headersSize: 90,
            bodySize: 0,
          },
          response: {
            status: 200,
            statusText: 'OK',
            httpVersion: 'HTTP/1.1',
            headers: [{ name: 'Content-Type', value: 'application/json' }],
            cookies: [],
            content: {
              size: 11,
              mimeType: 'application/json',
              text: JSON.stringify({ ok: true }),
            },
            redirectURL: '',
            headersSize: 64,
            bodySize: 11,
          },
          cache: {},
          timings: { send: 1, wait: 11, receive: 2 },
        },
        {
          startedDateTime: '2026-11-27T11:00:01.000Z',
          time: 42,
          request: {
            method: 'GET',
            url: `https://api.acmecorp.invalid/v1/profile?page=1&api_key=${SYNTHETIC_SECRETS.googleApiKey}`,
            httpVersion: 'HTTP/1.1',
            headers: [
              { name: 'Authorization', value: `Bearer ${SYNTHETIC_JWT}` },
              {
                name: 'Cookie',
                value: `session_id=${ENTROPY_FIXTURES.highEntropySecrets.authToken}`,
              },
              { name: 'Accept', value: 'application/json' },
            ],
            queryString: [
              { name: 'page', value: '1' },
              { name: 'api_key', value: SYNTHETIC_SECRETS.googleApiKey },
            ],
            cookies: [
              { name: 'session_id', value: ENTROPY_FIXTURES.highEntropySecrets.authToken },
            ],
            headersSize: 210,
            bodySize: 0,
          },
          response: {
            status: 200,
            statusText: 'OK',
            httpVersion: 'HTTP/1.1',
            headers: [
              { name: 'Content-Type', value: 'application/json' },
              {
                name: 'Set-Cookie',
                value: `refresh=${ENTROPY_FIXTURES.highEntropySecrets.apiSecret}; HttpOnly`,
              },
            ],
            cookies: [],
            content: {
              size: 120,
              mimeType: 'application/json',
              text: JSON.stringify({
                user: PII_FIXTURES.emails.valid.primary,
                iban: PII_FIXTURES.ibans.valid.de,
                status: 'active',
              }),
            },
            redirectURL: '',
            headersSize: 150,
            bodySize: 120,
          },
          cache: {},
          timings: { send: 2, wait: 35, receive: 5 },
        },
        {
          startedDateTime: '2026-11-27T11:00:02.000Z',
          time: 88,
          request: {
            method: 'POST',
            url: `https://api.acmecorp.invalid/v1/charges?access_token=${SYNTHETIC_SECRETS.githubPat}`,
            httpVersion: 'HTTP/1.1',
            headers: [
              { name: 'X-API-Key', value: SYNTHETIC_SECRETS.stripeLive },
              { name: 'Content-Type', value: 'application/json' },
            ],
            queryString: [{ name: 'access_token', value: SYNTHETIC_SECRETS.githubPat }],
            cookies: [],
            postData: {
              mimeType: 'application/json',
              text: JSON.stringify({
                card: PII_FIXTURES.creditCards.valid.visa16,
                customerEmail: PII_FIXTURES.emails.valid.ops,
                amountCents: 4900,
              }),
            },
            headersSize: 180,
            bodySize: 112,
          },
          response: {
            status: 201,
            statusText: 'Created',
            httpVersion: 'HTTP/1.1',
            headers: [{ name: 'Content-Type', value: 'application/json' }],
            cookies: [],
            content: {
              size: 36,
              mimeType: 'application/json',
              text: JSON.stringify({ chargeId: 'ch_992104', ok: true }),
            },
            redirectURL: '',
            headersSize: 90,
            bodySize: 36,
          },
          cache: {},
          timings: { send: 4, wait: 76, receive: 8 },
        },
        {
          startedDateTime: '2026-11-27T11:00:03.000Z',
          time: 19,
          request: {
            method: 'GET',
            url: 'https://api.acmecorp.invalid/v1/admin/keys',
            httpVersion: 'HTTP/1.1',
            headers: [
              { name: 'Authorization', value: `Bearer ${SYNTHETIC_JWT}` },
              { name: 'X-API-Key', value: SYNTHETIC_SECRETS.awsAccessKeyId },
            ],
            queryString: [],
            cookies: [],
            headersSize: 220,
            bodySize: 0,
          },
          response: {
            status: 401,
            statusText: 'Unauthorized',
            httpVersion: 'HTTP/1.1',
            headers: [{ name: 'Content-Type', value: 'application/json' }],
            cookies: [],
            content: {
              size: 98,
              mimeType: 'application/json',
              text: JSON.stringify({
                error: 'token_rejected',
                awsKey: SYNTHETIC_SECRETS.awsAccessKeyId,
                jwt: SYNTHETIC_JWT,
              }),
            },
            redirectURL: '',
            headersSize: 80,
            bodySize: 98,
          },
          cache: {},
          timings: { send: 1, wait: 15, receive: 3 },
        },
        {
          startedDateTime: '2026-11-27T11:00:04.000Z',
          time: 27,
          request: {
            method: 'POST',
            url: 'https://api.acmecorp.invalid/v1/payments/refund',
            httpVersion: 'HTTP/1.1',
            headers: [
              { name: 'X-API-Key', value: SYNTHETIC_SECRETS.stripeLive },
              { name: 'Content-Type', value: 'application/json' },
            ],
            queryString: [],
            cookies: [],
            postData: {
              mimeType: 'application/json',
              text: JSON.stringify({
                card: PII_FIXTURES.creditCards.valid.visa16,
                actor: PII_FIXTURES.emails.valid.primary,
                reason: 'duplicate_charge',
              }),
            },
            headersSize: 170,
            bodySize: 108,
          },
          response: {
            status: 403,
            statusText: 'Forbidden',
            httpVersion: 'HTTP/1.1',
            headers: [{ name: 'Content-Type', value: 'application/json' }],
            cookies: [],
            content: {
              size: 29,
              mimeType: 'application/json',
              text: JSON.stringify({ error: 'forbidden_scope' }),
            },
            redirectURL: '',
            headersSize: 75,
            bodySize: 29,
          },
          cache: {},
          timings: { send: 2, wait: 22, receive: 3 },
        },
        {
          startedDateTime: '2026-11-27T11:00:05.000Z',
          time: 315,
          request: {
            method: 'POST',
            url: 'https://api.acmecorp.invalid/v1/sync/database',
            httpVersion: 'HTTP/1.1',
            headers: [
              { name: 'Content-Type', value: 'application/json' },
              { name: 'Cookie', value: `auth=${SYNTHETIC_SECRETS.openaiProj}` },
            ],
            queryString: [],
            cookies: [],
            postData: {
              mimeType: 'application/json',
              text: JSON.stringify({
                dsn: SYNTHETIC_SECRETS.postgresUri,
                owner: PII_FIXTURES.emails.valid.ops,
              }),
            },
            headersSize: 165,
            bodySize: 118,
          },
          response: {
            status: 500,
            statusText: 'Internal Server Error',
            httpVersion: 'HTTP/1.1',
            headers: [{ name: 'Content-Type', value: 'application/json' }],
            cookies: [],
            content: {
              size: 132,
              mimeType: 'application/json',
              text: JSON.stringify({
                error: 'db_connection_failed',
                dsn: SYNTHETIC_SECRETS.postgresUri,
                contact: PII_FIXTURES.emails.valid.ops,
              }),
            },
            redirectURL: '',
            headersSize: 85,
            bodySize: 132,
          },
          cache: {},
          timings: { send: 3, wait: 300, receive: 12 },
        },
      ],
    },
  };
  return JSON.stringify(har, null, 2);
}

const INCIDENT_ORG_POLICY_YAML = [
  'version: 1',
  'failClosed: true',
  'customRules:',
  '  - id: acme_account_id',
  '    name: ACME Account ID',
  '    pattern: "ACME-ACCT-\\\\d{6}"',
  '    severity: critical',
  '    category: pii',
  'allowlist:',
  '  - "*@status.example.com"',
  'severityOverrides:',
  '  email: high',
].join('\n');

const GDPR_CUSTOMER_CSV = [
  'customer_id,full_name,address_notes,email,card_number,iban,ssn',
  `C-1001,"Chen, Alice","100 Market St, ""Suite 400""\nSan Francisco, CA",${PII_FIXTURES.emails.valid.primary},${PII_FIXTURES.creditCards.valid.visa16},${PII_FIXTURES.ibans.valid.de},${PII_FIXTURES.ssns.valid[0]}`,
  `C-1002,"Chen, Alice Alt","200 Pine St, ""Floor 2""",${PII_FIXTURES.emails.valid.primary},${PII_FIXTURES.creditCards.valid.mastercard5},${PII_FIXTURES.ibans.valid.gb},${PII_FIXTURES.ssns.valid[1]}`,
  `C-1003,"Kim, Mina","300 Oak Ave, ""Unit B""",${PII_FIXTURES.emails.valid.ops},${PII_FIXTURES.creditCards.invalid.visa16Flip},${PII_FIXTURES.ibans.invalid.deBadCheck},${PII_FIXTURES.ssns.invalid.area666}`,
].join('\n');

test.describe('Tier 4 Real-World Scenarios — Incident Response & Compliance (T4-01..T4-04)', () => {
  test('[T4-01] Production Outage HAR Triage & Vendor Support Handoff (6-entry HAR 1.2 -> 4xx/5xx filter -> 0 residual -> Pro Compliance HTML Certificate)', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const outageHarJson = buildSixEntryOutageHar();
    const jwtSigPart = SYNTHETIC_JWT.split('.')[2] ?? '';
    expect(jwtSigPart.length).toBeGreaterThan(10);

    const forbiddenSecrets = [
      SYNTHETIC_JWT,
      jwtSigPart,
      SYNTHETIC_SECRETS.googleApiKey,
      ENTROPY_FIXTURES.highEntropySecrets.authToken,
      ENTROPY_FIXTURES.highEntropySecrets.apiSecret,
      SYNTHETIC_SECRETS.githubPat,
      SYNTHETIC_SECRETS.stripeLive,
      SYNTHETIC_SECRETS.awsAccessKeyId,
      SYNTHETIC_SECRETS.openaiProj,
      SYNTHETIC_SECRETS.postgresUri,
      PII_FIXTURES.creditCards.valid.visa16,
      PII_FIXTURES.ibans.valid.de,
      PII_FIXTURES.emails.valid.primary,
      PII_FIXTURES.emails.valid.ops,
    ] as const;

    const allPaths = [
      '/v1/health',
      '/v1/profile',
      '/v1/charges',
      '/v1/admin/keys',
      '/v1/payments/refund',
      '/v1/sync/database',
    ] as const;
    const errorPaths = ['/v1/admin/keys', '/v1/payments/refund', '/v1/sync/database'] as const;
    const okPaths = ['/v1/health', '/v1/profile', '/v1/charges'] as const;

    await gotoRoute(page, '/redactrail/har-sanitizer/');
    await page.getByTestId(TEST_IDS.rtInput).fill(outageHarJson);

    const harTable = page.getByTestId(TEST_IDS.rtHarTable);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const filterErrors = page.getByTestId(TEST_IDS.rtHarFilterErrors);

    await expect
      .poll(
        async () => {
          const text = await readFieldText(harTable);
          return allPaths.every((p) => text.includes(p));
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const fullTableText = await readFieldText(harTable);
    expect(fullTableText).toContain('GET');
    expect(fullTableText).toContain('POST');
    for (const status of ['200', '201', '401', '403', '500']) {
      expect(fullTableText).toContain(status);
    }
    for (const timing of ['14', '42', '88', '19', '27', '315']) {
      expect(fullTableText).toContain(timing);
    }

    // Filter to 4xx/5xx error requests for incident triage
    await filterErrors.click();
    await expect
      .poll(
        async () => {
          const text = await readFieldText(harTable);
          return (
            errorPaths.every((p) => text.includes(p)) &&
            okPaths.every((p) => !text.includes(p))
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    // Untoggle 4xx/5xx filter -> all 6 entries restored
    await filterErrors.click();
    await expect
      .poll(
        async () => {
          const text = await readFieldText(harTable);
          return allPaths.every((p) => text.includes(p));
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    let sanitizedHar = '';
    await expect
      .poll(
        async () => {
          sanitizedHar = await readFieldText(rtOutput);
          return (
            sanitizedHar.includes('/v1/sync/database') &&
            sanitizedHar.includes('ch_992104') &&
            forbiddenSecrets.every((s) => !sanitizedHar.includes(s))
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const parsed = JSON.parse(sanitizedHar) as {
      log?: {
        version?: string;
        entries?: Array<{
          startedDateTime?: string;
          time?: number;
          request?: { method?: string; url?: string };
          response?: {
            status?: number;
            headers?: Array<{ name: string; value: string }>;
            content?: { text?: string };
          };
        }>;
      };
    };
    expect(parsed.log?.version).toBe('1.2');
    const entries = parsed.log?.entries ?? [];
    expect(entries).toHaveLength(6);
    expect(entries.map((e) => e.request?.method)).toEqual([
      'GET',
      'GET',
      'POST',
      'GET',
      'POST',
      'POST',
    ]);
    expect(entries.map((e) => e.response?.status)).toEqual([200, 200, 201, 401, 403, 500]);
    expect(entries.map((e) => e.time)).toEqual([14, 42, 88, 19, 27, 315]);
    expect(entries[0]?.startedDateTime).toBe('2026-11-27T11:00:00.000Z');
    expect(entries[1]?.request?.url).toContain('page=1');
    expect(
      entries[1]?.response?.headers?.some(
        (h) =>
          h.name.toLowerCase() === 'content-type' && h.value.includes('application/json'),
      ),
    ).toBe(true);
    expect(entries[2]?.response?.content?.text).toContain('ch_992104');
    expect(entries[4]?.response?.content?.text).toContain('forbidden_scope');

    await expectZeroResidualBadge(page);

    // Pro gate verified before unlocking Compliance HTML Certificate
    await assertProActionGated(page, page.getByTestId(TEST_IDS.rtExportReceiptBtn));
    await closeLicenseModalIfVisible(page);

    await activateDemoLicense(page);

    const receiptDl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtExportReceiptBtn).click(),
      { timeoutMs: 20_000 },
    );
    expect(receiptDl.text).toMatch(/<html/i);
    expect(receiptDl.text).not.toMatch(/<script[^>]+src=["']https?:\/\//i);
    expect(receiptDl.text).not.toMatch(/<link[^>]+href=["']https?:\/\//i);

    const expectedInHash = sha256Hex(outageHarJson);
    const expectedOutHash = sha256Hex(sanitizedHar);
    const lowerReceipt = receiptDl.text.toLowerCase();
    expect(lowerReceipt).toContain(expectedInHash);
    expect(lowerReceipt).toContain(expectedOutHash);
    expect(receiptDl.text).toMatch(/NIST/i);
    expect(receiptDl.text).toMatch(/SOC\s*2/i);
    expect(receiptDl.text).toMatch(/GDPR/i);
    expect(receiptDl.text).toMatch(/ISO(?:\s*\/\s*IEC)?[\s-]*27001/i);
    for (const secret of forbiddenSecrets) {
      expect(receiptDl.text).not.toContain(secret);
    }

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T4-01');
  });

  test('[T4-02] Multi-Service Incident Bundle (ZIP) Sanitization with Custom Org Policy (4-file ZIP + .redactrail.yml -> sanitized-bundle.zip + SARIF 2.1.0 + JUnit XML)', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const prodEnv = [
      '# Billing incident config',
      'APP_ENV=production',
      'ACCOUNT_ID=ACME-ACCT-739201',
      'STATUS_PAGE=alerts@status.example.com',
      `AWS_ACCESS_KEY_ID=${SYNTHETIC_SECRETS.awsAccessKeyId}`,
      `STRIPE_SECRET_KEY=${SYNTHETIC_SECRETS.stripeLive}`,
      '',
    ].join('\n');

    const appLog = [
      `2026-11-27T11:10:00Z ERROR acct=ACME-ACCT-845192 notify=oncall@status.example.com user=${PII_FIXTURES.emails.valid.primary} ip=${PII_FIXTURES.network.ipv4Valid[0]} dsn=${SYNTHETIC_SECRETS.postgresUri}`,
      '2026-11-27T11:10:01Z INFO status=200 ok',
      '',
    ].join('\n');

    const customersCsv = [
      'id,full_name,title,account_id,email,payment_ref',
      `1,"Chen, Alice","VP ""Payments""",ACME-ACCT-112233,ops@status.example.com,${PII_FIXTURES.creditCards.valid.visa16}`,
      `2,"Patel, Raj","Lead ""SRE""",ACME-ACCT-445566,${PII_FIXTURES.emails.valid.ops},${PII_FIXTURES.ibans.valid.de}`,
      '',
    ].join('\n');

    const traceJson = JSON.stringify(
      {
        service: 'checkout-api',
        accountId: 'ACME-ACCT-554433',
        statusContact: 'bot@status.example.com',
        owner: PII_FIXTURES.emails.valid.primary,
        githubToken: SYNTHETIC_SECRETS.githubPat,
        ok: true,
      },
      null,
      2,
    );

    const forbiddenSecrets = [
      SYNTHETIC_SECRETS.awsAccessKeyId,
      SYNTHETIC_SECRETS.stripeLive,
      SYNTHETIC_SECRETS.githubPat,
      SYNTHETIC_SECRETS.postgresUri,
      PII_FIXTURES.emails.valid.primary,
      PII_FIXTURES.emails.valid.ops,
      PII_FIXTURES.creditCards.valid.visa16,
      PII_FIXTURES.ibans.valid.de,
      'ACME-ACCT-739201',
      'ACME-ACCT-845192',
      'ACME-ACCT-112233',
      'ACME-ACCT-445566',
      'ACME-ACCT-554433',
    ] as const;

    const incidentZip = buildZip(
      {
        'services/billing/prod.env': prodEnv,
        'logs/app.log': appLog,
        'exports/customers.csv': customersCsv,
        'traces/trace.json': traceJson,
      },
      { compress: true },
    );

    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.rtPolicyInput).fill(INCIDENT_ORG_POLICY_YAML);
    await page.getByTestId(TEST_IDS.rtPolicyApplyBtn).click();

    await page.getByTestId(TEST_IDS.rtFileInput).setInputFiles({
      name: 'incident-bundle.zip',
      mimeType: 'application/zip',
      buffer: incidentZip,
    });

    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);
    await expect
      .poll(
        async () => {
          const text = await readFieldText(findingsList);
          return (
            text.includes('prod.env') &&
            text.includes('app.log') &&
            text.includes('customers.csv') &&
            text.includes('trace.json') &&
            /acme_account_id|acme\s*account/i.test(text)
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const findingsText = await readFieldText(findingsList);
    for (const secret of forbiddenSecrets) {
      expect(findingsText).not.toContain(secret);
    }

    // Download sanitized ZIP bundle and verify every entry structurally & cleanly
    const zipDl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtExportZipBtn).click(),
      { timeoutMs: 20_000 },
    );
    expect(zipDl.filename).toMatch(/\.zip$/i);
    const entries = parseZip(zipDl.buffer);
    expect(entries.size).toBeGreaterThanOrEqual(4);

    const cleanEnv = findEntryBySuffix(entries, 'prod.env').toString('utf8');
    expect(cleanEnv).toContain('# Billing incident config');
    expect(cleanEnv).toContain('APP_ENV=production');
    expect(cleanEnv).toContain('AWS_ACCESS_KEY_ID=');
    expect(cleanEnv).toContain('alerts@status.example.com');

    const cleanLog = findEntryBySuffix(entries, 'app.log').toString('utf8');
    expect(cleanLog).toContain('oncall@status.example.com');
    expect(cleanLog).toContain('INFO status=200 ok');

    const cleanCsvText = findEntryBySuffix(entries, 'customers.csv').toString('utf8');
    const csvRows = parseRfc4180Csv(cleanCsvText);
    expect(csvRows).toHaveLength(3);
    expect(csvRows.every((r) => r.length === 6)).toBe(true);
    expect(csvRows[1]?.[1]).toBe('Chen, Alice');
    expect(csvRows[1]?.[2]).toBe('VP "Payments"');
    expect(csvRows[1]?.[4]).toBe('ops@status.example.com');

    const cleanJsonText = findEntryBySuffix(entries, 'trace.json').toString('utf8');
    const parsedJson = JSON.parse(cleanJsonText) as {
      service: string;
      statusContact: string;
      ok: boolean;
    };
    expect(parsedJson.service).toBe('checkout-api');
    expect(parsedJson.statusContact).toBe('bot@status.example.com');
    expect(parsedJson.ok).toBe(true);

    for (const content of entries.values()) {
      const text = content.toString('utf8');
      expect(text).not.toMatch(/ACME-ACCT-\d{6}/);
      for (const secret of forbiddenSecrets) {
        expect(text).not.toContain(secret);
      }
    }

    // Export SARIF 2.1.0 & JUnit XML
    const sarifDl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtExportSarifBtn).click(),
      { timeoutMs: 20_000 },
    );
    const sarif = assertValidSarif(sarifDl.text, {
      expectedTool: 'redactrail',
      minResults: 6,
      forbiddenSecrets,
    });
    const sarifUris = new Set(
      (sarif.runs[0]?.results ?? [])
        .map((r) => r.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? '')
        .filter((u) => u.length > 0),
    );
    expect(sarifUris.size).toBeGreaterThanOrEqual(3);

    const junitDl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtExportJunitBtn).click(),
      { timeoutMs: 20_000 },
    );
    const junit = assertValidJunitXml(junitDl.text, {
      expectedTool: 'redactrail',
      minFailures: 6,
      forbiddenSecrets,
    });
    expect(junit.testcaseCount).toBeGreaterThanOrEqual(junit.failureCount);

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T4-02');
  });

  test('[T4-03] CI/CD Pre-Commit & PR Secret Leak Gate (CLI --batch --policy --format sarif -> exit 1 -> re-scan --out -> exit 0)', async ({
    page,
    zeroEgress,
  }) => {
    const demoKey = await resolveDemoLicenseKey({ page });
    const pemLines = SYNTHETIC_SECRETS.pemPrivateKey.split('\n');
    const pemBodyLine1 = pemLines[1] ?? '';
    expect(pemBodyLine1.length).toBeGreaterThan(20);

    const forbiddenSecrets = [
      pemBodyLine1,
      SYNTHETIC_SECRETS.awsAccessKeyId,
      SYNTHETIC_SECRETS.awsSecretKey,
      SYNTHETIC_SECRETS.githubPat,
      SYNTHETIC_SECRETS.stripeLive,
      PII_FIXTURES.creditCards.valid.visa16,
      'ACME-ACCT-902104',
    ] as const;

    await withTempDir(async (ws) => {
      const policyPath = await ws.writeFile('.redactrail.yml', INCIDENT_ORG_POLICY_YAML);
      await ws.writeFile(
        'pr-staged/infra/deploy.env',
        [
          'APP_ENV=staging',
          'ACCOUNT=ACME-ACCT-902104',
          'STATUS_EMAIL=ci@status.example.com',
          `AWS_ACCESS_KEY_ID=${SYNTHETIC_SECRETS.awsAccessKeyId}`,
          `AWS_SECRET_ACCESS_KEY=${SYNTHETIC_SECRETS.awsSecretKey}`,
          '',
        ].join('\n'),
      );
      await ws.writeFile('pr-staged/keys/signing.pem', `${SYNTHETIC_SECRETS.pemPrivateKey}\n`);
      await ws.writeFile(
        'pr-staged/src/webhook.json',
        JSON.stringify(
          {
            service: 'webhook-relay',
            githubToken: SYNTHETIC_SECRETS.githubPat,
            stripeKey: SYNTHETIC_SECRETS.stripeLive,
            owner: PII_FIXTURES.emails.valid.primary,
            card: PII_FIXTURES.creditCards.valid.visa16,
          },
          null,
          2,
        ),
      );
      await ws.writeFile('pr-staged/README.md', RT_MULTI_FORMAT.cleanBenign);

      const prDir = ws.resolve('pr-staged');
      const sarifPath = ws.resolve('pr-gate.sarif');
      const sanitizedOutPath = ws.resolve('sanitized-pr.zip');

      // 1. Negative Pro gate check: unlicensed --batch MUST exit 2
      const unlicensedRes = await runRedactrail([
        'scan',
        prDir,
        '--batch',
        '--policy',
        policyPath,
        '--fail-on',
        'high',
      ]);
      expect(unlicensedRes.timedOut).toBe(false);
      expect(unlicensedRes.exitCode).toBe(2);
      expect(unlicensedRes.stderr.trim().length).toBeGreaterThan(0);

      // 2. Gate Run 1: dirty staged PR fails CI with exit 1 and emits valid SARIF
      const gateRun1 = await runRedactrail([
        'scan',
        prDir,
        '--batch',
        '--policy',
        policyPath,
        '--format',
        'sarif',
        '--report-out',
        sarifPath,
        '--out',
        sanitizedOutPath,
        '--fail-on',
        'high',
        '--license-key',
        demoKey,
      ]);
      expect(gateRun1.timedOut).toBe(false);
      expect(gateRun1.exitCode, `Gate Run 1 stderr: ${gateRun1.stderr}`).toBe(1);

      const sarifText = await ws.readFile('pr-gate.sarif');
      assertValidSarif(sarifText, {
        expectedTool: 'redactrail',
        minResults: 5,
        forbiddenSecrets,
      });
      expect(sarifText).not.toContain('ci@status.example.com');

      // 3. Inspect sanitized --out bundle (supports ZIP file OR directory transparently)
      const outStat = statSync(sanitizedOutPath);
      const cleanFiles: Map<string, Buffer> = outStat.isDirectory()
        ? collectFilesRecursively(sanitizedOutPath)
        : parseZip(readFileSync(sanitizedOutPath));
      expect(cleanFiles.size).toBeGreaterThanOrEqual(4);

      const cleanWebhook = JSON.parse(
        findEntryBySuffix(cleanFiles, 'webhook.json').toString('utf8'),
      ) as { service: string };
      expect(cleanWebhook.service).toBe('webhook-relay');

      const cleanDeployEnv = findEntryBySuffix(cleanFiles, 'deploy.env').toString('utf8');
      expect(cleanDeployEnv).toContain('APP_ENV=staging');
      expect(cleanDeployEnv).toContain('ci@status.example.com');

      for (const content of cleanFiles.values()) {
        const text = content.toString('utf8');
        for (const secret of forbiddenSecrets) {
          expect(text).not.toContain(secret);
        }
      }

      // 4. Gate Run 2: re-scanning sanitized --out passes cleanly with exit 0 & 0 findings
      const gateRun2 = await runRedactrail([
        'scan',
        sanitizedOutPath,
        '--batch',
        '--policy',
        policyPath,
        '--format',
        'json',
        '--fail-on',
        'low',
        '--license-key',
        demoKey,
      ]);
      expect(gateRun2.timedOut).toBe(false);
      expect(gateRun2.exitCode, `Gate Run 2 stderr: ${gateRun2.stderr}`).toBe(0);
      expect(parseCliFindingsJson(gateRun2.stdout)).toHaveLength(0);
    }, 't4-03-');

    zeroEgress.assertNoViolations('T4-03');
  });

  test('[T4-04] GDPR / SOC 2 Customer Export Pseudonymization & Cryptographic Digest Audit (RFC-4180 CSV --mode pseudonym Web <-> CLI parity + SHA-256 Receipt)', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const validPii = [
      PII_FIXTURES.emails.valid.primary,
      PII_FIXTURES.emails.valid.ops,
      PII_FIXTURES.creditCards.valid.visa16,
      PII_FIXTURES.creditCards.valid.mastercard5,
      PII_FIXTURES.ibans.valid.de,
      PII_FIXTURES.ibans.valid.gb,
      PII_FIXTURES.ssns.valid[0],
      PII_FIXTURES.ssns.valid[1],
    ] as const;

    const expectedInputHash = sha256Hex(GDPR_CUSTOMER_CSV);

    // Part A: Web Studio pseudonymization + Compliance HTML Receipt
    await gotoRoute(page, '/redactrail/');
    const demo = await activateDemoLicense(page);
    const demoKey = demo.key ?? (await resolveDemoLicenseKey({ page }));

    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('pseudonym');
    await page.getByTestId(TEST_IDS.rtInput).fill(GDPR_CUSTOMER_CSV);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    let webCsv = '';
    await expect
      .poll(
        async () => {
          webCsv = await readFieldText(rtOutput);
          return (
            webCsv.includes('Chen, Alice') &&
            /sha256:[0-9a-f]{8,}/i.test(webCsv) &&
            validPii.every((p) => !webCsv.includes(p))
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const webRows = parseRfc4180Csv(webCsv);
    expect(webRows).toHaveLength(4);
    expect(webRows.every((r) => r.length === 7)).toBe(true);

    const webRow1Email = webRows[1]?.[3] ?? '';
    const webRow2Email = webRows[2]?.[3] ?? '';
    const webRow3Email = webRows[3]?.[3] ?? '';
    expect(webRow1Email).toMatch(/sha256:[0-9a-f]{8,}/i);
    expect(webRow2Email).toMatch(/sha256:[0-9a-f]{8,}/i);
    expect(webRow3Email).toMatch(/sha256:[0-9a-f]{8,}/i);
    expect(webRow1Email).toBe(webRow2Email);
    expect(webRow1Email).not.toBe(webRow3Email);

    // Quoted RFC-4180 fields (comma, escaped quotes, embedded newline) preserved verbatim
    expect(webRows[1]?.[1]).toBe('Chen, Alice');
    expect(webRows[1]?.[2]).toBe('100 Market St, "Suite 400"\nSan Francisco, CA');

    // Checksum-invalid false-positive guards preserved verbatim
    expect(webRows[3]?.[4]).toBe(PII_FIXTURES.creditCards.invalid.visa16Flip);
    expect(webRows[3]?.[5]).toBe(PII_FIXTURES.ibans.invalid.deBadCheck);
    expect(webRows[3]?.[6]).toBe(PII_FIXTURES.ssns.invalid.area666);

    await expectZeroResidualBadge(page);

    const webReceipt = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtExportReceiptBtn).click(),
      { timeoutMs: 20_000 },
    );
    const expectedWebOutHash = sha256Hex(webCsv);
    const lowerWebReceipt = webReceipt.text.toLowerCase();
    expect(lowerWebReceipt).toContain(expectedInputHash);
    expect(lowerWebReceipt).toContain(expectedWebOutHash);
    expect(webReceipt.text).toMatch(/GDPR/i);
    expect(webReceipt.text).toMatch(/SOC\s*2/i);
    for (const pii of validPii) {
      expect(webReceipt.text).not.toContain(pii);
    }

    // Part B: CLI pseudonymization parity & Compliance HTML Receipt parity
    await withTempDir(async (ws) => {
      const csvPath = await ws.writeFile('customers.csv', GDPR_CUSTOMER_CSV);
      const cleanCsvPath = ws.resolve('clean.csv');
      const cliReceiptPath = ws.resolve('cli-receipt.html');

      const cliRes = await runRedactrail([
        'scan',
        csvPath,
        '--mode',
        'pseudonym',
        '--out',
        cleanCsvPath,
        '--format',
        'html',
        '--report-out',
        cliReceiptPath,
        '--fail-on',
        'none',
        '--license-key',
        demoKey,
      ]);
      expect(cliRes.timedOut).toBe(false);
      expect(cliRes.exitCode, `CLI pseudonym stderr: ${cliRes.stderr}`).toBe(0);

      const cliCsv = await ws.readFile('clean.csv');
      const cliRows = parseRfc4180Csv(cliCsv);
      expect(cliRows).toHaveLength(4);
      expect(cliRows.every((r) => r.length === 7)).toBe(true);

      // Exact Web <-> CLI pseudonym cell parity
      expect(cliRows[1]?.[3]).toBe(webRows[1]?.[3]);
      expect(cliRows[1]?.[4]).toBe(webRows[1]?.[4]);
      expect(cliRows[1]?.[5]).toBe(webRows[1]?.[5]);
      expect(cliRows[1]?.[6]).toBe(webRows[1]?.[6]);
      expect(cliRows[2]?.[3]).toBe(webRows[2]?.[3]);
      expect(cliRows[3]?.[3]).toBe(webRows[3]?.[3]);

      // Checksum-invalid cells untouched in CLI output
      expect(cliRows[3]?.[4]).toBe(PII_FIXTURES.creditCards.invalid.visa16Flip);
      expect(cliRows[3]?.[5]).toBe(PII_FIXTURES.ibans.invalid.deBadCheck);
      expect(cliRows[3]?.[6]).toBe(PII_FIXTURES.ssns.invalid.area666);

      const cliReceipt = await ws.readFile('cli-receipt.html');
      const expectedCliOutHash = sha256Hex(cliCsv);
      const lowerCliReceipt = cliReceipt.toLowerCase();
      expect(lowerCliReceipt).toContain(expectedInputHash);
      expect(lowerCliReceipt).toContain(expectedCliOutHash);
      expect(cliReceipt).toMatch(/GDPR/i);
      expect(cliReceipt).toMatch(/SOC\s*2/i);
      for (const pii of validPii) {
        expect(cliReceipt).not.toContain(pii);
      }
    }, 't4-04-');

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T4-04');
  });
});

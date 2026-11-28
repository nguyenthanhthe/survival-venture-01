import type { Locator, Page } from '@playwright/test';
import {
  TEST_IDS,
  activateDemoLicense,
  createZeroEgressGuard,
  expect,
  getBasePath,
  gotoRoute,
  normalizeBasePath,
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
import type { AuditFindingContract } from '../../helpers/cli';
import { sha256Hex } from '../../helpers/crypto-fixtures';
import { buildZip, parseZip } from '../../helpers/zip-fixtures';
import {
  ENTROPY_FIXTURES,
  HAR_VALID_MULTI_ENTRY,
  PII_FIXTURES,
  RT_MULTI_FORMAT,
  RT_POLICIES,
  SYNTHETIC_JWT,
  SYNTHETIC_SECRETS,
  ibanMod97IsValid,
  luhnIsValid,
  parseRfc4180Csv,
  shannonEntropy,
  ssnIsValid,
} from '../../helpers/data-fixtures';

const TOKEN_PATTERN = /\[[A-Z0-9_]+_\d{2,}\]/;
const TOKEN_EXACT_PATTERN = /^\[[A-Z0-9_]+_\d{2,}\]$/;
const POSITIVE_RESIDUAL_REGEX =
  /(?:residual(?:\s+(?:risk|findings?|leaks?|count))?\s*[:=-]\s*[1-9]\d*|[1-9]\d*\s+(?:enabled\s+)?residual)/i;
const VAULT_DECRYPT_ERROR_REGEX =
  /\b(?:wrong|incorrect|tamper(?:ed)?|corrupt(?:ed)?|invalid|failed|failure|error|operationerror|unable|cannot|can't|could not|couldn't|denied|reject(?:ed)?|mismatch|auth(?:entication)?\s*fail(?:ed|ure)?|decryption failed|integrity)\b/i;

type RedactionMode = 'mask' | 'tokenize' | 'partial' | 'pseudonym';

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

function getFindingToggles(page: Page): Locator {
  return page
    .getByTestId(TEST_IDS.rtFindingsList)
    .locator('input[type="checkbox"], [role="switch"]');
}

async function isToggleOn(toggle: Locator): Promise<boolean> {
  return toggle.evaluate((el) => {
    if (el instanceof HTMLInputElement && el.type === 'checkbox') {
      return el.checked;
    }
    return el.getAttribute('aria-checked') === 'true';
  });
}

function extractLineValue(output: string, prefix: string): string {
  const line = output
    .split(/\r?\n/)
    .find((entry) => entry.startsWith(prefix));
  expect(line, `Expected line starting with "${prefix}" in:\n${output}`).toBeDefined();
  if (!line) {
    throw new Error(`Missing line starting with "${prefix}"`);
  }
  return line.slice(prefix.length).trim();
}

function findZipEntryBySuffix(entries: Map<string, Buffer>, suffix: string): Buffer {
  const lowerSuffix = suffix.toLowerCase();
  for (const [entryPath, content] of entries.entries()) {
    if (entryPath.toLowerCase().endsWith(lowerSuffix)) {
      return content;
    }
  }
  throw new Error(
    `ZIP archive did not contain an entry ending with "${suffix}". Available entries: ${Array.from(entries.keys()).join(', ')}`,
  );
}

async function copyPresetUrl(page: Page): Promise<string> {
  const sentinel = '__E2E_CLIPBOARD_SENTINEL__';
  await page.evaluate(async (marker) => {
    await navigator.clipboard.writeText(marker);
  }, sentinel);
  await page.getByTestId(TEST_IDS.rtCopyPresetBtn).click();

  let copied = sentinel;
  await expect
    .poll(
      async () => {
        copied = await page.evaluate(() => navigator.clipboard.readText());
        return copied.length > 0 && copied !== sentinel;
      },
      { timeout: 10_000 },
    )
    .toBe(true);
  return copied;
}

function matchesRedactionMode(output: string, mode: RedactionMode): boolean {
  switch (mode) {
    case 'mask':
      return /\[REDACTED:[A-Z0-9_ -]+\]/.test(output);
    case 'tokenize':
      return TOKEN_PATTERN.test(output);
    case 'partial':
      return /\*{2,}/.test(output);
    case 'pseudonym':
      return /sha256:[0-9a-f]{8,}/i.test(output);
  }
}

function assertRtFindingsContract(
  findings: readonly AuditFindingContract[],
  forbiddenSecrets: readonly string[],
): void {
  for (const f of findings) {
    expect(f.tool).toBe('redactrail');
    expect(f.id.trim().length).toBeGreaterThan(0);
    expect(f.line).toBeGreaterThanOrEqual(1);
    expect(f.column).toBeGreaterThanOrEqual(1);
    expect(Array.isArray(f.standards)).toBe(true);
    expect(typeof f.remediation).toBe('string');

    const surfaces = [f.maskedExcerpt ?? '', f.title, f.message, f.remediation];
    for (const secret of forbiddenSecrets) {
      for (const surface of surfaces) {
        expect(surface).not.toContain(secret);
      }
    }
  }
}

function collectJsonLeaves(
  value: unknown,
  numbers: number[],
  strings: string[],
): void {
  if (typeof value === 'number') {
    numbers.push(value);
    return;
  }
  if (typeof value === 'string') {
    strings.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      collectJsonLeaves(item, numbers, strings);
    }
    return;
  }
  if (value !== null && typeof value === 'object') {
    for (const entry of Object.values(value as Record<string, unknown>)) {
      collectJsonLeaves(entry, numbers, strings);
    }
  }
}

async function snapshotAlertTexts(page: Page): Promise<string[]> {
  const raw = await page.locator('[role="alert"], [aria-live]').allInnerTexts();
  return raw
    .map((t) => t.replace(/\s+/g, ' ').trim())
    .filter((t) => t.length > 0);
}

function hasNewMatchingAlert(
  beforeTexts: readonly string[],
  currTexts: readonly string[],
  pattern: RegExp,
): boolean {
  const prevCounts = new Map<string, number>();
  for (const t of beforeTexts) {
    prevCounts.set(t, (prevCounts.get(t) ?? 0) + 1);
  }
  const currCounts = new Map<string, number>();
  for (const t of currTexts) {
    currCounts.set(t, (currCounts.get(t) ?? 0) + 1);
  }
  for (const [text, count] of currCounts.entries()) {
    if (count > (prevCounts.get(text) ?? 0) && pattern.test(text)) {
      return true;
    }
  }
  return false;
}

interface ParsedHarEntry {
  time?: number;
  request?: {
    method?: string;
    url?: string;
    headers?: Array<{ name: string; value: string }>;
    postData?: { text?: string };
  };
  response?: {
    status?: number;
    content?: { text?: string };
  };
}

interface ParsedHarDoc {
  log?: {
    version?: string;
    entries?: ParsedHarEntry[];
  };
}

test.describe('Tier 3 Pairwise — RedacTrail Feature Interactions (T3-01..T3-12)', () => {
  test('[T3-01] RT-01 x RT-06: JSON, RFC-4180 CSV, and .env preserve structural validity across all 4 redaction modes', async ({
    page,
    zeroEgress,
  }) => {
    const jsonSecrets = [
      PII_FIXTURES.emails.valid.primary,
      SYNTHETIC_SECRETS.awsAccessKeyId,
      SYNTHETIC_SECRETS.stripeLive,
      PII_FIXTURES.creditCards.valid.visa16,
      PII_FIXTURES.ibans.valid.de,
    ] as const;

    const csvSecrets = [
      PII_FIXTURES.emails.valid.primary,
      PII_FIXTURES.emails.valid.ops,
      PII_FIXTURES.creditCards.valid.visa16,
      PII_FIXTURES.creditCards.valid.mastercard5,
      PII_FIXTURES.ibans.valid.de,
      PII_FIXTURES.ssns.valid[0],
    ] as const;

    const envSecrets = [
      SYNTHETIC_SECRETS.awsAccessKeyId,
      SYNTHETIC_SECRETS.awsSecretKey,
      SYNTHETIC_SECRETS.postgresUri,
      SYNTHETIC_SECRETS.stripeLive,
    ] as const;

    const formats = [
      {
        kind: 'json' as const,
        input: RT_MULTI_FORMAT.json,
        marker: 'checkout-api',
        secrets: jsonSecrets,
      },
      {
        kind: 'csv' as const,
        input: RT_MULTI_FORMAT.csv,
        marker: 'Chen, Alice',
        secrets: csvSecrets,
      },
      {
        kind: 'env' as const,
        input: RT_MULTI_FORMAT.env,
        marker: 'APP_ENV=production',
        secrets: envSecrets,
      },
    ];
    const modes: readonly RedactionMode[] = ['mask', 'tokenize', 'partial', 'pseudonym'];

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const formatSelect = page.getByTestId(TEST_IDS.rtFormatSelect);
    const modeSelect = page.getByTestId(TEST_IDS.rtModeSelect);

    await expect(rtInput).toBeVisible();
    await formatSelect.selectOption('auto');

    let webJsonPseudonymAws = '';

    for (const fmt of formats) {
      await rtInput.fill(fmt.input);

      for (const mode of modes) {
        await modeSelect.selectOption(mode);
        let out = '';
        await expect
          .poll(
            async () => {
              out = await readFieldText(rtOutput);
              return (
                out.length > 0 &&
                out.includes(fmt.marker) &&
                fmt.secrets.every((s) => !out.includes(s)) &&
                matchesRedactionMode(out, mode)
              );
            },
            { timeout: 15_000 },
          )
          .toBe(true);

        expect(await readFieldText(rtInput)).toBe(fmt.input);

        if (fmt.kind === 'json') {
          const parsed = JSON.parse(out) as {
            service: string;
            region: string;
            owner: string;
            credentials: { awsAccessKeyId: string; stripeKey: string };
            billing: { card: string; iban: string };
          };
          expect(parsed.service).toBe('checkout-api');
          expect(parsed.region).toBe('us-west-2');
          expect(typeof parsed.owner).toBe('string');
          expect(parsed.owner.length).toBeGreaterThan(0);
          expect(parsed.owner).not.toBe(PII_FIXTURES.emails.valid.primary);
          expect(typeof parsed.credentials.awsAccessKeyId).toBe('string');
          expect(parsed.credentials.awsAccessKeyId).not.toBe(SYNTHETIC_SECRETS.awsAccessKeyId);
          expect(typeof parsed.credentials.stripeKey).toBe('string');
          expect(parsed.credentials.stripeKey).not.toBe(SYNTHETIC_SECRETS.stripeLive);
          expect(typeof parsed.billing.card).toBe('string');
          expect(parsed.billing.card).not.toBe(PII_FIXTURES.creditCards.valid.visa16);
          expect(typeof parsed.billing.iban).toBe('string');
          expect(parsed.billing.iban).not.toBe(PII_FIXTURES.ibans.valid.de);
          if (mode === 'pseudonym') {
            webJsonPseudonymAws = parsed.credentials.awsAccessKeyId;
          }
        } else if (fmt.kind === 'csv') {
          const rows = parseRfc4180Csv(out);
          expect(rows).toHaveLength(4);
          expect(rows.every((r) => r.length === 6)).toBe(true);
          expect(rows[0]).toEqual([
            'id',
            'full_name',
            'title',
            'email',
            'card_number',
            'iban_or_ssn',
          ]);
          expect(rows[1]?.[1]).toBe('Chen, Alice');
          expect(rows[1]?.[2]).toBe('VP "Payments" Ops');
          expect(rows[3]?.[4]).toBe(PII_FIXTURES.creditCards.invalid.visa16Flip);
          expect(rows[3]?.[5]).toBe(PII_FIXTURES.ibans.invalid.deBadCheck);
        } else {
          expect(out).toContain('# Production billing service configuration');
          expect(out).toContain('# Cloud & database secrets');
          expect(out).toContain('APP_ENV=production');
          expect(out).toContain('PORT=8080');
          expect(out).toContain('LOG_LEVEL=info');
          expect(out).toContain('AWS_ACCESS_KEY_ID=');
          expect(out).toContain('AWS_SECRET_ACCESS_KEY=');
          expect(out).toContain('DATABASE_URL=');
          expect(out).toContain('STRIPE_SECRET_KEY=');
        }

        await expectZeroResidualBadge(page);
      }
    }

    expect(webJsonPseudonymAws).toMatch(/^sha256:[0-9a-f]{8,}$/i);

    await withTempDir(async (ws) => {
      const inJsonPath = await ws.writeFile('checkout.json', RT_MULTI_FORMAT.json);
      const outJsonPath = ws.resolve('checkout.pseudonym.json');

      const cliRes = await runRedactrail([
        'scan',
        inJsonPath,
        '--mode',
        'pseudonym',
        '--out',
        outJsonPath,
        '--fail-on',
        'none',
      ]);
      expect(cliRes.timedOut).toBe(false);
      expect(cliRes.exitCode, `CLI stderr: ${cliRes.stderr}`).toBe(0);

      const cliOut = await ws.readFile('checkout.pseudonym.json');
      for (const s of jsonSecrets) {
        expect(cliOut).not.toContain(s);
      }
      const parsedCli = JSON.parse(cliOut) as {
        service: string;
        credentials: { awsAccessKeyId: string };
      };
      expect(parsedCli.service).toBe('checkout-api');
      expect(parsedCli.credentials.awsAccessKeyId).toBe(webJsonPseudonymAws);
    }, 't3-01-');

    zeroEgress.assertNoViolations('T3-01');
  });

  test('[T3-02] RT-02 x RT-06: HAR 1.2 inspector preserves consistent tokenize/partial redaction across entries alongside 4xx/5xx filtering', async ({
    page,
    zeroEgress,
  }) => {
    const jwtSig = SYNTHETIC_JWT.split('.')[2] ?? '';
    expect(jwtSig.length).toBeGreaterThan(10);

    const forbiddenSecrets = [
      SYNTHETIC_JWT,
      jwtSig,
      ENTROPY_FIXTURES.highEntropySecrets.authToken,
      ENTROPY_FIXTURES.highEntropySecrets.apiSecret,
      SYNTHETIC_SECRETS.googleApiKey,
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

    await gotoRoute(page, '/redactrail/har-sanitizer/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const harTable = page.getByTestId(TEST_IDS.rtHarTable);
    const filterErrors = page.getByTestId(TEST_IDS.rtHarFilterErrors);
    const modeSelect = page.getByTestId(TEST_IDS.rtModeSelect);

    await modeSelect.selectOption('tokenize');
    await rtInput.fill(HAR_VALID_MULTI_ENTRY);

    await expect
      .poll(
        async () => {
          const text = await readFieldText(harTable);
          return (
            text.includes('/v1/profile') &&
            text.includes('/v1/charges') &&
            text.includes('/v1/admin/keys') &&
            text.includes('/v1/sync/database')
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    let tokOut = '';
    await expect
      .poll(
        async () => {
          tokOut = await readFieldText(rtOutput);
          return (
            tokOut.includes('/v1/sync/database') &&
            TOKEN_PATTERN.test(tokOut) &&
            forbiddenSecrets.every((s) => !tokOut.includes(s))
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const parsedTok = JSON.parse(tokOut) as ParsedHarDoc;
    expect(parsedTok.log?.version).toBe('1.2');
    const tokEntries = parsedTok.log?.entries ?? [];
    expect(tokEntries).toHaveLength(4);
    expect(tokEntries.map((e) => e.response?.status)).toEqual([200, 201, 401, 500]);
    expect(tokEntries.map((e) => e.time)).toEqual([42, 88, 19, 315]);

    const e0Body = tokEntries[0]?.response?.content?.text ?? '';
    const e1Body = tokEntries[1]?.response?.content?.text ?? '';
    const e2Body = tokEntries[2]?.response?.content?.text ?? '';
    const e3Body = tokEntries[3]?.response?.content?.text ?? '';
    expect(e0Body).toContain('active');
    expect(e1Body).toContain('ch_992104');
    expect(e2Body).toContain('token_rejected');
    expect(e3Body).toContain('db_connection_failed');

    // Cross-entry deterministic token parity: JWT across Entry 0 & Entry 2 Authorization
    const e0Auth =
      tokEntries[0]?.request?.headers?.find((h) => h.name.toLowerCase() === 'authorization')
        ?.value ?? '';
    const e2Auth =
      tokEntries[2]?.request?.headers?.find((h) => h.name.toLowerCase() === 'authorization')
        ?.value ?? '';
    const e0JwtTok = TOKEN_PATTERN.exec(e0Auth)?.[0];
    const e2JwtTok = TOKEN_PATTERN.exec(e2Auth)?.[0];
    expect(e0JwtTok).toBeDefined();
    expect(e2JwtTok).toBeDefined();
    expect(e0JwtTok).toBe(e2JwtTok);

    // Same AWS key in Entry 2 X-API-Key header and Entry 2 response body
    const e2ApiKey =
      tokEntries[2]?.request?.headers?.find((h) => h.name.toLowerCase() === 'x-api-key')
        ?.value ?? '';
    const e2BodyParsed = JSON.parse(e2Body) as { awsKey?: string };
    const e2HeaderAwsTok = TOKEN_PATTERN.exec(e2ApiKey)?.[0];
    const e2BodyAwsTok = TOKEN_PATTERN.exec(e2BodyParsed.awsKey ?? '')?.[0];
    expect(e2HeaderAwsTok).toBeDefined();
    expect(e2BodyAwsTok).toBeDefined();
    expect(e2HeaderAwsTok).toBe(e2BodyAwsTok);

    // Same Postgres URI in Entry 3 request postData and Entry 3 response body
    const e3ReqParsed = JSON.parse(tokEntries[3]?.request?.postData?.text ?? '{}') as {
      dsn?: string;
    };
    const e3RespParsed = JSON.parse(e3Body) as { dsn?: string };
    const e3ReqDsnTok = TOKEN_PATTERN.exec(e3ReqParsed.dsn ?? '')?.[0];
    const e3RespDsnTok = TOKEN_PATTERN.exec(e3RespParsed.dsn ?? '')?.[0];
    expect(e3ReqDsnTok).toBeDefined();
    expect(e3RespDsnTok).toBeDefined();
    expect(e3ReqDsnTok).toBe(e3RespDsnTok);

    // Toggle 4xx/5xx filter ON
    await filterErrors.click();
    await expect
      .poll(
        async () => {
          const text = await readFieldText(harTable);
          return (
            text.includes('/v1/admin/keys') &&
            text.includes('/v1/sync/database') &&
            !text.includes('/v1/profile') &&
            !text.includes('/v1/charges')
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    // Switch mode to 'partial' while 4xx/5xx filter is active
    await modeSelect.selectOption('partial');
    await expect
      .poll(
        async () => {
          const out = await readFieldText(rtOutput);
          return (
            out.includes('/v1/sync/database') &&
            /\*{2,}/.test(out) &&
            forbiddenSecrets.every((s) => !out.includes(s))
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const filteredTableText = await readFieldText(harTable);
    expect(filteredTableText).toContain('401');
    expect(filteredTableText).toContain('500');
    expect(filteredTableText).not.toContain('/v1/profile');
    expect(filteredTableText).not.toContain('/v1/charges');

    // Toggle 4xx/5xx filter OFF -> all 4 paths restored + full valid HAR 1.2 output
    await filterErrors.click();
    await expect
      .poll(
        async () => {
          const text = await readFieldText(harTable);
          return (
            text.includes('/v1/profile') &&
            text.includes('/v1/charges') &&
            text.includes('/v1/admin/keys') &&
            text.includes('/v1/sync/database')
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    const partialOut = await readFieldText(rtOutput);
    for (const s of forbiddenSecrets) {
      expect(partialOut).not.toContain(s);
    }
    const parsedPartial = JSON.parse(partialOut) as ParsedHarDoc;
    expect(parsedPartial.log?.version).toBe('1.2');
    expect(parsedPartial.log?.entries).toHaveLength(4);
    const e2PartialApiKey =
      parsedPartial.log?.entries?.[2]?.request?.headers?.find(
        (h) => h.name.toLowerCase() === 'x-api-key',
      )?.value ?? '';
    expect(e2PartialApiKey).toContain('**');
    expect(e2PartialApiKey).not.toContain(SYNTHETIC_SECRETS.awsAccessKeyId.slice(6, 14));

    await expectZeroResidualBadge(page);
    zeroEgress.assertNoViolations('T3-02');
  });

  test('[T3-03] RT-03 x RT-04: Checksum-validated PII and provider secret/JWT detectors co-exist without cross-detector false positives or dropped spans', async ({
    page,
    zeroEgress,
  }) => {
    const jwtSig = SYNTHETIC_JWT.split('.')[2] ?? '';
    expect(luhnIsValid(PII_FIXTURES.creditCards.valid.visa16)).toBe(true);
    expect(luhnIsValid(PII_FIXTURES.creditCards.invalid.visa16Flip)).toBe(false);
    expect(ibanMod97IsValid(PII_FIXTURES.ibans.valid.de)).toBe(true);
    expect(ibanMod97IsValid(PII_FIXTURES.ibans.invalid.deBadCheck)).toBe(false);
    expect(ssnIsValid(PII_FIXTURES.ssns.valid[0])).toBe(true);
    expect(ssnIsValid(PII_FIXTURES.ssns.invalid.area666)).toBe(false);

    const combinedDoc = [
      `valid_cc=${PII_FIXTURES.creditCards.valid.visa16}`, // L1
      `valid_iban=${PII_FIXTURES.ibans.valid.de}`, // L2
      `valid_ssn=${PII_FIXTURES.ssns.valid[0]}`, // L3
      `valid_email=${PII_FIXTURES.emails.valid.primary}`, // L4
      `bad_cc_ref=${PII_FIXTURES.creditCards.invalid.visa16Flip}`, // L5
      `bad_iban_ref=${PII_FIXTURES.ibans.invalid.deBadCheck}`, // L6
      `bad_ssn_ref=${PII_FIXTURES.ssns.invalid.area666}`, // L7
      `AWS_ACCESS_KEY_ID=${SYNTHETIC_SECRETS.awsAccessKeyId}`, // L8
      `STRIPE_KEY=${SYNTHETIC_SECRETS.stripeLive}`, // L9
      `GITHUB_PAT=${SYNTHETIC_SECRETS.githubPat}`, // L10
      `AUTH_JWT=${SYNTHETIC_JWT}`, // L11
      'PUBLIC_REF=release-2026-q4', // L12
    ].join('\n');

    const realSensitiveValues = [
      PII_FIXTURES.creditCards.valid.visa16,
      PII_FIXTURES.ibans.valid.de,
      PII_FIXTURES.ssns.valid[0],
      PII_FIXTURES.emails.valid.primary,
      SYNTHETIC_SECRETS.awsAccessKeyId,
      SYNTHETIC_SECRETS.stripeLive,
      SYNTHETIC_SECRETS.githubPat,
      jwtSig,
    ] as const;

    const checksumInvalidValues = [
      PII_FIXTURES.creditCards.invalid.visa16Flip,
      PII_FIXTURES.ibans.invalid.deBadCheck,
      PII_FIXTURES.ssns.invalid.area666,
    ] as const;

    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('mask');
    await page.getByTestId(TEST_IDS.rtInput).fill(combinedDoc);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    let uiOut = '';
    await expect
      .poll(
        async () => {
          uiOut = await readFieldText(rtOutput);
          return (
            uiOut.includes('PUBLIC_REF=release-2026-q4') &&
            realSensitiveValues.every((s) => !uiOut.includes(s))
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    for (const invalidVal of checksumInvalidValues) {
      expect(uiOut).toContain(invalidVal);
    }

    const findingsText = await readFieldText(page.getByTestId(TEST_IDS.rtFindingsList));
    expect(findingsText.trim().length).toBeGreaterThan(0);
    for (const s of realSensitiveValues) {
      expect(findingsText).not.toContain(s);
    }
    await expectZeroResidualBadge(page);

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('combined.env', combinedDoc);
      const outPath = ws.resolve('combined.clean.env');

      const res = await runRedactrail([
        'scan',
        inPath,
        '--format',
        'json',
        '--out',
        outPath,
        '--fail-on',
        'none',
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode, `CLI stderr: ${res.stderr}`).toBe(0);

      for (const s of realSensitiveValues) {
        expect(res.stdout).not.toContain(s);
      }

      const findings = parseCliFindingsJson(res.stdout);
      expect(findings.length).toBeGreaterThanOrEqual(8);
      assertRtFindingsContract(findings, realSensitiveValues);

      const hitLines = new Set(findings.map((f) => f.line));
      for (const expectedLine of [1, 2, 3, 4, 8, 9, 10, 11]) {
        expect(hitLines.has(expectedLine), `Expected finding on line ${expectedLine}`).toBe(true);
      }
      for (const cleanLine of [5, 6, 7, 12]) {
        expect(hitLines.has(cleanLine), `Unexpected false-positive finding on line ${cleanLine}`).toBe(
          false,
        );
      }

      const cleanOut = await ws.readFile('combined.clean.env');
      for (const s of realSensitiveValues) {
        expect(cleanOut).not.toContain(s);
      }
      for (const invalidVal of checksumInvalidValues) {
        expect(cleanOut).toContain(invalidVal);
      }
      expect(cleanOut).toContain('PUBLIC_REF=release-2026-q4');

      // Re-scan sanitized file -> 0 residual findings
      const pass2 = await runRedactrail([
        'scan',
        outPath,
        '--format',
        'json',
        '--fail-on',
        'low',
      ]);
      expect(pass2.timedOut).toBe(false);
      expect(pass2.exitCode).toBe(0);
      expect(parseCliFindingsJson(pass2.stdout)).toHaveLength(0);
    }, 't3-03-');

    zeroEgress.assertNoViolations('T3-03');
  });

  test('[T3-04] RT-04 x RT-05: Provider fingerprinter and Shannon entropy heuristics collaborate while suppressing placeholders and benign hashes', async ({
    page,
    zeroEgress,
  }) => {
    const authToken = ENTROPY_FIXTURES.highEntropySecrets.authToken;
    const apiSecret = ENTROPY_FIXTURES.highEntropySecrets.apiSecret;
    const highEntropyExample = ENTROPY_FIXTURES.benignPlaceholders.highEntropyExample;
    const yourApiKey = ENTROPY_FIXTURES.benignPlaceholders.yourApiKey;
    const gitCommitSha = ENTROPY_FIXTURES.benignPlaceholders.gitCommitSha;
    const uuidV4 = ENTROPY_FIXTURES.benignPlaceholders.uuidV4;

    expect(shannonEntropy(authToken)).toBeGreaterThanOrEqual(4.2);
    expect(shannonEntropy(apiSecret)).toBeGreaterThanOrEqual(4.2);
    expect(shannonEntropy(highEntropyExample)).toBeGreaterThanOrEqual(4.2);
    expect(highEntropyExample.length).toBeGreaterThanOrEqual(20);

    const doc = [
      `AWS_ACCESS_KEY_ID=${SYNTHETIC_SECRETS.awsAccessKeyId}`, // L1 provider
      `STRIPE_SECRET_KEY=${SYNTHETIC_SECRETS.stripeLive}`, // L2 provider
      `SLACK_BOT_TOKEN=${SYNTHETIC_SECRETS.slackBot}`, // L3 provider
      `DB_TOKEN=${authToken}`, // L4 entropy
      `CUSTOM_API_SECRET=${apiSecret}`, // L5 entropy
      `API_KEY=${highEntropyExample}`, // L6 placeholder suppressed
      `AUTH_TOKEN=${yourApiKey}`, // L7 placeholder suppressed
      `git_commit=${gitCommitSha}`, // L8 benign hash suppressed
      `trace_uuid=${uuidV4}`, // L9 benign UUID suppressed
      'END_MARKER_T304=ok', // L10 sentinel
    ].join('\n');

    const fiveRealSecrets = [
      SYNTHETIC_SECRETS.awsAccessKeyId,
      SYNTHETIC_SECRETS.stripeLive,
      SYNTHETIC_SECRETS.slackBot,
      authToken,
      apiSecret,
    ] as const;

    const fourBenignValues = [
      highEntropyExample,
      yourApiKey,
      gitCommitSha,
      uuidV4,
    ] as const;

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('secrets-and-entropy.env', doc);
      const outPath = ws.resolve('secrets-and-entropy.clean.env');

      const res = await runRedactrail([
        'scan',
        inPath,
        '--format',
        'json',
        '--out',
        outPath,
        '--fail-on',
        'high',
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(1);

      const findings = parseCliFindingsJson(res.stdout);
      assertRtFindingsContract(findings, fiveRealSecrets);

      const hitLines = new Set(findings.map((f) => f.line));
      for (const expectedLine of [1, 2, 3, 4, 5]) {
        expect(hitLines.has(expectedLine), `Expected finding on line ${expectedLine}`).toBe(true);
      }
      for (const cleanLine of [6, 7, 8, 9, 10]) {
        expect(hitLines.has(cleanLine), `Unexpected finding on suppressed line ${cleanLine}`).toBe(
          false,
        );
      }

      const providerRuleIds = new Set(
        findings.filter((f) => f.line >= 1 && f.line <= 3).map((f) => f.id),
      );
      const entropyRuleIds = new Set(
        findings.filter((f) => f.line >= 4 && f.line <= 5).map((f) => f.id),
      );
      expect(providerRuleIds.size).toBeGreaterThanOrEqual(3);
      expect(entropyRuleIds.size).toBeGreaterThanOrEqual(1);
      for (const entropyId of entropyRuleIds) {
        expect(providerRuleIds.has(entropyId)).toBe(false);
      }
      const allDistinctRuleIds = new Set([...providerRuleIds, ...entropyRuleIds]);
      expect(allDistinctRuleIds.size).toBeGreaterThanOrEqual(4);

      const cleanOut = await ws.readFile('secrets-and-entropy.clean.env');
      for (const secret of fiveRealSecrets) {
        expect(cleanOut).not.toContain(secret);
      }
      for (const benign of fourBenignValues) {
        expect(cleanOut).toContain(benign);
      }
    }, 't3-04-');

    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtInput).fill(doc);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    let uiOut = '';
    await expect
      .poll(
        async () => {
          uiOut = await readFieldText(rtOutput);
          return (
            uiOut.includes('END_MARKER_T304=ok') &&
            fiveRealSecrets.every((s) => !uiOut.includes(s))
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    for (const benign of fourBenignValues) {
      expect(uiOut).toContain(benign);
    }
    await expectZeroResidualBadge(page);
    zeroEgress.assertNoViolations('T3-04');
  });

  test('[T3-05] RT-06 x RT-07: Toggling off one finding preserves it raw while keeping sibling tokenized and locally rehydratable', async ({
    page,
    zeroEgress,
  }) => {
    const email = PII_FIXTURES.emails.valid.primary;
    const apiKey = SYNTHETIC_SECRETS.openaiProj;
    const doc = `OWNER_EMAIL=${email}\nOPENAI_KEY=${apiKey}`;

    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('tokenize');
    await page.getByTestId(TEST_IDS.rtInput).fill(doc);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const toggles = getFindingToggles(page);
    let initialOut = '';

    await expect
      .poll(
        async () => {
          initialOut = await readFieldText(rtOutput);
          const count = await toggles.count();
          if (count < 2 || initialOut.includes(email) || initialOut.includes(apiKey)) {
            return false;
          }
          const emailLine = initialOut.split(/\r?\n/).find((l) => l.startsWith('OWNER_EMAIL='));
          const keyLine = initialOut.split(/\r?\n/).find((l) => l.startsWith('OPENAI_KEY='));
          if (!emailLine || !keyLine) return false;
          return (
            TOKEN_EXACT_PATTERN.test(emailLine.slice('OWNER_EMAIL='.length).trim()) &&
            TOKEN_EXACT_PATTERN.test(keyLine.slice('OPENAI_KEY='.length).trim())
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const emailTok = extractLineValue(initialOut, 'OWNER_EMAIL=');
    const keyTok = extractLineValue(initialOut, 'OPENAI_KEY=');
    expect(emailTok).toMatch(TOKEN_EXACT_PATTERN);
    expect(keyTok).toMatch(TOKEN_EXACT_PATTERN);
    expect(emailTok).not.toBe(keyTok);

    // Prefer semantic finding row mentioning email; fall back cleanly to toggles.nth(0) (ordering-agnostic)
    const emailRowToggle = page
      .getByTestId(TEST_IDS.rtFindingsList)
      .locator('li, tr, article, [role="listitem"]')
      .filter({ hasText: /email/i })
      .locator('input[type="checkbox"], [role="switch"]')
      .first();
    const targetToggle = (await emailRowToggle.count()) > 0 ? emailRowToggle : toggles.nth(0);

    await expect(targetToggle).toBeVisible();
    await targetToggle.click();
    await expect.poll(async () => isToggleOn(targetToggle), { timeout: 10_000 }).toBe(false);

    // Exact XOR: exactly one of email/apiKey returns raw while sibling stays tokenized
    let xorOut = '';
    await expect
      .poll(
        async () => {
          xorOut = await readFieldText(rtOutput);
          return xorOut.includes(email) !== xorOut.includes(apiKey);
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    const emailRestoredRaw = xorOut.includes(email);
    const disabledRaw = emailRestoredRaw ? email : apiKey;
    const activeRaw = emailRestoredRaw ? apiKey : email;
    const activeTok = emailRestoredRaw ? keyTok : emailTok;

    expect(xorOut).toContain(disabledRaw);
    expect(xorOut).not.toContain(activeRaw);
    expect(xorOut).toContain(activeTok);

    // Rehydrate sibling token alongside raw toggled-off value
    await page
      .getByTestId(TEST_IDS.rtRehydrateInput)
      .fill(`Confirm user ${disabledRaw} rotated credential ${activeTok} safely.`);
    await page.getByTestId(TEST_IDS.rtRehydrateBtn).click();

    const rehydrateOutput = page.getByTestId(TEST_IDS.rtRehydrateOutput);
    await expect
      .poll(
        async () => {
          const text = await readFieldText(rehydrateOutput);
          return (
            text.includes(disabledRaw) &&
            text.includes(activeRaw) &&
            !text.includes(activeTok)
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    // Toggle back ON -> both scrubbed and 0 residual risk restored
    await targetToggle.click();
    await expect.poll(async () => isToggleOn(targetToggle), { timeout: 10_000 }).toBe(true);
    await expect
      .poll(
        async () => {
          const out = await readFieldText(rtOutput);
          return (
            out.includes('OWNER_EMAIL=') &&
            out.includes('OPENAI_KEY=') &&
            !out.includes(email) &&
            !out.includes(apiKey)
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    await expectZeroResidualBadge(page);
    zeroEgress.assertNoViolations('T3-05');
  });

  test('[T3-06] RT-06 x RT-08: Mode switching and finding toggles keep rt-diff-view and rt-residual-badge strictly synchronized', async ({
    page,
    zeroEgress,
  }) => {
    const awsKey = SYNTHETIC_SECRETS.awsAccessKeyId;
    const email = PII_FIXTURES.emails.valid.primary;
    const sample = [
      'SAFE_HEADER=release-2026',
      `AWS_ACCESS_KEY_ID=${awsKey}`,
      `OWNER_EMAIL=${email}`,
      'SAFE_FOOTER=complete',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const rtDiff = page.getByTestId(TEST_IDS.rtDiffView);
    const modeSelect = page.getByTestId(TEST_IDS.rtModeSelect);

    await modeSelect.selectOption('mask');
    await rtInput.fill(sample);

    const toggles = getFindingToggles(page);
    await expect
      .poll(
        async () => {
          const out = await readFieldText(rtOutput);
          const diff = await readFieldText(rtDiff);
          const count = await toggles.count();
          return (
            !out.includes(awsKey) &&
            !out.includes(email) &&
            diff.includes('[REDACTED:') &&
            diff.includes('SAFE_HEADER=release-2026') &&
            diff.includes('SAFE_FOOTER=complete') &&
            count >= 2
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);
    await expectZeroResidualBadge(page);

    // Toggle OFF all visible findings -> diff drops all [REDACTED: placeholders
    const totalToggles = await toggles.count();
    for (let i = 0; i < totalToggles; i += 1) {
      const toggle = toggles.nth(i);
      if (await isToggleOn(toggle)) {
        await toggle.click();
      }
    }

    await expect
      .poll(
        async () => {
          const out = await readFieldText(rtOutput);
          const diff = await readFieldText(rtDiff);
          return out.includes(awsKey) && out.includes(email) && !diff.includes('[REDACTED:');
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    // Toggle all findings back ON -> diff restores [REDACTED: and residual returns to 0
    for (let i = 0; i < totalToggles; i += 1) {
      const toggle = toggles.nth(i);
      if (!(await isToggleOn(toggle))) {
        await toggle.click();
      }
    }

    await expect
      .poll(
        async () => {
          const out = await readFieldText(rtOutput);
          const diff = await readFieldText(rtDiff);
          return !out.includes(awsKey) && !out.includes(email) && diff.includes('[REDACTED:');
        },
        { timeout: 10_000 },
      )
      .toBe(true);
    await expectZeroResidualBadge(page);

    // Cycle remaining modes verifying synchronized rt-output + rt-diff-view + 0 residual
    const modeChecks: ReadonlyArray<{ mode: RedactionMode; pattern: RegExp }> = [
      { mode: 'partial', pattern: /\*{2,}/ },
      { mode: 'tokenize', pattern: TOKEN_PATTERN },
      { mode: 'pseudonym', pattern: /sha256:[0-9a-f]{8,}/i },
    ];

    for (const check of modeChecks) {
      await modeSelect.selectOption(check.mode);
      await expect
        .poll(
          async () => {
            const out = await readFieldText(rtOutput);
            const diff = await readFieldText(rtDiff);
            return (
              !out.includes(awsKey) &&
              !out.includes(email) &&
              check.pattern.test(out) &&
              check.pattern.test(diff)
            );
          },
          { timeout: 15_000 },
        )
        .toBe(true);
      await expectZeroResidualBadge(page);
    }

    expect(await readFieldText(rtInput)).toBe(sample);
    zeroEgress.assertNoViolations('T3-06');
  });

  test('[T3-07] RT-07 x RT-12: Tokenized AI prompt exports to AES-256-GCM .vault.json and rehydrates accurately in a fresh isolated browser context', async ({
    page,
    browser,
    zeroEgress,
  }) => {
    const vaultSecrets = [
      PII_FIXTURES.emails.valid.primary,
      PII_FIXTURES.network.ipv4Valid[0],
      PII_FIXTURES.network.ipv4Valid[1],
      SYNTHETIC_SECRETS.openaiProj,
    ] as const;
    const passphrase = 'Pairwise-Vault-2026!#αβ';

    await gotoRoute(page, '/redactrail/ai-prompt-redactor/');
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('tokenize');
    await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.aiPrompt);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    let tokenized = '';
    await expect
      .poll(
        async () => {
          tokenized = await readFieldText(rtOutput);
          const matches = tokenized.match(/\[[A-Z0-9_]+_\d{2,}\]/g) ?? [];
          return (
            tokenized.includes('tried reaching replica') &&
            matches.length >= 3 &&
            vaultSecrets.every((s) => !tokenized.includes(s))
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    await page.getByTestId(TEST_IDS.rtVaultPassphrase).fill(passphrase);
    const dl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtVaultExportBtn).click(),
      { timeoutMs: 20_000 },
    );

    const parsedVault: unknown = JSON.parse(dl.text);
    expect(parsedVault).not.toBeNull();
    expect(typeof parsedVault).toBe('object');
    const leafNumbers: number[] = [];
    const leafStrings: string[] = [];
    collectJsonLeaves(parsedVault, leafNumbers, leafStrings);
    expect(leafNumbers.includes(600_000) || leafStrings.includes('600000')).toBe(true);
    expect(dl.text).toMatch(/PBKDF2/i);
    expect(dl.text).toMatch(/AES/i);
    expect(dl.text).toMatch(/GCM/i);
    expect(dl.text).not.toContain(passphrase);
    for (const s of vaultSecrets) {
      expect(dl.text).not.toContain(s);
    }

    const origin = new URL(page.url()).origin;
    const freshContext = await browser.newContext({
      baseURL: origin,
      acceptDownloads: true,
    });
    const freshGuard = await createZeroEgressGuard(freshContext);
    const freshPageErrors: Error[] = [];

    try {
      const freshPage = await freshContext.newPage();
      freshPage.on('pageerror', (err) => freshPageErrors.push(err));

      await gotoRoute(freshPage, '/redactrail/ai-prompt-redactor/');
      await activateDemoLicense(freshPage);

      // Negative check: wrong passphrase MUST reject restore and leak zero secrets
      const beforeWrongAlerts = await snapshotAlertTexts(freshPage);
      await freshPage
        .getByTestId(TEST_IDS.rtVaultPassphrase)
        .fill('Wrong-Vault-Pass-000!');
      await freshPage.getByTestId(TEST_IDS.rtVaultImportInput).setInputFiles({
        name: 'wrong-pass.vault.json',
        mimeType: 'application/json',
        buffer: dl.buffer,
      });

      await expect
        .poll(
          async () =>
            hasNewMatchingAlert(
              beforeWrongAlerts,
              await snapshotAlertTexts(freshPage),
              VAULT_DECRYPT_ERROR_REGEX,
            ),
          { timeout: 15_000 },
        )
        .toBe(true);

      await freshPage
        .getByTestId(TEST_IDS.rtRehydrateInput)
        .fill(`Check:\n${tokenized}`);
      const rehydrateBtn = freshPage.getByTestId(TEST_IDS.rtRehydrateBtn);
      if (await rehydrateBtn.isEnabled()) {
        await rehydrateBtn.click();
      }
      const wrongOut = await readFieldText(
        freshPage.getByTestId(TEST_IDS.rtRehydrateOutput),
      );
      for (const s of vaultSecrets) {
        expect(wrongOut).not.toContain(s);
      }

      // Positive restore: correct passphrase BEFORE uploading .vault.json
      await freshPage.getByTestId(TEST_IDS.rtVaultPassphrase).fill(passphrase);
      await freshPage.getByTestId(TEST_IDS.rtVaultImportInput).setInputFiles({
        name: 'restore.vault.json',
        mimeType: 'application/json',
        buffer: dl.buffer,
      });

      const llmReply = `LLM fix:\n${tokenized}\nUnknown hallucination: [EMAIL_99]`;
      await freshPage.getByTestId(TEST_IDS.rtRehydrateInput).fill(llmReply);
      await expect
        .poll(
          async () => {
            if (await rehydrateBtn.isEnabled()) {
              await rehydrateBtn.click();
            }
            const out = await readFieldText(
              freshPage.getByTestId(TEST_IDS.rtRehydrateOutput),
            );
            return vaultSecrets.every((s) => out.includes(s));
          },
          { timeout: 15_000 },
        )
        .toBe(true);

      const restored = await readFieldText(
        freshPage.getByTestId(TEST_IDS.rtRehydrateOutput),
      );
      expect(restored).toContain('[EMAIL_99]');
      expect(
        restored.split(PII_FIXTURES.emails.valid.primary).length - 1,
      ).toBeGreaterThanOrEqual(2);

      expect(freshPageErrors).toHaveLength(0);
      freshGuard.assertNoViolations('T3-07 fresh context');
    } finally {
      await freshGuard.dispose();
      await freshContext.close();
    }

    zeroEgress.assertNoViolations('T3-07 primary context');
  });

  test('[T3-08] RT-09 x RT-02: Synthetic HAR sample round-trips via safe preset URL preserving HAR table, error filter, and tokenized output without URL secret leakage', async ({
    page,
    context,
    zeroEgress,
  }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await gotoRoute(page, '/redactrail/');

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const harTable = page.getByTestId(TEST_IDS.rtHarTable);
    const modeSelect = page.getByTestId(TEST_IDS.rtModeSelect);

    await page.getByTestId(TEST_IDS.rtSampleHar).click();

    let sampleInput = '';
    await expect
      .poll(
        async () => {
          sampleInput = await readFieldText(rtInput);
          const out = await readFieldText(rtOutput);
          const tableText = await readFieldText(harTable);
          if (!sampleInput || sampleInput === out) return false;
          try {
            const parsed = JSON.parse(sampleInput) as ParsedHarDoc;
            return (
              parsed.log?.version === '1.2' &&
              (parsed.log.entries?.length ?? 0) >= 1 &&
              /\b(?:GET|POST|PUT|PATCH|DELETE)\b/.test(tableText) &&
              /\b[1-5]\d{2}\b/.test(tableText)
            );
          } catch {
            return false;
          }
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    await modeSelect.selectOption('tokenize');
    await expect
      .poll(
        async () => {
          const out = await readFieldText(rtOutput);
          if (!TOKEN_PATTERN.test(out)) return false;
          try {
            const parsed = JSON.parse(out) as ParsedHarDoc;
            return parsed.log?.version === '1.2';
          } catch {
            return false;
          }
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const copiedUrl = await copyPresetUrl(page);
    const parsedUrl = new URL(copiedUrl);
    const expectedBasePath = normalizeBasePath(process.env.E2E_BASE_PATH);
    expect(parsedUrl.pathname.startsWith(expectedBasePath)).toBe(true);
    expect(parsedUrl.pathname.startsWith(getBasePath())).toBe(true);
    expect(parsedUrl.hash).toContain('sample=');
    expect(parsedUrl.hash).toContain('mode=tokenize');
    expect(copiedUrl.length).toBeLessThan(512);
    expect(copiedUrl).not.toContain('"entries"');
    expect(copiedUrl).not.toContain('Bearer');

    const freshPage = await context.newPage();
    try {
      const res = await freshPage.goto(copiedUrl, { waitUntil: 'domcontentloaded' });
      expect(res?.status()).toBe(200);

      await expect(freshPage.getByTestId(TEST_IDS.rtModeSelect)).toHaveValue('tokenize');
      await expect
        .poll(async () => readFieldText(freshPage.getByTestId(TEST_IDS.rtInput)), {
          timeout: 15_000,
        })
        .toBe(sampleInput);

      const freshHarTable = freshPage.getByTestId(TEST_IDS.rtHarTable);
      await expect(freshHarTable).toBeVisible();
      await expect
        .poll(
          async () => {
            const text = await readFieldText(freshHarTable);
            return /\b(?:GET|POST|PUT|PATCH|DELETE)\b/.test(text) && /\b[1-5]\d{2}\b/.test(text);
          },
          { timeout: 10_000 },
        )
        .toBe(true);

      await expect
        .poll(
          async () => {
            const out = await readFieldText(freshPage.getByTestId(TEST_IDS.rtOutput));
            if (!TOKEN_PATTERN.test(out)) return false;
            try {
              const parsed = JSON.parse(out) as ParsedHarDoc;
              return parsed.log?.version === '1.2';
            } catch {
              return false;
            }
          },
          { timeout: 15_000 },
        )
        .toBe(true);

      const parsedSample = JSON.parse(sampleInput) as ParsedHarDoc;
      const sampleEntries = parsedSample.log?.entries ?? [];
      expect(sampleEntries.length).toBeGreaterThan(0);

      const nonErrorEntries = sampleEntries.filter(
        (entry) => typeof entry.response?.status === 'number' && entry.response.status < 400,
      );
      const errorEntries = sampleEntries.filter(
        (entry) => typeof entry.response?.status === 'number' && entry.response.status >= 400,
      );
      const errorStatuses = Array.from(
        new Set(
          errorEntries
            .map((entry) => entry.response?.status)
            .filter((status): status is number => typeof status === 'number'),
        ),
      );
      const extractPathname = (rawUrl?: string): string | null => {
        if (!rawUrl) return null;
        try {
          const parsed = new URL(rawUrl);
          return parsed.pathname.length > 1 ? parsed.pathname : null;
        } catch {
          return null;
        }
      };
      const errorPathSet = new Set(
        errorEntries
          .map((entry) => extractPathname(entry.request?.url))
          .filter((p): p is string => p !== null),
      );
      const uniqueNonErrorPaths = Array.from(
        new Set(
          nonErrorEntries
            .map((entry) => extractPathname(entry.request?.url))
            .filter((p): p is string => p !== null && !errorPathSet.has(p)),
        ),
      );

      const beforeFilterText = (await readFieldText(freshHarTable)).replace(/\s+/g, ' ').trim();
      const visibleNonErrorPaths = uniqueNonErrorPaths.filter((p) =>
        beforeFilterText.includes(p),
      );
      const hasMixedStatuses = nonErrorEntries.length > 0 && errorEntries.length > 0;

      const freshFilter = freshPage.getByTestId(TEST_IDS.rtHarFilterErrors);
      const readFilterActive = async (): Promise<boolean> =>
        freshFilter.evaluate((el) => {
          if (el instanceof HTMLInputElement && (el.type === 'checkbox' || el.type === 'radio')) {
            return el.checked;
          }
          const nested = el.querySelector<HTMLInputElement>('input[type="checkbox"]');
          if (nested) {
            return nested.checked;
          }
          return (
            el.getAttribute('aria-pressed') === 'true' ||
            el.getAttribute('aria-checked') === 'true' ||
            el.getAttribute('data-active') === 'true' ||
            el.getAttribute('data-state') === 'on'
          );
        });

      await freshFilter.click();
      await expect
        .poll(
          async () => {
            const afterText = (await readFieldText(freshHarTable)).replace(/\s+/g, ' ').trim();
            const isActive = await readFilterActive();
            if (hasMixedStatuses) {
              const pathsHidden = visibleNonErrorPaths.every((p) => !afterText.includes(p));
              const errorsRetained = errorStatuses.some((s) =>
                new RegExp(`\\b${s}\\b`).test(afterText),
              );
              return pathsHidden && errorsRetained && afterText.length < beforeFilterText.length;
            }
            return isActive || afterText !== beforeFilterText;
          },
          { timeout: 10_000 },
        )
        .toBe(true);

      await freshFilter.click();
      await expect
        .poll(
          async () => {
            const restoredText = (await readFieldText(freshHarTable)).replace(/\s+/g, ' ').trim();
            const isActive = await readFilterActive();
            const pathsRestored = visibleNonErrorPaths.every((p) => restoredText.includes(p));
            return !isActive && pathsRestored && restoredText === beforeFilterText;
          },
          { timeout: 10_000 },
        )
        .toBe(true);
      await expectZeroResidualBadge(freshPage);
    } finally {
      await freshPage.close();
    }

    // Privacy sentinel check: custom user input MUST NEVER serialize into URL or clipboard preset
    const sentinel = 'PRIVATE_HAR_SENTINEL_T308';
    await rtInput.fill(
      JSON.stringify({
        sentinel,
        email: PII_FIXTURES.emails.valid.primary,
      }),
    );
    await expect
      .poll(
        async () => {
          const out = await readFieldText(rtOutput);
          return out.includes(sentinel) && !out.includes(PII_FIXTURES.emails.valid.primary);
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    const customPresetUrl = await copyPresetUrl(page);
    expect(page.url()).not.toContain(sentinel);
    expect(decodeURIComponent(page.url())).not.toContain(sentinel);
    expect(customPresetUrl).not.toContain(sentinel);
    expect(decodeURIComponent(customPresetUrl)).not.toContain(sentinel);

    zeroEgress.assertNoViolations('T3-08');
  });

  test('[T3-09] RT-10 x RT-11: Multi-file ZIP batch applies custom .redactrail.yml regex detector and allowlist across all archive entries', async ({
    page,
    zeroEgress,
  }) => {
    const policyYaml = [
      'version: 1',
      'failClosed: true',
      'customRules:',
      '  - id: corp_ticket_id',
      '    name: Corporate Ticket ID',
      '    pattern: "CORP-[0-9]{8}"',
      '    severity: high',
      '    category: pii',
      'allowlist:',
      '  - "*@example.com"',
    ].join('\n');

    const prodEnv = [
      'CORP_REF=CORP-84729103',
      'ALLOW_EMAIL=dev@example.com',
      `PRIVATE_EMAIL=${PII_FIXTURES.emails.valid.primary}`,
      `AWS_KEY=${SYNTHETIC_SECRETS.awsAccessKeyId}`,
      'APP_ENV=prod',
      '',
    ].join('\n');

    const traceJson = JSON.stringify(
      {
        ticket: 'CORP-19283746',
        allowEmail: 'ops@example.com',
        customerEmail: PII_FIXTURES.emails.valid.ops,
        stripe: SYNTHETIC_SECRETS.stripeLive,
        status: 'ok',
      },
      null,
      2,
    );

    const recordsCsv = [
      'id,ticket,email,note',
      '1,CORP-55667788,qa@example.com,"Keep, quoted"',
      `2,CORP-99887766,${PII_FIXTURES.emails.valid.primary},"Normal"`,
      '',
    ].join('\n');

    const forbiddenSecrets = [
      'CORP-84729103',
      'CORP-19283746',
      'CORP-55667788',
      'CORP-99887766',
      PII_FIXTURES.emails.valid.primary,
      PII_FIXTURES.emails.valid.ops,
      SYNTHETIC_SECRETS.awsAccessKeyId,
      SYNTHETIC_SECRETS.stripeLive,
    ] as const;

    const batchZip = buildZip(
      {
        'env/prod.env': prodEnv,
        'api/trace.json': traceJson,
        'data/records.csv': recordsCsv,
      },
      { compress: true },
    );

    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.rtPolicyInput).fill(policyYaml);
    await page.getByTestId(TEST_IDS.rtPolicyApplyBtn).click();

    await page.getByTestId(TEST_IDS.rtFileInput).setInputFiles({
      name: 'batch.zip',
      mimeType: 'application/zip',
      buffer: batchZip,
    });

    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);
    await expect
      .poll(
        async () => {
          const text = await readFieldText(findingsList);
          return (
            text.includes('prod.env') &&
            text.includes('trace.json') &&
            text.includes('records.csv') &&
            /corp_ticket_id|corporate\s*ticket/i.test(text)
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
    expect(dl.filename).toMatch(/\.zip$/i);

    const assertSanitizedBatch = (zipBuf: Buffer): void => {
      const entries = parseZip(zipBuf);
      expect(entries.size).toBeGreaterThanOrEqual(3);

      const cleanEnv = findZipEntryBySuffix(entries, 'prod.env').toString('utf8');
      expect(cleanEnv).toContain('dev@example.com');
      expect(cleanEnv).toContain('APP_ENV=prod');

      const cleanJsonText = findZipEntryBySuffix(entries, 'trace.json').toString('utf8');
      const cleanJson = JSON.parse(cleanJsonText) as { status: string; allowEmail: string };
      expect(cleanJson.status).toBe('ok');
      expect(cleanJson.allowEmail).toBe('ops@example.com');

      const cleanCsvText = findZipEntryBySuffix(entries, 'records.csv').toString('utf8');
      const rows = parseRfc4180Csv(cleanCsvText);
      expect(rows).toHaveLength(3);
      expect(rows.every((r) => r.length === 4)).toBe(true);
      expect(rows[1]?.[2]).toBe('qa@example.com');
      expect(rows[1]?.[3]).toBe('Keep, quoted');

      for (const content of entries.values()) {
        const text = content.toString('utf8');
        for (const secret of forbiddenSecrets) {
          expect(text).not.toContain(secret);
        }
      }
    };

    assertSanitizedBatch(dl.buffer);

    const demoKey = await resolveDemoLicenseKey({ page });
    await withTempDir(async (ws) => {
      const inZipPath = await ws.writeFile('batch.zip', batchZip);
      const policyPath = await ws.writeFile('.redactrail.yml', policyYaml);
      const outZipPath = ws.resolve('sanitized-batch.zip');

      const cliRes = await runRedactrail([
        'scan',
        inZipPath,
        '--batch',
        '--policy',
        policyPath,
        '--out',
        outZipPath,
        '--format',
        'json',
        '--fail-on',
        'high',
        '--license-key',
        demoKey,
      ]);
      expect(cliRes.timedOut).toBe(false);
      expect(cliRes.exitCode, `CLI stderr: ${cliRes.stderr}`).toBe(1);

      const findings = parseCliFindingsJson(cliRes.stdout);
      assertRtFindingsContract(findings, forbiddenSecrets);
      const filesCovered = findings.map((f) => f.file).join('\n');
      expect(filesCovered).toContain('prod.env');
      expect(filesCovered).toContain('trace.json');
      expect(filesCovered).toContain('records.csv');
      expect(findings.some((f) => /corp_ticket_id|corporate ticket/i.test(`${f.id} ${f.title}`))).toBe(
        true,
      );

      assertSanitizedBatch(await ws.readBuffer('sanitized-batch.zip'));
    }, 't3-09-');

    zeroEgress.assertNoViolations('T3-09');
  });

  test('[T3-10] RT-10 x RT-13: Multi-file ZIP batch exports multi-file Compliance HTML Receipt, SARIF 2.1.0, and JUnit XML with zero raw secrets', async ({
    page,
    zeroEgress,
  }) => {
    const forbiddenSecrets = [
      SYNTHETIC_SECRETS.awsAccessKeyId,
      SYNTHETIC_SECRETS.awsSecretKey,
      SYNTHETIC_SECRETS.stripeLive,
      SYNTHETIC_SECRETS.postgresUri,
      PII_FIXTURES.emails.valid.primary,
      PII_FIXTURES.emails.valid.ops,
      PII_FIXTURES.creditCards.valid.visa16,
      PII_FIXTURES.creditCards.valid.mastercard5,
      PII_FIXTURES.ibans.valid.de,
      PII_FIXTURES.ssns.valid[0],
    ] as const;

    const multiZip = buildZip(
      {
        'services/prod.env': RT_MULTI_FORMAT.env,
        'services/config.json': RT_MULTI_FORMAT.json,
        'exports/customers.csv': RT_MULTI_FORMAT.csv,
      },
      { compress: true },
    );

    await gotoRoute(page, '/redactrail/');
    const demo = await activateDemoLicense(page);
    const demoKey = demo.key ?? (await resolveDemoLicenseKey({ page }));

    await page.getByTestId(TEST_IDS.rtFileInput).setInputFiles({
      name: 'multi-service.zip',
      mimeType: 'application/zip',
      buffer: multiZip,
    });

    await expect
      .poll(
        async () => {
          const text = await readFieldText(page.getByTestId(TEST_IDS.rtFindingsList));
          return (
            text.includes('prod.env') &&
            text.includes('config.json') &&
            text.includes('customers.csv')
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    // 1. Web Compliance HTML Receipt
    const receiptDl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtExportReceiptBtn).click(),
      { timeoutMs: 20_000 },
    );
    expect(receiptDl.text).toMatch(/<html/i);
    expect(receiptDl.text).not.toMatch(/<script[^>]+src=["']https?:\/\//i);
    expect(receiptDl.text).not.toMatch(/<link[^>]+href=["']https?:\/\//i);
    expect(receiptDl.text).toContain('prod.env');
    expect(receiptDl.text).toContain('config.json');
    expect(receiptDl.text).toContain('customers.csv');
    expect((receiptDl.text.match(/[0-9a-fA-F]{64}/g) ?? []).length).toBeGreaterThanOrEqual(2);
    expect(receiptDl.text).toMatch(/NIST/i);
    expect(receiptDl.text).toMatch(/SOC\s*2/i);
    expect(receiptDl.text).toMatch(/GDPR/i);
    expect(receiptDl.text).toMatch(/ISO(?:\s*\/\s*IEC)?[\s-]*27001/i);
    for (const secret of forbiddenSecrets) {
      expect(receiptDl.text).not.toContain(secret);
    }

    // 2. Web SARIF 2.1.0
    const sarifDl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtExportSarifBtn).click(),
      { timeoutMs: 20_000 },
    );
    const webSarif = assertValidSarif(sarifDl.text, {
      expectedTool: 'redactrail',
      minResults: 5,
      forbiddenSecrets,
    });
    const webUris = (webSarif.runs[0]?.results ?? [])
      .map((r) => r.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? '')
      .join('\n');
    expect(webUris).toContain('prod.env');
    expect(webUris).toContain('config.json');
    expect(webUris).toContain('customers.csv');

    // 3. Web JUnit XML
    const junitDl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtExportJunitBtn).click(),
      { timeoutMs: 20_000 },
    );
    const webJunit = assertValidJunitXml(junitDl.text, {
      expectedTool: 'redactrail',
      minFailures: 5,
      forbiddenSecrets,
    });
    expect(webJunit.testcaseCount).toBeGreaterThanOrEqual(webJunit.failureCount);

    // 4. CLI parity across sarif, junit, html
    await withTempDir(async (ws) => {
      const inZipPath = await ws.writeFile('multi-service.zip', multiZip);

      const formats = [
        { fmt: 'sarif', filename: 'report.sarif' },
        { fmt: 'junit', filename: 'report.xml' },
        { fmt: 'html', filename: 'report.html' },
      ] as const;

      for (const { fmt, filename } of formats) {
        const reportPath = ws.resolve(filename);
        const res = await runRedactrail([
          'scan',
          inZipPath,
          '--batch',
          '--format',
          fmt,
          '--report-out',
          reportPath,
          '--fail-on',
          'none',
          '--license-key',
          demoKey,
        ]);
        expect(res.timedOut).toBe(false);
        expect(res.exitCode, `CLI ${fmt} stderr: ${res.stderr}`).toBe(0);

        const content = await ws.readFile(filename);
        if (fmt === 'sarif') {
          const cliSarif = assertValidSarif(content, {
            expectedTool: 'redactrail',
            minResults: 5,
            forbiddenSecrets,
          });
          const cliUris = new Set(
            (cliSarif.runs[0]?.results ?? [])
              .map((r) => r.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? '')
              .filter((u) => u.length > 0),
          );
          expect(cliUris.size).toBeGreaterThanOrEqual(3);
        } else if (fmt === 'junit') {
          const cliJunit = assertValidJunitXml(content, {
            expectedTool: 'redactrail',
            minFailures: 5,
            forbiddenSecrets,
          });
          expect(cliJunit.testcaseCount).toBeGreaterThanOrEqual(cliJunit.failureCount);
        } else {
          expect(content).toMatch(/<html/i);
          expect(content).toContain('prod.env');
          expect(content).toContain('config.json');
          expect(content).toContain('customers.csv');
          expect(content).toMatch(/NIST/i);
          expect(content).toMatch(/SOC\s*2/i);
          expect(content).toMatch(/GDPR/i);
          expect(content).toMatch(/ISO(?:\s*\/\s*IEC)?[\s-]*27001/i);
          for (const secret of forbiddenSecrets) {
            expect(content).not.toContain(secret);
          }
        }
      }
    }, 't3-10-');

    zeroEgress.assertNoViolations('T3-10');
  });

  test('[T3-11] RT-11 x RT-08: Custom policy allowlist and severity override synchronize with rt-findings-list, rt-diff-view, and 0 residual-risk badge', async ({
    page,
    zeroEgress,
  }) => {
    const doc = [
      'SAFE_BANNER=policy-diff-check',
      'employee_badge=ACME-EMP-482910',
      `allowlisted_email=${PII_FIXTURES.emails.valid.allowlistCandidate}`,
      `private_email=${PII_FIXTURES.emails.valid.primary}`,
      'loopback=127.0.0.1',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    const demo = await activateDemoLicense(page);
    const demoKey = demo.key ?? (await resolveDemoLicenseKey({ page }));

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const rtFindings = page.getByTestId(TEST_IDS.rtFindingsList);
    const rtDiff = page.getByTestId(TEST_IDS.rtDiffView);

    // Baseline BEFORE applying policy: ACME-EMP-482910 raw, dev@example.com redacted
    await rtInput.fill(doc);
    await expect
      .poll(
        async () => {
          const out = await readFieldText(rtOutput);
          return (
            out.includes('ACME-EMP-482910') &&
            !out.includes(PII_FIXTURES.emails.valid.allowlistCandidate) &&
            !out.includes(PII_FIXTURES.emails.valid.primary)
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    // Apply custom .redactrail.yml policy
    await page.getByTestId(TEST_IDS.rtPolicyInput).fill(RT_POLICIES.validYaml);
    await page.getByTestId(TEST_IDS.rtPolicyApplyBtn).click();

    await expect
      .poll(
        async () => {
          const out = await readFieldText(rtOutput);
          return (
            !out.includes('ACME-EMP-482910') &&
            !out.includes(PII_FIXTURES.emails.valid.primary) &&
            out.includes(PII_FIXTURES.emails.valid.allowlistCandidate) &&
            out.includes('127.0.0.1') &&
            out.includes('SAFE_BANNER=policy-diff-check')
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const findingsText = await readFieldText(rtFindings);
    expect(findingsText).toMatch(/critical/i);
    expect(findingsText).toMatch(/acme_employee_id|ACME Employee ID/i);
    expect(findingsText).not.toContain('ACME-EMP-482910');
    expect(findingsText).not.toContain(PII_FIXTURES.emails.valid.primary);

    await expect(rtDiff).toBeVisible();
    const diffText = await readFieldText(rtDiff);
    expect(diffText).toContain('SAFE_BANNER=policy-diff-check');
    expect(diffText).toMatch(/\[REDACTED:|\[[A-Z0-9_]+_\d{2,}\]|\*{2,}|sha256:/i);

    await expectZeroResidualBadge(page);

    // CLI parity: severity override triggers --fail-on critical (exit 1); re-scan clean file exits 0
    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('policy-check.txt', doc);
      const policyPath = await ws.writeFile('.redactrail.yml', RT_POLICIES.validYaml);
      const cleanPath = ws.resolve('policy-check.clean.txt');

      const res1 = await runRedactrail([
        'scan',
        inPath,
        '--policy',
        policyPath,
        '--out',
        cleanPath,
        '--format',
        'json',
        '--fail-on',
        'critical',
        '--license-key',
        demoKey,
      ]);
      expect(res1.timedOut).toBe(false);
      expect(res1.exitCode, `CLI stderr: ${res1.stderr}`).toBe(1);

      const findings = parseCliFindingsJson(res1.stdout);
      assertRtFindingsContract(findings, ['ACME-EMP-482910', PII_FIXTURES.emails.valid.primary]);
      expect(findings.some((f) => f.severity === 'critical')).toBe(true);

      const cleanText = await ws.readFile('policy-check.clean.txt');
      expect(cleanText).toContain(PII_FIXTURES.emails.valid.allowlistCandidate);
      expect(cleanText).toContain('127.0.0.1');
      expect(cleanText).not.toContain('ACME-EMP-482910');
      expect(cleanText).not.toContain(PII_FIXTURES.emails.valid.primary);

      const res2 = await runRedactrail([
        'scan',
        cleanPath,
        '--policy',
        policyPath,
        '--format',
        'json',
        '--fail-on',
        'low',
        '--license-key',
        demoKey,
      ]);
      expect(res2.timedOut).toBe(false);
      expect(res2.exitCode).toBe(0);
      expect(parseCliFindingsJson(res2.stdout)).toHaveLength(0);
    }, 't3-11-');

    zeroEgress.assertNoViolations('T3-11');
  });

  test('[T3-12] RT-12 x RT-13: Tokenized dataset exports encrypted .vault.json, Compliance HTML Receipt, and SARIF 2.1.0 with zero raw secrets and full CLI rehydration parity', async ({
    page,
    zeroEgress,
  }) => {
    const rawSecrets = [
      SYNTHETIC_SECRETS.awsAccessKeyId,
      SYNTHETIC_SECRETS.stripeLive,
      PII_FIXTURES.emails.valid.primary,
      PII_FIXTURES.network.ipv4Valid[0],
      PII_FIXTURES.creditCards.valid.visa16,
    ] as const;

    const dataset = [
      `AWS_ACCESS_KEY_ID=${rawSecrets[0]}`,
      `STRIPE_KEY=${rawSecrets[1]}`,
      `OWNER_EMAIL=${rawSecrets[2]}`,
      `CLIENT_IP=${rawSecrets[3]}`,
      `CARD_PAN=${rawSecrets[4]}`,
    ].join('\n');
    const passphrase = 'Vault-Cert-Audit-2026!';

    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('tokenize');
    await page.getByTestId(TEST_IDS.rtInput).fill(dataset);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    let tokenizedOut = '';
    await expect
      .poll(
        async () => {
          tokenizedOut = await readFieldText(rtOutput);
          const tokens = tokenizedOut.match(/\[[A-Z0-9_]+_\d{2,}\]/g) ?? [];
          return (
            tokenizedOut.includes('OWNER_EMAIL=') &&
            tokenizedOut.includes('CARD_PAN=') &&
            tokens.length >= 4 &&
            rawSecrets.every((s) => !tokenizedOut.includes(s))
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const expectedInHash = sha256Hex(dataset);
    const expectedOutHash = sha256Hex(tokenizedOut);

    // 1. Export AES-256-GCM .vault.json
    await page.getByTestId(TEST_IDS.rtVaultPassphrase).fill(passphrase);
    const vaultDl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtVaultExportBtn).click(),
      { timeoutMs: 20_000 },
    );
    const parsedVault: unknown = JSON.parse(vaultDl.text);
    expect(parsedVault).not.toBeNull();
    expect(typeof parsedVault).toBe('object');
    const vaultNums: number[] = [];
    const vaultStrs: string[] = [];
    collectJsonLeaves(parsedVault, vaultNums, vaultStrs);
    expect(vaultNums.includes(600_000) || vaultStrs.includes('600000')).toBe(true);
    expect(vaultDl.text).toMatch(/PBKDF2/i);
    expect(vaultDl.text).toMatch(/AES/i);
    expect(vaultDl.text).toMatch(/GCM/i);
    expect(vaultDl.text).not.toContain(passphrase);
    for (const s of rawSecrets) {
      expect(vaultDl.text).not.toContain(s);
    }

    // 2. Export Compliance HTML Receipt with exact input/output SHA-256 digests
    const receiptDl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtExportReceiptBtn).click(),
      { timeoutMs: 20_000 },
    );
    expect(receiptDl.text).toMatch(/<html/i);
    expect(receiptDl.text).not.toMatch(/<script[^>]+src=["']https?:\/\//i);
    expect(receiptDl.text.toLowerCase()).toContain(expectedInHash);
    expect(receiptDl.text.toLowerCase()).toContain(expectedOutHash);
    expect(receiptDl.text).toMatch(/NIST/i);
    expect(receiptDl.text).toMatch(/SOC\s*2/i);
    expect(receiptDl.text).toMatch(/GDPR/i);
    expect(receiptDl.text).toMatch(/ISO(?:\s*\/\s*IEC)?[\s-]*27001/i);
    expect(receiptDl.text).not.toContain(passphrase);
    for (const s of rawSecrets) {
      expect(receiptDl.text).not.toContain(s);
    }

    // 3. Export SARIF 2.1.0
    const sarifDl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtExportSarifBtn).click(),
      { timeoutMs: 20_000 },
    );
    assertValidSarif(sarifDl.text, {
      expectedTool: 'redactrail',
      minResults: 4,
      forbiddenSecrets: [...rawSecrets, passphrase],
    });

    // 4. Cross-runtime CLI rehydrate parity (right passphrase succeeds, wrong exits 2)
    await withTempDir(async (ws) => {
      const vaultPath = await ws.writeFile('audit.vault.json', vaultDl.buffer);
      const tokenizedPath = await ws.writeFile('tokenized.txt', tokenizedOut);

      const okRes = await runRedactrail([
        'rehydrate',
        '--input',
        tokenizedPath,
        '--vault',
        vaultPath,
        '--passphrase',
        passphrase,
      ]);
      expect(okRes.timedOut).toBe(false);
      expect(okRes.exitCode, `CLI rehydrate stderr: ${okRes.stderr}`).toBe(0);
      for (const s of rawSecrets) {
        expect(okRes.stdout).toContain(s);
      }

      const badRes = await runRedactrail([
        'rehydrate',
        '--input',
        tokenizedPath,
        '--vault',
        vaultPath,
        '--passphrase',
        'Wrong-Cert-Pass-999!',
      ]);
      expect(badRes.timedOut).toBe(false);
      expect(badRes.exitCode).toBe(2);
      for (const s of rawSecrets) {
        expect(badRes.stdout).not.toContain(s);
      }
    }, 't3-12-');

    zeroEgress.assertNoViolations('T3-12');
  });
});

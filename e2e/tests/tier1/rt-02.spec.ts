import {
  TEST_IDS,
  expect,
  gotoRoute,
  readFieldText,
  test,
} from '../../helpers/zero-egress';
import {
  parseCliFindingsJson,
  runRedactrail,
  withTempDir,
} from '../../helpers/cli';
import {
  ENTROPY_FIXTURES,
  HAR_VALID_MULTI_ENTRY,
  PII_FIXTURES,
  SYNTHETIC_JWT,
  SYNTHETIC_SECRETS,
} from '../../helpers/data-fixtures';

interface HarEntryLike {
  startedDateTime?: string;
  time?: number;
  request?: {
    method?: string;
    url?: string;
    headers?: Array<{ name: string; value: string }>;
    queryString?: Array<{ name: string; value: string }>;
    postData?: { mimeType?: string; text?: string };
  };
  response?: {
    status?: number;
    headers?: Array<{ name: string; value: string }>;
    content?: { mimeType?: string; text?: string };
  };
}

interface HarDocumentLike {
  log?: {
    version?: string;
    entries?: HarEntryLike[];
  };
}

function extractNonMetadataIntegers(
  rowText: string,
  status: string,
  timing: string,
): number[] {
  const cleaned = rowText
    .replace(/https?:\/\/\S+/gi, ' ')
    .replace(/\/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]+/g, ' ')
    .replace(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z/gi, ' ')
    .replace(/\b\d{4}-\d{2}-\d{2}\b/g, ' ')
    .replace(/\b\d{1,2}:\d{2}:\d{2}(?:\.\d+)?\b/g, ' ')
    .replace(/\b\d+(?:\.\d+)?\s*(?:B|KB|MB|GB)\b/gi, ' ')
    .replace(new RegExp(`\\b${status}\\b`, 'g'), ' ')
    .replace(new RegExp(`\\b${timing}(?:\\.\\d+)?\\s*(?:ms)?\\b`, 'gi'), ' ');
  return (cleaned.match(/\b\d+\b/g) ?? []).map((tok) => Number(tok));
}

test.describe('RT-02 Tier 1 — HAR 1.2 Deep Inspector & Selective Sanitizer', () => {
  test('[RT-02] T1-1 Parses HAR 1.2 into rt-har-table displaying method, URL, HTTP status, timing, and secret counts', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/har-sanitizer/');

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const harTable = page.getByTestId(TEST_IDS.rtHarTable);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    await rtInput.fill(HAR_VALID_MULTI_ENTRY);

    await expect(harTable).toBeVisible();
    await expect
      .poll(async () => {
        const text = await harTable.innerText();
        return (
          text.includes('/v1/profile') &&
          text.includes('/v1/charges') &&
          text.includes('/v1/admin/keys') &&
          text.includes('/v1/sync/database')
        );
      })
      .toBe(true);

    const expectedEntries = [
      { path: '/v1/profile', method: 'GET', status: '200', timing: '42' },
      { path: '/v1/charges', method: 'POST', status: '201', timing: '88' },
      { path: '/v1/admin/keys', method: 'GET', status: '401', timing: '19' },
      { path: '/v1/sync/database', method: 'POST', status: '500', timing: '315' },
    ] as const;

    for (const entry of expectedEntries) {
      const row = harTable
        .locator('tr, [role="row"]')
        .filter({ hasText: entry.path })
        .first();
      await expect(row).toBeVisible();

      const rowText = await row.innerText();
      expect(rowText).toContain(entry.method);
      expect(rowText).toContain(entry.status);
      expect(rowText).toContain(entry.timing);

      const nonMetaNums = extractNonMetadataIntegers(
        rowText,
        entry.status,
        entry.timing,
      );
      expect(
        nonMetaNums.some((n) => n >= 1),
        `Expected positive secret count distinct from URL/status/timing in HAR row "${entry.path}", got text: ${rowText}`,
      ).toBe(true);
    }

    await expect
      .poll(async () => (await findingsList.innerText()).trim().length)
      .toBeGreaterThan(0);

    // Contrast clean (0-secret) vs dirty (4-secret) entries with identical status/timing
    const contrastHar = JSON.stringify(
      {
        log: {
          version: '1.2',
          creator: { name: 'contrast-har', version: '1.0' },
          entries: [
            {
              startedDateTime: '2026-11-27T10:05:00.000Z',
              time: 25,
              request: {
                method: 'GET',
                url: 'https://api.acmecorp.invalid/api/clean-health',
                httpVersion: 'HTTP/1.1',
                headers: [{ name: 'Accept', value: 'application/json' }],
                queryString: [],
                cookies: [],
                headersSize: 0,
                bodySize: 0,
              },
              response: {
                status: 200,
                statusText: 'OK',
                httpVersion: 'HTTP/1.1',
                headers: [{ name: 'Content-Type', value: 'application/json' }],
                cookies: [],
                content: {
                  size: 0,
                  mimeType: 'application/json',
                  text: '',
                },
                redirectURL: '',
                headersSize: 0,
                bodySize: 0,
              },
              cache: {},
              timings: { send: 1, wait: 22, receive: 2 },
            },
            {
              startedDateTime: '2026-11-27T10:05:00.000Z',
              time: 25,
              request: {
                method: 'POST',
                url: 'https://api.acmecorp.invalid/api/dirty-auth',
                httpVersion: 'HTTP/1.1',
                headers: [
                  { name: 'Authorization', value: `Bearer ${SYNTHETIC_JWT}` },
                  { name: 'X-API-Key', value: SYNTHETIC_SECRETS.stripeLive },
                  {
                    name: 'Cookie',
                    value: `sid=${SYNTHETIC_SECRETS.awsAccessKeyId}`,
                  },
                ],
                queryString: [],
                cookies: [],
                headersSize: 0,
                bodySize: 0,
              },
              response: {
                status: 200,
                statusText: 'OK',
                httpVersion: 'HTTP/1.1',
                headers: [
                  {
                    name: 'Set-Cookie',
                    value: `tok=${SYNTHETIC_SECRETS.githubPat}; HttpOnly`,
                  },
                ],
                cookies: [],
                content: {
                  size: 0,
                  mimeType: 'application/json',
                  text: '',
                },
                redirectURL: '',
                headersSize: 0,
                bodySize: 0,
              },
              cache: {},
              timings: { send: 1, wait: 22, receive: 2 },
            },
          ],
        },
      },
      null,
      2,
    );

    await rtInput.fill(contrastHar);
    await expect
      .poll(async () => {
        const text = await harTable.innerText();
        return (
          text.includes('/api/clean-health') && text.includes('/api/dirty-auth')
        );
      })
      .toBe(true);

    const cleanRow = harTable
      .locator('tr, [role="row"]')
      .filter({ hasText: '/api/clean-health' })
      .first();
    const dirtyRow = harTable
      .locator('tr, [role="row"]')
      .filter({ hasText: '/api/dirty-auth' })
      .first();

    const cleanNums = extractNonMetadataIntegers(
      await cleanRow.innerText(),
      '200',
      '25',
    );
    const dirtyNums = extractNonMetadataIntegers(
      await dirtyRow.innerText(),
      '200',
      '25',
    );
    const cleanCounts = new Map<number, number>();
    for (const n of cleanNums) {
      cleanCounts.set(n, (cleanCounts.get(n) ?? 0) + 1);
    }
    const dirtyOnlyNums: number[] = [];
    for (const n of dirtyNums) {
      const rem = cleanCounts.get(n) ?? 0;
      if (rem > 0) {
        cleanCounts.set(n, rem - 1);
      } else {
        dirtyOnlyNums.push(n);
      }
    }
    expect(dirtyOnlyNums.some((n) => n >= 3)).toBe(true);
  });

  test('[RT-02] T1-2 Filters HAR entries to 4xx/5xx via rt-har-filter-errors and restores full list on untoggle', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/har-sanitizer/');

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const harTable = page.getByTestId(TEST_IDS.rtHarTable);
    const filterErrors = page.getByTestId(TEST_IDS.rtHarFilterErrors);

    await rtInput.fill(HAR_VALID_MULTI_ENTRY);
    await expect
      .poll(async () => {
        const text = await harTable.innerText();
        return (
          text.includes('/v1/profile') &&
          text.includes('/v1/charges') &&
          text.includes('/v1/admin/keys') &&
          text.includes('/v1/sync/database')
        );
      })
      .toBe(true);

    // Toggle 4xx/5xx error filter ON (tag-agnostic .click())
    await filterErrors.click();
    await expect
      .poll(async () => {
        const text = await harTable.innerText();
        return (
          text.includes('/v1/admin/keys') &&
          text.includes('/v1/sync/database') &&
          !text.includes('/v1/profile') &&
          !text.includes('/v1/charges')
        );
      })
      .toBe(true);

    const filteredText = await harTable.innerText();
    expect(filteredText).toContain('401');
    expect(filteredText).toContain('500');

    // Toggle 4xx/5xx error filter OFF
    await filterErrors.click();
    await expect
      .poll(async () => {
        const text = await harTable.innerText();
        return (
          text.includes('/v1/profile') &&
          text.includes('/v1/charges') &&
          text.includes('/v1/admin/keys') &&
          text.includes('/v1/sync/database')
        );
      })
      .toBe(true);
  });

  test('[RT-02] T1-3 Scrubs Authorization, Cookie, Set-Cookie, X-API-Key, and query tokens while keeping valid HAR 1.2 JSON', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/har-sanitizer/');

    const jwtParts = SYNTHETIC_JWT.split('.');
    expect(jwtParts).toHaveLength(3);
    const jwtSig = jwtParts[2] ?? '';
    expect(jwtSig.length).toBeGreaterThan(10);

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(HAR_VALID_MULTI_ENTRY);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('"version"') &&
          !text.includes(SYNTHETIC_SECRETS.googleApiKey) &&
          !text.includes(SYNTHETIC_SECRETS.stripeLive)
        );
      })
      .toBe(true);

    const out = await readFieldText(rtOutput);
    const parsed = JSON.parse(out) as HarDocumentLike;
    expect(parsed.log?.version).toBe('1.2');
    expect(parsed.log?.entries).toHaveLength(4);

    for (const secret of [
      SYNTHETIC_JWT,
      jwtSig,
      ENTROPY_FIXTURES.highEntropySecrets.authToken,
      ENTROPY_FIXTURES.highEntropySecrets.apiSecret,
      SYNTHETIC_SECRETS.googleApiKey,
      SYNTHETIC_SECRETS.githubPat,
      SYNTHETIC_SECRETS.stripeLive,
      SYNTHETIC_SECRETS.awsAccessKeyId,
      SYNTHETIC_SECRETS.openaiProj,
    ]) {
      expect(out).not.toContain(secret);
    }

    const entry0 = parsed.log?.entries?.[0];
    expect(entry0?.request?.url).toContain('page=1');
    const acceptHeader = entry0?.request?.headers?.find(
      (h) => h.name.toLowerCase() === 'accept',
    );
    expect(acceptHeader?.value).toBe('application/json');
  });

  test('[RT-02] T1-4 Scrubs JWTs and secrets in HAR request postData and response content bodies while preserving debug metadata', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/har-sanitizer/');

    const jwtSig = SYNTHETIC_JWT.split('.')[2] ?? '';
    expect(jwtSig.length).toBeGreaterThan(10);

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(HAR_VALID_MULTI_ENTRY);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('"version"') &&
          !text.includes(PII_FIXTURES.creditCards.valid.visa16) &&
          !text.includes(SYNTHETIC_SECRETS.postgresUri)
        );
      })
      .toBe(true);

    const out = await readFieldText(rtOutput);
    const parsed = JSON.parse(out) as HarDocumentLike;
    const entries = parsed.log?.entries ?? [];
    expect(entries).toHaveLength(4);

    for (const raw of [
      jwtSig,
      PII_FIXTURES.creditCards.valid.visa16,
      PII_FIXTURES.emails.valid.primary,
      PII_FIXTURES.emails.valid.ops,
      PII_FIXTURES.ibans.valid.de,
      SYNTHETIC_SECRETS.postgresUri,
      'k9XmP2vQ7rT4wZ8',
    ]) {
      expect(out).not.toContain(raw);
    }

    expect(entries.map((e) => e.startedDateTime)).toEqual([
      '2026-11-27T10:00:00.000Z',
      '2026-11-27T10:00:01.000Z',
      '2026-11-27T10:00:02.000Z',
      '2026-11-27T10:00:03.000Z',
    ]);
    expect(entries.map((e) => e.time)).toEqual([42, 88, 19, 315]);
    expect(entries.map((e) => e.request?.method)).toEqual([
      'GET',
      'POST',
      'GET',
      'POST',
    ]);
    expect(entries.map((e) => e.response?.status)).toEqual([
      200, 201, 401, 500,
    ]);
    const contentType = entries[0]?.response?.headers?.find(
      (h) => h.name.toLowerCase() === 'content-type',
    );
    expect(contentType?.value).toBe('application/json');

    // Non-secret body fields must survive sanitization (cannot pass by wiping bodies)
    expect(entries[0]?.response?.content?.text ?? '').toContain('active');
    expect(entries[1]?.request?.postData?.text ?? '').toContain('4900');
    expect(entries[1]?.response?.content?.text ?? '').toContain('ch_992104');
    expect(entries[2]?.response?.content?.text ?? '').toContain(
      'token_rejected',
    );
    expect(entries[3]?.request?.postData?.text ?? '').toContain('us-east-1');
    expect(entries[3]?.response?.content?.text ?? '').toContain(
      'db_connection_failed',
    );
  });

  test('[RT-02] T1-5 CLI redactrail scan sanitizes HAR 1.2 file to --out preserving HAR JSON schema', async () => {
    const jwtSig = SYNTHETIC_JWT.split('.')[2] ?? '';
    expect(jwtSig.length).toBeGreaterThan(10);

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('capture.har', HAR_VALID_MULTI_ENTRY);
      const outPath = ws.resolve('clean.har');

      const res = await runRedactrail([
        'scan',
        inPath,
        '--out',
        outPath,
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      expect(findings.length).toBeGreaterThanOrEqual(6);

      const cleanHar = await ws.readFile('clean.har');
      const parsed = JSON.parse(cleanHar) as HarDocumentLike;
      expect(parsed.log?.version).toBe('1.2');
      expect(parsed.log?.entries).toHaveLength(4);

      for (const secret of [
        jwtSig,
        SYNTHETIC_SECRETS.awsAccessKeyId,
        SYNTHETIC_SECRETS.stripeLive,
        SYNTHETIC_SECRETS.githubPat,
        SYNTHETIC_SECRETS.googleApiKey,
        SYNTHETIC_SECRETS.openaiProj,
        SYNTHETIC_SECRETS.postgresUri,
        PII_FIXTURES.creditCards.valid.visa16,
        PII_FIXTURES.ibans.valid.de,
      ]) {
        expect(cleanHar).not.toContain(secret);
        expect(res.stdout).not.toContain(secret);
      }
    }, 'rt02-t1-5-');
  });
});

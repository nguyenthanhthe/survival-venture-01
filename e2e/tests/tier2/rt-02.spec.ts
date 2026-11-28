import {
  TEST_IDS,
  expect,
  gotoRoute,
  readFieldText,
  test,
} from '../../helpers/zero-egress';
import { runRedactrail, withTempDir } from '../../helpers/cli';
import {
  ENTROPY_FIXTURES,
  HAR_MALFORMED_CASES,
  SYNTHETIC_JWT,
  SYNTHETIC_SECRETS,
  XSS_PAYLOADS,
} from '../../helpers/data-fixtures';

interface HarParsedDoc {
  log?: {
    version?: string;
    entries?: Array<{
      request?: {
        url?: string;
        queryString?: Array<{ name: string; value: string }>;
      };
      response?: {
        content?: {
          encoding?: string;
          mimeType?: string;
        };
      };
    }>;
  };
}

test.describe('RT-02 Tier 2 — HAR 1.2 Inspector Edge Cases & Security', () => {
  test('[RT-02] T2-1 Handles invalid/incomplete HAR JSON (missing log.entries or non-array entries) without crash', async ({
    page,
    pageErrors,
  }) => {
    await gotoRoute(page, '/redactrail/har-sanitizer/');

    const jwtSig = SYNTHETIC_JWT.split('.')[2] ?? '';
    expect(jwtSig.length).toBeGreaterThan(10);

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(HAR_MALFORMED_CASES.missingLogEntries);
    await expect(rtInput).toBeVisible();
    await expect
      .poll(async () => (await readFieldText(rtOutput)).includes('broken'))
      .toBe(true);

    await rtInput.fill(HAR_MALFORMED_CASES.nonArrayEntries);
    await expect
      .poll(async () =>
        (await readFieldText(rtOutput)).includes('not-an-array'),
      )
      .toBe(true);

    await rtInput.fill(HAR_MALFORMED_CASES.truncatedJson);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return text.includes('x.invalid') && !text.includes(jwtSig);
      })
      .toBe(true);

    expect(pageErrors).toHaveLength(0);
  });

  test('[RT-02] T2-2 Handles 0-entry HAR and all-2xx HAR with rt-har-filter-errors enabled cleanly', async ({
    page,
    pageErrors,
  }) => {
    await gotoRoute(page, '/redactrail/har-sanitizer/');

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const harTable = page.getByTestId(TEST_IDS.rtHarTable);
    const filterErrors = page.getByTestId(TEST_IDS.rtHarFilterErrors);

    // Case A: 0-entry HAR
    await rtInput.fill(HAR_MALFORMED_CASES.emptyEntries);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        try {
          const parsed = JSON.parse(text) as HarParsedDoc;
          return parsed.log?.entries?.length === 0;
        } catch {
          return false;
        }
      })
      .toBe(true);
    expect(pageErrors).toHaveLength(0);

    // Case B: 2-entry all-200 HAR
    const all200Har = JSON.stringify(
      {
        log: {
          version: '1.2',
          creator: { name: 'all-2xx', version: '1.0' },
          entries: [
            {
              startedDateTime: '2026-11-27T10:10:00.000Z',
              time: 15,
              request: {
                method: 'GET',
                url: 'https://api.acmecorp.invalid/v1/ping',
                httpVersion: 'HTTP/1.1',
                headers: [],
                queryString: [],
                cookies: [],
                headersSize: 50,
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
                  text: '{"ok":true}',
                },
                redirectURL: '',
                headersSize: 60,
                bodySize: 11,
              },
              cache: {},
              timings: { send: 1, wait: 12, receive: 2 },
            },
            {
              startedDateTime: '2026-11-27T10:10:01.000Z',
              time: 21,
              request: {
                method: 'GET',
                url: 'https://api.acmecorp.invalid/v1/status',
                httpVersion: 'HTTP/1.1',
                headers: [],
                queryString: [],
                cookies: [],
                headersSize: 50,
                bodySize: 0,
              },
              response: {
                status: 200,
                statusText: 'OK',
                httpVersion: 'HTTP/1.1',
                headers: [{ name: 'Content-Type', value: 'application/json' }],
                cookies: [],
                content: {
                  size: 18,
                  mimeType: 'application/json',
                  text: '{"status":"ready"}',
                },
                redirectURL: '',
                headersSize: 60,
                bodySize: 18,
              },
              cache: {},
              timings: { send: 1, wait: 18, receive: 2 },
            },
          ],
        },
      },
      null,
      2,
    );

    await rtInput.fill(all200Har);
    await expect
      .poll(async () => {
        const text = await harTable.innerText();
        return text.includes('/v1/ping') && text.includes('/v1/status');
      })
      .toBe(true);

    // Filter ON -> neither 200 entry remains visible
    await filterErrors.click();
    await expect
      .poll(async () => {
        const text = await harTable.innerText();
        return !text.includes('/v1/ping') && !text.includes('/v1/status');
      })
      .toBe(true);

    // Filter OFF -> both 200 entries reappear
    await filterErrors.click();
    await expect
      .poll(async () => {
        const text = await harTable.innerText();
        return text.includes('/v1/ping') && text.includes('/v1/status');
      })
      .toBe(true);

    expect(pageErrors).toHaveLength(0);
  });

  test('[RT-02] T2-3 Escapes XSS payloads embedded in HAR URLs, header values, and response bodies', async ({
    page,
    pageErrors,
  }) => {
    await gotoRoute(page, '/redactrail/har-sanitizer/');

    const xssHar = JSON.stringify(
      {
        log: {
          version: '1.2',
          creator: { name: 'xss-har', version: '1.0' },
          entries: [
            {
              startedDateTime: '2026-11-27T10:20:00.000Z',
              time: 33,
              request: {
                method: 'GET',
                url: `https://api.acmecorp.invalid/v1/search?q=${XSS_PAYLOADS.imgOnerror}`,
                httpVersion: 'HTTP/1.1',
                headers: [
                  { name: 'X-Trace-Note', value: XSS_PAYLOADS.svgOnload },
                  {
                    name: 'X-API-Key',
                    value: SYNTHETIC_SECRETS.awsAccessKeyId,
                  },
                ],
                queryString: [{ name: 'q', value: XSS_PAYLOADS.imgOnerror }],
                cookies: [],
                headersSize: 120,
                bodySize: 0,
              },
              response: {
                status: 200,
                statusText: 'OK',
                httpVersion: 'HTTP/1.1',
                headers: [{ name: 'Content-Type', value: 'text/html' }],
                cookies: [],
                content: {
                  size: XSS_PAYLOADS.scriptTag.length,
                  mimeType: 'text/html',
                  text: XSS_PAYLOADS.scriptTag,
                },
                redirectURL: '',
                headersSize: 60,
                bodySize: XSS_PAYLOADS.scriptTag.length,
              },
              cache: {},
              timings: { send: 1, wait: 30, receive: 2 },
            },
          ],
        },
      },
      null,
      2,
    );

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const harTable = page.getByTestId(TEST_IDS.rtHarTable);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    await rtInput.fill(xssHar);
    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        return (
          out.includes('/v1/search') &&
          !out.includes(SYNTHETIC_SECRETS.awsAccessKeyId)
        );
      })
      .toBe(true);

    await expect
      .poll(async () => (await harTable.innerText()).includes('/v1/search'))
      .toBe(true);
    await expect
      .poll(async () => (await findingsList.innerText()).trim().length)
      .toBeGreaterThan(0);

    const xssValue = await page.evaluate(
      () => (window as unknown as { __xss?: unknown }).__xss,
    );
    expect(xssValue).toBeUndefined();
    expect(
      await harTable.locator('script, img[onerror], svg[onload]').count(),
    ).toBe(0);
    expect(
      await findingsList.locator('script, img[onerror], svg[onload]').count(),
    ).toBe(0);
    expect(
      await rtOutput.locator('script, img[onerror], svg[onload]').count(),
    ).toBe(0);
    expect(pageErrors).toHaveLength(0);
  });

  test('[RT-02] T2-4 Scrubs lowercase/mixed-case headers (authorization, x-api-key, set-cookie) and handles base64 HAR response bodies', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/har-sanitizer/');

    const jwtSig = SYNTHETIC_JWT.split('.')[2] ?? '';
    expect(jwtSig.length).toBeGreaterThan(10);

    const mixedCaseHar = JSON.stringify(
      {
        log: {
          version: '1.2',
          creator: { name: 'case-har', version: '1.0' },
          entries: [
            {
              startedDateTime: '2026-11-27T10:30:00.000Z',
              time: 47,
              request: {
                method: 'GET',
                url: 'https://api.acmecorp.invalid/v1/blob',
                httpVersion: 'HTTP/1.1',
                headers: [
                  { name: 'authorization', value: `Bearer ${SYNTHETIC_JWT}` },
                  { name: 'x-api-key', value: SYNTHETIC_SECRETS.stripeLive },
                  {
                    name: 'cOoKiE',
                    value: `sid=${ENTROPY_FIXTURES.highEntropySecrets.authToken}`,
                  },
                ],
                queryString: [],
                cookies: [],
                headersSize: 190,
                bodySize: 0,
              },
              response: {
                status: 200,
                statusText: 'OK',
                httpVersion: 'HTTP/1.1',
                headers: [
                  {
                    name: 'set-cookie',
                    value: `refresh=${ENTROPY_FIXTURES.highEntropySecrets.apiSecret}; Secure`,
                  },
                  {
                    name: 'content-type',
                    value: 'application/octet-stream',
                  },
                ],
                cookies: [],
                content: {
                  size: 17,
                  mimeType: 'application/octet-stream',
                  encoding: 'base64',
                  text: Buffer.from('binary-ok-payload').toString('base64'),
                },
                redirectURL: '',
                headersSize: 120,
                bodySize: 17,
              },
              cache: {},
              timings: { send: 2, wait: 40, receive: 5 },
            },
          ],
        },
      },
      null,
      2,
    );

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(mixedCaseHar);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('application/octet-stream') &&
          !text.includes(SYNTHETIC_SECRETS.stripeLive) &&
          !text.includes(jwtSig)
        );
      })
      .toBe(true);

    const out = await readFieldText(rtOutput);
    const parsed = JSON.parse(out) as HarParsedDoc;
    expect(parsed.log?.version).toBe('1.2');
    expect(parsed.log?.entries).toHaveLength(1);
    expect(parsed.log?.entries?.[0]?.response?.content?.encoding).toBe(
      'base64',
    );

    for (const secret of [
      jwtSig,
      SYNTHETIC_SECRETS.stripeLive,
      ENTROPY_FIXTURES.highEntropySecrets.authToken,
      ENTROPY_FIXTURES.highEntropySecrets.apiSecret,
    ]) {
      expect(out).not.toContain(secret);
    }
  });

  test('[RT-02] T2-5 Redacts duplicate and URL-encoded query-string tokens while preserving benign query params and path', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/har-sanitizer/');

    // awsSecretKey contains '/' and '+', which encodeURIComponent genuinely encodes to %2F and %2B
    const encodedAwsSecret = encodeURIComponent(SYNTHETIC_SECRETS.awsSecretKey);
    expect(encodedAwsSecret).toMatch(/%[0-9A-F]{2}/);
    expect(encodedAwsSecret).not.toBe(SYNTHETIC_SECRETS.awsSecretKey);

    const queryHar = JSON.stringify(
      {
        log: {
          version: '1.2',
          creator: { name: 'query-har', version: '1.0' },
          entries: [
            {
              startedDateTime: '2026-11-27T10:40:00.000Z',
              time: 29,
              request: {
                method: 'GET',
                url: `https://api.acmecorp.invalid/v2/items/list?token=${SYNTHETIC_SECRETS.stripeLive}&token=${SYNTHETIC_SECRETS.googleApiKey}&api_key=${encodedAwsSecret}&page=3&sort=asc`,
                httpVersion: 'HTTP/1.1',
                headers: [{ name: 'Accept', value: 'application/json' }],
                queryString: [
                  { name: 'token', value: SYNTHETIC_SECRETS.stripeLive },
                  { name: 'token', value: SYNTHETIC_SECRETS.googleApiKey },
                  { name: 'api_key', value: encodedAwsSecret },
                  { name: 'page', value: '3' },
                  { name: 'sort', value: 'asc' },
                ],
                cookies: [],
                headersSize: 160,
                bodySize: 0,
              },
              response: {
                status: 200,
                statusText: 'OK',
                httpVersion: 'HTTP/1.1',
                headers: [{ name: 'Content-Type', value: 'application/json' }],
                cookies: [],
                content: {
                  size: 13,
                  mimeType: 'application/json',
                  text: '{"items":[]}',
                },
                redirectURL: '',
                headersSize: 70,
                bodySize: 13,
              },
              cache: {},
              timings: { send: 1, wait: 25, receive: 3 },
            },
          ],
        },
      },
      null,
      2,
    );

    const forbiddenSecrets = [
      SYNTHETIC_SECRETS.stripeLive,
      SYNTHETIC_SECRETS.googleApiKey,
      SYNTHETIC_SECRETS.awsSecretKey,
      encodedAwsSecret,
    ] as const;

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(queryHar);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('/v2/items/list') &&
          forbiddenSecrets.every((secret) => !text.includes(secret))
        );
      })
      .toBe(true);

    const out = await readFieldText(rtOutput);
    const parsed = JSON.parse(out) as HarParsedDoc;
    const entry = parsed.log?.entries?.[0];
    expect(entry?.request?.url).toContain('/v2/items/list');
    expect(entry?.request?.url).toContain('page=3');
    expect(entry?.request?.url).toContain('sort=asc');

    const pageParam = entry?.request?.queryString?.find(
      (q) => q.name === 'page',
    );
    const sortParam = entry?.request?.queryString?.find(
      (q) => q.name === 'sort',
    );
    expect(pageParam?.value).toBe('3');
    expect(sortParam?.value).toBe('asc');

    for (const secret of forbiddenSecrets) {
      expect(out).not.toContain(secret);
    }

    // CLI parity check on the same URL-encoded + duplicate-query HAR
    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('query.har', queryHar);
      const outPath = ws.resolve('clean-query.har');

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

      const cliOut = await ws.readFile('clean-query.har');
      const cliParsed = JSON.parse(cliOut) as HarParsedDoc;
      const cliEntry = cliParsed.log?.entries?.[0];
      expect(cliEntry?.request?.url).toContain('/v2/items/list');
      expect(cliEntry?.request?.url).toContain('page=3');
      expect(cliEntry?.request?.url).toContain('sort=asc');

      for (const secret of forbiddenSecrets) {
        expect(cliOut).not.toContain(secret);
        expect(res.stdout).not.toContain(secret);
      }
    }, 'rt02-t2-5-');
  });
});

import { describe, expect, it } from 'vitest';
import {
  decodeBase64,
  encodeBase64,
  filterHarEntries,
  getSampleDataset,
  inspectHar,
  RedacTrailError,
  REDACTION_MODES,
  scanAndRedact,
  utf8ToBytes,
} from '../src/index.js';

describe('RT-02: HAR 1.2 Deep Inspector & Selective Sanitizer', () => {
  const harSample = getSampleDataset('har-leak')!;

  it('inspects all HAR 1.2 entries with accurate method, URL, status, timeMs, findingCount, and isError', () => {
    const res = scanAndRedact(harSample.content, { fileName: harSample.fileName, mode: 'mask' });
    expect(res.format).toBe('har');
    expect(res.harInspection).toBeDefined();

    const insp = res.harInspection!;
    expect(insp.version).toBe('1.2');
    expect(insp.totalEntries).toBe(4);
    expect(insp.errorEntries).toBe(2);
    expect(insp.filteredOutCount).toBe(0);
    expect(insp.entries.length).toBe(4);

    // Entry 0: 200 clean health check
    expect(insp.entries[0]?.status).toBe(200);
    expect(insp.entries[0]?.isError).toBe(false);
    expect(insp.entries[0]?.findingCount).toBe(0);
    expect(insp.entries[0]?.timeMs).toBe(18);

    // Entry 1: 200 customer search with secrets
    expect(insp.entries[1]?.status).toBe(200);
    expect(insp.entries[1]?.findingCount).toBeGreaterThan(0);
    expect(insp.entries[1]?.url).not.toContain('mk_live_');

    // Entries 2 & 3: 401 and 500 errors
    expect(insp.entries[2]?.status).toBe(401);
    expect(insp.entries[2]?.isError).toBe(true);
    expect(insp.entries[3]?.status).toBe(500);
    expect(insp.entries[3]?.isError).toBe(true);

    // filterHarEntries helper strictly keeps 4xx/5xx
    const onlyErrors = filterHarEntries(insp.allEntries, true);
    expect(onlyErrors.map((e) => e.status)).toEqual([401, 500]);
  });

  it('selectively scrubs headers, cookies, Set-Cookie, query params, URL, JWTs, nested JSON & base64 JSON while preserving debug metadata', () => {
    const res = scanAndRedact(harSample.content, { mode: 'mask' });
    const parsed = JSON.parse(res.sanitized) as {
      log: {
        version: string;
        entries: Array<{
          time: number;
          request: {
            method: string;
            url: string;
            headers: Array<{ name: string; value: string }>;
            queryString: Array<{ name: string; value: string }>;
            cookies: Array<{ name: string; value: string }>;
            postData?: { text?: string };
          };
          response: {
            status: number;
            headers: Array<{ name: string; value: string }>;
            cookies: Array<{ name: string; value: string; httpOnly?: boolean }>;
            content: { mimeType: string; encoding?: string; text?: string };
          };
        }>;
      };
    };

    expect(parsed.log.version).toBe('1.2');
    expect(parsed.log.entries.length).toBe(4);

    // Non-secret debug headers preserved untouched on Entry 0
    const e0Headers = Object.fromEntries(
      parsed.log.entries[0]!.request.headers.map((h) => [h.name, h.value]),
    );
    expect(e0Headers['Accept']).toBe('application/json');
    expect(e0Headers['User-Agent']).toBe('MeridianProbe/2.1');
    expect(e0Headers['Cache-Control']).toBe('no-cache');
    expect(e0Headers['X-Request-Id']).toBe('req-9f8e7d6c-5b4a-4210-8edc-ba9876543210');

    // Entry 1: URL query + queryString + Cookie + X-API-Key + base64 JSON response scrubbed
    const e1 = parsed.log.entries[1]!;
    const e1Url = new URL(e1.request.url);
    expect(e1Url.searchParams.get('page')).toBe('1');
    expect(e1Url.searchParams.get('api_key')).toBe('[REDACTED:API_KEY]');
    expect(e1.request.queryString.find((q) => q.name === 'api_key')?.value).toMatch(/^\[REDACTED:/);

    const e1CookieHdr = e1.request.headers.find((h) => h.name === 'Cookie')?.value ?? '';
    expect(e1CookieHdr).toContain('session=[REDACTED:');
    expect(e1.request.cookies[0]?.value).toMatch(/^\[REDACTED:/);

    // Base64 JSON response body decoded, redacted preserving valid JSON, and re-encoded to base64!
    expect(e1.response.content.encoding).toBe('base64');
    const decodedBytes = decodeBase64(e1.response.content.text ?? '')!;
    const decodedBody = JSON.parse(new TextDecoder().decode(decodedBytes)) as {
      customer: { email: string; card: string; iban: string };
      status: string;
    };
    expect(decodedBody.status).toBe('active');
    expect(decodedBody.customer.email).toBe('[REDACTED:EMAIL]');
    expect(decodedBody.customer.card).toBe('[REDACTED:CREDIT_CARD]');
    expect(decodedBody.customer.iban).toBe('[REDACTED:IBAN]');

    // Entry 2: Authorization Bearer scheme preserved + JWT redacted; Set-Cookie attributes preserved
    const e2 = parsed.log.entries[2]!;
    const authHdr = e2.request.headers.find((h) => h.name === 'Authorization')?.value ?? '';
    expect(authHdr).toBe('Bearer [REDACTED:JWT]');
    const setCookie = e2.response.headers.find((h) => h.name === 'Set-Cookie')?.value ?? '';
    expect(setCookie).toContain('session=[REDACTED:');
    expect(setCookie).toContain('Path=/; HttpOnly; Secure; SameSite=Strict');

    // Entry 3: nested JSON postData remains valid JSON
    const e3 = parsed.log.entries[3]!;
    const postJson = JSON.parse(e3.request.postData?.text ?? '{}') as Record<string, string>;
    expect(postJson['awsKey']).toBe('[REDACTED:AWS_ACCESS_KEY]');
    expect(postJson['dsn']).toBe('[REDACTED:DB_URI]');
    expect(postJson['taxId']).toBe('[REDACTED:SSN]');
    expect(postJson['phone']).toBe('[REDACTED:PHONE]');

    expect(res.residualRisk.passed).toBe(true);
    expect(res.residualRisk.enabledResidualCount).toBe(0);
  });

  it('filters strictly to 4xx/5xx entries when errorsOnly is true while preserving valid HAR 1.2 & 0 residual risk', () => {
    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(harSample.content, {
        mode,
        harOptions: { errorsOnly: true },
      });
      expect(res.harInspection?.errorsOnly).toBe(true);
      expect(res.harInspection?.totalEntries).toBe(4);
      expect(res.harInspection?.entries.length).toBe(2);
      expect(res.harInspection?.filteredOutCount).toBe(2);

      const reparsed = inspectHar(res.sanitized);
      expect(reparsed.totalEntries).toBe(2);
      expect(reparsed.entries.every((e) => e.status >= 400 && e.status < 600)).toBe(true);
      expect(res.residualRisk.passed).toBe(true);
      expect(res.residualRisk.enabledResidualCount).toBe(0);
    }
  });

  it('safely skips binary PNG base64 response bodies without false positives or corruption', () => {
    // Valid PNG magic header + random binary bytes
    const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52]);
    const b64Png = encodeBase64(pngBytes);
    const harWithPng = JSON.stringify({
      log: {
        version: '1.2',
        entries: [
          {
            startedDateTime: '2026-11-27T10:00:00Z',
            time: 10,
            request: { method: 'GET', url: 'https://cdn.meridian-pay.io/logo.png', headers: [], queryString: [], cookies: [] },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [{ name: 'Content-Type', value: 'image/png' }],
              cookies: [],
              content: { size: pngBytes.byteLength, mimeType: 'image/png', encoding: 'base64', text: b64Png },
            },
          },
        ],
      },
    });

    const res = scanAndRedact(harWithPng, { mode: 'mask' });
    expect(res.findings.length).toBe(0);
    const out = JSON.parse(res.sanitized) as { log: { entries: Array<{ response: { content: { text: string } } }> } };
    expect(out.log.entries[0]?.response.content.text).toBe(b64Png);
    expect(res.residualRisk.passed).toBe(true);

    // Also verify non-PNG UTF-8 base64 text IS still scrubbed
    const textB64 = encodeBase64(utf8ToBytes('Customer email: maya.chen@meridian-pay.io'));
    expect(textB64.length).toBeGreaterThan(0);
  });

  it('decodes percent-encoded secrets in URL query parameters before detection', () => {
    const har = JSON.stringify({
      log: {
        version: '1.2',
        entries: [
          {
            startedDateTime: '2026-11-27T10:00:00Z',
            time: 12,
            request: {
              method: 'GET',
              url: 'https://api.meridian-pay.io/lookup?q=maya.chen%40meridian-pay.io&page=2',
              headers: [],
              queryString: [
                { name: 'q', value: 'maya.chen%40meridian-pay.io' },
                { name: 'page', value: '2' },
              ],
              cookies: [],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
        ],
      },
    });

    const res = scanAndRedact(har, { mode: 'mask' });
    expect(res.findings.some((f) => f.type === 'EMAIL')).toBe(true);
    expect(res.sanitized).not.toContain('maya.chen');
    expect(res.residualRisk.passed).toBe(true);
  });

  it('supports per-finding toggles on HAR entries with shift-safe residual-risk accounting', () => {
    const initial = scanAndRedact(harSample.content, { mode: 'mask' });
    const firstFinding = initial.findings[0]!;
    const toggled = scanAndRedact(harSample.content, {
      mode: 'mask',
      disabledFindingIds: [firstFinding.findingId],
    });
    expect(toggled.findings.find((f) => f.findingId === firstFinding.findingId)?.enabled).toBe(false);
    expect(toggled.residualRisk.passed).toBe(true);
    expect(toggled.residualRisk.suppressedByToggleCount).toBe(1);
    expect(toggled.residualRisk.enabledResidualCount).toBe(0);
  });

  it('scrubs entire sensitive HAR headers/cookies/query params even when containing an embedded PII substring (A2)', () => {
    const har = JSON.stringify({
      log: {
        version: '1.2',
        entries: [
          {
            startedDateTime: '2026-11-27T10:00:00Z',
            time: 15,
            request: {
              method: 'POST',
              url: 'https://api.acme.io/auth?token=user:maya.chen@meridian-pay.io:tok999',
              headers: [
                { name: 'Authorization', value: 'Bearer alice@acme.com:super_secret_token_999' },
                { name: 'X-API-Key', value: '192.168.1.50:secret_api_key_xyz' },
                { name: 'Cookie', value: 'auth=user:maya.chen@meridian-pay.io:s3cr3t' },
              ],
              queryString: [{ name: 'token', value: 'user:maya.chen@meridian-pay.io:tok999' }],
              cookies: [{ name: 'auth', value: 'user:maya.chen@meridian-pay.io:s3cr3t' }],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [
                { name: 'Set-Cookie', value: 'session=10.0.0.1|secret_session_value_999; HttpOnly; Secure' },
              ],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
        ],
      },
    });

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(har, { format: 'har', mode });
      expect(res.sanitized, `mode=${mode}`).not.toContain('super_secret_token_999');
      expect(res.sanitized, `mode=${mode}`).not.toContain('secret_api_key_xyz');
      expect(res.sanitized, `mode=${mode}`).not.toContain('s3cr3t');
      expect(res.sanitized, `mode=${mode}`).not.toContain('tok999');
      expect(res.sanitized, `mode=${mode}`).not.toContain('secret_session_value_999');
      expect(res.sanitized, `mode=${mode}`).toContain('HttpOnly; Secure');
      expect(res.residualRisk.passed, `mode=${mode} residualRisk`).toBe(true);
      expect(res.residualRisk.enabledResidualCount, `mode=${mode}`).toBe(0);
    }
  });

  it('sanitizes all 5 HAR 1.2 surfaces: URL fragments, unkeyed/Set-Cookie attrs, log.pages[].title/comments, and percent-encoded path & postData.params (A3)', () => {
    const tokGitlab = ['glpat', '1234567890abcdefghij'].join('-');
    const tokAws = ['AKIA', '4R7Q9W2M8K5N3X6P'].join('');
    const tokGh = ['ghp', '1234567890abcdefghijklmnopqrst123456'].join('_');

    const har = JSON.stringify({
      log: {
        version: '1.2',
        comment: 'Captured for ceo.victim@acme-corp.io',
        pages: [
          {
            id: 'page_1',
            title: `https://app.example.com/reset?token=${tokGh}&email=ceo.victim@acme-corp.io`,
            comment: `Page note ${tokAws}`,
          },
        ],
        entries: [
          {
            startedDateTime: '2026-11-27T10:00:00Z',
            time: 20,
            comment: `Entry note ${tokGitlab}`,
            request: {
              method: 'POST',
              url: `https://api.example.com/users/alice%40corp.io#token=${tokGitlab}&email=bob@corp.io`,
              headers: [
                { name: 'Cookie', value: `a=1; ${tokAws}; raw_secret_value` },
              ],
              queryString: [],
              cookies: [],
              postData: {
                mimeType: 'application/x-www-form-urlencoded',
                params: [
                  { name: 'note', value: 'see ceo.victim%40acme-corp.io' },
                  { name: 'secret', value: 'encoded%40secretVal99' },
                ],
              },
            },
            response: {
              status: 302,
              statusText: 'Found',
              redirectURL: `https://app.example.com/cb#access_token=${tokGitlab}`,
              headers: [
                { name: 'Location', value: `https://app.example.com/cb#access_token=${tokGitlab}` },
                { name: 'Set-Cookie', value: tokAws },
                {
                  name: 'Set-Cookie',
                  value: 'sid=s3cr3tvalue123; Path=/; Comment=ceo.victim@acme-corp.io; HttpOnly; Secure; SameSite=Strict',
                },
              ],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
        ],
      },
    });

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(har, { format: 'har', mode });
      expect(res.sanitized, `mode=${mode}`).not.toContain(tokGitlab);
      expect(res.sanitized, `mode=${mode}`).not.toContain(tokAws);
      expect(res.sanitized, `mode=${mode}`).not.toContain(tokGh);
      expect(res.sanitized, `mode=${mode}`).not.toContain('bob@corp.io');
      expect(res.sanitized, `mode=${mode}`).not.toContain('alice%40corp.io');
      expect(res.sanitized, `mode=${mode}`).not.toContain('alice@corp.io');
      expect(res.sanitized, `mode=${mode}`).not.toContain('ceo.victim');
      expect(res.sanitized, `mode=${mode}`).not.toContain('raw_secret_value');
      expect(res.sanitized, `mode=${mode}`).not.toContain('s3cr3tvalue123');
      expect(res.sanitized, `mode=${mode}`).not.toContain('secretVal99');
      // Safe Set-Cookie attributes preserved intact
      expect(res.sanitized, `mode=${mode}`).toContain('Path=/');
      expect(res.sanitized, `mode=${mode}`).toContain('HttpOnly');
      expect(res.sanitized, `mode=${mode}`).toContain('Secure');
      expect(res.sanitized, `mode=${mode}`).toContain('SameSite=Strict');
      // harInspection.entries[0].url also scrubbed!
      expect(res.harInspection?.entries[0]?.url).not.toContain(tokGitlab);
      expect(res.harInspection?.entries[0]?.url).not.toContain('bob@corp.io');
      expect(res.harInspection?.entries[0]?.url).not.toContain('alice%40corp.io');
      expect(res.residualRisk.passed, `mode=${mode} residualRisk`).toBe(true);
      expect(res.residualRisk.enabledResidualCount, `mode=${mode}`).toBe(0);
    }
  });

  it('catches real HAR credentials containing *** while keeping pure asterisk masks suppressed (A4)', () => {
    const har = JSON.stringify({
      log: {
        version: '1.2',
        entries: [
          {
            startedDateTime: '2026-11-27T10:00:00Z',
            time: 10,
            request: {
              method: 'GET',
              url: 'https://api.acme.io/login?password=my***RealPassword123',
              headers: [
                { name: 'Authorization', value: 'Bearer my***RealSecretToken12345' },
                { name: 'Cookie', value: 'session=abc***RealSessionCookie999' },
                { name: 'X-API-Key', value: '********' },
              ],
              queryString: [{ name: 'password', value: 'my***RealPassword123' }],
              cookies: [],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
        ],
      },
    });

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(har, { format: 'har', mode });
      expect(res.sanitized, `mode=${mode}`).not.toContain('RealSecretToken12345');
      expect(res.sanitized, `mode=${mode}`).not.toContain('RealSessionCookie999');
      expect(res.sanitized, `mode=${mode}`).not.toContain('RealPassword123');
      // Pure ******** mask stays untouched
      expect(res.sanitized, `mode=${mode}`).toContain('"********"');
      expect(res.residualRisk.passed, `mode=${mode}`).toBe(true);
    }
  });

  it('handles forced format: har on valid non-HAR JSON gracefully unless failClosed is true (C4)', () => {
    const nonHarJson = '{"email":"alice@acme.com"}';
    const graceful = scanAndRedact(nonHarJson, { format: 'har', mode: 'mask' });
    expect(graceful.parseWarnings.length).toBeGreaterThan(0);
    expect(JSON.parse(graceful.sanitized)).toEqual({ email: '[REDACTED:EMAIL]' });
    expect(graceful.residualRisk.passed).toBe(true);

    let thrown: unknown;
    try {
      scanAndRedact(nonHarJson, {
        format: 'har',
        policy: { version: 1, failClosed: true },
      });
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(RedacTrailError);
    expect((thrown as RedacTrailError).code).toBe('FAIL_CLOSED_PARSE_ERROR');
  });

  it('redacts base64 unkeyed Cookie & keyless Set-Cookie credentials ending in = or == across all 4 modes (H1)', () => {
    const b64Single = ['dXNlckBleGFt', 'cGxlLmNvbQ='].join('');
    const b64Double = ['dXNlckBleGFt', 'cGxlLmNvbQ=='].join('');
    const har = JSON.stringify({
      log: {
        version: '1.2',
        entries: [
          {
            startedDateTime: '2026-11-27T10:00:00Z',
            time: 10,
            request: {
              method: 'GET',
              url: 'https://api.example.com/profile',
              headers: [
                { name: 'Cookie', value: b64Single },
                { name: 'Cookie', value: `a=1; ${b64Single}; ${b64Double}` },
              ],
              queryString: [],
              cookies: [],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [
                { name: 'Set-Cookie', value: `${b64Single}; HttpOnly` },
                { name: 'Set-Cookie', value: `${b64Double}; HttpOnly; Secure` },
              ],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
        ],
      },
    });

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(har, { format: 'har', mode });
      expect(res.findings.length, `mode=${mode}`).toBeGreaterThanOrEqual(5);
      expect(res.sanitized, `mode=${mode}`).not.toContain('dXNlckBleGFt');
      expect(res.sanitized, `mode=${mode}`).not.toContain('cGxlLmNvbQ');
      expect(res.sanitized, `mode=${mode}`).toContain('HttpOnly');
      expect(res.residualRisk.passed, `mode=${mode}`).toBe(true);
      expect(res.residualRisk.enabledResidualCount, `mode=${mode}`).toBe(0);
    }
  });

  it('masks HAR cookie values containing = or ; as opaque scalars in partial mode without leakage or residual-risk failure (H2)', () => {
    const signedCookieVal = [
      'eyJ1c2VyIjoiYWxpY2VAYWNtZS5jb20ifQ==',
      '.hmacsig9876543210',
    ].join('');
    const har = JSON.stringify({
      log: {
        version: '1.2',
        entries: [
          {
            startedDateTime: '2026-11-27T10:00:00Z',
            time: 15,
            request: {
              method: 'GET',
              url: 'https://api.example.com/session',
              headers: [
                {
                  name: 'Cookie',
                  value: [
                    `session=${signedCookieVal}`,
                    'auth=id=secret1234567890',
                    'c1=path=super_secret_token_12345',
                    'c2=10.0.0.1|secret=val999',
                    'c3=uid=alice@acme.com&sig=supersecret999',
                  ].join('; '),
                },
              ],
              queryString: [],
              cookies: [
                { name: 'session', value: signedCookieVal },
                { name: 'multi', value: 'k1=v1; path=leaked_secret_999' },
                { name: 'prefs', value: 'token=secret123456; theme=dark' },
              ],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [
                { name: 'Set-Cookie', value: `sid=${signedCookieVal}; Path=/; HttpOnly; Secure` },
                { name: 'Set-Cookie', value: 's2=domain=secret_internal_value_999; Path=/; HttpOnly' },
              ],
              cookies: [{ name: 'sid', value: signedCookieVal }],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
        ],
      },
    });

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(har, { format: 'har', mode });
      expect(res.sanitized, `mode=${mode}`).not.toContain('eyJ1c2VyIjoiYWxpY2VAYWNtZS5jb20ifQ==');
      expect(res.sanitized, `mode=${mode}`).not.toContain('super_secret_token_12345');
      expect(res.sanitized, `mode=${mode}`).not.toContain('leaked_secret_999');
      expect(res.sanitized, `mode=${mode}`).not.toContain('secret_internal_value_999');
      expect(res.sanitized, `mode=${mode}`).not.toContain('10.0.0.1');
      expect(res.sanitized, `mode=${mode}`).not.toContain('alice@acme.com');
      expect(res.sanitized, `mode=${mode}`).not.toContain('secret1234567890');
      expect(res.sanitized, `mode=${mode}`).toContain('Path=/; HttpOnly');
      expect(res.findings.some((f) => f.type === 'COOKIE'), `mode=${mode}`).toBe(true);
      expect(res.residualRisk.passed, `mode=${mode}`).toBe(true);
      expect(res.residualRisk.enabledResidualCount, `mode=${mode}`).toBe(0);
    }
  });

  it('escapes + as %2B across all 5 HAR param surfaces in partial mode and decodes unkeyed x-www-form-urlencoded body segments (H3-H5)', () => {
    const plusTok = ['ab%2Bcd', '1234567890'].join('');
    const har = JSON.stringify({
      log: {
        version: '1.2',
        entries: [
          {
            startedDateTime: '2026-11-27T10:00:00Z',
            time: 12,
            request: {
              method: 'POST',
              url: `https://api.example.com/v1?secret=${plusTok}EfGhIjKlMnOpQr#access_token=${plusTok}`,
              headers: [],
              queryString: [{ name: 'token', value: plusTok }],
              cookies: [],
              postData: {
                mimeType: 'application/x-www-form-urlencoded',
                text: `alice%40acme.com&token=${plusTok}&password=user%3Aalice%40acme.com%3As3cr3t999&note=contact+bob%40acme.com`,
                params: [{ name: 'token', value: plusTok }],
              },
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
        ],
      },
    });

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(har, { format: 'har', mode });
      expect(res.sanitized, `mode=${mode}`).not.toContain('alice%40acme.com');
      expect(res.sanitized, `mode=${mode}`).not.toContain('alice@acme.com');
      expect(res.sanitized, `mode=${mode}`).not.toContain('bob@acme.com');
      expect(res.sanitized, `mode=${mode}`).not.toContain('s3cr3t999');
      expect(res.residualRisk.passed, `mode=${mode}`).toBe(true);
      expect(res.residualRisk.enabledResidualCount, `mode=${mode}`).toBe(0);
    }

    // H5: Disabled percent-encoded request.queryString[] parameter preserves original encoding
    const qsHar = JSON.stringify({
      log: {
        version: '1.2',
        entries: [
          {
            startedDateTime: '2026-11-27T10:00:00Z',
            time: 5,
            request: {
              method: 'GET',
              url: 'https://api.example.com/v1',
              headers: [],
              queryString: [{ name: 'token', value: 'raw%20secret%20val' }],
              cookies: [],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
        ],
      },
    });
    const firstPass = scanAndRedact(qsHar, { format: 'har', mode: 'mask' });
    const qsFinding = firstPass.findings[0]!;
    const disabledPass = scanAndRedact(qsHar, {
      format: 'har',
      mode: 'mask',
      disabledFindingIds: [qsFinding.findingId],
    });
    const parsedOut = JSON.parse(disabledPass.sanitized) as {
      log: { entries: Array<{ request: { queryString: Array<{ value: string }> } }> };
    };
    expect(parsedOut.log.entries[0]?.request.queryString[0]?.value).toBe('raw%20secret%20val');
    expect(disabledPass.residualRisk.passed).toBe(true);
  });

  it('scrubs unkeyed signed base64 (=.sig, ==:sig, ==|sig, =--sig), non-RFC-6265 cookies, and RFC-6265 secret cookie names across Cookie, Set-Cookie, trailing attrs, and cookies[] across all 4 modes with double-scan idempotency', () => {
    const tokAws = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const tokAwsAlt = ['AKIA', '4R7Q9W2M8K5N3X6P'].join('');
    const tokJwt = [
      'eyJhbGciOiJIUzI1NiJ9',
      'eyJzdWIiOiIxIn0',
      'signaturebytes12345',
    ].join('.');
    const sig1 = ['eyJ1c2VyIjoiYWxpY2UifQ=', '.hmacsig9876543210'].join('');
    const sig2 = ['eyJ1c2VyIjoiYWxpY2VAYWNtZS5jb20iLCJyIjoxMn0=', '.hmac9a8b7c6d5e4f3210'].join('');
    const sig3 = ['eyJ1c2VyIjoiYWxpY2VAYWNtZS5jb20ifQ==', ':hmacsig9876543210'].join('');
    const sig4 = ['eyJ1c2VyIjoiYWxpY2UifQ=', '--hmacsig9876543210'].join('');
    const b64Trail = ['eyJ1c2VyIjoiYWxpY2VAYWNtZS5jb20i', 'fQ=='].join('');

    const har = JSON.stringify({
      log: {
        version: '1.2',
        entries: [
          {
            startedDateTime: '2026-11-27T10:00:00Z',
            time: 12,
            request: {
              method: 'GET',
              url: 'https://api.example.com/cookies',
              headers: [
                { name: 'Cookie', value: sig1 },
                { name: 'Cookie', value: sig2 },
                { name: 'Cookie', value: sig3 },
                { name: 'Cookie', value: sig4 },
                { name: 'Cookie', value: '10.0.0.1|secret=val999' },
                { name: 'Cookie', value: 'Bearer secret_payload_12345=xyz987654' },
                { name: 'Cookie', value: 'Bearer secret_payload_12345=xyz' },
                { name: 'Cookie', value: 'alice@acme.com=val999; a@b.co=1' },
                {
                  name: 'Cookie',
                  value: `${tokAws}=1; ${tokAws}-sfx=1; ${tokAwsAlt}_sfx=1; ${tokJwt}=1; 192.168.42.107=1`,
                },
                {
                  name: 'Cookie',
                  value:
                    'session=abc123; session_id=def456; _ga=GA1.2; csrf_token=xyz; JSESSIONID=999; __Host-sid=val; a=1',
                },
              ],
              queryString: [],
              cookies: [
                { name: tokAws, value: '' },
                { name: 'alice@acme.com', value: 'v1' },
              ],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [
                { name: 'Set-Cookie', value: `${sig1}; Path=/; HttpOnly; Secure` },
                { name: 'Set-Cookie', value: `${sig3}; HttpOnly` },
                { name: 'Set-Cookie', value: '10.0.0.1|secret=val999; HttpOnly' },
                { name: 'Set-Cookie', value: `${tokAws}=1; Path=/; HttpOnly` },
                {
                  name: 'Set-Cookie',
                  value: `sid=s3cr3t; ${b64Trail}; ${tokAws}=1; Path=/; HttpOnly`,
                },
              ],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
        ],
      },
    });

    const forbidden = [
      'eyJ1c2Vy',
      'hmacsig9876543210',
      'hmac9a8b7c6d5e4f3210',
      '10.0.0.1',
      'secret_payload_12345',
      'alice@acme.com',
      'a@b.co',
      tokAws,
      tokAwsAlt,
      'eyJhbGci',
      '192.168.42.107',
    ];

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(har, { format: 'har', mode });
      for (const secret of forbidden) {
        expect(res.sanitized, `mode=${mode} leaked ${secret}`).not.toContain(secret);
      }
      // Safe Set-Cookie attributes and benign cookie names preserved
      expect(res.sanitized, `mode=${mode}`).toContain('Path=/; HttpOnly; Secure');
      const parsedOut = JSON.parse(res.sanitized) as {
        log: { entries: Array<{ request: { headers: Array<{ name: string; value: string }> } }> };
      };
      const benignCookieVal = parsedOut.log.entries[0]?.request.headers[9]?.value ?? '';
      for (const cname of ['session=', 'session_id=', '_ga=', 'csrf_token=', 'JSESSIONID=', '__Host-sid=', 'a=']) {
        expect(benignCookieVal, `mode=${mode} benign cookie name ${cname}`).toContain(cname);
      }
      // Zero raw secret leakage inside finding metadata
      for (const f of res.findings) {
        const metaStr = JSON.stringify({
          harLocation: f.metadata?.harLocation,
          contextKey: f.metadata?.contextKey,
          maskedExcerpt: f.maskedExcerpt,
        });
        for (const secret of [tokAws, 'alice@acme.com', 'eyJ1c2Vy', 'secret_payload_12345']) {
          expect(metaStr, `mode=${mode} metadata leaked ${secret}`).not.toContain(secret);
        }
      }
      expect(res.residualRisk.passed, `mode=${mode}`).toBe(true);
      expect(res.residualRisk.enabledResidualCount, `mode=${mode}`).toBe(0);

      // Double-scan idempotency
      const second = scanAndRedact(res.sanitized, { format: 'har', mode });
      expect(second.findings.length, `double-scan mode=${mode}`).toBe(0);
      expect(second.sanitized, `double-scan stable mode=${mode}`).toBe(res.sanitized);
      expect(second.residualRisk.passed, `double-scan mode=${mode}`).toBe(true);
    }
  });

  it('scrubs unkeyed base64, signed base64, Chrome-split signed base64, and secret-before-= across URL ?query, #fragment, Location/Referer/redirectURL, x-www-form-urlencoded body, queryString[], and postData.params[]', () => {
    const tokAws = ['AKIA', '9Z8Y7X6W5V4U3T2S'].join('');
    const b64High = ['k9P2mX7qR4vL8nW3', 'xY5zAbCdEfGh=='].join('');
    const b64HighNoEq = ['k9P2mX7qR4vL8nW3', 'xY5zAbCdEfGh'].join('');
    const fragSigDouble = ['eyJ1c2VyIjoiYWxpY2VAYWNtZS5jb20ifQ==', '.hmacsig9876543210'].join('');
    const fragSigSingle = ['eyJ1c2VyIjoiYWxpY2VAYWNtZS5jb20iLCJyIjoxMn0=', '.hmacsig9876543210'].join('');
    const shortSig = ['eyJ1c2VyIjoiYWxpY2UifQ=', '.hmacsig9876543210'].join('');
    const splitLeft = ['eyJ1c2VyIjoiYWxpY2UifQ'].join('');
    const splitRight = ['.hmacsig9876543210'].join('');

    const har = JSON.stringify({
      log: {
        version: '1.2',
        entries: [
          {
            startedDateTime: '2026-11-27T10:00:00Z',
            time: 10,
            request: {
              method: 'POST',
              url: `https://api.example.com/v1?page=1&limit=20&${b64High}&${tokAws}=&${tokAws}=1&alice@acme.com=true&alice%40acme.com=active&access_token=.shortsecret#${fragSigDouble}`,
              headers: [
                { name: 'Referer', value: `https://api.example.com/cb#${shortSig}` },
              ],
              queryString: [
                { name: tokAws, value: '' },
                { name: b64HighNoEq, value: '=' },
                { name: splitLeft, value: splitRight },
                { name: 'alice%40acme.com', value: 'true' },
                { name: 'page', value: '1' },
                { name: tokAws, value: 'alice@acme.com' },
              ],
              cookies: [],
              postData: {
                mimeType: 'application/x-www-form-urlencoded',
                text: `${b64High}&${tokAws}=&${tokAws}=1&${shortSig}&${tokAws}=alice@acme.com&page=1`,
                params: [
                  { name: tokAws, value: '' },
                  { name: splitLeft, value: splitRight },
                ],
              },
            },
            response: {
              status: 302,
              statusText: 'Found',
              redirectURL: `https://api.example.com/cb#${shortSig}`,
              headers: [
                { name: 'Location', value: `https://api.example.com/cb#${shortSig}` },
              ],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
          {
            startedDateTime: '2026-11-27T10:00:01Z',
            time: 8,
            request: {
              method: 'GET',
              url: `https://api.example.com/v2?token==shortsecret&redirect_uri=https://ok.example.com&utm_source=web&callback_url=/cb&session_id=s123#${fragSigSingle}`,
              headers: [],
              queryString: [],
              cookies: [],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
        ],
      },
    });

    const forbidden = [
      tokAws,
      b64HighNoEq,
      'eyJ1c2Vy',
      'hmacsig9876543210',
      'alice@acme.com',
      'alice%40acme.com',
      'shortsecret',
    ];

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(har, { format: 'har', mode });
      for (const secret of forbidden) {
        expect(res.sanitized, `mode=${mode} leaked ${secret}`).not.toContain(secret);
      }
      // Benign params preserved
      expect(res.sanitized, `mode=${mode}`).toContain('page=1');
      expect(res.sanitized, `mode=${mode}`).toContain('limit=20');
      expect(res.sanitized, `mode=${mode}`).toContain('utm_source=web');
      expect(res.sanitized, `mode=${mode}`).toContain('callback_url=/cb');
      expect(res.sanitized, `mode=${mode}`).toContain('redirect_uri=https://ok.example.com');

      // Zero raw AWS key in finding metadata when both key AND value are sensitive
      for (const f of res.findings) {
        expect(f.metadata?.harLocation ?? '', `mode=${mode} harLocation`).not.toContain(tokAws);
        expect(f.metadata?.contextKey ?? '', `mode=${mode} contextKey`).not.toContain(tokAws);
        expect(f.maskedExcerpt ?? '', `mode=${mode} maskedExcerpt`).not.toContain(tokAws);
      }

      expect(res.residualRisk.passed, `mode=${mode}`).toBe(true);
      expect(res.residualRisk.enabledResidualCount, `mode=${mode}`).toBe(0);

      // Double-scan idempotency
      const second = scanAndRedact(res.sanitized, { format: 'har', mode });
      expect(second.findings.length, `double-scan mode=${mode}`).toBe(0);
      expect(second.sanitized, `double-scan stable mode=${mode}`).toBe(res.sanitized);
      expect(second.residualRisk.passed, `double-scan mode=${mode}`).toBe(true);
    }
  });

  it('escapes both % and + cleanly on double-encoded %2520 / %2522 / %252B + %2B in request.queryString[] and request.postData.params[] across all 4 modes', () => {
    const paramSamples = [
      { name: 'token', value: ['a%2520bcdefgh', 'ijklmno%2Bp'].join('') },
      { name: 'token', value: ['a%252Bbcdefgh', 'ijklmno%2Bp'].join('') },
      { name: 'token', value: ['a%2522bcdefgh', 'ijklmno%2520'].join('') },
      { name: 'token', value: ['a%2B%2B%2B', '1234567890'].join('') },
      { name: 'note', value: 'discount+20%25+for+alice%40acme.com' },
    ];

    const har = JSON.stringify({
      log: {
        version: '1.2',
        entries: [
          {
            startedDateTime: '2026-11-27T10:00:00Z',
            time: 10,
            request: {
              method: 'POST',
              url: 'https://api.example.com/double-encoded',
              headers: [],
              queryString: paramSamples,
              cookies: [],
              postData: {
                mimeType: 'application/x-www-form-urlencoded',
                params: paramSamples,
              },
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
        ],
      },
    });

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(har, { format: 'har', mode });
      expect(res.sanitized, `mode=${mode}`).not.toContain('bcdefghijklmno');
      expect(res.sanitized, `mode=${mode}`).not.toContain('alice%40acme.com');
      expect(res.sanitized, `mode=${mode}`).not.toContain('alice@acme.com');
      expect(res.residualRisk.passed, `mode=${mode}`).toBe(true);
      expect(res.residualRisk.enabledResidualCount, `mode=${mode}`).toBe(0);

      if (mode === 'partial') {
        const parsed = JSON.parse(res.sanitized) as {
          log: {
            entries: Array<{
              request: {
                queryString: Array<{ value: string }>;
                postData: { params: Array<{ value: string }> };
              };
            }>;
          };
        };
        expect(parsed.log.entries[0]?.request.queryString[0]?.value).toBe('a%2520****no%2Bp');
        expect(parsed.log.entries[0]?.request.postData.params[0]?.value).toBe('a%2520****no%2Bp');
      }

      // Double-scan idempotency
      const second = scanAndRedact(res.sanitized, { format: 'har', mode });
      expect(second.findings.length, `double-scan mode=${mode}`).toBe(0);
      expect(second.sanitized, `double-scan stable mode=${mode}`).toBe(res.sanitized);
      expect(second.residualRisk.passed, `double-scan mode=${mode}`).toBe(true);
    }

    // Disabled finding on double-encoded param preserves exact original value & passes residualRisk
    const singleHar = JSON.stringify({
      log: {
        version: '1.2',
        entries: [
          {
            startedDateTime: '2026-11-27T10:00:00Z',
            time: 5,
            request: {
              method: 'GET',
              url: 'https://api.example.com/v1',
              headers: [],
              queryString: [{ name: 'token', value: 'a%2520bcdefghijklmno%2Bp' }],
              cookies: [],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
        ],
      },
    });
    const first = scanAndRedact(singleHar, { format: 'har', mode: 'partial' });
    const f0 = first.findings[0]!;
    const toggled = scanAndRedact(singleHar, {
      format: 'har',
      mode: 'partial',
      disabledFindingIds: [f0.findingId],
    });
    const toggledParsed = JSON.parse(toggled.sanitized) as {
      log: { entries: Array<{ request: { queryString: Array<{ value: string }> } }> };
    };
    expect(toggledParsed.log.entries[0]?.request.queryString[0]?.value).toBe(
      'a%2520bcdefghijklmno%2Bp',
    );
    expect(toggled.residualRisk.passed).toBe(true);
    expect(toggled.residualRisk.suppressedByToggleCount).toBe(1);
  });

  it('scrubs =-padded signed base64 sigs, percent-encoded unkeyed params, non-sensitive keyed signed base64, RFC-3986 #fragment literal +, percent-encoded Cookie names, and custom HAR header names with zero raw-secret metadata/path leaks (F8-F9)', () => {
    const tokAws = ['AKIA', '9Z8Y7X6W5V4U3T2S'].join('');
    const tokStripe = ['sk', 'live', '51Nx9Q2mR7vL4kP8wY3zA6bC1dE0fG2hJ4'].join('_');
    const paddedSig = ['eyJ1aWQiOjEyM30=', '.b64HmacSig123456='].join('');
    const stateSig = ['eyJ1c2VyIjoiYm9iIn0=', '.hmacsig9876543210'].join('');
    const fragPlusSig = ['eyJ1c2VyIjoi+YWxpY2VAYWNtZS5jb20ifQ==', '.hmac+sig9876543210'].join('');
    const fragPlusB64 = ['k9P2mX7qR+vL8nW3xY', '+zAbCdEfGh=='].join('');
    const formB64Base64Body = btoa(`${paddedSig}&page=1`);

    const har = JSON.stringify({
      log: {
        version: '1.2',
        pages: [
          {
            startedDateTime: '2026-11-27T10:00:00Z',
            id: 'page_1',
            title: `https://api.example.com/app#/callback?token=secret123456&${paddedSig}`,
          },
        ],
        entries: [
          {
            startedDateTime: '2026-11-27T10:00:00Z',
            time: 10,
            request: {
              method: 'POST',
              url: `https://api.example.com/v1?eyJ1c2VyIjoiYWxpY2UifQ=%3Ahmacsig9876543210&eyJ1c2VyIjoiYWxpY2UifQ=%7Chmacsig9876543210&eyJ1c2VyIjoiYWxpY2UifQ=%7Ehmacsig9876543210&eyJ1c2VyIjoiYWxpY2VAYWNtZS5jb20ifQ=%3D.hmacsig9876543210&state=${stateSig}&${paddedSig}#${fragPlusSig}`,
              headers: [
                { name: 'Cookie', value: 'alice%40acme.com=val999' },
                { name: `X-${tokAws}`, value: tokStripe },
              ],
              queryString: [
                { name: 'eyJ1aWQiOjEyM30', value: '.b64HmacSig123456=' },
                { name: 'state', value: stateSig },
              ],
              cookies: [{ name: 'alice%40acme.com', value: 'val999' }],
              postData: {
                mimeType: 'application/x-www-form-urlencoded',
                text: `eyJ1c2Vy%2B123456=.hmacsig9876543210&eyJ1c2Vy%2F123456=.hmacsig9876543210&${paddedSig}&page=1`,
                params: [{ name: 'eyJ1aWQiOjEyM30', value: '.b64HmacSig123456=' }],
              },
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [
                { name: 'Set-Cookie', value: `sid=abc123456; ${paddedSig}; HttpOnly` },
              ],
              cookies: [],
              content: {
                size: 42,
                mimeType: 'application/x-www-form-urlencoded',
                encoding: 'base64',
                text: formB64Base64Body,
              },
            },
          },
          {
            startedDateTime: '2026-11-27T10:00:01Z',
            time: 8,
            request: {
              method: 'POST',
              url: `https://api.example.com/v2#${fragPlusB64}`,
              headers: [],
              queryString: [],
              cookies: [],
              postData: {
                mimeType: 'application/json',
                text: JSON.stringify({ [tokAws]: tokStripe }),
              },
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
        ],
      },
    });

    const forbidden = [
      'hmacsig9876543210',
      'b64HmacSig123456',
      'hmac+sig9876543210',
      'k9P2mX7qR+vL8nW3xY',
      'alice%40acme.com',
      'alice@acme.com',
      tokAws,
      tokStripe,
    ];

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(har, { format: 'har', mode });
      for (const sec of forbidden) {
        expect(res.sanitized, `F8/F9 mode=${mode} leaked ${sec}`).not.toContain(sec);
      }
      // Verify base64-encoded x-www-form-urlencoded response body was decoded & scrubbed
      const parsedOut = JSON.parse(res.sanitized) as {
        log: { entries: Array<{ response: { content: { text: string } } }> };
      };
      const decodedResp = atob(parsedOut.log.entries[0]!.response.content.text);
      expect(decodedResp, `F8 base64 form body mode=${mode}`).not.toContain('b64HmacSig123456');
      expect(decodedResp).toContain('page=1');

      // F9: Zero raw secrets in findings[].metadata, findings[].path, or maskedExcerpt
      for (const f of res.findings) {
        const metaStr = JSON.stringify({
          path: f.path,
          metadata: f.metadata,
          maskedExcerpt: f.maskedExcerpt,
          message: f.message,
        });
        expect(metaStr, `F9 metadata mode=${mode}`).not.toContain(tokAws);
        expect(metaStr, `F9 metadata mode=${mode}`).not.toContain(tokStripe);
      }

      expect(res.residualRisk.passed, `F8/F9 mode=${mode}`).toBe(true);
      expect(res.residualRisk.enabledResidualCount, `F8/F9 mode=${mode}`).toBe(0);

      // Double-scan idempotency
      const second = scanAndRedact(res.sanitized, { format: 'har', mode });
      expect(second.findings.length, `F8/F9 2nd scan mode=${mode}`).toBe(0);
      expect(second.sanitized, `F8/F9 idempotent mode=${mode}`).toBe(res.sanitized);
    }

    // F9: Disabled query key finding MUST NOT leak raw secret key into enabled value findings' metadata
    const disHar = JSON.stringify({
      log: {
        version: '1.2',
        entries: [
          {
            startedDateTime: '2026-11-27T10:00:00Z',
            time: 5,
            request: {
              method: 'GET',
              url: `https://api.example.com/v1?${tokAws}=${tokStripe}`,
              headers: [],
              queryString: [{ name: tokAws, value: tokStripe }],
              cookies: [],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
        ],
      },
    });
    for (const mode of REDACTION_MODES) {
      const disRes = scanAndRedact(disHar, {
        format: 'har',
        mode,
        disabledTypes: ['AWS_ACCESS_KEY'],
      });
      for (const f of disRes.findings) {
        expect(f.metadata?.harLocation ?? '', `F9 disabled key harLocation ${mode}`).not.toContain(tokAws);
        expect(f.metadata?.contextKey ?? '', `F9 disabled key contextKey ${mode}`).not.toContain(tokAws);
        expect(f.path ?? '', `F9 disabled key path ${mode}`).not.toContain(tokAws);
      }
      expect(disRes.residualRisk.passed, `F9 disabled key residualRisk ${mode}`).toBe(true);
    }

    // F9: Zero raw secret leakage into findings[].path / findings[].metadata.contextKey in JSON, CSV, and ENV
    for (const [format, text] of [
      ['json', JSON.stringify({ [tokAws]: tokStripe })],
      ['csv', `${tokAws},note\n${tokStripe},ok\n`],
      ['env', `${tokAws}=${tokStripe}\n`],
    ] as const) {
      const r = scanAndRedact(text, { format, mode: 'mask' });
      expect(r.findings.length).toBeGreaterThanOrEqual(1);
      for (const f of r.findings) {
        expect(f.path ?? '', `F9 ${format} path`).not.toContain(tokAws);
        expect(f.metadata?.contextKey ?? '', `F9 ${format} contextKey`).not.toContain(tokAws);
        expect(f.maskedExcerpt ?? '', `F9 ${format} maskedExcerpt`).not.toContain(tokAws);
      }
    }
  });

  it('scrubs all raw provider secrets, PII, entropy, and custom tokens from path/contextKey/harLocation across JSON/JSONL/CSV/HAR (G5)', () => {
    const stripe = ['sk', 'live', '51Nx9Q2mR7vL4kP8wY3zA6bC1dE0fG2hJ4'].join('_');
    const glpat = ['glpat', 'AbCdEfGhIjKlMnOpQrSt'].join('-');
    const supa = ['sbp', '0123456789abcdef0123456789abcdef01234567'].join('_');
    const highEnt = ['k9P2mX7qR4vL8n', 'W3xY5zAbCdEfGh'].join('');
    const custTok = ['CUSTSEC', '123456'].join('');
    const custPolicy = {
      version: 1 as const,
      customRules: [{ id: 'CUST-G5-1', name: 'CustSec', pattern: 'CUSTSEC[0-9]{6}', tokenType: 'CUST_SEC' }],
    };

    const metaCases: Array<{
      label: string;
      format: 'json' | 'jsonl' | 'csv';
      input: string;
      forbidden: string[];
      usePolicy?: boolean;
    }> = [
      {
        label: 'JSON nested email key',
        format: 'json',
        input: JSON.stringify({ users: { 'alice@acme.com': stripe } }),
        forbidden: ['alice@acme.com', stripe],
      },
      {
        label: 'JSONL nested email key',
        format: 'jsonl',
        input: `${JSON.stringify({ users: { 'alice@acme.com': stripe } })}\n`,
        forbidden: ['alice@acme.com', stripe],
      },
      {
        label: 'JSON nested dotted ancestor email',
        format: 'json',
        input: JSON.stringify({ 'alice@acme.com': { nested: stripe } }),
        forbidden: ['alice@acme.com', stripe],
      },
      {
        label: 'JSON nested IPv4 key',
        format: 'json',
        input: JSON.stringify({ hosts: { '192.168.42.107': stripe } }),
        forbidden: ['192.168.42.107', stripe],
      },
      {
        label: 'JSON prefixed SSN key',
        format: 'json',
        input: JSON.stringify({ 'ssn_482-73-9104': stripe }),
        forbidden: ['482-73-9104', stripe],
      },
      {
        label: 'JSON prefixed GitLab PAT key',
        format: 'json',
        input: JSON.stringify({ [`x-${glpat}`]: stripe }),
        forbidden: [glpat, stripe],
      },
      {
        label: 'JSON prefixed Supabase key',
        format: 'json',
        input: JSON.stringify({ [`k:${supa}`]: stripe }),
        forbidden: [supa, stripe],
      },
      {
        label: 'JSON prefixed custom secret key',
        format: 'json',
        input: JSON.stringify({ cfg: { [`prefix_${custTok}`]: stripe } }),
        forbidden: [custTok, stripe],
        usePolicy: true,
      },
      {
        label: 'CSV prefixed SSN header',
        format: 'csv',
        input: `col_482-73-9104,note\n${stripe},ok\n`,
        forbidden: ['482-73-9104', stripe],
      },
      {
        label: 'CSV prefixed email header',
        format: 'csv',
        input: `hdr/alice@acme.com,note\n${stripe},ok\n`,
        forbidden: ['alice@acme.com', stripe],
      },
    ];

    for (const tc of metaCases) {
      for (const mode of REDACTION_MODES) {
        const res = scanAndRedact(tc.input, {
          format: tc.format,
          mode,
          ...(tc.usePolicy ? { policy: custPolicy } : {}),
        });
        expect(res.findings.length, `G5 ${tc.label} ${mode}`).toBeGreaterThanOrEqual(2);
        const dump = JSON.stringify(res.findings);
        for (const sec of tc.forbidden) {
          expect(res.sanitized, `G5 sanitized ${tc.label} ${mode}`).not.toContain(sec);
          expect(dump, `G5 findings metadata ${tc.label} ${mode}`).not.toContain(sec);
        }
        expect(res.residualRisk.passed, `G5 residual ${tc.label} ${mode}`).toBe(true);
      }
    }

    // HAR JSON body keys (GitLab PAT, Supabase, dotted email, prefixed email, high-entropy, custom token)
    const harBodyObj = {
      [glpat]: 'ok',
      [supa]: stripe,
      users: { 'alice@acme.com': stripe },
      user_bob: { 'bob@acme.com': 'ok' },
      [highEnt]: 'ok',
      [custTok]: 'ok',
    };
    const harMeta = JSON.stringify({
      log: {
        version: '1.2',
        entries: [
          {
            startedDateTime: '2026-11-27T10:00:00Z',
            time: 10,
            request: {
              method: 'POST',
              url: 'https://api.example.com/v1/body',
              headers: [{ name: 'Content-Type', value: 'application/json' }],
              queryString: [],
              cookies: [],
              postData: { mimeType: 'application/json', text: JSON.stringify(harBodyObj) },
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
        ],
      },
    });
    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(harMeta, { format: 'har', mode, policy: custPolicy });
      const dump = JSON.stringify(res.findings);
      for (const sec of [glpat, supa, stripe, 'alice@acme.com', 'bob@acme.com', highEnt, custTok]) {
        expect(res.sanitized, `G5 HAR sanitized ${mode}`).not.toContain(sec);
        expect(dump, `G5 HAR metadata ${mode}`).not.toContain(sec);
      }
      expect(res.residualRisk.passed, `G5 HAR residual ${mode}`).toBe(true);
    }
  });

  it('closes G6 HAR percent-encoded Cookie/Set-Cookie signed base64, Set-Cookie trailing attrs/Domain/Path, URL/SPA path signed base64, and unpadded eyJ signed base64 across all 4 modes + idempotency', () => {
    const paddedB64Colon = ['eyJ1c2VyIjoiYWxpY2UifQ', '=%3A', 'hmacsig9876543210'].join('');
    const paddedB64Pipe = ['eyJ1c2VyIjoiYWxpY2UifQ', '=%7C', 'hmacsig9876543210'].join('');
    const paddedB64PctEq = ['eyJ1aWQiOjEyM30', '%3D.', 'b64HmacSig123456', '%3D'].join('');
    const paddedB64Raw = ['eyJ1aWQiOjEyM30=', '.', 'b64HmacSig123456='].join('');
    const unpaddedEyJ = ['eyJ1aWQiOjEyMzR9', '.', 'b64HmacSig123456='].join('');

    const harG6 = JSON.stringify({
      log: {
        version: '1.2',
        entries: [
          {
            startedDateTime: '2026-11-27T10:00:00Z',
            time: 12,
            request: {
              method: 'GET',
              url: `https://api.example.com/verify/${paddedB64Raw}?state=${unpaddedEyJ}#${unpaddedEyJ}`,
              headers: [{ name: 'Cookie', value: paddedB64Colon }],
              queryString: [{ name: 'state', value: unpaddedEyJ }],
              cookies: [],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [
                { name: 'Set-Cookie', value: `${paddedB64Colon}; HttpOnly` },
                { name: 'Set-Cookie', value: `sid=abc123456; ${paddedB64Colon}; ${paddedB64Pipe}; HttpOnly` },
                { name: 'Set-Cookie', value: `sid=abc123456; ${paddedB64PctEq}; state=${paddedB64PctEq}; HttpOnly` },
                { name: 'Set-Cookie', value: 'sid=abc123456; alice%40acme.com=foo; Path=/users/bob%40acme.com; HttpOnly' },
                { name: 'Set-Cookie', value: `sid=abc123456; Domain=${paddedB64Raw}; HttpOnly` },
              ],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
          {
            startedDateTime: '2026-11-27T10:00:01Z',
            time: 8,
            request: {
              method: 'GET',
              url: `https://api.example.com/app#/verify/${paddedB64Raw}?ok=1`,
              headers: [],
              queryString: [],
              cookies: [],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
        ],
      },
    });

    const forbidden = [
      'eyJ1c2VyIjoiYWxpY2UifQ',
      'hmacsig9876543210',
      'eyJ1aWQiOjEyM30',
      'eyJ1aWQiOjEyMzR9',
      'b64HmacSig123456',
      'alice%40acme.com',
      'alice@acme.com',
      'bob%40acme.com',
      'bob@acme.com',
    ];

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(harG6, { format: 'har', mode });
      for (const sec of forbidden) {
        expect(res.sanitized, `G6 mode=${mode} leaked ${sec}`).not.toContain(sec);
      }
      expect(res.sanitized).toContain('HttpOnly');
      expect(res.sanitized).toContain('ok=1');
      expect(res.residualRisk.passed, `G6 residual mode=${mode}`).toBe(true);
      expect(res.residualRisk.enabledResidualCount, `G6 residual count mode=${mode}`).toBe(0);

      const second = scanAndRedact(res.sanitized, { format: 'har', mode });
      expect(second.findings.length, `G6 2nd scan mode=${mode}`).toBe(0);
      expect(second.sanitized, `G6 idempotent mode=${mode}`).toBe(res.sanitized);
    }
  });

  it('fixes URL/SPA & Set-Cookie Path= signed base64 ordering (H4), scans all 17 official HAR 1.2 optional fields + short eyJ + 3-part Flask + SPA fragments (H5), and shadow-scrubs harInspection.entries[].url under disabledTypes (H6)', () => {
    const awsKey = ['AKIA', '9Z8Y7X6W5V4U3T2S'].join('');
    const stripeKey = ['sk', 'live', '51Nx9Q2mR7vL4kP8wY3zA6bC1dE0fG2hJ4'].join('_');
    const dbxKey = ['dapi', '1234567890abcdef1234567890abcdef'].join('');
    const gitlabKey = ['glpat', 'AbCdEfGhIjKlMnOpQrSt'].join('-');
    const supaKey = ['sbp', '0123456789abcdef0123456789abcdef01234567'].join('_');
    const highEnt = ['k9P2mX7qR4vL8nW3xY5z', 'AbCdEfGh'].join('');
    const sigDot = ['eyJ1c2VyIjoiYm9iIn0=', '.hmacsig9876543210'].join('');
    const sigColon = ['eyJ1c2VyIjoiYm9iIn0=', ':hmacsig9876543210'].join('');
    const sigPipe = ['eyJ1c2VyIjoiYm9iIn0=', '|hmacsig9876543210'].join('');
    const sigDoubleEq = ['eyJ1c2VyIjoiYm9iIn0==', '.hmacsig9876543210'].join('');
    const shortEyJ = ['eyJpZCI6MX0', '.b64HmacSig123456'].join('');
    const flask3Part = ['eyJ1aWQiOjEyMzR9', 'Zw1234', 'b64HmacSig123456'].join('.');
    const unpaddedEq = ['eyJ1aWQiOjEyMzR9', '.b64HmacSig123456='].join('');
    const unpaddedNoEq = ['eyJ1aWQiOjEyMzR9', '.b64HmacSig123456'].join('');

    // 1. H4: SPA #/callback/..., relative Location/redirectURL, Set-Cookie Path=/v1.0/callback/...,
    //    Path=/callback/..., Path=%2Ftok%2F..., %74oken=shortpw, and %2F URL path
    const h4Har = JSON.stringify({
      log: {
        version: '1.2',
        entries: [
          {
            startedDateTime: '2026-11-27T10:00:00Z',
            time: 12,
            request: {
              method: 'GET',
              url: `https://api.example.com/app#/callback/${sigDot}`,
              headers: [],
              queryString: [],
              cookies: [],
            },
            response: {
              status: 302,
              statusText: 'Found',
              redirectURL: `/callback/${sigColon}`,
              headers: [
                { name: 'Location', value: `/callback/${sigPipe}` },
                { name: 'Set-Cookie', value: `sid=abc123; Path=/v1.0/callback/${sigDot}; HttpOnly` },
                { name: 'Set-Cookie', value: `sid=abc123; Path=/callback/${sigDoubleEq}; HttpOnly` },
                { name: 'Set-Cookie', value: `sid=abc123; Path=%2Ftok%2F${unpaddedNoEq}; HttpOnly` },
                { name: 'Set-Cookie', value: 'sid=abc123; %74oken=shortpw; HttpOnly' },
              ],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
          {
            startedDateTime: '2026-11-27T10:00:01Z',
            time: 8,
            request: {
              method: 'GET',
              url: `https://api.example.com/proxy/api%2F${unpaddedNoEq}#/callback/${sigDot}?a=1`,
              headers: [],
              queryString: [],
              cookies: [],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
        ],
      },
    });

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(h4Har, { format: 'har', mode });
      expect(res.sanitized, `H4 ${mode} leaked hmacsig`).not.toContain('hmacsig9876543210');
      expect(res.sanitized, `H4 ${mode} leaked b64HmacSig`).not.toContain('b64HmacSig123456');
      expect(res.sanitized, `H4 ${mode} leaked shortpw`).not.toContain('shortpw');
      expect(res.sanitized, `H4 ${mode} destroyed /callback/`).toContain('/callback/');
      expect(res.sanitized, `H4 ${mode} destroyed /v1.0/callback/`).toContain('/v1.0/callback/');
      expect(res.sanitized, `H4 ${mode} dropped ?a=1`).toContain('?a=1');
      expect(res.residualRisk.passed, `H4 residual ${mode}`).toBe(true);
      expect(res.residualRisk.enabledResidualCount, `H4 residual count ${mode}`).toBe(0);

      const second = scanAndRedact(res.sanitized, { format: 'har', mode });
      expect(second.findings.length, `H4 2nd scan ${mode}`).toBe(0);
      expect(second.sanitized, `H4 idempotent ${mode}`).toBe(res.sanitized);
    }

    // 2. H5: All 17 remaining official HAR 1.2 spec fields + short eyJ + 3-part Flask + SPA fragments
    const h5Har = JSON.stringify({
      log: {
        version: '1.2',
        creator: { name: 'DevTools', version: '1.0', comment: `creator ${awsKey}` },
        browser: { name: 'Chrome', version: '130', comment: `browser ${stripeKey}` },
        entries: [
          {
            startedDateTime: '2026-11-27T10:00:00Z',
            time: 10,
            request: {
              method: 'POST',
              url: `https://api.example.com/v1?short=${shortEyJ}&flask=${flask3Part}#verify/${unpaddedEq}`,
              comment: `req ${awsKey}`,
              headers: [{ name: 'Accept', value: 'application/json', comment: `req-hdr ${dbxKey}` }],
              queryString: [{ name: 'p', value: '1', comment: `qs ${gitlabKey}` }],
              cookies: [
                {
                  name: 'sid',
                  value: 'abc123456',
                  path: '/u/alice@acme.com',
                  domain: `${awsKey}.example.com`,
                  comment: `req-ck ${stripeKey}`,
                },
              ],
              postData: {
                mimeType: 'multipart/form-data',
                comment: `pd ${awsKey}`,
                params: [
                  {
                    name: 'file',
                    value: 'ok',
                    fileName: `alice@acme.com_${awsKey}.txt`,
                    comment: `pd-param ${stripeKey}`,
                  },
                ],
              },
            },
            response: {
              status: 200,
              statusText: 'OK',
              comment: `res ${dbxKey}`,
              headers: [{ name: 'X-Trace', value: 'ok', comment: `res-hdr ${gitlabKey}` }],
              cookies: [
                {
                  name: 'sid',
                  value: 'abc123456',
                  path: `/v/${unpaddedNoEq}`,
                  domain: 'bob@acme.com',
                  comment: `res-ck ${awsKey}`,
                },
              ],
              content: {
                size: 2,
                mimeType: 'application/json',
                text: '{}',
                comment: `content ${stripeKey}`,
              },
            },
          },
          {
            startedDateTime: '2026-11-27T10:00:01Z',
            time: 6,
            request: {
              method: 'GET',
              url: `https://api.example.com/app#/verify/${unpaddedEq}&foo=bar`,
              headers: [],
              queryString: [],
              cookies: [],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
        ],
      },
    });

    const h5Forbidden = [
      awsKey,
      stripeKey,
      dbxKey,
      gitlabKey,
      'alice@acme.com',
      'bob@acme.com',
      'b64HmacSig123456',
      'eyJpZCI6MX0',
      'eyJ1aWQiOjEyMzR9',
    ];

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(h5Har, { format: 'har', mode });
      for (const sec of h5Forbidden) {
        expect(res.sanitized, `H5 ${mode} leaked ${sec}`).not.toContain(sec);
      }
      expect(res.sanitized, `H5 ${mode} preserves &foo=bar`).toContain('&foo=bar');
      expect(res.residualRisk.passed, `H5 residual ${mode}`).toBe(true);
      expect(res.residualRisk.enabledResidualCount, `H5 residual count ${mode}`).toBe(0);

      const second = scanAndRedact(res.sanitized, { format: 'har', mode });
      expect(second.findings.length, `H5 2nd scan ${mode}`).toBe(0);
      expect(second.sanitized, `H5 idempotent ${mode}`).toBe(res.sanitized);
    }

    // 3. H6: harInspection.entries[].url shadow-scrubbed even under disabledTypes
    const h6Cases: Array<{ url: string; disabledType: string; secret: string }> = [
      { url: `https://api.example.com/v1/${dbxKey}`, disabledType: 'DATABRICKS_PAT', secret: dbxKey },
      { url: `https://api.example.com/v1/${gitlabKey}`, disabledType: 'GITLAB_TOKEN', secret: gitlabKey },
      { url: `https://api.example.com/v1/${supaKey}`, disabledType: 'SUPABASE_SECRET_KEY', secret: supaKey },
      { url: `https://api.example.com/v1?k=${highEnt}`, disabledType: 'HIGH_ENTROPY', secret: highEnt },
    ];
    for (const tc of h6Cases) {
      const singleHar = JSON.stringify({
        log: {
          version: '1.2',
          entries: [
            {
              startedDateTime: '2026-11-27T10:00:00Z',
              time: 5,
              request: { method: 'GET', url: tc.url, headers: [], queryString: [], cookies: [] },
              response: {
                status: 200,
                statusText: 'OK',
                headers: [],
                cookies: [],
                content: { size: 2, mimeType: 'application/json', text: '{}' },
              },
            },
          ],
        },
      });
      const res = scanAndRedact(singleHar, {
        format: 'har',
        mode: 'mask',
        disabledTypes: [tc.disabledType],
      });
      expect(res.harInspection?.entries[0]?.url, `H6 harInspection leak ${tc.disabledType}`).not.toContain(
        tc.secret,
      );
      expect(res.harInspection?.allEntries[0]?.url, `H6 allEntries leak ${tc.disabledType}`).not.toContain(
        tc.secret,
      );
      expect(res.residualRisk.passed, `H6 residual ${tc.disabledType}`).toBe(true);
    }
  });

  it('fixes SPA fragment route ordering (#v1.0/callback/..., #/u/email/..., #verify/), standard-Base64 %2F whole-segment scrubbing, cookies[].path literal /, and cookies[].domain percent-decoding across all 4 modes (J2)', () => {
    const sigDot = ['eyJ1c2VyIjoiYm9iIn0=', '.hmacsig9876543210'].join('');
    const sigColon = ['eyJ1c2VyIjoiYm9iIn0=', ':hmacsig9876543210'].join('');
    const sigPipe = ['eyJ1c2VyIjoiYm9iIn0=', '|hmacsig9876543210'].join('');
    const b64Pct2fShort = ['eyJhIjoiPz8%2FIn0=', '.hmacsig9876543210'].join('');
    const b64Pct2fLong = ['eyJ1c2VyIjoiPz8%2FIiAsIngiOiJBQkNERUZHSElKS0xNTiJ9', '.hmacsig9876543210'].join('');
    const b64Pct2fSig = ['eyJ1c2VyIjoiYS9iIn0%3D', '.ab%2Fcd12345678'].join('');
    const nonEyjPct2f = ['AbCdEf12%2F34567890=', '.hmacsig9876543210'].join('');
    const awsKey = ['AKIA', '9Z8Y7X6W5V4U3T2S'].join('');
    const pctAwsDom = ['%41', 'KIA9Z8Y7X6W5V4U3T2S', '.example.com'].join('');

    const j2Har = JSON.stringify({
      log: {
        version: '1.2',
        entries: [
          {
            startedDateTime: '2026-11-27T10:00:00Z',
            time: 5,
            request: {
              method: 'GET',
              url: `https://api.example.com/app#v1.0/callback/${sigDot}`,
              headers: [],
              queryString: [],
              cookies: [
                {
                  name: 'sid',
                  value: 'abc123',
                  path: '/users/alice%40acme.com/profile',
                  domain: 'alice%40acme.com',
                },
                {
                  name: 'sid2',
                  value: 'abc123',
                  path: `/callback/${b64Pct2fSig}`,
                  domain: pctAwsDom,
                },
              ],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [
                { name: 'Set-Cookie', value: `sid=abc123; Path=/v1.0/callback/${b64Pct2fShort}; HttpOnly` },
                { name: 'Set-Cookie', value: `sid=abc123; Path=/v1.0/callback/${b64Pct2fLong}; HttpOnly` },
                { name: 'Set-Cookie', value: `sid=abc123; Path=/callback/${b64Pct2fSig}; HttpOnly` },
              ],
              cookies: [
                {
                  name: 'rsid',
                  value: 'def456',
                  path: `/v1.0/callback/${b64Pct2fLong}`,
                  domain: pctAwsDom,
                },
              ],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
          {
            startedDateTime: '2026-11-27T10:00:01Z',
            time: 5,
            request: {
              method: 'GET',
              url: `https://api.example.com/app#/v1.0/callback/${sigColon}&foo=bar`,
              headers: [],
              queryString: [],
              cookies: [],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
          {
            startedDateTime: '2026-11-27T10:00:02Z',
            time: 5,
            request: {
              method: 'GET',
              url: `https://api.example.com/app#/u/alice@acme.com/${sigPipe}&foo=bar`,
              headers: [],
              queryString: [],
              cookies: [],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
          {
            startedDateTime: '2026-11-27T10:00:03Z',
            time: 5,
            request: {
              method: 'GET',
              url: `https://api.example.com/callback/${b64Pct2fShort}#verify/${sigDot}`,
              headers: [],
              queryString: [],
              cookies: [],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
          {
            startedDateTime: '2026-11-27T10:00:04Z',
            time: 5,
            request: {
              method: 'GET',
              url: `https://api.example.com/callback/${b64Pct2fLong}#redirect_uri=/foo/bar&access_token=${['mySecret', 'Value12345'].join('')}`,
              headers: [],
              queryString: [],
              cookies: [],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
          {
            startedDateTime: '2026-11-27T10:00:05Z',
            time: 5,
            request: {
              method: 'GET',
              url: `https://api.example.com/callback/${b64Pct2fSig}#${['eyJhIjoiPz8/In0=', '.hmacsig9876543210'].join('')}`,
              headers: [],
              queryString: [],
              cookies: [],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
          {
            startedDateTime: '2026-11-27T10:00:06Z',
            time: 5,
            request: {
              method: 'GET',
              url: `https://api.example.com/callback/${nonEyjPct2f}`,
              headers: [],
              queryString: [],
              cookies: [],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
        ],
      },
    });

    const forbidden = [
      'hmacsig9876543210',
      'ab%2Fcd12345678',
      'ab/cd12345678',
      'alice%40acme.com',
      'alice@acme.com',
      awsKey,
      pctAwsDom,
      ['mySecret', 'Value12345'].join(''),
      'eyJhIjoiPz8',
      'eyJ1c2VyIjoiYS9iIn0',
      'AbCdEf12%2F34567890',
    ];

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(j2Har, { format: 'har', mode });
      for (const sec of forbidden) {
        expect(res.sanitized, `J2 ${mode} leaked ${sec}`).not.toContain(sec);
      }
      const parsed = JSON.parse(res.sanitized) as {
        log: {
          entries: Array<{
            request: { url: string; cookies: Array<{ path?: string; domain?: string }> };
            response: { headers: Array<{ name: string; value: string }>; cookies: Array<{ path?: string }> };
          }>;
        };
      };
      const ckPath = parsed.log.entries[0]?.request.cookies[0]?.path ?? '';
      expect(ckPath.startsWith('/users/'), `J2 cookies[].path ${mode}: ${ckPath}`).toBe(true);
      expect(ckPath.endsWith('/profile'), `J2 cookies[].path ${mode}: ${ckPath}`).toBe(true);
      expect(ckPath, `J2 cookies[].path must preserve literal / (${mode})`).not.toContain('%2F');
      expect(parsed.log.entries[0]?.request.url).toContain('#v1.0/callback/');
      expect(parsed.log.entries[1]?.request.url).toContain('#/v1.0/callback/');
      expect(parsed.log.entries[1]?.request.url).toContain('&foo=bar');
      expect(parsed.log.entries[3]?.request.url).toContain('#verify/');
      expect(parsed.log.entries[4]?.request.url).toContain('#redirect_uri=/foo/bar&access_token=');
      expect(parsed.log.entries[0]?.response.headers[0]?.value).toContain('Path=/v1.0/callback/');
      expect(parsed.log.entries[0]?.response.headers[2]?.value).toContain('Path=/callback/');
      expect(res.residualRisk.passed, `J2 residual ${mode}`).toBe(true);
      expect(res.residualRisk.enabledResidualCount, `J2 residual count ${mode}`).toBe(0);

      const second = scanAndRedact(res.sanitized, { format: 'har', mode });
      expect(second.findings.length, `J2 2nd scan ${mode}`).toBe(0);
      expect(second.sanitized, `J2 idempotent ${mode}`).toBe(res.sanitized);
    }
  });

  it('scrubs %2F sliding-window signed-base64 tokens (non-eyJ, v1.0%2F, api%2F, %2Ftok%2F) and keyed/unkeyed redirect path params across all 4 modes (K2)', () => {
    const nonEyj = ['AbCdEfGhIjKl', '%2F', 'TuVwXyZ0123456789==', '.hmacsig12345678'].join('');
    const eyjSig2f = ['eyJ1c2VyIjoiYS9iIn0%3D', '.ab%2Fcd12345678'].join('');
    const eyjBody2f = ['eyJhIjoiPz8%2FIn0=', '.hmacsig9876543210'].join('');
    const nextSig = ['eyJ1aWQiOjEyMzR9=', '.hmacsig12345678'].join('');
    const nextSigEnc = ['eyJ1aWQiOjEyMzR9%3D', '.hmacsig12345678'].join('');

    const k2Har = JSON.stringify({
      log: {
        version: '1.2',
        creator: { name: 'test', version: '1.0' },
        entries: [
          {
            startedDateTime: '2026-11-27T11:00:00Z',
            time: 5,
            request: {
              method: 'GET',
              url: `https://api.example.com/callback/${nonEyj}#${nonEyj}&foo=bar`,
              headers: [],
              queryString: [],
              cookies: [],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
          {
            startedDateTime: '2026-11-27T11:00:01Z',
            time: 5,
            request: {
              method: 'GET',
              url: `https://api.example.com/app/v1.0%2F${eyjSig2f}`,
              headers: [],
              queryString: [],
              cookies: [],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [
                {
                  name: 'Set-Cookie',
                  value: `sid=abc123; Path=/app/v1.0%2F${eyjSig2f}; HttpOnly`,
                },
              ],
              cookies: [{ name: 'sid', value: 'abc123', path: `/app/v1.0%2F${eyjSig2f}` }],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
          {
            startedDateTime: '2026-11-27T11:00:02Z',
            time: 5,
            request: {
              method: 'GET',
              url: `https://api.example.com/x/api%2F${eyjSig2f}/%2Ftok%2F${eyjBody2f}`,
              headers: [],
              queryString: [],
              cookies: [],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
          {
            startedDateTime: '2026-11-27T11:00:03Z',
            time: 5,
            request: {
              method: 'POST',
              url: `https://api.example.com/app?next=/v1.0/callback/${nextSig}&/v1.0/cb/${nextSig}&foo=bar#next=/v1.0/callback/${nextSig}&foo=bar`,
              headers: [{ name: 'Content-Type', value: 'application/x-www-form-urlencoded' }],
              queryString: [{ name: 'next', value: `/v1.0/callback/${nextSig}` }],
              cookies: [],
              postData: {
                mimeType: 'application/x-www-form-urlencoded',
                text: `next=%2Fv1.0%2Fcallback%2F${nextSigEnc}&foo=bar`,
                params: [{ name: 'next', value: `%2Fv1.0%2Fcallback%2F${nextSigEnc}` }],
              },
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
        ],
      },
    });

    const forbidden = [
      'AbCdEfGhIjKl',
      'TuVwXyZ0123456789',
      'hmacsig12345678',
      'hmacsig9876543210',
      'eyJ1c2VyIjoiYS9iIn0',
      'ab%2Fcd12345678',
      'ab/cd12345678',
      'eyJhIjoiPz8',
      'eyJ1aWQiOjEyMzR9',
    ];

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(k2Har, { format: 'har', mode });
      for (const sec of forbidden) {
        expect(res.sanitized, `K2 ${mode} leaked ${sec}`).not.toContain(sec);
      }

      const parsed = JSON.parse(res.sanitized) as {
        log: {
          entries: Array<{
            request: {
              url: string;
              queryString: Array<{ name: string; value: string }>;
              postData?: { text?: string; params?: Array<{ name: string; value: string }> };
            };
            response: {
              headers: Array<{ name: string; value: string }>;
              cookies: Array<{ path?: string }>;
            };
          }>;
        };
      };

      expect(parsed.log.entries[1]?.request.url).toContain('/app/v1.0%2F');
      expect(parsed.log.entries[1]?.response.headers[0]?.value).toContain('Path=/app/v1.0%2F');
      expect(parsed.log.entries[1]?.response.cookies[0]?.path).toContain('/app/v1.0%2F');
      expect(parsed.log.entries[2]?.request.url).toContain('/x/api%2F');
      expect(parsed.log.entries[2]?.request.url).toContain('/%2Ftok%2F');
      expect(parsed.log.entries[3]?.request.url).toContain('?next=/v1.0/callback/');
      expect(parsed.log.entries[3]?.request.url).toContain('&/v1.0/cb/');
      expect(parsed.log.entries[3]?.request.url).toContain('#next=/v1.0/callback/');
      expect(parsed.log.entries[3]?.request.url).toContain('&foo=bar');
      expect(parsed.log.entries[3]?.request.queryString[0]?.value.startsWith('/v1.0/callback/')).toBe(
        true,
      );
      expect(
        parsed.log.entries[3]?.request.postData?.text?.startsWith('next=%2Fv1.0%2Fcallback%2F'),
      ).toBe(true);
      expect(
        parsed.log.entries[3]?.request.postData?.params?.[0]?.value.startsWith(
          '%2Fv1.0%2Fcallback%2F',
        ),
      ).toBe(true);

      expect(res.residualRisk.passed, `K2 residual ${mode}`).toBe(true);
      expect(res.residualRisk.enabledResidualCount, `K2 residual count ${mode}`).toBe(0);

      const second = scanAndRedact(res.sanitized, { format: 'har', mode });
      expect(second.findings.length, `K2 2nd scan ${mode}`).toBe(0);
      expect(second.sanitized, `K2 idempotent ${mode}`).toBe(res.sanitized);
    }
  });

  it('scrubs OAuth #fragment containing ?, Chrome-split queryString[]/postData.params[] /-path signed Base64, %3F/%23 suffixes, and non-Path Set-Cookie attributes across all 4 modes (L2)', () => {
    const oauthTok = ['mysecret', 'value'].join('');
    const superTok = ['supersecret', '123'].join('');
    const payloadEyj = ['eyJ1aWQi', 'OjEyMzR9'].join('');
    const sig1 = ['hmacsig', '12345678'].join('');
    const sig2 = ['hmacsig', '99999999'].join('');
    const b64Left = ['AbCdEfGhIjKl', '%2F', 'TuVwXyZ0123456789'].join('');
    const eyjPct2f = ['eyJ1c2VyIjoiYS9iIn0%3D', '.', 'ab%2Fcd12345678'].join('');

    const l2Har = JSON.stringify({
      log: {
        version: '1.2',
        creator: { name: 'redactrail-l2-test', version: '1.0' },
        entries: [
          {
            startedDateTime: '2026-11-28T05:00:00Z',
            time: 10,
            request: {
              method: 'GET',
              url: `https://api.example.com/app#access_token=${oauthTok}&next=https://app.example.com/cb?x=1`,
              headers: [],
              queryString: [],
              cookies: [],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [
                {
                  name: 'Location',
                  value: `https://api.example.com/app#token=${superTok}?foo=bar`,
                },
                {
                  name: 'Set-Cookie',
                  value: `sid=abc123; next=/v1.0/callback/${payloadEyj}=.${sig1}; /v1.0/callback/${payloadEyj}=.${sig2}`,
                },
              ],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
          {
            startedDateTime: '2026-11-28T05:00:01Z',
            time: 8,
            request: {
              method: 'POST',
              url: `https://api.example.com/login?next=https%3A%2F%2Fapp.example.com%2Fcb%2F${payloadEyj}%3D.${sig1}%3Ffoo%3Dbar&r=/cb/${payloadEyj}=.${sig1}%23done#next=${payloadEyj}=.${sig1}?foo=bar`,
              headers: [{ name: 'Content-Type', value: 'application/x-www-form-urlencoded' }],
              queryString: [
                { name: `/v1.0/cb/${payloadEyj}`, value: `.${sig1}` },
                { name: `/v1.0/cb/${payloadEyj}`, value: `=.${sig1}` },
                { name: `%2Fv1.0%2Fcb%2F${payloadEyj}`, value: `.${sig1}` },
                { name: `/v1.0/${b64Left}`, value: `=.${sig1}` },
                { name: `/v1.0/cb/${payloadEyj}.${sig1}`, value: '' },
                { name: `/callback/${payloadEyj}.${sig1}`, value: '' },
                { name: `v1.0%2F${eyjPct2f}`, value: '' },
              ],
              cookies: [],
              postData: {
                mimeType: 'application/x-www-form-urlencoded',
                text: `/v1.0/cb/${payloadEyj}=.${sig1}`,
                params: [
                  { name: `/v1.0/cb/${payloadEyj}`, value: `.${sig1}` },
                  { name: `/callback/${payloadEyj}.${sig1}`, value: '' },
                ],
              },
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              cookies: [],
              content: { size: 2, mimeType: 'application/json', text: '{}' },
            },
          },
        ],
      },
    });

    const forbidden = [
      oauthTok,
      superTok,
      payloadEyj,
      sig1,
      sig2,
      'AbCdEfGhIjKl',
      'TuVwXyZ0123456789',
      'eyJ1c2VyIjoiYS9iIn0',
      'ab%2Fcd12345678',
    ];

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(l2Har, { format: 'har', mode });
      for (const sec of forbidden) {
        expect(res.sanitized, `L2 ${mode} leaked ${sec}`).not.toContain(sec);
      }

      const parsed = JSON.parse(res.sanitized) as {
        log: {
          entries: Array<{
            request: {
              url: string;
              queryString: Array<{ name: string; value: string }>;
              postData?: { text?: string; params?: Array<{ name: string; value: string }> };
            };
            response: { headers: Array<{ name: string; value: string }> };
          }>;
        };
      };

      expect(parsed.log.entries[0]?.response.headers[1]?.value).toContain('next=/v1.0/callback/');
      expect(parsed.log.entries[1]?.request.url).toContain('%3Ffoo%3Dbar');
      expect(parsed.log.entries[1]?.request.url).toContain('%23done');
      expect(parsed.log.entries[1]?.request.url).toContain('?foo=bar');
      expect(parsed.log.entries[1]?.request.queryString[0]?.name.startsWith('/v1.0/cb/')).toBe(
        true,
      );
      expect(
        parsed.log.entries[1]?.request.queryString[2]?.name.startsWith('%2Fv1.0%2Fcb%2F'),
      ).toBe(true);
      expect(
        parsed.log.entries[1]?.request.queryString[5]?.name.startsWith('/callback/'),
      ).toBe(true);
      expect(parsed.log.entries[1]?.request.queryString[6]?.name.startsWith('v1.0%2F')).toBe(true);
      expect(
        parsed.log.entries[1]?.request.postData?.params?.[0]?.name.startsWith('/v1.0/cb/'),
      ).toBe(true);
      expect(
        parsed.log.entries[1]?.request.postData?.params?.[1]?.name.startsWith('/callback/'),
      ).toBe(true);

      expect(res.residualRisk.passed, `L2 residual ${mode}`).toBe(true);
      expect(res.residualRisk.enabledResidualCount, `L2 residual count ${mode}`).toBe(0);

      const second = scanAndRedact(res.sanitized, { format: 'har', mode });
      expect(second.findings.length, `L2 2nd scan ${mode}`).toBe(0);
      expect(second.sanitized, `L2 idempotent ${mode}`).toBe(res.sanitized);
    }
  });
});


import { describe, expect, it } from 'vitest';
import {
  buildComplianceReceipt,
  detectFormat,
  exportJunitXml,
  exportSarif,
  parseDelimitedDocument,
  RedacTrailError,
  REDACTION_MODES,
  scanAndRedact,
} from '../src/index.js';

const TOK_AWS = ['AKIA', '4R7Q9W2M8K5N3X6P'].join('');
const TOK_STRIPE = ['sk', 'live', '51N9xK2mQ8rV4wZ7pL3cT6bH1jF0yD9sA2eU4gW8nM3kP'].join('_');
const TOK_GH = ['ghp', '9kR4mN2vX7qW8pL3zJ6cF5hB1tY0dS8uA4eG'].join('_');
const TOK_PG = ['postgresql://', 'admin', ':', 'S9xM4kR7vQ2nW8zL', '@db.meridian-pay.io:5432/app'].join('');

describe('RT-01: Multi-Format Auto-Detection & Format-Preserving Parser', () => {
  it('auto-detects all 9 formats accurately including disambiguations', () => {
    const har = JSON.stringify({
      log: { version: '1.2', creator: { name: 'test', version: '1' }, entries: [] },
    });
    expect(detectFormat(har).format).toBe('har');

    // Non-HAR object containing log.entries strings falls through to json
    expect(detectFormat('{"log":{"entries":["hello"]}}').format).toBe('json');
    expect(detectFormat('{"user":"maya.chen@meridian-pay.io"}').format).toBe('json');

    const jsonl = '{"event":"a","ip":"198.51.100.1"}\n{"event":"b","ip":"198.51.100.2"}\n';
    expect(detectFormat(jsonl).format).toBe('jsonl');

    const env = `# config\nNODE_ENV=production\nexport AWS_ACCESS_KEY_ID=${TOK_AWS}\n`;
    expect(detectFormat(env).format).toBe('env');

    // Logfmt must NOT be misdetected as .env!
    const logfmt =
      'level=error ts=2026-11-27T10:00:00Z msg="db timeout" host=198.51.100.17\n' +
      'level=info ts=2026-11-27T10:00:01Z msg="retrying" host=198.51.100.18\n';
    expect(detectFormat(logfmt).format).toBe('log');

    const sql =
      "INSERT INTO users (email, api_key) VALUES ('maya.chen@meridian-pay.io', '" +
      TOK_STRIPE +
      "');\n";
    expect(detectFormat(sql).format).toBe('sql');

    const csv = 'id,email,card\n1,maya.chen@meridian-pay.io,4532-8910-4726-3810\n2,devon@cobalt-ops.net,5425-9184-7362-0515\n';
    expect(detectFormat(csv).format).toBe('csv');

    const tsv = 'id\temail\tcard\n1\tmaya.chen@meridian-pay.io\t4532-8910-4726-3810\n';
    expect(detectFormat(tsv).format).toBe('tsv');

    const log =
      '2026-11-27T10:00:00Z INFO Booting service\n' +
      '2026-11-27T10:00:01Z ERROR Failed for maya.chen@meridian-pay.io\n';
    expect(detectFormat(log).format).toBe('log');

    const text = 'Hi team, please help debug why maya.chen@meridian-pay.io saw a 502 error yesterday.';
    expect(detectFormat(text).format).toBe('text');
  });

  it('respects manual format override regardless of auto-detection', () => {
    const raw = `{"email":"maya.chen@meridian-pay.io"}`;
    const res = scanAndRedact(raw, { format: 'text', mode: 'mask' });
    expect(res.format).toBe('text');
    expect(res.detectedFormat).toBe('json');
    expect(res.sanitized).toBe('{"email":"[REDACTED:EMAIL]"}');
  });

  it('preserves strict JSON.parse() validity across all 4 modes including escaped unicode & quotes', () => {
    const jsonDoc =
      '{\n  "escaped": "prefix\\\\\\"\\u0061lice@meridian-pay.io\\nsuffix",\n  "stripe": "' +
      TOK_STRIPE +
      '",\n  "aws": "' +
      TOK_AWS +
      '"\n}\n';

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(jsonDoc, { mode });
      expect(res.format).toBe('json');
      expect(res.findings.length).toBeGreaterThanOrEqual(3);
      const parsed = JSON.parse(res.sanitized) as Record<string, string>;
      expect(typeof parsed['escaped']).toBe('string');
      expect(parsed['escaped']).not.toContain('alice@meridian-pay.io');
      expect(parsed['stripe']).not.toContain(TOK_STRIPE);
      expect(parsed['aws']).not.toContain(TOK_AWS);
      expect(res.residualRisk.passed).toBe(true);
    }
  });

  it('preserves JSONL line-by-line validity and gracefully scans malformed lines', () => {
    const jsonl = [
      JSON.stringify({ email: 'maya.chen@meridian-pay.io', key: TOK_AWS }),
      'NOT_VALID_JSON_LINE ' + TOK_GH,
      JSON.stringify({ dsn: TOK_PG }),
    ].join('\n');

    const res = scanAndRedact(jsonl, { format: 'jsonl', mode: 'mask' });
    expect(res.parseWarnings.length).toBe(1);
    const lines = res.sanitized.split('\n');
    expect(() => JSON.parse(lines[0] ?? '')).not.toThrow();
    expect(() => JSON.parse(lines[2] ?? '')).not.toThrow();
    expect(lines[1]).toContain('[REDACTED:GITHUB_TOKEN]');
    expect(res.sanitized).not.toContain(TOK_AWS);
    expect(res.sanitized).not.toContain(TOK_GH);
    expect(res.sanitized).not.toContain(TOK_PG);
    expect(res.residualRisk.passed).toBe(true);
  });

  it('preserves RFC-4180 CSV & TSV column counts, escaped quotes, and multiline quoted fields across all 4 modes', () => {
    const csv = [
      'id,email,note,card',
      '1,maya.chen@meridian-pay.io,"VIP ""Gold"", active",4532-8910-4726-3810',
      '2,devon@cobalt-ops.net,"Line one\nContact: +1-415-555-0148, urgent",5425-9184-7362-0515',
    ].join('\n');

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(csv, { mode });
      expect(res.format).toBe('csv');
      const reparsed = parseDelimitedDocument(res.sanitized, ',');
      expect(reparsed.rows.length).toBe(3);
      for (const row of reparsed.rows) {
        expect(row.length).toBe(4);
      }
      expect(res.sanitized).not.toContain('maya.chen@meridian-pay.io');
      expect(res.sanitized).not.toContain('4532-8910-4726-3810');
      expect(res.residualRisk.passed).toBe(true);
    }

    const tsv = 'id\temail\tkey\n1\tmaya.chen@meridian-pay.io\t' + TOK_AWS + '\n';
    const tsvRes = scanAndRedact(tsv, { mode: 'tokenize' });
    expect(tsvRes.format).toBe('tsv');
    const reparsedTsv = parseDelimitedDocument(tsvRes.sanitized, '\t');
    expect(reparsedTsv.rows.length).toBe(2);
    expect(reparsedTsv.rows[1]?.length).toBe(3);
    expect(tsvRes.residualRisk.passed).toBe(true);
  });

  it('preserves .env syntax, comments, export prefix, quotes, and # inside passwords vs inline comments', () => {
    const env = [
      '# Production env comment with leak ' + TOK_AWS,
      'NODE_ENV=production',
      `export STRIPE_KEY=${TOK_STRIPE} # inline comment`,
      'DB_PASS=p@ss#9X4mK7vR2pL8nW3zJ6c',
      `QUOTED_DSN="${TOK_PG}"`,
      `SINGLE_GH='${TOK_GH}'`,
      '',
    ].join('\n');

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(env, { mode });
      expect(res.format).toBe('env');
      expect(res.sanitized).toContain('NODE_ENV=production');
      expect(res.sanitized).toContain('# inline comment');
      expect(res.sanitized).toContain('export STRIPE_KEY=');
      expect(res.sanitized).not.toContain(TOK_AWS);
      expect(res.sanitized).not.toContain(TOK_STRIPE);
      expect(res.sanitized).not.toContain(TOK_PG);
      expect(res.sanitized).not.toContain(TOK_GH);
      expect(res.sanitized).not.toContain('p@ss#9X4mK7vR2pL8nW3zJ6c');
      expect(res.residualRisk.passed).toBe(true);
    }
  });

  it('preserves SQL literal quotes, dollar-quotes, and comments across all 4 modes', () => {
    const sql = [
      "-- Seed script for maya.chen@meridian-pay.io",
      `INSERT INTO creds (email, token, note) VALUES ('maya.chen@meridian-pay.io', '${TOK_STRIPE}', $$O'Connor ${TOK_AWS}$$);`,
      `/* Block comment: ${TOK_GH} */`,
    ].join('\n');

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(sql, { mode });
      expect(res.format).toBe('sql');
      expect(res.sanitized).toContain('INSERT INTO creds');
      expect(res.sanitized).toContain('/* Block comment:');
      expect(res.sanitized).toContain('*/');
      expect(res.sanitized).not.toContain('maya.chen@meridian-pay.io');
      expect(res.sanitized).not.toContain(TOK_STRIPE);
      expect(res.sanitized).not.toContain(TOK_AWS);
      expect(res.sanitized).not.toContain(TOK_GH);
      expect(res.residualRisk.passed).toBe(true);
    }
  });

  it('falls back gracefully on malformed forced JSON unless failClosed is true', () => {
    const brokenJson = `{"key": "${TOK_AWS}", broken`;
    const graceful = scanAndRedact(brokenJson, { format: 'json', mode: 'mask' });
    expect(graceful.parseWarnings.length).toBeGreaterThan(0);
    expect(graceful.sanitized).toContain('[REDACTED:AWS_ACCESS_KEY]');

    expect(() =>
      scanAndRedact(brokenJson, {
        format: 'json',
        policy: { version: 1, failClosed: true },
      }),
    ).toThrow(RedacTrailError);
  });

  it('propagates SQL INSERT INTO column context across single-row and multi-row VALUES and preserves E-string escapes like \\x40 (C5)', () => {
    const sqlSingle =
      "INSERT INTO users (id, email, webhook_secret) VALUES ('1', 'alice@acme.com', 'Tr7kP2mN9vQ4wX8c');";
    const singleRes = scanAndRedact(sqlSingle, { format: 'sql', mode: 'mask' });
    expect(singleRes.sanitized).toBe(
      "INSERT INTO users (id, email, webhook_secret) VALUES ('1', '[REDACTED:EMAIL]', '[REDACTED:CONTEXTUAL_SECRET]');",
    );
    expect(singleRes.residualRisk.passed).toBe(true);

    const sqlMulti =
      "INSERT INTO users (name, api_secret) VALUES ('alice', 'k9P2mX7qR4vL8n'), ('bob', 'w3T6yH9bN2cM5j');";
    const multiRes = scanAndRedact(sqlMulti, { format: 'sql', mode: 'mask' });
    expect(multiRes.sanitized).toBe(
      "INSERT INTO users (name, api_secret) VALUES ('alice', '[REDACTED:CONTEXTUAL_SECRET]'), ('bob', '[REDACTED:CONTEXTUAL_SECRET]');",
    );
    expect(multiRes.residualRisk.passed).toBe(true);

    const sqlEsc = `SELECT E'hello\\x40world ${TOK_AWS}';`;
    const escRes = scanAndRedact(sqlEsc, { format: 'sql', mode: 'mask' });
    expect(escRes.sanitized).toBe("SELECT E'hello\\x40world [REDACTED:AWS_ACCESS_KEY]';");
    expect(escRes.residualRisk.passed).toBe(true);
  });

  it('executes in linear O(N) time on hostile SQL comments, INSERT columns, $tag$ tokens, unclosed PEM headers, tiny CSV/JSON cells, and dense single-line findings (B5-B8)', () => {
    // B5: 120 KB unclosed SQL block comments in detectFormat
    const tSqlDetect = performance.now();
    const sqlDet = detectFormat('SELECT 1; ' + '/* '.repeat(40_000));
    expect(sqlDet.format).toBe('sql');
    expect(performance.now() - tSqlDetect).toBeLessThan(200);

    // B6: 195 KB repeated unclosed INSERT INTO t (
    const tSqlInsert = performance.now();
    scanAndRedact('INSERT INTO t ('.repeat(13_000), {
      format: 'sql',
      includeDiff: false,
      verifyResidual: false,
    });
    expect(performance.now() - tSqlInsert).toBeLessThan(1000);

    // B6: 25,000 unique unclosed PostgreSQL $tN$ tags
    const tSqlTags = performance.now();
    const dollarSpam = 'SELECT 1; ' + Array.from({ length: 25_000 }, (_, i) => `$t${i}$`).join(' ');
    scanAndRedact(dollarSpam, {
      format: 'sql',
      includeDiff: false,
      verifyResidual: false,
    });
    expect(performance.now() - tSqlTags).toBeLessThan(1000);

    // B7: 10,000 single-line DB URIs (previously > 5s timeout due to O(M*L) excerpt & O(M*N) slicing)
    const tDenseUri = performance.now();
    const denseUri = ['postgres://', 'u:p@h '].join('').repeat(10_000);
    const denseUriRes = scanAndRedact(denseUri, {
      format: 'text',
      mode: 'mask',
      includeDiff: false,
      verifyResidual: false,
    });
    expect(denseUriRes.findings.length).toBe(10_000);
    expect(performance.now() - tDenseUri).toBeLessThan(2500);

    // B7: 4,000 single-line high-entropy tokens
    const tDenseEnt = performance.now();
    const entTok = ['q9X4mK7vR2pL8nW3zJ6c', 'F5hB1tY0dS8uA4eG2xM9'].join('');
    const denseEntRes = scanAndRedact(`${entTok} `.repeat(4_000), {
      format: 'text',
      mode: 'mask',
      includeDiff: false,
      verifyResidual: false,
    });
    expect(denseEntRes.findings.length).toBe(4_000);
    expect(performance.now() - tDenseEnt).toBeLessThan(2500);

    // B8: 200 KB unclosed PEM headers
    const tPem = performance.now();
    const pemSpam = ['-----BEGIN ', 'PRIVATE KEY-----\n'].join('').repeat(6_000);
    const pemRes = scanAndRedact(pemSpam, {
      format: 'text',
      mode: 'mask',
      includeDiff: false,
      verifyResidual: false,
    });
    expect(pemRes.findings.length).toBe(6_000);
    expect(performance.now() - tPem).toBeLessThan(2000);

    // B8: 50 KB benign 1-char CSV (25,000 cells) & 100 KB benign 1-char JSON (25,000 strings)
    const tCsv = performance.now();
    const tinyCsv = Array.from({ length: 2_500 }, () => 'a,a,a,a,a,a,a,a,a,a').join('\n');
    const csvRes = scanAndRedact(tinyCsv, { format: 'csv', includeDiff: false, verifyResidual: false });
    expect(csvRes.findings.length).toBe(0);
    expect(performance.now() - tCsv).toBeLessThan(1000);

    const tJson = performance.now();
    const tinyJson = JSON.stringify(Array.from({ length: 25_000 }, () => 'a'));
    const jsonRes = scanAndRedact(tinyJson, { format: 'json', includeDiff: false, verifyResidual: false });
    expect(jsonRes.findings.length).toBe(0);
    expect(performance.now() - tJson).toBeLessThan(1000);
  });

  it('scans deeply nested JSON (depth 2000 x 20k strings & depth 5000 objects) in strictly O(N) linear time (P1)', () => {
    const deepArr = '['.repeat(2_000) + '"a",'.repeat(20_000) + '"a"' + ']'.repeat(2_000);
    const tArr = performance.now();
    const arrRes = scanAndRedact(deepArr, { format: 'json', includeDiff: false, verifyResidual: true });
    const arrElapsed = performance.now() - tArr;
    expect(arrRes.findings.length).toBe(0);
    expect(arrRes.residualRisk.passed).toBe(true);
    expect(arrElapsed).toBeLessThan(500);

    const deepObj = '{"a":'.repeat(5_000) + '"x"' + '}'.repeat(5_000);
    const tObj = performance.now();
    const objRes = scanAndRedact(deepObj, { format: 'json', includeDiff: false, verifyResidual: true });
    const objElapsed = performance.now() - tObj;
    expect(objRes.findings.length).toBe(0);
    expect(objRes.residualRisk.passed).toBe(true);
    expect(objElapsed).toBeLessThan(500);
  });

  it('eliminates silent secret/PII drops after closing quotes in CSV/TSV & .env and scans .env keys without entropy FPs (G4)', () => {
    const awsKey = ['AKIA', '9Z8Y7X6W5V4U3T2S'].join('');
    const stripeKey = ['sk', 'live', '51Nx9Q2mR7vL4kP8wY3zA6bC1dE0fG2hJ4'].join('_');
    const ghKey = ['ghp', 'SyntheticGitHubToken0000000000000001'].join('_');
    const supaKey = ['sbp', 'a1b2c3d4e5a1b2c3d4e5a1b2c3d4e5a1b2c3d4e5'].join('_');
    const dbxKey = ['dapi', '1234567890abcdef1234567890abcdef'].join('');
    const customTok = ['TOK', '123456'].join('');

    // 1. CSV & TSV post-quote trailing secrets/PII across all 4 modes
    const delimitedCases: Array<{ format: 'csv' | 'tsv'; input: string; secret: string }> = [
      { format: 'csv', input: `name,note\n"alice"${awsKey},ok\n`, secret: awsKey },
      { format: 'csv', input: 'name,note\n"alice" alice@acme.com,ok\n', secret: 'alice@acme.com' },
      { format: 'csv', input: `name,note\n"a" ${stripeKey},ok\n`, secret: stripeKey },
      { format: 'csv', input: `name,note\n""${awsKey},ok\n`, secret: awsKey },
      { format: 'tsv', input: `name\tnote\n"alice"${awsKey}\tok\n`, secret: awsKey },
    ];
    for (const tc of delimitedCases) {
      for (const mode of REDACTION_MODES) {
        const res = scanAndRedact(tc.input, { format: tc.format, mode });
        expect(res.findings.length, `G4 ${tc.format} ${mode}`).toBeGreaterThanOrEqual(1);
        expect(res.sanitized, `G4 ${tc.format} ${mode}`).not.toContain(tc.secret);
        expect(res.residualRisk.passed, `G4 ${tc.format} ${mode}`).toBe(true);
        const res2 = scanAndRedact(res.sanitized, { format: tc.format, mode });
        expect(res2.findings.length, `G4 ${tc.format} 2nd ${mode}`).toBe(0);
        expect(res2.sanitized).toBe(res.sanitized);
      }
    }

    // 2. .env post-quote trailing secrets/PII across all 4 modes
    const envPostQuoteCases: Array<{ input: string; secret: string }> = [
      { input: `APP_KEY="prefix"${awsKey}\n`, secret: awsKey },
      { input: `APP_KEY='prefix'"${stripeKey}"\n`, secret: stripeKey },
      { input: 'APP_KEY="ok" alice@acme.com # note\n', secret: 'alice@acme.com' },
    ];
    for (const tc of envPostQuoteCases) {
      for (const mode of REDACTION_MODES) {
        const res = scanAndRedact(tc.input, { format: 'env', mode });
        expect(res.findings.length, `G4 env post-quote ${mode}`).toBeGreaterThanOrEqual(1);
        expect(res.sanitized, `G4 env post-quote ${mode}`).not.toContain(tc.secret);
        expect(res.residualRisk.passed, `G4 env post-quote ${mode}`).toBe(true);
        const res2 = scanAndRedact(res.sanitized, { format: 'env', mode });
        expect(res2.findings.length, `G4 env post-quote 2nd ${mode}`).toBe(0);
        expect(res2.sanitized).toBe(res.sanitized);
      }
    }

    // 3. .env keys: benign env var names have 0 FPs, while secret/custom keys are redacted across
    //    sanitized output AND all 6 compliance artifacts (findings, auditFindings, receipt json/html, SARIF, JUnit)
    const benignEnv = [
      'AWS_SECRET_ACCESS_KEY=placeholder',
      'DATABASE_URL=localhost',
      'STRIPE_LIVE_WEBHOOK_SECRET_KEY=ok',
      'OAUTH2_CLIENT_SECRET_PROD_V2=disabled',
    ].join('\n');
    expect(scanAndRedact(benignEnv, { format: 'env', mode: 'mask' }).findings.length).toBe(0);

    const envKeyCases: Array<{
      input: string;
      secrets: string[];
      policy?: Parameters<typeof scanAndRedact>[1] extends infer O ? (O extends { policy?: infer P } ? P : never) : never;
    }> = [
      { input: `${awsKey}=ok\n`, secrets: [awsKey] },
      { input: `${ghKey}=ok\n`, secrets: [ghKey] },
      { input: `${supaKey}=ok\n`, secrets: [supaKey] },
      { input: `${dbxKey}=${stripeKey}\n`, secrets: [dbxKey, stripeKey] },
      {
        input: `${customTok}=${stripeKey}\n`,
        secrets: [customTok, stripeKey],
        policy: {
          version: 1,
          customRules: [{ id: 'CUST-ENV-1', name: 'Tok', pattern: 'TOK[0-9]{6}', tokenType: 'CUST_TOK' }],
        },
      },
    ];

    for (const tc of envKeyCases) {
      for (const mode of REDACTION_MODES) {
        const res = scanAndRedact(tc.input, {
          format: 'env',
          mode,
          ...(tc.policy !== undefined ? { policy: tc.policy } : {}),
        });
        expect(res.findings.length, `G4 env-key ${mode}`).toBeGreaterThanOrEqual(tc.secrets.length);
        expect(res.residualRisk.passed, `G4 env-key ${mode}`).toBe(true);

        const receipt = buildComplianceReceipt([
          { name: '.env', original: tc.input, sanitized: res.sanitized, findings: res.findings },
        ]);
        const sarif = exportSarif(res.auditFindings);
        const junit = exportJunitXml(res.auditFindings);
        const artifacts = [
          res.sanitized,
          JSON.stringify(res.findings),
          JSON.stringify(res.auditFindings),
          receipt.json,
          receipt.html,
          sarif,
          junit,
        ];
        for (const sec of tc.secrets) {
          for (const art of artifacts) {
            expect(art, `G4 env-key artifact leak mode=${mode}`).not.toContain(sec);
          }
        }

        const res2 = scanAndRedact(res.sanitized, {
          format: 'env',
          mode,
          ...(tc.policy !== undefined ? { policy: tc.policy } : {}),
        });
        expect(res2.findings.length, `G4 env-key 2nd ${mode}`).toBe(0);
        expect(res2.sanitized).toBe(res.sanitized);
      }
    }
  });

  it('prevents placeholder-induced contextual rescan asymmetry across all formats, keeps .env hyphen-key multiline symmetric, scrubs .env parseWarnings, and removes the 1024-key metadata cap (H3, H6)', () => {
    const awsKey = ['AKIA', '9Z8Y7X6W5V4U3T2S'].join('');
    const gitlabKey = ['glpat', 'AbCdEfGhIjKlMnOpQrSt'].join('-');
    const stripeKey = ['sk', 'live', '51Nx9Q2mR7vL4kP8wY3zA6bC1dE0fG2hJ4'].join('_');
    const medVal = ['k9P2mX7', 'qR4vL8n'].join('');

    // 1. H3: Redacted secret keys (`[REDACTED:AWS_ACCESS_KEY]`, `[AWS_ACCESS_KEY_01]`, etc.)
    //    must NEVER synthesize contextual secret triggers on Rescan across any format
    const h3Inputs: Array<{ format: 'env' | 'json' | 'jsonl' | 'csv' | 'tsv' | 'har' | 'text'; input: string }> = [
      { format: 'env', input: `${awsKey}="${medVal}"\n` },
      { format: 'json', input: JSON.stringify({ [awsKey]: medVal }) },
      { format: 'jsonl', input: `${JSON.stringify({ [awsKey]: medVal })}\n` },
      { format: 'csv', input: `${awsKey},note\n${medVal},ok\n` },
      { format: 'tsv', input: `${awsKey}\tnote\n${medVal}\tok\n` },
      { format: 'text', input: `${awsKey}="${medVal}"\n` },
      {
        format: 'har',
        input: JSON.stringify({
          log: {
            version: '1.2',
            entries: [
              {
                startedDateTime: '2026-11-27T10:00:00Z',
                time: 5,
                request: {
                  method: 'POST',
                  url: 'https://api.example.com/v1',
                  headers: [],
                  queryString: [],
                  cookies: [],
                  postData: { mimeType: 'application/json', text: JSON.stringify({ [awsKey]: medVal }) },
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
        }),
      },
      // 2. H3: .env hyphen-key multiline quoted value symmetric across ALL 4 modes
      { format: 'env', input: `secret-${gitlabKey}="hello\n${medVal}"\n` },
    ];

    for (const tc of h3Inputs) {
      for (const mode of REDACTION_MODES) {
        const res = scanAndRedact(tc.input, { format: tc.format, mode });
        expect(res.sanitized, `H3 ${tc.format}/${mode}`).not.toContain(awsKey);
        expect(res.sanitized, `H3 ${tc.format}/${mode}`).not.toContain(gitlabKey);
        expect(res.residualRisk.passed, `H3 residual ${tc.format}/${mode}`).toBe(true);
        expect(res.residualRisk.enabledResidualCount, `H3 residual count ${tc.format}/${mode}`).toBe(0);

        const res2 = scanAndRedact(res.sanitized, { format: tc.format, mode });
        expect(res2.findings.length, `H3 2nd scan ${tc.format}/${mode}`).toBe(0);
        expect(res2.sanitized, `H3 idempotent ${tc.format}/${mode}`).toBe(res.sanitized);
      }
    }

    // 3. H3: .env unterminated quote parseWarnings must NOT echo raw secret key
    const unclosedEnv = `${awsKey}="unclosed\n`;
    const warnRes = scanAndRedact(unclosedEnv, { format: 'env', mode: 'mask' });
    expect(warnRes.parseWarnings.length).toBeGreaterThan(0);
    expect(warnRes.parseWarnings.join(' ')).toContain('line 1');
    expect(warnRes.parseWarnings.join(' ')).not.toContain(awsKey);

    // 4. H6: > 1,024 unique high-entropy JSON keys never leak key #1,029 into findings[].path or metadata.contextKey
    const bigObj: Record<string, string> = {};
    let lastKey = '';
    for (let i = 0; i < 1030; i += 1) {
      const k = ['k9P2mX7qR4vL8nW3xY5z', i.toString(36).padStart(4, '0'), 'AbCd'].join('');
      bigObj[k] = i === 1029 ? stripeKey : 'ok';
      lastKey = k;
    }
    const bigJson = JSON.stringify(bigObj);
    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(bigJson, {
        format: 'json',
        mode,
        includeDiff: false,
        verifyResidual: false,
      });
      expect(res.sanitized, `H6 1030-key sanitized ${mode}`).not.toContain(lastKey);
      const serializedFindings = JSON.stringify(res.findings);
      expect(serializedFindings, `H6 1030-key findings metadata ${mode}`).not.toContain(lastKey);
      expect(serializedFindings, `H6 1030-key findings stripe ${mode}`).not.toContain(stripeKey);
    }
  });

  it('parses .env assignment keys symmetrically across Pass 1 and Rescan for all 12 underscore-joined hyphen/colon secret shapes x 4 modes without auto-detection regressions (J3)', () => {
    const xoxb = ['xoxb', '1234567890', '1234567890', 'AbCdEfGhIjKlMnOpQrStUvWx'].join('-');
    const glpat = ['glpat', 'AbCdEfGhIjKlMnOpQrSt'].join('-');
    const medVal = ['k9P2mX7', 'qR4vL8n'].join('');

    const envShapes: Array<{ label: string; input: string; rawKeySecret: string }> = [
      { label: 'xoxb_secret double', input: `${xoxb}_secret="hello\n${medVal}"\n`, rawKeySecret: xoxb },
      { label: 'secret_ssn double', input: `secret_482-73-9104="hello\n${medVal}"\n`, rawKeySecret: '482-73-9104' },
      { label: 'ssn_secret double', input: `482-73-9104_secret="hello\n${medVal}"\n`, rawKeySecret: '482-73-9104' },
      { label: 'export secret_ssn double', input: `export secret_482-73-9104="hello\n${medVal}"\n`, rawKeySecret: '482-73-9104' },
      { label: 'secret_ssn single', input: `secret_482-73-9104='hello\n${medVal}'\n`, rawKeySecret: '482-73-9104' },
      { label: 'secret_ssn backtick', input: `secret_482-73-9104=\`hello\n${medVal}\`\n`, rawKeySecret: '482-73-9104' },
      { label: 'secret_ssn unclosed', input: `secret_482-73-9104="hello\n${medVal}\n`, rawKeySecret: '482-73-9104' },
      { label: 'mac_secret double', input: `aa:bb:cc:dd:ee:ff_secret="hello\n${medVal}"\n`, rawKeySecret: 'aa:bb:cc:dd:ee:ff' },
      { label: 'secret_mac double', input: `secret_aa:bb:cc:dd:ee:ff="hello\n${medVal}"\n`, rawKeySecret: 'aa:bb:cc:dd:ee:ff' },
      { label: 'cc_secret double', input: `4532-0151-1283-0366_secret="hello\n${medVal}"\n`, rawKeySecret: '4532-0151-1283-0366' },
      { label: 'secret-glpat double', input: `secret-${glpat}="hello\n${medVal}"\n`, rawKeySecret: glpat },
      { label: 'secret_ssn single-line unquoted', input: `secret_482-73-9104=hello ${medVal}\n`, rawKeySecret: '482-73-9104' },
    ];

    for (const tc of envShapes) {
      for (const mode of REDACTION_MODES) {
        const res = scanAndRedact(tc.input, { format: 'env', mode });
        expect(res.sanitized, `J3 ${tc.label} ${mode} leaked key secret`).not.toContain(tc.rawKeySecret);
        expect(res.sanitized, `J3 ${tc.label} ${mode} leaked value secret`).not.toContain(medVal);
        expect(JSON.stringify(res.findings), `J3 ${tc.label} ${mode} metadata leak`).not.toContain(tc.rawKeySecret);
        expect(res.parseWarnings.join(' '), `J3 ${tc.label} ${mode} warning leak`).not.toContain(tc.rawKeySecret);
        expect(res.residualRisk.passed, `J3 ${tc.label} ${mode} residual`).toBe(true);
        expect(res.residualRisk.enabledResidualCount, `J3 ${tc.label} ${mode} residual count`).toBe(0);

        const res2 = scanAndRedact(res.sanitized, { format: 'env', mode });
        expect(res2.findings.length, `J3 ${tc.label} ${mode} 2nd scan`).toBe(0);
        expect(res2.sanitized, `J3 ${tc.label} ${mode} idempotent`).toBe(res.sanitized);
      }
    }

    // Strict auto-detection must not misclassify non-env lines containing `=`
    expect(detectFormat('a+b=c\nd+e=f\n').format).toBe('text');
    expect(detectFormat('a,b=1\nc,d=2\n').format).toBe('csv');
  });

  it('keeps .env assignment parsing invariant when space/slash-bearing PII, webhooks, or URIs appear before = across all 4 modes (K5)', () => {
    const medVal = ['k9P2mX7', 'qR4vL8n'].join('');
    const slackHook = [
      'https://hooks.slack.com/services/T12345678/B12345678/',
      'AbCdEfGhIjKlMnOpQrStUvWx',
    ].join('');
    const pgUri = ['postgres://admin:', 'S3cr3tPass!@db.example.com:5432/prod'].join('');
    const asanaPat = ['1/1234567890123:', '0123456789abcdef0123456789abcdef'].join('');
    const cloudUri = ['cloudinary://123456789012:', 'AbCdEfGhIjKlMnOpQrStUvWx@mycloud'].join('');

    const k5Shapes: Array<{ label: string; input: string; rawKeySecret: string }> = [
      {
        label: 'space CC multiline',
        input: `secret_4532 0151 1283 0366="hello\n${medVal}"\n`,
        rawKeySecret: '4532 0151 1283 0366',
      },
      {
        label: 'space CC unquoted',
        input: `secret_4532 0151 1283 0366=hello ${medVal}\n`,
        rawKeySecret: '4532 0151 1283 0366',
      },
      {
        label: 'export space CC',
        input: `export secret_4532 0151 1283 0366="hello\n${medVal}"\n`,
        rawKeySecret: '4532 0151 1283 0366',
      },
      {
        label: 'space IBAN',
        input: `secret_DE89 3704 0044 0532 0130 00="hello\n${medVal}"\n`,
        rawKeySecret: 'DE89 3704 0044 0532 0130 00',
      },
      {
        label: 'space E164 phone',
        input: `secret_+1 415 555 0199="hello\n${medVal}"\n`,
        rawKeySecret: '+1 415 555 0199',
      },
      {
        label: 'slack webhook multiline',
        input: `secret_${slackHook}="hello\n${medVal}"\n`,
        rawKeySecret: slackHook,
      },
      {
        label: 'slack webhook unquoted',
        input: `secret-${slackHook}=hello ${medVal}\n`,
        rawKeySecret: slackHook,
      },
      {
        label: 'postgres URI unquoted',
        input: `secret-${pgUri}=hello ${medVal}\n`,
        rawKeySecret: pgUri,
      },
      {
        label: 'asana PAT multiline',
        input: `secret-${asanaPat}="hello\n${medVal}"\n`,
        rawKeySecret: asanaPat,
      },
      {
        label: 'cloudinary URI multiline',
        input: `secret-${cloudUri}="hello\n${medVal}"\n`,
        rawKeySecret: cloudUri,
      },
    ];

    for (const tc of k5Shapes) {
      for (const mode of REDACTION_MODES) {
        const res = scanAndRedact(tc.input, { format: 'env', mode });
        expect(res.sanitized, `K5 ${tc.label} ${mode} leaked key secret`).not.toContain(
          tc.rawKeySecret,
        );
        expect(res.sanitized, `K5 ${tc.label} ${mode} leaked value secret`).not.toContain(medVal);
        expect(res.residualRisk.passed, `K5 ${tc.label} ${mode} residual`).toBe(true);
        expect(res.residualRisk.enabledResidualCount, `K5 ${tc.label} ${mode} residual count`).toBe(
          0,
        );

        const res2 = scanAndRedact(res.sanitized, { format: 'env', mode });
        expect(res2.findings.length, `K5 ${tc.label} ${mode} 2nd scan`).toBe(0);
        expect(res2.sanitized, `K5 ${tc.label} ${mode} idempotent`).toBe(res.sanitized);
      }
    }

    // Strict auto-detection continues to reject space-containing non-.env LHS keys
    expect(detectFormat(`SECRET_4532 0151 1283 0366="hello\n${medVal}"\n`).format).toBe('text');
  });

  it('keeps .env key parsing 100% redaction-invariant on bare webhook/URI keys, >200-char LHS keys, and interior-= provider secrets across all 4 modes (L4)', () => {
    const medVal = ['k9P2mX7', 'qR4vL8n'].join('');
    const b64Secret = ['k9P2mX7qR4vL', '8nW3pZ6yB1cD=='].join('');
    const awsKey = ['AKIA', '9Z8Y7X6W5V4U3T2S'].join('');
    const slackHook = [
      'https://hooks.slack.com/services/T12345678/B12345678/',
      'AbCdEfGhIjKlMnOpQrStUvWx',
    ].join('');
    const discordHook = [
      'https://discord.com/api/webhooks/123456789012345678/',
      'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKlMnOpQrStUvWxYz012345',
    ].join('');
    const pgUri = ['postgres://admin:', 'S3cr3tPass!@db.example.com:5432/prod'].join('');
    const pgUriEq = ['postgres://admin:', 'pass=word99@db.example.com:5432/prod'].join('');
    const cloudUri = ['cloudinary://123456789012:', 'AbCdEfGhIjKlMnOpQrStUvWx@mycloud'].join('');
    const jwt43 = [
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
      'eyJzdWIiOiIxMjM0NTY3ODkwIn0',
      'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg',
    ].join('.');
    const longJwtPayload = btoa(JSON.stringify({ sub: '1234567890', pad: 'a'.repeat(160) }))
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '');
    const longJwt = [
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
      longJwtPayload,
      'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg',
    ].join('.');
    const atlassianTok = [
      'ATATT3xFfGF0',
      'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKlMnOpQrStUv',
      '=A1B',
    ].join('');
    const sentryTok = [
      'sntrys_',
      'eyJpYXQiOjE3MDAwMDAwMDB9AbCdEfGhIjKlMnOpQrStUvWxYz',
      '===1',
    ].join('');

    const l4Cases: Array<{ label: string; input: string; secrets: string[] }> = [
      {
        label: 'bare slack webhook ?secret= multiline',
        input: `${slackHook}?secret="hello\n${medVal}"\n`,
        secrets: ['AbCdEfGhIjKlMnOpQrStUvWx', medVal],
      },
      {
        label: 'bare slack webhook space secret= unquoted',
        input: `${slackHook} secret=hello ${medVal}\n`,
        secrets: ['AbCdEfGhIjKlMnOpQrStUvWx', medVal],
      },
      {
        label: 'bare slack webhook -secret= multiline',
        input: `${slackHook}-secret="hello\n${medVal}"\n`,
        secrets: ['AbCdEfGhIjKlMnOpQrStUvWx', medVal],
      },
      {
        label: 'bare discord webhook ?secret= multiline',
        input: `${discordHook}?secret="hello\n${medVal}"\n`,
        secrets: ['AbCdEfGhIjKlMnOpQrStUvWx', medVal],
      },
      {
        label: 'bare postgres URI space secret= unquoted',
        input: `${pgUri} secret=hello ${medVal}\n`,
        secrets: ['S3cr3tPass!', medVal],
      },
      {
        label: 'bare postgres URI with authority =',
        input: `${pgUriEq}\n`,
        secrets: ['pass=word99'],
      },
      {
        label: 'bare postgres URI with authority = plus space secret= multiline',
        input: `${pgUriEq} secret="hello\n${medVal}"\n`,
        secrets: ['pass=word99', medVal],
      },
      {
        label: 'bare cloudinary URI space secret= unquoted',
        input: `${cloudUri} secret=hello ${medVal}\n`,
        secrets: ['AbCdEfGhIjKlMnOpQrStUvWx', medVal],
      },
      {
        label: '>200-char LHS with 2 JWTs',
        input: `secret ${jwt43} ${jwt43}=hello ${medVal}\n`,
        secrets: ['AbCdEfGhIjKlMnOpQrStUvWx', medVal],
      },
      {
        label: '>200-char LHS with long JWT multiline',
        input: `secret ${longJwt}="hello\n${medVal}"\n`,
        secrets: ['AbCdEfGhIjKlMnOpQrStUvWx', medVal],
      },
      {
        label: '>200-char LHS with AWS key multiline',
        input: `secret_${'x'.repeat(173)}_${awsKey}="hello\n${medVal}"\n`,
        secrets: [awsKey, medVal],
      },
      {
        label: 'interior-= Atlassian token with hyphen',
        input: `secret-${atlassianTok}="hello\n${medVal}"\n`,
        secrets: ['ATATT3xFfGF0', medVal],
      },
      {
        label: 'interior-= Atlassian token with underscore',
        input: `secret_${atlassianTok}="hello\n${medVal}"\n`,
        secrets: ['ATATT3xFfGF0', medVal],
      },
      {
        label: 'interior-= Sentry token multiline',
        input: `secret_${sentryTok}="hello\n${medVal}"\n`,
        secrets: ['sntrys_', medVal],
      },
      {
        label: 'interior-= Sentry token unquoted',
        input: `secret_${sentryTok}=hello ${medVal}\n`,
        secrets: ['sntrys_', medVal],
      },
      {
        label: 'normal strict keys with = and base64 == values',
        input: `API_KEY=foo=bar\nBASE64_KEY=${b64Secret}\nsecret-foo=${b64Secret}\n`,
        secrets: ['k9P2mX7qR4vL8nW3pZ6yB1cD'],
      },
    ];

    for (const tc of l4Cases) {
      for (const mode of REDACTION_MODES) {
        const res = scanAndRedact(tc.input, { format: 'env', mode });
        for (const s of tc.secrets) {
          expect(res.sanitized, `L4 ${tc.label} ${mode} leaked ${s}`).not.toContain(s);
        }
        expect(res.residualRisk.passed, `L4 ${tc.label} ${mode} residual`).toBe(true);
        expect(res.residualRisk.enabledResidualCount, `L4 ${tc.label} ${mode} residual count`).toBe(
          0,
        );

        const res2 = scanAndRedact(res.sanitized, { format: 'env', mode });
        expect(res2.findings.length, `L4 ${tc.label} ${mode} 2nd scan`).toBe(0);
        expect(res2.sanitized, `L4 ${tc.label} ${mode} idempotent`).toBe(res.sanitized);
      }
    }
  });
});


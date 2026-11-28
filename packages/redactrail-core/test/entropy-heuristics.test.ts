import { describe, expect, it } from 'vitest';
import {
  findProtectedPlaceholderRanges,
  maskPartialValue,
  REDACTION_MODES,
  scanAndRedact,
  shannonEntropy,
  type ScanOptions,
} from '../src/index.js';

describe('RT-05: Shannon Entropy + Contextual Key-Name Heuristic Engine', () => {
  it('computes accurate Shannon entropy in bits/char', () => {
    expect(shannonEntropy('')).toBe(0);
    expect(shannonEntropy('aaaaaaaaaa')).toBe(0);
    expect(shannonEntropy('01010101')).toBeCloseTo(1.0, 5);
    expect(shannonEntropy('abcd')).toBeCloseTo(2.0, 5);
    expect(shannonEntropy('q9X4mK7vR2pL8nW3zJ6cF5hB1tY0dS8uA4eG2xM9')).toBeGreaterThan(4.8);
  });

  it('detects standalone high-entropy secrets and contextual key-name boosted secrets', () => {
    const standalone = 'q9X4mK7vR2pL8nW3zJ6cF5hB1tY0dS8uA4eG2xM9';
    const contextual = 'Tr7kP2mN9vQ4wX8c'; // len 16, moderate-high entropy near secret key
    const input = [
      `opaque: ${standalone}`,
      `webhook_secret="${contextual}"`,
      `Authorization: Bearer ${contextual}9z`,
    ].join('\n');

    const res = scanAndRedact(input, { mode: 'mask' });
    expect(res.findings.some((f) => f.ruleId === 'RT-ENT-HIGH-ENTROPY')).toBe(true);
    expect(res.findings.filter((f) => f.ruleId === 'RT-ENT-CONTEXTUAL-SECRET').length).toBe(2);
    expect(res.sanitized).not.toContain(standalone);
    expect(res.sanitized).not.toContain(contextual);
    expect(res.residualRisk.passed).toBe(true);
  });

  it('suppresses benign placeholders, UUIDs, non-secret Git/SHA hashes, SRI integrity, and paths', () => {
    const input = [
      'API_KEY=YOUR_API_KEY_HERE_1234567890',
      'SECRET=EXAMPLE_PLACEHOLDER_9xK4mN7vX2qW',
      'PASSWORD=changeme_dummy_token_abc123',
      'request_id=9f8e7d6c-5b4a-4210-8edc-ba9876543210',
      'git_commit=9f8e7d6c5b4a32109f8e7d6c5b4a32109f8e7d6c',
      'digest=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      'integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC"',
      'asset=https://cdn.meridian-pay.io/static/bundle-9f8e7d6c5b4a.min.js',
      'identifier=PaymentGatewaySettlementProcessorFactory',
    ].join('\n');

    const res = scanAndRedact(input, { mode: 'mask' });
    expect(res.findings.length).toBe(0);
    expect(res.sanitized).toBe(input);
  });

  it('never resurrects an allowlisted provider secret via lower-priority entropy detector', () => {
    const stripeKey = ['sk', 'live', '51N9xK2mQ8rV4wZ7pL3cT6bH1jF0yD9sA2eU4gW8nM3kP'].join('_');
    const res = scanAndRedact(`STRIPE_KEY=${stripeKey}`, {
      mode: 'mask',
      policy: {
        version: 1,
        allowlist: {
          ruleIds: ['RT-SEC-STRIPE-SECRET'],
        },
      },
    });
    expect(res.findings.length).toBe(0);
    expect(res.sanitized).toContain(stripeKey);
  });

  it('excludes interior = from OPAQUE_TOKEN_RE: preserves key= names and suppresses unquoted SRI/TEST_/FAKE_ values (C1)', () => {
    const res = scanAndRedact('api_secret=k9P2mX7qR4vL8nW3', { format: 'text', mode: 'mask' });
    expect(res.sanitized).toBe('api_secret=[REDACTED:CONTEXTUAL_SECRET]');
    expect(res.residualRisk.passed).toBe(true);

    const benignLines = [
      'integrity=sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC',
      'api_secret=TEST_9aB8cD7eF6gH5iJ4kL3m',
      'token=FAKE_x9K2mP7qR4vL8nW3tY6z',
    ].join('\n');
    const benignRes = scanAndRedact(benignLines, { format: 'text', mode: 'mask' });
    expect(benignRes.findings.length).toBe(0);
    expect(benignRes.sanitized).toBe(benignLines);
  });

  it('redacts complete punctuated contextual secrets in structured JSON and .env formats across all 4 modes (C2)', () => {
    const jsonDoc = JSON.stringify({
      api_secret: ['X9$kL2"pQ7\\', 'mN4!vR8@zT'].join(''),
      db_pass: ['abc#1234!', 'xyz@9Q'].join(''),
    });

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(jsonDoc, { format: 'json', mode });
      const parsed = JSON.parse(res.sanitized) as Record<string, string>;
      expect(res.findings.length, `json mode=${mode}`).toBe(2);
      expect(parsed['api_secret']).not.toContain('mN4!vR8');
      expect(parsed['db_pass']).not.toContain('abc#1234');
      expect(res.residualRisk.passed, `json mode=${mode}`).toBe(true);
    }

    const envDoc = [
      'DB_PASS=' + ['X9kL2#mN4pQ7', 'vR8zT1wY3aB'].join(''),
      'DB_PASS_ALT=' + ['abc#1234!', 'xyz@9Q'].join(''),
    ].join('\n');

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(envDoc, { format: 'env', mode });
      expect(res.findings.length, `env mode=${mode}`).toBe(2);
      expect(res.sanitized).not.toContain('X9kL2#');
      expect(res.sanitized).not.toContain('vR8zT1wY3aB');
      expect(res.sanitized).not.toContain('abc#1234');
      expect(res.residualRisk.passed, `env mode=${mode}`).toBe(true);
    }
  });

  it('anchors anti-secret key suppression strictly to immediately preceding assignment keys without false substring suppression (E1)', () => {
    const tok1 = ['WYWYLZBUmIGwx4F2JwZ5', 'LsRImh2EeVRiAd1XdIJ9'].join(''); // contains 'sRI'
    const tok2 = ['dFKHZAHlh4KsnEQmyT99', 'Ck7grQGbYdS0tNibYj6Y'].join('');

    const adjacent = scanAndRedact(`${tok1} ${tok2}`, { format: 'text', mode: 'mask' });
    expect(adjacent.findings.length).toBe(2);
    expect(adjacent.sanitized).toBe('[REDACTED:HIGH_ENTROPY] [REDACTED:HIGH_ENTROPY]');
    expect(adjacent.residualRisk.passed).toBe(true);

    for (const prefix of ['From Sri Lanka: ', 'retag ', 'hashbrown ', 'retag: ', 'hashbrown=']) {
      const r = scanAndRedact(`${prefix}${tok2}`, { format: 'text', mode: 'mask' });
      expect(r.findings.length, `prefix="${prefix}"`).toBe(1);
      expect(r.sanitized, `prefix="${prefix}"`).not.toContain(tok2);
      expect(r.residualRisk.passed, `prefix="${prefix}"`).toBe(true);
    }

    // Real anti-secret assignment keys remain properly suppressed
    const antiSecretLines = [
      'sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      'etag: "W/9f8e7d6c5b4a3210a1b2c3d4e5f60718"',
      'git_sha=9f8e7d6c5b4a32109f8e7d6c5b4a32109f8e7d6c',
      'integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC"',
      'trace_id=9f8e7d6c-5b4a-4210-8edc-ba9876543210',
      'request_id=9f8e7d6c-5b4a-4210-8edc-ba9876543210',
    ].join('\n');
    const benign = scanAndRedact(antiSecretLines, { format: 'text', mode: 'mask' });
    expect(benign.findings.length).toBe(0);
    expect(benign.residualRisk.passed).toBe(true);
  });

  it('strips protected placeholders across all 4 modes in Entropy Passes A-D and redacts composite structured secrets with embedded PII + punctuated tails (E2)', () => {
    const tokAws = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const tokStripe = ['sk', 'live', 'Ab9Cd8Ef7Gh6Ij5Kl4Mn3Op2Qr1St0Uv'].join('_');
    const tailSecret = ['#X9$kL2', '!pQ7'].join('');

    const cases: Array<{
      name: string;
      input: string;
      format: 'json' | 'env' | 'log';
      forbidden: string[];
    }> = [
      {
        name: 'json v1:AWS',
        input: `{"api_key":"v1:${tokAws}"}`,
        format: 'json',
        forbidden: [tokAws],
      },
      {
        name: 'json prod_v1:AWS',
        input: `{"api_key":"prod_v1:${tokAws}"}`,
        format: 'json',
        forbidden: [tokAws],
      },
      {
        name: 'json email:contextual',
        input: JSON.stringify({ api_secret: ['alice@acme.com:', 'k9P2mX7qR4vL8nW3'].join('') }),
        format: 'json',
        forbidden: ['alice@acme.com', 'k9P2mX7qR4vL8nW3'],
      },
      {
        name: 'env env:Stripe',
        input: `API_TOKEN=env:${tokStripe}\n`,
        format: 'env',
        forbidden: [tokStripe],
      },
      {
        name: 'log quoted v1:AWS',
        input: `api_key="v1:${tokAws}"`,
        format: 'log',
        forbidden: [tokAws],
      },
      {
        name: 'log Bearer my-prefix-AWS',
        input: `Authorization: Bearer my-prefix-${tokAws}`,
        format: 'log',
        forbidden: [tokAws],
      },
      {
        name: 'json composite email + punctuated tail',
        input: JSON.stringify({ api_secret: `alice@acme.com${tailSecret}` }),
        format: 'json',
        forbidden: ['alice@acme.com', tailSecret, 'X9$kL2'],
      },
      {
        name: 'env composite email + punctuated tail',
        input: `DB_PASS=alice@acme.com${tailSecret}\n`,
        format: 'env',
        forbidden: ['alice@acme.com', tailSecret, 'X9$kL2'],
      },
    ];

    for (const c of cases) {
      for (const mode of REDACTION_MODES) {
        const res = scanAndRedact(c.input, { format: c.format, mode });
        expect(res.findings.length, `${c.name} mode=${mode}`).toBeGreaterThanOrEqual(1);
        for (const f of c.forbidden) {
          expect(res.sanitized, `${c.name} mode=${mode} leaked ${f}`).not.toContain(f);
        }
        expect(res.residualRisk.passed, `${c.name} mode=${mode} residualRisk`).toBe(true);
        expect(res.residualRisk.enabledResidualCount, `${c.name} mode=${mode}`).toBe(0);
      }
    }

    // Already-redacted composite token strings must not re-trigger on rescan
    for (const alreadyClean of [
      '{"api_secret":"[EMAIL_01]:[CONTEXTUAL_SECRET_01]"}',
      '{"api_secret":"sha256:0a0a5827:sha256:3d359b14"}',
    ]) {
      const r = scanAndRedact(alreadyClean, { format: 'json', mode: 'mask' });
      expect(r.findings.length).toBe(0);
      expect(r.residualRisk.passed).toBe(true);
    }

    // Uncovered real secret adjacent to a placeholder is still detected!
    const rawTail = ['k9P2mX7q', 'R4vL8nW3'].join('');
    const mixedRes = scanAndRedact(`{"api_secret":"[REDACTED:EMAIL]:${rawTail}"}`, {
      format: 'json',
      mode: 'mask',
    });
    expect(mixedRes.findings.length).toBe(1);
    expect(mixedRes.sanitized).not.toContain(rawTail);
    expect(mixedRes.residualRisk.passed).toBe(true);

    // Pure email in a secret field still preserves EMAIL classification
    const pureEmail = scanAndRedact('{"api_secret":"alice@acme.com"}', { format: 'json', mode: 'mask' });
    expect(pureEmail.findings[0]?.type).toBe('EMAIL');
  });

  it('enforces Pass-1 <-> Rescan symmetry on composite secrets across Pass D/B/C/A, custom rules, and all 4 modes (Challenger 2 Defect #3)', () => {
    const tokAws = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const tokGh = ['ghp', '1234567890abcdefghijklmnopqrst123456'].join('_');
    const tokOpenAi = ['sk-proj', 'Ab9Cd8Ef7Gh6Ij5Kl4Mn3Op2Qr1St0UvWxYz1234'].join('-');
    const shortTail = ['X9$kL2', '!pQ7'].join('');
    const longTail = ['X9$kL2', '!pQ7mN4vR8'].join('');
    const cardSpaced = ['4532', '8910', '4726', '3810'].join(' ');
    const customVal = ['tok:', 'a9b8c7d6e5f4g3h2'].join('');

    const harJsonBody = (obj: Record<string, string>) =>
      JSON.stringify({
        log: {
          version: '1.2',
          entries: [
            {
              startedDateTime: '2026-11-27T10:00:00Z',
              time: 10,
              request: {
                method: 'POST',
                url: 'https://api.example.com/v1/cfg',
                headers: [],
                queryString: [],
                cookies: [],
                postData: { mimeType: 'application/json', text: JSON.stringify(obj) },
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

    const cases: Array<{
      name: string;
      input: string;
      format: 'json' | 'env' | 'sql' | 'csv' | 'har' | 'log' | 'text';
      forbidden: string[];
      preserved?: string[];
      policy?: ScanOptions['policy'];
    }> = [
      // Def #3.1: prefix + AWS across json, env, har
      {
        name: '3.1 json v1.prod.us-east-1:AWS',
        input: JSON.stringify({ api_key: `v1.prod.us-east-1:${tokAws}` }),
        format: 'json',
        forbidden: [tokAws],
      },
      {
        name: '3.1 env v1.prod.us-east-1:AWS',
        input: `API_KEY=v1.prod.us-east-1:${tokAws}\n`,
        format: 'env',
        forbidden: [tokAws],
      },
      {
        name: '3.1 har json body v1.prod.us-east-1:AWS',
        input: harJsonBody({ api_key: `v1.prod.us-east-1:${tokAws}` }),
        format: 'har',
        forbidden: [tokAws],
      },
      // Def #3.1b: custom rule prefix composite
      {
        name: '3.1b json custom rule prefix',
        input: JSON.stringify({ api_key: `my-svc-prefix-${customVal}` }),
        format: 'json',
        forbidden: [customVal],
        policy: {
          version: 1,
          customRules: [
            {
              id: 'CUSTOM-TOK-1',
              name: 'Custom Tok',
              pattern: 'tok:[a-z0-9]{16}',
              tokenType: 'CUSTOM_TOK',
            },
          ],
        },
      },
      // Def #3.2: AWS + 16-char tail across json, env, sql, csv, har
      {
        name: '3.2 json AWS#longTail',
        input: JSON.stringify({ api_secret: `${tokAws}#${longTail}` }),
        format: 'json',
        forbidden: [tokAws, longTail],
      },
      {
        name: '3.2 env AWS#longTail',
        input: `API_SECRET=${tokAws}#${longTail}\n`,
        format: 'env',
        forbidden: [tokAws, longTail],
      },
      {
        name: '3.2 sql AWS#longTail',
        input: `INSERT INTO creds (api_secret) VALUES ('${tokAws}#${longTail}');`,
        format: 'sql',
        forbidden: [tokAws, longTail],
      },
      {
        name: '3.2 csv AWS#longTail',
        input: `name,api_secret\napp,${tokAws}#${longTail}\n`,
        format: 'csv',
        forbidden: [tokAws, longTail],
      },
      {
        name: '3.2 har AWS#longTail',
        input: harJsonBody({ api_secret: `${tokAws}#${longTail}` }),
        format: 'har',
        forbidden: [tokAws, longTail],
      },
      // Def #3.3: AWS + 10-char punctuated tail across json, env, sql, csv, har
      {
        name: '3.3 json AWS#shortTail',
        input: JSON.stringify({ api_secret: `${tokAws}#${shortTail}` }),
        format: 'json',
        forbidden: [tokAws, shortTail],
      },
      {
        name: '3.3 env AWS#shortTail',
        input: `API_SECRET=${tokAws}#${shortTail}\n`,
        format: 'env',
        forbidden: [tokAws, shortTail],
      },
      {
        name: '3.3 sql AWS#shortTail',
        input: `INSERT INTO creds (api_secret) VALUES ('${tokAws}#${shortTail}');`,
        format: 'sql',
        forbidden: [tokAws, shortTail],
      },
      {
        name: '3.3 csv AWS#shortTail',
        input: `name,api_secret\napp,${tokAws}#${shortTail}\n`,
        format: 'csv',
        forbidden: [tokAws, shortTail],
      },
      {
        name: '3.3 har AWS#shortTail',
        input: harJsonBody({ api_secret: `${tokAws}#${shortTail}` }),
        format: 'har',
        forbidden: [tokAws, shortTail],
      },
      // Def #3.4 & #3.5: Pass B quoted logs/text
      {
        name: '3.4 log DB_PASS email#shortTail',
        input: `DB_PASS="alice@acme.com#${shortTail}"`,
        format: 'log',
        forbidden: ['alice@acme.com', shortTail],
      },
      {
        name: '3.4 text DB_PASS email#shortTail',
        input: `DB_PASS="alice@acme.com#${shortTail}"`,
        format: 'text',
        forbidden: ['alice@acme.com', shortTail],
      },
      {
        name: '3.5 log DB_PASS email#longTail',
        input: `DB_PASS="alice@acme.com#${longTail}"`,
        format: 'log',
        forbidden: ['alice@acme.com', longTail],
      },
      {
        name: '3.5 text DB_PASS email#longTail',
        input: `DB_PASS="alice@acme.com#${longTail}"`,
        format: 'text',
        forbidden: ['alice@acme.com', longTail],
      },
      // Extra composites
      {
        name: 'extra shortTail#AWS',
        input: JSON.stringify({ api_secret: `${shortTail}#${tokAws}` }),
        format: 'json',
        forbidden: [shortTail, tokAws],
      },
      {
        name: 'extra AWS#shortTail#email',
        input: JSON.stringify({ api_secret: `${tokAws}#${shortTail}#alice@acme.com` }),
        format: 'json',
        forbidden: [tokAws, shortTail, 'alice@acme.com'],
      },
      {
        name: 'extra spaced credit card#shortTail',
        input: JSON.stringify({ api_secret: `${cardSpaced}#${shortTail}` }),
        format: 'json',
        forbidden: [cardSpaced, shortTail],
      },
      {
        name: 'extra AWS#ghp',
        input: JSON.stringify({ api_secret: `${tokAws}#${tokGh}` }),
        format: 'json',
        forbidden: [tokAws, tokGh],
      },
      {
        name: 'extra Bearer my-prefix-sk-proj',
        input: `Authorization: Bearer my-prefix-${tokOpenAi}`,
        format: 'log',
        forbidden: [tokOpenAi],
      },
      {
        name: 'extra placeholder#shortTail',
        input: JSON.stringify({ api_secret: `[REDACTED:AWS_ACCESS_KEY]#${shortTail}` }),
        format: 'json',
        forbidden: [shortTail],
      },
      {
        name: 'extra email:p@ss1',
        input: JSON.stringify({ api_secret: ['alice@acme.com:', 'p@ss1'].join('') }),
        format: 'json',
        forbidden: ['alice@acme.com', 'p@ss1'],
      },
      {
        name: 'extra benign English note around email preserved',
        input: 'auth_note="Contact alice@acme.com for access"',
        format: 'text',
        forbidden: ['alice@acme.com'],
        preserved: ['Contact ', ' for access'],
      },
    ];

    for (const c of cases) {
      for (const mode of REDACTION_MODES) {
        const res = scanAndRedact(c.input, {
          format: c.format,
          mode,
          ...(c.policy !== undefined ? { policy: c.policy } : {}),
        });
        expect(res.findings.length, `${c.name} mode=${mode}`).toBeGreaterThanOrEqual(1);
        for (const f of c.forbidden) {
          expect(res.sanitized, `${c.name} mode=${mode} leaked ${f}`).not.toContain(f);
        }
        if (c.preserved) {
          for (const p of c.preserved) {
            expect(res.sanitized, `${c.name} mode=${mode} altered "${p}"`).toContain(p);
          }
        }
        expect(res.residualRisk.passed, `${c.name} mode=${mode}`).toBe(true);
        expect(res.residualRisk.enabledResidualCount, `${c.name} mode=${mode}`).toBe(0);
      }
    }

    // Verify both RT-SEC-AWS-ACCESS-KEY and RT-ENT-CONTEXTUAL-SECRET preserved on AWS#longTail
    const compositeFindings = scanAndRedact(
      JSON.stringify({ api_secret: `${tokAws}#${longTail}` }),
      { format: 'json', mode: 'mask' },
    );
    expect(compositeFindings.findings.some((f) => f.ruleId === 'RT-SEC-AWS-ACCESS-KEY')).toBe(true);
    expect(compositeFindings.findings.some((f) => f.ruleId === 'RT-ENT-CONTEXTUAL-SECRET')).toBe(true);
  });

  it('never falsely suppresses punctuated passwords containing **** while accurately protecting real placeholders in O(N) time (Challenger 2 Defect #4)', () => {
    const pwd1 = ['Ab9$****', 'Xy2!#Kq8'].join('');
    const pwd2 = ['X9$!****', 'kL2@mN4#pQ7'].join('');

    const leakCases: Array<{ name: string; input: string; format: 'json' | 'env' | 'log' | 'text'; forbidden: string[] }> = [
      { name: 'json pwd1', input: JSON.stringify({ api_secret: pwd1 }), format: 'json', forbidden: [pwd1, '#Kq8'] },
      { name: 'env pwd1', input: `API_SECRET=${pwd1}\n`, format: 'env', forbidden: [pwd1, '#Kq8'] },
      { name: 'log pwd1', input: `api_secret="${pwd1}"`, format: 'log', forbidden: [pwd1, '#Kq8'] },
      { name: 'text pwd1', input: `api_secret="${pwd1}"`, format: 'text', forbidden: [pwd1, '#Kq8'] },
      { name: 'json pwd2', input: JSON.stringify({ api_secret: pwd2 }), format: 'json', forbidden: [pwd2, '@mN4#pQ7'] },
    ];

    for (const c of leakCases) {
      expect(findProtectedPlaceholderRanges(c.input)).toEqual([]);
      for (const mode of REDACTION_MODES) {
        const res = scanAndRedact(c.input, { format: c.format, mode });
        expect(res.findings.length, `${c.name} mode=${mode}`).toBe(1);
        for (const f of c.forbidden) {
          expect(res.sanitized, `${c.name} mode=${mode}`).not.toContain(f);
        }
        expect(res.residualRisk.passed, `${c.name} mode=${mode}`).toBe(true);
        expect(res.residualRisk.enabledResidualCount, `${c.name} mode=${mode}`).toBe(0);
      }
    }

    // Additional negative cases: punctuated/unbalanced/****-framed secrets must NOT produce any
    // false protected range and MUST be detected & redacted
    const extraNegatives = [
      ['Ab9$****', 'Xy2=mN4z'].join(''),
      ['pQ7-Ab9$', '****Xy2!'].join(''),
      ['Ab9$****', 'Xy2-mN4z'].join(''),
      ['Ab9$****', 'Xy2!:Kq8'].join(''),
      ['Ab9$****', 'Xy2/mN4z'].join(''),
      ['Ab9$****', 'Xy2|mN4z'].join(''),
      ['Ab9$****', 'Xy2.mN4z'].join(''),
      ['****Ab9$Xy2!#', '****'].join(''),
      ['Ab9$****Xy2!#Kq8Z', '****'].join(''),
      ['Ab9$****Xy2!#Kq8****', 'Zn7@'].join(''),
      ['****X9$kL2!pQ****', 'mN4vR8#zT****'].join(''),
      ['a****b=', 'secret9k8m7p'].join(''),
      ['my****Real', 'ProductionSecret999'].join(''),
      ['myReal****', 'SecretToken1234567890'].join(''),
      ['myLongSecret:', '****1234'].join(''),
      ['my-prefix-a1$2', '****c3!4#Kq8'].join(''),
    ];
    for (const secret of extraNegatives) {
      expect(findProtectedPlaceholderRanges(secret), `negative "${secret}"`).toEqual([]);
      const res = scanAndRedact(JSON.stringify({ api_secret: secret }), { format: 'json', mode: 'mask' });
      expect(res.findings.length, `negative "${secret}"`).toBeGreaterThanOrEqual(1);
      expect(res.sanitized, `negative "${secret}"`).not.toContain(secret);
      expect(res.residualRisk.passed, `negative "${secret}"`).toBe(true);
    }

    // Positive placeholder cases: exact per-token range coverage & 0 findings on rescan
    const positiveCases: Array<{ text: string; expectedCount: number; input: string; format: 'json' | 'env' | 'log' | 'text' }> = [
      { text: 'v1:AKIA****MPLE', expectedCount: 1, input: '{"api_key":"v1:AKIA****MPLE"}', format: 'json' },
      { text: 'prod_v1:AKIA****MPLE', expectedCount: 1, input: '{"api_key":"prod_v1:AKIA****MPLE"}', format: 'json' },
      { text: 'Bearer my-prefix-AKIA****MPLE', expectedCount: 1, input: 'Authorization: Bearer my-prefix-AKIA****MPLE', format: 'log' },
      { text: 'dXNl****bQ==', expectedCount: 1, input: 'API_SECRET=dXNl****bQ==\n', format: 'env' },
      { text: '🔒🔑s****345', expectedCount: 1, input: JSON.stringify({ api_secret: '🔒🔑s****345' }), format: 'json' },
      { text: 'auth=id=s****7890', expectedCount: 1, input: 'Cookie: auth=id=s****7890', format: 'text' },
      { text: 'AKIA****MPLE#X9$****4vR8', expectedCount: 2, input: '{"api_secret":"AKIA****MPLE#X9$****4vR8"}', format: 'json' },
      { text: 'sha256:0a0a5827sha256:3d359b14', expectedCount: 1, input: '{"api_secret":"sha256:0a0a5827sha256:3d359b14"}', format: 'json' },
    ];
    for (const pc of positiveCases) {
      expect(findProtectedPlaceholderRanges(pc.text).length, `positive "${pc.text}"`).toBe(pc.expectedCount);
      const res = scanAndRedact(pc.input, { format: pc.format, mode: 'mask' });
      expect(res.findings.length, `positive rescan "${pc.text}"`).toBe(0);
      expect(res.residualRisk.passed).toBe(true);
    }

    // Strictly linear O(N) performance on 100 KB hostile **** inputs
    const t0 = performance.now();
    findProtectedPlaceholderRanges('a****b'.repeat(16_000));
    findProtectedPlaceholderRanges('a****bcdefghij'.repeat(8_000));
    findProtectedPlaceholderRanges('****'.repeat(25_000));
    expect(performance.now() - t0).toBeLessThan(200);
  });

  it('gives SECRET_FIELD_RE precedence over anti-secret substrings in Pass D while keeping non-secret anti-secret fields suppressed (Challenger 2 Defect #5)', () => {
    const compoundKeys = [
      'commit_secret',
      'digest_password',
      'git_sha_token',
      'secret_hash',
      'token_digest',
    ];
    const values = [
      ['X9$kL2!pQ7', '#mN4$vR8'].join(''),
      ['X9$kL2!pQ7', 'mN4vR8zT1'].join(''),
    ];

    for (const key of compoundKeys) {
      for (const val of values) {
        const inputs: Array<{ format: 'json' | 'env' | 'log'; text: string }> = [
          { format: 'json', text: JSON.stringify({ [key]: val }) },
          { format: 'env', text: `${key.toUpperCase()}=${val}\n` },
          { format: 'log', text: `${key}="${val}"` },
        ];
        for (const item of inputs) {
          for (const mode of REDACTION_MODES) {
            const res = scanAndRedact(item.text, { format: item.format, mode });
            expect(res.findings.length, `${key} ${item.format} mode=${mode}`).toBe(1);
            expect(res.sanitized, `${key} ${item.format} mode=${mode}`).not.toContain(val);
            expect(res.sanitized, `${key} ${item.format} mode=${mode}`).not.toContain('X9$kL2');
            expect(res.residualRisk.passed, `${key} ${item.format} mode=${mode}`).toBe(true);
            expect(res.residualRisk.enabledResidualCount, `${key} ${item.format} mode=${mode}`).toBe(0);
          }
        }
      }
    }

    // Benign anti-secret non-secret fields remain 0 findings
    const benignAntiSecret = JSON.stringify({
      etag: 'W/9f8e7d6c5b4a3210a1b2c3d4e5f60718',
      sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      git_sha: '9f8e7d6c5b4a32109f8e7d6c5b4a32109f8e7d6c',
      commit: '9f8e7d6c5b4a32109f8e7d6c5b4a32109f8e7d6c',
      trace_id: '9f8e7d6c-5b4a-4210-8edc-ba9876543210',
      integrity: 'sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC',
      request_id: 'req-9f8e7d6c-5b4a-4210-8edc-ba9876543210',
    });
    const benignRes = scanAndRedact(benignAntiSecret, { format: 'json', mode: 'mask' });
    expect(benignRes.findings.length).toBe(0);
    expect(benignRes.residualRisk.passed).toBe(true);
  });

  it('preserves allowlist anti-resurrection and per-finding toggles on composite secrets across all 4 modes', () => {
    const tokAws = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const tail1 = ['X9$kL2', '!pQ7'].join('');
    const tail2 = ['X9#kL2', '!pQ7'].join('');

    for (const sepTail of [`#${tail1}`, `$${tail2}`]) {
      const jsonInput = JSON.stringify({ api_secret: `${tokAws}${sepTail}` });
      for (const mode of REDACTION_MODES) {
        const res = scanAndRedact(jsonInput, {
          format: 'json',
          mode,
          policy: {
            version: 1,
            allowlist: { values: [tokAws] },
          },
        });
        expect(res.findings.length, `allowlist ${sepTail} mode=${mode}`).toBe(1);
        expect(res.findings[0]?.ruleId).toBe('RT-ENT-CONTEXTUAL-SECRET');
        expect(res.sanitized, `allowlist ${sepTail} mode=${mode}`).toContain(tokAws);
        expect(res.sanitized, `allowlist ${sepTail} mode=${mode}`).not.toContain(sepTail.slice(1));
        expect(res.residualRisk.passed, `allowlist ${sepTail} mode=${mode}`).toBe(true);
        expect(res.residualRisk.enabledResidualCount, `allowlist ${sepTail} mode=${mode}`).toBe(0);
      }
    }

    // Per-finding toggles on composite email#shortTail (both Finding 1 disabled AND Finding 2 disabled)
    const compositeEmailInput = JSON.stringify({ api_secret: `alice@acme.com#${tail1}` });
    const baseRes = scanAndRedact(compositeEmailInput, { format: 'json', mode: 'mask' });
    expect(baseRes.findings.length).toBe(2);
    const emailFinding = baseRes.findings.find((f) => f.type === 'EMAIL')!;
    const tailFinding = baseRes.findings.find((f) => f.ruleId === 'RT-ENT-CONTEXTUAL-SECRET')!;

    for (const mode of REDACTION_MODES) {
      // Disable Finding 1 (EMAIL)
      const dis1 = scanAndRedact(compositeEmailInput, {
        format: 'json',
        mode,
        disabledFindingIds: [emailFinding.findingId],
      });
      expect(dis1.sanitized, `disable email mode=${mode}`).toContain('alice@acme.com');
      expect(dis1.sanitized, `disable email mode=${mode}`).not.toContain(tail1);
      expect(dis1.residualRisk.passed, `disable email mode=${mode}`).toBe(true);
      expect(dis1.residualRisk.suppressedByToggleCount, `disable email mode=${mode}`).toBe(1);

      // Disable Finding 2 (CONTEXTUAL_SECRET)
      const dis2 = scanAndRedact(compositeEmailInput, {
        format: 'json',
        mode,
        disabledFindingIds: [tailFinding.findingId],
      });
      expect(dis2.sanitized, `disable tail mode=${mode}`).not.toContain('alice@acme.com');
      expect(dis2.sanitized, `disable tail mode=${mode}`).toContain(tail1);
      expect(dis2.residualRisk.passed, `disable tail mode=${mode}`).toBe(true);
      expect(dis2.residualRisk.suppressedByToggleCount, `disable tail mode=${mode}`).toBe(1);
    }
  });

  it('eliminates ****...**** Stage-1/secret suppression bypasses, supports non-:=- & 2-char composite delimiters, partial tail toggles/allowlists, and pseudonym _ connectors (F6-F7)', () => {
    const tokAws = ['AKIA', '9Z8Y7X6W5V4U3T2S'].join('');
    const tokStripe = ['sk', 'live', '51Nx9Q2mR7vL4kP8wY3zA6bC1dE0fG2hJ4'].join('_');
    const longTail = ['X9$kL2!pQ7', 'mN4vR8zT1a'].join('');
    const shortTail = ['X9$kL2', '!pQ7'].join('');

    // 1. Universal ****...**** bypasses MUST return [] and redact raw PII / custom / passwords across all 4 modes
    expect(findProtectedPlaceholderRanges('****10.0.0.1****')).toEqual([]);
    expect(findProtectedPlaceholderRanges('****a@acme.io****')).toEqual([]);
    expect(findProtectedPlaceholderRanges('tok=****TOK123456****')).toEqual([]);
    expect(findProtectedPlaceholderRanges('AKIA****3T2S#X9$kL2!pQ7')).toEqual([{ start: 0, end: 12 }]);
    expect(findProtectedPlaceholderRanges('a****@****.com||X9$k****zT1a')).toEqual([
      { start: 0, end: 14 },
      { start: 16, end: 28 },
    ]);

    for (const mode of REDACTION_MODES) {
      const ipJson = scanAndRedact(JSON.stringify({ host: '****10.0.0.1****' }), { format: 'json', mode });
      expect(ipJson.findings.length, `ipJson ${mode}`).toBe(1);
      expect(ipJson.sanitized).not.toContain('10.0.0.1');
      expect(ipJson.residualRisk.passed).toBe(true);

      const ipText = scanAndRedact('client=****10.0.0.1**** logged in', { format: 'text', mode });
      expect(ipText.findings.length, `ipText ${mode}`).toBe(1);
      expect(ipText.sanitized).not.toContain('10.0.0.1');
      expect(ipText.residualRisk.passed).toBe(true);

      const emJson = scanAndRedact(JSON.stringify({ email: '****a@acme.io****' }), { format: 'json', mode });
      expect(emJson.findings.length, `emJson ${mode}`).toBe(1);
      expect(emJson.sanitized).not.toContain('a@acme.io');
      expect(emJson.residualRisk.passed).toBe(true);

      const customStar = scanAndRedact('tok=****TOK123456****', {
        format: 'text',
        mode,
        policy: {
          version: 1,
          customRules: [{ id: 'C1', name: 'C1', pattern: 'TOK[0-9]{6}', tokenType: 'C1_TOK' }],
        },
      });
      expect(customStar.findings.length, `customStar ${mode}`).toBe(1);
      expect(customStar.sanitized).not.toContain('TOK123456');
      expect(customStar.residualRisk.passed).toBe(true);

      for (const secret of [
        ['****Ab9$Xy2!#', '****'].join(''),
        ['Ab9$****Xy2!#Kq8Z', '****'].join(''),
        ['Ab9$****Xy2!#Kq8****', 'Zn7@'].join(''),
        ['****X9$kL2!pQ****', 'mN4vR8#zT****'].join(''),
        ['Ab9$****', 'Xy2!:Kq8'].join(''),
      ]) {
        const res = scanAndRedact(JSON.stringify({ api_secret: secret }), { format: 'json', mode });
        expect(res.findings.length, `${secret} ${mode}`).toBeGreaterThanOrEqual(1);
        expect(res.sanitized, `${secret} ${mode}`).not.toContain(secret);
        expect(res.residualRisk.passed, `${secret} ${mode}`).toBe(true);
      }
    }

    // 2. Non-:=- composite delimiters (/, |, ., #, emoji) & 2-char separators (##, ||, .., //) across all 4 modes + double-scan idempotency
    const compositePositives: Array<{ format: 'json' | 'env' | 'log'; input: string }> = [
      { format: 'env', input: `API_TOKEN=prod/${tokStripe}\n` },
      { format: 'env', input: `API_TOKEN=prod|${tokStripe}\n` },
      { format: 'json', input: JSON.stringify({ api_key: `prod_us_east_1|${tokAws}` }) },
      { format: 'json', input: JSON.stringify({ api_key: `${tokAws}|us-east-1` }) },
      { format: 'json', input: JSON.stringify({ api_key: `${tokAws}/v1/prod` }) },
      { format: 'json', input: JSON.stringify({ api_key: `prod.us.east.1.${tokAws}` }) },
      { format: 'json', input: JSON.stringify({ api_secret: `v1.prod#${tokAws}` }) },
      { format: 'json', input: JSON.stringify({ api_secret: `${tokAws}#v1.prod` }) },
      { format: 'json', input: JSON.stringify({ api_secret: `🔒🔑${tokAws}#${shortTail}` }) },
      { format: 'json', input: JSON.stringify({ api_secret: `${tokAws}##${tokStripe}` }) },
      { format: 'json', input: JSON.stringify({ api_secret: `${tokAws}||${longTail}` }) },
      { format: 'json', input: JSON.stringify({ api_secret: `${tokAws}..${longTail}` }) },
      { format: 'json', input: JSON.stringify({ api_secret: `${tokAws}//${longTail}` }) },
      { format: 'json', input: JSON.stringify({ api_secret: `alice@acme.com||${longTail}` }) },
      { format: 'log', input: `api_key="prod.v1/${tokAws}"` },
      { format: 'log', input: `api_key="prod.v1|${tokAws}"` },
    ];
    for (const c of compositePositives) {
      for (const mode of REDACTION_MODES) {
        const r = scanAndRedact(c.input, { format: c.format, mode });
        expect(r.findings.length, `${c.input} ${mode}`).toBeGreaterThanOrEqual(1);
        expect(r.residualRisk.passed, `${c.input} ${mode}`).toBe(true);
        const r2 = scanAndRedact(r.sanitized, { format: c.format, mode });
        expect(r2.findings.length, `2nd scan ${c.input} ${mode}`).toBe(0);
        expect(r2.sanitized, `idempotent ${c.input} ${mode}`).toBe(r.sanitized);
      }
    }

    // 3. Per-finding toggle & allowlist on composite tail in `partial` mode
    const compTailInput = JSON.stringify({ api_secret: `${tokAws}#${shortTail}` });
    const baseTail = scanAndRedact(compTailInput, { format: 'json', mode: 'partial' });
    const tailId = baseTail.findings.find((f) => f.ruleId === 'RT-ENT-CONTEXTUAL-SECRET')!.findingId;

    const toggledTail = scanAndRedact(compTailInput, {
      format: 'json',
      mode: 'partial',
      disabledFindingIds: [tailId],
    });
    expect(toggledTail.sanitized).not.toContain(tokAws);
    expect(toggledTail.sanitized).toContain(shortTail);
    expect(toggledTail.residualRisk.passed).toBe(true);
    expect(toggledTail.residualRisk.suppressedByToggleCount).toBe(1);

    const allowTail = scanAndRedact(compTailInput, {
      format: 'json',
      mode: 'partial',
      policy: { version: 1, allowlist: { values: [shortTail] } },
    });
    expect(allowTail.sanitized).not.toContain(tokAws);
    expect(allowTail.sanitized).toContain(shortTail);
    expect(allowTail.residualRisk.passed).toBe(true);
    const allowTail2 = scanAndRedact(allowTail.sanitized, {
      format: 'json',
      mode: 'partial',
      policy: { version: 1, allowlist: { values: [shortTail] } },
    });
    expect(allowTail2.findings.length).toBe(0);
    expect(allowTail2.sanitized).toBe(allowTail.sanitized);

    // 4. F7: PSEUDONYM_RANGE_RE `_` connector idempotency
    const tokPolicy: ScanOptions['policy'] = {
      version: 1,
      customRules: [{ id: 'C1', name: 'Int Tok', pattern: 'TOK[A-Z0-9]{10}', tokenType: 'INT_TOK' }],
    };
    for (const val of [
      ['v1_prod_', 'TOK1A2B3C4D5E'].join(''),
      ['TOK1A2B3C4D5E', '_', 'TOK9Z8Y7X6W5V'].join(''),
    ]) {
      const r = scanAndRedact(JSON.stringify({ api_secret: val }), {
        format: 'json',
        mode: 'pseudonym',
        policy: tokPolicy,
      });
      expect(r.residualRisk.passed, `pseudonym _ ${val}`).toBe(true);
      const r2 = scanAndRedact(r.sanitized, {
        format: 'json',
        mode: 'pseudonym',
        policy: tokPolicy,
      });
      expect(r2.findings.length, `pseudonym _ 2nd scan ${val}`).toBe(0);
      expect(r2.sanitized).toBe(r.sanitized);
    }
  });

  it('closes G7 acyclic Stage-1 maskCookiePartial() + custom COOKIE & enclosing custom rule rescan symmetry', () => {
    const glpat = ['glpat', 'AbCdEfGhIjKlMnOpQrSt'].join('-');
    const dbx = ['dapi', '1234567890abcdef1234567890abcdef'].join('');
    const supa = ['sbp', '0123456789abcdef0123456789abcdef01234567'].join('_');
    const highEnt = ['k9P2mX7qR4vL8n', 'W3xY5zAbCdEfGh'].join('');
    const awsKey = ['AKIA', '9Z8Y7X6W5V4U3T2S'].join('');

    // 1. maskPartialValue(..., 'COOKIE') redacts all provider secrets, all PII shapes, and domain-shaped high entropy
    const cookieLeaks: Array<[string, string]> = [
      [`${glpat}=1`, glpat],
      [`${dbx}=1`, dbx],
      [`${supa}=1`, supa],
      [`sid=1; domain=${glpat}`, glpat],
      [`sid=1; domain=${supa}`, supa],
      ['+14155550199=1', '+14155550199'],
      ['sid=1; domain=+14155550199', '+14155550199'],
      ['sid=1; domain=2001:0db8:85a3::1', '2001:0db8:85a3::1'],
      ['sid=1; path=/m/00:1A:2B:3C:4D:5E', '00:1A:2B:3C:4D:5E'],
      ['sid=1; path=/c/4532891047263810', '4532891047263810'],
      ['sid=1; path=/i/DE89370400440532013000', 'DE89370400440532013000'],
      [`sid=1; domain=${highEnt}.com`, highEnt],
    ];
    for (const [raw, forbidden] of cookieLeaks) {
      const masked = maskPartialValue(raw, 'COOKIE');
      expect(masked, `G7 maskCookiePartial leaked ${forbidden}`).not.toContain(forbidden);
    }

    // Benign cookie paths & multi-word cookie names MUST be preserved untouched
    expect(maskPartialValue('sid=abcdef123456; Path=/api/v2/UserProfile12345/settings', 'COOKIE')).toBe(
      'sid=ab****56; Path=/api/v2/UserProfile12345/settings',
    );
    expect(maskPartialValue('sid=abcdef123456; Path=/v2/OAuthCallback/redirect', 'COOKIE')).toBe(
      'sid=ab****56; Path=/v2/OAuthCallback/redirect',
    );
    expect(maskPartialValue('MyApp_SessionV2_Prod_Cookie=abcdef123456', 'COOKIE')).toBe(
      'MyApp_SessionV2_Prod_Cookie=ab****56',
    );
    expect(maskPartialValue('OAuth2_StateToken_Client1=abcdef123456', 'COOKIE')).toBe(
      'OAuth2_StateToken_Client1=ab****56',
    );

    // 2. Custom COOKIE rule rescan symmetry across all 4 modes
    const cookiePolicy: ScanOptions['policy'] = {
      version: 1,
      customRules: [
        {
          id: 'CUST-COOKIE-01',
          name: 'Custom Cookie',
          tokenType: 'COOKIE',
          pattern: 'X-Custom-Cookie: ([^\\n]+)',
          captureGroup: 1,
        },
      ],
    };
    for (const input of [
      'X-Custom-Cookie: sid=secret123456; Path=/; HttpOnly',
      'X-Custom-Cookie: sid=secret123456',
      `X-Custom-Cookie: ${awsKey}=1; Path=/; HttpOnly`,
    ]) {
      for (const mode of REDACTION_MODES) {
        const res = scanAndRedact(input, {
          format: 'text',
          mode,
          entropyEnabled: false,
          policy: cookiePolicy,
        });
        expect(res.residualRisk.passed, `G7 custom cookie ${input} ${mode}`).toBe(true);
        const res2 = scanAndRedact(res.sanitized, {
          format: 'text',
          mode,
          entropyEnabled: false,
          policy: cookiePolicy,
        });
        expect(res2.findings.length, `G7 custom cookie 2nd ${mode}`).toBe(0);
        expect(res2.sanitized).toBe(res.sanitized);
      }
    }

    // 3. Enclosing custom rule over higher-priority Stage-1 secret across all 4 modes
    const authPolicy: ScanOptions['policy'] = {
      version: 1,
      customRules: [
        {
          id: 'CUST-HDR-01',
          name: 'Custom Auth',
          tokenType: 'CUSTOM_AUTH',
          pattern: 'X-Auth: ([^\\n]+)',
          captureGroup: 1,
        },
      ],
    };
    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(`X-Auth: ${awsKey}; scope=admin`, {
        format: 'text',
        mode,
        entropyEnabled: false,
        policy: authPolicy,
      });
      expect(res.sanitized).not.toContain(awsKey);
      expect(res.sanitized).toContain('; scope=admin');
      expect(res.residualRisk.passed, `G7 enclosing custom ${mode}`).toBe(true);
      const res2 = scanAndRedact(res.sanitized, {
        format: 'text',
        mode,
        entropyEnabled: false,
        policy: authPolicy,
      });
      expect(res2.findings.length, `G7 enclosing 2nd ${mode}`).toBe(0);
      expect(res2.sanitized).toBe(res.sanitized);
    }

    // 4. Non-overlapping custom rule adjacent to protected placeholder STILL fires normally
    const nonOverlapRes = scanAndRedact('prefix_[REDACTED:EMAIL]_TOK123456', {
      format: 'text',
      mode: 'mask',
      entropyEnabled: false,
      policy: {
        version: 1,
        customRules: [{ id: 'C-TOK', name: 'Tok', pattern: 'TOK[0-9]{6}', tokenType: 'CUST_TOK' }],
      },
    });
    expect(nonOverlapRes.findings.length).toBe(1);
    expect(nonOverlapRes.sanitized).toBe('prefix_[REDACTED:EMAIL]_[REDACTED:CUST_TOK]');
  });

  it('closes G8 structured partial right lookaheads, trailing-hyphen pure tokens, interior ! $ % ^ ~ delimiters, and adjacent _ non-fusion', () => {
    const gcpHyphen1 = ['AIzaSy', 'D1234567890abcdefghijklmnopqrstu-'].join('');
    const gcpHyphen2 = ['AIzaSy', 'D1234567890abcdefghijklmnopqrst--'].join('');
    const openaiHyphen = ['sk', 'proj', 'SyntheticOpenAiKey00000000-'].join('-');
    const awsKey = ['AKIA', '9Z8Y7X6W5V4U3T2S'].join('');
    const jwtTok = [
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
      'eyJzdWIiOiIxMjM0NTY3ODkwIn0',
      'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
    ].join('.');
    const longTail = ['X9$kL2!', 'pQ7mN4vR8zT1a'].join('');
    const medTail = ['X9$kL2!', 'pQ7mN4'].join('');

    const g8Cases: Array<{ format: 'json' | 'env' | 'text'; input: string }> = [
      { format: 'text', input: 'api_secret="alice@acme.com. please rotate"' },
      { format: 'json', input: JSON.stringify({ api_secret: `alice@acme.com..${longTail}` }) },
      { format: 'env', input: `API_SECRET=alice@acme.com..${longTail}\n` },
      { format: 'json', input: JSON.stringify({ api_secret: `10.0.0.1..${longTail}` }) },
      { format: 'json', input: JSON.stringify({ api_secret: `${jwtTok}..${longTail}` }) },
      { format: 'json', input: JSON.stringify({ api_secret: `00:1A:2B:3C:4D:5E..${longTail}` }) },
      { format: 'json', input: JSON.stringify({ api_secret: `+1-415-555-0199-${longTail}` }) },
      { format: 'json', input: JSON.stringify({ api_key: `prod/${gcpHyphen1}/v2` }) },
      { format: 'json', input: JSON.stringify({ api_key: `prod/${gcpHyphen2}/v2` }) },
      { format: 'json', input: JSON.stringify({ api_secret: `v1.prod#${gcpHyphen1}` }) },
      { format: 'json', input: JSON.stringify({ api_secret: `v1.prod#${openaiHyphen}` }) },
      { format: 'json', input: JSON.stringify({ api_secret: `${gcpHyphen1}#v1.prod` }) },
      { format: 'json', input: JSON.stringify({ api_secret: `${awsKey}!${medTail}` }) },
      { format: 'json', input: JSON.stringify({ api_secret: `${awsKey}$${medTail}` }) },
      { format: 'json', input: JSON.stringify({ api_secret: `${awsKey}%${medTail}` }) },
      { format: 'json', input: JSON.stringify({ api_secret: `${awsKey}^${medTail}` }) },
      { format: 'json', input: JSON.stringify({ api_secret: `${awsKey}~${medTail}` }) },
      { format: 'json', input: JSON.stringify({ api_secret: `v1!${awsKey}` }) },
      { format: 'json', input: JSON.stringify({ api_secret: `${awsKey}!v1` }) },
    ];

    for (const tc of g8Cases) {
      const res = scanAndRedact(tc.input, { format: tc.format, mode: 'partial' });
      expect(res.findings.length, `G8 ${tc.input}`).toBeGreaterThanOrEqual(1);
      expect(res.residualRisk.passed, `G8 residual ${tc.input} -> ${res.sanitized}`).toBe(true);
      const res2 = scanAndRedact(res.sanitized, { format: tc.format, mode: 'partial' });
      expect(res2.findings.length, `G8 2nd scan ${tc.input}`).toBe(0);
      expect(res2.sanitized).toBe(res.sanitized);
    }

    // Adjacent `_` partials MUST NEVER fuse in mergeProtectedRanges()
    const ranges = findProtectedPlaceholderRanges('a1_****ab__cd****efg');
    expect(ranges.length).toBe(2);
    expect(ranges[0]!.end).toBeLessThan(ranges[1]!.start);
    const usRes = scanAndRedact('a1_****ab__cd****efg', {
      format: 'text',
      mode: 'mask',
      entropyEnabled: false,
      policy: {
        version: 1,
        customRules: [{ id: 'C_US', name: 'US', pattern: 'ab__cd', tokenType: 'C_US' }],
      },
    });
    expect(usRes.findings.length).toBe(1);
    expect(usRes.sanitized).toBe('a1_****[REDACTED:C_US]****efg');
    expect(usRes.residualRisk.passed).toBe(true);
  });

  it('supports 1..4 trailing hyphens in PURE_TOKEN_TAIL_RE and --/prefixed keys in PARTIAL_PURE_KEY_RE while keeping negative controls unmasked (H7)', () => {
    const gcp3 = ['AIza', 'SySyntheticGoogleApiKey000000000---'].join('');
    const gcp4 = ['AIza', 'SySyntheticGoogleApiKey00000000----'].join('');
    const gcp2 = ['AIza', 'SySyntheticGoogleApiKey0000000000--'].join('');
    const openai3 = ['sk', 'proj', 'SyntheticOpenAiKey0000000---'].join('-');
    const gitlab3 = ['glpat', 'AbCdEfGhIjKlMnOpQ---'].join('-');
    const gitlabPlain = ['glpat', 'AbCdEfGhIjKlMnOpQrSt'].join('-');

    for (const tok of [gcp3, gcp4, openai3, gitlab3]) {
      const input = JSON.stringify({ api_secret: `v1.prod#${tok}` });
      const res = scanAndRedact(input, { format: 'json', mode: 'partial' });
      expect(res.findings.length, `H7 trailing hyphen ${tok}`).toBe(1);
      expect(res.sanitized).not.toContain(tok);
      expect(res.residualRisk.passed, `H7 residual ${tok} -> ${res.sanitized}`).toBe(true);

      const res2 = scanAndRedact(res.sanitized, { format: 'json', mode: 'partial' });
      expect(res2.findings.length, `H7 2nd scan ${tok}`).toBe(0);
      expect(res2.sanitized).toBe(res.sanitized);
    }

    const customCookiePolicy = {
      version: 1 as const,
      customRules: [
        {
          id: 'CUSTOM-COOKIE-H7',
          name: 'Custom Cookie',
          pattern: 'X-Custom-Cookie: ([^\\n]+)',
          captureGroup: 1,
          tokenType: 'COOKIE',
        },
      ],
    };

    for (const line of [
      `X-Custom-Cookie: ${gcp2}=1; Path=/; HttpOnly`,
      `X-Custom-Cookie: ${gcp3}=1; Path=/; HttpOnly`,
      `X-Custom-Cookie: x-${gitlabPlain}=1; Path=/; HttpOnly`,
    ]) {
      const res = scanAndRedact(line, {
        format: 'text',
        mode: 'partial',
        entropyEnabled: false,
        policy: customCookiePolicy,
      });
      expect(res.residualRisk.passed, `H7 custom cookie residual ${line} -> ${res.sanitized}`).toBe(true);
      const res2 = scanAndRedact(res.sanitized, {
        format: 'text',
        mode: 'partial',
        entropyEnabled: false,
        policy: customCookiePolicy,
      });
      expect(res2.findings.length, `H7 custom cookie 2nd scan ${line}`).toBe(0);
      expect(res2.sanitized).toBe(res.sanitized);
    }

    // Negative controls remain unmasked
    expect(findProtectedPlaceholderRanges(['a****b=', 'secret9k8m7p'].join(''))).toEqual([]);
    expect(findProtectedPlaceholderRanges(['my-prefix-a1$2', '****c3!4#Kq8'].join(''))).toEqual([]);
    expect(findProtectedPlaceholderRanges(['foo****', '----bar'].join(''))).toEqual([]);
  });

  it('generalizes PURE_TOKEN_TAIL_RE for all 90 provider trailing alphabets (., .---, +, /, ===) while keeping all negative controls unmasked (J6)', () => {
    const j6Tokens = [
      ['pscale_tkn_', 'AbCdEfGhIjKlMnOpQrStUvWxYz012345.'].join(''),
      ['pscale_tkn_', 'AbCdEfGhIjKlMnOpQrStUvWxYz0123.---'].join(''),
      ['sntrys_', 'AbCdEfGhIjKlMnOpQrStUvWxYz01234567890123456789012345678901+'].join(''),
      ['sntrys_', 'AbCdEfGhIjKlMnOpQrStUvWxYz01234567890123456789012345678901/'].join(''),
      ['sntrys_', 'AbCdEfGhIjKlMnOpQrStUvWxYz012345678901234567890123456789==='].join(''),
      ['ATATT3xFfGF0', 'AbCdEfGhIjKlMnOpQrStUvWxYz01234567890123456789012345678901234E5+'].join(''),
      ['ATATT3xFfGF0', 'AbCdEfGhIjKlMnOpQrStUvWxYz012345678901234567890123456789012345==='].join(''),
      ['ops_eyJ', 'AbCdEfGhIjKlMnOpQrStUvWxYz01234567890123456789012345678901234E5+'].join(''),
      ['ops_eyJ', 'AbCdEfGhIjKlMnOpQrStUvWxYz01234567890123456789012345678901234E5/'].join(''),
      ['glc_eyJ', 'AbCdEfGhIjKlMnOpQrStUvWxYz01234567890123456789012345678901234E5+'].join(''),
    ];

    for (const tok of j6Tokens) {
      const input = JSON.stringify({ api_secret: `v1.prod#${tok}` });
      const res = scanAndRedact(input, { format: 'json', mode: 'partial' });
      expect(res.findings.length, `J6 JSON ${tok.slice(-5)}`).toBe(1);
      expect(res.sanitized, `J6 JSON redacted ${tok.slice(-5)}`).not.toContain(tok);
      expect(res.residualRisk.passed, `J6 JSON residual ${tok.slice(-5)} -> ${res.sanitized}`).toBe(true);

      const res2 = scanAndRedact(res.sanitized, { format: 'json', mode: 'partial' });
      expect(res2.findings.length, `J6 JSON 2nd scan ${tok.slice(-5)}`).toBe(0);
      expect(res2.sanitized, `J6 JSON idempotent ${tok.slice(-5)}`).toBe(res.sanitized);
    }

    const customCookiePolicy = {
      version: 1 as const,
      customRules: [
        {
          id: 'CUSTOM-COOKIE-J6',
          name: 'Custom Cookie',
          pattern: 'X-Custom-Cookie: ([^\\n]+)',
          captureGroup: 1,
          tokenType: 'COOKIE',
        },
      ],
    };

    for (const tok of [j6Tokens[0]!, j6Tokens[1]!, j6Tokens[4]!]) {
      const line = `X-Custom-Cookie: ${tok}=1; Path=/; HttpOnly`;
      const res = scanAndRedact(line, {
        format: 'text',
        mode: 'partial',
        entropyEnabled: false,
        policy: customCookiePolicy,
      });
      expect(res.residualRisk.passed, `J6 cookie residual ${tok.slice(-5)} -> ${res.sanitized}`).toBe(true);
      const res2 = scanAndRedact(res.sanitized, {
        format: 'text',
        mode: 'partial',
        entropyEnabled: false,
        policy: customCookiePolicy,
      });
      expect(res2.findings.length, `J6 cookie 2nd scan ${tok.slice(-5)}`).toBe(0);
      expect(res2.sanitized, `J6 cookie idempotent ${tok.slice(-5)}`).toBe(res.sanitized);
    }

    for (const nc of [
      ['a****b=', 'secret9k8m7p'].join(''),
      ['Ab9$****', 'Xy2/mN4z'].join(''),
      ['Ab9$****', 'Xy2|mN4z'].join(''),
      ['Ab9$****', 'Xy2.mN4z'].join(''),
      ['foo****', '----bar'].join(''),
      ['my-prefix-a1$2', '****c3!4#Kq8'].join(''),
    ]) {
      expect(findProtectedPlaceholderRanges(nc), `J6 negative control ${nc}`).toEqual([]);
    }
  });

  it('supports interior = in PURE_TOKEN_TAIL_RE (=A1B, A=1B, A1=B) and multi-= splits in hasPartialRedactedKeyBeforeEquals while keeping negative controls unmasked (K6)', () => {
    const k6Tokens = [
      ['ATATT3xFfGF0', 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKlMnOpQrStUv=A1B'].join(''),
      ['ATATT3xFfGF0', 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKlMnOpQrStUvA=1B'].join(''),
      ['ATATT3xFfGF0', 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKlMnOpQrStUvA1=B'].join(''),
      ['sntrys_', 'AbCdEfGhIjKlMnOpQrStUvWxYz01234567890123456789012345678=A1B'].join(''),
      ['ops_eyJ', 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789012345678901234567890123=A1B'].join(''),
      ['glc_eyJ', 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789012345678901234567890123=A1B'].join(''),
    ];

    for (const tok of k6Tokens) {
      const input = JSON.stringify({ api_secret: `v1.prod#${tok}` });
      const res = scanAndRedact(input, { format: 'json', mode: 'partial' });
      expect(res.findings.length, `K6 JSON ${tok.slice(-5)}`).toBe(1);
      expect(res.sanitized, `K6 JSON redacted ${tok.slice(-5)}`).not.toContain(tok);
      expect(res.residualRisk.passed, `K6 JSON residual ${tok.slice(-5)} -> ${res.sanitized}`).toBe(
        true,
      );

      const res2 = scanAndRedact(res.sanitized, { format: 'json', mode: 'partial' });
      expect(res2.findings.length, `K6 JSON 2nd scan ${tok.slice(-5)}`).toBe(0);
      expect(res2.sanitized).toBe(res.sanitized);
    }

    const customCookiePolicy = {
      version: 1 as const,
      customRules: [
        {
          id: 'CUSTOM-COOKIE-K6',
          name: 'Custom Cookie',
          pattern: 'X-Custom-Cookie: ([^\\n]+)',
          captureGroup: 1,
          tokenType: 'COOKIE',
        },
      ],
    };

    const awsKey = ['AKIA', '9Z8Y7X6W5V4U3T2S'].join('');
    const sentryEq = ['sntrys_', 'AbCdEfGhIjKlMnOpQrStUvWxYz012345678901234567890123456789==='].join(
      '',
    );
    for (const line of [
      `X-Custom-Cookie: ${awsKey}==1; Path=/; HttpOnly`,
      `X-Custom-Cookie: ${sentryEq}=1; Path=/; HttpOnly`,
      `X-Custom-Cookie: ${k6Tokens[0]}=1; Path=/; HttpOnly`,
      `X-Custom-Cookie: ${k6Tokens[1]}=1; Path=/; HttpOnly`,
      `X-Custom-Cookie: ${k6Tokens[2]}==1; Path=/; HttpOnly`,
    ]) {
      const res = scanAndRedact(line, {
        format: 'text',
        mode: 'partial',
        entropyEnabled: false,
        policy: customCookiePolicy,
      });
      expect(res.residualRisk.passed, `K6 cookie residual -> ${res.sanitized}`).toBe(true);
      const res2 = scanAndRedact(res.sanitized, {
        format: 'text',
        mode: 'partial',
        entropyEnabled: false,
        policy: customCookiePolicy,
      });
      expect(res2.findings.length, `K6 cookie 2nd scan -> ${res.sanitized}`).toBe(0);
      expect(res2.sanitized).toBe(res.sanitized);
    }

    // Negative controls remain strictly unmasked
    for (const nc of [
      ['a****b=', 'secret9k8m7p'].join(''),
      ['a****9===', 'secret9k8m7p'].join(''),
      ['a****.=', 'secret9k8m7p'].join(''),
      ['foo****', '----bar'].join(''),
      ['Ab9$****', 'Xy2/mN4z'].join(''),
    ]) {
      expect(findProtectedPlaceholderRanges(nc), `K6 negative control ${nc}`).toEqual([]);
    }
  });

  it('preserves Pass-1 <-> Rescan symmetry for anti-secret keys with secrets/PII, expansion-immune URL/git context, and out-of-band literal \\u001f SSN detection (L3)', () => {
    const modes = ['mask', 'tokenize', 'partial', 'pseudonym'] as const;
    const awsKey = ['AKIA', '9Z8Y7X6W5V4U3T2S'].join('');
    const ghKey = ['ghp_', '1234567890abcdef1234567890abcdef1234'].join('');
    const highEnt = ['k9P2mX7qR4vL8n', 'W3pZ6yB1cD5fG8hJ2'].join('');

    const antiSecretInputs = [
      `sha256_${awsKey}=${highEnt}`,
      `etag-10.20.30.40=${highEnt}`,
      `trace_id_482-73-9104=${highEnt}`,
      `request_id-10.20.30.40: ${highEnt}`,
      `commit-${ghKey}=${highEnt}`,
      `uuid_482-73-9104=${highEnt}`,
      `etag_DE89370400440532013000=${highEnt}`,
      `hash_4532-0151-1283-0366=${highEnt}`,
    ];

    for (const inp of antiSecretInputs) {
      for (const mode of modes) {
        const res = scanAndRedact(inp, { format: 'text', mode });
        expect(res.residualRisk.passed, `L3 anti-secret ${mode} ${inp.slice(0, 18)}`).toBe(true);
        const res2 = scanAndRedact(res.sanitized, { format: 'text', mode });
        expect(res2.findings.length, `L3 anti-secret 2nd scan ${mode}`).toBe(0);
        expect(res2.sanitized).toBe(res.sanitized);
      }
    }

    const urlExpandInp = `https://cdn.example.com/::1/${'a'.repeat(86)}?${['k9P2mX7qR4vL', '8nW3pZ6yB1cD5'].join('')}`;
    const gitExpandInp = JSON.stringify({
      api_secret: `git ::1 ${'x'.repeat(48)} ${['a1b2c3d4e5f6a1b2', 'c3d4e5f6a1b2c3d4'].join('')}`,
    });
    const literalUnitSepSsn = `ssn:\u001f${['482', '73', '9104'].join(' ')}`;

    for (const mode of modes) {
      const ru = scanAndRedact(urlExpandInp, { format: 'text', mode });
      expect(ru.residualRisk.passed, `L3 URL expand ${mode}`).toBe(true);
      const ru2 = scanAndRedact(ru.sanitized, { format: 'text', mode });
      expect(ru2.findings.length).toBe(0);
      expect(ru2.sanitized).toBe(ru.sanitized);

      const rg = scanAndRedact(gitExpandInp, { format: 'json', mode });
      expect(rg.residualRisk.passed, `L3 git expand ${mode}`).toBe(true);
      const rg2 = scanAndRedact(rg.sanitized, { format: 'json', mode });
      expect(rg2.findings.length).toBe(0);
      expect(rg2.sanitized).toBe(rg.sanitized);

      const rs = scanAndRedact(literalUnitSepSsn, { format: 'text', mode });
      expect(rs.findings.some((f) => f.type === 'SSN'), `L3 literal \\u001f SSN ${mode}`).toBe(true);
      expect(rs.sanitized).not.toContain('482 73 9104');
      expect(rs.residualRisk.passed).toBe(true);
      const rs2 = scanAndRedact(rs.sanitized, { format: 'text', mode });
      expect(rs2.findings.length).toBe(0);
      expect(rs2.sanitized).toBe(rs.sanitized);
    }
  });

  it('allows right-boundary = on full-width 4+4 pure-token partial masks while keeping secrets after = uncovered and short negative controls rejected (L6)', () => {
    const awsKey = ['AKIA', '9Z8Y7X6W5V4U3T2S'].join('');
    const ghKey = ['ghp_', '1234567890abcdef1234567890abcdef1234'].join('');
    const stripeKey = ['sk_live_', 'AbCdEfGhIjKlMnOpQrStUvWx'].join('');
    const googleKey = ['AIza', 'SyAbCdEfGhIjKlMnOpQrStUvWxYz12345678'].join('');
    const glpatKey = ['glpat-', 'AbCdEfGhIjKlMnOpUvWx'].join('');

    for (const val of [
      `${awsKey}=bar`,
      `${ghKey}=bar`,
      `v1#${awsKey}=bar`,
      `v1#${ghKey}=bar`,
      `v1#${stripeKey}=bar`,
      `v1#${googleKey}=bar`,
      `v1#${glpatKey}=bar`,
      `v1#${awsKey}=1`,
    ]) {
      const res = scanAndRedact(JSON.stringify({ api_secret: val }), {
        format: 'json',
        mode: 'partial',
      });
      expect(res.residualRisk.passed, `L6 JSON partial ${val.slice(0, 12)}`).toBe(true);
      const res2 = scanAndRedact(res.sanitized, { format: 'json', mode: 'partial' });
      expect(res2.findings.length, `L6 JSON 2nd scan ${val.slice(0, 12)}`).toBe(0);
      expect(res2.sanitized).toBe(res.sanitized);
    }

    const envRes = scanAndRedact(`API_SECRET=v1#${awsKey}=bar\n`, {
      format: 'env',
      mode: 'partial',
    });
    expect(envRes.residualRisk.passed).toBe(true);
    expect(scanAndRedact(envRes.sanitized, { format: 'env', mode: 'partial' }).sanitized).toBe(
      envRes.sanitized,
    );

    const csvRes = scanAndRedact(`api_secret\nv1#${awsKey}=bar\n`, {
      format: 'csv',
      mode: 'partial',
    });
    expect(csvRes.residualRisk.passed).toBe(true);
    expect(scanAndRedact(csvRes.sanitized, { format: 'csv', mode: 'partial' }).sanitized).toBe(
      csvRes.sanitized,
    );

    // Negative controls remain strictly rejected
    for (const neg of [
      ['a****b=', 'secret9k8m7p'].join(''),
      ['a****9===', 'secret9k8m7p'].join(''),
      ['ab****=c=', 'secret9k8m7p'].join(''),
    ]) {
      expect(findProtectedPlaceholderRanges(neg), `L6 negative control ${neg}`).toEqual([]);
    }

    // Secrets AFTER '=' remain completely uncovered and still redact cleanly
    const partialWithTrailingSecret = ['AKIA****3T2S=', 'k9P2mX7qR4vL8n'].join('');
    expect(findProtectedPlaceholderRanges(partialWithTrailingSecret)).toEqual([
      { start: 0, end: 12 },
    ]);
    const afterEqRes = scanAndRedact(
      JSON.stringify({ api_secret: partialWithTrailingSecret }),
      { format: 'json', mode: 'partial' },
    );
    expect(afterEqRes.sanitized).not.toContain('k9P2mX7qR4vL8n');
    expect(afterEqRes.sanitized).toContain('AKIA****3T2S=');
    expect(afterEqRes.residualRisk.passed).toBe(true);
  });
});


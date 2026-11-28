import { createHmac } from 'node:crypto';

/**
 * Runtime token assembler so zero live-looking provider secrets exist verbatim on disk
 * (protecting GitHub Push Protection and repo self-dogfooding scans while evaluating
 * to exact real-format synthetic tokens at runtime).
 */
export function syn(...segments: string[]): string {
  return segments.join('');
}

// ============================================================================
// 1. Verified Reference Math & Structural Validators
// ============================================================================

export function luhnIsValid(raw: string): boolean {
  const digits = raw.replace(/[\s-]/g, '');
  if (!/^\d{13,19}$/.test(digits)) {
    return false;
  }
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

export function ibanMod97IsValid(raw: string): boolean {
  const compact = raw.replace(/\s+/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(compact)) {
    return false;
  }
  const rearranged = `${compact.slice(4)}${compact.slice(0, 4)}`;
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i += 1) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      remainder = (remainder * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      const val = code - 55; // A=10 .. Z=35
      remainder = (remainder * 100 + val) % 97;
    } else {
      return false;
    }
  }
  return remainder === 1;
}

export function ssnIsValid(raw: string): boolean {
  const m = /^(\d{3})-(\d{2})-(\d{4})$/.exec(raw.trim());
  if (!m) return false;
  const area = Number(m[1]);
  const group = Number(m[2]);
  const serial = Number(m[3]);
  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0) return false;
  if (serial === 0) return false;
  return true;
}

export function shannonEntropy(str: string): number {
  if (str.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const ch of str) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Pure RFC-4180 CSV parser supporting quoted fields, embedded commas, escaped "" quotes,
 * embedded newlines, and both CRLF and LF line endings.
 */
export function parseRfc4180Csv(csv: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;
  let fieldStarted = false;
  let expectDelimiterOrEol = false;
  let i = 0;

  while (i < csv.length) {
    const ch = csv[i];
    if (inQuotes) {
      if (ch === '"') {
        if (csv[i + 1] === '"') {
          field += '"';
          i += 2;
        } else {
          inQuotes = false;
          expectDelimiterOrEol = true;
          i += 1;
        }
      } else {
        field += ch;
        i += 1;
      }
    } else if (expectDelimiterOrEol) {
      if (ch === ',') {
        row.push(field);
        field = '';
        fieldStarted = false;
        expectDelimiterOrEol = false;
        i += 1;
      } else if (ch === '\r') {
        row.push(field);
        rows.push(row);
        row = [];
        field = '';
        fieldStarted = false;
        expectDelimiterOrEol = false;
        i += csv[i + 1] === '\n' ? 2 : 1;
      } else if (ch === '\n') {
        row.push(field);
        rows.push(row);
        row = [];
        field = '';
        fieldStarted = false;
        expectDelimiterOrEol = false;
        i += 1;
      } else {
        throw new Error(
          `Invalid RFC-4180 CSV: unexpected character "${ch}" after closing quote at offset ${i}`,
        );
      }
    } else if (ch === '"') {
      if (fieldStarted) {
        throw new Error(`Invalid RFC-4180 CSV: unexpected quote mid-field at offset ${i}`);
      }
      inQuotes = true;
      fieldStarted = true;
      i += 1;
    } else if (ch === ',') {
      row.push(field);
      field = '';
      fieldStarted = false;
      i += 1;
    } else if (ch === '\r') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
      fieldStarted = false;
      i += csv[i + 1] === '\n' ? 2 : 1;
    } else if (ch === '\n') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
      fieldStarted = false;
      i += 1;
    } else {
      field += ch;
      fieldStarted = true;
      i += 1;
    }
  }

  if (inQuotes) {
    throw new Error('Invalid RFC-4180 CSV: unterminated quoted field');
  }
  if (fieldStarted || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

export type GhaRunnerClass = 'linux-x64' | 'linux-arm64' | 'windows' | 'macos';

export const GHA_2026_RATES_USD_PER_MIN: Readonly<Record<GhaRunnerClass, number>> =
  Object.freeze({
    'linux-x64': 0.006,
    'linux-arm64': 0.005,
    windows: 0.01,
    macos: 0.062,
  });

export interface GhaMonthlyCostBreakdown {
  perMinuteUsd: number;
  billedMinutesPerRun: number;
  billedMonthlyUsd: number;
  exactMonthlyUsd: number;
  roundingWasteUsd: number;
}

function roundCents(n: number): number {
  return Math.round(n * 100) / 100;
}

/**
 * Exact Nov 2026 GitHub Actions monthly spend & whole-minute rounding calculator.
 */
export function computeGha2026MonthlyCost(
  runners: ReadonlyArray<GhaRunnerClass>,
  runsPerMonth: number,
  avgSeconds: number,
): GhaMonthlyCostBreakdown {
  const perMinuteUsd =
    Math.round(
      runners.reduce((acc, r) => acc + GHA_2026_RATES_USD_PER_MIN[r], 0) * 10_000,
    ) / 10_000;
  const billedMinutesPerRun = avgSeconds <= 0 ? 0 : Math.ceil(avgSeconds / 60);
  const exactMinutesPerRun = avgSeconds <= 0 ? 0 : avgSeconds / 60;
  const billedMonthlyRaw = perMinuteUsd * billedMinutesPerRun * runsPerMonth;
  const exactMonthlyRaw = perMinuteUsd * exactMinutesPerRun * runsPerMonth;
  const roundingWasteRaw = Math.max(0, billedMonthlyRaw - exactMonthlyRaw);

  return {
    perMinuteUsd,
    billedMinutesPerRun,
    billedMonthlyUsd: roundCents(billedMonthlyRaw),
    exactMonthlyUsd: roundCents(exactMonthlyRaw),
    roundingWasteUsd: roundCents(roundingWasteRaw),
  };
}

// ============================================================================
// 2. Verified Synthetic PII Fixtures (RT-03)
// ============================================================================

export const PII_FIXTURES = {
  creditCards: {
    valid: {
      visa16: '4532015112830366',
      visaDashed: '4532-0151-1283-0366',
      mastercard5: '5425233430109903',
      mastercard5Spaced: '5425 2334 3010 9903',
      mastercard2: '2221000000000009',
      amex15: '378282246310005',
      discover16: '6011111111111117',
    },
    invalid: {
      visa16Flip: '4532015112830367',
      mastercard5Flip: '5425233430109904',
      mastercard2Flip: '2221000000000008',
      amex15Flip: '378282246310006',
      discover16Flip: '6011111111111118',
    },
  },
  ibans: {
    valid: {
      de: 'DE89370400440532013000',
      gb: 'GB29NWBK60161331926819',
      gbSpaced: 'GB29 NWBK 6016 1331 9268 19',
      fr: 'FR7630006000011234567890189',
      nl: 'NL91ABNA0417164300',
    },
    invalid: {
      deBadCheck: 'DE88370400440532013000',
      gbBadCheck: 'GB28NWBK60161331926819',
      frBadCheck: 'FR7530006000011234567890189',
      nlBadCheck: 'NL90ABNA0417164300',
    },
  },
  ssns: {
    valid: ['247-83-4916', '518-29-7403', '312-64-8291'] as const,
    invalid: {
      areaZero: '000-45-6789',
      area666: '666-45-6789',
      area900: '900-45-6789',
      area987: '987-65-4321',
      groupZero: '247-00-4916',
      serialZero: '247-83-0000',
    },
  },
  emails: {
    valid: {
      primary: 'alice.chen@acmecorp.io',
      ops: 'ops+alerts@prod-payments.net',
      allowlistCandidate: 'dev@example.com',
    },
    invalid: ['not-an-email', 'user@localhost'] as const,
  },
  phones: {
    valid: {
      usE164Dashed: '+1-415-555-0192',
      usE164Compact: '+14155550192',
      usParen: '(415) 555-0192',
      ukE164: '+44 20 7946 0958',
    },
    invalid: ['12345', '000-000'] as const,
  },
  network: {
    ipv4Valid: ['203.0.113.42', '198.51.100.77', '10.42.8.19'] as const,
    ipv4Invalid: ['256.300.1.9', '999.10.20.30', 'v2.14.3'] as const,
    ipv6Valid: [
      '2001:0db8:85a3:0000:0000:8a2e:0370:7334',
      '2001:db8::8a2e:370:7334',
    ] as const,
    macValid: ['00:1A:2B:3C:4D:5E', 'AA-BB-CC-DD-EE-FF'] as const,
  },
} as const;

// ============================================================================
// 3. Synthetic 61-Provider Secret Catalog + Valid 3-Part HS256 JWT (RT-04)
//    Zero placeholder words (EXAMPLE/DUMMY/FAKE/TEST/SAMPLE/PLACEHOLDER/YOUR_)
// ============================================================================

export const SYNTHETIC_JWT_CLAIMS = Object.freeze({
  sub: 'usr_98421',
  email: 'alice.chen@acmecorp.io',
  role: 'admin',
  iat: 1760000000,
  exp: 1893456000,
});

export function buildSyntheticJwt(
  claims: Record<string, unknown> = SYNTHETIC_JWT_CLAIMS,
  signingSecret = syn('hs256_k9mQ2vR7', 'pW4nZ8cF1xJ6'),
): string {
  const headerB64 = Buffer.from(
    JSON.stringify({ alg: 'HS256', typ: 'JWT' }),
    'utf8',
  ).toString('base64url');
  const payloadB64 = Buffer.from(JSON.stringify(claims), 'utf8').toString(
    'base64url',
  );
  const sigB64 = createHmac('sha256', signingSecret)
    .update(`${headerB64}.${payloadB64}`)
    .digest('base64url');
  return `${headerB64}.${payloadB64}.${sigB64}`;
}

export const SYNTHETIC_JWT: string = buildSyntheticJwt();

/** Tier A (32 items): Explicitly contracted provider classes in PROJECT.md RT-04. */
export const SYNTHETIC_SECRET_TIER_A = Object.freeze({
  awsAccessKeyId: syn('AK', 'IA', 'Q9W4M7R2', 'N6K8P3V5'),
  awsTempKeyId: syn('AS', 'IA', 'L8C3V7B2', 'M9N4X6Q2'),
  awsSecretKey: syn('wJalrXUt', 'nFEMI/K7', 'MDENG+bP', 'xRfiCY9K', 'mQ4vZ2nL'),
  githubPat: syn('gh', 'p_', '9kM4vQ7wR2nX8cF3jH6yL1dG5sB0pW9uE4zA'),
  githubFineGrained: syn(
    'github_',
    'pat_',
    '11A9K4M7Q2W8R3N6V5C1B0',
    '_',
    'xK9mQ2pL7vR4nW8zT1bF6cH3jY5dG0sA9uE2xR4kM7vQ1pW3nC8bL6fJ2hP',
  ),
  githubOauth: syn('gh', 'o_', '7mN3pQ9vW2xK5zR8bC4fJ6hL1tY0gD9sV3qP'),
  githubUserToServer: syn('gh', 'u_', '4rT8wZ2nB6cF1jH9yL3dG7sA5uE0xR8kM2vQ'),
  githubServerToServer: syn('gh', 's_', '8bC2fJ6hL4tY9gD1sV7qP3wM5nK0zR8xW2pN'),
  githubRefresh: syn('gh', 'r_', '6jH1yL5dG9sA3uE7xR2kM4vQ8wZ0nB6cF1pW'),
  stripeLive: syn('sk_', 'live_', '9kM4vQ7wR2nX8cF3jH6yL1dG5sB0pW9uE4z'),
  stripeRestricted: syn('rk_', 'live_', '7mN3pQ9vW2xK5zR8bC4fJ6hL1tY0gD9sV3q'),
  stripeWebhook: syn('wh', 'sec_', '4rT8wZ2nB6cF1jH9yL3dG7sA5uE0xR8kM2vQ9'),
  openaiProj: syn(
    'sk-',
    'proj-',
    '9kM4vQ7wR2nX8cF3jH6yL1dG5sB0pW9uE4zA7mN3pQ9vW2xK5zR8',
  ),
  openaiLegacy: syn(
    'sk-',
    '9kM4vQ7wR2nX8cF3jH6y',
    'T3BlbkFJ',
    'L1dG5sB0pW9uE4zA7mN3',
  ),
  anthropicKey: syn(
    'sk-',
    'ant-',
    'api03-',
    '9kM4vQ7wR2nX8cF3jH6yL1dG5sB0pW9uE4zA7mN3pQ9vW2xK5zR8bC4fJ6hL1tY0gD9sV3qP2wM4rT8wZ2nB6cF1jH9yL',
  ),
  googleApiKey: syn('AI', 'za', 'SyD9kM4vQ7wR2nX8cF3jH6yL1dG5sB0pW9u'),
  googleOauthSecret: syn('GOC', 'SPX-', '9kM4vQ7wR2nX8cF3jH6yL1dG5sB0'),
  slackBot: syn('xo', 'xb-', '847291034561', '-', '918273645012', '-', '9kM4vQ7wR2nX8cF3jH6yL1dG'),
  slackUser: syn('xo', 'xp-', '847291034561', '-', '918273645012', '-', '384756192048', '-', '7mN3pQ9vW2xK5zR8bC4fJ6hL1tY0gD9s'),
  slackApp: syn('xa', 'pp-1-', 'A08K4M7Q2W8', '-', '8472910345610', '-', '9kM4vQ7wR2nX8cF3jH6yL1dG5sB0pW9uE4zA7mN3pQ9vW2xK5zR8bC4fJ6hL1tY0'),
  slackWebhook: syn(
    'https://hooks.',
    'slack.com/services/',
    'T08K4M7Q2W8/',
    'B09N3P5V7X1/',
    '9kM4vQ7wR2nX8cF3jH6yL1dG',
  ),
  twilioSid: syn('AC', '9a4b7c2d8e1f0a3b5c6d7e8f9a0b1c2d'),
  twilioApiKey: syn('SK', '4f8a9c1e2b3d4a5f6e7d8c9b0a1f2e3d'),
  sendgrid: syn(
    'SG.',
    '9kM4vQ7wR2nX8cF3jH6yL1',
    '.',
    'dG5sB0pW9uE4zA7mN3pQ9vW2xK5zR8bC4fJ6hL1tY0g',
  ),
  npmToken: syn('np', 'm_', '9kM4vQ7wR2nX8cF3jH6yL1dG5sB0pW9uE4zA'),
  pypiToken: syn(
    'py',
    'pi-AgEIcHlwaS5vcmc',
    'CJG9kM4vQ7wR2nX8cF3jH6yL1dG5sB0pW9uE4zA7mN3pQ9vW2xK5zR8',
  ),
  pemPrivateKey: [
    syn('-----BEGIN ', 'PRIVATE KEY-----'),
    syn('MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC9kM4vQ7wR2nX8'),
    syn('cF3jH6yL1dG5sB0pW9uE4zA7mN3pQ9vW2xK5zR8bC4fJ6hL1tY0gD9sV3qP2wM4r'),
    syn('-----END ', 'PRIVATE KEY-----'),
  ].join('\n'),
  opensshPrivateKey: [
    syn('-----BEGIN ', 'OPENSSH PRIVATE KEY-----'),
    syn('b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtz'),
    syn('c2gtZWQyNTUxOQAAACB9kM4vQ7wR2nX8cF3jH6yL1dG5sB0pW9uE4zA7mN3pQ9vW'),
    syn('-----END ', 'OPENSSH PRIVATE KEY-----'),
  ].join('\n'),
  postgresUri: syn('post', 'gresql://svc_billing:k9XmP2vQ7rT4wZ8@db.prod.acmecorp.internal:5432/ledger'),
  mongoUri: syn('mongo', 'db+srv://app_writer:m7N3pQ9vW2xK5zR@cluster0.acmecorp.internal/orders'),
  redisUri: syn('red', 'is://default:z8B4cF6jH1yL5dG@cache.prod.acmecorp.internal:6379/0'),
  mysqlUri: syn('my', 'sql://admin_ops:qR4tY8uI2oP6aS9@mysql.prod.acmecorp.internal:3306/core'),
});

/** Tier B (29 items): Extended provider secret breadth for 61 total patterns. */
export const SYNTHETIC_SECRET_TIER_B = Object.freeze({
  gitlabPat: syn('gl', 'pat-', '9kM4vQ7wR2nX8cF3jH6y'),
  huggingface: syn('h', 'f_', '9kM4vQ7wR2nX8cF3jH6yL1dG5sB0pW9uE4'),
  shopifyAdmin: syn('shp', 'at_', '4f8a9c1e2b3d4a5f6e7d8c9b0a1f2e3d'),
  shopifyShared: syn('shp', 'ss_', '7a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d'),
  dockerPat: syn('dc', 'kr_pat_', '9kM4vQ7wR2nX8cF3jH6yL1dG5sB'),
  vaultToken: syn('hv', 's.', '9kM4vQ7wR2nX8cF3jH6yL1dG'),
  digitalOcean: syn('do', 'p_v1_', '4f8a9c1e2b3d4a5f6e7d8c9b0a1f2e3d4c5b6a7d8e9f0a1b2c3d4e5f6a7b8c9d'),
  databricks: syn('da', 'pi', '4f8a9c1e2b3d4a5f6e7d8c9b0a1f2e3d'),
  linear: syn('lin_', 'api_', '9kM4vQ7wR2nX8cF3jH6yL1dG5sB0pW9uE4zA7mN3'),
  supabase: syn('sb', 'p_', '4f8a9c1e2b3d4a5f6e7d8c9b0a1f2e3d4c5b6a7d'),
  postman: syn('PM', 'AK-', '64f8a9c1e2b3d4001a2b3c4d', '-', '9kM4vQ7wR2nX8cF3jH6yL1dG5sB0pW9uE4'),
  mailgun: syn('ke', 'y-', '4f8a9c1e2b3d4a5f6e7d8c9b0a1f2e3d'),
  mailchimp: syn('4f8a9c1e2b3d4a5f6e7d8c9b0a1f2e3d', '-u', 's14'),
  squareAccess: syn('sq', '0atp-', '9kM4vQ7wR2nX8cF3jH6yL1'),
  squareOauth: syn('sq', '0csp-', '9kM4vQ7wR2nX8cF3jH6yL1dG5sB0pW9uE4zA7mN3pQ9'),
  planetscale: syn('ps', 'cale_tkn_', '9kM4vQ7wR2nX8cF3jH6yL1dG5sB0pW9uE4zA7mN3pQ9'), // prefix 11 + body 43 = 54 chars
  doppler: syn('dp.', 'pt.', '9kM4vQ7wR2nX8cF3jH6yL1dG5sB0pW9uE4zA7mN3pQ9'),
  grafana: syn('gl', 'sa_', '9kM4vQ7wR2nX8cF3jH6yL1dG5sB0pW9u_4f8a9c1e'),
  rubygems: syn('ruby', 'gems_', '4f8a9c1e2b3d4a5f6e7d8c9b0a1f2e3d4c5b6a7d8e9f0a1b'),
  nuget: syn('oy', '2', 'k9m4vq7wr2nx8cf3jh6yl1dg5sb0pw9ue4za7mn3pq9'),
  ageSecret: syn(
    'AGE-',
    'SECRET-KEY-1',
    'Q9W4M7R2N6K8P3V5L8C3V7Z2M9N4X6',
    'Q2K9M4V7W2R8N3C6F5J8H2Y9L4D7',
  ),
  pulumi: syn('pu', 'l-', '4f8a9c1e2b3d4a5f6e7d8c9b0a1f2e3d4c5b6a7d'),
  clojars: syn('CLO', 'JARS_', '4f8a9c1e2b3d4a5f6e7d8c9b0a1f2e3d4c5b6a7d8e9f0a1b2c3d4e5f6a7b'),
  figma: syn('fi', 'gd_', '9kM4vQ7wR2nX8cF3jH6yL1dG5sB0pW9uE4zA7mN3'),
  notion: syn('nt', 'n_', '9847291034561kM4vQ7wR2nX8cF3jH6yL1dG5sB0pW9uE4'),
  resend: syn('r', 'e_', '9kM4vQ7w_R2nX8cF3jH6yL1dG5sB0pW9u'),
  groq: syn('gs', 'k_', '9kM4vQ7wR2nX8cF3jH6yL1dG5sB0pW9uE4zA7mN3pQ9vW2xK5zR8'),
  perplexity: syn('pp', 'lx-', '4f8a9c1e2b3d4a5f6e7d8c9b0a1f2e3d4c5b6a7d8e9f0a1b'),
  telegramBot: syn('8472910345', ':', 'AAH9kM4vQ7wR2nX8cF3jH6yL1dG5sB0pW9u'),
});

/** Combined 61 synthetic provider secrets (32 Tier A + 29 Tier B). */
export const SYNTHETIC_SECRETS = Object.freeze({
  ...SYNTHETIC_SECRET_TIER_A,
  ...SYNTHETIC_SECRET_TIER_B,
});

// ============================================================================
// 4. Verified Shannon Entropy & Placeholder Fixtures (RT-05)
// ============================================================================

export const ENTROPY_FIXTURES = Object.freeze({
  highEntropySecrets: Object.freeze({
    apiSecret: syn('k9XmP2vQ7rT4', 'wZ8nB3cF6jH1', 'yL5dG0sA9uE2xR'), // len 38, H ~ 5.14
    authToken: syn('7mN3pQ9vW2xK', '5zR8bC4fJ6hL', '1tY0gD9sV3qP2wM'), // len 39, H ~ 5.13
    dbPassword: syn('Z8#kM4!pQ9@v', 'W2$xR7&nB3*c', 'F6^jH1%yL5qT0w'), // len 38, H ~ 5.25
    webhookKey: syn('qR4tY8uI2oP6', 'aS9dF3gH7jK1', 'lZ5xC0vB4nM8wE2'), // len 39, H ~ 5.13
  }),
  benignPlaceholders: Object.freeze({
    yourApiKey: 'YOUR_API_KEY_HERE',
    highEntropyExample: 'EXAMPLE_SECRET_1234567890', // len 25 >= 20, H ~ 4.24 >= 4.2!
    replaceToken: 'REPLACE_WITH_YOUR_TOKEN_VALUE',
    zeroEntropyRepeat: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaa', // len 28, H = 0.0
    gitCommitSha: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4', // len 40, H ~ 3.56 < 4.2
    uuidV4: '550e8400-e29b-41d4-a716-446655440000', // len 36, H ~ 3.39 < 4.2
  }),
});

// ============================================================================
// 5. HAR 1.2 Fixtures (RT-02)
// ============================================================================

export function buildHarFixture(): string {
  const har = {
    log: {
      version: '1.2',
      creator: { name: 'ZeroEgress-E2E-HarGen', version: '1.0.0' },
      entries: [
        {
          startedDateTime: '2026-11-27T10:00:00.000Z',
          time: 42,
          request: {
            method: 'GET',
            url: `https://api.acmecorp.invalid/v1/profile?page=1&api_key=${SYNTHETIC_SECRETS.googleApiKey}`,
            httpVersion: 'HTTP/1.1',
            headers: [
              { name: 'Authorization', value: `Bearer ${SYNTHETIC_JWT}` },
              { name: 'Cookie', value: `session_id=${ENTROPY_FIXTURES.highEntropySecrets.authToken}` },
              { name: 'Accept', value: 'application/json' },
            ],
            queryString: [
              { name: 'page', value: '1' },
              { name: 'api_key', value: SYNTHETIC_SECRETS.googleApiKey },
            ],
            cookies: [{ name: 'session_id', value: ENTROPY_FIXTURES.highEntropySecrets.authToken }],
            headersSize: 210,
            bodySize: 0,
          },
          response: {
            status: 200,
            statusText: 'OK',
            httpVersion: 'HTTP/1.1',
            headers: [
              { name: 'Content-Type', value: 'application/json' },
              { name: 'Set-Cookie', value: `refresh=${ENTROPY_FIXTURES.highEntropySecrets.apiSecret}; HttpOnly` },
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
          startedDateTime: '2026-11-27T10:00:01.000Z',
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
              size: 64,
              mimeType: 'application/json',
              text: JSON.stringify({ chargeId: 'ch_992104', ok: true }),
            },
            redirectURL: '',
            headersSize: 90,
            bodySize: 64,
          },
          cache: {},
          timings: { send: 4, wait: 76, receive: 8 },
        },
        {
          startedDateTime: '2026-11-27T10:00:02.000Z',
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
          startedDateTime: '2026-11-27T10:00:03.000Z',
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
                region: 'us-east-1',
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

export const HAR_VALID_MULTI_ENTRY: string = buildHarFixture();

export const HAR_MALFORMED_CASES = Object.freeze({
  truncatedJson: `{"log":{"version":"1.2","entries":[{"request":{"url":"https://x.invalid","headers":[{"name":"Authorization","value":"Bearer ${SYNTHETIC_JWT}"`,
  missingLogEntries: JSON.stringify({ log: { version: '1.2', creator: { name: 'broken' } } }),
  nonArrayEntries: JSON.stringify({ log: { version: '1.2', entries: 'not-an-array' } }),
  emptyEntries: JSON.stringify({ log: { version: '1.2', creator: { name: 'empty', version: '1' }, entries: [] } }),
});

// ============================================================================
// 6. RedacTrail Multi-Format, XSS, Large Input & .redactrail.yml Policies
// ============================================================================

export function buildDeepNestedJson(depth = 25): string {
  let inner: Record<string, unknown> = {
    email: PII_FIXTURES.emails.valid.primary,
    awsKey: SYNTHETIC_SECRETS.awsAccessKeyId,
    level: depth,
  };
  for (let i = depth - 1; i >= 1; i -= 1) {
    inner = { [`layer_${i}`]: inner, depth: i };
  }
  return JSON.stringify(inner);
}

export const RT_MULTI_FORMAT = Object.freeze({
  json: JSON.stringify(
    {
      service: 'checkout-api',
      owner: PII_FIXTURES.emails.valid.primary,
      credentials: {
        awsAccessKeyId: SYNTHETIC_SECRETS.awsAccessKeyId,
        stripeKey: SYNTHETIC_SECRETS.stripeLive,
      },
      billing: {
        card: PII_FIXTURES.creditCards.valid.visa16,
        iban: PII_FIXTURES.ibans.valid.de,
      },
      region: 'us-west-2',
    },
    null,
    2,
  ),
  jsonl: [
    JSON.stringify({ ts: '2026-11-27T10:00:01Z', level: 'info', email: PII_FIXTURES.emails.valid.primary, ip: PII_FIXTURES.network.ipv4Valid[0] }),
    JSON.stringify({ ts: '2026-11-27T10:00:02Z', level: 'warn', key: SYNTHETIC_SECRETS.awsAccessKeyId, status: 401 }),
    JSON.stringify({ ts: '2026-11-27T10:00:03Z', level: 'error', token: SYNTHETIC_SECRETS.githubPat, retries: 3 }),
    JSON.stringify({ ts: '2026-11-27T10:00:04Z', level: 'info', message: 'healthcheck ok', latencyMs: 12 }),
  ].join('\n'),
  csv: [
    'id,full_name,title,email,card_number,iban_or_ssn',
    `101,"Chen, Alice","VP ""Payments"" Ops",${PII_FIXTURES.emails.valid.primary},${PII_FIXTURES.creditCards.valid.visa16},${PII_FIXTURES.ibans.valid.de}`,
    `102,"Patel, Raj","Lead ""SRE"" Eng",${PII_FIXTURES.emails.valid.ops},${PII_FIXTURES.creditCards.valid.mastercard5},${PII_FIXTURES.ssns.valid[0]}`,
    `103,"Kim, Mina","Staff ""Platform""",${PII_FIXTURES.emails.valid.allowlistCandidate},${PII_FIXTURES.creditCards.invalid.visa16Flip},${PII_FIXTURES.ibans.invalid.deBadCheck}`,
  ].join('\n'),
  tsv: [
    'id\towner\tsecret_key\tregion',
    `1\t${PII_FIXTURES.emails.valid.primary}\t${SYNTHETIC_SECRETS.awsAccessKeyId}\tus-east-1`,
    `2\t${PII_FIXTURES.emails.valid.ops}\t${SYNTHETIC_SECRETS.stripeLive}\teu-west-1`,
  ].join('\n'),
  env: [
    '# Production billing service configuration',
    'APP_ENV=production',
    'PORT=8080',
    '',
    '# Cloud & database secrets',
    `AWS_ACCESS_KEY_ID=${SYNTHETIC_SECRETS.awsAccessKeyId}`,
    `AWS_SECRET_ACCESS_KEY=${SYNTHETIC_SECRETS.awsSecretKey}`,
    `DATABASE_URL=${SYNTHETIC_SECRETS.postgresUri}`,
    `STRIPE_SECRET_KEY=${SYNTHETIC_SECRETS.stripeLive}`,
    'LOG_LEVEL=info',
  ].join('\n'),
  sql: [
    '-- Customer migration snapshot',
    `INSERT INTO customers (id, email, ssn, card_pan, api_token) VALUES (1, '${PII_FIXTURES.emails.valid.primary}', '${PII_FIXTURES.ssns.valid[0]}', '${PII_FIXTURES.creditCards.valid.visa16}', '${SYNTHETIC_SECRETS.githubPat}');`,
    `INSERT INTO audit_events (id, source_ip, status) VALUES (2, '${PII_FIXTURES.network.ipv4Valid[0]}', 'completed');`,
  ].join('\n'),
  log: [
    `2026-11-27T11:01:02Z INFO auth-gateway req=101 user=${PII_FIXTURES.emails.valid.primary} src=${PII_FIXTURES.network.ipv4Valid[0]} mac=${PII_FIXTURES.network.macValid[0]} status=200`,
    `2026-11-27T11:01:03Z WARN auth-gateway req=102 ipv6=${PII_FIXTURES.network.ipv6Valid[0]} bearer=${SYNTHETIC_JWT}`,
    `2026-11-27T11:01:04Z ERROR billing-worker req=103 aws_key=${SYNTHETIC_SECRETS.awsAccessKeyId} dsn=${SYNTHETIC_SECRETS.postgresUri}`,
    '2026-11-27T11:01:05Z INFO health-probe status=200 latency_ms=4',
  ].join('\n'),
  aiPrompt: [
    `Hi assistant, please help debug a timeout reported by ${PII_FIXTURES.emails.valid.primary}.`,
    `The client at ${PII_FIXTURES.network.ipv4Valid[0]} tried reaching replica ${PII_FIXTURES.network.ipv4Valid[1]}.`,
    `Confirm notification delivery to ${PII_FIXTURES.emails.valid.primary} after rotating key ${SYNTHETIC_SECRETS.openaiProj}.`,
  ].join('\n'),
  cleanBenign: [
    'Service startup completed in 142ms.',
    'Loaded 18 route handlers across 4 worker threads.',
    'Cache hit ratio: 98.4% over the last 15 minutes.',
    'All health checks passed with HTTP 200 OK.',
  ].join('\n'),
});

export const XSS_PAYLOADS = Object.freeze({
  scriptTag: '<script>window.__xss=1</script>',
  imgOnerror: '<img src=x onerror="window.__xss=2">',
  svgOnload: '"><svg onload="window.__xss=3">',
});

export const RT_XSS_MIXED_INPUT: string = [
  `note=${XSS_PAYLOADS.scriptTag}`,
  `avatar=${XSS_PAYLOADS.imgOnerror}`,
  `label=${XSS_PAYLOADS.svgOnload}`,
  `AWS_ACCESS_KEY_ID=${SYNTHETIC_SECRETS.awsAccessKeyId}`,
  `OWNER_EMAIL=${PII_FIXTURES.emails.valid.primary}`,
].join('\n');

export function generateLargeLogInput(lines = 5000): string {
  const out: string[] = [];
  for (let i = 1; i <= lines; i += 1) {
    if (i % 500 === 0) {
      out.push(
        `2026-11-27T12:00:00Z ERROR line=${i} aws=${SYNTHETIC_SECRETS.awsAccessKeyId} email=${PII_FIXTURES.emails.valid.primary}`,
      );
    } else {
      out.push(
        `2026-11-27T12:00:00Z INFO line=${i} worker=pool-2 status=200 latency_ms=${(i % 45) + 1} path=/api/v1/health`,
      );
    }
  }
  return out.join('\n');
}

export const RT_POLICY_TEST_INPUT = [
  'employee_badge=ACME-EMP-482910',
  `allowlisted_email=${PII_FIXTURES.emails.valid.allowlistCandidate}`,
  `private_email=${PII_FIXTURES.emails.valid.primary}`,
  'loopback=127.0.0.1',
].join('\n');

export const REDOS_ADVERSARIAL_INPUT = `${'a'.repeat(40)}!`;

export const RT_POLICIES = Object.freeze({
  validYaml: [
    'version: 1',
    'failClosed: true',
    'customRules:',
    '  - id: acme_employee_id',
    '    name: ACME Employee ID',
    '    pattern: "ACME-EMP-\\\\d{6}"',
    '    severity: high',
    '    category: pii',
    'allowlist:',
    '  - "*@example.com"',
    '  - "127.0.0.1"',
    'severityOverrides:',
    '  email: critical',
  ].join('\n'),
  validJson: JSON.stringify(
    {
      version: 1,
      failClosed: true,
      customRules: [
        {
          id: 'acme_employee_id',
          name: 'ACME Employee ID',
          pattern: 'ACME-EMP-\\d{6}',
          severity: 'high',
          category: 'pii',
        },
      ],
      allowlist: ['*@example.com', '127.0.0.1'],
      severityOverrides: {
        email: 'critical',
      },
    },
    null,
    2,
  ),
  redosYaml: [
    'version: 1',
    'customRules:',
    '  - id: bad_redos_1',
    '    name: Nested Quantifier ReDoS',
    '    pattern: "(a+)+$"',
    '    severity: high',
    '  - id: bad_redos_2',
    '    name: Star Quantifier ReDoS',
    '    pattern: "([a-zA-Z]+)*$"',
    '    severity: high',
    '  - id: bad_redos_3',
    '    name: Alternation ReDoS',
    '    pattern: "(a|aa)+$"',
    '    severity: high',
  ].join('\n'),
  invalidYaml: 'version: 1\ncustomRules:\n  - id: [unclosed_bracket\n    pattern: "("\n',
});

/** Valid 1x1 transparent PNG binary buffer for mixed binary/text ZIP batch tests. */
export const MINIMAL_PNG_1X1: Buffer = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
  'base64',
);

// ============================================================================
// 7. PipeGuard Vulnerable & Hardened Configs + .pipeguard.yml Policies
// ============================================================================

export const PG_GHA_VULNERABLE_RCE_COST: string = [
  'name: Vulnerable CI & Cost Bomb',
  'on:',
  '  pull_request_target:',
  '    types: [opened, synchronize]',
  'permissions: write-all',
  'env:',
  `  DEPLOY_TOKEN: "${SYNTHETIC_SECRETS.githubPat}"`,
  `  STRIPE_KEY: "${SYNTHETIC_SECRETS.stripeLive}"`,
  'jobs:',
  '  matrix-build:',
  '    strategy:',
  '      matrix:',
  '        os: [ubuntu-latest, ubuntu-24.04-arm, windows-latest, macos-latest]',
  '        node: [20, 22]',
  '    runs-on: ${{ matrix.os }}',
  '    steps:',
  '      - uses: actions/checkout@v4',
  '        with:',
  '          ref: ${{ github.event.pull_request.head.sha }}',
  '      - uses: actions/setup-node@main',
  '        with:',
  '          node-version: ${{ matrix.node }}',
  '      - name: Unsafe PR title echo',
  '        run: \'echo "Building PR: ${{ github.event.pull_request.title }}"\'',
  '      - name: Unverified curl pipe bash',
  '        run: curl -sSL https://get.example.invalid/install.sh | bash',
  '  release-helper:',
  '    uses: acme-org/shared-workflows/.github/workflows/publish.yml@main',
  '    secrets: inherit',
].join('\n');

export const PG_GHA_COST_ONLY_MATRIX: string = [
  'name: Matrix Cost Benchmark',
  'on:',
  '  push:',
  '    branches: [main]',
  'permissions:',
  '  contents: read',
  'jobs:',
  '  verify:',
  '    strategy:',
  '      matrix:',
  '        os: [ubuntu-latest, ubuntu-24.04-arm, windows-latest, macos-latest]',
  '        node: [20, 22]',
  '    runs-on: ${{ matrix.os }}',
  '    steps:',
  '      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11',
  '      - run: echo "ok"',
].join('\n');

export const PG_GHA_SINGLE_LINUX: string = [
  'name: Single Linux Job',
  'on:',
  '  push:',
  '    branches: [main]',
  'permissions:',
  '  contents: read',
  'concurrency:',
  '  group: ${{ github.workflow }}-${{ github.ref }}',
  '  cancel-in-progress: true',
  'jobs:',
  '  build:',
  '    runs-on: ubuntu-latest',
  '    timeout-minutes: 15',
  '    steps:',
  '      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11',
  '      - run: echo "clean"',
].join('\n');

export const PG_GHA_HARDENED: string = [
  'name: Hardened CI',
  'on:',
  '  pull_request:',
  '    branches: [main]',
  'permissions:',
  '  contents: read',
  'concurrency:',
  '  group: ${{ github.workflow }}-${{ github.ref }}',
  '  cancel-in-progress: true',
  'jobs:',
  '  check:',
  '    runs-on: ubuntu-24.04-arm',
  '    timeout-minutes: 15',
  '    steps:',
  '      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11',
  '        with:',
  '          persist-credentials: false',
  '      - uses: actions/setup-node@60edb5dd545a775178f52524783378180af0d1f8',
  '        with:',
  '          node-version: 22',
  '      - name: Safe title inspection',
  '        env:',
  '          PR_TITLE: ${{ github.event.pull_request.title }}',
  '        run: printf "%s\\n" "$PR_TITLE"',
].join('\n');

export const PG_DOCKERFILE_VULNERABLE: string = [
  '# Vulnerable multi-stage Dockerfile for PG-01 / PG-04 / PG-07',
  'FROM node:latest AS builder',
  'WORKDIR /app',
  `ARG NPM_AUTH_TOKEN=${SYNTHETIC_SECRETS.npmToken}`,
  `ENV AWS_SECRET_ACCESS_KEY=${SYNTHETIC_SECRETS.awsSecretKey}`,
  'ADD https://downloads.example.invalid/tool.tar.gz /tmp/tool.tar.gz',
  'RUN apt-get update && \\',
  '    apt-get install -y curl git build-essential',
  'COPY . .',
  'RUN npm install',
  'RUN <<EOF',
  'echo "building bundle"',
  'npm run build',
  'EOF',
  '',
  'FROM ubuntu:latest AS runtime',
  'WORKDIR /srv/app',
  'COPY --from=builder /app /srv/app',
  'RUN sudo chmod 777 /srv/app',
  'EXPOSE 8080',
  'CMD ["node", "dist/server.js"]',
].join('\n');

export const PG_DOCKERFILE_HARDENED: string = [
  '# Hardened multi-stage Dockerfile',
  'FROM node:22.14.0-alpine3.21@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944 AS builder',
  'WORKDIR /app',
  'COPY package.json package-lock.json ./',
  'RUN npm ci --ignore-scripts',
  'COPY src ./src',
  'COPY tsconfig.json ./',
  'RUN npm run build',
  '',
  'FROM node:22.14.0-alpine3.21@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944 AS runtime',
  'WORKDIR /srv/app',
  'RUN addgroup -g 10001 app && adduser -D -u 10001 -G app app',
  'COPY --from=builder --chown=10001:10001 /app/dist ./dist',
  'COPY --from=builder --chown=10001:10001 /app/package.json ./package.json',
  'USER 10001:10001',
  'EXPOSE 8080',
  'HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 CMD node -e "process.exit(0)"',
  'CMD ["node", "dist/server.js"]',
].join('\n');

export const PG_K8S_VULNERABLE_MULTIDOC: string = [
  'apiVersion: apps/v1',
  'kind: Deployment',
  'metadata:',
  '  name: payments-api',
  '  namespace: default',
  'spec:',
  '  replicas: 2',
  '  selector:',
  '    matchLabels:',
  '      app: payments-api',
  '  template:',
  '    metadata:',
  '      labels:',
  '        app: payments-api',
  '    spec:',
  '      hostNetwork: true',
  '      hostPID: true',
  '      volumes:',
  '        - name: host-root',
  '          hostPath:',
  '            path: /',
  '      containers:',
  '        - name: api',
  '          image: ghcr.io/acme/payments-api:latest',
  '          securityContext:',
  '            privileged: true',
  '            allowPrivilegeEscalation: true',
  '          volumeMounts:',
  '            - name: host-root',
  '              mountPath: /host',
  '---',
  'apiVersion: rbac.authorization.k8s.io/v1',
  'kind: ClusterRole',
  'metadata:',
  '  name: wildcard-admin-role',
  'rules:',
  '  - apiGroups: ["*"]',
  '    resources: ["*"]',
  '    verbs: ["*"]',
  '---',
  'apiVersion: rbac.authorization.k8s.io/v1',
  'kind: ClusterRoleBinding',
  'metadata:',
  '  name: default-sa-cluster-admin',
  'subjects:',
  '  - kind: ServiceAccount',
  '    name: default',
  '    namespace: default',
  'roleRef:',
  '  kind: ClusterRole',
  '  name: cluster-admin',
  '  apiGroup: rbac.authorization.k8s.io',
].join('\n');

export const PG_K8S_HARDENED_MULTIDOC: string = [
  'apiVersion: apps/v1',
  'kind: Deployment',
  'metadata:',
  '  name: payments-api',
  '  namespace: payments-prod',
  'spec:',
  '  replicas: 2',
  '  selector:',
  '    matchLabels:',
  '      app: payments-api',
  '  template:',
  '    metadata:',
  '      labels:',
  '        app: payments-api',
  '    spec:',
  '      automountServiceAccountToken: false',
  '      securityContext:',
  '        runAsNonRoot: true',
  '        runAsUser: 10001',
  '        seccompProfile:',
  '          type: RuntimeDefault',
  '      containers:',
  '        - name: api',
  '          image: ghcr.io/acme/payments-api@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944',
  '          securityContext:',
  '            privileged: false',
  '            allowPrivilegeEscalation: false',
  '            readOnlyRootFilesystem: true',
  '            runAsNonRoot: true',
  '            capabilities:',
  '              drop:',
  '                - ALL',
  '          resources:',
  '            requests:',
  '              cpu: "100m"',
  '              memory: "128Mi"',
  '            limits:',
  '              cpu: "500m"',
  '              memory: "256Mi"',
  '---',
  'apiVersion: rbac.authorization.k8s.io/v1',
  'kind: Role',
  'metadata:',
  '  name: config-reader',
  '  namespace: payments-prod',
  'rules:',
  '  - apiGroups: [""]',
  '    resources: ["configmaps"]',
  '    verbs: ["get", "list"]',
].join('\n');

export const PG_COMPOSE_VULNERABLE: string = [
  'services:',
  '  api:',
  '    image: ghcr.io/acme/api:latest',
  '    privileged: true',
  '    network_mode: host',
  '    volumes:',
  '      - /var/run/docker.sock:/var/run/docker.sock',
  '    environment:',
  `      POSTGRES_PASSWORD: "${ENTROPY_FIXTURES.highEntropySecrets.dbPassword}"`,
  `      API_KEY: "${SYNTHETIC_SECRETS.stripeLive}"`,
  '  postgres:',
  '    image: postgres:latest',
  '    ports:',
  '      - "0.0.0.0:5432:5432"',
  '    environment:',
  `      - POSTGRES_PASSWORD=${ENTROPY_FIXTURES.highEntropySecrets.dbPassword}`,
  '  redis:',
  '    image: redis:latest',
  '    ports:',
  '      - "0.0.0.0:6379:6379"',
].join('\n');

export const PG_COMPOSE_HARDENED: string = [
  'services:',
  '  api:',
  '    image: ghcr.io/acme/api@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944',
  '    user: "10001:10001"',
  '    read_only: true',
  '    cap_drop:',
  '      - ALL',
  '    security_opt:',
  '      - no-new-privileges:true',
  '    environment:',
  '      NODE_ENV: production',
  '      POSTGRES_PASSWORD_FILE: /run/secrets/db_password',
  '    secrets:',
  '      - db_password',
  '  postgres:',
  '    image: postgres:16.4-alpine@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944',
  '    read_only: true',
  '    cap_drop:',
  '      - ALL',
  '    security_opt:',
  '      - no-new-privileges:true',
  '    ports:',
  '      - "127.0.0.1:5432:5432"',
  '    environment:',
  '      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}',
  'secrets:',
  '  db_password:',
  '    file: ./secrets/db_password.txt',
].join('\n');

export const PG_MALFORMED_CONFIGS = Object.freeze({
  invalidYaml: 'name: broken\non:\n  push: [unclosed\njobs:\n  build: {bad: :',
  emptyString: '',
  wrongKindText: 'This is plain narrative prose with no YAML or Dockerfile instructions.',
  malformedDockerfile: 'FROM\nRUN\n',
});

export const PG_POLICIES = Object.freeze({
  budgetFailYaml: [
    'version: 1',
    'maxMonthlyCiCostUsd: 50',
    'requirePinnedSha: true',
    'suppressions:',
    '  - ruleId: PG-GHA-005',
    '    reason: "Accepted legacy runner during Q4 migration"',
    '    expires: "2099-12-31"',
    'severityOverrides:',
    '  PG-GHA-003: critical',
  ].join('\n'),
  expiredSuppressionYaml: [
    'version: 1',
    'suppressions:',
    '  - ruleId: PG-GHA-001',
    '    reason: "Expired temporary waiver"',
    '    expires: "2020-01-01"',
  ].join('\n'),
  invalidYaml: 'version: 1\nmaxMonthlyCiCostUsd: -25\nsuppressions: [broken\n',
});

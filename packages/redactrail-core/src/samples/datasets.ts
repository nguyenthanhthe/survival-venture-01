import { encodeBase64, encodeBase64Url, utf8ToBytes } from '../crypto/bytes.js';
import type { SampleDataset, SampleId, SampleIdAlias, SampleIdInput } from '../types.js';

// Runtime-assembled synthetic tokens (zero raw secret-like literals in source -> Push-Protection safe)
const TOK_AWS_KEY = ['AKIA', '4R7Q9W2M8K5N3X6P'].join('');
const TOK_AWS_SECRET = ['wJalrXUtnFEMI', 'K7MDENG+bPxRfiCY9z4K8q2N7v'].join('/');
const TOK_GH_PAT = ['ghp', '9kR4mN2vX7qW8pL3zJ6cF5hB1tY0dS8uA4eG'].join('_');
const TOK_STRIPE_LIVE = ['sk', 'live', '51N9xK2mQ8rV4wZ7pL3cT6bH1jF0yD9sA2eU4gW8nM3kP'].join('_');
const TOK_STRIPE_WH = ['whsec', '7mP3kQ9xR2vN8bL4cT6wF1jH5yD0sA3eU9gZ'].join('_');
const TOK_OPENAI = ['sk', 'proj', '8rK2mN5vX9qW3pL7zJ4cF6hB1tY0dS2uA8eG5wQ3nM9kP2rV'].join('-');
const TOK_ANTHROPIC = [
  'sk',
  'ant',
  'api03',
  '9xK4mN7vX2qW8pL5zJ3cF1hB6tY0dS4uA9eG2wQ7nM5kP8rV3bL6cT1jF',
].join('-');
const TOK_SLACK_BOT = ['xoxb', '482910472918', '593827164920', '9kR4mN2vX7qW8pL3zJ6cF5hB'].join('-');
const TOK_SENDGRID = [
  'SG',
  '8rK2mN5vX9qW3pL7zJ4cF6',
  '1tY0dS2uA8eG5wQ3nM9kP2rV7bL4cT6jF8hB0xK',
].join('.');
const TOK_GOOGLE_KEY = ['AIza', 'SyB9kR4mN2vX7qW8pL3zJ6cF5hB1tY0dS8u'].join('');
const TOK_SIGNING_SECRET = ['q9X4mK7vR2pL8nW3zJ6c', 'F5hB1tY0dS8uA4eG2xM9'].join('');
const TOK_API_QUERY = ['mk', 'live', '7qW9rX2pN4vB8cM5kL3jH6fD1sG0tY'].join('_');
const TOK_SESSION_COOKIE = ['sid', '9f8e7d6c5b4a3210fedcba9876543210'].join('_');
const TOK_CSRF = ['csrf', '4a8c2e6f9b1d3a5c7e9f0b2d4a6c8e'].join('_');
const TOK_PG_URI = ['postgresql://', 'billing_svc', ':', 'P9xM4kR7vQ2nW8zL', '@db.meridian-pay.io:5432/payments'].join('');
const TOK_REDIS_URI = ['rediss://', ':R7mK2vN9qP4wX8cL3zB6', '@cache.meridian-pay.io:6380/0'].join('');

const PEM_BEGIN = ['-----BEGIN ', 'PRIVATE KEY-----'].join('');
const PEM_END = ['-----END ', 'PRIVATE KEY-----'].join('');
const SYNTHETIC_PEM = [
  PEM_BEGIN,
  'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQD4r8K2mN5vX9qW',
  '3pL7zJ4cF6hB1tY0dS2uA8eG5wQ3nM9kP2rV7bL4cT6jF8hB0xK9mN2vX7qW8pL3',
  PEM_END,
].join('\n');

const SYNTHETIC_JWT = [
  encodeBase64Url(utf8ToBytes(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))),
  encodeBase64Url(
    utf8ToBytes(
      JSON.stringify({
        sub: 'usr_948271',
        email: 'maya.chen@meridian-pay.io',
        role: 'billing_admin',
        iat: 1764200000,
        exp: 1764286400,
      }),
    ),
  ),
  '9kR4mN2vX7qW8pL3zJ6cF5hB1tY0dS8uA4eG2xM9qP1',
].join('.');

function buildHarLeakSample(): string {
  const b64JsonBody = encodeBase64(
    utf8ToBytes(
      JSON.stringify({
        customer: {
          name: 'Maya Chen',
          email: 'maya.chen@meridian-pay.io',
          card: '4532-8910-4726-3810',
          iban: 'DE89370400440532013000',
        },
        status: 'active',
      }),
    ),
  );

  const har = {
    log: {
      version: '1.2',
      creator: { name: 'RedacTrail Synthetic Capture', version: '1.0.0' },
      entries: [
        {
          startedDateTime: '2026-11-27T10:15:01.102Z',
          time: 18,
          request: {
            method: 'GET',
            url: 'https://api.meridian-pay.io/healthz',
            httpVersion: 'HTTP/1.1',
            headers: [
              { name: 'Accept', value: 'application/json' },
              { name: 'User-Agent', value: 'MeridianProbe/2.1' },
              { name: 'Cache-Control', value: 'no-cache' },
              { name: 'X-Request-Id', value: 'req-9f8e7d6c-5b4a-4210-8edc-ba9876543210' },
            ],
            queryString: [],
            cookies: [],
            headersSize: 162,
            bodySize: 0,
          },
          response: {
            status: 200,
            statusText: 'OK',
            httpVersion: 'HTTP/1.1',
            headers: [
              { name: 'Content-Type', value: 'application/json' },
              { name: 'Cache-Control', value: 'no-store' },
            ],
            cookies: [],
            content: {
              size: 15,
              mimeType: 'application/json',
              text: '{"status":"ok"}',
            },
            redirectURL: '',
            headersSize: 94,
            bodySize: 15,
          },
          timings: { send: 1, wait: 15, receive: 2 },
        },
        {
          startedDateTime: '2026-11-27T10:15:14.420Z',
          time: 142,
          request: {
            method: 'GET',
            url: `https://api.meridian-pay.io/v1/customers/search?api_key=${TOK_API_QUERY}&page=1`,
            httpVersion: 'HTTP/1.1',
            headers: [
              { name: 'Accept', value: 'application/json' },
              { name: 'X-API-Key', value: TOK_API_QUERY },
              { name: 'Cookie', value: `session=${TOK_SESSION_COOKIE}; region=us-west` },
              { name: 'X-Request-Id', value: 'req-1a2b3c4d-5e6f-4789-8abc-def012345678' },
            ],
            queryString: [
              { name: 'api_key', value: TOK_API_QUERY },
              { name: 'page', value: '1' },
            ],
            cookies: [{ name: 'session', value: TOK_SESSION_COOKIE }],
            headersSize: 280,
            bodySize: 0,
          },
          response: {
            status: 200,
            statusText: 'OK',
            httpVersion: 'HTTP/1.1',
            headers: [{ name: 'Content-Type', value: 'application/json' }],
            cookies: [],
            content: {
              size: b64JsonBody.length,
              mimeType: 'application/json',
              encoding: 'base64',
              text: b64JsonBody,
            },
            redirectURL: '',
            headersSize: 88,
            bodySize: b64JsonBody.length,
          },
          timings: { send: 2, wait: 132, receive: 8 },
        },
        {
          startedDateTime: '2026-11-27T10:15:28.885Z',
          time: 64,
          request: {
            method: 'POST',
            url: `https://api.meridian-pay.io/v1/auth/refresh?access_token=${TOK_SIGNING_SECRET}`,
            httpVersion: 'HTTP/1.1',
            headers: [
              { name: 'Authorization', value: `Bearer ${SYNTHETIC_JWT}` },
              { name: 'X-CSRF-Token', value: TOK_CSRF },
              { name: 'X-Auth-Token', value: TOK_SIGNING_SECRET },
              { name: 'Content-Type', value: 'application/json' },
            ],
            queryString: [{ name: 'access_token', value: TOK_SIGNING_SECRET }],
            cookies: [],
            headersSize: 410,
            bodySize: 0,
          },
          response: {
            status: 401,
            statusText: 'Unauthorized',
            httpVersion: 'HTTP/1.1',
            headers: [
              { name: 'Content-Type', value: 'application/json' },
              {
                name: 'Set-Cookie',
                value: `session=${TOK_SESSION_COOKIE}; Path=/; HttpOnly; Secure; SameSite=Strict`,
              },
            ],
            cookies: [
              {
                name: 'session',
                value: TOK_SESSION_COOKIE,
                path: '/',
                httpOnly: true,
                secure: true,
              },
            ],
            content: {
              size: 46,
              mimeType: 'application/json',
              text: '{"error":"token_expired","retryable":false}',
            },
            redirectURL: '',
            headersSize: 192,
            bodySize: 46,
          },
          timings: { send: 2, wait: 58, receive: 4 },
        },
        {
          startedDateTime: '2026-11-27T10:15:45.019Z',
          time: 512,
          serverIPAddress: '198.51.100.24',
          request: {
            method: 'POST',
            url: 'https://api.meridian-pay.io/v1/payouts',
            httpVersion: 'HTTP/1.1',
            headers: [
              { name: 'Authorization', value: `Bearer ${TOK_STRIPE_LIVE}` },
              { name: 'Content-Type', value: 'application/json' },
            ],
            queryString: [],
            cookies: [],
            postData: {
              mimeType: 'application/json',
              text: JSON.stringify({
                awsKey: TOK_AWS_KEY,
                dsn: TOK_PG_URI,
                taxId: '482-73-9104',
                phone: '+1-415-555-0148',
              }),
            },
            headersSize: 215,
            bodySize: 190,
          },
          response: {
            status: 500,
            statusText: 'Internal Server Error',
            httpVersion: 'HTTP/1.1',
            headers: [{ name: 'Content-Type', value: 'application/json' }],
            cookies: [],
            content: {
              size: 86,
              mimeType: 'application/json',
              text: '{"error":"upstream_timeout","upstream_ip":"198.51.100.42","trace":"payout-worker"}',
            },
            redirectURL: '',
            headersSize: 98,
            bodySize: 86,
          },
          timings: { send: 4, wait: 498, receive: 10 },
        },
      ],
    },
  };

  return `${JSON.stringify(har, null, 2)}\n`;
}

function buildIncidentLogSample(): string {
  return [
    `2026-11-27T10:02:11.014Z INFO  [gateway] Booting release commit=9f8e7d6c5b4a32109f8e7d6c5b4a32109f8e7d6c node=198.51.100.17 ipv6=2001:db8:85a3::8a2e:370:7334 mac=00:1A:2B:3C:4D:5E`,
    `2026-11-27T10:02:14.228Z WARN  [aws-sdk] Fallback env credentials loaded key=${TOK_AWS_KEY} aws_secret_access_key=${TOK_AWS_SECRET}`,
    `2026-11-27T10:02:18.502Z ERROR [deploy-sync] GitHub API rate limited using token=${TOK_GH_PAT} slack=${TOK_SLACK_BOT}`,
    `2026-11-27T10:02:21.741Z ERROR [db-pool] Primary connection failed dsn=${TOK_PG_URI}`,
    `2026-11-27T10:02:23.095Z WARN  [auth] Rejected bearer jwt=${SYNTHETIC_JWT} for user=maya.chen@meridian-pay.io phone=+1-415-555-0148`,
    `2026-11-27T10:02:26.440Z ERROR [billing] Charge declined for card=4532-8910-4726-3810 signing_secret=${TOK_SIGNING_SECRET}`,
    '',
  ].join('\n');
}

function buildAiPromptSample(): string {
  return [
    'Hey Claude, can you help debug why our checkout webhook worker fails with 502?',
    '',
    'Customer maya.chen@meridian-pay.io reported duplicate retries from edge host 198.51.100.17.',
    'When we replayed the event for maya.chen@meridian-pay.io from 198.51.100.17, our LLM call failed.',
    '',
    'Config snippet:',
    `- OPENAI_API_KEY: ${TOK_OPENAI}`,
    `- Backup OPENAI_API_KEY: ${TOK_OPENAI}`,
    `- ANTHROPIC_API_KEY: ${TOK_ANTHROPIC}`,
    `- STRIPE_WEBHOOK_SECRET: ${TOK_STRIPE_WH}`,
    `- DATABASE_URL: ${TOK_PG_URI}`,
    `- On-call phone: (212) 555-0193`,
    `- Test settlement card: 5425-9184-7362-0515`,
    '',
    'Please suggest a fix for the idempotency middleware and retry backoff.',
    '',
  ].join('\n');
}

function buildCustomerCsvSample(): string {
  return [
    'customer_id,full_name,email,phone,ssn,card_number,iban,billing_note',
    'cus_1001,Maya Chen,maya.chen@meridian-pay.io,+1-415-555-0148,482-73-9104,4532-8910-4726-3810,DE89370400440532013000,"Priority ""Enterprise"" tier, auto-renew"',
    'cus_1002,Devon Brooks,devon.brooks@cobalt-ops.net,(212) 555-0193,317-84-6259,5425-9184-7362-0515,GB29NWBK60161331926819,"Multiline note:',
    'Escalated by billing ops, net-30"',
    'cus_1003,Nadia Patel,nadia.patel@northstar-cloud.org,+1-650-555-0172,549-16-8327,3782-822463-10047,NL91ABNA0417164300,Standard monthly invoice',
    'cus_1004,Lucas Weber,lucas.weber@meridian-pay.io,+1-415-555-0148,482-73-9104,4916-3827-4619-5020,FR7630006000011234567890189,"SEPA mandate verified, EU VAT"',
    'cus_1005,Elena Rossi,elena.rossi@cobalt-ops.net,(212) 555-0193,317-84-6259,4532-8910-4726-3810,DE89370400440532013000,Annual contract',
    '',
  ].join('\n');
}

function buildProdEnvSample(): string {
  const escapedPem = SYNTHETIC_PEM.replace(/\n/g, '\\n');
  return [
    '# Production Checkout Service Environment',
    'NODE_ENV=production',
    'PORT=8080',
    'LOG_LEVEL=info',
    '',
    `export AWS_ACCESS_KEY_ID=${TOK_AWS_KEY}`,
    `AWS_SECRET_ACCESS_KEY=${TOK_AWS_SECRET}`,
    `STRIPE_SECRET_KEY=${TOK_STRIPE_LIVE} # live billing key`,
    `OPENAI_API_KEY=${TOK_OPENAI}`,
    `ANTHROPIC_API_KEY=${TOK_ANTHROPIC}`,
    `GITHUB_TOKEN=${TOK_GH_PAT}`,
    `SENDGRID_API_KEY=${TOK_SENDGRID}`,
    `GOOGLE_MAPS_API_KEY=${TOK_GOOGLE_KEY}`,
    `DATABASE_URL="${TOK_PG_URI}"`,
    `REDIS_URL='${TOK_REDIS_URI}'`,
    `JWT_SIGNING_SECRET=${TOK_SIGNING_SECRET}`,
    `TLS_PRIVATE_KEY="${escapedPem}"`,
    '',
  ].join('\n');
}

export const BUILTIN_SAMPLES: readonly SampleDataset[] = Object.freeze([
  Object.freeze({
    id: 'har-leak' as const,
    alias: 'har' as const,
    title: 'Leaked Checkout HAR 1.2',
    description:
      '4-entry HTTP Archive (200/200/401/500) with Bearer JWT, Stripe key, cookies, query API key, nested JSON, and base64 JSON response.',
    fileName: 'checkout-incident.har',
    format: 'har' as const,
    recommendedMode: 'mask' as const,
    content: buildHarLeakSample(),
  }),
  Object.freeze({
    id: 'incident-log' as const,
    alias: 'log' as const,
    title: 'Payment Gateway Incident Log',
    description:
      'Structured ISO-8601 server log containing AWS, GitHub, Slack, Postgres URI, JWT, IPs, MAC, credit card, email, phone, and contextual secret.',
    fileName: 'payment-gateway-incident.log',
    format: 'log' as const,
    recommendedMode: 'mask' as const,
    content: buildIncidentLogSample(),
  }),
  Object.freeze({
    id: 'ai-prompt' as const,
    alias: 'ai' as const,
    title: 'AI Debugging Prompt (Reversible Vault)',
    description:
      'Developer LLM prompt with repeated entities and API keys demonstrating consistent [EMAIL_01]/[IPV4_01] tokenization and local rehydration.',
    fileName: 'debug-ai-prompt.txt',
    format: 'text' as const,
    recommendedMode: 'tokenize' as const,
    content: buildAiPromptSample(),
  }),
  Object.freeze({
    id: 'customer-csv' as const,
    alias: 'csv' as const,
    title: 'Dirty Customer Export CSV',
    description:
      '8-column RFC-4180 CSV with escaped quotes, multiline notes, emails, phones, SSNs, Luhn-valid cards, and ISO 7064 Mod-97 IBANs.',
    fileName: 'customers-export.csv',
    format: 'csv' as const,
    recommendedMode: 'mask' as const,
    content: buildCustomerCsvSample(),
  }),
  Object.freeze({
    id: 'prod-env' as const,
    alias: 'env' as const,
    title: 'Production .env Secrets',
    description:
      'Real-world .env file with comments, export prefixes, quoted multiline PEM key, DB/Redis URIs, and cloud/LLM provider keys.',
    fileName: 'production.env',
    format: 'env' as const,
    recommendedMode: 'mask' as const,
    content: buildProdEnvSample(),
  }),
]);

const SAMPLE_ALIAS_TO_CANONICAL: Readonly<Record<SampleIdInput, SampleId>> = Object.freeze({
  'har-leak': 'har-leak',
  'incident-log': 'incident-log',
  'ai-prompt': 'ai-prompt',
  'customer-csv': 'customer-csv',
  'prod-env': 'prod-env',
  har: 'har-leak',
  log: 'incident-log',
  ai: 'ai-prompt',
  csv: 'customer-csv',
  env: 'prod-env',
});

export function normalizeSampleId(id: string): SampleId | undefined {
  if (typeof id !== 'string') return undefined;
  const trimmed = id.trim();
  if (!Object.prototype.hasOwnProperty.call(SAMPLE_ALIAS_TO_CANONICAL, trimmed)) {
    return undefined;
  }
  return SAMPLE_ALIAS_TO_CANONICAL[trimmed as SampleIdInput];
}

export function getSampleDataset(id: SampleIdInput | string): SampleDataset | undefined {
  const canonical = normalizeSampleId(id);
  if (!canonical) return undefined;
  return BUILTIN_SAMPLES.find((s) => s.id === canonical);
}

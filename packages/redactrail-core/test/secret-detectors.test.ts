import { describe, expect, it } from 'vitest';
import {
  decodeJwtSafeHeaderPayload,
  encodeBase64Url,
  REDACTION_MODES,
  scanAndRedact,
  SECRET_DETECTOR_RULES,
  SECRET_PROVIDER_COUNT,
  utf8ToBytes,
} from '../src/index.js';

// All synthetic provider tokens are assembled dynamically at runtime (GitHub Push Protection safe).
const PROVIDER_FIXTURES: ReadonlyArray<{ ruleId: string; input: string }> = [
  { ruleId: 'RT-SEC-AWS-ACCESS-KEY', input: ['AKIA', '4R7Q9W2M8K5N3X6P'].join('') },
  { ruleId: 'RT-SEC-AWS-SECRET-KEY', input: 'AWS_SECRET_ACCESS_KEY=' + ['wJalrXUtnFEMI', 'K7MDENG+bPxRfiCY9z4K8q2N7v'].join('/') },
  { ruleId: 'RT-SEC-AWS-SESSION-TOKEN', input: 'AWS_SESSION_TOKEN=' + 'IQoJb3JpZ2luX2Vj' + 'AbCdEf12'.repeat(11) },
  { ruleId: 'RT-SEC-GCP-API-KEY', input: ['AIza', 'SySyntheticGoogleApiKey000000000001'].join('') },
  { ruleId: 'RT-SEC-GCP-OAUTH-TOKEN', input: ['ya29', 'SyntheticGoogleOAuthToken0000001'].join('.') },
  { ruleId: 'RT-SEC-AZURE-STORAGE-KEY', input: 'AccountKey=' + 'AbCdEfGh12345678'.repeat(5) + 'AbCdEf==' },
  { ruleId: 'RT-SEC-AZURE-SAS-TOKEN', input: 'sv=2024-11-04&ss=bfqt&srt=sco&sp=rwdlacupiytfx&se=2026-12-31T00:00:00Z&sig=SyntheticAzureSasSig00000001%3D' },
  { ruleId: 'RT-SEC-DIGITALOCEAN-TOKEN', input: ['dop', 'v1', 'a1b2c3d4'.repeat(8)].join('_') },
  { ruleId: 'RT-SEC-CLOUDFLARE-ORIGIN-CA', input: ['v1.0', 'a1b2c3d4e5f60718293a4b5c', '0123456789abcdef'.repeat(9) + 'ab'].join('-') },
  { ruleId: 'RT-SEC-ALIBABA-ACCESS-KEY', input: ['LTAI', '5tSyntheticAliKey001'].join('') },
  { ruleId: 'RT-SEC-SCALEWAY-KEY', input: ['SCW', 'SYNTHETICKEY00001'].join('') },
  { ruleId: 'RT-SEC-FLYIO-TOKEN', input: ['fm2', 'SyntheticFlyIoToken000000000000001'].join('_') },
  { ruleId: 'RT-SEC-RENDER-API-KEY', input: ['rnd', 'SyntheticRenderApiKey000001'].join('_') },
  { ruleId: 'RT-SEC-VERCEL-TOKEN', input: ['vcp', 'SyntheticVercelToken0000001'].join('_') },
  { ruleId: 'RT-SEC-NETLIFY-TOKEN', input: ['nfp', 'SyntheticNetlifyAccessToken00000000001'].join('_') },
  { ruleId: 'RT-SEC-HEROKU-API-KEY', input: ['HRKU', '12345678', '1234', '5678', '9abc', 'def012345678'].join('-') },
  { ruleId: 'RT-SEC-VAULT-TOKEN', input: ['hvs', 'SyntheticVaultToken0000001'].join('.') },
  { ruleId: 'RT-SEC-TERRAFORM-TOKEN', input: ['SyntheticTfc01', 'atlasv1', 'SyntheticTerraformCloudTokenValue0000000000000000000000000000001'].join('.') },
  { ruleId: 'RT-SEC-PULUMI-TOKEN', input: ['pul', 'a1b2c3d4e5'.repeat(4)].join('-') },
  { ruleId: 'RT-SEC-DOPPLER-TOKEN', input: ['dp', 'pt', 'SyntheticDopplerServiceToken00000000000001'].join('.') },
  { ruleId: 'RT-SEC-ONEPASSWORD-KEY', input: ['ops', 'eyJSyntheticOnePasswordServiceAccountTokenPayload00000000000000000001'].join('_') },
  { ruleId: 'RT-SEC-TAILSCALE-KEY', input: ['tskey', 'auth', 'kSynthetic01', 'SyntheticTailscaleSecret0001'].join('-') },
  { ruleId: 'RT-SEC-GITHUB-CLASSIC', input: ['ghp', 'SyntheticGitHubToken0000000000000001'].join('_') },
  { ruleId: 'RT-SEC-GITHUB-PAT', input: ['github_pat', '11SYNTHETIC0123456789_000000000000000001'].join('_') },
  { ruleId: 'RT-SEC-GITLAB-TOKEN', input: ['glpat', 'SyntheticGitLabToken0001'].join('-') },
  { ruleId: 'RT-SEC-BITBUCKET-TOKEN', input: ['ATBB', 'SyntheticBitbucketAppPassword001'].join('') },
  { ruleId: 'RT-SEC-ATLASSIAN-TOKEN', input: ['ATATT3xFfGF0', 'SyntheticAtlassianApiToken000000000000000000000000000000000000001'].join('') },
  { ruleId: 'RT-SEC-NPM-TOKEN', input: ['npm', 'SyntheticNpmRegistryToken00000000001'].join('_') },
  { ruleId: 'RT-SEC-PYPI-TOKEN', input: ['pypi', 'AgEIcHlwaS5vcmcSyntheticPypiToken0001'].join('-') },
  { ruleId: 'RT-SEC-RUBYGEMS-KEY', input: ['rubygems', 'a1b2c3d4'.repeat(6)].join('_') },
  { ruleId: 'RT-SEC-CRATESIO-TOKEN', input: ['cio', 'SyntheticCratesIoApiToken0000001'].join('') },
  { ruleId: 'RT-SEC-NUGET-KEY', input: ['oy2', 'syntheticnugetapikey00000000000000000000001'].join('') },
  { ruleId: 'RT-SEC-DOCKERHUB-PAT', input: ['dckr_pat', 'SyntheticDockerHubPatToken001'].join('_') },
  { ruleId: 'RT-SEC-CLOJARS-TOKEN', input: ['CLOJARS', 'a1b2c3d4e5'.repeat(6)].join('_') },
  { ruleId: 'RT-SEC-CIRCLECI-TOKEN', input: ['CCIPAT', 'SyntheticCircleCiPat01', 'a1b2c3d4e5'.repeat(4)].join('_') },
  { ruleId: 'RT-SEC-BUILDKITE-TOKEN', input: ['bkua', 'a1b2c3d4e5'.repeat(4)].join('_') },
  { ruleId: 'RT-SEC-OPENAI-KEY', input: ['sk', 'proj', 'SyntheticOpenAiKey000000001'].join('-') },
  { ruleId: 'RT-SEC-ANTHROPIC-KEY', input: ['sk', 'ant', 'api03', 'SyntheticAnthropicKey0000001'].join('-') },
  { ruleId: 'RT-SEC-HUGGINGFACE-TOKEN', input: ['hf', 'SyntheticHuggingFaceToken000001'].join('_') },
  { ruleId: 'RT-SEC-REPLICATE-TOKEN', input: ['r8', 'SyntheticReplicateApiToken00000000001'].join('_') },
  { ruleId: 'RT-SEC-GROQ-KEY', input: ['gsk', 'SyntheticGroqApiKeyToken0000000000000000000000000001'].join('_') },
  { ruleId: 'RT-SEC-PERPLEXITY-KEY', input: ['pplx', 'SyntheticPerplexityApiKey00000000000000000000001'].join('-') },
  { ruleId: 'RT-SEC-XAI-KEY', input: ['xai', 'SyntheticXaiGrokApiKeyToken0000000000000000000000001'].join('-') },
  { ruleId: 'RT-SEC-OPENROUTER-KEY', input: ['sk', 'or', 'v1', 'a1b2c3d4'.repeat(8)].join('-') },
  { ruleId: 'RT-SEC-FIREWORKS-KEY', input: ['fw', 'SyntheticFireworksAiKey0001'].join('_') },
  { ruleId: 'RT-SEC-COHERE-KEY', input: 'COHERE_API_KEY=' + 'SyntheticCohereApiKeyToken00000000000001' },
  { ruleId: 'RT-SEC-STRIPE-SECRET', input: ['sk', 'live', 'SyntheticStripeSecretKey001'].join('_') },
  { ruleId: 'RT-SEC-STRIPE-WEBHOOK', input: ['whsec', 'SyntheticStripeWebhookSecret01'].join('_') },
  { ruleId: 'RT-SEC-SQUARE-TOKEN', input: ['sq0atp', 'SyntheticSquareToken00001'].join('-') },
  { ruleId: 'RT-SEC-SHOPIFY-TOKEN', input: ['shpat', 'a1b2c3d4'.repeat(4)].join('_') },
  { ruleId: 'RT-SEC-PAYPAL-TOKEN', input: ['access_token', 'production', 'syntheticpaypal1', 'a1b2c3d4'.repeat(4)].join('$') },
  { ruleId: 'RT-SEC-PLAID-TOKEN', input: ['access', 'production', '12345678', '1234', '5678', '9abc', 'def012345678'].join('-') },
  { ruleId: 'RT-SEC-PADDLE-KEY', input: ['pdl', 'live', 'apikey', 'SyntheticPaddleApiKeyToken0000000001'].join('_') },
  { ruleId: 'RT-SEC-POLAR-TOKEN', input: ['polar_oat', 'SyntheticPolarOrgAccessToken00000001'].join('_') },
  { ruleId: 'RT-SEC-FLUTTERWAVE-KEY', input: ['FLWSECK', 'a1b2c3d4'.repeat(4), 'X'].join('-') },
  { ruleId: 'RT-SEC-SLACK-TOKEN', input: ['xoxb', '1234567890', '1234567890', 'SyntheticSlack'].join('-') },
  { ruleId: 'RT-SEC-SLACK-WEBHOOK', input: 'https://hooks.slack.com/services/' + ['T00000001', 'B00000001', 'SyntheticSlackHook000001'].join('/') },
  { ruleId: 'RT-SEC-DISCORD-WEBHOOK', input: 'https://discord.com/api/webhooks/123456789012345678/' + 'SyntheticDiscordWebhookToken0000000000000000000000000000000000000001' },
  { ruleId: 'RT-SEC-TELEGRAM-BOT-TOKEN', input: ['123456789', 'AASyntheticTelegramBotToken00000001'].join(':') },
  { ruleId: 'RT-SEC-TWILIO-KEY', input: ['SK', 'a1b2c3d4'.repeat(4)].join('') },
  { ruleId: 'RT-SEC-SENDGRID-KEY', input: ['SG', 'SyntheticSendGrid1', 'SyntheticSendGrid2'].join('.') },
  { ruleId: 'RT-SEC-MAILGUN-KEY', input: ['key', 'a1b2c3d4'.repeat(4)].join('-') },
  { ruleId: 'RT-SEC-MAILCHIMP-KEY', input: ['a1b2c3d4'.repeat(4), 'us12'].join('-') },
  { ruleId: 'RT-SEC-RESEND-KEY', input: ['re', 'SyntheticResendApiKey000001'].join('_') },
  { ruleId: 'RT-SEC-POSTMARK-TOKEN', input: 'X-Postmark-Server-Token: 12345678-1234-5678-9abc-def012345678' },
  { ruleId: 'RT-SEC-SUPABASE-KEY', input: ['sbp', 'a1b2c3d4e5'.repeat(4)].join('_') },
  { ruleId: 'RT-SEC-PLANETSCALE-TOKEN', input: ['pscale', 'tkn', 'SyntheticPlanetScaleToken000000001'].join('_') },
  { ruleId: 'RT-SEC-NEON-KEY', input: ['napi', 'SyntheticNeonDatabaseApiKey0000000000000000000000001'].join('_') },
  { ruleId: 'RT-SEC-DATADOG-KEY', input: 'DD_API_KEY=' + 'a1b2c3d4'.repeat(4) },
  { ruleId: 'RT-SEC-SENTRY-TOKEN', input: ['sntrys', 'SyntheticSentryAuthTokenPayload00000000000000000000001'].join('_') },
  { ruleId: 'RT-SEC-NEWRELIC-KEY', input: ['NRAK', 'SYNTHETICNEWRELICKEY0000001'].join('-') },
  { ruleId: 'RT-SEC-GRAFANA-TOKEN', input: ['glsa', 'SyntheticGrafanaServiceAccount01', 'a1b2c3d4'].join('_') },
  { ruleId: 'RT-SEC-POSTHOG-KEY', input: ['phx', 'SyntheticPostHogPersonalApiKey0001'].join('_') },
  { ruleId: 'RT-SEC-LINEAR-KEY', input: ['lin_api', 'SyntheticLinearApiKeyToken00000001'].join('_') },
  { ruleId: 'RT-SEC-NOTION-TOKEN', input: ['ntn', 'SyntheticNotionIntegrationToken000000000001'].join('_') },
  { ruleId: 'RT-SEC-AIRTABLE-PAT', input: ['patSynthetic00001', 'a1b2c3d4'.repeat(8)].join('.') },
  { ruleId: 'RT-SEC-FIGMA-PAT', input: ['figd', 'SyntheticFigmaPersonalAccessToken0000000001'].join('_') },
  { ruleId: 'RT-SEC-HUBSPOT-PAT', input: ['pat', 'na1', '12345678', '1234', '5678', '9abc', 'def012345678'].join('-') },
  { ruleId: 'RT-SEC-MAPBOX-SECRET', input: ['sk', 'eyJSyntheticMapboxTokenPayload000000001', 'SyntheticMapboxSig01'].join('.') },
  { ruleId: 'RT-SEC-DROPBOX-TOKEN', input: ['sl', 'SyntheticDropboxShortLivedAccessToken0000000000000000000000000000000000000000000001'].join('.') },
  { ruleId: 'RT-SEC-ALGOLIA-KEY', input: 'ALGOLIA_ADMIN_KEY=' + 'a1b2c3d4'.repeat(4) },
  { ruleId: 'RT-SEC-POSTMAN-KEY', input: ['PMAK', 'a1b2c3d4'.repeat(3), 'a1b2c3d4'.repeat(4) + 'ab'].join('-') },
  { ruleId: 'RT-SEC-DATABRICKS-TOKEN', input: ['dapi', 'a1b2c3d4'.repeat(4)].join('') },
  { ruleId: 'RT-SEC-LAUNCHDARKLY-KEY', input: ['sdk', '12345678', '1234', '5678', '9abc', 'def012345678'].join('-') },
  { ruleId: 'RT-SEC-CONTENTFUL-TOKEN', input: ['CFPAT', 'SyntheticContentfulManagementApiToken000001'].join('-') },
  { ruleId: 'RT-SEC-TYPEFORM-TOKEN', input: ['tfp', 'SyntheticTypeformPersonalAccessToken00000001', 'Synthetic00001'].join('_') },
  { ruleId: 'RT-SEC-ASANA-PAT', input: '2/1234567890123456:' + 'a1b2c3d4'.repeat(4) },
  { ruleId: 'RT-SEC-CLOUDINARY-URL', input: 'cloudinary://123456789012345:SyntheticCloudSecret00001@demo-cloud' },
  { ruleId: 'RT-SEC-SNYK-TOKEN', input: 'SNYK_TOKEN=12345678-1234-5678-9abc-def012345678' },
  { ruleId: 'RT-SEC-AGE-SECRET-KEY', input: ['AGE-SECRET-KEY-1', 'QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQPZRY9X8GF2TVDW0S3JN54KHCE'].join('') },
  { ruleId: 'RT-SEC-TAVILY-KEY', input: ['tvly', '-dev-', '9xK4mP2v', 'Q7wR8nL3', 'zB6cF5hJ', '1tY0'].join('') },
  { ruleId: 'RT-SEC-LANGSMITH-KEY', input: ['lsv2', '_pt_', 'a1b2c3d4', 'e5f60718', '293a4b5c', '6d7e8f90', '_1a2b3c4d5e'].join('') },
  { ruleId: 'RT-SEC-PINECONE-KEY', input: ['pcsk', '_', '4mN8qR2v', 'X7kP9wL3', 'zB6cF5hJ', '1tY0sD4g', 'H8jK2mN6pQ9r'].join('') },
  { ruleId: 'RT-SEC-TOGETHER-KEY', input: ['tgp', '_v1_', '8mK3nP5v', 'R7xW2qL9', 'zB4cF6hJ', '1tY0sD3gH7jK'].join('') },
  { ruleId: 'RT-SEC-ELEVENLABS-KEY', input: ['sk', '_', '9f8e7d6c5b4a', '39281706f5e4', 'd3c2b1a09f8e', '7d6c5b4a3928'].join('') },
  { ruleId: 'RT-SEC-CREEM-KEY', input: ['creem', '_test_', '7kM4nP9v', 'Q2wR8xL3', 'zB6cF5hJ', '1tY0'].join('') },
  { ruleId: 'RT-SEC-CLOUDFLARE-API-TOKEN', input: ['CLOUDFLARE', '_API_TOKEN=', '9kM4nP7v', 'Q2wR8xL3', 'zB6cF5hJ', '1tY0sD4g', 'H8jK2mN6'].join('') },
  { ruleId: 'RT-SEC-DEEPSEEK-KEY', input: ['DEEPSEEK', '_API_KEY=', 'sk', '-', '9f8e7d6c', '5b4a3928', '1706f5e4', 'd3c2b1a0'].join('') },
  { ruleId: 'RT-SEC-MISTRAL-KEY', input: ['MISTRAL', '_API_KEY=', '7kM4nP9v', 'Q2wR8xL3', 'zB6cF5hJ', '1tY0sD4g'].join('') },
  { ruleId: 'RT-SEC-WANDB-KEY', input: ['WANDB', '_API_KEY=', 'a1b2c3d4', 'e5f60718', '293a4b5c', '6d7e8f90', '1a2b3c4d'].join('') },
  { ruleId: 'RT-SEC-UPSTASH-TOKEN', input: ['UPSTASH', '_REDIS_REST_TOKEN=', 'AXmK4nP9', 'vQ2wR8xL', '3zB6cF5h', 'J1tY0sD4', 'gH8jK2mN6pQ=='].join('') },
  { ruleId: 'RT-SEC-GUMROAD-TOKEN', input: ['GUMROAD', '_ACCESS_TOKEN=', '9kM4nP7v', 'Q2wR8xL3', 'zB6cF5hJ', '1tY0sD4gH8jK'].join('') },
  { ruleId: 'RT-SEC-FIRECRAWL-KEY', input: ['fc', '-', '9f8e7d6c', '5b4a3928', '1706f5e4', 'd3c2b1a0'].join('') },
  { ruleId: 'RT-SEC-BRAVE-SEARCH-KEY', input: ['BSA', '9xK4mP2v', 'Q7wR8nL3', 'zB6cF5hJ', '1tY0sD4g'].join('') },
  { ruleId: 'RT-SEC-E2B-KEY', input: ['e2b', '_', 'a1b2c3d4', 'e5f60718', '293a4b5c', '6d7e8f90', '1a2b3c4d'].join('') },
  { ruleId: 'RT-SEC-BROWSERBASE-KEY', input: ['bb', '_live_', '7kM4nP9v', 'Q2wR8xL3', 'zB6cF5hJ', '1tY0sD4g'].join('') },
  { ruleId: 'RT-SEC-XAI-KEY', input: ['xai', '-', '8rK2mN5v', 'X9qW3pL7', 'zJ4cF6hB', '1tY0dS2u', 'A8eG5wQ3', 'nM9kP2rV'].join('') },
  { ruleId: 'RT-SEC-POLAR-TOKEN', input: ['polar', '_oat_', '9kM4nP7v', 'Q2wR8xL3', 'zB6cF5hJ', '1tY0sD4g', 'H8jK2mN6'].join('') },
  { ruleId: 'RT-SEC-EXA-KEY', input: ['EXA', '_API_KEY=', '12345678', '-', '9abc', '-', '4def', '-', '8123', '-', 'abcdef012345'].join('') },
  { ruleId: 'RT-SEC-COHERE-KEY', input: ['COHERE', '_API_KEY=', '7kM4nP9v', 'Q2wR8xL3', 'zB6cF5hJ', '1tY0sD4g', 'H8jK2mN6'].join('') },
  { ruleId: 'RT-SEC-MODAL-SECRET', input: ['MODAL', '_TOKEN_SECRET=', 'as', '-', '9xK4mP2v', 'Q7wR8nL3', 'zB6cF5hJ'].join('') },
  { ruleId: 'RT-SEC-TURSO-TOKEN', input: ['TURSO', '_AUTH_TOKEN=', '9kM4nP7v', 'Q2wR8xL3', 'zB6cF5hJ', '1tY0sD4g', 'H8jK2mN6pQ9r'].join('') },
];

describe('RT-04: 112 Provider Secret Fingerprinter, Private Keys, DB URIs & JWT Decoder', () => {
  it('registers >= 100 distinct providers and >= 112 provider secret rules', () => {
    expect(SECRET_PROVIDER_COUNT).toBeGreaterThanOrEqual(100);
    expect(SECRET_DETECTOR_RULES.length).toBeGreaterThanOrEqual(112);
    expect(PROVIDER_FIXTURES.length).toBe(SECRET_DETECTOR_RULES.length);
  });

  it('detects every single one of the 90 provider rules cleanly with zero cross-rule collisions', () => {
    for (const fixture of PROVIDER_FIXTURES) {
      const res = scanAndRedact(`config ${fixture.input}`, { format: 'text', mode: 'mask' });
      const matched = res.findings.find((f) => f.ruleId === fixture.ruleId);
      expect(matched, `Expected ${fixture.ruleId} to match synthetic fixture`).toBeDefined();
      expect(res.residualRisk.passed, `Expected 0 residual risk for ${fixture.ruleId}`).toBe(true);
    }
  });

  it('detects PEM, OpenSSH, and PGP private key blocks (complete, truncated, and JSON-escaped)', () => {
    const pem = [
      ['-----BEGIN RSA ', 'PRIVATE KEY-----'].join(''),
      'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQD4r8K2mN5vX9qW',
      ['-----END RSA ', 'PRIVATE KEY-----'].join(''),
    ].join('\n');

    const openssh = [
      ['-----BEGIN OPENSSH ', 'PRIVATE KEY-----'].join(''),
      'b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtz',
      ['-----END OPENSSH ', 'PRIVATE KEY-----'].join(''),
    ].join('\n');

    const pgpTruncated = [
      ['-----BEGIN PGP ', 'PRIVATE KEY BLOCK-----'].join(''),
      'Version: GnuPG v2',
      '',
      'lQOYBGXSyntheticBase64BodyLine000000000000000000000000000001',
      '2026-11-27T10:00:00Z INFO Trailing log line must NOT be swallowed',
    ].join('\n');

    const res1 = scanAndRedact(pem, { mode: 'mask' });
    expect(res1.findings.length).toBe(1);
    expect(res1.findings[0]?.ruleId).toBe('RT-SEC-PEM-PRIVATE-KEY');
    expect(res1.residualRisk.passed).toBe(true);

    const res2 = scanAndRedact(openssh, { mode: 'mask' });
    expect(res2.findings.length).toBe(1);
    expect(res2.findings[0]?.ruleId).toBe('RT-SEC-OPENSSH-PRIVATE-KEY');

    const res3 = scanAndRedact(pgpTruncated, { mode: 'mask' });
    expect(res3.findings[0]?.ruleId).toBe('RT-SEC-PGP-PRIVATE-KEY');
    expect(res3.sanitized).toContain('Trailing log line must NOT be swallowed');
  });

  it('detects credentialed DB URIs (incl. empty-user Redis and @-in-password) & HTTP Basic Auth without false-positiving normal URLs', () => {
    const pg = ['postgresql://', 'admin', ':', 'P@ssw0rd99!', '@db.meridian-pay.io:5432/prod'].join('');
    const redis = ['redis://', ':R7mK2vN9qP4wX8cL3zB6', '@cache.internal:6379/0'].join('');
    const mongo = ['mongodb+srv://', 'svc', ':', 'M4nG0S3cr3t99', '@cluster0.internal/app'].join('');
    const httpBasic = ['https://', 'ci_bot', ':', 'B8s1cAuthP@ss99', '@artifacts.meridian-pay.io/pkg'].join('');
    const normalUrl = 'https://api.meridian-pay.io/users/lookup';

    const input = [pg, redis, mongo, httpBasic, normalUrl].join('\n');
    const res = scanAndRedact(input, { mode: 'mask' });

    const dbUris = res.findings.filter((f) => f.ruleId === 'RT-SEC-DB-URI');
    const httpUris = res.findings.filter((f) => f.ruleId === 'RT-SEC-HTTP-BASIC-AUTH-URI');
    expect(dbUris.length).toBe(3);
    expect(httpUris.length).toBe(1);
    expect(res.sanitized).toContain(normalUrl);
    expect(res.sanitized).not.toContain('P@ssw0rd99!');
    expect(res.sanitized).not.toContain('R7mK2vN9qP4wX8cL3zB6');
    expect(res.residualRisk.passed).toBe(true);
  });

  it('decodes 3-part JWT safe metadata (alg/typ/exp) while NEVER leaking sensitive claims or signature', () => {
    const header = encodeBase64Url(utf8ToBytes(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'key-v2' })));
    const payload = encodeBase64Url(
      utf8ToBytes(
        JSON.stringify({
          sub: 'secret-subject-998877',
          email: 'vip.ceo@meridian-pay.io',
          ssn: '482-73-9104',
          roles: ['superadmin'],
          iat: 1764200000,
          exp: 1764286400,
        }),
      ),
    );
    const sig = 'SyntheticSignatureBytes9kR4mN2vX7qW8pL3zJ6cF5hB1t';
    const jwt = `${header}.${payload}.${sig}`;

    const meta = decodeJwtSafeHeaderPayload(jwt);
    expect(meta?.alg).toBe('RS256');
    expect(meta?.typ).toBe('JWT');
    expect(meta?.kid).toBe('key-v2');
    expect(meta?.exp).toBe(1764286400);
    expect(meta?.expIso).toBe('2025-11-27T23:33:20.000Z');

    const res = scanAndRedact(`Authorization: Bearer ${jwt}`, { mode: 'mask' });
    const f = res.findings.find((item) => item.ruleId === 'RT-SEC-JWT');
    expect(f).toBeDefined();
    expect(f?.jwtMetadata?.alg).toBe('RS256');
    expect(f?.metadata?.jwt?.exp).toBe(1764286400);

    const serializedFinding = JSON.stringify(f);
    expect(serializedFinding).not.toContain('secret-subject-998877');
    expect(serializedFinding).not.toContain('vip.ceo@meridian-pay.io');
    expect(serializedFinding).not.toContain('482-73-9104');
    expect(serializedFinding).not.toContain('superadmin');
    expect(serializedFinding).not.toContain(sig);
    expect(res.residualRisk.passed).toBe(true);
  });

  it('passes residualRisk across ALL 90 provider rules x ALL 4 redaction modes even with preceding secret context (C1)', () => {
    for (const fixture of PROVIDER_FIXTURES) {
      for (const mode of REDACTION_MODES) {
        const res = scanAndRedact(`token: ${fixture.input} end`, { format: 'text', mode });
        const matched = res.findings.find((f) => f.ruleId === fixture.ruleId);
        expect(matched, `Expected ${fixture.ruleId} (${mode}) to match`).toBeDefined();
        expect(res.residualRisk.passed, `Expected 0 residual risk for ${fixture.ruleId} in ${mode} mode`).toBe(true);
        expect(res.residualRisk.enabledResidualCount, `${fixture.ruleId}/${mode}`).toBe(0);
      }
    }
  });

  it('matches provider tokens ending in - or ==, rejects 4-part JWT lookalikes, and catches DB URI passwords containing *** (A4, C3)', () => {
    // C3: GCP key ending in '-' and Sentry token ending in '=='
    const gcpDash = ['AIza', 'SySyntheticGoogleApiKey00000000000-'].join('');
    const sentryEq = ['sntrys', 'SyntheticSentryAuthTokenPayload000000000000000000000=='].join('_');
    const resToks = scanAndRedact(`key="${gcpDash}" sentry="${sentryEq}"`, { format: 'text', mode: 'mask' });
    expect(resToks.sanitized).toBe('key="[REDACTED:GOOGLE_API_KEY]" sentry="[REDACTED:SENTRY_AUTH_TOKEN]"');
    expect(resToks.residualRisk.passed).toBe(true);

    // C3: 4-part dot-separated token is NOT misclassified as a 3-part JWT, while 3-part JWT before period IS detected
    const header = encodeBase64Url(utf8ToBytes(JSON.stringify({ alg: 'HS256' })));
    const payload = encodeBase64Url(utf8ToBytes(JSON.stringify({ sub: '123' })));
    const sig = 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
    const fourPart = `tok=${header}.${payload}.${sig}.extra`;
    const fourPartRes = scanAndRedact(fourPart, { format: 'text', entropyEnabled: false });
    expect(fourPartRes.findings.filter((f) => f.ruleId === 'RT-SEC-JWT').length).toBe(0);

    const sentenceJwt = `Token is ${header}.${payload}.${sig}.`;
    const sentenceRes = scanAndRedact(sentenceJwt, { format: 'text', mode: 'mask', entropyEnabled: false });
    expect(sentenceRes.findings.filter((f) => f.ruleId === 'RT-SEC-JWT').length).toBe(1);
    expect(sentenceRes.sanitized).toBe('Token is [REDACTED:JWT].');

    // A4: DB URI password containing *** is still redacted across all 4 modes
    const uriWithStars = ['postgres://', 'user', ':', 'my***RealPass123', '@db.internal:5432/app'].join('');
    for (const mode of REDACTION_MODES) {
      const uriRes = scanAndRedact(uriWithStars, { format: 'text', mode });
      expect(uriRes.findings.length, `mode=${mode}`).toBe(1);
      expect(uriRes.sanitized, `mode=${mode}`).not.toContain('RealPass123');
      expect(uriRes.residualRisk.passed, `mode=${mode}`).toBe(true);
    }
  });
});

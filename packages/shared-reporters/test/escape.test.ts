import { describe, expect, it } from 'vitest';
import { escapeHtml, escapeXml, formatUsd, scrubRawSecrets } from '../src/index.js';
import { normalizeRepoPath, toSarifArtifactUri } from '../src/escape.js';

describe('@suite/reporters escape, scrub & currency helpers', () => {
  describe('escapeHtml', () => {
    it('escapes all 5 OWASP HTML entities in a single pass without double escaping', () => {
      expect(escapeHtml('&<>"\'')).toBe('&amp;&lt;&gt;&quot;&#39;');
      expect(escapeHtml('')).toBe('');
      expect(escapeHtml('Hello 🛡️ world')).toBe('Hello 🛡️ world');
      expect(escapeHtml('<script>alert("x")</script>')).toBe(
        '&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;',
      );
      expect(escapeHtml('"><img src=x onerror=1>')).toBe(
        '&quot;&gt;&lt;img src=x onerror=1&gt;',
      );
    });
  });

  describe('escapeXml', () => {
    it('escapes all 5 XML 1.0 entities and neutralizes CDATA terminators', () => {
      expect(escapeXml('&<>"\'')).toBe('&amp;&lt;&gt;&quot;&apos;');
      expect(escapeXml('a]]>b')).toBe('a]]&gt;b');
    });

    it('strips illegal XML 1.0 control chars, non-characters, and lone surrogates while keeping legal whitespace and valid emoji pairs', () => {
      const input =
        'ok\t\n\r' +
        '\u0000\u0007\u0008\u000B\u000C\u000E\u001F\uFFFE\uFFFF' +
        '\uD800' + // lone high surrogate
        'a' +
        '\uDC00' + // lone low surrogate
        'b' +
        '\uDC00\uD800' + // reversed surrogates
        '🔒🛡️'; // valid astral surrogate pairs

      const escaped = escapeXml(input);
      expect(escaped).toBe('ok\t\n\rab🔒🛡️');
    });
  });

  describe('scrubRawSecrets', () => {
    it('redacts raw provider tokens, JWTs, PEM keys, credentialed URIs, Bearer tokens, and secret assignments', () => {
      const awsKey = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
      const ghClassic = ['ghp', '1234567890abcdefghijklmnop'].join('_');
      const ghPat = ['github_pat', '11ABCDEFG0123456789_abcdefghijklmnop'].join('_');
      const stripeKey = ['sk', 'live', 'SyntheticTestToken00000001'].join('_');
      const webhookSec = ['whsec', 'SyntheticWebhookSecret000001'].join('_');
      const anthropicKey = ['sk', 'ant', 'api03', 'SyntheticAnthropicKey0000001'].join('-');
      const openaiKey = ['sk', 'proj', 'SyntheticOpenAiKey000000001'].join('-');
      const googleKey = ['AIza', 'SySyntheticGoogleApiKey000000000001'].join('');
      const slackTok = ['xoxb', '1234567890', '1234567890', 'SyntheticSlack'].join('-');
      const sendgridKey = ['SG', 'SyntheticSendGrid1', 'SyntheticSendGrid2'].join('.');
      const npmTok = ['npm', 'SyntheticNpmToken000000000000001'].join('_');
      const pypiTok = ['pypi', 'AgEIcHlwaS5vcmcSyntheticPypiToken0001'].join('-');
      const hfTok = ['hf', 'SyntheticHuggingFaceToken000001'].join('_');
      const jwt = [
        'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
        'eyJzdWIiOiIxMjM0NTY3ODkwIn0',
        'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
      ].join('.');
      const pem = [
        '-----BEGIN RSA ' + 'PRIVATE KEY-----',
        'MIIEowIBAAKCAQEASyntheticPayloadLine',
        '-----END RSA ' + 'PRIVATE KEY-----',
      ].join('\n');
      const truncatedPem = '-----BEGIN OPENSSH ' + 'PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=';
      const dbUri = 'postgres://admin:SuperSecretPass99@db.internal.local:5432/prod';
      const bearer = 'Bearer SuperSecretBearerTokenValue123456';
      const assign = 'AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';
      const passAssign = 'password="MyProdPassword!234"';

      const combined = [
        awsKey,
        ghClassic,
        ghPat,
        stripeKey,
        webhookSec,
        anthropicKey,
        openaiKey,
        googleKey,
        slackTok,
        sendgridKey,
        npmTok,
        pypiTok,
        hfTok,
        jwt,
        pem,
        truncatedPem,
        dbUri,
        bearer,
        assign,
        passAssign,
      ].join('\n');

      const scrubbed = scrubRawSecrets(combined);

      for (const secret of [
        awsKey,
        ghClassic,
        ghPat,
        stripeKey,
        webhookSec,
        anthropicKey,
        openaiKey,
        googleKey,
        slackTok,
        sendgridKey,
        npmTok,
        pypiTok,
        hfTok,
        jwt,
        'MIIEowIBAAKCAQEASyntheticPayloadLine',
        'b3BlbnNzaC1rZXktdjE=',
        'SuperSecretPass99',
        'SuperSecretBearerTokenValue123456',
        'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
        'MyProdPassword!234',
      ]) {
        expect(scrubbed).not.toContain(secret);
      }

      // Strictly idempotent
      expect(scrubRawSecrets(scrubbed)).toBe(scrubbed);
    });

    it('scrubs JSON/HAR-quoted secrets, @-containing URI passwords, case-insensitive Bearer schemes, and single-asterisk passwords', () => {
      // 1. JSON/HAR-quoted secret keys (preserve JSON quoting + strict JSON.parse validity)
      const jsonInput = '{"password": "SuperJsonSecret123", "api_key": "JsonApiKey987654"}';
      const scrubbedJson = scrubRawSecrets(jsonInput);
      expect(scrubbedJson).toBe('{"password": "[REDACTED]", "api_key": "[REDACTED]"}');
      expect(JSON.parse(scrubbedJson)).toEqual({
        password: '[REDACTED]',
        api_key: '[REDACTED]',
      });
      expect(scrubRawSecrets(scrubbedJson)).toBe(scrubbedJson);

      // 2. Credentialed URI passwords containing '@' (and minified JSON boundary safety)
      const pgAt = 'postgres://admin:P@ssword99@db.local:5432/prod';
      const scrubbedPg = scrubRawSecrets(pgAt);
      expect(scrubbedPg).toBe('postgres://admin:[REDACTED]@db.local:5432/prod');
      expect(scrubbedPg).not.toContain('P@ssword99');
      expect(scrubbedPg).not.toContain('ssword99');
      expect(scrubRawSecrets(scrubbedPg)).toBe(scrubbedPg);

      const httpsAt = 'https://user:sec@ret12345@api.internal/v1';
      const scrubbedHttps = scrubRawSecrets(httpsAt);
      expect(scrubbedHttps).toBe('https://user:[REDACTED]@api.internal/v1');
      expect(scrubbedHttps).not.toContain('ret12345');

      const minifiedJsonUri =
        '{"url":"postgres://admin:P@ssword99@db.local:5432","email":"alice@example.com"}';
      const scrubbedMinJson = scrubRawSecrets(minifiedJsonUri);
      expect(scrubbedMinJson).toBe(
        '{"url":"postgres://admin:[REDACTED]@db.local:5432","email":"alice@example.com"}',
      );
      expect(JSON.parse(scrubbedMinJson)).toEqual({
        url: 'postgres://admin:[REDACTED]@db.local:5432',
        email: 'alice@example.com',
      });

      // 3. Case-insensitive RFC 9110 HTTP Bearer scheme
      expect(scrubRawSecrets('Authorization: bearer OpaqueLowerToken987654321')).toBe(
        'Authorization: bearer [REDACTED]',
      );
      expect(scrubRawSecrets('Authorization: BEARER OpaqueUpperToken987654321')).toBe(
        'Authorization: BEARER [REDACTED]',
      );

      // 4. Single-asterisk password scrubbed while multi-asterisk masks remain preserved
      const singleStar = scrubRawSecrets('password=MyP@ss*Word9876');
      expect(singleStar).toBe('password=[REDACTED]');
      expect(singleStar).not.toContain('MyP@ss*Word9876');
      expect(scrubRawSecrets('password=sk_****1234')).toBe('password=sk_****1234');
      expect(scrubRawSecrets('AKIA****MPLE')).toBe('AKIA****MPLE');
    });

    it('scrubs empty-username Redis/Rediss AUTH URIs, HAR backslash-escaped JSON secrets, and quoted values with commas or spaces', () => {
      // 1. Empty-username Redis / Rediss AUTH URIs
      const redisUri = 'redis://:SuperRedisAuthPass99@redis.internal:6379/0';
      const scrubbedRedis = scrubRawSecrets(redisUri);
      expect(scrubbedRedis).toBe('redis://:[REDACTED]@redis.internal:6379/0');
      expect(scrubbedRedis).not.toContain('SuperRedisAuthPass99');
      expect(scrubRawSecrets(scrubbedRedis)).toBe(scrubbedRedis);

      const redissUri = 'rediss://:SuperRedissAuthPass99@redis.internal:6380/0';
      const scrubbedRediss = scrubRawSecrets(redissUri);
      expect(scrubbedRediss).toBe('rediss://:[REDACTED]@redis.internal:6380/0');
      expect(scrubbedRediss).not.toContain('SuperRedissAuthPass99');
      expect(scrubRawSecrets(scrubbedRediss)).toBe(scrubbedRediss);

      const redisAtPass = 'redis://:P@ss@Auth99@redis.internal:6379/0';
      expect(scrubRawSecrets(redisAtPass)).toBe('redis://:[REDACTED]@redis.internal:6379/0');

      // 2. HAR 1.2 backslash-escaped JSON postData.text secrets (valid outer + inner JSON)
      const harPayload =
        '{"text":"{\\"password\\":\\"SuperHarEscaped123\\",\\"api_key\\":\\"HarEscapedKey9876\\",\\"user\\":\\"alice\\"}"}';
      const scrubbedHar = scrubRawSecrets(harPayload);
      expect(scrubbedHar).toBe(
        '{"text":"{\\"password\\":\\"[REDACTED]\\",\\"api_key\\":\\"[REDACTED]\\",\\"user\\":\\"alice\\"}"}',
      );
      expect(scrubbedHar).not.toContain('SuperHarEscaped123');
      expect(scrubbedHar).not.toContain('HarEscapedKey9876');
      const outerParsed = JSON.parse(scrubbedHar) as { text: string };
      expect(JSON.parse(outerParsed.text)).toEqual({
        password: '[REDACTED]',
        api_key: '[REDACTED]',
        user: 'alice',
      });
      expect(scrubRawSecrets(scrubbedHar)).toBe(scrubbedHar);

      // HAR escaped JSON with commas, spaces, and escaped inner quotes
      const harComplex = JSON.stringify({
        text: JSON.stringify({
          password: 'SuperHar, With Spaces; "Quoted" 999',
          api_key: 'Har\\Slash\\Key9876',
        }),
      });
      const scrubbedHarComplex = scrubRawSecrets(harComplex);
      expect(scrubbedHarComplex).not.toContain('SuperHar');
      expect(scrubbedHarComplex).not.toContain('Quoted');
      expect(scrubbedHarComplex).not.toContain('Key9876');
      const parsedHarComplex = JSON.parse(scrubbedHarComplex) as { text: string };
      expect(JSON.parse(parsedHarComplex.text)).toEqual({
        password: '[REDACTED]',
        api_key: '[REDACTED]',
      });
      expect(scrubRawSecrets(scrubbedHarComplex)).toBe(scrubbedHarComplex);

      // 3. Quoted secret values containing commas, semicolons, and spaces
      const quotedComma = '{"password": "SuperSecret,TailLeak999", "other": "kept"}';
      const scrubbedQuotedComma = scrubRawSecrets(quotedComma);
      expect(scrubbedQuotedComma).toBe('{"password": "[REDACTED]", "other": "kept"}');
      expect(scrubbedQuotedComma).not.toContain('SuperSecret');
      expect(scrubbedQuotedComma).not.toContain('TailLeak999');
      expect(JSON.parse(scrubbedQuotedComma)).toEqual({
        password: '[REDACTED]',
        other: 'kept',
      });
      expect(scrubRawSecrets(scrubbedQuotedComma)).toBe(scrubbedQuotedComma);

      const singleQuotedComma = "{'api_key': 'Single,Quoted;Secret 999', 'ok': 'yes'}";
      const scrubbedSingle = scrubRawSecrets(singleQuotedComma);
      expect(scrubbedSingle).toBe("{'api_key': '[REDACTED]', 'ok': 'yes'}");
      expect(scrubbedSingle).not.toContain('Single,Quoted');
      expect(scrubRawSecrets(scrubbedSingle)).toBe(scrubbedSingle);
    });

    it('preserves SHA-256 digests, 40-hex Git SHAs, already-masked excerpts, and reversible tokens', () => {
      const sha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
      const gitSha = 'c22d7ad4427c6dfe0114a218682e095e30da4ff3';
      const benign = [
        `digest=${sha256}`,
        `commit=${gitSha}`,
        'masked=AKIA****MPLE',
        'cat=[REDACTED:AWS_KEY]',
        'rev=[EMAIL_01]',
        'pseudo=sha256:a1b2c3d4',
        'postgres://app:[REDACTED]@db.local:5432/app',
        'redis://:[REDACTED]@redis.internal:6379/0',
        'password=YOUR_KEY_HERE',
        'Bearer ****abcd',
      ].join('\n');

      expect(scrubRawSecrets(benign)).toBe(benign);
    });

    it('is ReDoS-safe and executes well under 50ms on 100 KB adversarial inputs', () => {
      const payloads = [
        '-----BEGIN PRIVATE KEY-----' +
          'A'.repeat(50_000) +
          'password=' +
          'x'.repeat(25_000) +
          'Bearer ' +
          'y'.repeat(25_000),
        'https://u:' + '@'.repeat(100_000),
        'https://u:' + 'a'.repeat(100_000),
        'https://u:'.repeat(10_000),
        'redis://:' + '@'.repeat(100_000),
        'redis://:' + 'a'.repeat(100_000),
        'redis://:'.repeat(10_000),
        '{"password": "' + 'z'.repeat(100_000),
        '{"password": "' + 'a, b; '.repeat(17_000),
        '{\\"password\\":\\"' + 'z'.repeat(100_000),
        '{\\"password\\":\\"' + '\\'.repeat(100_000),
        '{\\"password\\":\\"' + '\\\\\\"'.repeat(25_000),
        '{\\"password\\":\\"' + 'a\\\\'.repeat(33_000),
        '{\\"password\\":\\"'.repeat(5_000),
        'bearer ' + 'b'.repeat(100_000),
      ];

      for (const adversarial of payloads) {
        const start = performance.now();
        const out = scrubRawSecrets(adversarial);
        const elapsedMs = performance.now() - start;

        expect(out.length).toBeGreaterThan(0);
        expect(elapsedMs).toBeLessThan(50);
      }
    });
  });

  describe('normalizeRepoPath & toSarifArtifactUri', () => {
    it('strips lone UTF-16 surrogates cleanly, preserves valid astral emoji, and strips leading slashes before Windows drive letters', () => {
      expect(normalizeRepoPath('dir/bad\uD800file.env')).toBe('dir/badfile.env');
      expect(normalizeRepoPath('dir/bad\uDC00\uD800file.env')).toBe('dir/badfile.env');
      expect(toSarifArtifactUri('dir/bad\uD800file.env')).toBe('dir/badfile.env');

      expect(normalizeRepoPath('dir/🔒.env')).toBe('dir/🔒.env');
      expect(toSarifArtifactUri('dir/🔒.env')).toBe('dir/%F0%9F%94%92.env');

      expect(normalizeRepoPath('C:\\dir\\sub\\file.yml')).toBe('dir/sub/file.yml');
      expect(normalizeRepoPath('///C:/dir/sub/file.yml')).toBe('dir/sub/file.yml');
      expect(toSarifArtifactUri('///C:/dir/sub/file.yml')).toBe('dir/sub/file.yml');
      expect(normalizeRepoPath('\uD800')).toBe('input');
    });
  });

  describe('formatUsd', () => {
    it('formats exact cent values, zero/negative-zero, commas, and non-finite inputs deterministically', () => {
      expect(formatUsd(0)).toBe('$0.00');
      expect(formatUsd(-0)).toBe('$0.00');
      expect(formatUsd(29)).toBe('$29.00');
      expect(formatUsd(149)).toBe('$149.00');
      expect(formatUsd(1234.5)).toBe('$1,234.50');
      expect(formatUsd(1000000.999)).toBe('$1,000,001.00');
      expect(formatUsd(-12.345)).toBe('-$12.35');
      expect(formatUsd(Number.NaN)).toBe('$0.00');
      expect(formatUsd(Number.POSITIVE_INFINITY)).toBe('$0.00');
      expect(formatUsd(Number.NEGATIVE_INFINITY)).toBe('$0.00');
    });
  });
});

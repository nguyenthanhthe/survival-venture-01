import { describe, expect, it } from 'vitest';
import { escapeHtml, escapeXml, formatUsd, scrubRawSecrets } from '../src/index.js';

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
        'password=YOUR_KEY_HERE',
        'Bearer ****abcd',
      ].join('\n');

      expect(scrubRawSecrets(benign)).toBe(benign);
    });

    it('is ReDoS-safe and executes well under 50ms on 100 KB adversarial input', () => {
      const adversarial =
        '-----BEGIN PRIVATE KEY-----' +
        'A'.repeat(50_000) +
        'password=' +
        'x'.repeat(25_000) +
        'Bearer ' +
        'y'.repeat(25_000);

      const start = performance.now();
      const out = scrubRawSecrets(adversarial);
      const elapsedMs = performance.now() - start;

      expect(out.length).toBeGreaterThan(0);
      expect(elapsedMs).toBeLessThan(50);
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

import { describe, expect, it } from 'vitest';
import { scrubRawSecrets } from '@suite/reporters';
import {
  isRedactedPlaceholder,
  maskPartialValue,
  REDACTION_MODES,
  scanAndRedact,
} from '../src/index.js';

const TOK_AWS = ['AKIA', '4R7Q9W2M8K5N3X6P'].join('');
const TOK_STRIPE = ['sk', 'live', '51N9xK2mQ8rV4wZ7pL3cT6bH1jF0yD9sA2eU4gW8nM3kP'].join('_');
const TOK_PG = ['postgresql://', 'admin', ':', 'P9xM4kR7vQ2nW8zL', '@198.51.100.17:5432/prod?token=abc12345'].join('');
const TOK_PEM = [
  ['-----BEGIN RSA ', 'PRIVATE KEY-----'].join(''),
  'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQD4r8K2mN5vX9qW',
  ['-----END RSA ', 'PRIVATE KEY-----'].join(''),
].join('\n');

describe('RT-06: 4 Redaction Modes, Partial Exposure Matrix & Per-Finding Toggles', () => {
  it('supports all 4 modes cleanly with identical mode-invariant deterministic findingIds', () => {
    const sample = `aws=${TOK_AWS} email=maya.chen@meridian-pay.io card=4532-8910-4726-3810`;
    const idLists: string[][] = [];

    for (const mode of REDACTION_MODES) {
      const res = scanAndRedact(sample, { mode });
      expect(res.findings.length).toBe(3);
      idLists.push(res.findings.map((f) => f.findingId));
      expect(res.residualRisk.passed).toBe(true);
    }

    // All 4 modes produce exact same findingIds in order
    expect(idLists[1]).toEqual(idLists[0]);
    expect(idLists[2]).toEqual(idLists[0]);
    expect(idLists[3]).toEqual(idLists[0]);

    const maskRes = scanAndRedact(sample, { mode: 'mask' });
    expect(maskRes.sanitized).toBe('aws=[REDACTED:AWS_ACCESS_KEY] email=[REDACTED:EMAIL] card=[REDACTED:CREDIT_CARD]');

    const tokRes = scanAndRedact(sample, { mode: 'tokenize' });
    expect(tokRes.sanitized).toBe('aws=[AWS_ACCESS_KEY_01] email=[EMAIL_01] card=[CREDIT_CARD_01]');

    const partRes = scanAndRedact(sample, { mode: 'partial' });
    expect(partRes.sanitized).toBe('aws=AKIA****3X6P email=m****@m****.io card=****-****-****-3810');

    const pseudoRes = scanAndRedact(sample, { mode: 'pseudonym' });
    expect(pseudoRes.sanitized).toMatch(
      /^aws=sha256:[0-9a-f]{8} email=sha256:[0-9a-f]{8} card=sha256:[0-9a-f]{8}$/,
    );
  });

  it('enforces <= 40% exposure cap, zero re-trigger, and scrubRawSecrets idempotency across every partial type', () => {
    const cases: Array<{ type: string; value: string; expectedMaxExposedRatio?: number }> = [
      { type: 'AWS_ACCESS_KEY', value: TOK_AWS },
      { type: 'STRIPE_API_KEY', value: TOK_STRIPE },
      { type: 'GENERIC_SECRET', value: 'a' },
      { type: 'GENERIC_SECRET', value: 'abcd' },
      { type: 'GENERIC_SECRET', value: 'abcde' },
      { type: 'GENERIC_SECRET', value: 'abcdefgh' },
      { type: 'GENERIC_SECRET', value: '🔒🔑secret🚀💎12345' },
      { type: 'EMAIL', value: 'alice.smith@acme-corp.com' },
      { type: 'EMAIL', value: 'bob@co.io' },
      { type: 'EMAIL', value: 'a@b.io' },
      { type: 'PHONE', value: '+1-415-555-0199' },
      { type: 'PHONE', value: '555-0199' },
      { type: 'IPV4', value: '192.168.42.107' },
      { type: 'IPV4', value: '10.0.0.1' },
      { type: 'IPV6', value: '2001:0db8:85a3::8a2e:0370:7334' },
      { type: 'IPV6', value: '::1' },
      { type: 'CREDIT_CARD', value: '4532-8910-4726-3810' },
      { type: 'IBAN', value: 'DE89370400440532013000' },
      { type: 'IBAN', value: 'NO9386011117947' },
      { type: 'SSN', value: '482-73-9104' },
      { type: 'MAC_ADDRESS', value: '00:1A:2B:3C:4D:5E' },
      { type: 'JWT', value: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signaturebytes12345' },
      { type: 'PRIVATE_KEY', value: TOK_PEM },
      { type: 'DB_URI', value: TOK_PG },
      { type: 'AUTH_HEADER', value: 'Bearer x9K2mP7qR4vW8nZ3bF6jL1cT' },
    ];

    for (const c of cases) {
      const masked = maskPartialValue(c.value, c.type);
      expect(masked, `Partial output for ${c.type} must contain asterisk masking`).toContain('***');
      expect(isRedactedPlaceholder(masked), `Partial output "${masked}" for ${c.type} must be recognized as placeholder`).toBe(true);
      // Must never contain newlines or quotes
      expect(masked).not.toMatch(/[\r\n"']/);
      // Must not be altered by @suite/reporters scrubRawSecrets
      expect(scrubRawSecrets(masked)).toBe(masked);
      // Must NOT re-trigger any RedacTrail detector!
      const rescan = scanAndRedact(`value=${masked}`, { mode: 'mask' });
      expect(rescan.findings.length, `Partial output "${masked}" for ${c.type} re-triggered a detector`).toBe(0);
    }

    // Specific security invariants
    expect(maskPartialValue('ab*cd1234567890', 'GENERIC_SECRET')).toBe('****');
    expect(maskPartialValue('482-73-9104', 'SSN')).toBe('***-**-**04'); // 2/9 = 22.2% <= 40%
    expect(maskPartialValue('NO9386011117947', 'IBAN')).toBe('NO****7947'); // 6/15 = 40.0%
    expect(maskPartialValue('00:1A:2B:3C:4D:5E', 'MAC_ADDRESS')).toBe('00:1A:****:****'); // 4/12 = 33.3%
    expect(maskPartialValue(TOK_PEM, 'PRIVATE_KEY')).toBe('PRIVATE_KEY(RSA):****');
    expect(maskPartialValue(TOK_PEM, 'PRIVATE_KEY')).not.toContain('-----BEGIN');
    expect(maskPartialValue(TOK_PG, 'DB_URI')).toBe('postgresql://****:****@****');

    // A5: Unkeyed non-attribute cookie segments are masked (no verbatim leak / zero re-trigger)
    const maskedCookie = maskPartialValue('session=abcdef123456; rawOpaqueToken987654; HttpOnly', 'COOKIE');
    expect(maskedCookie).toBe('session=ab****56; rawO****7654; HttpOnly');
    const maskedCookieWithAws = maskPartialValue(`session=sess_9f8e7d6c5b4a3210; ${TOK_AWS}`, 'COOKIE');
    expect(maskedCookieWithAws).not.toContain(TOK_AWS);
    expect(scanAndRedact(`Cookie: ${maskedCookieWithAws}`, { mode: 'mask' }).findings.length).toBe(0);

    // A5: Space in head/tail triggers STRUCTURAL_BREAKER_RE so output always satisfies isRedactedPlaceholder()
    const maskedSpaced = maskPartialValue('ID 1234567890 AB', 'SPACED_SECRET');
    expect(maskedSpaced).toBe('****');
    expect(isRedactedPlaceholder(maskedSpaced)).toBe(true);

    // H2: Hardened direct maskCookiePartial & maskIbanPartial edge cases
    expect(maskPartialValue('=', 'COOKIE')).toBe('****');
    expect(maskPartialValue('dXNlckBleGFtcGxlLmNvbQ==', 'COOKIE')).toBe('dXNl****bQ==');
    expect(maskPartialValue('eyJ1c2VyIjoiYWxpY2VAYWNtZS5jb20ifQ==.hmacsig9876543210', 'COOKIE')).toBe('eyJ1****3210');
    expect(maskPartialValue('eyJ1c2VyIjoiYWxpY2UifQ=.hmacsig9876543210', 'COOKIE')).toBe('eyJ1****3210');
    expect(maskPartialValue('eyJ1c2VyIjoiYWxpY2VAYWNtZS5jb20ifQ==:hmacsig9876543210', 'COOKIE')).toBe('eyJ1****3210');
    expect(maskPartialValue('eyJ1c2VyIjoiYWxpY2UifQ=--hmacsig9876543210', 'COOKIE')).toBe('eyJ1****3210');
    expect(maskPartialValue('10.0.0.1|secret=val999', 'COOKIE')).toBe('10.0****l999');
    expect(maskPartialValue('Bearer secret_payload_12345=xyz987654', 'COOKIE')).toBe('Bear****7654');
    expect(maskPartialValue('alice@acme.com=val999', 'COOKIE')).toBe('alic****l999');
    expect(maskPartialValue('dXNl****bQ==', 'COOKIE')).toBe('dXNl****bQ==');
    expect(maskPartialValue('path=super_secret_token_12345', 'COOKIE')).toBe('path=supe****2345');
    expect(maskPartialValue('Digest username="alice", response="deadbeef1234567890"', 'IBAN')).toBe('****');
  });

  it('supports non-destructive per-finding, per-category, and per-type toggles without writing disabled secrets to vault', () => {
    const input = `aws=${TOK_AWS} email=maya.chen@meridian-pay.io ip=198.51.100.17`;
    const initial = scanAndRedact(input, { mode: 'tokenize' });
    const emailFinding = initial.findings.find((f) => f.type === 'EMAIL')!;

    // 1. Disable single finding by findingId
    const toggledSingle = scanAndRedact(input, {
      mode: 'tokenize',
      disabledFindingIds: [emailFinding.findingId],
    });
    expect(toggledSingle.findings.length).toBe(3); // stays in findings[] with enabled: false
    expect(toggledSingle.findings.find((f) => f.findingId === emailFinding.findingId)?.enabled).toBe(false);
    expect(toggledSingle.sanitized).toContain('maya.chen@meridian-pay.io');
    expect(toggledSingle.sanitized).not.toContain(TOK_AWS);
    // Disabled secret MUST NOT be written into ReversibleVault!
    expect(toggledSingle.vault.entries.some((e) => e.original === 'maya.chen@meridian-pay.io')).toBe(false);
    expect(toggledSingle.auditFindings.some((a) => a.id === 'RT-PII-EMAIL')).toBe(false);
    expect(toggledSingle.residualRisk.passed).toBe(true);
    expect(toggledSingle.residualRisk.suppressedByToggleCount).toBe(1);

    // 2. Disable entire category
    const toggledCat = scanAndRedact(input, {
      mode: 'mask',
      disabledCategories: ['pii'],
    });
    expect(toggledCat.sanitized).toContain('maya.chen@meridian-pay.io');
    expect(toggledCat.sanitized).toContain('198.51.100.17');
    expect(toggledCat.sanitized).toContain('[REDACTED:AWS_ACCESS_KEY]');
    expect(toggledCat.residualRisk.passed).toBe(true);
    expect(toggledCat.residualRisk.suppressedByToggleCount).toBe(2);

    // 3. Disable specific type
    const toggledType = scanAndRedact(input, {
      mode: 'mask',
      disabledTypes: ['IPV4'],
    });
    expect(toggledType.sanitized).toContain('198.51.100.17');
    expect(toggledType.sanitized).toContain('[REDACTED:EMAIL]');
    expect(toggledType.residualRisk.passed).toBe(true);
  });

  it('guards maskPartialValue(..., COOKIE) against secret cookie names and secret attribute values while preserving benign attributes (F10)', () => {
    const tokAws2 = ['AKIA', '9Z8Y7X6W5V4U3T2S'].join('');
    const highEnt = ['k9P2mX7qR4vL8nW3xY5z', 'AbCdEfGhIjKlMnOpQrSt'].join('');

    // Left-hand secret / high-entropy / PII cookie names mask the ENTIRE segment with <= 40% exposure
    const mAws = maskPartialValue(`${tokAws2}=1`, 'COOKIE');
    expect(mAws).toBe('AKIA****2S=1');
    expect(mAws).not.toContain(tokAws2);

    const mHigh = maskPartialValue(`${highEnt}=1`, 'COOKIE');
    expect(mHigh).toBe('k9P2****St=1');
    expect(mHigh).not.toContain('k9P2mX7q');

    expect(maskPartialValue('10.0.0.1=1', 'COOKIE')).not.toContain('10.0.0.1');
    expect(maskPartialValue('482-73-9104=1', 'COOKIE')).not.toContain('482-73-9104');
    expect(maskPartialValue('DE89370400440532013000=1', 'COOKIE')).not.toContain('DE89370400440532013000');
    expect(maskPartialValue('alice%40acme.com=val999', 'COOKIE')).not.toContain('alice%40acme.com');

    // Secret embedded inside a trailing cookie attribute value (e.g. domain=AKIA...) is masked
    const mAttrSecret = maskPartialValue(`x=1; domain=${tokAws2}`, 'COOKIE');
    expect(mAttrSecret).toBe('x=****; domain=AKIA****3T2S');
    expect(mAttrSecret).not.toContain(tokAws2);

    // Benign cookie attributes (Path, Domain, SameSite, Max-Age, Expires, HttpOnly, Secure) remain untouched
    const mBenign = maskPartialValue(
      'sid=abcdef123456; Path=/; Domain=.example.com; SameSite=Lax; Max-Age=3600; Expires=Wed, 21 Oct 2026 07:28:00 GMT; HttpOnly; Secure',
      'COOKIE',
    );
    expect(mBenign).toBe(
      'sid=ab****56; Path=/; Domain=.example.com; SameSite=Lax; Max-Age=3600; Expires=Wed, 21 Oct 2026 07:28:00 GMT; HttpOnly; Secure',
    );

    // Custom policy rule with tokenType: 'COOKIE' masks high-entropy cookie name cleanly & passes residualRisk
    const customCookieRes = scanAndRedact(`X-Custom-Cookie: ${highEnt}=1`, {
      format: 'text',
      mode: 'partial',
      entropyEnabled: false,
      policy: {
        version: 1,
        customRules: [
          {
            id: 'CUST-COOKIE-01',
            name: 'Cookie',
            tokenType: 'COOKIE',
            pattern: 'X-Custom-Cookie: ([^\\n]+)',
            captureGroup: 1,
          },
        ],
      },
    });
    expect(customCookieRes.sanitized).toBe('X-Custom-Cookie: k9P2****St=1');
    expect(customCookieRes.sanitized).not.toContain(highEnt);
    expect(customCookieRes.residualRisk.passed).toBe(true);
    expect(customCookieRes.residualRisk.enabledResidualCount).toBe(0);
  });
});

import { describe, expect, it } from 'vitest';
import {
  findProtectedPlaceholderRanges,
  IBAN_COUNTRY_LENGTHS,
  isValidIban,
  isValidIpv4,
  isValidIpv6,
  isValidLuhn,
  isValidUsSsn,
  LineIndex,
  scanAndRedact,
} from '../src/index.js';

describe('RT-03: Checksum-Validated PII Detectors & Exact LineIndex Offsets', () => {
  it('computes exact 1-indexed line/col and UTF-8 byte offsets across LF, CRLF, CR, and multi-byte UTF-8/emoji', () => {
    const prefix = 'a'.repeat(1020) + '🔒' + 'é€';
    const text = `${prefix}\r\nline2 maya.chen@meridian-pay.io\rline3`;
    const idx = new LineIndex(text);
    const enc = new TextEncoder();

    const emailStart = text.indexOf('maya.chen@meridian-pay.io');
    const emailEnd = emailStart + 'maya.chen@meridian-pay.io'.length;
    const loc = idx.spanToLocation(emailStart, emailEnd);

    expect(loc.line).toBe(2);
    expect(loc.column).toBe(7); // "line2 " = 6 chars -> col 7
    expect(loc.endLine).toBe(2);
    expect(loc.endColumn).toBe(7 + 'maya.chen@meridian-pay.io'.length);
    expect(loc.byteStart).toBe(enc.encode(text.slice(0, emailStart)).byteLength);
    expect(loc.byteEnd).toBe(enc.encode(text.slice(0, emailEnd)).byteLength);

    const line3Start = text.indexOf('line3');
    expect(idx.positionAt(line3Start)).toEqual({ line: 3, column: 1 });
  });

  it('detects valid emails and rejects retina assets, npm versions, SSH git remotes, and masked emails', () => {
    const input = [
      'valid: maya.chen+alerts@meridian-pay.io',
      'ignore1: icon@2x.png',
      'ignore2: lodash@4.17.21',
      'ignore3: git@github.com:org/repo.git',
      'ignore4: a****h@meridian-pay.io',
    ].join('\n');

    const res = scanAndRedact(input, { mode: 'mask' });
    const emails = res.findings.filter((f) => f.type === 'EMAIL');
    expect(emails.length).toBe(1);
    expect(emails[0]?.line).toBe(1);
    expect(emails[0]?.column).toBe(8);
  });

  it('detects E.164 and US/NANP phones while rejecting dates, decimals, IPs, N11 codes, and mixed separators', () => {
    const input = [
      'e164: +14155550199',
      'e164fmt: +44 20 7946 0958',
      'usParen: (415) 555-0199',
      'usSep: 415-555-0148',
      'nanpTrim: +1 415 555 0199 2026',
      'badDate: 2026-11-27',
      'badDec: +1.23456789',
      'badN11: 911-555-0199',
      'badMixed: 415-555.0199',
      'badBare: 1234567890',
    ].join('\n');

    const res = scanAndRedact(input, { mode: 'mask' });
    const phones = res.findings.filter((f) => f.type === 'PHONE');
    expect(phones.length).toBe(5);
    // Verify +1 trailing year 2026 was NOT absorbed
    expect(res.sanitized).toContain('nanpTrim: [REDACTED:PHONE] 2026');
    expect(res.sanitized).toContain('badDate: 2026-11-27');
    expect(res.sanitized).toContain('badDec: +1.23456789');
  });

  it('validates IPv4 strictly (0-255, no leading zeros, rejects semver/prerelease)', () => {
    expect(isValidIpv4('198.51.100.42')).toBe(true);
    expect(isValidIpv4('0.0.0.0')).toBe(true);
    expect(isValidIpv4('256.1.1.1')).toBe(false);
    expect(isValidIpv4('999.0.0.1')).toBe(false);
    expect(isValidIpv4('01.02.03.04')).toBe(false);

    const input = 'host=198.51.100.42 invalid=256.1.1.1 semver=v1.2.3.4 beta=1.2.3.4-rc1 version=1.2.3.4';
    const res = scanAndRedact(input, { mode: 'mask' });
    const ips = res.findings.filter((f) => f.type === 'IPV4');
    expect(ips.length).toBe(1);
    expect(res.sanitized).toContain('host=[REDACTED:IPV4]');
    expect(res.sanitized).toContain('semver=v1.2.3.4');
    expect(res.sanitized).toContain('beta=1.2.3.4-rc1');
  });

  it('validates RFC 4291 IPv6 (full, compressed, IPv4-mapped) and rejects timestamps, MACs, and C++ ::fade', () => {
    expect(isValidIpv6('2001:0db8:85a3:0000:0000:8a2e:0370:7334')).toBe(true);
    expect(isValidIpv6('2001:db8::1')).toBe(true);
    expect(isValidIpv6('::1')).toBe(true);
    expect(isValidIpv6('::ffff:192.0.2.128')).toBe(true);
    expect(isValidIpv6('2001:db8::')).toBe(true);
    expect(isValidIpv6('::')).toBe(false);
    expect(isValidIpv6(':::')).toBe(false);
    expect(isValidIpv6('12:34:56')).toBe(false);
    expect(isValidIpv6('00:1A:2B:3C:4D:5E')).toBe(false);
    expect(isValidIpv6('2001:db8::1::2')).toBe(false);
    expect(isValidIpv6('1:2:3:4:5:6:7::8')).toBe(false);
    expect(isValidIpv6('::fade')).toBe(false);
    expect(isValidIpv6('cafe::')).toBe(false);

    // IPv4-mapped IPv6 encloses IPv4 cleanly (single IPV6 finding, no duplicate IPV4)
    const mapped = scanAndRedact('peer=::ffff:192.0.2.128', { mode: 'mask' });
    expect(mapped.findings.length).toBe(1);
    expect(mapped.findings[0]?.type).toBe('IPV6');
  });

  it('verifies Credit Cards via real Luhn mod-10 + IIN and rejects 1-digit flips & all-zeros', () => {
    expect(isValidLuhn('4532891047263810')).toBe(true);
    expect(isValidLuhn('4532891047263811')).toBe(false); // 1-digit flip!
    expect(isValidLuhn('5425918473620515')).toBe(true);
    expect(isValidLuhn('378282246310047')).toBe(true);
    expect(isValidLuhn('0000000000000000')).toBe(false);

    const validInput = 'visa=4532-8910-4726-3810 mc=5425-9184-7362-0515 amex=3782-822463-10047 cvcCase=4532 8910 4726 3810 123';
    const validRes = scanAndRedact(validInput, { mode: 'mask' });
    expect(validRes.findings.filter((f) => f.type === 'CREDIT_CARD').length).toBe(4);
    expect(validRes.sanitized).toContain('cvcCase=[REDACTED:CREDIT_CARD] 123');

    // 1-digit flip fails Luhn -> 0 findings!
    const badCard = scanAndRedact('badCard=4532-8910-4726-3811 embedded=9994532891047263810999', { mode: 'mask' });
    expect(badCard.findings.filter((f) => f.type === 'CREDIT_CARD').length).toBe(0);
  });

  it('verifies IBAN via ISO 7064 Mod-97 and complete 88-country length table', () => {
    expect(Object.keys(IBAN_COUNTRY_LENGTHS).length).toBeGreaterThanOrEqual(88);
    expect(isValidIban('DE89370400440532013000')).toBe(true);
    expect(isValidIban('GB29 NWBK 6016 1331 9268 19')).toBe(true);
    expect(isValidIban('NL91ABNA0417164300')).toBe(true);
    expect(isValidIban('FR7630006000011234567890189')).toBe(true);
    expect(isValidIban('NO9386011117947')).toBe(true);
    expect(isValidIban('DE88370400440532013000')).toBe(false); // bad check digit!
    expect(isValidIban('DE893704004405320130')).toBe(false); // wrong DE length

    const text = 'iban1=DE89 3704 0044 0532 0130 00 OK iban2=NO9386011117947 bad=DE88370400440532013000';
    const res = scanAndRedact(text, { mode: 'mask' });
    const ibans = res.findings.filter((f) => f.type === 'IBAN');
    expect(ibans.length).toBe(2);
    expect(res.sanitized).toContain('iban1=[REDACTED:IBAN] OK');
  });

  it('validates US SSN against official SSA area/group/serial rules and supports contextual SSNs', () => {
    expect(isValidUsSsn('482-73-9104')).toBe(true);
    expect(isValidUsSsn('000-12-3456')).toBe(false);
    expect(isValidUsSsn('666-12-3456')).toBe(false);
    expect(isValidUsSsn('900-12-3456')).toBe(false);
    expect(isValidUsSsn('123-00-4567')).toBe(false);
    expect(isValidUsSsn('123-45-0000')).toBe(false);

    const text = [
      'valid=482-73-9104',
      'badArea0=000-12-3456',
      'badArea666=666-12-3456',
      'badArea900=912-12-3456',
      'badGroup=123-00-4567',
      'badSerial=123-45-0000',
      'ssn: 317 84 6259',
      'order_id: 317846259',
    ].join('\n');

    const res = scanAndRedact(text, { mode: 'mask' });
    const ssns = res.findings.filter((f) => f.type === 'SSN');
    expect(ssns.length).toBe(2);
    expect(res.sanitized).toContain('order_id: 317846259');
  });

  it('detects IEEE 802 colon/hyphen and Cisco dotted MAC addresses while rejecting mixed separators', () => {
    const text = 'mac1=00:1A:2B:3C:4D:5E mac2=00-1A-2B-3C-4D-5E cisco=001a.2b3c.4d5e mixed=00:1A-2B:3C-4D:5E';
    const res = scanAndRedact(text, { mode: 'mask' });
    const macs = res.findings.filter((f) => f.type === 'MAC_ADDRESS');
    expect(macs.length).toBe(3);
    expect(res.sanitized).toContain('mixed=00:1A-2B:3C-4D:5E');
  });

  it('detects emails inside REST URL paths while continuing to reject retina assets, npm versions, and git SSH remotes (C3)', () => {
    const input = [
      'GET https://api.acme.com/v1/users/alice@acme.com/profile HTTP/1.1',
      'img=/img/icon@2x.png pkg=@scope/pkg@4.17.21 remote=git@github.com:org/repo.git',
    ].join('\n');
    const res = scanAndRedact(input, { mode: 'mask' });
    const emails = res.findings.filter((f) => f.type === 'EMAIL');
    expect(emails.length).toBe(1);
    expect(res.sanitized).toContain('https://api.acme.com/v1/users/[REDACTED:EMAIL]/profile');
    expect(res.sanitized).toContain('/img/icon@2x.png');
    expect(res.sanitized).toContain('@scope/pkg@4.17.21');
    expect(res.sanitized).toContain('git@github.com:org/repo.git');
    expect(res.residualRisk.passed).toBe(true);
  });

  it('maintains LineIndex.getLineEndOffset(line) >= getLineStartOffset(line) on trailing newline (D5)', () => {
    const idx = new LineIndex('abc\n');
    expect(idx.getLineStartOffset(1)).toBe(0);
    expect(idx.getLineEndOffset(1)).toBe(3);
    expect(idx.getLineStartOffset(2)).toBe(4);
    expect(idx.getLineEndOffset(2)).toBe(4);
    expect(idx.getLineText(2)).toBe('');
  });

  it('tightens scanEmails() pre-masked asterisk guard for punctuated/long prefixes and symmetric Markdown bold (G9)', () => {
    // Raw emails preceded by punctuated or >4-char prefixes or wrapped in **** MUST be detected
    for (const raw of [
      'host.****ab@acme.io',
      'foo-****ab@acme.io',
      'ref_****a@acme.io',
      'prefix****ab@acme.io',
      '****a@acme.io****',
      'a****ab@acme.io****',
    ]) {
      const res = scanAndRedact(raw, { format: 'text', mode: 'mask', entropyEnabled: false });
      expect(res.findings.length, `G9 should detect raw email in "${raw}"`).toBe(1);
      expect(res.sanitized, `G9 should redact "${raw}"`).toContain('[REDACTED:EMAIL]');
      expect(res.residualRisk.passed).toBe(true);
    }

    // Genuine pre-masked emails (incl. symmetric Markdown bold) remain 0 FP
    for (const safe of [
      'a****h@meridian-pay.io',
      'john****ab@meridian-pay.io',
      '**a****h@meridian-pay.io**',
    ]) {
      const res = scanAndRedact(safe, { format: 'text', mode: 'mask', entropyEnabled: false });
      expect(res.findings.length, `G9 should keep 0 FP on "${safe}"`).toBe(0);
      expect(res.sanitized).toBe(safe);
    }
  });

  it('prevents [REDACTED:SSN]/[REDACTED:PHONE] contextual rescan triggers (H3) and achieves 4-mode Pass-1/Rescan symmetry on alice@acme.com.<secret> with 0 FP on user@sub.host123 (H8)', () => {
    const modes = ['mask', 'tokenize', 'partial', 'pseudonym'] as const;

    // H3: [REDACTED:SSN] and [REDACTED:PHONE] must NOT trigger compact SSN/Phone on Rescan
    const h3PiiCases: Array<{ format: 'json' | 'text'; input: string }> = [
      { format: 'json', input: '{"482-73-9104":"482739104"}' },
      { format: 'text', input: '482-73-9104: 482739104' },
      { format: 'text', input: '+14155550199: 1 415 555 0199 2' },
    ];
    for (const tc of h3PiiCases) {
      for (const mode of modes) {
        const res = scanAndRedact(tc.input, { format: tc.format, mode });
        expect(res.residualRisk.passed, `H3 PII residual ${tc.format}/${mode}`).toBe(true);
        const res2 = scanAndRedact(res.sanitized, { format: tc.format, mode });
        expect(res2.findings.length, `H3 PII 2nd scan ${tc.format}/${mode}`).toBe(0);
        expect(res2.sanitized).toBe(res.sanitized);
      }
    }

    // H8: email immediately followed by `.SECRET` redacts BOTH email and secret on Pass 1 across all 4 modes
    const awsKey = ['AKIA', '9Z8Y7X6W5V4U3T2S'].join('');
    const dbxKey = ['dapi', '1234567890abcdef1234567890abcdef'].join('');
    const gitlabKey = ['glpat', 'AbCdEfGhIjKlMnOpQrSt'].join('-');
    const stripeKey = ['sk', 'live', '51Nx9Q2mR7vL4kP8wY3zA6bC1dE0fG2hJ4'].join('_');

    for (const secret of [awsKey, dbxKey, gitlabKey, stripeKey]) {
      const input = `alice@acme.com.${secret}`;
      for (const mode of modes) {
        const res = scanAndRedact(input, { format: 'text', mode });
        expect(res.sanitized, `H8 ${mode} leaked email`).not.toContain('alice@acme.com');
        expect(res.sanitized, `H8 ${mode} leaked secret`).not.toContain(secret);
        expect(res.findings.some((f) => f.type === 'EMAIL'), `H8 ${mode} EMAIL finding`).toBe(true);
        expect(res.residualRisk.passed, `H8 residual ${mode}`).toBe(true);

        const res2 = scanAndRedact(res.sanitized, { format: 'text', mode });
        expect(res2.findings.length, `H8 2nd scan ${mode}`).toBe(0);
        expect(res2.sanitized, `H8 idempotent ${mode}`).toBe(res.sanitized);
      }
    }

    // Long-TLD contextual partial mode symmetry
    const ctxRes = scanAndRedact(
      JSON.stringify({ api_secret: `alice@company.international.${awsKey}` }),
      { format: 'json', mode: 'partial' },
    );
    expect(ctxRes.sanitized).not.toContain('alice@company.international');
    expect(ctxRes.sanitized).not.toContain(awsKey);
    expect(ctxRes.residualRisk.passed).toBe(true);

    // Disabled EMAIL in partial mode must NOT corrupt AKIA****3T2S
    const disEmail = scanAndRedact(`alice@acme.com.${awsKey}`, {
      format: 'text',
      mode: 'partial',
      disabledTypes: ['EMAIL'],
    });
    expect(disEmail.sanitized).toBe('alice@acme.com.AKIA****3T2S');
    expect(disEmail.residualRisk.passed).toBe(true);

    // Negative controls: non-secret hostnames with digits remain 0 FP
    for (const benign of ['user@sub.host123', 'user@a.b.host123']) {
      const res = scanAndRedact(benign, { format: 'text', mode: 'mask', entropyEnabled: false });
      expect(res.findings.length, `H8 0 FP on ${benign}`).toBe(0);
      expect(res.sanitized).toBe(benign);
    }
  });

  it('trims alice@acme.com.<secret> across all 11 families + 24-alpha JWT in all 4 modes while rejecting 4/5-part JWE chains and preserving 0 FP hostnames (J4)', () => {
    const modes = ['mask', 'tokenize', 'partial', 'pseudonym'] as const;
    const jwt24 = [
      'eyJhbGciOiJIUzI1NiJ9',
      'eyJzdWIiOiIxMjMifQ',
      'abcdefghijklmnopqrstuvwx',
    ].join('.');
    const families: Array<{ label: string; secret: string }> = [
      { label: 'all-alpha AKIA', secret: ['AKIA', 'ABCDEFGHIJKLMNOP'].join('') },
      { label: 'all-alpha ASIA', secret: ['ASIA', 'ZZZZYYYYXXXXWWWW'].join('') },
      { label: 'all-alpha ABIA', secret: ['ABIA', 'ABCDEFGHIJKLMNOP'].join('') },
      { label: 'all-alpha ACCA', secret: ['ACCA', 'ABCDEFGHIJKLMNOP'].join('') },
      {
        label: 'Dropbox 80-char sl.',
        secret: ['sl.', 'B', 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789'.repeat(2), 'AbCdEfGh'].join(''),
      },
      {
        label: 'SendGrid alpha tail',
        secret: ['SG.', 'Ab12Cd34Ef56Gh78Ij90', '.', 'AbCdEfGhIjKlMnOpQrStUv'].join(''),
      },
      { label: 'Vault hvs alpha', secret: ['hvs.', 'AbCdEfGhIjKlMnOpQrStUvWx'].join('') },
      { label: 'High entropy', secret: ['k9P2mX7qR4vL', '8nW3xY5zAbCd'].join('') },
      { label: 'US SSN', secret: '482-73-9104' },
      { label: 'IBAN', secret: 'DE89370400440532013000' },
      { label: '24-alpha JWT', secret: jwt24 },
    ];

    for (const fam of families) {
      const input = `alice@acme.com.${fam.secret}`;
      for (const mode of modes) {
        const res = scanAndRedact(input, { format: 'text', mode });
        expect(res.sanitized, `J4 ${fam.label} ${mode} leaked email`).not.toContain('alice@acme.com');
        expect(res.sanitized, `J4 ${fam.label} ${mode} leaked secret`).not.toContain(fam.secret);
        if (fam.secret === jwt24) {
          expect(res.sanitized, `J4 JWT 24-alpha sig leaked in ${mode}`).not.toContain(
            'abcdefghijklmnopqrstuvwx',
          );
          expect(res.findings.some((f) => f.ruleId === 'RT-SEC-JWT'), `J4 JWT ruleId ${mode}`).toBe(
            true,
          );
        }
        expect(res.residualRisk.passed, `J4 ${fam.label} ${mode} residual`).toBe(true);
        const res2 = scanAndRedact(res.sanitized, { format: 'text', mode });
        expect(res2.findings.length, `J4 ${fam.label} ${mode} 2nd scan`).toBe(0);
        expect(res2.sanitized, `J4 ${fam.label} ${mode} idempotent`).toBe(res.sanitized);
      }
    }

    // Active custom policy rule after email across all 4 modes
    const customPolicy = {
      version: 1 as const,
      customRules: [
        { id: 'CUSTOM-ACME-J4', name: 'ACME', pattern: 'ACME-[A-Z0-9]{12}', tokenType: 'ACME_TOK' },
      ],
    };
    const customTok = ['ACME', 'TOKEN1234567'].join('-');
    for (const mode of modes) {
      const res = scanAndRedact(`alice@acme.com.${customTok}`, {
        format: 'text',
        mode,
        policy: customPolicy,
      });
      expect(res.sanitized, `J4 custom ${mode} leaked email`).not.toContain('alice@acme.com');
      expect(res.sanitized, `J4 custom ${mode} leaked token`).not.toContain(customTok);
      expect(res.residualRisk.passed, `J4 custom ${mode} residual`).toBe(true);
      const res2 = scanAndRedact(res.sanitized, {
        format: 'text',
        mode,
        policy: customPolicy,
      });
      expect(res2.findings.length, `J4 custom ${mode} 2nd scan`).toBe(0);
      expect(res2.sanitized, `J4 custom ${mode} idempotent`).toBe(res.sanitized);
    }

    // 4-part / 5-part dot-separated JWE/JWT chains remain rejected, non-secret hostnames stay 0 FP
    const jwe5 = [
      'eyJhbGciOiJSU0EtT0FFUCJ9',
      'eyJlbmMiOiJBMjU2R0NNIn0',
      'eyJhbGciOiJIUzI1NiJ9',
      'eyJzdWIiOiIxMjMifQ',
      'abcdefghijklmnopqrstuvwx',
    ].join('.');
    expect(scanAndRedact(jwe5, { format: 'text', mode: 'mask', entropyEnabled: false }).findings.length).toBe(0);
    expect(
      scanAndRedact(`prefix.${jwt24}`, { format: 'text', mode: 'mask', entropyEnabled: false }).findings.length,
    ).toBe(0);
    for (const benign of ['user@sub.host123', 'user@a.b.host123']) {
      expect(
        scanAndRedact(benign, { format: 'text', mode: 'mask', entropyEnabled: false }).findings.length,
      ).toBe(0);
    }
  });

  it('prevents mid-placeholder lookback window slicing across all SSN (1..60) and Phone (1..50) gaps in all 4 modes (J5)', () => {
    const modes = ['mask', 'tokenize', 'partial', 'pseudonym'] as const;

    for (let g = 1; g <= 60; g += 1) {
      const input = `482-73-9104 ${'a'.repeat(g)} 482739104`;
      for (const mode of modes) {
        const res = scanAndRedact(input, { format: 'text', mode });
        expect(res.residualRisk.passed, `J5 SSN gap=${g} mode=${mode}`).toBe(true);
      }
    }

    for (let g = 1; g <= 50; g += 1) {
      const input = `+1-415-555-0199 ${'x'.repeat(g)} 1 415 555 0199 2`;
      for (const mode of modes) {
        const res = scanAndRedact(input, { format: 'text', mode });
        expect(res.residualRisk.passed, `J5 Phone gap=${g} mode=${mode}`).toBe(true);
      }
    }
  });

  it('prevents whitespace-collapse & placeholder-shrinkage rescan asymmetry via inert sentinels across all 4 modes (K3)', () => {
    const modes = ['mask', 'tokenize', 'partial', 'pseudonym'] as const;
    const akia = ['AKIA', '9Z8Y7X6W5V4U3T2S'].join('');
    const ghp = ['ghp', 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789'].join('_');
    const jwt24 = ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiIxMjMifQ', 'abcdefghijklmnopqrstuvwx'].join('.');
    const tok14 = ['k9P2mX7', 'qR4vL8n'].join('');

    const k3Inputs = [
      `api_key=${akia} ${tok14}`,
      `token: alice@acme.com ${tok14}`,
      `auth=10.20.30.40 ${['reqId9K2', 'mX7qR4v'].join('')}`,
      `password: 482-73-9104 ${tok14}`,
      `Authorization: Bearer ${jwt24} ${tok14}`,
      `secret: "${ghp}" ${tok14}`,
      `secret=alice@acme.com "${tok14}"`,
      `secret=aa:bb:cc:dd:ee:ff ${tok14}`,
      `secret=4532-0151-1283-0366 ${tok14}`,
      `secret=2001:db8::1 ${tok14}`,
      `ssn: ${ghp} xxxx 482 73 9104`,
      `ssn: ${jwt24} 482 73 9104`,
      `phone: ${ghp} 9 415 555 0199 9`,
      `phone: ${jwt24} 9 415 555 0199 9`,
      `version: ${akia} 10.20.30.40`,
    ];

    for (const input of k3Inputs) {
      for (const mode of modes) {
        const res = scanAndRedact(input, { format: 'text', mode });
        expect(res.residualRisk.passed, `K3 residual [${mode}] "${input.slice(0, 32)}"`).toBe(true);
        expect(res.residualRisk.enabledResidualCount, `K3 count [${mode}]`).toBe(0);
        const res2 = scanAndRedact(res.sanitized, { format: 'text', mode });
        expect(res2.findings.length, `K3 2nd scan [${mode}] "${input.slice(0, 32)}"`).toBe(0);
        expect(res2.sanitized, `K3 idempotent [${mode}]`).toBe(res.sanitized);
      }
    }
  });

  it('protects dot-preceded partial JWTs after emails and aligns startsWithHighEntropyOpaqueToken with Stage-2 entropy (K4)', () => {
    const modes = ['mask', 'tokenize', 'partial', 'pseudonym'] as const;
    const jwt24 = ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiIxMjMifQ', 'abcdefghijklmnopqrstuvwx'].join('.');
    const jwt43 = [
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
      'eyJzdWIiOiIxMjM0NTY3ODkwIn0',
      'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
    ].join('.');

    // Both email & JWT partial ranges must be recognized cleanly
    expect(findProtectedPlaceholderRanges('a****@****.com.eyJ****.****.****')).toEqual([
      { start: 0, end: 14 },
      { start: 15, end: 32 },
    ]);
    expect(findProtectedPlaceholderRanges('****@****.eyJ****.****.****')).toEqual([
      { start: 0, end: 9 },
      { start: 10, end: 27 },
    ]);
    expect(findProtectedPlaceholderRanges('alice@acme.com.eyJ****.****.****')).toEqual([
      { start: 15, end: 32 },
    ]);

    for (const jwt of [jwt24, jwt43]) {
      const ctxCases: Array<{ format: 'json' | 'env' | 'csv' | 'text'; input: string }> = [
        { format: 'json', input: JSON.stringify({ api_secret: `alice@acme.com.${jwt}` }) },
        { format: 'json', input: JSON.stringify({ api_secret: `alice@acme.technology.${jwt}` }) },
        { format: 'json', input: JSON.stringify({ api_secret: `a@b.io.${jwt}` }) },
        { format: 'env', input: `API_SECRET=alice@acme.com.${jwt}\n` },
        { format: 'csv', input: `api_secret,note\nalice@acme.com.${jwt},ok\n` },
        { format: 'text', input: `auth_token="alice@acme.com.${jwt}"` },
      ];
      for (const tc of ctxCases) {
        const res = scanAndRedact(tc.input, { format: tc.format, mode: 'partial' });
        expect(res.sanitized).not.toContain('alice@acme.com');
        expect(res.sanitized).not.toContain(jwt);
        expect(res.residualRisk.passed, `K4.1 ${tc.format} partial residual`).toBe(true);
        const res2 = scanAndRedact(res.sanitized, { format: tc.format, mode: 'partial' });
        expect(res2.findings.length, `K4.1 ${tc.format} partial 2nd scan`).toBe(0);
        expect(res2.sanitized).toBe(res.sanitized);
      }

      // Per-finding toggle disabling EMAIL leaves email intact & passes residualRisk cleanly
      const base = scanAndRedact(`alice@acme.com.${jwt}`, { format: 'text', mode: 'partial' });
      const emailFinding = base.findings.find((f) => f.type === 'EMAIL');
      expect(emailFinding).toBeDefined();
      const toggled = scanAndRedact(`alice@acme.com.${jwt}`, {
        format: 'text',
        mode: 'partial',
        disabledFindingIds: [emailFinding!.findingId],
      });
      expect(toggled.sanitized).toBe('alice@acme.com.eyJ****.****.****');
      expect(toggled.residualRisk.passed).toBe(true);
      expect(toggled.residualRisk.enabledResidualCount).toBe(0);
    }

    // All 7 non-3-case / symbol / contextual high-entropy tokens after email x 4 modes
    const k4Cases: Array<{ label: string; format: 'text' | 'json'; input: string }> = [
      {
        label: '32-char lower+digit',
        format: 'text',
        input: ['alice@acme.com.', 'a8f3k9m2p5x7q1w4', 'z6c0v8b3n5r7t9y2'].join(''),
      },
      {
        label: '32-char upper+digit',
        format: 'text',
        input: ['alice@acme.com.', 'A8F3K9M2P5X7Q1W4', 'Z6C0V8B3N5R7T9Y2'].join(''),
      },
      {
        label: '24-char lower+digit+hyphen',
        format: 'text',
        input: ['alice@acme.com.', 'a8f3-k9m2-p5x7', '-q1w4-z6c0'].join(''),
      },
      {
        label: '24-char upper+digit+underscore',
        format: 'text',
        input: ['alice@acme.com.', 'A8F3_K9M2_P5X7', '_Q1W4_Z6C0'].join(''),
      },
      {
        label: '40-char lower+digit',
        format: 'text',
        input: ['alice@acme.com.', 'z9q8w7e6r5t4y3u2i1o0', 'p9a8s7d6f5g4h3j2k1l0'].join(''),
      },
      {
        label: '38-char lower+digit+sym',
        format: 'text',
        input: ['alice@acme.com.', 'k9_m2-x7_q4-v8_n3', '-w5_p1-r6_t0-y3a1b2c3'].join(''),
      },
      {
        label: 'contextual 16-char lower+digit',
        format: 'json',
        input: JSON.stringify({
          api_secret: ['user alice@acme.com.', 'k9m2x7q4', 'v8n3w5p1'].join(''),
        }),
      },
    ];

    for (const tc of k4Cases) {
      for (const mode of modes) {
        const res = scanAndRedact(tc.input, { format: tc.format, mode });
        expect(res.sanitized, `K4.2 ${tc.label} ${mode} leaked email`).not.toContain('alice@acme.com');
        expect(res.residualRisk.passed, `K4.2 ${tc.label} ${mode} residual`).toBe(true);
        const res2 = scanAndRedact(res.sanitized, { format: tc.format, mode });
        expect(res2.findings.length, `K4.2 ${tc.label} ${mode} 2nd scan`).toBe(0);
        expect(res2.sanitized).toBe(res.sanitized);
      }
    }

    // Benign subdomains remain 0 FP / unsplit
    for (const benign of [
      'user@sub.host123',
      'user@a.b.host123',
      'user@acme.com.v2-staging-cluster-01',
    ]) {
      expect(scanAndRedact(benign, { format: 'text', mode: 'mask' }).findings.length).toBe(0);
    }
    const intact = scanAndRedact('user@mail.v2-staging-cluster-01.example', {
      format: 'text',
      mode: 'mask',
    });
    expect(intact.findings.length).toBe(1);
    expect(intact.sanitized).toBe('[REDACTED:EMAIL]');
  });

  it('aligns custom entropy threshold/minLength floors and preserves symmetry across dot-chained IPv4.SECRET, JWT.email, JWT.SECRET, and email.email across all 4 modes (L5)', () => {
    const modes = ['mask', 'tokenize', 'partial', 'pseudonym'] as const;
    const awsKey = ['AKIA', '9Z8Y7X6W5V4U3T2S'].join('');
    const jwt24 = [
      'eyJhbGciOiJIUzI1NiJ9',
      'eyJzdWIiOiIxMjMifQ',
      'abcdefghijklmnopqrstuvwx',
    ].join('.');

    // 1. Custom entropyThreshold: 3.7 (3.0 <= H < 3.2 contextual tokens via ScanOptions & Policy)
    const lowCtxInputs = [
      JSON.stringify({ api_secret: ['user alice@acme.com.', 'a1b2c3d4', 'a1b2c3d4e'].join('') }),
      JSON.stringify({ api_secret: ['user alice@acme.com.', 'aaabbbccdd', '123456'].join('') }),
    ];
    for (const inp of lowCtxInputs) {
      for (const mode of modes) {
        const rOpt = scanAndRedact(inp, { format: 'json', mode, entropyThreshold: 3.7 });
        expect(rOpt.sanitized, `L5 thresh=3.7 opt ${mode}`).not.toContain('alice@acme.com');
        expect(rOpt.residualRisk.passed, `L5 thresh=3.7 opt residual ${mode}`).toBe(true);
        const rOpt2 = scanAndRedact(rOpt.sanitized, {
          format: 'json',
          mode,
          entropyThreshold: 3.7,
        });
        expect(rOpt2.findings.length).toBe(0);
        expect(rOpt2.sanitized).toBe(rOpt.sanitized);

        const rPol = scanAndRedact(inp, {
          format: 'json',
          mode,
          policy: { version: 1, entropy: { enabled: true, threshold: 3.7, minLength: 20 } },
        });
        expect(rPol.sanitized, `L5 thresh=3.7 policy ${mode}`).not.toContain('alice@acme.com');
        expect(rPol.residualRisk.passed, `L5 thresh=3.7 policy residual ${mode}`).toBe(true);
      }
    }

    // 2. Custom entropyMinLength in 12..19 via ScanOptions & Policy
    const shortStandaloneCases: Array<{ inp: string; minLength: number; threshold: number }> = [
      { inp: ['alice@acme.com.', 'a8F3k9M2p5', 'X7q1W4z6B'].join(''), minLength: 16, threshold: 4.2 },
      { inp: ['alice@acme.com.', 'a8F3k9M2p5', 'X7q1W4z6B'].join(''), minLength: 19, threshold: 4.2 },
      { inp: ['alice@acme.com.', 'k9M2x7Q4', 'v8N3w5P1'].join(''), minLength: 16, threshold: 3.8 },
      { inp: ['alice@acme.com.', 'k9M2x7', 'Q4v8N3w5'].join(''), minLength: 12, threshold: 3.6 },
    ];
    for (const tc of shortStandaloneCases) {
      for (const mode of modes) {
        const rOpt = scanAndRedact(tc.inp, {
          format: 'text',
          mode,
          entropyMinLength: tc.minLength,
          entropyThreshold: tc.threshold,
        });
        expect(rOpt.sanitized, `L5 minLen=${tc.minLength} ${mode}`).not.toContain('alice@acme.com');
        expect(rOpt.residualRisk.passed, `L5 minLen=${tc.minLength} residual ${mode}`).toBe(true);
        const rOpt2 = scanAndRedact(rOpt.sanitized, {
          format: 'text',
          mode,
          entropyMinLength: tc.minLength,
          entropyThreshold: tc.threshold,
        });
        expect(rOpt2.findings.length).toBe(0);
        expect(rOpt2.sanitized).toBe(rOpt.sanitized);

        const rPol = scanAndRedact(tc.inp, {
          format: 'text',
          mode,
          policy: {
            version: 1,
            entropy: { enabled: true, threshold: tc.threshold, minLength: tc.minLength },
          },
        });
        expect(rPol.sanitized).not.toContain('alice@acme.com');
        expect(rPol.residualRisk.passed).toBe(true);
      }
    }

    // 3. Dot-chained IPv4.SECRET, IPv4.entropy, JWT.email, JWT.SECRET, email.email, AKIA.email
    const dotCases: Array<{ label: string; inp: string; secrets: string[] }> = [
      {
        label: 'IPv4.AKIA',
        inp: JSON.stringify({ secret: `10.20.30.40.${awsKey}` }),
        secrets: ['10.20.30.40', awsKey],
      },
      {
        label: 'IPv4.entropy',
        inp: JSON.stringify({
          secret: ['10.20.30.40.', 'k9P2mX7qR4vL', '8nW3pZ6yB1cD5'].join(''),
        }),
        secrets: ['10.20.30.40', 'k9P2mX7qR4vL8nW3pZ6yB1cD5'],
      },
      {
        label: 'JWT.email',
        inp: JSON.stringify({ secret: `${jwt24}.alice@acme.com` }),
        secrets: ['abcdefghijklmnopqrstuvwx', 'alice@acme.com'],
      },
      {
        label: 'JWT.AKIA',
        inp: JSON.stringify({ secret: `${jwt24}.${awsKey}` }),
        secrets: ['abcdefghijklmnopqrstuvwx', awsKey],
      },
      {
        label: 'email.email',
        inp: JSON.stringify({ secret: 'alice@acme.com.bob@acme.com' }),
        secrets: ['alice@acme.com', 'bob@acme.com'],
      },
      {
        label: '3-email chain',
        inp: JSON.stringify({ secret: 'alice@acme.com.bob@acme.com.carol@acme.com' }),
        secrets: ['alice@acme.com', 'bob@acme.com', 'carol@acme.com'],
      },
      {
        label: 'AKIA.email',
        inp: JSON.stringify({ secret: `${awsKey}.alice@acme.com` }),
        secrets: [awsKey, 'alice@acme.com'],
      },
    ];

    for (const tc of dotCases) {
      for (const mode of modes) {
        const res = scanAndRedact(tc.inp, { format: 'json', mode });
        for (const s of tc.secrets) {
          expect(res.sanitized, `L5 ${tc.label} ${mode} leaked ${s}`).not.toContain(s);
        }
        expect(res.residualRisk.passed, `L5 ${tc.label} residual ${mode}`).toBe(true);
        const res2 = scanAndRedact(res.sanitized, { format: 'json', mode });
        expect(res2.findings.length, `L5 ${tc.label} 2nd scan ${mode}`).toBe(0);
        expect(res2.sanitized).toBe(res.sanitized);
      }
    }

    // Per-finding toggle on <JWT>.alice@acme.com in partial mode
    const baseJwtEmail = scanAndRedact(`${jwt24}.alice@acme.com`, {
      format: 'text',
      mode: 'partial',
    });
    const emailF = baseJwtEmail.findings.find((f) => f.type === 'EMAIL');
    const jwtF = baseJwtEmail.findings.find((f) => f.type === 'JWT');
    expect(emailF).toBeDefined();
    expect(jwtF).toBeDefined();
    const disableEmail = scanAndRedact(`${jwt24}.alice@acme.com`, {
      format: 'text',
      mode: 'partial',
      disabledFindingIds: [emailF!.findingId],
    });
    expect(disableEmail.sanitized).toBe('eyJ****.****.****.alice@acme.com');
    expect(disableEmail.residualRisk.passed).toBe(true);
    const disableJwt = scanAndRedact(`${jwt24}.alice@acme.com`, {
      format: 'text',
      mode: 'partial',
      disabledFindingIds: [jwtF!.findingId],
    });
    expect(disableJwt.sanitized).toBe(`${jwt24}.a****@****.com`);
    expect(disableJwt.residualRisk.passed).toBe(true);

    // Negative controls: 0 FP on 5-part dotted numbers, IPv4 hostnames, and 5-part JWEs
    expect(
      scanAndRedact('1.2.3.4.5 and 10.20.30.40.example.com', { format: 'text', mode: 'mask' })
        .findings.length,
    ).toBe(0);
    expect(
      scanAndRedact(
        ['eyJhbGciOiJSU0EtT0FFUCJ9', 'eyJlbmMiOiJBMjU2R0NNIn0', 'iv1234567890', 'ciphertext12345', 'tag12345'].join('.'),
        { format: 'text', mode: 'mask', entropyEnabled: false },
      ).findings.length,
    ).toBe(0);
  });
});


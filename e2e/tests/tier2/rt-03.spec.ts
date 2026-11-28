import {
  TEST_IDS,
  expect,
  gotoRoute,
  readFieldText,
  test,
} from '../../helpers/zero-egress';
import {
  parseCliFindingsJson,
  runRedactrail,
  withTempDir,
} from '../../helpers/cli';
import {
  PII_FIXTURES,
  ibanMod97IsValid,
  luhnIsValid,
  ssnIsValid,
} from '../../helpers/data-fixtures';

test.describe('RT-03 Tier 2 — PII Checksum False-Positive Guards & Span Integrity', () => {
  test('[RT-03] T2-1 Suppresses Luhn-invalid 16-digit card numbers (false-positive guard)', async ({
    page,
  }) => {
    const invalidCards = Object.values(PII_FIXTURES.creditCards.invalid);
    for (const cc of invalidCards) {
      expect(luhnIsValid(cc)).toBe(false);
    }

    const doc = [
      ...invalidCards.map((cc, idx) => `order_ref_${idx}=${cc}`),
      'MARKER_LUHN_INVALID_DONE',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(doc);
    await expect
      .poll(async () => await readFieldText(rtOutput))
      .toContain('MARKER_LUHN_INVALID_DONE');

    const webOut = await readFieldText(rtOutput);
    for (const cc of invalidCards) {
      expect(webOut).toContain(cc);
    }

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('invalid-cards.txt', doc);
      const res = await runRedactrail([
        'scan',
        inPath,
        '--format',
        'json',
        '--fail-on',
        'low',
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(0);
      expect(parseCliFindingsJson(res.stdout)).toHaveLength(0);
    }, 'rt03-t2-1-');
  });

  test('[RT-03] T2-2 Suppresses ISO 7064 Mod-97 invalid IBANs (false-positive guard)', async ({
    page,
  }) => {
    const invalidIbans = Object.values(PII_FIXTURES.ibans.invalid);
    for (const iban of invalidIbans) {
      expect(ibanMod97IsValid(iban)).toBe(false);
    }

    const doc = [
      ...invalidIbans.map((iban, idx) => `ref_iban_${idx}=${iban}`),
      'MARKER_IBAN_INVALID_DONE',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(doc);
    await expect
      .poll(async () => await readFieldText(rtOutput))
      .toContain('MARKER_IBAN_INVALID_DONE');

    const webOut = await readFieldText(rtOutput);
    for (const iban of invalidIbans) {
      expect(webOut).toContain(iban);
    }

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('invalid-ibans.txt', doc);
      const res = await runRedactrail([
        'scan',
        inPath,
        '--format',
        'json',
        '--fail-on',
        'low',
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(0);
      expect(parseCliFindingsJson(res.stdout)).toHaveLength(0);
    }, 'rt03-t2-2-');
  });

  test('[RT-03] T2-3 Suppresses SSA-invalid US SSNs (000-xx-xxxx, 666-xx-xxxx, 9xx-xx-xxxx, xxx-00-xxxx, xxx-xx-0000)', async ({
    page,
  }) => {
    const invalidSsns = Object.values(PII_FIXTURES.ssns.invalid);
    for (const ssn of invalidSsns) {
      expect(ssnIsValid(ssn)).toBe(false);
    }

    const doc = [
      ...invalidSsns.map((ssn, idx) => `code_ref_${idx}=${ssn}`),
      'MARKER_SSN_INVALID_DONE',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(doc);
    await expect
      .poll(async () => await readFieldText(rtOutput))
      .toContain('MARKER_SSN_INVALID_DONE');

    const webOut = await readFieldText(rtOutput);
    for (const ssn of invalidSsns) {
      expect(webOut).toContain(ssn);
    }

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('invalid-ssns.txt', doc);
      const res = await runRedactrail([
        'scan',
        inPath,
        '--format',
        'json',
        '--fail-on',
        'low',
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(0);
      expect(parseCliFindingsJson(res.stdout)).toHaveLength(0);
    }, 'rt03-t2-3-');
  });

  test('[RT-03] T2-4 Suppresses out-of-range IPv4 octets (256.1.1.1, 999.999.999.999)', async ({
    page,
  }) => {
    const invalidIps = [
      ...PII_FIXTURES.network.ipv4Invalid,
      '256.1.1.1',
      '999.999.999.999',
    ];
    const doc = [
      ...invalidIps.map((val, idx) => `version_or_bad_ip_${idx}=${val}`),
      'MARKER_IPV4_INVALID_DONE',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(doc);
    await expect
      .poll(async () => await readFieldText(rtOutput))
      .toContain('MARKER_IPV4_INVALID_DONE');

    const webOut = await readFieldText(rtOutput);
    for (const val of invalidIps) {
      expect(webOut).toContain(val);
    }

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('invalid-ips.txt', doc);
      const res = await runRedactrail([
        'scan',
        inPath,
        '--format',
        'json',
        '--fail-on',
        'low',
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(0);
      expect(parseCliFindingsJson(res.stdout)).toHaveLength(0);
    }, 'rt03-t2-4-');
  });

  test('[RT-03] T2-5 Redacts multiple adjacent PII entities on one line without span-offset corruption', async ({
    page,
  }) => {
    const rawItems = [
      PII_FIXTURES.emails.valid.primary,
      PII_FIXTURES.network.ipv4Valid[0],
      PII_FIXTURES.creditCards.valid.visa16,
      PII_FIXTURES.ssns.valid[0],
    ];
    const singleLine = `START ${rawItems[0]} ${rawItems[1]} ${rawItems[2]} ${rawItems[3]} END`;

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(singleLine);
    await expect
      .poll(async () => {
        const text = (await readFieldText(rtOutput)).trim();
        return (
          text.startsWith('START ') &&
          text.endsWith(' END') &&
          rawItems.every((item) => !text.includes(item))
        );
      })
      .toBe(true);

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('adjacent.txt', singleLine);
      const outPath = ws.resolve('clean.txt');

      const res = await runRedactrail([
        'scan',
        inPath,
        '--format',
        'json',
        '--out',
        outPath,
        '--fail-on',
        'none',
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      expect(findings.length).toBeGreaterThanOrEqual(4);
      for (const f of findings) {
        expect(f.line).toBe(1);
      }

      const sortedCols = findings
        .map((f) => f.column)
        .sort((a, b) => a - b);
      for (let i = 0; i + 1 < sortedCols.length; i += 1) {
        const curr = sortedCols[i] ?? 0;
        const next = sortedCols[i + 1] ?? 0;
        expect(curr).toBeLessThan(next);
      }

      const cleanText = (await ws.readFile('clean.txt')).trim();
      expect(cleanText.startsWith('START ')).toBe(true);
      expect(cleanText.endsWith(' END')).toBe(true);
      for (const item of rawItems) {
        expect(cleanText).not.toContain(item);
      }
    }, 'rt03-t2-5-');
  });
});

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

test.describe('RT-03 Tier 1 — Checksum-Validated PII Detector Engine', () => {
  test('[RT-03] T1-1 Detects and redacts Email, E.164/US Phone, IPv4, IPv6, and MAC addresses', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/');

    const doc = [
      `email=${PII_FIXTURES.emails.valid.primary}`,
      `phone_e164=${PII_FIXTURES.phones.valid.usE164Dashed}`,
      `phone_us=${PII_FIXTURES.phones.valid.usParen}`,
      `ipv4=${PII_FIXTURES.network.ipv4Valid[0]}`,
      `ipv6=${PII_FIXTURES.network.ipv6Valid[0]}`,
      `mac=${PII_FIXTURES.network.macValid[0]}`,
      'END_SENTINEL_RT03_T1_1',
    ].join('\n');

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    await rtInput.fill(doc);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('END_SENTINEL_RT03_T1_1') &&
          !text.includes(PII_FIXTURES.emails.valid.primary) &&
          !text.includes(PII_FIXTURES.network.macValid[0])
        );
      })
      .toBe(true);

    const out = await readFieldText(rtOutput);
    for (const token of [
      PII_FIXTURES.emails.valid.primary,
      PII_FIXTURES.phones.valid.usE164Dashed,
      PII_FIXTURES.phones.valid.usParen,
      PII_FIXTURES.network.ipv4Valid[0],
      PII_FIXTURES.network.ipv6Valid[0],
      PII_FIXTURES.network.macValid[0],
    ]) {
      expect(out).not.toContain(token);
    }

    await expect
      .poll(async () => (await findingsList.innerText()).trim().length)
      .toBeGreaterThan(0);
  });

  test('[RT-03] T1-2 Detects Luhn-valid Credit Card numbers across space/hyphen/plain formatting', async ({
    page,
  }) => {
    const cards = [
      PII_FIXTURES.creditCards.valid.visaDashed,
      PII_FIXTURES.creditCards.valid.mastercard5Spaced,
      PII_FIXTURES.creditCards.valid.visa16,
      PII_FIXTURES.creditCards.valid.amex15,
    ];
    for (const card of cards) {
      expect(luhnIsValid(card)).toBe(true);
    }

    await gotoRoute(page, '/redactrail/');
    const doc = [
      `card_dashed=${cards[0]}`,
      `card_spaced=${cards[1]}`,
      `card_plain=${cards[2]}`,
      `card_amex=${cards[3]}`,
      'END_SENTINEL_RT03_T1_2',
    ].join('\n');

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    await rtInput.fill(doc);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('END_SENTINEL_RT03_T1_2') &&
          !text.includes(PII_FIXTURES.creditCards.valid.visaDashed) &&
          !text.includes(PII_FIXTURES.creditCards.valid.amex15)
        );
      })
      .toBe(true);

    const out = await readFieldText(rtOutput);
    for (const card of cards) {
      expect(out).not.toContain(card);
      expect(out).not.toContain(card.replace(/[\s-]/g, ''));
    }

    await expect
      .poll(async () => (await findingsList.innerText()).trim().length)
      .toBeGreaterThan(0);
  });

  test('[RT-03] T1-3 Detects ISO 7064 Mod-97 valid IBANs (DE, GB formatted & compact)', async ({
    page,
  }) => {
    const ibans = [
      PII_FIXTURES.ibans.valid.de,
      PII_FIXTURES.ibans.valid.gb,
      PII_FIXTURES.ibans.valid.gbSpaced,
      PII_FIXTURES.ibans.valid.nl,
    ];
    for (const iban of ibans) {
      expect(ibanMod97IsValid(iban)).toBe(true);
    }

    await gotoRoute(page, '/redactrail/');
    const doc = [
      `iban_de=${ibans[0]}`,
      `iban_gb=${ibans[1]}`,
      `iban_gb_spaced=${ibans[2]}`,
      `iban_nl=${ibans[3]}`,
      'END_SENTINEL_RT03_T1_3',
    ].join('\n');

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    await rtInput.fill(doc);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('END_SENTINEL_RT03_T1_3') &&
          !text.includes(PII_FIXTURES.ibans.valid.de) &&
          !text.includes(PII_FIXTURES.ibans.valid.nl)
        );
      })
      .toBe(true);

    const out = await readFieldText(rtOutput);
    for (const iban of ibans) {
      expect(out).not.toContain(iban);
    }

    await expect
      .poll(async () => (await findingsList.innerText()).trim().length)
      .toBeGreaterThan(0);
  });

  test('[RT-03] T1-4 Detects valid US SSNs and reports exact 1-indexed line & column offsets in CLI JSON', async ({
    page,
  }) => {
    const ssn1 = PII_FIXTURES.ssns.valid[0];
    const ssn2 = PII_FIXTURES.ssns.valid[1];
    expect(ssnIsValid(ssn1)).toBe(true);
    expect(ssnIsValid(ssn2)).toBe(true);

    const doc = [
      'audit_header=ok',
      `ssn_val=${ssn1}`,
      `backup=${ssn2}`,
    ].join('\n');

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('ssns.env', doc);
      const outPath = ws.resolve('clean.env');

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
      const line2Hit = findings.find((f) => f.line === 2);
      const line3Hit = findings.find((f) => f.line === 3);
      expect(line2Hit).toBeDefined();
      expect(line2Hit?.column).toBe(9);
      expect(line3Hit).toBeDefined();
      expect(line3Hit?.column).toBe(8);

      const cleanText = await ws.readFile('clean.env');
      expect(res.stdout).not.toContain(ssn1);
      expect(res.stdout).not.toContain(ssn2);
      expect(cleanText).not.toContain(ssn1);
      expect(cleanText).not.toContain(ssn2);
      expect(cleanText).toContain('audit_header=ok');
    }, 'rt03-t1-4-');

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(doc);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('audit_header=ok') &&
          !text.includes(ssn1) &&
          !text.includes(ssn2)
        );
      })
      .toBe(true);
  });

  test('[RT-03] T1-5 CLI scan on mixed PII file fails CI gate (exit 1) above --fail-on threshold and writes clean --out', async () => {
    const rawItems = [
      PII_FIXTURES.emails.valid.primary,
      PII_FIXTURES.creditCards.valid.visa16,
      PII_FIXTURES.ibans.valid.de,
      PII_FIXTURES.ssns.valid[0],
      PII_FIXTURES.network.ipv4Valid[0],
    ];
    const doc = [
      `email=${rawItems[0]}`,
      `card=${rawItems[1]}`,
      `iban=${rawItems[2]}`,
      `ssn=${rawItems[3]}`,
      `ipv4=${rawItems[4]}`,
    ].join('\n');

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('mixed-pii.txt', doc);
      const outPath = ws.resolve('clean-pii.txt');

      const pass1 = await runRedactrail([
        'scan',
        inPath,
        '--format',
        'json',
        '--out',
        outPath,
        '--fail-on',
        'low',
      ]);
      expect(pass1.timedOut).toBe(false);
      expect(pass1.exitCode).toBe(1);

      const findings1 = parseCliFindingsJson(pass1.stdout);
      expect(findings1.length).toBeGreaterThanOrEqual(5);

      const cleanText = await ws.readFile('clean-pii.txt');
      for (const raw of rawItems) {
        expect(pass1.stdout).not.toContain(raw);
        expect(cleanText).not.toContain(raw);
      }

      // Residual verification pass on sanitized output
      const pass2 = await runRedactrail([
        'scan',
        outPath,
        '--format',
        'json',
        '--fail-on',
        'low',
      ]);
      expect(pass2.timedOut).toBe(false);
      expect(pass2.exitCode).toBe(0);
      expect(parseCliFindingsJson(pass2.stdout)).toHaveLength(0);
    }, 'rt03-t1-5-');
  });
});

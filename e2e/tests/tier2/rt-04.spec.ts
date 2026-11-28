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
  XSS_PAYLOADS,
  buildSyntheticJwt,
  shannonEntropy,
} from '../../helpers/data-fixtures';

test.describe('RT-04 Tier 2 — Secret Fingerprinter & JWT Negative/Security Cases', () => {
  test('[RT-04] T2-1 Handles malformed 2-part or invalid-base64 pseudo-JWTs without crashing decoder', async ({
    page,
    pageErrors,
  }) => {
    const pseudoJwts = [
      'eyJbroken.onlytwo',
      'x.y.z',
      'eyJaaaaa.!!!not_b64!!!.aaa',
    ] as const;
    for (const val of pseudoJwts) {
      expect(shannonEntropy(val)).toBeLessThan(4.0);
    }
    const doc = [
      `field1=${pseudoJwts[0]}`,
      `field2=${pseudoJwts[1]}`,
      `field3=${pseudoJwts[2]}`,
      'MARKER_BAD_JWT_DONE',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(doc);
    await expect
      .poll(async () => await readFieldText(rtOutput))
      .toContain('MARKER_BAD_JWT_DONE');

    const webOut = await readFieldText(rtOutput);
    for (const val of pseudoJwts) {
      expect(webOut).toContain(val);
    }
    expect(pageErrors).toHaveLength(0);

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('bad-jwt.txt', doc);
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
      const findings = parseCliFindingsJson(res.stdout);
      expect(
        findings.filter((f) => /jwt/i.test(`${f.id} ${f.title}`)),
      ).toHaveLength(0);
    }, 'rt04-t2-1-');
  });

  test('[RT-04] T2-2 Rejects truncated/under-length provider prefixes (AKIA123, ghp_short, sk_live_12)', async ({
    page,
  }) => {
    const shortTokens = [
      'AKIA123',
      'ghp_short',
      'sk_live_12',
      'AIzaShort',
      'xoxb-123',
      'npm_abc',
    ];
    const doc = [
      `a=${shortTokens[0]}`,
      `b=${shortTokens[1]}`,
      `c=${shortTokens[2]}`,
      `d=${shortTokens[3]}`,
      `e=${shortTokens[4]}`,
      `f=${shortTokens[5]}`,
      'MARKER_SHORT_PREFIX_DONE',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(doc);
    await expect
      .poll(async () => await readFieldText(rtOutput))
      .toContain('MARKER_SHORT_PREFIX_DONE');

    const webOut = await readFieldText(rtOutput);
    for (const tok of shortTokens) {
      expect(webOut).toContain(tok);
    }

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('short-prefixes.txt', doc);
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
    }, 'rt04-t2-2-');
  });

  test('[RT-04] T2-3 Does NOT misclassify public PEM certificates (BEGIN CERTIFICATE) or ssh-rsa public keys as private keys', async ({
    page,
  }) => {
    const publicCertAndKey = [
      '-----BEGIN CERTIFICATE-----',
      'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA00000000000000000000',
      '0000000000000000000000000000000000000000000000000000000000000000',
      '-----END CERTIFICATE-----',
      'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDN000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000== deploy-host',
      'MARKER_PUBKEY_DONE',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(publicCertAndKey);
    await expect
      .poll(async () => await readFieldText(rtOutput))
      .toContain('MARKER_PUBKEY_DONE');

    const webOut = await readFieldText(rtOutput);
    expect(webOut).toContain('-----BEGIN CERTIFICATE-----');
    expect(webOut).toContain('-----END CERTIFICATE-----');
    expect(webOut).toContain('ssh-rsa AAAAB3NzaC1yc2E');

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('public-keys.pem', publicCertAndKey);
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
    }, 'rt04-t2-3-');
  });

  test('[RT-04] T2-4 Does NOT flag credential-less DB URIs (postgres://localhost:5432/appdb) as leaked credentials', async ({
    page,
  }) => {
    const cleanUris = [
      'postgres://localhost:5432/appdb',
      'postgresql://db.internal:5432/ledger',
      'mongodb+srv://cluster0.internal/orders',
      'redis://cache.internal:6379/0',
      'mysql://mysql.internal:3306/core',
    ];
    const doc = [
      ...cleanUris.map((u, idx) => `DB_${idx}=${u}`),
      'MARKER_DBURI_CLEAN',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(doc);
    await expect
      .poll(async () => await readFieldText(rtOutput))
      .toContain('MARKER_DBURI_CLEAN');

    const webOut = await readFieldText(rtOutput);
    for (const uri of cleanUris) {
      expect(webOut).toContain(uri);
    }

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('clean-uris.env', doc);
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
    }, 'rt04-t2-4-');
  });

  test('[RT-04] T2-5 Escapes XSS payloads inside decoded JWT claims safely in UI findings list', async ({
    page,
    pageErrors,
  }) => {
    const xssJwt = buildSyntheticJwt({
      sub: XSS_PAYLOADS.imgOnerror,
      role: XSS_PAYLOADS.scriptTag,
      exp: 1893456000,
    });
    const xssSig = xssJwt.split('.')[2] ?? '';
    expect(xssSig.length).toBeGreaterThan(10);

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    await rtInput.fill(`Authorization: Bearer ${xssJwt}\nMARKER_JWT_XSS_DONE`);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return text.includes('MARKER_JWT_XSS_DONE') && !text.includes(xssSig);
      })
      .toBe(true);

    await expect
      .poll(async () => (await findingsList.innerText()).trim().length)
      .toBeGreaterThan(0);

    const xssValue = await page.evaluate(
      () => (window as unknown as { __xss?: unknown }).__xss,
    );
    expect(xssValue).toBeUndefined();
    expect(
      await findingsList.locator('script, img[onerror], svg[onload]').count(),
    ).toBe(0);
    expect(
      await rtOutput.locator('script, img[onerror], svg[onload]').count(),
    ).toBe(0);
    expect(pageErrors).toHaveLength(0);
  });
});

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
  ENTROPY_FIXTURES,
  shannonEntropy,
  syn,
} from '../../helpers/data-fixtures';

test.describe('RT-05 Tier 2 — Shannon Entropy Boundaries & Heuristic Edge Cases', () => {
  test('[RT-05] T2-1 Length threshold boundary: short standalone string (< 20 chars) vs >= 20-char high-entropy secret', async ({
    page,
  }) => {
    const shortLen19 = syn('aK9mQ2pL7v', 'R4nW8zT1b');
    const secretLen20 = syn('xK9mQ2pL7v', 'R4nW8zT1bF');

    expect(shortLen19).toHaveLength(19);
    expect(shannonEntropy(shortLen19)).toBeGreaterThanOrEqual(4.2);
    expect(secretLen20).toHaveLength(20);
    expect(shannonEntropy(secretLen20)).toBeGreaterThanOrEqual(4.2);

    const doc = [
      `build_ref=${shortLen19}`,
      `api_token=${secretLen20}`,
      'MARKER_LEN_BOUNDARY_DONE',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(doc);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('MARKER_LEN_BOUNDARY_DONE') &&
          !text.includes(secretLen20)
        );
      })
      .toBe(true);

    const webOut = await readFieldText(rtOutput);
    expect(webOut).toContain(shortLen19);
    expect(webOut).not.toContain(secretLen20);

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('boundary.env', doc);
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
      expect(parseCliFindingsJson(res.stdout).length).toBeGreaterThanOrEqual(1);

      const cleanText = await ws.readFile('clean.env');
      expect(cleanText).toContain(shortLen19);
      expect(cleanText).not.toContain(secretLen20);
    }, 'rt05-t2-1-');
  });

  test('[RT-05] T2-2 Low-entropy 40-char repeated string (aaaa...aaaa, entropy 0.0) is NOT flagged by entropy detector', async ({
    page,
  }) => {
    const repeat40 = 'a'.repeat(40);
    expect(shannonEntropy(repeat40)).toBe(0);

    const repeat28 = ENTROPY_FIXTURES.benignPlaceholders.zeroEntropyRepeat;
    const doc = [
      `padding=${repeat40}`,
      `api_token=${repeat40}`,
      `repeat28=${repeat28}`,
      'MARKER_LOW_ENTROPY_DONE',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(doc);
    await expect
      .poll(async () => await readFieldText(rtOutput))
      .toContain('MARKER_LOW_ENTROPY_DONE');

    const webOut = await readFieldText(rtOutput);
    expect(webOut).toContain(repeat40);
    expect(webOut).toContain(repeat28);

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('low-entropy.env', doc);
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
    }, 'rt05-t2-2-');
  });

  test('[RT-05] T2-3 Long benign file paths and package identifiers do not trigger entropy false positives', async ({
    page,
  }) => {
    const benignPaths = [
      '/usr/local/lib/node_modules/zeroegress-devsec-suite/dist/workers/scanner.bundle.mjs',
      'pkg:npm/@scope/internal-format-parser@2.4.18-alpha.1',
      '/assets/chunk-vendor-navigation-layout-manifest.css',
    ];
    const doc = [
      `module_path=${benignPaths[0]}`,
      `package_ref=${benignPaths[1]}`,
      `asset_url=${benignPaths[2]}`,
      'MARKER_PATH_DONE',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(doc);
    await expect
      .poll(async () => await readFieldText(rtOutput))
      .toContain('MARKER_PATH_DONE');

    const webOut = await readFieldText(rtOutput);
    for (const val of benignPaths) {
      expect(webOut).toContain(val);
    }

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('paths.txt', doc);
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
    }, 'rt05-t2-3-');
  });

  test('[RT-05] T2-4 Empty secret key assignments (API_SECRET="", PASSWORD=) produce zero findings', async ({
    page,
  }) => {
    const doc = [
      'API_SECRET=""',
      'PASSWORD=',
      "AUTH_TOKEN=''",
      'DB_DSN=',
      'X-API-Key: ',
      'MARKER_EMPTY_ASSIGN_DONE',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(doc);
    await expect
      .poll(async () => await readFieldText(rtOutput))
      .toContain('MARKER_EMPTY_ASSIGN_DONE');

    const webOut = await readFieldText(rtOutput);
    expect(webOut).toContain('API_SECRET=""');
    expect(webOut).toContain('PASSWORD=');

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('empty-assign.env', doc);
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
    }, 'rt05-t2-4-');
  });

  test('[RT-05] T2-5 Case-insensitive key names (ApiKey, DB_PASSWORD, X-Auth-Token) boost high-entropy detection uniformly', async ({
    page,
  }) => {
    const dsnTok = syn('vW3nX7cF9jH2', 'yL6dG1sB8pW4', 'uE0zA5kM');
    const tokens = [
      ENTROPY_FIXTURES.highEntropySecrets.apiSecret,
      ENTROPY_FIXTURES.highEntropySecrets.dbPassword,
      ENTROPY_FIXTURES.highEntropySecrets.authToken,
      ENTROPY_FIXTURES.highEntropySecrets.webhookKey,
      dsnTok,
    ];
    for (const tok of tokens) {
      expect(tok.length).toBeGreaterThanOrEqual(20);
      expect(shannonEntropy(tok)).toBeGreaterThanOrEqual(4.2);
    }

    const doc = [
      `ApiKey=${tokens[0]}`,
      `DB_PASSWORD="${tokens[1]}"`,
      `X-Auth-Token: ${tokens[2]}`,
      `Service_Secret=${tokens[3]}`,
      `Primary_Dsn=${tokens[4]}`,
      'MARKER_MIXED_CASE_DONE',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    const formatSelect = page.getByTestId(TEST_IDS.rtFormatSelect);
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await formatSelect.selectOption('text');
    await rtInput.fill(doc);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('MARKER_MIXED_CASE_DONE') &&
          tokens.every((t) => !text.includes(t))
        );
      })
      .toBe(true);

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('mixed-case.txt', doc);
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
      expect(parseCliFindingsJson(res.stdout).length).toBeGreaterThanOrEqual(5);

      const cleanText = await ws.readFile('clean.txt');
      for (const tok of tokens) {
        expect(res.stdout).not.toContain(tok);
        expect(cleanText).not.toContain(tok);
      }
    }, 'rt05-t2-5-');
  });
});

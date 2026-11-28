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

test.describe('RT-05 Tier 1 — Shannon Entropy + Contextual Key-Name Heuristic Engine', () => {
  test('[RT-05] T1-1 Detects high-entropy string (>= 4.2 bits/char, len >= 20) adjacent to secret key names (secret/token/password/apikey/dsn/auth)', async ({
    page,
  }) => {
    const tokens = [
      ENTROPY_FIXTURES.highEntropySecrets.apiSecret,
      ENTROPY_FIXTURES.highEntropySecrets.authToken,
      ENTROPY_FIXTURES.highEntropySecrets.webhookKey,
      syn('xK9mQ2pL7vR4', 'nW8zT1bF6cH3', 'jY5dG0sA'),
      syn('mP4vQ8rT2wZ6', 'nB9cF1jH5yL3', 'dG7sA0uE'),
      syn('qR7tY3uI9oP1', 'aS5dF8gH2jK6', 'lZ4xC0vB'),
    ];
    for (const tok of tokens) {
      expect(tok.length).toBeGreaterThanOrEqual(20);
      expect(shannonEntropy(tok)).toBeGreaterThanOrEqual(4.2);
    }

    const doc = [
      `secret=${tokens[0]}`,
      `token=${tokens[1]}`,
      `password=${tokens[2]}`,
      `apikey=${tokens[3]}`,
      `dsn=${tokens[4]}`,
      `auth=${tokens[5]}`,
      'MARKER_RT05_T1_1',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    await rtInput.fill(doc);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('MARKER_RT05_T1_1') &&
          tokens.every((t) => !text.includes(t))
        );
      })
      .toBe(true);

    await expect
      .poll(async () => (await findingsList.innerText()).trim().length)
      .toBeGreaterThan(0);
  });

  test('[RT-05] T1-2 Detects contextual high-entropy secrets across JSON, YAML, .env (=), HTTP headers (:), and query params', async ({
    page,
  }) => {
    const headerTok = syn('bF3cH8jY2dG6', 'sA9uE4xR7kM1', 'vQ5pW0nC');
    const queryTok = syn('pW4nZ8cF1xJ6', 'kM9vQ2rT7wB3', 'hL5yD0gS');
    expect(shannonEntropy(headerTok)).toBeGreaterThanOrEqual(4.2);
    expect(shannonEntropy(queryTok)).toBeGreaterThanOrEqual(4.2);

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    // 1. JSON
    const jsonDoc = JSON.stringify({
      service: 'web',
      api_secret: ENTROPY_FIXTURES.highEntropySecrets.apiSecret,
    });
    await rtInput.fill(jsonDoc);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('"web"') &&
          !text.includes(ENTROPY_FIXTURES.highEntropySecrets.apiSecret)
        );
      })
      .toBe(true);
    const parsedJson = JSON.parse(await readFieldText(rtOutput)) as {
      service?: unknown;
      api_secret?: unknown;
    };
    expect(parsedJson.service).toBe('web');
    expect(parsedJson.api_secret).not.toBe(
      ENTROPY_FIXTURES.highEntropySecrets.apiSecret,
    );

    // 2. YAML
    const yamlDoc = `app: billing\nauth_token: ${ENTROPY_FIXTURES.highEntropySecrets.authToken}\n`;
    await rtInput.fill(yamlDoc);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('app: billing') &&
          !text.includes(ENTROPY_FIXTURES.highEntropySecrets.authToken)
        );
      })
      .toBe(true);

    // 3. .env (=)
    const envDoc = `APP_ENV=prod\nAPIKEY=${ENTROPY_FIXTURES.highEntropySecrets.webhookKey}\n`;
    await rtInput.fill(envDoc);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('APP_ENV=prod') &&
          text.includes('APIKEY=') &&
          !text.includes(ENTROPY_FIXTURES.highEntropySecrets.webhookKey)
        );
      })
      .toBe(true);

    // 4. HTTP header (:)
    const httpDoc = `GET /v1/health HTTP/1.1\nX-Auth-Token: ${headerTok}\n`;
    await rtInput.fill(httpDoc);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('GET /v1/health') && !text.includes(headerTok)
        );
      })
      .toBe(true);

    // 5. Query param
    const queryDoc = `https://api.acmecorp.invalid/v1/jobs?api_token=${queryTok}&page=2`;
    await rtInput.fill(queryDoc);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('/v1/jobs') &&
          text.includes('page=2') &&
          !text.includes(queryTok)
        );
      })
      .toBe(true);
  });

  test('[RT-05] T1-3 Suppresses benign placeholder tokens (EXAMPLE, YOUR_KEY_HERE, CHANGEME) even beside secret key names', async ({
    page,
  }) => {
    const highEntropyExample =
      ENTROPY_FIXTURES.benignPlaceholders.highEntropyExample;
    expect(highEntropyExample.length).toBeGreaterThanOrEqual(20);
    expect(shannonEntropy(highEntropyExample)).toBeGreaterThanOrEqual(4.2);

    const placeholders = [
      ENTROPY_FIXTURES.benignPlaceholders.yourApiKey,
      highEntropyExample,
      ENTROPY_FIXTURES.benignPlaceholders.replaceToken,
      'CHANGEME_PASSWORD_123456',
    ];
    const doc = [
      `API_KEY=${placeholders[0]}`,
      `API_SECRET=${placeholders[1]}`,
      `AUTH_TOKEN=${placeholders[2]}`,
      `DB_PASSWORD=${placeholders[3]}`,
      'MARKER_PLACEHOLDER_DONE',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(doc);
    await expect
      .poll(async () => await readFieldText(rtOutput))
      .toContain('MARKER_PLACEHOLDER_DONE');

    const webOut = await readFieldText(rtOutput);
    for (const placeholder of placeholders) {
      expect(webOut).toContain(placeholder);
    }

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('placeholders.env', doc);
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
    }, 'rt05-t1-3-');
  });

  test('[RT-05] T1-4 Suppresses benign non-secret hashes/git SHAs/UUIDs lacking secret key context', async ({
    page,
  }) => {
    const benignHashes = [
      ENTROPY_FIXTURES.benignPlaceholders.gitCommitSha,
      ENTROPY_FIXTURES.benignPlaceholders.uuidV4,
      '4f8a9c1e2b3d4a5f6e7d8c9b0a1f2e3d4c5b6a7d8e9f0a1b2c3d4e5f6a7b8c9d',
    ];
    const doc = [
      `git_commit: ${benignHashes[0]}`,
      `request_id: ${benignHashes[1]}`,
      `sha256_digest: ${benignHashes[2]}`,
      'MARKER_HASH_DONE',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(doc);
    await expect
      .poll(async () => await readFieldText(rtOutput))
      .toContain('MARKER_HASH_DONE');

    const webOut = await readFieldText(rtOutput);
    for (const val of benignHashes) {
      expect(webOut).toContain(val);
    }

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('hashes.yml', doc);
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
    }, 'rt05-t1-4-');
  });

  test('[RT-05] T1-5 CLI fails gate (exit 1) on contextual high-entropy secret and writes clean sanitized --out', async () => {
    const apiSecret = ENTROPY_FIXTURES.highEntropySecrets.apiSecret;
    const doc = `APP_ENV=staging\nSERVICE_API_SECRET=${apiSecret}\n`;

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('staging.env', doc);
      const outPath = ws.resolve('clean.env');

      const pass1 = await runRedactrail([
        'scan',
        inPath,
        '--format',
        'json',
        '--out',
        outPath,
        '--fail-on',
        'medium',
      ]);
      expect(pass1.timedOut).toBe(false);
      expect(pass1.exitCode).toBe(1);

      const findings1 = parseCliFindingsJson(pass1.stdout);
      expect(findings1.length).toBeGreaterThanOrEqual(1);
      expect(pass1.stdout).not.toContain(apiSecret);

      const cleanText = await ws.readFile('clean.env');
      expect(cleanText).not.toContain(apiSecret);
      expect(cleanText).toContain('APP_ENV=staging');
      expect(cleanText).toContain('SERVICE_API_SECRET=');

      const pass2 = await runRedactrail([
        'scan',
        outPath,
        '--format',
        'json',
        '--fail-on',
        'medium',
      ]);
      expect(pass2.timedOut).toBe(false);
      expect(pass2.exitCode).toBe(0);
      expect(parseCliFindingsJson(pass2.stdout)).toHaveLength(0);
    }, 'rt05-t1-5-');
  });
});

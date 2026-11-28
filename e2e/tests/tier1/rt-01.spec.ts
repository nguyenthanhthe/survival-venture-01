import {
  TEST_IDS,
  expect,
  gotoRoute,
  readFieldText,
  test,
} from '../../helpers/zero-egress';
import {
  parseCliFindingsJson,
  runCli,
  runRedactrail,
  withTempDir,
} from '../../helpers/cli';
import {
  PII_FIXTURES,
  RT_MULTI_FORMAT,
  SYNTHETIC_JWT,
  SYNTHETIC_SECRETS,
  parseRfc4180Csv,
} from '../../helpers/data-fixtures';

test.describe('RT-01 Tier 1 — Multi-Format Auto-Detection & Format-Preserving Parser', () => {
  test('[RT-01] T1-1 Auto-detects JSON & JSONL and preserves valid JSON/JSONL parseability post-redaction', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/');

    const formatSelect = page.getByTestId(TEST_IDS.rtFormatSelect);
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    await formatSelect.selectOption('auto');

    // Part A: Structured JSON document
    await rtInput.fill(RT_MULTI_FORMAT.json);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('checkout-api') &&
          !text.includes(SYNTHETIC_SECRETS.awsAccessKeyId) &&
          !text.includes(PII_FIXTURES.emails.valid.primary)
        );
      })
      .toBe(true);

    const jsonOut = await readFieldText(rtOutput);
    const parsedJson = JSON.parse(jsonOut) as {
      service?: unknown;
      region?: unknown;
      owner?: unknown;
      credentials?: { awsAccessKeyId?: unknown; stripeKey?: unknown };
      billing?: { card?: unknown; iban?: unknown };
    };

    expect(parsedJson.service).toBe('checkout-api');
    expect(parsedJson.region).toBe('us-west-2');
    expect(typeof parsedJson.owner).toBe('string');
    expect(typeof parsedJson.credentials?.awsAccessKeyId).toBe('string');
    expect(typeof parsedJson.credentials?.stripeKey).toBe('string');
    expect(typeof parsedJson.billing?.card).toBe('string');
    expect(typeof parsedJson.billing?.iban).toBe('string');

    for (const raw of [
      PII_FIXTURES.emails.valid.primary,
      SYNTHETIC_SECRETS.awsAccessKeyId,
      SYNTHETIC_SECRETS.stripeLive,
      PII_FIXTURES.creditCards.valid.visa16,
      PII_FIXTURES.ibans.valid.de,
    ]) {
      expect(jsonOut).not.toContain(raw);
    }

    await expect
      .poll(async () => (await findingsList.innerText()).trim().length)
      .toBeGreaterThan(0);

    // Part B: JSONL (NDJSON) stream
    await rtInput.fill(RT_MULTI_FORMAT.jsonl);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('healthcheck ok') &&
          !text.includes(SYNTHETIC_SECRETS.githubPat) &&
          !text.includes(SYNTHETIC_SECRETS.awsAccessKeyId)
        );
      })
      .toBe(true);

    const jsonlOut = await readFieldText(rtOutput);
    const jsonlLines = jsonlOut.trim().split(/\r?\n/);
    expect(jsonlLines).toHaveLength(4);

    const parsedLines = jsonlLines.map(
      (line) => JSON.parse(line) as Record<string, unknown>,
    );
    expect(parsedLines[1]?.status).toBe(401);
    expect(parsedLines[2]?.retries).toBe(3);
    expect(parsedLines[3]?.message).toBe('healthcheck ok');
    expect(parsedLines[3]?.latencyMs).toBe(12);

    for (const raw of [
      PII_FIXTURES.emails.valid.primary,
      PII_FIXTURES.network.ipv4Valid[0],
      SYNTHETIC_SECRETS.awsAccessKeyId,
      SYNTHETIC_SECRETS.githubPat,
    ]) {
      expect(jsonlOut).not.toContain(raw);
    }
  });

  test('[RT-01] T1-2 Auto-detects RFC-4180 CSV with quoted commas/newlines and preserves column count & quoting', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/');

    const csvWithMultilineRow = [
      RT_MULTI_FORMAT.csv,
      `104,"Lee, Sara","Line one\nLine two",${PII_FIXTURES.emails.valid.primary},${PII_FIXTURES.creditCards.valid.visa16},${PII_FIXTURES.ssns.valid[1]}`,
    ].join('\n');

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    await rtInput.fill(csvWithMultilineRow);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('Chen, Alice') &&
          text.includes('Line two') &&
          !text.includes(PII_FIXTURES.creditCards.valid.visa16) &&
          !text.includes(PII_FIXTURES.emails.valid.primary)
        );
      })
      .toBe(true);

    const out = await readFieldText(rtOutput);
    const rows = parseRfc4180Csv(out);
    expect(rows).toHaveLength(5);
    expect(rows.every((r) => r.length === 6)).toBe(true);
    expect(rows[0]).toEqual([
      'id',
      'full_name',
      'title',
      'email',
      'card_number',
      'iban_or_ssn',
    ]);
    expect(rows[1]?.[1]).toBe('Chen, Alice');
    expect(rows[1]?.[2]).toBe('VP "Payments" Ops');
    expect(rows[4]?.[2]).toBe('Line one\nLine two');

    for (const raw of [
      PII_FIXTURES.emails.valid.primary,
      PII_FIXTURES.emails.valid.ops,
      PII_FIXTURES.creditCards.valid.visa16,
      PII_FIXTURES.creditCards.valid.mastercard5,
      PII_FIXTURES.ibans.valid.de,
      PII_FIXTURES.ssns.valid[0],
      PII_FIXTURES.ssns.valid[1],
    ]) {
      expect(out).not.toContain(raw);
    }

    await expect
      .poll(async () => (await findingsList.innerText()).trim().length)
      .toBeGreaterThan(0);
  });

  test('[RT-01] T1-3 Auto-detects .env format preserving comments, blank lines, and variable key names', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/');

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    await rtInput.fill(RT_MULTI_FORMAT.env);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('LOG_LEVEL=info') &&
          !text.includes(SYNTHETIC_SECRETS.awsAccessKeyId) &&
          !text.includes(SYNTHETIC_SECRETS.stripeLive)
        );
      })
      .toBe(true);

    const webOut = await readFieldText(rtOutput);
    const rawSecrets = [
      SYNTHETIC_SECRETS.awsAccessKeyId,
      SYNTHETIC_SECRETS.awsSecretKey,
      SYNTHETIC_SECRETS.postgresUri,
      SYNTHETIC_SECRETS.stripeLive,
    ];
    const preservedSnippets = [
      '# Production billing service configuration',
      '# Cloud & database secrets',
      'APP_ENV=production',
      'PORT=8080',
      'LOG_LEVEL=info',
      'AWS_ACCESS_KEY_ID=',
      'AWS_SECRET_ACCESS_KEY=',
      'DATABASE_URL=',
      'STRIPE_SECRET_KEY=',
    ];

    for (const snippet of preservedSnippets) {
      expect(webOut).toContain(snippet);
    }
    expect(webOut).toMatch(/\r?\n\r?\n/);
    for (const secret of rawSecrets) {
      expect(webOut).not.toContain(secret);
    }
    await expect
      .poll(async () => (await findingsList.innerText()).trim().length)
      .toBeGreaterThan(0);

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('sample.env', RT_MULTI_FORMAT.env);
      const outPath = ws.resolve('clean.env');
      const res = await runRedactrail([
        'scan',
        inPath,
        '--out',
        outPath,
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      expect(findings.length).toBeGreaterThanOrEqual(4);

      const cliOut = await ws.readFile('clean.env');
      for (const snippet of preservedSnippets) {
        expect(cliOut).toContain(snippet);
      }
      expect(cliOut).toMatch(/\r?\n\r?\n/);
      for (const secret of rawSecrets) {
        expect(cliOut).not.toContain(secret);
        expect(res.stdout).not.toContain(secret);
      }
    }, 'rt01-t1-3-');
  });

  test('[RT-01] T1-4 Auto-detects SQL INSERT statements and server logs preserving non-sensitive SQL/log structure', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/');

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    // SQL INSERT statements
    await rtInput.fill(RT_MULTI_FORMAT.sql);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('INSERT INTO audit_events') &&
          !text.includes(SYNTHETIC_SECRETS.githubPat) &&
          !text.includes(PII_FIXTURES.emails.valid.primary)
        );
      })
      .toBe(true);

    const sqlOut = await readFieldText(rtOutput);
    expect(sqlOut).toContain('-- Customer migration snapshot');
    expect(sqlOut).toContain(
      'INSERT INTO customers (id, email, ssn, card_pan, api_token) VALUES',
    );
    expect(sqlOut).toContain('INSERT INTO audit_events');
    expect(sqlOut).toContain("'completed'");
    for (const raw of [
      PII_FIXTURES.emails.valid.primary,
      PII_FIXTURES.ssns.valid[0],
      PII_FIXTURES.creditCards.valid.visa16,
      SYNTHETIC_SECRETS.githubPat,
      PII_FIXTURES.network.ipv4Valid[0],
    ]) {
      expect(sqlOut).not.toContain(raw);
    }
    await expect
      .poll(async () => (await findingsList.innerText()).trim().length)
      .toBeGreaterThan(0);

    // Structured server logs
    const jwtParts = SYNTHETIC_JWT.split('.');
    expect(jwtParts).toHaveLength(3);
    const jwtSig = jwtParts[2] ?? '';
    expect(jwtSig.length).toBeGreaterThan(10);

    await rtInput.fill(RT_MULTI_FORMAT.log);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('health-probe status=200') &&
          !text.includes(SYNTHETIC_SECRETS.awsAccessKeyId) &&
          !text.includes(PII_FIXTURES.emails.valid.primary) &&
          !text.includes(jwtSig)
        );
      })
      .toBe(true);

    const logOut = await readFieldText(rtOutput);
    for (const kept of [
      '2026-11-27T11:01:02Z',
      'INFO',
      'WARN',
      'ERROR',
      'auth-gateway',
      'billing-worker',
      'status=200',
      'latency_ms=4',
    ]) {
      expect(logOut).toContain(kept);
    }
    for (const raw of [
      PII_FIXTURES.emails.valid.primary,
      PII_FIXTURES.network.ipv4Valid[0],
      PII_FIXTURES.network.macValid[0],
      PII_FIXTURES.network.ipv6Valid[0],
      SYNTHETIC_SECRETS.awsAccessKeyId,
      SYNTHETIC_JWT,
      jwtSig,
      'k9XmP2vQ7rT4wZ8',
    ]) {
      expect(logOut).not.toContain(raw);
    }
  });

  test('[RT-01] T1-5 Manual format override via rt-format-select and CLI --stdin plain text scan', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/');

    const formatSelect = page.getByTestId(TEST_IDS.rtFormatSelect);
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    const optionValues = await formatSelect
      .locator('option')
      .evaluateAll((els) =>
        els.map((el) => (el as HTMLOptionElement).value),
      );
    for (const requiredOpt of [
      'auto',
      'har',
      'json',
      'jsonl',
      'csv',
      'env',
      'sql',
      'log',
      'text',
    ]) {
      expect(optionValues).toContain(requiredOpt);
    }

    // Explicit CSV override
    await formatSelect.selectOption('csv');
    await rtInput.fill(RT_MULTI_FORMAT.csv);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('Chen, Alice') &&
          !text.includes(PII_FIXTURES.creditCards.valid.visa16)
        );
      })
      .toBe(true);
    const csvRows = parseRfc4180Csv(await readFieldText(rtOutput));
    expect(csvRows).toHaveLength(4);
    expect(csvRows.every((r) => r.length === 6)).toBe(true);

    // Explicit ENV override
    await formatSelect.selectOption('env');
    await rtInput.fill(RT_MULTI_FORMAT.env);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('# Production billing service configuration') &&
          !text.includes(SYNTHETIC_SECRETS.awsAccessKeyId)
        );
      })
      .toBe(true);
    const envOut = await readFieldText(rtOutput);
    expect(envOut).toContain('AWS_ACCESS_KEY_ID=');
    expect(envOut).not.toContain(SYNTHETIC_SECRETS.stripeLive);

    // Explicit plain text override + CLI --stdin scan
    const plainText = `Contact ${PII_FIXTURES.emails.valid.primary} with key ${SYNTHETIC_SECRETS.awsAccessKeyId} today.`;
    await formatSelect.selectOption('text');
    await rtInput.fill(plainText);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('Contact ') &&
          text.includes(' today.') &&
          !text.includes(PII_FIXTURES.emails.valid.primary) &&
          !text.includes(SYNTHETIC_SECRETS.awsAccessKeyId)
        );
      })
      .toBe(true);

    const cliRes = await runCli(
      ['redactrail', 'scan', '--stdin', '--format', 'json', '--fail-on', 'none'],
      { stdin: plainText },
    );
    expect(cliRes.timedOut).toBe(false);
    expect(cliRes.exitCode).toBe(0);

    const findings = parseCliFindingsJson(cliRes.stdout);
    expect(findings.length).toBeGreaterThanOrEqual(2);
    for (const f of findings) {
      expect(f.tool).toBe('redactrail');
      expect(f.line).toBeGreaterThanOrEqual(1);
      expect(f.column).toBeGreaterThanOrEqual(1);
    }
    expect(cliRes.stdout).not.toContain(PII_FIXTURES.emails.valid.primary);
    expect(cliRes.stdout).not.toContain(SYNTHETIC_SECRETS.awsAccessKeyId);
  });
});

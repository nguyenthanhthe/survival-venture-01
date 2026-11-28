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
  SYNTHETIC_SECRETS,
  buildDeepNestedJson,
  generateLargeLogInput,
  parseRfc4180Csv,
} from '../../helpers/data-fixtures';

test.describe('RT-01 Tier 2 — Multi-Format Parser Edge Cases & Robustness', () => {
  test('[RT-01] T2-1 Handles malformed/truncated JSON gracefully without unhandled browser errors', async ({
    page,
    pageErrors,
  }) => {
    await gotoRoute(page, '/redactrail/');

    const formatSelect = page.getByTestId(TEST_IDS.rtFormatSelect);
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    for (const mode of ['auto', 'json'] as const) {
      const brokenJson = `{"service":"broken-pay-${mode}","apiKey":"${SYNTHETIC_SECRETS.awsAccessKeyId}","email":"${PII_FIXTURES.emails.valid.primary}","broken": [`;
      await formatSelect.selectOption(mode);
      await rtInput.fill(brokenJson);

      await expect
        .poll(async () => {
          const text = await readFieldText(rtOutput);
          return (
            text.includes(`broken-pay-${mode}`) &&
            !text.includes(SYNTHETIC_SECRETS.awsAccessKeyId) &&
            !text.includes(PII_FIXTURES.emails.valid.primary)
          );
        })
        .toBe(true);

      await expect
        .poll(async () => (await findingsList.innerText()).trim().length)
        .toBeGreaterThan(0);
    }

    expect(pageErrors).toHaveLength(0);
  });

  test('[RT-01] T2-2 Handles empty input, whitespace-only input, and CLI empty vs missing files', async ({
    page,
    pageErrors,
  }) => {
    await gotoRoute(page, '/redactrail/');

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    // Seed with a secret first to ensure clearing truly resets output and findings
    await rtInput.fill(`AWS_ACCESS_KEY_ID=${SYNTHETIC_SECRETS.awsAccessKeyId}`);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('AWS_ACCESS_KEY_ID=') &&
          !text.includes(SYNTHETIC_SECRETS.awsAccessKeyId)
        );
      })
      .toBe(true);

    // Clear to empty string
    await rtInput.fill('');
    await expect
      .poll(async () => (await readFieldText(rtOutput)).trim())
      .toBe('');
    await expect(
      findingsList.locator('input[type="checkbox"], [role="switch"]'),
    ).toHaveCount(0);

    // Re-seed non-empty secret before testing whitespace-only input so worker settlement is genuinely observed
    await rtInput.fill(`STRIPE_SECRET_KEY=${SYNTHETIC_SECRETS.stripeLive}`);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('STRIPE_SECRET_KEY=') &&
          !text.includes(SYNTHETIC_SECRETS.stripeLive) &&
          text.trim().length > 0
        );
      })
      .toBe(true);

    // Fill whitespace-only input
    await rtInput.fill('   \n\t  \n');
    await expect
      .poll(async () => (await readFieldText(rtOutput)).trim())
      .toBe('');
    await expect(
      findingsList.locator('input[type="checkbox"], [role="switch"]'),
    ).toHaveCount(0);
    expect(pageErrors).toHaveLength(0);

    // CLI empty file vs missing file
    await withTempDir(async (ws) => {
      const emptyPath = await ws.writeFile('empty.txt', '');
      const emptyRes = await runRedactrail([
        'scan',
        emptyPath,
        '--format',
        'json',
        '--fail-on',
        'low',
      ]);
      expect(emptyRes.timedOut).toBe(false);
      expect(emptyRes.exitCode).toBe(0);
      expect(parseCliFindingsJson(emptyRes.stdout)).toHaveLength(0);

      const missingRes = await runRedactrail([
        'scan',
        ws.resolve('nonexistent-file.env'),
        '--format',
        'json',
      ]);
      expect(missingRes.timedOut).toBe(false);
      expect(missingRes.exitCode).toBe(2);
      expect(missingRes.stderr.trim().length).toBeGreaterThan(0);
    }, 'rt01-t2-2-');
  });

  test('[RT-01] T2-3 Deeply nested JSON (25 levels) and large multi-line log (5,000 lines) complete cleanly via Web Worker', async ({
    page,
    pageErrors,
  }) => {
    await gotoRoute(page, '/redactrail/');

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    // 25-level nested JSON
    const deepJson = buildDeepNestedJson(25);
    await rtInput.fill(deepJson);
    await expect
      .poll(
        async () => {
          const text = await readFieldText(rtOutput);
          return (
            text.includes('layer_1') &&
            !text.includes(SYNTHETIC_SECRETS.awsAccessKeyId) &&
            !text.includes(PII_FIXTURES.emails.valid.primary)
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const parsedDeep = JSON.parse(await readFieldText(rtOutput)) as Record<
      string,
      unknown
    >;
    let cursor: Record<string, unknown> = parsedDeep;
    for (let i = 1; i <= 24; i += 1) {
      const next = cursor[`layer_${i}`];
      expect(typeof next).toBe('object');
      expect(next).not.toBeNull();
      cursor = next as Record<string, unknown>;
    }
    expect(cursor.level).toBe(25);
    expect(cursor.email).not.toBe(PII_FIXTURES.emails.valid.primary);
    expect(cursor.awsKey).not.toBe(SYNTHETIC_SECRETS.awsAccessKeyId);

    // 5,000-line log input (dispatch native value+input to avoid Chromium CDP Input.insertText O(N^2) newline stall)
    const largeLog = generateLargeLogInput(5000);
    await rtInput.evaluate((el, value) => {
      const desc = Object.getOwnPropertyDescriptor(
        HTMLTextAreaElement.prototype,
        'value',
      );
      desc?.set?.call(el, value);
      el.dispatchEvent(new Event('input', { bubbles: true }));
    }, largeLog);
    await expect
      .poll(
        async () => {
          const text = await readFieldText(rtOutput);
          return (
            text.includes('line=5000') &&
            !text.includes(SYNTHETIC_SECRETS.awsAccessKeyId) &&
            !text.includes(PII_FIXTURES.emails.valid.primary)
          );
        },
        { timeout: 20_000 },
      )
      .toBe(true);

    const largeOut = await readFieldText(rtOutput);
    const outLines = largeOut.trim().split(/\r?\n/);
    expect(outLines).toHaveLength(5000);
    expect(outLines[0]).toContain('line=1 worker=pool-2 status=200');
    expect(largeOut).not.toContain(SYNTHETIC_SECRETS.awsAccessKeyId);
    expect(largeOut).not.toContain(PII_FIXTURES.emails.valid.primary);
    expect(pageErrors).toHaveLength(0);
  });

  test('[RT-01] T2-4 CSV escaped double-quotes (""), CRLF endings, and embedded commas keep RFC-4180 integrity', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/');

    const crlfCsv = [
      'id,label,notes,contact,card',
      `1,"Alpha, ""Beta""","Quoted, ""inner"" value",${PII_FIXTURES.emails.valid.primary},${PII_FIXTURES.creditCards.valid.visa16}`,
      `2,"Gamma, ""Delta""","Trailing, comma, ok",${PII_FIXTURES.emails.valid.ops},${PII_FIXTURES.creditCards.valid.mastercard5}`,
    ].join('\r\n');

    const formatSelect = page.getByTestId(TEST_IDS.rtFormatSelect);
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await formatSelect.selectOption('auto');
    await rtInput.fill(crlfCsv);

    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('Gamma') &&
          !text.includes(PII_FIXTURES.emails.valid.primary) &&
          !text.includes(PII_FIXTURES.creditCards.valid.visa16)
        );
      })
      .toBe(true);

    const out = await readFieldText(rtOutput);
    const rows = parseRfc4180Csv(out);
    expect(rows).toHaveLength(3);
    expect(rows.every((r) => r.length === 5)).toBe(true);
    expect(rows[0]).toEqual(['id', 'label', 'notes', 'contact', 'card']);
    expect(rows[1]?.[1]).toBe('Alpha, "Beta"');
    expect(rows[1]?.[2]).toBe('Quoted, "inner" value');
    expect(rows[2]?.[1]).toBe('Gamma, "Delta"');
    expect(rows[2]?.[2]).toBe('Trailing, comma, ok');

    const rawValues = [
      PII_FIXTURES.emails.valid.primary,
      PII_FIXTURES.emails.valid.ops,
      PII_FIXTURES.creditCards.valid.visa16,
      PII_FIXTURES.creditCards.valid.mastercard5,
    ] as const;

    for (const raw of rawValues) {
      expect(out).not.toContain(raw);
    }

    // CLI pass delivers literal CRLF (\r\n) bytes untouched by HTML <textarea> normalization
    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('crlf.csv', crlfCsv);
      const outPath = ws.resolve('clean.csv');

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
      expect(parseCliFindingsJson(res.stdout).length).toBeGreaterThanOrEqual(4);

      const cleanCsv = await ws.readFile('clean.csv');
      const cliRows = parseRfc4180Csv(cleanCsv);
      expect(cliRows).toHaveLength(3);
      expect(cliRows.every((r) => r.length === 5)).toBe(true);
      expect(cliRows[0]).toEqual(['id', 'label', 'notes', 'contact', 'card']);
      expect(cliRows[1]?.[1]).toBe('Alpha, "Beta"');
      expect(cliRows[1]?.[2]).toBe('Quoted, "inner" value');
      expect(cliRows[2]?.[1]).toBe('Gamma, "Delta"');
      expect(cliRows[2]?.[2]).toBe('Trailing, comma, ok');

      for (const raw of rawValues) {
        expect(cleanCsv).not.toContain(raw);
        expect(res.stdout).not.toContain(raw);
      }
    }, 'rt01-t2-4-');
  });

  test('[RT-01] T2-5 Multi-byte UTF-8 (CJK/emoji/RTL) text preserves surrounding characters verbatim with accurate 1-indexed line/column offsets', async ({
    page,
  }) => {
    const utf8Doc = [
      '日志开始 🚀 مرحبا بالعالم',
      `prefix=${SYNTHETIC_SECRETS.awsAccessKeyId} 结束 ✅`,
      `مرحبا ${PII_FIXTURES.emails.valid.primary} 日本語`,
    ].join('\n');

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('utf8.txt', utf8Doc);
      const outPath = ws.resolve('utf8-clean.txt');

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
      const awsFinding = findings.find((f) => f.line === 2);
      const emailFinding = findings.find((f) => f.line === 3);
      expect(awsFinding).toBeDefined();
      expect(awsFinding?.column).toBe(8);
      expect(emailFinding).toBeDefined();
      expect(emailFinding?.column).toBeGreaterThanOrEqual(7);

      const cleanOut = await ws.readFile('utf8-clean.txt');
      for (const marker of [
        '日志开始 🚀 مرحبا بالعالم',
        '结束 ✅',
        'مرحبا',
        '日本語',
      ]) {
        expect(cleanOut).toContain(marker);
      }
      expect(cleanOut).not.toContain(SYNTHETIC_SECRETS.awsAccessKeyId);
      expect(cleanOut).not.toContain(PII_FIXTURES.emails.valid.primary);
    }, 'rt01-t2-5-');

    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await rtInput.fill(utf8Doc);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          text.includes('日本語') &&
          !text.includes(SYNTHETIC_SECRETS.awsAccessKeyId) &&
          !text.includes(PII_FIXTURES.emails.valid.primary)
        );
      })
      .toBe(true);

    const webOut = await readFieldText(rtOutput);
    for (const marker of [
      '日志开始 🚀 مرحبا بالعالم',
      '结束 ✅',
      'مرحبا',
      '日本語',
    ]) {
      expect(webOut).toContain(marker);
    }
  });
});

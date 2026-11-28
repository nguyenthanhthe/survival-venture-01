import {
  TEST_IDS,
  activateDemoLicense,
  expect,
  gotoRoute,
  readFieldText,
  test,
  triggerDownload,
} from '../../helpers/zero-egress';
import { runCli, withTempDir } from '../../helpers/cli';
import { PII_FIXTURES, SYNTHETIC_SECRETS } from '../../helpers/data-fixtures';

function extractLineValue(output: string, prefix: string): string {
  const line = output.split(/\r?\n/).find((l) => l.startsWith(prefix));
  expect(line, `Expected output line starting with "${prefix}"`).toBeTruthy();
  return (line ?? '').slice(prefix.length).trim();
}

test.describe('RT-07 Tier 1 — Reversible AI-Prompt Vault & 1-Click Local Rehydration', () => {
  test('[RT-07] T1-1 Assigns deterministic consistent tokens across multi-occurrence AI debugging prompt', async ({
    page,
  }) => {
    const email = PII_FIXTURES.emails.valid.primary;
    const ip1 = PII_FIXTURES.network.ipv4Valid[0];
    const ip2 = PII_FIXTURES.network.ipv4Valid[1];
    const prompt = [
      `FROM_EMAIL=${email}`,
      `CLIENT_IP=${ip1}`,
      `REPLICA_IP=${ip2}`,
      `CC_EMAIL=${email}`,
      `RETRY_IP=${ip1}`,
      `NOTIFY_EMAIL=${email}`,
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('tokenize');
    await page.getByTestId(TEST_IDS.rtInput).fill(prompt);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          !text.includes(email) &&
          !text.includes(ip1) &&
          !text.includes(ip2) &&
          /\[[A-Z0-9_]+_\d{2,}\]/.test(text)
        );
      })
      .toBe(true);

    const out = await readFieldText(rtOutput);
    const e1 = extractLineValue(out, 'FROM_EMAIL=');
    const e2 = extractLineValue(out, 'CC_EMAIL=');
    const e3 = extractLineValue(out, 'NOTIFY_EMAIL=');
    const i1a = extractLineValue(out, 'CLIENT_IP=');
    const i1b = extractLineValue(out, 'RETRY_IP=');
    const i2 = extractLineValue(out, 'REPLICA_IP=');

    for (const tok of [e1, e2, e3, i1a, i1b, i2]) {
      expect(tok).toMatch(/^\[[A-Z0-9_]+_\d{2,}\]$/);
    }
    expect(e1).toBe(e2);
    expect(e2).toBe(e3);
    expect(i1a).toBe(i1b);
    expect(i1a).not.toBe(i2);
    expect(e1).not.toBe(i1a);
  });

  test('[RT-07] T1-2 Rehydrates simulated LLM reply containing tokens back to exact originals 100% locally', async ({
    page,
    zeroEgress,
  }) => {
    const email = PII_FIXTURES.emails.valid.primary;
    const ip = PII_FIXTURES.network.ipv4Valid[0];
    const apiKey = SYNTHETIC_SECRETS.openaiProj;
    const prompt = `EMAIL=${email}\nCLIENT_IP=${ip}\nAPI_KEY=${apiKey}`;

    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('tokenize');
    await page.getByTestId(TEST_IDS.rtInput).fill(prompt);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          !text.includes(email) &&
          !text.includes(ip) &&
          !text.includes(apiKey) &&
          /\[[A-Z0-9_]+_\d{2,}\]/.test(text)
        );
      })
      .toBe(true);

    const tokenized = await readFieldText(rtOutput);
    const emailTok = extractLineValue(tokenized, 'EMAIL=');
    const ipTok = extractLineValue(tokenized, 'CLIENT_IP=');
    const keyTok = extractLineValue(tokenized, 'API_KEY=');

    const llmReply = `Recommendation: notify ${emailTok}, allowlist ${ipTok}, and rotate ${keyTok} immediately.`;
    await page.getByTestId(TEST_IDS.rtRehydrateInput).fill(llmReply);
    await page.getByTestId(TEST_IDS.rtRehydrateBtn).click();

    const rehydrateOutput = page.getByTestId(TEST_IDS.rtRehydrateOutput);
    await expect
      .poll(async () => {
        const text = await readFieldText(rehydrateOutput);
        return (
          text.includes(email) && text.includes(ip) && text.includes(apiKey)
        );
      })
      .toBe(true);

    const restored = await readFieldText(rehydrateOutput);
    expect(restored).not.toContain(emailTok);
    expect(restored).not.toContain(ipTok);
    expect(restored).not.toContain(keyTok);
    zeroEgress.assertNoViolations('RT-07 T1-2');
  });

  test('[RT-07] T1-3 Preserves markdown code blocks and handles reordered/repeated tokens in LLM response', async ({
    page,
  }) => {
    const email = PII_FIXTURES.emails.valid.primary;
    const ip = PII_FIXTURES.network.ipv4Valid[0];
    const awsKey = SYNTHETIC_SECRETS.awsAccessKeyId;
    const prompt = `EMAIL=${email}\nIP=${ip}\nAWS_KEY=${awsKey}`;

    await gotoRoute(page, '/redactrail/');
    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('tokenize');
    await page.getByTestId(TEST_IDS.rtInput).fill(prompt);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          !text.includes(email) &&
          !text.includes(ip) &&
          !text.includes(awsKey) &&
          /\[[A-Z0-9_]+_\d{2,}\]/.test(text)
        );
      })
      .toBe(true);

    const tokenized = await readFieldText(rtOutput);
    const emailTok = extractLineValue(tokenized, 'EMAIL=');
    const ipTok = extractLineValue(tokenized, 'IP=');
    const awsTok = extractLineValue(tokenized, 'AWS_KEY=');

    const fencedLlmReply = [
      `Audit for ${emailTok}:`,
      '```bash',
      `export AWS_ACCESS_KEY_ID=${awsTok}`,
      `curl -s http://${ipTok}/health`,
      '```',
      '```json',
      `{"owner":"${emailTok}","backup":"${emailTok}"}`,
      '```',
    ].join('\n');

    await page.getByTestId(TEST_IDS.rtRehydrateInput).fill(fencedLlmReply);
    await page.getByTestId(TEST_IDS.rtRehydrateBtn).click();

    const rehydrateOutput = page.getByTestId(TEST_IDS.rtRehydrateOutput);
    await expect
      .poll(async () => {
        const text = await readFieldText(rehydrateOutput);
        return (
          text.includes(awsKey) && text.includes(ip) && text.includes(email)
        );
      })
      .toBe(true);

    const restored = await readFieldText(rehydrateOutput);
    expect(restored).not.toContain(awsTok);
    expect(restored).not.toContain(ipTok);
    expect(restored).not.toContain(emailTok);
    expect(restored).toContain('```bash');
    expect(restored).toContain('```json');
    expect(restored).toContain('```');
    expect(restored.split(email).length - 1).toBe(3);
  });

  test('[RT-07] T1-4 Dedicated /redactrail/ai-prompt-redactor/ route supports rt-sample-ai tokenization & local rehydration', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/ai-prompt-redactor/');

    await page.getByTestId(TEST_IDS.rtSampleAi).click();
    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('tokenize');

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await expect
      .poll(async () => {
        const inputText = await readFieldText(rtInput);
        const outputText = await readFieldText(rtOutput);
        return (
          inputText.trim().length > 0 &&
          /\[[A-Z0-9_]+_\d{2,}\]/.test(outputText)
        );
      })
      .toBe(true);

    const origInput = await readFieldText(rtInput);
    const tokenized = await readFieldText(rtOutput);
    const uniqueTokens = [
      ...new Set(tokenized.match(/\[[A-Z0-9_]+_\d{2,}\]/g) ?? []),
    ];
    expect(uniqueTokens.length).toBeGreaterThanOrEqual(1);

    const simulatedReply = uniqueTokens
      .map((tok, idx) => `ITEM_${idx}=${tok}`)
      .join('\n');

    await page.getByTestId(TEST_IDS.rtRehydrateInput).fill(simulatedReply);
    await page.getByTestId(TEST_IDS.rtRehydrateBtn).click();

    const rehydrateOutput = page.getByTestId(TEST_IDS.rtRehydrateOutput);
    await expect
      .poll(async () => {
        const text = await readFieldText(rehydrateOutput);
        return (
          text.includes('ITEM_0=') &&
          uniqueTokens.every((tok) => !text.includes(tok))
        );
      })
      .toBe(true);

    const restored = await readFieldText(rehydrateOutput);
    for (let idx = 0; idx < uniqueTokens.length; idx += 1) {
      const val = extractLineValue(restored, `ITEM_${idx}=`);
      expect(val.length).toBeGreaterThan(0);
      expect(val).not.toBe(uniqueTokens[idx]);
      expect(origInput).toContain(val);
    }
  });

  test('[RT-07] T1-5 CLI redactrail rehydrate restores tokenized LLM file using exported vault file', async ({
    page,
  }) => {
    const email = PII_FIXTURES.emails.valid.primary;
    const ip = PII_FIXTURES.network.ipv4Valid[0];
    const apiKey = SYNTHETIC_SECRETS.openaiProj;
    const passphrase = 'Vault-Interop-Pass-2026!';
    const prompt = `EMAIL=${email}\nCLIENT_IP=${ip}\nAPI_KEY=${apiKey}`;

    await gotoRoute(page, '/redactrail/ai-prompt-redactor/');
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('tokenize');
    await page.getByTestId(TEST_IDS.rtInput).fill(prompt);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    await expect
      .poll(async () => {
        const text = await readFieldText(rtOutput);
        return (
          !text.includes(email) &&
          !text.includes(ip) &&
          !text.includes(apiKey) &&
          /\[[A-Z0-9_]+_\d{2,}\]/.test(text)
        );
      })
      .toBe(true);

    const tokenized = await readFieldText(rtOutput);
    const emailTok = extractLineValue(tokenized, 'EMAIL=');
    const ipTok = extractLineValue(tokenized, 'CLIENT_IP=');
    const keyTok = extractLineValue(tokenized, 'API_KEY=');

    await page.getByTestId(TEST_IDS.rtVaultPassphrase).fill(passphrase);
    const vaultFile = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtVaultExportBtn).click(),
      { timeoutMs: 20_000 },
    );

    const parsedVault = JSON.parse(vaultFile.text) as unknown;
    expect(parsedVault).not.toBeNull();
    expect(typeof parsedVault).toBe('object');
    expect(vaultFile.text).not.toContain(email);
    expect(vaultFile.text).not.toContain(ip);
    expect(vaultFile.text).not.toContain(apiKey);

    await withTempDir(async (ws) => {
      const vaultPath = await ws.writeFile(
        'exported.vault.json',
        vaultFile.buffer,
      );
      const replyPath = await ws.writeFile(
        'llm-reply.txt',
        `Restore ${keyTok} for ${emailTok} at ${ipTok}`,
      );

      const res = await runCli([
        'redactrail',
        'rehydrate',
        '--input',
        replyPath,
        '--vault',
        vaultPath,
        '--passphrase',
        passphrase,
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(0);
      expect(res.stdout).toContain(email);
      expect(res.stdout).toContain(ip);
      expect(res.stdout).toContain(apiKey);
      expect(res.stdout).not.toContain(emailTok);
      expect(res.stdout).not.toContain(ipTok);
      expect(res.stdout).not.toContain(keyTok);
    }, 'rt07-t1-5-');
  });
});

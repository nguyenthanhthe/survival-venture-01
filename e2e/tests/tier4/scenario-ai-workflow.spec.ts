import type { Locator, Page } from '@playwright/test';
import {
  TEST_IDS,
  activateDemoLicense,
  createZeroEgressGuard,
  expect,
  gotoRoute,
  normalizeBasePath,
  readFieldText,
  resolveRoutePath,
  test,
  triggerDownload,
} from '../../helpers/zero-egress';
import {
  assertValidJunitXml,
  assertValidSarif,
  runRedactrail,
  withTempDir,
} from '../../helpers/cli';
import { corruptVaultJson } from '../../helpers/crypto-fixtures';
import {
  PII_FIXTURES,
  REDOS_ADVERSARIAL_INPUT,
  RT_POLICIES,
  SYNTHETIC_SECRETS,
  XSS_PAYLOADS,
  buildSyntheticJwt,
  shannonEntropy,
  syn,
} from '../../helpers/data-fixtures';

const TOKEN_PATTERN = /\[[A-Z0-9_]+_\d{2,}\]/;
const TOKEN_EXACT_PATTERN = /^\[[A-Z0-9_]+_\d{2,}\]$/;
const POSITIVE_RESIDUAL_REGEX =
  /(?:residual(?:\s+(?:risk|findings?|leaks?|count))?\s*[:=-]\s*[1-9]\d*|[1-9]\d*\s+(?:enabled\s+)?residual)/i;
const VAULT_DECRYPT_ERROR_REGEX =
  /\b(?:wrong|incorrect|tamper(?:ed)?|corrupt(?:ed)?|invalid|failed|failure|error|operationerror|unable|cannot|can't|could not|couldn't|denied|reject(?:ed)?|mismatch|auth(?:entication)?\s*fail(?:ed|ure)?|decryption failed|integrity)\b/i;
const REDOS_REJECT_REGEX =
  /\b(?:redos|unsafe|catastrophic|backtrack|nested|quantifier|reject(?:ed)?|invalid|disallowed|dangerous|blocked|error)\b/i;

async function assertCspMetaSelf(page: Page, label: string): Promise<void> {
  const csp = await page.evaluate(() => {
    const meta = document.querySelector('meta[http-equiv="Content-Security-Policy" i]');
    return meta?.getAttribute('content') ?? '';
  });
  expect(csp.length, `${label}: missing CSP meta`).toBeGreaterThan(0);
  const connectDirective = csp
    .split(';')
    .map((part) => part.trim())
    .find((part) => /^connect-src\b/i.test(part));
  expect(connectDirective, `${label}: missing connect-src in CSP "${csp}"`).toBeDefined();
  expect(connectDirective ?? '').toMatch(/'self'/i);
  expect(connectDirective ?? '').not.toMatch(/(?:^|\s)\*(?:\s|$)/);
  expect(connectDirective ?? '').not.toMatch(/\bhttps?:/i);
}

async function expectZeroResidualBadge(page: Page): Promise<string> {
  const badge = page.getByTestId(TEST_IDS.rtResidualBadge);
  await expect(badge).toBeVisible();
  let lastText = '';
  await expect
    .poll(
      async () => {
        lastText = (await readFieldText(badge)).replace(/\s+/g, ' ').trim();
        return /\b0\b/.test(lastText) && !POSITIVE_RESIDUAL_REGEX.test(lastText);
      },
      { timeout: 10_000 },
    )
    .toBe(true);
  return lastText;
}

function normalizeTrailingSlash(p: string): string {
  return p.endsWith('/') ? p : `${p}/`;
}

function extractLineValue(output: string, prefix: string): string {
  const line = output.split(/\r?\n/).find((l) => l.startsWith(prefix));
  expect(line, `Missing line starting with "${prefix}" in:\n${output}`).toBeDefined();
  if (!line) {
    throw new Error(`Missing line starting with "${prefix}"`);
  }
  return line.slice(prefix.length).trim();
}

function collectJsonLeaves(
  value: unknown,
  numbers: number[],
  strings: string[],
): void {
  if (typeof value === 'number') {
    numbers.push(value);
    return;
  }
  if (typeof value === 'string') {
    strings.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      collectJsonLeaves(item, numbers, strings);
    }
    return;
  }
  if (value !== null && typeof value === 'object') {
    for (const entry of Object.values(value as Record<string, unknown>)) {
      collectJsonLeaves(entry, numbers, strings);
    }
  }
}

async function snapshotAlertTexts(page: Page): Promise<string[]> {
  const raw = await page.locator('[role="alert"], [aria-live]').allInnerTexts();
  return raw
    .map((t) => t.replace(/\s+/g, ' ').trim())
    .filter((t) => t.length > 0);
}

function hasNewMatchingAlert(
  beforeTexts: readonly string[],
  currTexts: readonly string[],
  pattern: RegExp,
): boolean {
  const prevCounts = new Map<string, number>();
  for (const t of beforeTexts) {
    prevCounts.set(t, (prevCounts.get(t) ?? 0) + 1);
  }
  const currCounts = new Map<string, number>();
  for (const t of currTexts) {
    currCounts.set(t, (currCounts.get(t) ?? 0) + 1);
  }
  for (const [text, count] of currCounts.entries()) {
    if (count > (prevCounts.get(text) ?? 0) && pattern.test(text)) {
      return true;
    }
  }
  return false;
}

async function isToggleOn(toggle: Locator): Promise<boolean> {
  return toggle.evaluate((el) => {
    if (el instanceof HTMLInputElement && el.type === 'checkbox') {
      return el.checked;
    }
    return el.getAttribute('aria-checked') === 'true';
  });
}

async function copyPresetUrl(page: Page): Promise<string> {
  const sentinel = '__E2E_CLIPBOARD_SENTINEL__';
  await page.evaluate(async (marker) => {
    await navigator.clipboard.writeText(marker);
  }, sentinel);
  await page.getByTestId(TEST_IDS.rtCopyPresetBtn).click();

  let copied = sentinel;
  await expect
    .poll(
      async () => {
        copied = await page.evaluate(() => navigator.clipboard.readText());
        return copied.length > 0 && copied !== sentinel;
      },
      { timeout: 10_000 },
    )
    .toBe(true);
  return copied;
}

test.describe('Tier 4 Real-World Scenarios — AI Debugging, Encrypted Vaults & Adversarial Logs (T4-05..T4-08)', () => {
  test('[T4-05] Zero-Egress Offline AI Debugging Loop (/redactrail/ai-prompt-redactor/ offline -> tokenize stack trace -> reordered LLM code blocks + hallucinated token -> exact local rehydrate)', async ({
    page,
    context,
    pageErrors,
    zeroEgress,
  }) => {
    const primaryEmail = PII_FIXTURES.emails.valid.primary;
    const opsEmail = PII_FIXTURES.emails.valid.ops;
    const ipv4 = PII_FIXTURES.network.ipv4Valid[0];
    const ipv6 = PII_FIXTURES.network.ipv6Valid[0];
    const dsn = SYNTHETIC_SECRETS.postgresUri;
    const dsnPassword = new URL(dsn).password;
    expect(dsnPassword.length).toBeGreaterThan(0);
    const openaiKey = SYNTHETIC_SECRETS.openaiProj;
    const awsKey = SYNTHETIC_SECRETS.awsAccessKeyId;

    const sevenSecrets = [
      primaryEmail,
      opsEmail,
      ipv4,
      ipv6,
      dsn,
      openaiKey,
      awsKey,
    ] as const;

    const aiStackTracePrompt = [
      'Production timeout incident — please diagnose:',
      'Error: ETIMEDOUT acquiring pool connection',
      '    at ConnectionPool.acquire (src/db/pool.ts:142:11)',
      `REPORTER_EMAIL=${primaryEmail}`,
      `ESCALATE_EMAIL=${opsEmail}`,
      `REPEAT_EMAIL=${primaryEmail}`,
      `CLIENT_IPV4=${ipv4}`,
      `RETRY_IPV4=${ipv4}`,
      `EDGE_IPV6=${ipv6}`,
      `PRIMARY_DSN=${dsn}`,
      `OPENAI_KEY=${openaiKey}`,
      `AWS_KEY=${awsKey}`,
    ].join('\n');

    await gotoRoute(page, '/redactrail/ai-prompt-redactor/', { waitUntil: 'networkidle' });
    await assertCspMetaSelf(page, 'T4-05 /redactrail/ai-prompt-redactor/');

    // Warm up worker while online
    await page.getByTestId(TEST_IDS.rtInput).fill('STATUS=warmup');
    await expect
      .poll(async () => readFieldText(page.getByTestId(TEST_IDS.rtOutput)), { timeout: 15_000 })
      .toContain('STATUS=warmup');

    try {
      await context.setOffline(true);
      expect(await page.evaluate(() => navigator.onLine)).toBe(false);

      await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('tokenize');
      await page.getByTestId(TEST_IDS.rtInput).fill(aiStackTracePrompt);

      const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
      let tokenizedOut = '';
      await expect
        .poll(
          async () => {
            tokenizedOut = await readFieldText(rtOutput);
            return (
              TOKEN_PATTERN.test(tokenizedOut) &&
              tokenizedOut.includes('at ConnectionPool.acquire (src/db/pool.ts:142:11)') &&
              !tokenizedOut.includes(dsnPassword) &&
              sevenSecrets.every((s) => !tokenizedOut.includes(s))
            );
          },
          { timeout: 15_000 },
        )
        .toBe(true);

      await expectZeroResidualBadge(page);

      const emailTok = extractLineValue(tokenizedOut, 'REPORTER_EMAIL=');
      const opsTok = extractLineValue(tokenizedOut, 'ESCALATE_EMAIL=');
      const repeatEmailTok = extractLineValue(tokenizedOut, 'REPEAT_EMAIL=');
      const ipv4Tok = extractLineValue(tokenizedOut, 'CLIENT_IPV4=');
      const retryIpv4Tok = extractLineValue(tokenizedOut, 'RETRY_IPV4=');
      const ipv6Tok = extractLineValue(tokenizedOut, 'EDGE_IPV6=');
      const dsnTok = extractLineValue(tokenizedOut, 'PRIMARY_DSN=');
      const openaiTok = extractLineValue(tokenizedOut, 'OPENAI_KEY=');
      const awsTok = extractLineValue(tokenizedOut, 'AWS_KEY=');

      for (const tok of [
        emailTok,
        opsTok,
        repeatEmailTok,
        ipv4Tok,
        retryIpv4Tok,
        ipv6Tok,
        openaiTok,
        awsTok,
      ]) {
        expect(tok).toMatch(TOKEN_EXACT_PATTERN);
      }

      // PRIMARY_DSN may be tokenized whole-URI ([DB_URI_01]) or credential-subspan (postgresql://user:[SECRET_01]@host/db)
      expect(dsnTok).toMatch(TOKEN_PATTERN);
      expect(dsnTok).not.toContain(dsnPassword);
      expect(dsnTok).not.toContain(dsn);
      const dsnExtractedTokens = dsnTok.match(/\[[A-Z0-9_]+_\d{2,}\]/g) ?? [];
      expect(dsnExtractedTokens.length).toBeGreaterThanOrEqual(1);

      const realTokens = [
        emailTok,
        opsTok,
        ipv4Tok,
        ipv6Tok,
        ...dsnExtractedTokens,
        openaiTok,
        awsTok,
      ];

      // Deterministic token consistency across repeated occurrences
      expect(emailTok).toBe(repeatEmailTok);
      expect(ipv4Tok).toBe(retryIpv4Tok);
      expect(emailTok).not.toBe(opsTok);

      const unknownTok = '[EMAIL_99]';
      expect(realTokens).not.toContain(unknownTok);

      const simulatedLlmReply = [
        `Root cause summary for ${opsTok} (cc ${emailTok}, fallback ${unknownTok}):`,
        '```bash',
        `export AWS_ACCESS_KEY_ID=${awsTok}`,
        `export OPENAI_API_KEY=${openaiTok}`,
        `curl -s http://${ipv4Tok}/health && ping6 -c1 ${ipv6Tok}`,
        '```',
        '```sql',
        `-- Verify pool target ${dsnTok} for ${emailTok} from ${ipv4Tok}`,
        `SELECT status FROM sessions WHERE owner = '${emailTok}';`,
        '```',
      ].join('\n');

      await page.getByTestId(TEST_IDS.rtRehydrateInput).fill(simulatedLlmReply);
      await page.getByTestId(TEST_IDS.rtRehydrateBtn).click();

      const rehydrateOut = page.getByTestId(TEST_IDS.rtRehydrateOutput);
      let restored = '';
      await expect
        .poll(
          async () => {
            restored = await readFieldText(rehydrateOut);
            return (
              sevenSecrets.every((s) => restored.includes(s)) &&
              realTokens.every((t) => !restored.includes(t))
            );
          },
          { timeout: 15_000 },
        )
        .toBe(true);

      expect(restored.split(primaryEmail).length - 1).toBe(3);
      expect(restored.split(ipv4).length - 1).toBe(2);
      expect(restored).toContain('```bash');
      expect(restored).toContain('```sql');
      expect(restored).toContain(unknownTok);
    } finally {
      await context.setOffline(false);
    }

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T4-05');
  });

  test('[T4-06] Encrypted Cross-Team Vault Handoff (metacharacter secrets + Unicode passphrase -> PBKDF2-600k AES-256-GCM .vault.json -> fresh browser.newContext() reject/restore + CLI rehydrate parity)', async ({
    page,
    browser,
    pageErrors,
    zeroEgress,
  }) => {
    const metaSecret = syn('k9XmP2vQ7rT4', '$&', '$$1', '$1', '$$', 'wZ8nB3cF6jH1yL5');
    expect(metaSecret.length).toBeGreaterThanOrEqual(20);
    expect(shannonEntropy(metaSecret)).toBeGreaterThanOrEqual(4.2);
    expect(metaSecret).not.toMatch(/['"]/);

    const primaryEmail = PII_FIXTURES.emails.valid.primary;
    const openaiKey = SYNTHETIC_SECRETS.openaiProj;
    const ipv4 = PII_FIXTURES.network.ipv4Valid[0];
    const fourSecrets = [metaSecret, primaryEmail, openaiKey, ipv4] as const;

    const handoffDoc = JSON.stringify(
      {
        service: 'vault-handoff',
        password: metaSecret,
        ownerEmail: primaryEmail,
        apiKey: openaiKey,
        clientIp: ipv4,
      },
      null,
      2,
    );

    const unicodePass = 'Üñîçödé-Vault-🔐-2026!';
    const wrongPass = 'Wrong-Unicode-Pass-❌-9999';

    // Engineer A: Primary Browser Context
    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('tokenize');
    await page.getByTestId(TEST_IDS.rtInput).fill(handoffDoc);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    let parsedTok: {
      service: string;
      password: string;
      ownerEmail: string;
      apiKey: string;
      clientIp: string;
    } = { service: '', password: '', ownerEmail: '', apiKey: '', clientIp: '' };

    await expect
      .poll(
        async () => {
          const out = await readFieldText(rtOutput);
          if (fourSecrets.some((s) => out.includes(s))) return false;
          try {
            const p = JSON.parse(out) as typeof parsedTok;
            parsedTok = p;
            return (
              p.service === 'vault-handoff' &&
              TOKEN_EXACT_PATTERN.test(p.password) &&
              TOKEN_EXACT_PATTERN.test(p.ownerEmail) &&
              TOKEN_EXACT_PATTERN.test(p.apiKey) &&
              TOKEN_EXACT_PATTERN.test(p.clientIp)
            );
          } catch {
            return false;
          }
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const { password: pwTok, ownerEmail: emailTok, apiKey: keyTok, clientIp: ipTok } = parsedTok;
    const replyTemplate = `BEFORE ${pwTok} | ${emailTok} | ${keyTok} | ${ipTok} AFTER`;
    const expectedRestored = `BEFORE ${metaSecret} | ${primaryEmail} | ${openaiKey} | ${ipv4} AFTER`;

    await page.getByTestId(TEST_IDS.rtVaultPassphrase).fill(unicodePass);
    const vaultDl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtVaultExportBtn).click(),
      { timeoutMs: 20_000 },
    );

    const parsedVault: unknown = JSON.parse(vaultDl.text);
    expect(parsedVault).not.toBeNull();
    expect(typeof parsedVault).toBe('object');
    const vaultNums: number[] = [];
    const vaultStrs: string[] = [];
    collectJsonLeaves(parsedVault, vaultNums, vaultStrs);
    expect(vaultNums.includes(600_000) || vaultStrs.includes('600000')).toBe(true);
    expect(vaultDl.text).toMatch(/PBKDF2/i);
    expect(vaultDl.text).toMatch(/SHA-?256/i);
    expect(vaultDl.text).toMatch(/AES/i);
    expect(vaultDl.text).toMatch(/GCM/i);
    expect(vaultDl.text).not.toContain(unicodePass);
    for (const secret of fourSecrets) {
      expect(vaultDl.text).not.toContain(secret);
    }

    // Engineer B: Fresh Isolated Secondary Browser Context
    const origin = new URL(page.url()).origin;
    const teamBContext = await browser.newContext({
      baseURL: origin,
      acceptDownloads: true,
    });
    const teamBGuard = await createZeroEgressGuard(teamBContext);
    const teamBPageErrors: Error[] = [];

    try {
      const teamBPage = await teamBContext.newPage();
      teamBPage.on('pageerror', (err) => teamBPageErrors.push(err));

      await gotoRoute(teamBPage, '/redactrail/');
      await activateDemoLicense(teamBPage);

      // Negative auth check: wrong passphrase triggers error alert & leaks zero secrets
      const beforeWrongAlerts = await snapshotAlertTexts(teamBPage);
      await teamBPage.getByTestId(TEST_IDS.rtVaultPassphrase).fill(wrongPass);
      await teamBPage.getByTestId(TEST_IDS.rtVaultImportInput).setInputFiles({
        name: 'handoff-wrong.vault.json',
        mimeType: 'application/json',
        buffer: vaultDl.buffer,
      });

      await expect
        .poll(
          async () =>
            hasNewMatchingAlert(
              beforeWrongAlerts,
              await snapshotAlertTexts(teamBPage),
              VAULT_DECRYPT_ERROR_REGEX,
            ),
          { timeout: 15_000 },
        )
        .toBe(true);

      await teamBPage.getByTestId(TEST_IDS.rtRehydrateInput).fill(replyTemplate);
      const teamBRehydrateBtn = teamBPage.getByTestId(TEST_IDS.rtRehydrateBtn);
      if (await teamBRehydrateBtn.isEnabled()) {
        await teamBRehydrateBtn.click();
      }
      const wrongOut = await readFieldText(teamBPage.getByTestId(TEST_IDS.rtRehydrateOutput));
      for (const secret of fourSecrets) {
        expect(wrongOut).not.toContain(secret);
      }

      // Positive restore: correct Unicode passphrase -> exact literal metacharacter restore
      await teamBPage.getByTestId(TEST_IDS.rtVaultPassphrase).fill(unicodePass);
      await teamBPage.getByTestId(TEST_IDS.rtVaultImportInput).setInputFiles({
        name: 'handoff-ok.vault.json',
        mimeType: 'application/json',
        buffer: vaultDl.buffer,
      });

      await teamBPage.getByTestId(TEST_IDS.rtRehydrateInput).fill(replyTemplate);
      let restored = '';
      await expect
        .poll(
          async () => {
            if (await teamBRehydrateBtn.isEnabled()) {
              await teamBRehydrateBtn.click();
            }
            restored = await readFieldText(teamBPage.getByTestId(TEST_IDS.rtRehydrateOutput));
            return fourSecrets.every((s) => restored.includes(s));
          },
          { timeout: 15_000 },
        )
        .toBe(true);

      expect(restored).toContain(metaSecret);
      expect(restored).toContain('$&');
      expect(restored).toContain('$$1');
      expect(restored).toContain('$1');
      expect(restored).toContain('$$');
      expect(restored.split('AFTER').length - 1).toBe(1);
      for (const tok of [pwTok, emailTok, keyTok, ipTok]) {
        expect(restored).not.toContain(tok);
      }

      expect(teamBPageErrors).toHaveLength(0);
      teamBGuard.assertNoViolations('T4-06 Engineer B');
    } finally {
      await teamBGuard.dispose();
      await teamBContext.close();
    }

    // Engineer C: Cross-runtime CLI decrypt parity + tamper & wrong-pass rejection
    await withTempDir(async (ws) => {
      const vaultPath = await ws.writeFile('handoff.vault.json', vaultDl.buffer);
      const tamperedPath = await ws.writeFile(
        'tampered.vault.json',
        corruptVaultJson(vaultDl.text, 'bitflip-ciphertext'),
      );
      const replyPath = await ws.writeFile('reply.txt', `${replyTemplate}\n`);

      const wrongCli = await runRedactrail([
        'rehydrate',
        '--input',
        replyPath,
        '--vault',
        vaultPath,
        '--passphrase',
        wrongPass,
      ]);
      expect(wrongCli.timedOut).toBe(false);
      expect(wrongCli.exitCode).toBe(2);
      for (const secret of fourSecrets) {
        expect(wrongCli.stdout).not.toContain(secret);
      }

      const tamperedCli = await runRedactrail([
        'rehydrate',
        '--input',
        replyPath,
        '--vault',
        tamperedPath,
        '--passphrase',
        unicodePass,
      ]);
      expect(tamperedCli.timedOut).toBe(false);
      expect(tamperedCli.exitCode).toBe(2);
      for (const secret of fourSecrets) {
        expect(tamperedCli.stdout).not.toContain(secret);
      }

      const okCli = await runRedactrail([
        'rehydrate',
        '--input',
        replyPath,
        '--vault',
        vaultPath,
        '--passphrase',
        unicodePass,
      ]);
      expect(okCli.timedOut).toBe(false);
      expect(okCli.exitCode, `CLI rehydrate stderr: ${okCli.stderr}`).toBe(0);
      expect(okCli.stdout).toContain(expectedRestored);
    }, 't4-06-');

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T4-06 Engineer A');
  });

  test('[T4-07] Human-in-the-Loop Selective Redaction & Safe Preset Sharing (multi-format .env+SQL+log -> 4-mode diff review -> selective finding toggle -> safe preset URL with zero input leak)', async ({
    page,
    context,
    pageErrors,
    zeroEgress,
  }) => {
    const basePath = normalizeBasePath(process.env.E2E_BASE_PATH);
    const sentinel = 'PRIV_CODE_REVIEW_SENTINEL_994411';
    const awsKey = SYNTHETIC_SECRETS.awsAccessKeyId;
    const stripeKey = SYNTHETIC_SECRETS.stripeLive;
    const email = PII_FIXTURES.emails.valid.primary;
    const ipv4 = PII_FIXTURES.network.ipv4Valid[0];
    const allSensitive = [awsKey, stripeKey, email, ipv4] as const;

    const mixedReviewDoc = [
      `REVIEW_TICKET=${sentinel}`,
      `AWS_ACCESS_KEY_ID=${awsKey}`,
      `INSERT INTO audit_log (actor_email, stripe_key) VALUES ('${email}', '${stripeKey}');`,
      `2026-11-27T14:22:00Z INFO gateway src=${ipv4} status=200`,
    ].join('\n');

    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await gotoRoute(page, '/redactrail/');

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const rtDiff = page.getByTestId(TEST_IDS.rtDiffView);
    const modeSelect = page.getByTestId(TEST_IDS.rtModeSelect);

    await rtInput.fill(mixedReviewDoc);

    // 4-mode synchronized diff review
    const modeChecks = [
      { mode: 'mask', pattern: /\[REDACTED:[A-Z0-9_ -]+\]/ },
      { mode: 'tokenize', pattern: TOKEN_PATTERN },
      { mode: 'partial', pattern: /\*{2,}/ },
      { mode: 'pseudonym', pattern: /sha256:[0-9a-f]{8,}/i },
      { mode: 'mask', pattern: /\[REDACTED:[A-Z0-9_ -]+\]/ },
    ] as const;

    for (const step of modeChecks) {
      await modeSelect.selectOption(step.mode);
      await expect
        .poll(
          async () => {
            const out = await readFieldText(rtOutput);
            const diff = await readFieldText(rtDiff);
            return (
              out.includes(`REVIEW_TICKET=${sentinel}`) &&
              step.pattern.test(out) &&
              diff.trim().length > 0 &&
              allSensitive.every((s) => !out.includes(s))
            );
          },
          { timeout: 15_000 },
        )
        .toBe(true);
      await expectZeroResidualBadge(page);
    }

    expect(await readFieldText(rtInput)).toBe(mixedReviewDoc);

    // Selective human-in-the-loop toggle of a non-critical diagnostic finding (IPv4 or Email)
    const toggles = page
      .getByTestId(TEST_IDS.rtFindingsList)
      .locator('input[type="checkbox"], [role="switch"]');
    const toggleCount = await toggles.count();
    expect(toggleCount).toBeGreaterThanOrEqual(4);

    let chosenToggleIndex = -1;
    let revealedDiagnosticValue = '';

    for (let i = 0; i < toggleCount; i += 1) {
      const candidate = toggles.nth(i);
      if (!(await isToggleOn(candidate))) continue;
      await candidate.click();
      let afterToggle = '';
      await expect
        .poll(
          async () => {
            afterToggle = await readFieldText(rtOutput);
            return allSensitive.some((s) => afterToggle.includes(s));
          },
          { timeout: 10_000 },
        )
        .toBe(true);

      const revealsIpOrEmail = afterToggle.includes(ipv4) || afterToggle.includes(email);
      const keepsCloudKeysScrubbed =
        !afterToggle.includes(awsKey) && !afterToggle.includes(stripeKey);

      if (revealsIpOrEmail && keepsCloudKeysScrubbed) {
        chosenToggleIndex = i;
        revealedDiagnosticValue = afterToggle.includes(ipv4) ? ipv4 : email;
        break;
      }

      // Restore non-diagnostic toggle before checking next candidate
      await candidate.click();
      await expect
        .poll(
          async () => {
            const out = await readFieldText(rtOutput);
            return (
              out.includes(`REVIEW_TICKET=${sentinel}`) &&
              allSensitive.every((s) => !out.includes(s))
            );
          },
          { timeout: 10_000 },
        )
        .toBe(true);
    }

    expect(chosenToggleIndex).toBeGreaterThanOrEqual(0);
    expect(revealedDiagnosticValue.length).toBeGreaterThan(0);

    const selectiveOut = await readFieldText(rtOutput);
    const selectiveDiff = await readFieldText(rtDiff);
    expect(selectiveOut).toContain(revealedDiagnosticValue);
    expect(selectiveDiff).toContain(revealedDiagnosticValue);
    expect(selectiveOut).not.toContain(awsKey);
    expect(selectiveOut).not.toContain(stripeKey);
    expect(selectiveOut).toContain('INSERT INTO audit_log');
    expect(selectiveOut).toContain('status=200');
    expect(selectiveOut).toContain(`REVIEW_TICKET=${sentinel}`);

    // Re-enable diagnostic toggle -> all 4 sensitive values scrubbed again & 0 residual
    await toggles.nth(chosenToggleIndex).click();
    await expect
      .poll(
        async () => {
          const out = await readFieldText(rtOutput);
          return (
            out.includes(`REVIEW_TICKET=${sentinel}`) &&
            allSensitive.every((s) => !out.includes(s))
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);
    await expectZeroResidualBadge(page);

    // Safe preset sharing privacy guarantee on custom input
    const customCopied = await copyPresetUrl(page);
    const urlVariants = [
      page.url(),
      decodeURIComponent(page.url()),
      customCopied,
      decodeURIComponent(customCopied),
    ];
    for (const candidateUrl of urlVariants) {
      for (const secret of [sentinel, ...allSensitive]) {
        expect(candidateUrl).not.toContain(secret);
      }
    }

    // Safe synthetic sample preset URL round-trip under active E2E_BASE_PATH
    await page.getByTestId(TEST_IDS.rtSampleLog).click();
    await modeSelect.selectOption('tokenize');
    await expect
      .poll(
        async () => {
          const out = await readFieldText(rtOutput);
          return TOKEN_PATTERN.test(out) && !out.includes(sentinel);
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const samplePresetUrl = await copyPresetUrl(page);
    const origin = new URL(page.url()).origin;
    const parsedPreset = new URL(samplePresetUrl);
    expect(parsedPreset.origin).toBe(origin);
    expect(normalizeTrailingSlash(parsedPreset.pathname)).toBe(
      normalizeTrailingSlash(resolveRoutePath('/redactrail/', basePath)),
    );
    expect(parsedPreset.hash).toContain('sample=');
    expect(parsedPreset.hash).toContain('mode=tokenize');
    expect(samplePresetUrl).not.toContain(sentinel);

    const reviewTab = await context.newPage();
    try {
      const res = await reviewTab.goto(samplePresetUrl, { waitUntil: 'domcontentloaded' });
      expect(res?.status()).toBe(200);
      await expect(reviewTab.getByTestId(TEST_IDS.rtModeSelect)).toHaveValue('tokenize');
      await expect
        .poll(
          async () => (await readFieldText(reviewTab.getByTestId(TEST_IDS.rtInput))).trim().length,
          { timeout: 15_000 },
        )
        .toBeGreaterThan(20);
      await expect
        .poll(
          async () => TOKEN_PATTERN.test(await readFieldText(reviewTab.getByTestId(TEST_IDS.rtOutput))),
          { timeout: 15_000 },
        )
        .toBe(true);
    } finally {
      await reviewTab.close();
    }

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T4-07');
  });

  test('[T4-08] Hostile Attacker Log Sanitization (XSS + malicious-claim JWT + ReDoS bait + Luhn CC & AWS key -> safe diff + Compliance HTML XSS-inert DOM + JUnit XML)', async ({
    page,
    browser,
    pageErrors,
    zeroEgress,
  }) => {
    const maliciousJwt = buildSyntheticJwt({
      sub: XSS_PAYLOADS.imgOnerror,
      email: PII_FIXTURES.emails.valid.primary,
      note: XSS_PAYLOADS.scriptTag,
      exp: 1893456000,
    });
    const jwtSig = maliciousJwt.split('.')[2] ?? '';
    expect(jwtSig.length).toBeGreaterThan(10);

    const hostileRulePolicyYaml = [
      'version: 1',
      'failClosed: true',
      'customRules:',
      '  - id: hostile_attack_marker',
      `    name: ${JSON.stringify(`${XSS_PAYLOADS.scriptTag} & "Attacker" <Rule>`)}`,
      '    pattern: "ATK-[0-9]{6}"',
      '    severity: high',
      '    category: secret',
    ].join('\n');

    const hostileAttackerLog = [
      `2026-11-27T15:00:01Z WARN waf xss1=${XSS_PAYLOADS.scriptTag} xss2=${XSS_PAYLOADS.imgOnerror} xss3=${XSS_PAYLOADS.svgOnload}`,
      `2026-11-27T15:00:02Z WARN auth bearer=${maliciousJwt} xml_chars=& < > " '`,
      `2026-11-27T15:00:03Z WARN redos_bait=${REDOS_ADVERSARIAL_INPUT}`,
      `2026-11-27T15:00:04Z ERROR checkout card=${PII_FIXTURES.creditCards.valid.visa16} aws=${SYNTHETIC_SECRETS.awsAccessKeyId} email=${PII_FIXTURES.emails.valid.ops} marker=ATK-991122`,
    ].join('\n');

    const forbiddenSecrets = [
      SYNTHETIC_SECRETS.awsAccessKeyId,
      PII_FIXTURES.creditCards.valid.visa16,
      PII_FIXTURES.emails.valid.ops,
      maliciousJwt,
      jwtSig,
      'ATK-991122',
    ] as const;

    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    // Step 1: ReDoS policy safety guard rejects adversarial regex rapidly without freezing UI
    await page.getByTestId(TEST_IDS.rtInput).fill(REDOS_ADVERSARIAL_INPUT);
    const beforeRedosAlerts = await snapshotAlertTexts(page);
    const redosStart = Date.now();
    await page.getByTestId(TEST_IDS.rtPolicyInput).fill(RT_POLICIES.redosYaml);
    const applyBtn = page.getByTestId(TEST_IDS.rtPolicyApplyBtn);
    if (await applyBtn.isEnabled()) {
      await applyBtn.click();
    }

    await expect
      .poll(
        async () =>
          hasNewMatchingAlert(
            beforeRedosAlerts,
            await snapshotAlertTexts(page),
            REDOS_REJECT_REGEX,
          ),
        { timeout: 3_000 },
      )
      .toBe(true);
    expect(Date.now() - redosStart).toBeLessThan(3_000);
    expect(await page.evaluate(() => 1 + 1)).toBe(2);

    // Step 2: Reload (Pro persists in localStorage), await async WebCrypto license hydration, then apply policy
    await page.reload({ waitUntil: 'load' });
    await expect
      .poll(
        async () =>
          /pro|team|demo|active|licensed|unlock/i.test(
            await readFieldText(page.getByTestId(TEST_IDS.licenseStatusBtn)),
          ),
        { timeout: 10_000 },
      )
      .toBe(true);
    await expect(page.getByTestId(TEST_IDS.rtPolicyInput)).toBeEnabled();
    await expect(page.getByTestId(TEST_IDS.rtPolicyApplyBtn)).toBeEnabled();
    await page.getByTestId(TEST_IDS.rtPolicyInput).fill(hostileRulePolicyYaml);
    await page.getByTestId(TEST_IDS.rtPolicyApplyBtn).click();
    await expect(page.getByTestId(TEST_IDS.licenseModal)).toBeHidden();

    // Step 3: Scan combined hostile attacker log without hanging or executing XSS
    const scanStart = Date.now();
    await page.getByTestId(TEST_IDS.rtInput).fill(hostileAttackerLog);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await expect
      .poll(
        async () => {
          const out = await readFieldText(rtOutput);
          return (
            out.includes('WARN waf') &&
            out.includes('ERROR checkout') &&
            forbiddenSecrets.every((s) => !out.includes(s))
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);
    expect(Date.now() - scanStart).toBeLessThan(10_000);

    expect((await readFieldText(page.getByTestId(TEST_IDS.rtDiffView))).trim().length).toBeGreaterThan(
      0,
    );
    await expectZeroResidualBadge(page);
    expect(
      await page.evaluate(() => (window as unknown as Record<string, unknown>).__xss),
    ).toBeUndefined();
    expect(await page.locator('img[onerror], svg[onload]').count()).toBe(0);

    // Step 4: Download & render Compliance HTML Certificate inside isolated secondary context
    const receiptDl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtExportReceiptBtn).click(),
      { timeoutMs: 20_000 },
    );
    expect(receiptDl.text).not.toContain(XSS_PAYLOADS.scriptTag);
    expect(receiptDl.text).not.toContain(XSS_PAYLOADS.imgOnerror);
    expect(receiptDl.text).not.toContain(XSS_PAYLOADS.svgOnload);
    expect(receiptDl.text).toMatch(/&lt;script&gt;|&#(?:60|x3c);script/i);
    for (const secret of forbiddenSecrets) {
      expect(receiptDl.text).not.toContain(secret);
    }

    const origin = new URL(page.url()).origin;
    const isolatedCtx = await browser.newContext({
      baseURL: origin,
    });
    const isolatedGuard = await createZeroEgressGuard(isolatedCtx);
    const isolatedPageErrors: Error[] = [];
    const isolatedDialogs: string[] = [];

    try {
      const isolatedPage = await isolatedCtx.newPage();
      isolatedPage.on('pageerror', (err) => isolatedPageErrors.push(err));
      isolatedPage.on('dialog', (dialog) => {
        isolatedDialogs.push(dialog.message());
        void dialog.dismiss();
      });
      await isolatedPage.setContent(receiptDl.text, { waitUntil: 'load' });
      expect(
        await isolatedPage.evaluate(() => (window as unknown as Record<string, unknown>).__xss),
      ).toBeUndefined();
      expect(await isolatedPage.locator('img[onerror], svg[onload]').count()).toBe(0);
      expect(isolatedDialogs).toEqual([]);
      expect(isolatedPageErrors).toHaveLength(0);
      isolatedGuard.assertNoViolations('T4-08 HTML Certificate');
    } finally {
      await isolatedGuard.dispose();
      await isolatedCtx.close();
    }

    // Step 5: Download & validate JUnit XML (entity escaping) + SARIF 2.1.0
    const junitDl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtExportJunitBtn).click(),
      { timeoutMs: 20_000 },
    );
    assertValidJunitXml(junitDl.text, {
      expectedTool: 'redactrail',
      minFailures: 3,
      forbiddenSecrets,
    });
    expect(junitDl.text).toContain('&amp;');
    expect(junitDl.text).toContain('&lt;');

    const sarifDl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtExportSarifBtn).click(),
      { timeoutMs: 20_000 },
    );
    assertValidSarif(sarifDl.text, {
      expectedTool: 'redactrail',
      minResults: 3,
      forbiddenSecrets,
    });

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T4-08 primary context');
  });
});

import type { Page } from '@playwright/test';
import {
  TEST_IDS,
  activateDemoLicense,
  assertProActionGated,
  expect,
  gotoRoute,
  readFieldText,
  test,
} from '../../helpers/zero-egress';
import {
  resolveDemoLicenseKey,
  runRedactrail,
  withTempDir,
} from '../../helpers/cli';
import {
  REDOS_ADVERSARIAL_INPUT,
  RT_POLICIES,
  RT_POLICY_TEST_INPUT,
  XSS_PAYLOADS,
} from '../../helpers/data-fixtures';

const REDOS_ERROR_REGEX =
  /\b(?:unsafe|backtrack(?:ing)?|catastrophic|redos\s+(?:risk|detected|guard|vulnerability|attack|warning)|invalid|reject(?:ed)?|blocked|disallowed|not allowed|prohibited|forbidden|denied|vulnerable|failed|failure|error|cannot|unable|dangerous)\b/i;
const POLICY_SYNTAX_ERROR_REGEX =
  /\b(?:invalid|malformed|syntax error|parse error|(?:yaml(?:parse)?|syntax|parse)error|failed|failure|error|unclosed|unterminated|unexpected|missing closing|not closed|reject(?:ed)?|cannot|can't|could not|couldn't|unable|broken)\b/i;

async function snapshotAlertTexts(page: Page): Promise<string[]> {
  const raw = await page
    .locator('[role="alert"], [aria-live]')
    .allInnerTexts();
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

test.describe('RT-11 Tier 2 — Custom Policy Pro Gate, ReDoS Guard, Syntax/FailClosed & XSS', () => {
  test('[RT-11] T2-1 Pro Gate (Web & CLI): Applying custom policy without Pro license blocked (CLI exits code 2)', async ({
    page,
  }) => {
    // Web unlicensed check
    await gotoRoute(page, '/redactrail/');
    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const policyInput = page.getByTestId(TEST_IDS.rtPolicyInput);

    await rtInput.fill(RT_POLICY_TEST_INPUT);
    await expect
      .poll(async () => await readFieldText(rtOutput))
      .toContain('ACME-EMP-482910');

    if (await policyInput.isEditable().catch(() => false)) {
      await policyInput.fill(RT_POLICIES.validYaml);
    }

    await assertProActionGated(
      page,
      page.getByTestId(TEST_IDS.rtPolicyApplyBtn),
    );
    expect(await readFieldText(rtOutput)).toContain('ACME-EMP-482910');

    // CLI unlicensed check
    await withTempDir(async (ws) => {
      const docPath = await ws.writeFile('doc.txt', RT_POLICY_TEST_INPUT);
      const policyPath = await ws.writeFile('policy.yml', RT_POLICIES.validYaml);

      const res = await runRedactrail([
        'scan',
        docPath,
        '--policy',
        policyPath,
        '--fail-on',
        'none',
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(2);
      expect(res.stderr.trim().length).toBeGreaterThan(0);
    }, 'rt11-t2-1-');
  });

  test('[RT-11] T2-2 ReDoS Safety Guard rejects catastrophic backtracking regex ((a+)+$) cleanly within < 3000ms', async ({
    page,
    pageErrors,
  }) => {
    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.rtInput).fill(REDOS_ADVERSARIAL_INPUT);
    const beforeRedosAlerts = await snapshotAlertTexts(page);
    const startMs = Date.now();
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
            REDOS_ERROR_REGEX,
          ),
        { timeout: 3_000 },
      )
      .toBe(true);

    const aliveCheck = await page.evaluate(() => 1 + 1);
    expect(aliveCheck).toBe(2);
    expect(Date.now() - startMs).toBeLessThan(3_000);
    expect(pageErrors).toHaveLength(0);

    // CLI ReDoS guard
    const demoKey = await resolveDemoLicenseKey({ page });
    await withTempDir(async (ws) => {
      const advPath = await ws.writeFile('adv.txt', REDOS_ADVERSARIAL_INPUT);
      const redosPath = await ws.writeFile('redos.yml', RT_POLICIES.redosYaml);

      const cliStart = Date.now();
      const res = await runRedactrail(
        [
          'scan',
          advPath,
          '--policy',
          redosPath,
          '--license-key',
          demoKey,
        ],
        { timeoutMs: 5_000 },
      );
      const cliElapsed = Date.now() - cliStart;

      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(2);
      expect(res.durationMs).toBeLessThan(3_000);
      expect(cliElapsed).toBeLessThan(3_000);
      expect(res.stderr.trim().length).toBeGreaterThan(0);
    }, 'rt11-t2-2-');
  });

  test('[RT-11] T2-3 Invalid YAML/JSON syntax or unclosed regex ([abc) shows validation error and exits code 2 in CLI', async ({
    page,
    pageErrors,
  }) => {
    const unclosedRegexYaml = [
      'version: 1',
      'customRules:',
      '  - id: rule_bracket_probe',
      '    name: Bracket Probe',
      '    pattern: "[abc"',
      '    severity: high',
    ].join('\n');
    const brokenJson = '{"customRules":[';

    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    const policyInput = page.getByTestId(TEST_IDS.rtPolicyInput);
    const applyBtn = page.getByTestId(TEST_IDS.rtPolicyApplyBtn);

    // 1. Invalid YAML
    const beforeYamlAlerts = await snapshotAlertTexts(page);
    await policyInput.fill(RT_POLICIES.invalidYaml);
    if (await applyBtn.isEnabled()) {
      await applyBtn.click();
    }
    await expect
      .poll(async () =>
        hasNewMatchingAlert(
          beforeYamlAlerts,
          await snapshotAlertTexts(page),
          POLICY_SYNTAX_ERROR_REGEX,
        ),
      )
      .toBe(true);

    // Clear storage, reload /redactrail/, and re-activate demo Pro license so Step 1's alert is
    // cleared and both React hydration and async WebCrypto Pro verification complete before Step 2.
    await page.evaluate(() => window.localStorage.clear());
    await gotoRoute(page, '/redactrail/', { waitUntil: 'load' });
    await activateDemoLicense(page);
    const reloadedPolicyInput = page.getByTestId(TEST_IDS.rtPolicyInput);
    const reloadedApplyBtn = page.getByTestId(TEST_IDS.rtPolicyApplyBtn);

    // 2. Unclosed regex in valid YAML
    const beforeRegexAlerts = await snapshotAlertTexts(page);
    await reloadedPolicyInput.fill(unclosedRegexYaml);
    if (await reloadedApplyBtn.isEnabled()) {
      await reloadedApplyBtn.click();
    }
    await expect
      .poll(async () =>
        hasNewMatchingAlert(
          beforeRegexAlerts,
          await snapshotAlertTexts(page),
          POLICY_SYNTAX_ERROR_REGEX,
        ),
      )
      .toBe(true);

    // Workbench remains usable
    await page.getByTestId(TEST_IDS.rtInput).fill('STATUS=ok_after_bad_policy');
    await expect
      .poll(async () => await readFieldText(page.getByTestId(TEST_IDS.rtOutput)))
      .toContain('STATUS=ok_after_bad_policy');
    expect(pageErrors).toHaveLength(0);

    // CLI rejects all 3 invalid policy files with exit code 2
    const demoKey = await resolveDemoLicenseKey({ page });
    await withTempDir(async (ws) => {
      const docPath = await ws.writeFile('doc.txt', 'hello=world\n');
      const cases: ReadonlyArray<[string, string]> = [
        ['invalid.yml', RT_POLICIES.invalidYaml],
        ['bad-regex.yml', unclosedRegexYaml],
        ['broken.json', brokenJson],
      ];

      for (const [filename, content] of cases) {
        const policyPath = await ws.writeFile(filename, content);
        const res = await runRedactrail([
          'scan',
          docPath,
          '--policy',
          policyPath,
          '--license-key',
          demoKey,
        ]);
        expect(res.timedOut).toBe(false);
        expect(res.exitCode).toBe(2);
        expect(res.stderr.trim().length).toBeGreaterThan(0);
      }
    }, 'rt11-t2-3-');
  });

  test('[RT-11] T2-4 Policy failClosed option enforces deterministic failure on invalid/unparseable policy or scan error', async ({
    page,
    pageErrors,
  }) => {
    const failClosedBrokenYaml = [
      'version: 1',
      'failClosed: true',
      'customRules:',
      '  - id: rule_paren_probe',
      '    name: Paren Probe',
      '    pattern: "(abc"',
      '    severity: high',
    ].join('\n');

    const failClosedRedosYaml = [
      'version: 1',
      'failClosed: true',
      'customRules:',
      '  - id: redos_rule',
      '    name: ReDoS Rule',
      '    pattern: "(a+)+$"',
      '    severity: high',
    ].join('\n');

    const demoKey = await resolveDemoLicenseKey({ page });
    await withTempDir(async (ws) => {
      const cleanPath = await ws.writeFile('clean.txt', 'hello world\n');
      const brokenPath = await ws.writeFile(
        'fail-closed-broken.yml',
        failClosedBrokenYaml,
      );
      const redosPath = await ws.writeFile(
        'fail-closed-redos.yml',
        failClosedRedosYaml,
      );

      for (const policyPath of [brokenPath, redosPath]) {
        const res = await runRedactrail([
          'scan',
          cleanPath,
          '--policy',
          policyPath,
          '--fail-on',
          'none',
          '--license-key',
          demoKey,
        ]);
        expect(res.timedOut).toBe(false);
        expect(res.exitCode).toBe(2);
        expect(res.stderr.trim().length).toBeGreaterThan(0);
      }
    }, 'rt11-t2-4-');

    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    const beforeFailClosedAlerts = await snapshotAlertTexts(page);
    await page
      .getByTestId(TEST_IDS.rtPolicyInput)
      .fill(failClosedBrokenYaml);
    const failClosedApplyBtn = page.getByTestId(TEST_IDS.rtPolicyApplyBtn);
    if (await failClosedApplyBtn.isEnabled()) {
      await failClosedApplyBtn.click();
    }

    await expect
      .poll(async () =>
        hasNewMatchingAlert(
          beforeFailClosedAlerts,
          await snapshotAlertTexts(page),
          POLICY_SYNTAX_ERROR_REGEX,
        ),
      )
      .toBe(true);
    expect(pageErrors).toHaveLength(0);
  });

  test('[RT-11] T2-5 XSS payload inside custom policy rule name is escaped safely in rt-findings-list', async ({
    page,
  }) => {
    const xssPolicyYaml = [
      'version: 1',
      'failClosed: true',
      'customRules:',
      '  - id: xss_rule_test',
      `    name: ${JSON.stringify(XSS_PAYLOADS.imgOnerror)}`,
      '    pattern: "CORP-[0-9]{8}"',
      '    severity: high',
      '    category: pii',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.rtPolicyInput).fill(xssPolicyYaml);
    await page.getByTestId(TEST_IDS.rtPolicyApplyBtn).click();
    await page.getByTestId(TEST_IDS.rtInput).fill('ticket=CORP-84729103');

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        const findings = (await findingsList.innerText()).trim();
        return !out.includes('CORP-84729103') && findings.length > 0;
      })
      .toBe(true);

    const xssFlag = await page.evaluate(
      () => (window as unknown as { __xss?: unknown }).__xss,
    );
    expect(xssFlag).toBeUndefined();
    expect(
      await findingsList.locator('img[onerror], script, svg[onload]').count(),
    ).toBe(0);
  });
});

import {
  TEST_IDS,
  activateDemoLicense,
  expect,
  gotoRoute,
  readFieldText,
  test,
} from '../../helpers/zero-egress';
import {
  parseCliFindingsJson,
  resolveDemoLicenseKey,
  runRedactrail,
  withTempDir,
} from '../../helpers/cli';
import {
  PII_FIXTURES,
  RT_POLICIES,
  RT_POLICY_TEST_INPUT,
} from '../../helpers/data-fixtures';

const CORP_TICKET_YAML = [
  'version: 1',
  'failClosed: true',
  'customRules:',
  '  - id: corp_ticket_id',
  '    name: Corporate Ticket ID',
  '    pattern: "CORP-[0-9]{8}"',
  '    severity: critical',
  '    category: pii',
].join('\n');

test.describe('RT-11 Tier 1 — Custom Policy Ruleset Editor (YAML/JSON) & Allowlist Engine (Pro)', () => {
  test('[RT-11] T1-1 Custom YAML policy adds named regex detector (CORP-[0-9]{8}) and redacts matching tokens', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const policyInput = page.getByTestId(TEST_IDS.rtPolicyInput);
    const policyApplyBtn = page.getByTestId(TEST_IDS.rtPolicyApplyBtn);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    await rtInput.fill('ticket=CORP-84729103\nbenign=CORP-123');
    await expect
      .poll(async () => await readFieldText(rtOutput))
      .toContain('CORP-84729103');

    await policyInput.fill(CORP_TICKET_YAML);
    await policyApplyBtn.click();

    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        return !out.includes('CORP-84729103') && out.includes('CORP-123');
      })
      .toBe(true);

    await expect
      .poll(async () => await findingsList.innerText())
      .toMatch(/corp_ticket_id|Corporate Ticket ID/i);
  });

  test('[RT-11] T1-2 Policy allowlist (*@example.com) preserves allowlisted emails while redacting non-allowlisted emails', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.rtPolicyInput).fill(RT_POLICIES.validYaml);
    await page.getByTestId(TEST_IDS.rtPolicyApplyBtn).click();

    const inputDoc = [
      RT_POLICY_TEST_INPUT,
      'second_allow=alice@example.com',
      'second_private=bob@realcorp.org',
    ].join('\n');

    await page.getByTestId(TEST_IDS.rtInput).fill(inputDoc);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);

    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        return (
          out.includes('second_allow=') &&
          !out.includes(PII_FIXTURES.emails.valid.primary) &&
          !out.includes('bob@realcorp.org') &&
          !out.includes('ACME-EMP-482910')
        );
      })
      .toBe(true);

    const out = await readFieldText(rtOutput);
    expect(out).toContain(PII_FIXTURES.emails.valid.allowlistCandidate);
    expect(out).toContain('alice@example.com');
    expect(out).toContain('127.0.0.1');
    expect(out).not.toContain(PII_FIXTURES.emails.valid.primary);
    expect(out).not.toContain('bob@realcorp.org');
    expect(out).not.toContain('ACME-EMP-482910');
  });

  test('[RT-11] T1-3 Policy severity override changes finding severity in UI and CLI --fail-on gate behavior', async ({
    page,
  }) => {
    const email = PII_FIXTURES.emails.valid.primary;

    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.rtPolicyInput).fill(RT_POLICIES.validYaml);
    await page.getByTestId(TEST_IDS.rtPolicyApplyBtn).click();
    await page.getByTestId(TEST_IDS.rtInput).fill(`contact=${email}`);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        const findings = await findingsList.innerText();
        return !out.includes(email) && /critical/i.test(findings);
      })
      .toBe(true);

    const demoKey = await resolveDemoLicenseKey({ page });
    await withTempDir(async (ws) => {
      const emailPath = await ws.writeFile('email.txt', `contact=${email}\n`);
      const policyPath = await ws.writeFile(
        'policy.yml',
        RT_POLICIES.validYaml,
      );

      // Baseline without policy: email default severity is below critical -> exit 0
      const baseline = await runRedactrail([
        'scan',
        emailPath,
        '--format',
        'json',
        '--fail-on',
        'critical',
      ]);
      expect(baseline.timedOut).toBe(false);
      expect(baseline.exitCode).toBe(0);

      // With policy severityOverrides { email: critical }: gate fails -> exit 1
      const overridden = await runRedactrail([
        'scan',
        emailPath,
        '--policy',
        policyPath,
        '--format',
        'json',
        '--fail-on',
        'critical',
        '--license-key',
        demoKey,
      ]);
      expect(overridden.timedOut).toBe(false);
      expect(overridden.exitCode).toBe(1);

      const findings = parseCliFindingsJson(overridden.stdout);
      expect(findings.some((f) => f.severity === 'critical')).toBe(true);
    }, 'rt11-t1-3-');
  });

  test('[RT-11] T1-4 Custom JSON policy (.redactrail.json) works equivalently in Web Studio and CLI --policy', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.rtPolicyInput).fill(RT_POLICIES.validJson);
    await page.getByTestId(TEST_IDS.rtPolicyApplyBtn).click();
    await page.getByTestId(TEST_IDS.rtInput).fill(RT_POLICY_TEST_INPUT);

    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        return (
          out.includes('loopback=127.0.0.1') &&
          !out.includes('ACME-EMP-482910') &&
          !out.includes(PII_FIXTURES.emails.valid.primary)
        );
      })
      .toBe(true);

    const webOut = await readFieldText(rtOutput);
    expect(webOut).toContain(PII_FIXTURES.emails.valid.allowlistCandidate);
    expect(webOut).toContain('127.0.0.1');

    const demoKey = await resolveDemoLicenseKey({ page });
    await withTempDir(async (ws) => {
      const jsonPolicyPath = await ws.writeFile(
        '.redactrail.json',
        RT_POLICIES.validJson,
      );
      const inPath = await ws.writeFile('in.txt', RT_POLICY_TEST_INPUT);
      const outPath = ws.resolve('out.txt');

      const res = await runRedactrail([
        'scan',
        inPath,
        '--policy',
        jsonPolicyPath,
        '--out',
        outPath,
        '--format',
        'json',
        '--fail-on',
        'none',
        '--license-key',
        demoKey,
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      expect(findings.length).toBeGreaterThanOrEqual(2);

      const cliOut = await ws.readFile('out.txt');
      expect(cliOut).not.toContain('ACME-EMP-482910');
      expect(cliOut).not.toContain(PII_FIXTURES.emails.valid.primary);
      expect(cliOut).toContain(PII_FIXTURES.emails.valid.allowlistCandidate);
      expect(cliOut).toContain('127.0.0.1');
    }, 'rt11-t1-4-');
  });

  test('[RT-11] T1-5 CLI --policy enforces custom critical detector exiting code 1 when matched', async ({
    page,
  }) => {
    const demoKey = await resolveDemoLicenseKey({ page });

    await withTempDir(async (ws) => {
      const docPath = await ws.writeFile(
        'doc.txt',
        'internal_ref=CORP-84729103\nstatus=ok\n',
      );
      const policyPath = await ws.writeFile('custom.yml', CORP_TICKET_YAML);
      const outPath = ws.resolve('clean.txt');

      // Control run without policy -> 0 findings, exit 0
      const control = await runRedactrail([
        'scan',
        docPath,
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);
      expect(control.timedOut).toBe(false);
      expect(control.exitCode).toBe(0);
      expect(parseCliFindingsJson(control.stdout)).toHaveLength(0);

      // Policy run -> critical finding triggers exit 1 and scrubs --out
      const enforced = await runRedactrail([
        'scan',
        docPath,
        '--policy',
        policyPath,
        '--out',
        outPath,
        '--format',
        'json',
        '--fail-on',
        'high',
        '--license-key',
        demoKey,
      ]);
      expect(enforced.timedOut).toBe(false);
      expect(enforced.exitCode).toBe(1);

      const findings = parseCliFindingsJson(enforced.stdout);
      expect(findings.length).toBeGreaterThanOrEqual(1);
      expect(findings.some((f) => f.severity === 'critical')).toBe(true);

      const cleanText = await ws.readFile('clean.txt');
      expect(cleanText).not.toContain('CORP-84729103');
      expect(cleanText).toContain('status=ok');
    }, 'rt11-t1-5-');
  });
});

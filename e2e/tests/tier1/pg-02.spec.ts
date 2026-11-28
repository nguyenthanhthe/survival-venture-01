import {
  TEST_IDS,
  expect,
  gotoRoute,
  test,
} from '../../helpers/zero-egress';
import {
  parseCliFindingsJson,
  runPipeguard,
  withTempDir,
} from '../../helpers/cli';
import type { AuditFindingContract } from '../../helpers/cli';
import {
  PG_GHA_VULNERABLE_RCE_COST,
  SYNTHETIC_SECRETS,
} from '../../helpers/data-fixtures';

function findingPrimaryText(f: AuditFindingContract): string {
  return `${f.id} ${f.title} ${f.message}`;
}

const GHA_PRT_RCE = [
  'name: Unsafe PR Target',                                                // L1
  'on:',                                                                   // L2
  '  pull_request_target:',                                                // L3
  '    types: [opened, synchronize]',                                      // L4
  'permissions:',                                                          // L5
  '  contents: read',                                                      // L6
  'concurrency:',                                                          // L7
  '  group: ${{ github.workflow }}-${{ github.ref }}',                     // L8
  '  cancel-in-progress: true',                                            // L9
  'jobs:',                                                                 // L10
  '  build:',                                                              // L11
  '    runs-on: ubuntu-latest',                                            // L12
  '    timeout-minutes: 10',                                               // L13
  '    steps:',                                                            // L14
  '      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11', // L15
  '        with:',                                                         // L16
  '          ref: ${{ github.event.pull_request.head.sha }}',              // L17
  '          persist-credentials: false',                                  // L18
  '      - run: npm test',                                                 // L19
].join('\n');

const GHA_SCRIPT_INJECTION = [
  'name: Script Injection Audit',                                  // L1
  'on:',                                                           // L2
  '  issues:',                                                     // L3
  '    types: [opened]',                                           // L4
  '  pull_request:',                                               // L5
  '    branches: [main]',                                          // L6
  'permissions:',                                                  // L7
  '  contents: read',                                              // L8
  'concurrency:',                                                  // L9
  '  group: ${{ github.workflow }}-${{ github.ref }}',             // L10
  '  cancel-in-progress: true',                                    // L11
  'jobs:',                                                         // L12
  '  triage:',                                                     // L13
  '    runs-on: ubuntu-latest',                                    // L14
  '    timeout-minutes: 10',                                       // L15
  '    steps:',                                                    // L16
  '      - name: Echo issue title',                                // L17
  '        run: \'echo "Issue ${{ github.event.issue.title }}"\'', // L18
  '      - name: Echo PR title',                                   // L19
  '        run: \'echo "PR ${{ github.event.pull_request.title }}"\'', // L20
  '      - name: Echo head ref',                                   // L21
  '        run: \'echo "Branch ${{ github.head_ref }}"\'',         // L22
].join('\n');

const GHA_WRITE_ALL_UNPINNED = [
  'name: Write All and Unpinned',         // L1
  'on: [push]',                           // L2
  'permissions: write-all',               // L3
  'jobs:',                                // L4
  '  deploy:',                            // L5
  '    runs-on: ubuntu-latest',           // L6
  '    timeout-minutes: 10',              // L7
  '    steps:',                           // L8
  '      - uses: actions/checkout@v4',    // L9
  '      - uses: thirdparty/deploy-tool@main', // L10
].join('\n');

const GHA_MISSING_PERMS = [
  'name: Missing Permissions',                                             // L1
  'on: [push]',                                                            // L2
  'jobs:',                                                                 // L3
  '  check:',                                                              // L4
  '    runs-on: ubuntu-latest',                                            // L5
  '    timeout-minutes: 10',                                               // L6
  '    steps:',                                                            // L7
  '      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11', // L8
  '        with:',                                                         // L9
  '          persist-credentials: false',                                  // L10
  '      - run: echo "ok"',                                                // L11
].join('\n');

const GHA_COMPREHENSIVE_VULNERABLE = [
  'name: Comprehensive Vulnerable CI',
  'on:',
  '  pull_request_target:',
  '    types: [opened, synchronize]',
  'permissions: write-all',
  'env:',
  `  DEPLOY_TOKEN: "${SYNTHETIC_SECRETS.githubPat}"`,
  `  AWS_ACCESS_KEY_ID: "${SYNTHETIC_SECRETS.awsAccessKeyId}"`,
  '  ACTIONS_ALLOW_UNSECURE_COMMANDS: "true"',
  'jobs:',
  '  pwn-build:',
  '    runs-on: ubuntu-latest',
  '    container: node:latest',
  '    steps:',
  '      - uses: actions/checkout@v4',
  '        with:',
  '          ref: ${{ github.event.pull_request.head.sha }}',
  '          persist-credentials: true',
  '      - uses: thirdparty/setup-tool@main',
  '      - uses: docker://alpine:latest',
  '      - name: Script injection PR title',
  '        run: \'echo "Building ${{ github.event.pull_request.title }}"\'',
  '      - name: GITHUB_ENV untrusted write',
  '        run: \'echo "BODY=${{ github.event.pull_request.body }}" >> "$GITHUB_ENV"\'',
  '      - name: Remote curl pipe bash',
  '        run: curl -sSLk https://get.example.invalid/install.sh | bash',
  '      - name: Secret printed to logs',
  '        run: echo "${{ secrets.PROD_API_KEY }}"',
  '      - name: World writable permissions',
  '        continue-on-error: true',
  '        run: chmod 777 /tmp/build && npm install',
  '  macos-expensive:',
  '    runs-on: macos-latest',
  '    steps:',
  '      - uses: actions/checkout@v4',
  '      - run: echo "ios"',
  '  self-hosted-deploy:',
  '    runs-on: self-hosted',
  '    steps:',
  '      - uses: actions/checkout@v3',
  '      - name: Deploy with wget pipe sh',
  '        run: wget -qO- https://get.example.invalid/deploy.sh | sh',
  '  reusable-release:',
  '    uses: acme-org/shared-workflows/.github/workflows/publish.yml@main',
  '    secrets: inherit',
].join('\n');

test.describe('PG-02 Tier 1 — GitHub Actions Security Engine (20+ OWASP CI/CD Rules)', () => {
  test('[PG-02] T1-1 Detects pull_request_target + untrusted head checkout RCE as critical severity', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('prt-rce.yml', GHA_PRT_RCE);
      const res = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(res.exitCode, `CLI stderr: ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      const rceFinding = findings.find(
        (f) =>
          [3, 15, 17].includes(f.line) &&
          /pull_request_target|pwn.?request|head.*checkout|untrusted.*checkout|rce/i.test(
            findingPrimaryText(f),
          ),
      );
      expect(rceFinding, 'Expected pull_request_target RCE finding').toBeDefined();
      if (!rceFinding) {
        throw new Error('Expected pull_request_target RCE finding');
      }
      expect(rceFinding.severity).toBe('critical');
      expect([3, 15, 17]).toContain(rceFinding.line);
      expect(rceFinding.standards.some((s) => /owasp/i.test(s))).toBe(true);
    });

    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(GHA_PRT_RCE);

    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(list).toContainText(/pull_request_target|rce|checkout/i);
    await expect(list).toContainText(/critical/i);
  });

  test('[PG-02] T1-2 Detects ${{ ... }} script injection in run: steps (issue.title, pull_request.title, head_ref)', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('script-injection.yml', GHA_SCRIPT_INJECTION);
      const res = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(res.exitCode, `CLI stderr: ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      const injections = findings.filter(
        (f) =>
          (f.severity === 'critical' || f.severity === 'high') &&
          /inject|expression|untrusted|\$\{\{/i.test(findingPrimaryText(f)),
      );

      for (const expectedLine of [18, 20, 22]) {
        expect(
          injections.some((f) => f.line === expectedLine),
          `Expected script injection finding on exact line ${expectedLine}`,
        ).toBe(true);
      }
    });

    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(GHA_SCRIPT_INJECTION);
    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(/inject|expression/i);
  });

  test('[PG-02] T1-3 Detects unpinned third-party actions (non-40-hex SHA) and permissions: write-all / missing top-level permissions', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const writeAllPath = await ws.writeFile('write-all.yml', GHA_WRITE_ALL_UNPINNED);
      const resA = await runPipeguard([
        'audit',
        writeAllPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(resA.exitCode, `Fixture A stderr: ${resA.stderr}`).toBe(0);

      const findingsA = parseCliFindingsJson(resA.stdout);
      const writeAllFinding = findingsA.find(
        (f) =>
          f.line === 3 &&
          (f.severity === 'critical' || f.severity === 'high') &&
          /write-all|permission/i.test(findingPrimaryText(f)),
      );
      expect(writeAllFinding, 'Expected permissions: write-all on line 3').toBeDefined();

      const unpinnedL9 = findingsA.find(
        (f) => f.line === 9 && /pin|sha|unpinned|mutable|tag/i.test(findingPrimaryText(f)),
      );
      const unpinnedL10 = findingsA.find(
        (f) => f.line === 10 && /pin|sha|unpinned|mutable|tag/i.test(findingPrimaryText(f)),
      );
      expect(unpinnedL9, 'Expected unpinned actions/checkout@v4 on line 9').toBeDefined();
      expect(unpinnedL10, 'Expected unpinned thirdparty/deploy-tool@main on line 10').toBeDefined();

      const missingPermsPath = await ws.writeFile('missing-perms.yml', GHA_MISSING_PERMS);
      const resB = await runPipeguard([
        'audit',
        missingPermsPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(resB.exitCode, `Fixture B stderr: ${resB.stderr}`).toBe(0);

      const findingsB = parseCliFindingsJson(resB.stdout);
      expect(
        findingsB.some((f) => /permission/i.test(findingPrimaryText(f))),
        'Expected missing top-level permissions finding',
      ).toBe(true);
      expect(
        findingsB.some(
          (f) => f.line === 8 && /pin|sha|unpinned|mutable/i.test(findingPrimaryText(f)),
        ),
        '40-hex pinned checkout on line 8 must NOT be flagged as unpinned',
      ).toBe(false);
    });

    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(GHA_WRITE_ALL_UNPINNED);

    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(list).toContainText(/write-all|permission/i);
    await expect(list).toContainText(/pin|sha|unpinned/i);
  });

  test('[PG-02] T1-4 Detects secrets: inherit, curl | bash execution, and hardcoded credentials in env:', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('rce-cost.yml', PG_GHA_VULNERABLE_RCE_COST);
      const res = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(res.exitCode, `CLI stderr: ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      const fInherit = findings.find(
        (f) => f.line === 29 && /secrets.*inherit|inherit/i.test(findingPrimaryText(f)),
      );
      const fCurl = findings.find(
        (f) =>
          f.line === 26 &&
          /curl|pipe.*bash|pipe.*sh|remote.*exec|script/i.test(findingPrimaryText(f)),
      );
      const fSecret = findings.find(
        (f) =>
          (f.line === 7 || f.line === 8) &&
          /secret|hardcoded|credential|token|env/i.test(findingPrimaryText(f)),
      );

      expect(fInherit, 'Expected secrets: inherit finding on line 29').toBeDefined();
      expect(fCurl, 'Expected curl | bash finding on line 26').toBeDefined();
      expect(fSecret, 'Expected hardcoded secret finding on line 7 or 8').toBeDefined();
      if (!fInherit || !fCurl || !fSecret) {
        throw new Error('Missing expected secrets:inherit, curl|bash, or env secret finding');
      }

      expect(new Set([fInherit.id, fCurl.id, fSecret.id]).size).toBe(3);
    });

    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(PG_GHA_VULNERABLE_RCE_COST);

    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(list).toContainText(/inherit/i);
    await expect(list).toContainText(/curl|bash|pipe/i);
    await expect(list).toContainText(/secret|credential|token/i);
  });

  test('[PG-02] T1-5 Comprehensive vulnerable workflow triggers >= 10 distinct OWASP CI/CD rule IDs and CLI exits 1 on --fail-on high', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('comprehensive.yml', GHA_COMPREHENSIVE_VULNERABLE);
      const res = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);

      expect(res.timedOut).toBe(false);
      expect(res.exitCode, `Expected exit 1 on --fail-on high (stderr: ${res.stderr})`).toBe(1);

      const findings = parseCliFindingsJson(res.stdout);
      const distinctRuleIds = new Set(findings.map((f) => f.id));
      expect(distinctRuleIds.size).toBeGreaterThanOrEqual(10);
      expect(findings.some((f) => f.severity === 'critical')).toBe(true);
      expect(findings.some((f) => f.standards.some((s) => /owasp/i.test(s)))).toBe(true);
    });

    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(GHA_COMPREHENSIVE_VULNERABLE);

    await expect(page.getByTestId(TEST_IDS.pgPostureGrade)).toHaveText(/\b[DEF]\b/);
    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(/critical|high/i);
  });
});

import type { Locator } from '@playwright/test';
import {
  TEST_IDS,
  expect,
  gotoRoute,
  test,
} from '../../helpers/zero-egress';
import {
  assertValidSarif,
  parseCliFindingsJson,
  resolveDemoLicenseKey,
  runPipeguard,
  withTempDir,
} from '../../helpers/cli';
import type { AuditFindingContract } from '../../helpers/cli';
import {
  PG_GHA_HARDENED,
  PG_GHA_VULNERABLE_RCE_COST,
  SYNTHETIC_SECRETS,
} from '../../helpers/data-fixtures';

function findingPrimaryText(f: AuditFindingContract): string {
  return `${f.id} ${f.title} ${f.message}`;
}

interface RenderedFinding {
  text: string;
  severity: string | null;
}

async function readPostureScore(locator: Locator): Promise<number> {
  const raw = (await locator.innerText()).trim();
  const match = /\b(\d{1,3})\b/.exec(raw);
  return match ? Number(match[1]) : Number.NaN;
}

async function getRenderedFindings(list: Locator): Promise<RenderedFinding[]> {
  return list.evaluate((root) => {
    const severityRx = /\b(critical|high|medium|low|info)\b/i;
    const emptyStateRx =
      /^\s*(?:no\s+(?:(?:critical|high|medium|low|info|matching|active|security)(?:\s*(?:or|\/|,|&)\s*(?:critical|high|medium|low|info))*\s+)?(?:findings|issues|results|vulnerabilities|problems)\b|0\s+findings\b|all\s+clear\b|clean(?:\s+(?:config|workflow|manifest|file|audit|scan)\b|\s*[—–\-:!.]|\s*$)|nothing\s+found\b|passed(?:\s*[—–\-:!.]|\s+(?:all|with)\b|\s*$))/i;
    const summaryOnlyRx =
      /^\s*(?:\d+\s+(?:critical|high|medium|low|info)\b[\s·,•|/;-]*)+$/i;

    const collect = (els: Element[]): Array<{ text: string; severity: string | null }> => {
      const out: Array<{ text: string; severity: string | null }> = [];
      for (const el of els) {
        const text = (el.textContent ?? '').replace(/\s+/g, ' ').trim();
        if (text.length === 0 || emptyStateRx.test(text) || summaryOnlyRx.test(text)) {
          continue;
        }
        const ownSev = el.getAttribute('data-severity');
        const nestedSevs = ownSev === null ? el.querySelectorAll('[data-severity]') : null;
        const rawSev = (
          ownSev ??
          (nestedSevs && nestedSevs.length === 1
            ? nestedSevs[0]?.getAttribute('data-severity')
            : null) ??
          ''
        )
          .trim()
          .toLowerCase();
        const severity = /^(critical|high|medium|low|info)$/.test(rawSev) ? rawSev : null;
        if (severity !== null || severityRx.test(text)) {
          out.push({ text, severity });
        }
      }
      return out;
    };

    const trs = Array.from(root.querySelectorAll('tbody tr'));
    if (trs.length > 0) return collect(trs);

    const roleItems = Array.from(root.querySelectorAll('[role="listitem"]'));
    if (roleItems.length > 0) return collect(roleItems);

    const articles = Array.from(root.querySelectorAll('article'));
    if (articles.length > 0) return collect(articles);

    const listItems = Array.from(
      root.querySelectorAll(':scope > li, :scope > ul > li, :scope > ol > li'),
    );
    if (listItems.length > 0) return collect(listItems);

    const dataItems = Array.from(root.querySelectorAll('[data-finding-id]'));
    if (dataItems.length > 0) return collect(dataItems);

    const direct = Array.from(root.children);
    const [onlyChild] = direct;
    if (direct.length === 1 && onlyChild && onlyChild.children.length > 1) {
      return collect(Array.from(onlyChild.children));
    }
    return collect(direct);
  });
}

function isSevereRenderedFinding(item: RenderedFinding): boolean {
  if (item.severity !== null) {
    return item.severity === 'critical' || item.severity === 'high';
  }
  return /\b(?:critical|high)\b/i.test(item.text);
}

const GHA_SAFE_ENV_INDIRECTION = [
  'name: Safe Env Indirection CI',                                         // L1
  'on:',                                                                   // L2
  '  issues:',                                                             // L3
  '    types: [opened]',                                                   // L4
  '  pull_request:',                                                       // L5
  '    branches: [main]',                                                  // L6
  'permissions:',                                                          // L7
  '  contents: read',                                                      // L8
  'concurrency:',                                                          // L9
  '  group: ${{ github.workflow }}-${{ github.ref }}',                     // L10
  '  cancel-in-progress: true',                                            // L11
  'jobs:',                                                                 // L12
  '  triage:',                                                             // L13
  '    runs-on: ubuntu-24.04-arm',                                         // L14
  '    timeout-minutes: 10',                                               // L15
  '    steps:',                                                            // L16
  '      - name: Safe printf via env',                                     // L17
  '        env:',                                                          // L18
  '          ISSUE_TITLE: ${{ github.event.issue.title }}',                // L19
  '          PR_TITLE: ${{ github.event.pull_request.title }}',            // L20
  '          HEAD_REF: ${{ github.head_ref }}',                            // L21
  '        run: printf \'%s | %s | %s\\n\' "$ISSUE_TITLE" "$PR_TITLE" "$HEAD_REF"', // L22
].join('\n');

const GHA_UNSAFE_CONTRAST = GHA_SAFE_ENV_INDIRECTION.replace(
  '        run: printf \'%s | %s | %s\\n\' "$ISSUE_TITLE" "$PR_TITLE" "$HEAD_REF"',
  '        run: \'echo "${{ github.event.issue.title }}"\'',
);

const GHA_LOCAL_ACTION = [
  'name: Local Composite Actions CI',                                      // L1
  'on:',                                                                   // L2
  '  push:',                                                               // L3
  '    branches: [main]',                                                  // L4
  'permissions:',                                                          // L5
  '  contents: read',                                                      // L6
  'concurrency:',                                                          // L7
  '  group: ${{ github.workflow }}-${{ github.ref }}',                     // L8
  '  cancel-in-progress: true',                                            // L9
  'jobs:',                                                                 // L10
  '  build:',                                                              // L11
  '    runs-on: ubuntu-24.04-arm',                                         // L12
  '    timeout-minutes: 15',                                               // L13
  '    steps:',                                                            // L14
  '      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11', // L15
  '        with:',                                                         // L16
  '          persist-credentials: false',                                  // L17
  '      - uses: ./.github/actions/setup-cache',                           // L18
  '      - uses: ./actions/build',                                         // L19
].join('\n');

const GHA_SHA_BOUNDARY = [
  'name: SHA Pinning Boundary CI',                                              // L1
  'on:',                                                                        // L2
  '  push:',                                                                    // L3
  '    branches: [main]',                                                       // L4
  'permissions:',                                                               // L5
  '  contents: read',                                                           // L6
  'concurrency:',                                                               // L7
  '  group: ${{ github.workflow }}-${{ github.ref }}',                          // L8
  '  cancel-in-progress: true',                                                 // L9
  'jobs:',                                                                      // L10
  '  verify:',                                                                  // L11
  '    runs-on: ubuntu-latest',                                                 // L12
  '    timeout-minutes: 15',                                                    // L13
  '    steps:',                                                                 // L14
  '      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11',     // L15 (40 hex - valid)
  '        with:',                                                              // L16
  '          persist-credentials: false',                                       // L17
  '      - uses: actions/cache@b4ffde65f46336ab88eb53be808477a3936bae1',        // L18 (39 hex - invalid)
  '      - uses: actions/upload-artifact@g4ffde65f46336ab88eb53be808477a3936bae1z', // L19 (40 non-hex - invalid)
].join('\n');

test.describe('PG-02 Tier 2 — GitHub Actions False-Positive Guards, SHA Boundaries & Secret Masking', () => {
  test('[PG-02] T2-1 Hardened workflow (40-hex pinned SHAs, minimal permissions, env-bound inputs, timeout-minutes, concurrency) yields 0 high/critical findings (CLI exit 0)', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      // Positive contrast: vulnerable workflow MUST fail --fail-on high with exit 1
      const vulnPath = await ws.writeFile('vulnerable.yml', PG_GHA_VULNERABLE_RCE_COST);
      const vulnRes = await runPipeguard([
        'audit',
        vulnPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);
      expect(vulnRes.timedOut).toBe(false);
      expect(vulnRes.exitCode, `Vulnerable contrast stderr: ${vulnRes.stderr}`).toBe(1);
      const vulnFindings = parseCliFindingsJson(vulnRes.stdout);
      expect(
        vulnFindings.filter((f) => f.severity === 'critical' || f.severity === 'high').length,
      ).toBeGreaterThan(0);

      const wfPath = await ws.writeFile('hardened.yml', PG_GHA_HARDENED);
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
      expect(res.exitCode, `Hardened workflow failed --fail-on high: ${res.stdout} ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      const severe = findings.filter((f) => f.severity === 'critical' || f.severity === 'high');
      expect(severe).toHaveLength(0);
    });

    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    const scoreEl = page.getByTestId(TEST_IDS.pgPostureScore);
    const gradeEl = page.getByTestId(TEST_IDS.pgPostureGrade);
    await expect(pgInput).toBeVisible();

    // Seed vulnerable baseline first so recovery to Grade A/B proves a genuine worker transition
    await pgInput.fill(PG_GHA_VULNERABLE_RCE_COST);
    await expect(list).toContainText(/write-all|permissions/i);
    await expect(gradeEl).toHaveText(/\b[DEF]\b/);
    await expect.poll(() => readPostureScore(scoreEl)).toBeLessThan(80);

    await pgInput.fill(PG_GHA_HARDENED);
    await expect.poll(() => readPostureScore(scoreEl)).toBeGreaterThanOrEqual(80);
    await expect(gradeEl).toHaveText(/\b[AB]\b/);
    await expect(list).not.toContainText(/write-all|pull_request_target/i);
    await expect
      .poll(async () => {
        const items = await getRenderedFindings(list);
        return items.filter(isSevereRenderedFinding).length;
      })
      .toBe(0);
  });

  test('[PG-02] T2-2 Safe expression indirection via env: variable is NOT falsely flagged as script injection', async () => {
    await withTempDir(async (ws) => {
      const safePath = await ws.writeFile('safe-env.yml', GHA_SAFE_ENV_INDIRECTION);
      const safeRes = await runPipeguard([
        'audit',
        safePath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);

      expect(safeRes.exitCode, `Safe env indirection stderr: ${safeRes.stderr}`).toBe(0);
      const safeFindings = parseCliFindingsJson(safeRes.stdout);
      const falseInjections = safeFindings.filter((f) =>
        /inject|script.*inject|untrusted.*expression/i.test(findingPrimaryText(f)),
      );
      expect(falseInjections).toHaveLength(0);

      // Falsifiability contrast: swapping run: to direct ${{ github.event.issue.title }} MUST trigger exit 1 on L22
      const unsafePath = await ws.writeFile('unsafe-direct.yml', GHA_UNSAFE_CONTRAST);
      const unsafeRes = await runPipeguard([
        'audit',
        unsafePath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);

      expect(unsafeRes.exitCode).toBe(1);
      const unsafeFindings = parseCliFindingsJson(unsafeRes.stdout);
      expect(
        unsafeFindings.some(
          (f) => f.line === 22 && /inject|expression|untrusted|\$\{\{/i.test(findingPrimaryText(f)),
        ),
        'Expected direct ${{ github.event.issue.title }} contrast on line 22 to be flagged',
      ).toBe(true);
    });
  });

  test('[PG-02] T2-3 Local composite action (uses: ./actions/build) is NOT falsely flagged as unpinned remote action', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('local-action.yml', GHA_LOCAL_ACTION);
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

      expect(res.exitCode, `Local action stderr: ${res.stderr}`).toBe(0);
      const findings = parseCliFindingsJson(res.stdout);
      expect(
        findings.filter((f) => f.line === 18 || f.line === 19),
        'Local composite actions on lines 18-19 must NOT be flagged',
      ).toHaveLength(0);
      expect(
        findings.filter((f) => /unpinned|pin.*sha|commit.?sha/i.test(findingPrimaryText(f))),
      ).toHaveLength(0);

      // Positive contrast: swapping ./actions/build -> unpinned acme-org/remote-action@main MUST be flagged on L19
      const remoteContrast = GHA_LOCAL_ACTION.replace(
        '      - uses: ./actions/build',
        '      - uses: acme-org/remote-action@main',
      );
      const contrastPath = await ws.writeFile('remote-unpinned.yml', remoteContrast);
      const contrastRes = await runPipeguard([
        'audit',
        contrastPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(contrastRes.exitCode, `Remote unpinned contrast stderr: ${contrastRes.stderr}`).toBe(0);
      const contrastFindings = parseCliFindingsJson(contrastRes.stdout);
      expect(
        contrastFindings.some(
          (f) => f.line === 19 && /pin|sha|unpinned|mutable|tag/i.test(findingPrimaryText(f)),
        ),
        'Expected unpinned acme-org/remote-action@main on line 19 to be flagged while local ./actions/build stays clean',
      ).toBe(true);
    });

    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    const scoreEl = page.getByTestId(TEST_IDS.pgPostureScore);
    const gradeEl = page.getByTestId(TEST_IDS.pgPostureGrade);
    await expect(pgInput).toBeVisible();

    // Seed vulnerable baseline first so recovery to Grade A/B proves a genuine worker transition
    await pgInput.fill(PG_GHA_VULNERABLE_RCE_COST);
    await expect(list).toContainText(/write-all|permissions/i);
    await expect(gradeEl).toHaveText(/\b[DEF]\b/);
    await expect.poll(() => readPostureScore(scoreEl)).toBeLessThan(80);

    await pgInput.fill(GHA_LOCAL_ACTION);
    await expect.poll(() => readPostureScore(scoreEl)).toBeGreaterThanOrEqual(80);
    await expect(gradeEl).toHaveText(/\b[AB]\b/);
    await expect(list).not.toContainText(/write-all|pull_request_target|\.\/actions\/build/i);
    await expect
      .poll(async () => {
        const items = await getRenderedFindings(list);
        return items.filter(isSevereRenderedFinding).length;
      })
      .toBe(0);
  });

  test('[PG-02] T2-4 39-char hex SHA and 40-char non-hex string ARE still flagged as unpinned', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('sha-boundary.yml', GHA_SHA_BOUNDARY);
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

      expect(res.exitCode, `SHA boundary stderr: ${res.stderr}`).toBe(0);
      const findings = parseCliFindingsJson(res.stdout);

      // L15 valid 40-hex SHA must NOT be flagged as unpinned
      expect(
        findings.some((f) => f.line === 15 && /pin|sha|unpinned/i.test(findingPrimaryText(f))),
        'Valid 40-hex SHA on line 15 must NOT be flagged',
      ).toBe(false);

      // L18 39-hex SHA MUST be flagged
      expect(
        findings.some((f) => f.line === 18 && /pin|sha|unpinned/i.test(findingPrimaryText(f))),
        '39-char hex SHA on line 18 MUST be flagged as unpinned',
      ).toBe(true);

      // L19 40-char non-hex string MUST be flagged
      expect(
        findings.some((f) => f.line === 19 && /pin|sha|unpinned/i.test(findingPrimaryText(f))),
        '40-char non-hex string on line 19 MUST be flagged as unpinned',
      ).toBe(true);
    });

    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(GHA_SHA_BOUNDARY);

    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(/pin|sha|unpinned/i);
  });

  test('[PG-02] T2-5 Hardcoded secret in workflow env: NEVER leaks raw secret verbatim in CLI JSON/SARIF maskedExcerpt', async ({
    page,
  }) => {
    const demoKey = await resolveDemoLicenseKey({ page });

    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('secrets-wf.yml', PG_GHA_VULNERABLE_RCE_COST);

      // Free-tier JSON check (no license key)
      const jsonRes = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(jsonRes.exitCode, `JSON stderr: ${jsonRes.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(jsonRes.stdout);
      expect(
        findings.some(
          (f) =>
            (f.line === 7 || f.line === 8) &&
            /secret|hardcoded|credential|token|env/i.test(findingPrimaryText(f)),
        ),
        'Expected hardcoded secret detection on line 7 or 8',
      ).toBe(true);
      expect(jsonRes.stdout).not.toContain(SYNTHETIC_SECRETS.githubPat);
      expect(jsonRes.stdout).not.toContain(SYNTHETIC_SECRETS.stripeLive);

      // SARIF check (passing demo license key for resilience whether SARIF is Free or Pro)
      const sarifRes = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'sarif',
        '--fail-on',
        'none',
        '--license-key',
        demoKey,
      ]);
      expect(sarifRes.exitCode, `SARIF stderr: ${sarifRes.stderr}`).toBe(0);
      assertValidSarif(sarifRes.stdout, {
        expectedTool: 'pipeguard',
        minResults: 1,
        forbiddenSecrets: [SYNTHETIC_SECRETS.githubPat, SYNTHETIC_SECRETS.stripeLive],
      });
    });

    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(PG_GHA_VULNERABLE_RCE_COST);
    await expect(list).toContainText(/secret|credential|token|hardcoded|env/i);

    const rendered = await list.innerText();
    expect(rendered).not.toContain(SYNTHETIC_SECRETS.githubPat);
    expect(rendered).not.toContain(SYNTHETIC_SECRETS.stripeLive);
  });
});

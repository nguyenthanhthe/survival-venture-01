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
  PG_DOCKERFILE_VULNERABLE,
  PG_GHA_VULNERABLE_RCE_COST,
  PG_MALFORMED_CONFIGS,
} from '../../helpers/data-fixtures';

function findingPrimaryText(f: AuditFindingContract): string {
  return `${f.id} ${f.title} ${f.message}`;
}

const GHA_BOM_CRLF =
  '\uFEFF' +
  [
    'name: CRLF BOM CI',                                              // L1
    'on:',                                                            // L2
    '  push:',                                                        // L3
    '    branches: [main]',                                           // L4
    'permissions: write-all',                                         // L5
    'jobs:',                                                          // L6
    '  build:',                                                       // L7
    '    runs-on: ubuntu-latest',                                     // L8
    '    steps:',                                                     // L9
    '      - uses: actions/checkout@v4',                              // L10
    '      - name: Curl pipe',                                        // L11
    '        run: curl -sSL https://get.example.invalid/x.sh | bash', // L12
  ].join('\r\n') +
  '\r\n';

const DOCKERFILE_BOM_CRLF =
  '\uFEFF' +
  [
    '# BOM + CRLF Dockerfile',      // L1
    'FROM ubuntu:latest',           // L2
    'WORKDIR /app',                 // L3
    'RUN apt-get update && \\',     // L4
    '    apt-get install -y curl',  // L5
    'RUN sudo chmod 777 /app',      // L6
    'CMD ["echo", "ok"]',           // L7
  ].join('\r\n') +
  '\r\n';

test.describe('PG-01 Tier 2 — Parser Boundary, Malformed Input, Encoding & CLI Error Gates', () => {
  test('[PG-01] T2-1 Malformed YAML syntax (bad indentation/unclosed bracket) yields graceful UI error (zero pageerror) and CLI exit code 2', async ({
    page,
    pageErrors,
  }) => {
    await withTempDir(async (ws) => {
      const brokenPath = await ws.writeFile('broken.yml', PG_MALFORMED_CONFIGS.invalidYaml);

      const explicitRes = await runPipeguard([
        'audit',
        brokenPath,
        '--type',
        'github-actions',
        '--format',
        'json',
      ]);
      expect(explicitRes.timedOut).toBe(false);
      expect(explicitRes.exitCode).toBe(2);
      expect(explicitRes.stderr.trim().length).toBeGreaterThan(0);

      const autoRes = await runPipeguard([
        'audit',
        brokenPath,
        '--type',
        'auto',
        '--format',
        'json',
      ]);
      expect(autoRes.timedOut).toBe(false);
      expect(autoRes.exitCode).toBe(2);
      expect(autoRes.stderr.trim().length).toBeGreaterThan(0);
    });

    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();

    // Seed valid vulnerable workflow first so clearing & error state prove a genuine worker transition
    await pgInput.fill(PG_GHA_VULNERABLE_RCE_COST);
    await expect(list).toContainText(/write-all|permissions/i);

    await pgInput.fill(PG_MALFORMED_CONFIGS.invalidYaml);
    await expect(pgInput).toBeVisible();
    await expect(list).not.toContainText(/write-all|permissions/i);
    await expect
      .poll(
        async () => {
          const alertText = (
            await page.locator('[role="alert"], [aria-live]').allInnerTexts()
          ).join(' ');
          const listText = await list.innerText();
          return /error|invalid|parse|syntax|malformed|failed|unexpected/i.test(
            `${alertText} ${listText}`,
          );
        },
        {
          timeout: 10_000,
          message: 'Expected graceful parse/syntax error indicator after malformed YAML input',
        },
      )
      .toBe(true);
    expect(pageErrors).toEqual([]);

    // Confirm workbench stays alive and recovers cleanly on valid workflow input
    await pgInput.fill(PG_GHA_VULNERABLE_RCE_COST);
    await expect(list).toContainText(/write-all|permissions/i);
    expect(pageErrors).toEqual([]);
  });

  test('[PG-01] T2-2 Empty input, comment-only YAML/Dockerfile, and non-config prose handle cleanly without crash', async ({
    page,
    pageErrors,
  }) => {
    await withTempDir(async (ws) => {
      // Missing file MUST exit 2
      const missingPath = ws.resolve('nonexistent-workflow.yml');
      const missingRes = await runPipeguard(['audit', missingPath, '--format', 'json']);
      expect(missingRes.timedOut).toBe(false);
      expect(missingRes.exitCode).toBe(2);
      expect(missingRes.stderr.trim().length).toBeGreaterThan(0);

      // Non-config prose MUST NOT fabricate findings (exit 0 with 0 findings OR exit 2)
      const prosePath = await ws.writeFile('notes.txt', PG_MALFORMED_CONFIGS.wrongKindText);
      const proseRes = await runPipeguard([
        'audit',
        prosePath,
        '--type',
        'auto',
        '--format',
        'json',
      ]);
      expect(proseRes.timedOut).toBe(false);
      expect([0, 2]).toContain(proseRes.exitCode);
      expect(proseRes.stderr).not.toMatch(/TypeError:|ReferenceError:|Cannot read properties/i);
      if (proseRes.exitCode === 0) {
        expect(parseCliFindingsJson(proseRes.stdout)).toHaveLength(0);
      } else {
        expect(proseRes.stderr.trim().length).toBeGreaterThan(0);
      }

      // Comment-only YAML MUST NOT crash or fabricate findings
      const commentsPath = await ws.writeFile(
        'comments.yml',
        '# comment line 1\n# comment line 2\n',
      );
      const commentsRes = await runPipeguard([
        'audit',
        commentsPath,
        '--type',
        'auto',
        '--format',
        'json',
      ]);
      expect(commentsRes.timedOut).toBe(false);
      expect([0, 2]).toContain(commentsRes.exitCode);
      expect(commentsRes.stderr).not.toMatch(/TypeError:|ReferenceError:|Cannot read properties/i);
      if (commentsRes.exitCode === 0) {
        expect(parseCliFindingsJson(commentsRes.stdout)).toHaveLength(0);
      } else {
        expect(commentsRes.stderr.trim().length).toBeGreaterThan(0);
      }

      // Empty file MUST NOT crash or fabricate findings (exit 0 with 0 findings OR exit 2)
      const emptyPath = await ws.writeFile('empty.yml', PG_MALFORMED_CONFIGS.emptyString);
      const emptyRes = await runPipeguard([
        'audit',
        emptyPath,
        '--type',
        'auto',
        '--format',
        'json',
      ]);
      expect(emptyRes.timedOut).toBe(false);
      expect([0, 2]).toContain(emptyRes.exitCode);
      expect(emptyRes.stderr).not.toMatch(/TypeError:|ReferenceError:|Cannot read properties/i);
      if (emptyRes.exitCode === 0) {
        expect(parseCliFindingsJson(emptyRes.stdout)).toHaveLength(0);
      } else {
        expect(emptyRes.stderr.trim().length).toBeGreaterThan(0);
      }
    });

    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();

    // Seed active findings before each edge-case input so zero fills can be coalesced by debounce
    const edgeInputs = [
      PG_MALFORMED_CONFIGS.emptyString,
      '# comment-only\n',
      PG_MALFORMED_CONFIGS.wrongKindText,
    ];
    await pgInput.fill(PG_GHA_VULNERABLE_RCE_COST);
    await expect(list).toContainText(/write-all|permissions/i);

    for (const edgeInput of edgeInputs) {
      await pgInput.fill(edgeInput);
      await expect(list).not.toContainText(/write-all|permissions/i);
      expect(pageErrors).toEqual([]);

      // Re-seed vulnerable workflow before next edge-case probe (and verify final recovery)
      await pgInput.fill(PG_GHA_VULNERABLE_RCE_COST);
      await expect(list).toContainText(/write-all|permissions/i);
    }
    expect(pageErrors).toEqual([]);
  });

  test('[PG-01] T2-3 Forced --type mismatch (Dockerfile passed with --type kubernetes) does not crash parser', async ({
    page,
    pageErrors,
  }) => {
    await withTempDir(async (ws) => {
      const dfPath = await ws.writeFile('Dockerfile', PG_DOCKERFILE_VULNERABLE);
      const res = await runPipeguard([
        'audit',
        dfPath,
        '--type',
        'kubernetes',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);

      expect(res.timedOut).toBe(false);
      expect(res.stderr).not.toMatch(/TypeError:|ReferenceError:|Cannot read properties/i);
      expect([0, 2]).toContain(res.exitCode);
      if (res.exitCode === 0) {
        expect(parseCliFindingsJson(res.stdout)).toHaveLength(0);
      } else {
        expect(res.stderr.trim().length).toBeGreaterThan(0);
      }
    });

    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const typeSelect = page.getByTestId(TEST_IDS.pgTypeSelect);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);

    await expect(pgInput).toBeVisible();
    // Establish active Dockerfile findings first so switching to 'kubernetes' proves pg-type-select is honored
    await typeSelect.selectOption('dockerfile');
    await pgInput.fill(PG_DOCKERFILE_VULNERABLE);
    await expect(list).toContainText(/sudo|chmod|777/i);

    await typeSelect.selectOption('kubernetes');
    await expect(list).not.toContainText(/sudo|chmod|777/i);
    await expect(list).not.toContainText(/cluster-admin|hostNetwork/i);
    expect(pageErrors).toEqual([]);

    await typeSelect.selectOption('dockerfile');
    await expect(list).toContainText(/sudo|chmod|777/i);
    expect(pageErrors).toEqual([]);
  });

  test('[PG-01] T2-4 CRLF (\\r\\n) line endings and UTF-8 BOM preserve exact 1-indexed line numbers', async ({
    page,
    pageErrors,
  }) => {
    await withTempDir(async (ws) => {
      const ghaPath = await ws.writeFile('gha-crlf.yml', GHA_BOM_CRLF);
      const ghaRes = await runPipeguard([
        'audit',
        ghaPath,
        '--type',
        'auto',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(ghaRes.exitCode, `GHA BOM/CRLF stderr: ${ghaRes.stderr}`).toBe(0);

      const ghaFindings = parseCliFindingsJson(ghaRes.stdout);
      expect(
        ghaFindings.some((f) => f.line === 5 && /write-all|permissions/i.test(findingPrimaryText(f))),
        'Expected permissions: write-all on exact line 5 under BOM+CRLF',
      ).toBe(true);
      expect(
        ghaFindings.some((f) => f.line === 10 && /pin|sha|unpinned|checkout/i.test(findingPrimaryText(f))),
        'Expected unpinned actions/checkout@v4 on exact line 10 under BOM+CRLF',
      ).toBe(true);
      expect(
        ghaFindings.some((f) => f.line === 12 && /curl|bash|pipe|remote/i.test(findingPrimaryText(f))),
        'Expected curl | bash on exact line 12 under BOM+CRLF',
      ).toBe(true);

      const dfPath = await ws.writeFile('Dockerfile.crlf', DOCKERFILE_BOM_CRLF);
      const dfRes = await runPipeguard([
        'audit',
        dfPath,
        '--type',
        'dockerfile',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(dfRes.exitCode, `Dockerfile BOM/CRLF stderr: ${dfRes.stderr}`).toBe(0);

      const dfFindings = parseCliFindingsJson(dfRes.stdout);
      expect(
        dfFindings.some((f) => f.line === 2 && /latest|unpinned|tag|digest/i.test(findingPrimaryText(f))),
        'Expected FROM ubuntu:latest on exact line 2 under BOM+CRLF',
      ).toBe(true);
      expect(
        dfFindings.some((f) => f.line === 6 && /sudo|777|chmod/i.test(findingPrimaryText(f))),
        'Expected sudo chmod 777 on exact line 6 after CRLF backslash continuation',
      ).toBe(true);
    });

    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(GHA_BOM_CRLF);
    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(/write-all|permissions/i);
    expect(pageErrors).toEqual([]);
  });

  test('[PG-01] T2-5 Invalid CLI --type value (--type terraform) exits deterministically with code 2', async () => {
    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('wf.yml', PG_GHA_VULNERABLE_RCE_COST);

      const tfRes = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'terraform',
        '--format',
        'json',
      ]);
      expect(tfRes.timedOut).toBe(false);
      expect(tfRes.exitCode).toBe(2);
      expect(tfRes.stderr).toMatch(/terraform|type|invalid|unknown|unsupported/i);

      const bogusRes = await runPipeguard(['audit', wfPath, '--type', 'bogus']);
      expect(bogusRes.timedOut).toBe(false);
      expect(bogusRes.exitCode).toBe(2);
      expect(bogusRes.stderr.trim().length).toBeGreaterThan(0);

      const danglingRes = await runPipeguard(['audit', wfPath, '--type']);
      expect(danglingRes.timedOut).toBe(false);
      expect(danglingRes.exitCode).toBe(2);
      expect(danglingRes.stderr.trim().length).toBeGreaterThan(0);
    });
  });
});

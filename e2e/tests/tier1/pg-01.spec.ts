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
  PG_COMPOSE_VULNERABLE,
  PG_DOCKERFILE_VULNERABLE,
  PG_GHA_VULNERABLE_RCE_COST,
  PG_K8S_VULNERABLE_MULTIDOC,
} from '../../helpers/data-fixtures';

function findingPrimaryText(f: AuditFindingContract): string {
  return `${f.id} ${f.title} ${f.message}`;
}

test.describe('PG-01 Tier 1 — Multi-Artifact Config Auto-Detector & Exact Line/Col AST Parser', () => {
  test('[PG-01] T1-1 Auto-detects GitHub Actions workflow YAML with exact 1-indexed line & column offsets', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('ci.yml', PG_GHA_VULNERABLE_RCE_COST);
      const res = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'auto',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);

      expect(res.timedOut).toBe(false);
      expect(res.exitCode, `CLI stderr: ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      expect(findings.length).toBeGreaterThanOrEqual(4);
      expect(findings.every((f) => f.tool === 'pipeguard')).toBe(true);

      // L5: "permissions: write-all" (key col 1, value col 14)
      const permsFinding = findings.find(
        (f) => f.line === 5 && /write-all|permissions/i.test(findingPrimaryText(f)),
      );
      expect(permsFinding, 'Expected permissions: write-all finding on line 5').toBeDefined();
      if (!permsFinding) {
        throw new Error('Expected permissions: write-all finding on line 5');
      }
      expect(permsFinding.line).toBe(5);
      expect([1, 14]).toContain(permsFinding.column);

      // L24: "        run: 'echo \"Building PR: ${{ github.event.pull_request.title }}\"'"
      const injectionFinding = findings.find(
        (f) =>
          f.line === 24 &&
          /inject|expression|pull_request\.title|\$\{\{/i.test(findingPrimaryText(f)),
      );
      expect(
        injectionFinding,
        'Expected script injection finding on line 24 with non-1 indented column',
      ).toBeDefined();
      if (!injectionFinding) {
        throw new Error('Expected script injection finding on line 24');
      }
      expect(injectionFinding.line).toBe(24);
      expect(injectionFinding.column).toBeGreaterThanOrEqual(9);
      expect(injectionFinding.column).toBeLessThanOrEqual(73);

      // L29: "    secrets: inherit" (key col 5, value col 14)
      const inheritFinding = findings.find(
        (f) => f.line === 29 && /secrets.*inherit|inherit/i.test(findingPrimaryText(f)),
      );
      expect(
        inheritFinding,
        'Expected secrets: inherit finding on line 29 with indented column',
      ).toBeDefined();
      if (!inheritFinding) {
        throw new Error('Expected secrets: inherit finding on line 29');
      }
      expect(inheritFinding.line).toBe(29);
      expect([5, 14]).toContain(inheritFinding.column);
    });

    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    await expect(pgInput).toBeVisible();
    await page.getByTestId(TEST_IDS.pgTypeSelect).selectOption('auto');
    await pgInput.fill(PG_GHA_VULNERABLE_RCE_COST);

    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(list).toContainText(/write-all|permissions/i);
    await expect(list).toContainText(/(?:\b|L)(?:5|17|24|29)\b/);
  });

  test('[PG-01] T1-2 Auto-detects multi-stage Dockerfile (AS, backslash continuations, comments, heredocs) with exact line offsets', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const dfPath = await ws.writeFile('Dockerfile', PG_DOCKERFILE_VULNERABLE);
      const res = await runPipeguard([
        'audit',
        dfPath,
        '--type',
        'auto',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);

      expect(res.timedOut).toBe(false);
      expect(res.exitCode, `CLI stderr: ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      expect(findings.length).toBeGreaterThanOrEqual(5);
      expect(findings.every((f) => f.tool === 'pipeguard')).toBe(true);

      // L6: ADD https://downloads.example.invalid/tool.tar.gz /tmp/tool.tar.gz
      const addFinding = findings.find(
        (f) => f.line === 6 && /\badd\b|remote|url/i.test(findingPrimaryText(f)),
      );
      expect(addFinding, 'Expected ADD remote URL finding on exact line 6').toBeDefined();
      if (!addFinding) {
        throw new Error('Expected ADD remote URL finding on line 6');
      }
      expect(addFinding.line).toBe(6);
      expect(addFinding.column).toBeGreaterThanOrEqual(1);

      // L16 (after L7-L8 continuation and L11-L14 BuildKit heredoc): FROM ubuntu:latest AS runtime
      const secondStageLatest = findings.find(
        (f) =>
          f.line === 16 &&
          /latest|unpinned|tag|digest/i.test(findingPrimaryText(f)),
      );
      expect(
        secondStageLatest,
        'Expected 2nd-stage FROM ubuntu:latest finding on exact physical line 16',
      ).toBeDefined();
      if (!secondStageLatest) {
        throw new Error('Expected 2nd-stage FROM ubuntu:latest finding on line 16');
      }
      expect(secondStageLatest.line).toBe(16);

      // L19: RUN sudo chmod 777 /srv/app
      const sudoChmodFinding = findings.find(
        (f) => f.line === 19 && /sudo|777|chmod/i.test(findingPrimaryText(f)),
      );
      expect(
        sudoChmodFinding,
        'Expected sudo / chmod 777 finding on exact physical line 19',
      ).toBeDefined();
      if (!sudoChmodFinding) {
        throw new Error('Expected sudo / chmod 777 finding on line 19');
      }
      expect(sudoChmodFinding.line).toBe(19);
    });

    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    await expect(pgInput).toBeVisible();
    await page.getByTestId(TEST_IDS.pgTypeSelect).selectOption('auto');
    await pgInput.fill(PG_DOCKERFILE_VULNERABLE);

    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(list).toContainText(/latest|sudo|777|user|apt/i);
  });

  test('[PG-01] T1-3 Auto-detects multi-document Kubernetes YAML (---) with monotonic line offsets across documents', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const k8sPath = await ws.writeFile('manifests.yaml', PG_K8S_VULNERABLE_MULTIDOC);
      const res = await runPipeguard([
        'audit',
        k8sPath,
        '--type',
        'auto',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);

      expect(res.timedOut).toBe(false);
      expect(res.exitCode, `CLI stderr: ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      expect(findings.length).toBeGreaterThanOrEqual(5);

      // Doc 1 (L1-L30): L26 "            privileged: true" (key col 13, value col 25)
      const doc1Priv = findings.find(
        (f) => f.line === 26 && /privileged/i.test(findingPrimaryText(f)),
      );
      expect(doc1Priv, 'Expected privileged: true finding on line 26 in Doc 1').toBeDefined();
      if (!doc1Priv) {
        throw new Error('Expected privileged: true finding on line 26');
      }
      expect(doc1Priv.column).toBeGreaterThanOrEqual(13);
      expect(doc1Priv.column).toBeLessThanOrEqual(28);

      // Doc 2 (L32-L39, after --- at L31): ClusterRole wildcard RBAC
      const doc2Wildcard = findings.find(
        (f) =>
          f.line >= 32 &&
          f.line <= 39 &&
          /wildcard|\*|clusterrole|rbac/i.test(findingPrimaryText(f)),
      );
      expect(
        doc2Wildcard,
        'Expected Doc 2 ClusterRole wildcard finding with physical line in [32, 39]',
      ).toBeDefined();
      if (!doc2Wildcard) {
        throw new Error('Expected Doc 2 ClusterRole wildcard finding in [32, 39]');
      }

      // Doc 3 (L41-L52, after --- at L40): ClusterRoleBinding to cluster-admin
      const doc3Admin = findings.find(
        (f) =>
          f.line >= 41 &&
          f.line <= 52 &&
          /cluster-admin|binding|rbac/i.test(findingPrimaryText(f)),
      );
      expect(
        doc3Admin,
        'Expected Doc 3 ClusterRoleBinding cluster-admin finding with physical line in [41, 52]',
      ).toBeDefined();
      if (!doc3Admin) {
        throw new Error('Expected Doc 3 cluster-admin finding in [41, 52]');
      }

      // Strictly monotonic physical line numbers across --- separators
      expect(doc1Priv.line).toBeLessThan(doc2Wildcard.line);
      expect(doc2Wildcard.line).toBeLessThan(doc3Admin.line);
    });

    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    await expect(pgInput).toBeVisible();
    await page.getByTestId(TEST_IDS.pgTypeSelect).selectOption('auto');
    await pgInput.fill(PG_K8S_VULNERABLE_MULTIDOC);

    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(list).toContainText(/privileged|hostNetwork/i);
    await expect(list).toContainText(/cluster-admin|wildcard|\*/i);
  });

  test('[PG-01] T1-4 Auto-detects Docker Compose YAML and supports explicit manual override via pg-type-select & CLI --type', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      // Non-canonical filename forces content-based auto-detection
      const stackPath = await ws.writeFile('stack.yml', PG_COMPOSE_VULNERABLE);

      const autoRes = await runPipeguard([
        'audit',
        stackPath,
        '--type',
        'auto',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      const explicitRes = await runPipeguard([
        'audit',
        stackPath,
        '--type',
        'compose',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);

      expect(autoRes.exitCode, `auto stderr: ${autoRes.stderr}`).toBe(0);
      expect(explicitRes.exitCode, `compose stderr: ${explicitRes.stderr}`).toBe(0);

      const autoFindings = parseCliFindingsJson(autoRes.stdout);
      const explicitFindings = parseCliFindingsJson(explicitRes.stdout);
      expect(autoFindings.length).toBeGreaterThanOrEqual(4);
      expect(explicitFindings.length).toBeGreaterThanOrEqual(4);

      const toTuples = (items: readonly AuditFindingContract[]): string[] =>
        items.map((f) => `${f.id}:${f.line}`).sort();
      expect(toTuples(autoFindings)).toEqual(toTuples(explicitFindings));

      const privFinding = autoFindings.find(
        (f) => f.line === 4 && /privileged/i.test(findingPrimaryText(f)),
      );
      expect(privFinding, 'Expected Compose privileged: true on line 4').toBeDefined();
      if (!privFinding) {
        throw new Error('Expected Compose privileged: true on line 4');
      }
      expect(privFinding.column).toBeGreaterThanOrEqual(5);

      const hostNetFinding = autoFindings.find(
        (f) => f.line === 5 && /network_mode|host/i.test(findingPrimaryText(f)),
      );
      expect(hostNetFinding, 'Expected Compose network_mode: host on line 5').toBeDefined();
      if (!hostNetFinding) {
        throw new Error('Expected Compose network_mode: host on line 5');
      }
      expect(hostNetFinding.column).toBeGreaterThanOrEqual(5);

      const sockFinding = autoFindings.find(
        (f) => f.line === 7 && /docker\.sock|socket/i.test(findingPrimaryText(f)),
      );
      expect(sockFinding, 'Expected Compose docker.sock bind mount on line 7').toBeDefined();
    });

    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const typeSelect = page.getByTestId(TEST_IDS.pgTypeSelect);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);

    await expect(pgInput).toBeVisible();
    await typeSelect.selectOption('auto');
    await pgInput.fill(PG_COMPOSE_VULNERABLE);
    await expect(list).toContainText(/privileged|docker\.sock|0\.0\.0\.0|host/i);

    await typeSelect.selectOption('compose');
    await expect(list).toContainText(/privileged|docker\.sock|0\.0\.0\.0/i);
  });

  test('[PG-01] T1-5 CLI pipeguard audit --stdin parses piped config and outputs valid Contract #2 JSON', async () => {
    // Case A: Explicit --type dockerfile via --stdin
    const dfRes = await runPipeguard(
      ['audit', '--stdin', '--type', 'dockerfile', '--format', 'json', '--fail-on', 'none'],
      { stdin: PG_DOCKERFILE_VULNERABLE },
    );
    expect(dfRes.timedOut).toBe(false);
    expect(dfRes.exitCode, `Dockerfile stdin stderr: ${dfRes.stderr}`).toBe(0);

    const dfFindings = parseCliFindingsJson(dfRes.stdout);
    expect(dfFindings.length).toBeGreaterThanOrEqual(5);
    expect(dfFindings.every((f) => f.tool === 'pipeguard')).toBe(true);
    expect(
      dfFindings.some((f) => f.line === 16 && /latest|unpinned|tag|digest/i.test(findingPrimaryText(f))),
    ).toBe(true);
    expect(
      dfFindings.some((f) => f.line === 19 && /sudo|777|chmod/i.test(findingPrimaryText(f))),
    ).toBe(true);

    // Case B: Content-only auto-detect via --stdin (zero filename hint)
    const ghaRes = await runPipeguard(
      ['audit', '--stdin', '--type', 'auto', '--format', 'json', '--fail-on', 'none'],
      { stdin: PG_GHA_VULNERABLE_RCE_COST },
    );
    expect(ghaRes.timedOut).toBe(false);
    expect(ghaRes.exitCode, `GHA auto stdin stderr: ${ghaRes.stderr}`).toBe(0);

    const ghaFindings = parseCliFindingsJson(ghaRes.stdout);
    expect(ghaFindings.length).toBeGreaterThanOrEqual(4);
    expect(
      ghaFindings.some((f) => f.line === 5 && /write-all|permissions/i.test(findingPrimaryText(f))),
    ).toBe(true);
    expect(
      ghaFindings.some((f) => f.line === 29 && /secrets.*inherit|inherit/i.test(findingPrimaryText(f))),
    ).toBe(true);
  });
});

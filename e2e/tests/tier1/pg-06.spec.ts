import type { Locator } from '@playwright/test';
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
  ENTROPY_FIXTURES,
  PG_COMPOSE_VULNERABLE,
  SYNTHETIC_SECRETS,
  syn,
} from '../../helpers/data-fixtures';

function findingPrimaryText(f: AuditFindingContract): string {
  return `${f.id} ${f.title} ${f.message}`;
}

function matchingFindings(
  findings: readonly AuditFindingContract[],
  pattern: RegExp,
): AuditFindingContract[] {
  return findings.filter((f) => pattern.test(findingPrimaryText(f)));
}

function pickDistinctRuleMatches(
  candidateGroups: ReadonlyArray<readonly AuditFindingContract[]>,
): AuditFindingContract[] | null {
  const chosen: AuditFindingContract[] = [];
  const usedIds = new Set<string>();

  function dfs(index: number): boolean {
    if (index === candidateGroups.length) {
      return true;
    }
    const group = candidateGroups[index];
    if (!group) {
      return false;
    }
    for (const candidate of group) {
      if (usedIds.has(candidate.id)) {
        continue;
      }
      usedIds.add(candidate.id);
      chosen.push(candidate);
      if (dfs(index + 1)) {
        return true;
      }
      chosen.pop();
      usedIds.delete(candidate.id);
    }
    return false;
  }

  return dfs(0) ? chosen : null;
}

async function getRenderedFindings(listLocator: Locator): Promise<string[]> {
  return listLocator.evaluate((root) => {
    const severityRx = /\b(critical|high|medium|low|info)\b/i;
    const emptyStateRx =
      /^\s*(no\s+(?:matching\s+)?(?:findings|issues|results|vulnerabilities)|0\s+findings|all\s+clear|clean\s+config)/i;
    const summaryOnlyRx =
      /^\s*(?:\d+\s+(?:critical|high|medium|low|info)\b[\s·,•|/;-]*)+$/i;

    const collect = (els: Element[]): string[] =>
      els
        .map((el) => (el.textContent ?? '').replace(/\s+/g, ' ').trim())
        .filter(
          (t) =>
            t.length > 0 &&
            severityRx.test(t) &&
            !emptyStateRx.test(t) &&
            !summaryOnlyRx.test(t),
        );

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

    const direct = Array.from(root.children);
    const [onlyChild] = direct;
    if (direct.length === 1 && onlyChild && onlyChild.children.length > 1) {
      return collect(Array.from(onlyChild.children));
    }
    return collect(direct);
  });
}

const COMPOSE_FOUR_EXPOSED_DBS = [
  'services:',                                                               // L1
  '  postgres:',                                                             // L2
  '    image: postgres:16.4-alpine@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944', // L3
  '    user: "999:999"',                                                     // L4
  '    read_only: true',                                                     // L5
  '    cap_drop: [ALL]',                                                     // L6
  '    security_opt:',                                                       // L7
  '      - no-new-privileges:true',                                          // L8
  '    ports:',                                                              // L9
  '      - "0.0.0.0:5432:5432"',                                             // L10
  '  mysql:',                                                                // L11
  '    image: mysql:8.4@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944', // L12
  '    user: "999:999"',                                                     // L13
  '    read_only: true',                                                     // L14
  '    cap_drop: [ALL]',                                                     // L15
  '    security_opt:',                                                       // L16
  '      - no-new-privileges:true',                                          // L17
  '    ports:',                                                              // L18
  '      - "0.0.0.0:3306:3306"',                                             // L19
  '  redis:',                                                                // L20
  '    image: redis:7.4-alpine@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944', // L21
  '    user: "999:999"',                                                     // L22
  '    read_only: true',                                                     // L23
  '    cap_drop: [ALL]',                                                     // L24
  '    security_opt:',                                                       // L25
  '      - no-new-privileges:true',                                          // L26
  '    ports:',                                                              // L27
  '      - "6379:6379"',                                                     // L28 (implicit 0.0.0.0)
  '  mongo:',                                                                // L29
  '    image: mongo:7.0@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944', // L30
  '    user: "999:999"',                                                     // L31
  '    read_only: true',                                                     // L32
  '    cap_drop: [ALL]',                                                     // L33
  '    security_opt:',                                                       // L34
  '      - no-new-privileges:true',                                          // L35
  '    ports:',                                                              // L36
  '      - "0.0.0.0:27017:27017"',                                           // L37
].join('\n');

const MAP_DB_PASS = syn('mP9#vK2!rT7@', 'wX4$qL8&nZ3*');
const LIST_DB_PASS = syn('lP6#bN3!yH8@', 'cF2$jM9&dG5*');

const COMPOSE_ENV_LIST_AND_MAP = [
  'services:',                                                               // L1
  '  map-db:',                                                               // L2
  '    image: postgres:16.4-alpine@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944', // L3
  '    read_only: true',                                                     // L4
  '    cap_drop: [ALL]',                                                     // L5
  '    environment:',                                                        // L6
  `      POSTGRES_PASSWORD: "${MAP_DB_PASS}"`,                               // L7
  '  list-db:',                                                              // L8
  '    image: mysql:8.4@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944', // L9
  '    read_only: true',                                                     // L10
  '    cap_drop: [ALL]',                                                     // L11
  '    environment:',                                                        // L12
  `      - MYSQL_ROOT_PASSWORD=${LIST_DB_PASS}`,                             // L13
].join('\n');

const COMPOSE_PER_SERVICE_HARDENING = [
  'services:',                    // L1
  '  frontend:',                  // L2
  '    image: nginx:latest',      // L3
  '    environment:',             // L4
  '      NODE_ENV: production',   // L5
  '  worker:',                    // L6
  '    image: python:latest',     // L7
  '    environment:',             // L8
  '      LOG_LEVEL: info',        // L9
].join('\n');

const COMPOSE_COMPREHENSIVE_VULN = [
  'services:',                                                                    // L1
  '  gateway:',                                                                   // L2
  '    image: ghcr.io/acme/gateway:latest',                                       // L3
  '    user: "0:0"',                                                              // L4
  '    privileged: true',                                                         // L5
  '    network_mode: host',                                                       // L6
  '    pid: host',                                                                // L7
  '    cap_add:',                                                                 // L8
  '      - SYS_ADMIN',                                                            // L9
  '      - NET_ADMIN',                                                            // L10
  '    volumes:',                                                                 // L11
  '      - /var/run/docker.sock:/var/run/docker.sock',                            // L12
  '    environment:',                                                             // L13
  `      POSTGRES_PASSWORD: "${ENTROPY_FIXTURES.highEntropySecrets.dbPassword}"`, // L14
  `      STRIPE_KEY: "${SYNTHETIC_SECRETS.stripeLive}"`,                          // L15
  '  postgres:',                                                                  // L16
  '    image: postgres:latest',                                                   // L17
  '    ports:',                                                                   // L18
  '      - "0.0.0.0:5432:5432"',                                                  // L19
  '    environment:',                                                             // L20
  `      - POSTGRES_PASSWORD=${ENTROPY_FIXTURES.highEntropySecrets.apiSecret}`,   // L21
  '  redis:',                                                                     // L22
  '    image: redis:latest',                                                      // L23
  '    ports:',                                                                   // L24
  '      - "0.0.0.0:6379:6379"',                                                  // L25
].join('\n');

test.describe('PG-06 Tier 1 — Docker Compose Hardening Analyzer (10+ Rules)', () => {
  test('[PG-06] T1-1 Detects privileged: true, /var/run/docker.sock bind mount, and network_mode: host', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const filePath = await ws.writeFile('docker-compose.yml', PG_COMPOSE_VULNERABLE);
      const res = await runPipeguard([
        'audit',
        filePath,
        '--type',
        'compose',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(res.exitCode, `CLI stderr: ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      const privCandidates = matchingFindings(findings, /\bprivileged\b/i).filter(
        (f) => f.line >= 2 && f.line <= 5,
      );
      const sockCandidates = matchingFindings(findings, /docker\.sock|docker\s+socket/i).filter(
        (f) => f.line >= 6 && f.line <= 7,
      );
      const hostNetCandidates = matchingFindings(
        findings,
        /network.?mode|host\s+network/i,
      ).filter((f) => f.line >= 2 && f.line <= 5);

      expect(privCandidates.length, 'Expected privileged: true finding in L2..5').toBeGreaterThan(0);
      expect(sockCandidates.length, 'Expected /var/run/docker.sock bind mount finding in L6..7').toBeGreaterThan(0);
      expect(hostNetCandidates.length, 'Expected network_mode: host finding in L2..5').toBeGreaterThan(0);

      const distinct = pickDistinctRuleMatches([
        privCandidates,
        sockCandidates,
        hostNetCandidates,
      ]);
      expect(
        distinct,
        'Expected 3 distinct Compose rule IDs for privileged, docker.sock, and network_mode: host',
      ).not.toBeNull();
      if (!distinct) {
        throw new Error('Missing 3 distinct Compose critical findings');
      }

      const [priv, sock, hostNet] = distinct;
      if (!priv || !sock || !hostNet) {
        throw new Error('Missing 3 distinct Compose critical findings');
      }
      expect(['critical', 'high']).toContain(priv.severity);
      expect(['critical', 'high']).toContain(sock.severity);
      expect(['critical', 'high']).toContain(hostNet.severity);
      expect(new Set([priv.id, sock.id, hostNet.id]).size).toBe(3);
    });

    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();
    await page.getByTestId(TEST_IDS.pgTypeSelect).selectOption('compose');
    await pgInput.fill(PG_COMPOSE_VULNERABLE);

    await expect(list).toContainText(/privileged/i);
    await expect(list).toContainText(/docker\.sock|socket/i);
    await expect(list).toContainText(/network.?mode|host/i);
  });

  test('[PG-06] T1-2 Detects public 0.0.0.0 / wildcard DB & admin port exposures (5432, 3306, 6379, 27017)', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const filePath = await ws.writeFile('docker-compose.yml', COMPOSE_FOUR_EXPOSED_DBS);
      const res = await runPipeguard([
        'audit',
        filePath,
        '--type',
        'compose',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(res.exitCode, `CLI stderr: ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      const portHits = matchingFindings(
        findings,
        /5432|3306|6379|27017|0\.0\.0\.0|\bports?\b|public.*bind|wildcard.*port/i,
      );

      const pgHit = portHits.find((f) => f.line >= 9 && f.line <= 10);
      const myHit = portHits.find((f) => f.line >= 18 && f.line <= 19);
      const rdHit = portHits.find((f) => f.line >= 27 && f.line <= 28);
      const mgHit = portHits.find((f) => f.line >= 36 && f.line <= 37);

      expect(pgHit, 'Expected Postgres 5432 exposure in L9..10').toBeDefined();
      expect(myHit, 'Expected MySQL 3306 exposure in L18..19').toBeDefined();
      expect(rdHit, 'Expected Redis 6379 implicit wildcard exposure in L27..28').toBeDefined();
      expect(mgHit, 'Expected Mongo 27017 exposure in L36..37').toBeDefined();
      if (!pgHit || !myHit || !rdHit || !mgHit) {
        throw new Error('Missing one or more DB port exposure findings');
      }

      expect(pgHit.line).toBeLessThan(myHit.line);
      expect(myHit.line).toBeLessThan(rdHit.line);
      expect(rdHit.line).toBeLessThan(mgHit.line);
    });

    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();
    await page.getByTestId(TEST_IDS.pgTypeSelect).selectOption('compose');
    await pgInput.fill(COMPOSE_FOUR_EXPOSED_DBS);

    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBeGreaterThanOrEqual(4);
  });

  test('[PG-06] T1-3 Detects plaintext passwords in service environment: (both list KEY=VAL and mapping key: val forms)', async () => {
    await withTempDir(async (ws) => {
      const filePath = await ws.writeFile('docker-compose.yml', COMPOSE_ENV_LIST_AND_MAP);
      const res = await runPipeguard([
        'audit',
        filePath,
        '--type',
        'compose',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(res.exitCode, `CLI stderr: ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      const secretHits = matchingFindings(
        findings,
        /password|secret|credential|plaintext|hardcoded/i,
      );

      const mapHit = secretHits.find((f) => f.line >= 2 && f.line <= 7);
      const listHit = secretHits.find((f) => f.line >= 8 && f.line <= 13);

      expect(mapHit, 'Expected mapping-form POSTGRES_PASSWORD finding in L2..7').toBeDefined();
      expect(listHit, 'Expected list-form MYSQL_ROOT_PASSWORD finding in L8..13').toBeDefined();
      if (!mapHit || !listHit) {
        throw new Error('Missing mapping or list environment password finding');
      }
      expect(mapHit.line).toBeLessThan(listHit.line);

      expect(res.stdout).not.toContain(MAP_DB_PASS);
      expect(res.stdout).not.toContain(LIST_DB_PASS);
    });
  });

  test('[PG-06] T1-4 Detects missing read_only: true, missing cap_drop: [ALL], and :latest image tag across multiple services', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const filePath = await ws.writeFile('docker-compose.yml', COMPOSE_PER_SERVICE_HARDENING);
      const res = await runPipeguard([
        'audit',
        filePath,
        '--type',
        'compose',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(res.exitCode, `CLI stderr: ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      const roHits = matchingFindings(findings, /read.?only/i);
      const capHits = matchingFindings(findings, /cap.?drop|capabilit/i);
      const latestHits = matchingFindings(
        findings,
        /:latest|\blatest\b|unpinned|mutable\s+tag|digest/i,
      );

      expect(roHits.length).toBeGreaterThanOrEqual(2);
      expect(roHits.some((f) => f.line >= 2 && f.line <= 5)).toBe(true);
      expect(roHits.some((f) => f.line >= 6 && f.line <= 9)).toBe(true);

      expect(capHits.length).toBeGreaterThanOrEqual(2);
      expect(capHits.some((f) => f.line >= 2 && f.line <= 5)).toBe(true);
      expect(capHits.some((f) => f.line >= 6 && f.line <= 9)).toBe(true);

      expect(latestHits.length).toBeGreaterThanOrEqual(2);
      expect(latestHits.some((f) => f.line >= 2 && f.line <= 5)).toBe(true);
      expect(latestHits.some((f) => f.line >= 6 && f.line <= 9)).toBe(true);

      const distinct = pickDistinctRuleMatches([roHits, capHits, latestHits]);
      expect(
        distinct,
        'Expected 3 distinct rule IDs across read_only, cap_drop, and :latest image tag',
      ).not.toBeNull();
      if (!distinct) {
        throw new Error('Expected 3 distinct rule IDs across read_only, cap_drop, and :latest');
      }
      expect(new Set(distinct.map((f) => f.id)).size).toBe(3);
    });

    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();
    await page.getByTestId(TEST_IDS.pgTypeSelect).selectOption('compose');
    await pgInput.fill(COMPOSE_PER_SERVICE_HARDENING);

    await expect(list).toContainText(/read.?only/i);
    await expect(list).toContainText(/cap.?drop|capabilit/i);
    await expect(list).toContainText(/latest|unpinned/i);
  });

  test('[PG-06] T1-5 Comprehensive insecure docker-compose.yml triggers >= 8 distinct rules and CLI exits 1 on --fail-on high', async () => {
    await withTempDir(async (ws) => {
      const filePath = await ws.writeFile('docker-compose.yml', COMPOSE_COMPREHENSIVE_VULN);
      const res = await runPipeguard([
        'audit',
        filePath,
        '--type',
        'compose',
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);

      expect(res.timedOut).toBe(false);
      expect(res.exitCode, `Expected exit 1 on --fail-on high (stderr: ${res.stderr})`).toBe(1);

      const findings = parseCliFindingsJson(res.stdout);
      expect(new Set(findings.map((f) => f.id)).size).toBeGreaterThanOrEqual(8);
      expect(findings.every((f) => f.tool === 'pipeguard' && f.line >= 1 && f.column >= 1)).toBe(
        true,
      );
    });
  });
});

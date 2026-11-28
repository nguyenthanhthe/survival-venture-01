import type { Locator, Page } from '@playwright/test';
import {
  TEST_IDS,
  expect,
  gotoRoute,
  readFieldText,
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
  PG_COMPOSE_HARDENED,
  PG_COMPOSE_VULNERABLE,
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

interface RenderedFinding {
  text: string;
  severity: string | null;
}

async function getRenderedFindings(listLocator: Locator): Promise<RenderedFinding[]> {
  return listLocator.evaluate((root) => {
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

async function readPostureScore(page: Page): Promise<number> {
  const raw = (await readFieldText(page.getByTestId(TEST_IDS.pgPostureScore))).trim();
  const match = raw.match(/-?\d+(?:\.\d+)?/);
  if (!match) {
    throw new Error(`Unable to parse numeric posture score from "${raw}"`);
  }
  const value = Number(match[0]);
  if (!Number.isFinite(value)) {
    throw new Error(`Posture score is non-finite: "${raw}"`);
  }
  return value;
}

async function readPostureGrade(page: Page): Promise<string> {
  const raw = (await readFieldText(page.getByTestId(TEST_IDS.pgPostureGrade))).trim();
  const match = raw.match(/\b([A-F])\b/);
  if (!match || !match[1]) {
    throw new Error(`Unable to parse posture grade A-F from "${raw}"`);
  }
  return match[1];
}

const COMPOSE_LOOPBACK_PORTS = [
  'services:',                                                               // L1
  '  postgres:',                                                             // L2
  '    image: postgres:16.4-alpine@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944', // L3
  '    user: "999:999"',                                                     // L4
  '    read_only: true',                                                     // L5
  '    cap_drop: [ALL]',                                                     // L6
  '    security_opt:',                                                       // L7
  '      - no-new-privileges:true',                                          // L8
  '    ports:',                                                              // L9
  '      - "127.0.0.1:5432:5432"',                                           // L10
  '  redis:',                                                                // L11
  '    image: redis:7.4-alpine@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944', // L12
  '    user: "999:999"',                                                     // L13
  '    read_only: true',                                                     // L14
  '    cap_drop: [ALL]',                                                     // L15
  '    security_opt:',                                                       // L16
  '      - no-new-privileges:true',                                          // L17
  '    ports:',                                                              // L18
  '      - "127.0.0.1:6379:6379"',                                           // L19
].join('\n');

const COMPOSE_LONG_SYNTAX = [
  'services:',                                                               // L1
  '  runner:',                                                               // L2
  '    image: ghcr.io/acme/runner@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944', // L3
  '    read_only: true',                                                     // L4
  '    cap_drop: [ALL]',                                                     // L5
  '    security_opt:',                                                       // L6
  '      - no-new-privileges:true',                                          // L7
  '    volumes:',                                                            // L8
  '      - type: bind',                                                      // L9
  '        source: /var/run/docker.sock',                                    // L10
  '        target: /var/run/docker.sock',                                    // L11
  '  cache:',                                                                // L12
  '    image: redis:7.4-alpine@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944', // L13
  '    read_only: true',                                                     // L14
  '    cap_drop: [ALL]',                                                     // L15
  '    security_opt:',                                                       // L16
  '      - no-new-privileges:true',                                          // L17
  '    ports:',                                                              // L18
  '      - target: 6379',                                                    // L19
  '        published: 6379',                                                 // L20
  '        protocol: tcp',                                                   // L21
  '        mode: host',                                                      // L22
].join('\n');

const COMPOSE_ENV_INTERPOLATION = [
  'services:',                                                               // L1
  '  postgres:',                                                             // L2
  '    image: postgres:16.4-alpine@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944', // L3
  '    user: "999:999"',                                                     // L4
  '    read_only: true',                                                     // L5
  '    cap_drop: [ALL]',                                                     // L6
  '    security_opt:',                                                       // L7
  '      - no-new-privileges:true',                                          // L8
  '    ports:',                                                              // L9
  '      - "127.0.0.1:5432:5432"',                                           // L10
  '    environment:',                                                        // L11
  '      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}',                           // L12
  '      API_SECRET: "${API_SECRET:?required}"',                             // L13
  '  worker:',                                                               // L14
  '    image: ghcr.io/acme/worker@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944', // L15
  '    user: "10001:10001"',                                                 // L16
  '    read_only: true',                                                     // L17
  '    cap_drop: [ALL]',                                                     // L18
  '    security_opt:',                                                       // L19
  '      - no-new-privileges:true',                                          // L20
  '    environment:',                                                        // L21
  '      - DB_PASSWORD=${DB_PASSWORD}',                                      // L22
].join('\n');

test.describe('PG-06 Tier 2 — Docker Compose Precision, Long Syntax, Interpolation & Secret Masking', () => {
  test('[PG-06] T2-1 Hardened docker-compose.yml (127.0.0.1 bind, cap_drop: [ALL], read_only: true, no-new-privileges, pinned image, ${ENV_VAR}) passes with 0 high/critical findings (CLI exit 0)', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      // Positive contrast: vulnerable Compose MUST fail --fail-on high with exit 1
      const vulnPath = await ws.writeFile('docker-compose.vuln.yml', PG_COMPOSE_VULNERABLE);
      const vulnRes = await runPipeguard([
        'audit',
        vulnPath,
        '--type',
        'compose',
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);
      expect(vulnRes.timedOut).toBe(false);
      expect(vulnRes.exitCode, `Vulnerable Compose contrast stderr: ${vulnRes.stderr}`).toBe(1);
      const vulnFindings = parseCliFindingsJson(vulnRes.stdout);
      expect(
        vulnFindings.filter((f) => f.severity === 'critical' || f.severity === 'high').length,
      ).toBeGreaterThan(0);

      const filePath = await ws.writeFile('docker-compose.yml', PG_COMPOSE_HARDENED);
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

      expect(res.exitCode, `Hardened Compose failed --fail-on high: ${res.stdout} ${res.stderr}`).toBe(
        0,
      );
      const findings = parseCliFindingsJson(res.stdout);
      expect(findings.filter((f) => f.severity === 'critical' || f.severity === 'high')).toHaveLength(
        0,
      );
    });

    await gotoRoute(page, '/pipeguard/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    const gradeEl = page.getByTestId(TEST_IDS.pgPostureGrade);
    await expect(pgInput).toBeVisible();
    await page.getByTestId(TEST_IDS.pgTypeSelect).selectOption('compose');

    // Seed vulnerable Compose first so recovery to score >= 80 / Grade A-B proves a genuine worker transition
    await pgInput.fill(PG_COMPOSE_VULNERABLE);
    await expect(list).toContainText(/privileged|docker\.sock/i);
    await expect
      .poll(async () => readPostureScore(page), { timeout: 10_000 })
      .toBeLessThan(80);
    await expect(gradeEl).toHaveText(/\b[DEF]\b/);

    await pgInput.fill(PG_COMPOSE_HARDENED);
    await expect
      .poll(async () => readPostureScore(page), { timeout: 10_000 })
      .toBeGreaterThanOrEqual(80);
    await expect(gradeEl).toHaveText(/\b[AB]\b/);
    expect(['A', 'B']).toContain(await readPostureGrade(page));
    await expect(list).not.toContainText(/privileged|docker\.sock/i);

    await expect
      .poll(
        async () =>
          (await getRenderedFindings(list)).filter(isSevereRenderedFinding).length,
        { timeout: 10_000 },
      )
      .toBe(0);
  });

  test('[PG-06] T2-2 Loopback port binding (127.0.0.1:5432:5432) is NOT falsely flagged as public 0.0.0.0 exposure', async () => {
    await withTempDir(async (ws) => {
      const filePath = await ws.writeFile('docker-compose.yml', COMPOSE_LOOPBACK_PORTS);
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

      expect(res.exitCode, `Loopback ports stderr: ${res.stderr}`).toBe(0);
      const findings = parseCliFindingsJson(res.stdout);
      expect(
        matchingFindings(findings, /0\.0\.0\.0|public.*port|exposed.*port|port.*expos|5432|6379/i),
      ).toHaveLength(0);

      // Positive contrast: swapping 127.0.0.1:5432:5432 -> 0.0.0.0:5432:5432 MUST trigger port exposure finding
      const exposedContrast = COMPOSE_LOOPBACK_PORTS.replace(
        '      - "127.0.0.1:5432:5432"',
        '      - "0.0.0.0:5432:5432"',
      );
      const contrastPath = await ws.writeFile('docker-compose.exposed.yml', exposedContrast);
      const contrastRes = await runPipeguard([
        'audit',
        contrastPath,
        '--type',
        'compose',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(contrastRes.exitCode, `Exposed port contrast stderr: ${contrastRes.stderr}`).toBe(0);
      const contrastFindings = parseCliFindingsJson(contrastRes.stdout);
      expect(
        matchingFindings(
          contrastFindings,
          /5432|0\.0\.0\.0|\bports?\b|public.*bind|wildcard.*port/i,
        ).some((f) => f.line >= 9 && f.line <= 10),
        'Expected 0.0.0.0:5432:5432 contrast on L9..10 to trigger port exposure finding',
      ).toBe(true);
    });
  });

  test('[PG-06] T2-3 Long-syntax Compose volumes (type: bind, source: /var/run/docker.sock) and ports (published: 6379) are detected', async () => {
    await withTempDir(async (ws) => {
      const filePath = await ws.writeFile('docker-compose.yml', COMPOSE_LONG_SYNTAX);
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

      expect(res.exitCode).toBe(1);
      const findings = parseCliFindingsJson(res.stdout);
      const sock = matchingFindings(findings, /docker\.sock|docker\s+socket/i).find(
        (f) => f.line >= 2 && f.line <= 11,
      );
      const port = matchingFindings(
        findings,
        /6379|0\.0\.0\.0|\bports?\b|published|wildcard.*port|public.*bind/i,
      ).find((f) => f.line >= 18 && f.line <= 22);

      expect(sock, 'Expected long-syntax docker.sock finding in L2..11').toBeDefined();
      expect(port, 'Expected long-syntax published: 6379 finding in L18..22').toBeDefined();
      if (!sock || !port) {
        throw new Error('Missing long-syntax docker.sock or published port finding');
      }

      expect(sock.line).toBeGreaterThanOrEqual(2);
      expect(sock.line).toBeLessThanOrEqual(11);
      expect(port.line).toBeGreaterThanOrEqual(18);
      expect(port.line).toBeLessThanOrEqual(22);
      expect(sock.id).not.toBe(port.id);
      expect(sock.line).toBeLessThan(port.line);
    });
  });

  test('[PG-06] T2-4 Environment variable interpolation (${POSTGRES_PASSWORD}) without hardcoded secret is NOT falsely flagged as plaintext password', async () => {
    await withTempDir(async (ws) => {
      const filePath = await ws.writeFile('docker-compose.yml', COMPOSE_ENV_INTERPOLATION);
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

      expect(res.exitCode, `Env interpolation stderr: ${res.stderr}`).toBe(0);
      const findings = parseCliFindingsJson(res.stdout);
      expect(
        matchingFindings(findings, /password|secret|credential|plaintext|hardcoded/i),
      ).toHaveLength(0);

      // Positive contrast: swapping ${POSTGRES_PASSWORD} -> hardcoded secret MUST trigger plaintext password finding
      const hardcodedSecret = syn('PgPass', '9#kM4!vQ7@', 'wR2$nX8&cF3*');
      const secretContrast = COMPOSE_ENV_INTERPOLATION.replace(
        '      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}',
        `      POSTGRES_PASSWORD: "${hardcodedSecret}"`,
      );
      const contrastPath = await ws.writeFile('docker-compose.secret.yml', secretContrast);
      const contrastRes = await runPipeguard([
        'audit',
        contrastPath,
        '--type',
        'compose',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(contrastRes.exitCode, `Hardcoded secret contrast stderr: ${contrastRes.stderr}`).toBe(0);
      const contrastFindings = parseCliFindingsJson(contrastRes.stdout);
      expect(
        matchingFindings(
          contrastFindings,
          /password|secret|credential|plaintext|hardcoded/i,
        ).some((f) => f.line >= 11 && f.line <= 12),
        'Expected hardcoded POSTGRES_PASSWORD contrast on L11..12 to trigger plaintext password finding',
      ).toBe(true);
      expect(contrastRes.stdout).not.toContain(hardcodedSecret);
    });
  });

  test('[PG-06] T2-5 Plaintext password in Compose environment never leaks verbatim in CLI JSON/SARIF output', async ({
    page,
  }) => {
    const secretMap = syn('PgCmp', '9#kM4!vQ7@', 'wR2$nX8&cF3*');
    const secretList = syn('MySql', '6#yL1!dG5@', 'sB0$pW9&uE4*');
    const composeSecrets = [
      'services:',
      '  db-map:',
      '    image: postgres:16.4-alpine@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944',
      '    environment:',
      `      POSTGRES_PASSWORD: "${secretMap}"`,
      '  db-list:',
      '    image: mysql:8.4@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944',
      '    environment:',
      `      - MYSQL_ROOT_PASSWORD=${secretList}`,
    ].join('\n');

    const demoKey = await resolveDemoLicenseKey({ page });

    await withTempDir(async (ws) => {
      const filePath = await ws.writeFile('docker-compose.yml', composeSecrets);

      // Free-tier JSON check (no license key)
      const jsonRes = await runPipeguard([
        'audit',
        filePath,
        '--type',
        'compose',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(jsonRes.exitCode, `JSON stderr: ${jsonRes.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(jsonRes.stdout);
      expect(
        matchingFindings(findings, /password|secret|credential|plaintext|hardcoded/i).length,
      ).toBeGreaterThanOrEqual(1);
      expect(jsonRes.stdout).not.toContain(secretMap);
      expect(jsonRes.stdout).not.toContain(secretList);
      for (const f of findings) {
        const fields = `${f.title} ${f.message} ${f.maskedExcerpt ?? ''}`;
        expect(fields).not.toContain(secretMap);
        expect(fields).not.toContain(secretList);
      }

      // SARIF check with demo license key for Free/Pro resilience
      const sarifRes = await runPipeguard([
        'audit',
        filePath,
        '--type',
        'compose',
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
        forbiddenSecrets: [secretMap, secretList],
      });
    });
  });
});

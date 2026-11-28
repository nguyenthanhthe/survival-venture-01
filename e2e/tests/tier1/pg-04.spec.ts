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
  SYNTHETIC_SECRETS,
} from '../../helpers/data-fixtures';

function findingPrimaryText(f: AuditFindingContract): string {
  return `${f.id} ${f.title} ${f.message}`;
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

const DF_CIS_CORE = [
  'FROM node:latest',                                          // L1
  'WORKDIR /app',                                              // L2
  `ARG NPM_TOKEN=${SYNTHETIC_SECRETS.npmToken}`,               // L3
  `ENV AWS_SECRET_ACCESS_KEY=${SYNTHETIC_SECRETS.awsSecretKey}`, // L4
  'COPY package.json package-lock.json ./',                    // L5
  'RUN npm ci',                                                // L6
  'COPY src ./src',                                            // L7
  'HEALTHCHECK CMD node -e "process.exit(0)"',                 // L8
  'CMD ["node", "src/index.js"]',                              // L9
].join('\n');

const DF_ADD_APT = [
  'FROM ubuntu:24.04@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944', // L1
  'WORKDIR /app',                                                                             // L2
  'ADD https://downloads.example.invalid/release.tar.gz /tmp/release.tar.gz',                 // L3
  'RUN apt-get update && apt-get install -y curl jq',                                         // L4
  'USER 10001:10001',                                                                         // L5
  'HEALTHCHECK CMD curl -f http://localhost:8080/health || exit 1',                           // L6
  'CMD ["sleep", "infinity"]',                                                                // L7
].join('\n');

const DF_CACHE_SINGLE_STAGE = [
  'FROM ubuntu:24.04@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944', // L1
  'WORKDIR /app',                                                                             // L2
  'RUN apt-get update && apt-get install -y --no-install-recommends build-essential gcc g++ make python3 nodejs npm && rm -rf /var/lib/apt/lists/*', // L3
  'COPY . .',                                                                                 // L4
  'RUN npm install && npm run build',                                                         // L5
  'USER 10001:10001',                                                                         // L6
  'HEALTHCHECK CMD node -e "process.exit(0)"',                                                // L7
  'CMD ["node", "dist/server.js"]',                                                           // L8
].join('\n');

const DF_HARDENING_FOUR = [
  'FROM ubuntu:24.04@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944', // L1
  'WORKDIR /app',                                                                             // L2
  'RUN sudo mkdir -p /app/data',                                                              // L3
  'RUN chmod 777 /app/data',                                                                  // L4
  'RUN curl -sSL https://get.example.invalid/setup.sh | sh',                                  // L5
  'USER 10001:10001',                                                                         // L6
  'CMD ["sleep", "infinity"]',                                                                // L7
].join('\n');

const DF_COMPREHENSIVE_VULNERABLE = [
  'FROM ubuntu:latest',                                                          // L1
  'MAINTAINER legacy-ops@acmecorp.invalid',                                      // L2
  'WORKDIR app',                                                                 // L3
  `ARG NPM_AUTH_TOKEN=${SYNTHETIC_SECRETS.npmToken}`,                            // L4
  `ENV AWS_SECRET_ACCESS_KEY=${SYNTHETIC_SECRETS.awsSecretKey}`,                 // L5
  `ENV DB_PASSWORD=${ENTROPY_FIXTURES.highEntropySecrets.dbPassword}`,           // L6
  'ADD https://downloads.example.invalid/agent.tar.gz /tmp/agent.tar.gz',        // L7
  'RUN apt-get update',                                                          // L8
  'RUN apt-get upgrade -y',                                                      // L9
  'RUN apt-get install -y curl git build-essential gcc python3-pip nodejs npm',  // L10
  'RUN pip install flask requests',                                              // L11
  'RUN curl -sSL https://get.example.invalid/install.sh | bash',                 // L12
  'RUN sudo chmod 777 /tmp',                                                     // L13
  'COPY . .',                                                                    // L14
  'RUN npm install',                                                             // L15
  'EXPOSE 22 8080',                                                              // L16
  'USER root',                                                                   // L17
  'CMD node server.js',                                                          // L18
].join('\n');

test.describe('PG-04 Tier 1 — Dockerfile CIS Security & Layer-Cache Optimizer (20+ Rules)', () => {
  test('[PG-04] T1-1 Detects missing non-root USER, :latest/unpinned base image, and secrets in ENV/ARG', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const dfPath = await ws.writeFile('Dockerfile', DF_CIS_CORE);
      const res = await runPipeguard([
        'audit',
        dfPath,
        '--type',
        'dockerfile',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(res.exitCode, `CLI stderr: ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      const latestCandidates = findings.filter(
        (f) => f.line === 1 && /latest|unpinned|pin|digest|tag/i.test(findingPrimaryText(f)),
      );
      const secretCandidates = findings.filter(
        (f) =>
          (f.line === 3 || f.line === 4) &&
          (f.severity === 'critical' || f.severity === 'high') &&
          /secret|arg|env|credential|token/i.test(findingPrimaryText(f)),
      );
      const userCandidates = findings.filter((f) =>
        /user|root|non-root/i.test(findingPrimaryText(f)),
      );

      expect(
        latestCandidates.length,
        'Expected :latest/unpinned base image finding on line 1',
      ).toBeGreaterThan(0);
      expect(
        secretCandidates.length,
        'Expected high/critical secret finding in ARG/ENV on line 3 or 4',
      ).toBeGreaterThan(0);
      expect(userCandidates.length, 'Expected missing non-root USER finding').toBeGreaterThan(0);

      const distinct = pickDistinctRuleMatches([
        latestCandidates,
        secretCandidates,
        userCandidates,
      ]);
      expect(
        distinct,
        'Expected 3 distinct rule IDs for :latest (L1), ARG/ENV secret (L3/4), and missing USER',
      ).not.toBeNull();
      if (!distinct) {
        throw new Error('Missing 3 distinct rule IDs for :latest, ARG/ENV secret, and USER');
      }
      expect(new Set(distinct.map((f) => f.id)).size).toBe(3);
    });

    await gotoRoute(page, '/pipeguard/dockerfile-linter/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(DF_CIS_CORE);

    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(list).toContainText(/latest|unpinned|digest/i);
    await expect(list).toContainText(/secret|credential|token/i);
    await expect(list).toContainText(/user|root/i);
  });

  test('[PG-04] T1-2 Detects ADD remote URL and apt-get missing --no-install-recommends and cache cleanup', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const dfPath = await ws.writeFile('Dockerfile', DF_ADD_APT);
      const res = await runPipeguard([
        'audit',
        dfPath,
        '--type',
        'dockerfile',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(res.exitCode, `CLI stderr: ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      const addCandidates = findings.filter(
        (f) => f.line === 3 && /\badd\b|remote|url|copy/i.test(findingPrimaryText(f)),
      );
      const recommendsCandidates = findings.filter(
        (f) => f.line === 4 && /no-install-recommends|recommends/i.test(findingPrimaryText(f)),
      );
      const cacheCandidates = findings.filter(
        (f) => f.line === 4 && /apt.*lists|cache|clean|rm -rf/i.test(findingPrimaryText(f)),
      );

      expect(addCandidates.length, 'Expected ADD remote URL finding on line 3').toBeGreaterThan(0);
      expect(
        recommendsCandidates.length,
        'Expected missing --no-install-recommends on line 4',
      ).toBeGreaterThan(0);
      expect(
        cacheCandidates.length,
        'Expected missing apt cache cleanup on line 4',
      ).toBeGreaterThan(0);

      const distinct = pickDistinctRuleMatches([
        addCandidates,
        recommendsCandidates,
        cacheCandidates,
      ]);
      expect(
        distinct,
        'Expected 3 distinct rule IDs for ADD (L3), --no-install-recommends (L4), and apt cache cleanup (L4)',
      ).not.toBeNull();
      if (!distinct) {
        throw new Error(
          'Missing 3 distinct rule IDs for ADD, --no-install-recommends, and apt cache cleanup',
        );
      }
      expect(new Set(distinct.map((f) => f.id)).size).toBe(3);
    });

    await gotoRoute(page, '/pipeguard/dockerfile-linter/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(DF_ADD_APT);

    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(list).toContainText(/\badd\b|remote|url/i);
    await expect(list).toContainText(/apt|recommends|cache/i);
  });

  test('[PG-04] T1-3 Detects COPY . . before dependency install (cache busting) and single-stage heavy build toolchains', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const dfPath = await ws.writeFile('Dockerfile', DF_CACHE_SINGLE_STAGE);
      const res = await runPipeguard([
        'audit',
        dfPath,
        '--type',
        'dockerfile',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(res.exitCode, `CLI stderr: ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      const cacheCandidates = findings.filter(
        (f) =>
          (f.line === 4 || f.line === 5) &&
          /copy|cache|layer|dependenc|package\.json/i.test(findingPrimaryText(f)),
      );
      const stageCandidates = findings.filter((f) =>
        /multi-stage|single-stage|build-essential|toolchain|compiler|builder/i.test(
          findingPrimaryText(f),
        ),
      );

      expect(
        cacheCandidates.length,
        'Expected COPY . . cache-busting finding on line 4 or 5',
      ).toBeGreaterThan(0);
      expect(
        stageCandidates.length,
        'Expected single-stage heavy build toolchain finding',
      ).toBeGreaterThan(0);

      const distinct = pickDistinctRuleMatches([cacheCandidates, stageCandidates]);
      expect(
        distinct,
        'Expected 2 distinct rule IDs for COPY . . cache-busting and single-stage toolchain',
      ).not.toBeNull();
      if (!distinct) {
        throw new Error('Missing 2 distinct rule IDs for cache-busting and single-stage toolchain');
      }
      expect(new Set(distinct.map((f) => f.id)).size).toBe(2);
    });

    await gotoRoute(page, '/pipeguard/dockerfile-linter/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(DF_CACHE_SINGLE_STAGE);

    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(list).toContainText(/copy|cache|layer/i);
    await expect(list).toContainText(/multi-stage|single-stage|toolchain|build-essential/i);
  });

  test('[PG-04] T1-4 Detects sudo, chmod 777, curl | sh, and missing HEALTHCHECK', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const dfPath = await ws.writeFile('Dockerfile', DF_HARDENING_FOUR);
      const res = await runPipeguard([
        'audit',
        dfPath,
        '--type',
        'dockerfile',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(res.exitCode, `CLI stderr: ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      const sudoCandidates = findings.filter(
        (f) => f.line === 3 && /sudo/i.test(findingPrimaryText(f)),
      );
      const chmodCandidates = findings.filter(
        (f) => f.line === 4 && /777|chmod|world.?writable|permission/i.test(findingPrimaryText(f)),
      );
      const curlCandidates = findings.filter(
        (f) => f.line === 5 && /curl|pipe.*sh|remote.*script|shell/i.test(findingPrimaryText(f)),
      );
      const healthCandidates = findings.filter((f) => /healthcheck/i.test(findingPrimaryText(f)));

      expect(sudoCandidates.length, 'Expected sudo finding on line 3').toBeGreaterThan(0);
      expect(chmodCandidates.length, 'Expected chmod 777 finding on line 4').toBeGreaterThan(0);
      expect(curlCandidates.length, 'Expected curl | sh finding on line 5').toBeGreaterThan(0);
      expect(healthCandidates.length, 'Expected missing HEALTHCHECK finding').toBeGreaterThan(0);

      const distinct = pickDistinctRuleMatches([
        sudoCandidates,
        chmodCandidates,
        curlCandidates,
        healthCandidates,
      ]);
      expect(
        distinct,
        'Expected 4 distinct rule IDs for sudo (L3), chmod 777 (L4), curl | sh (L5), and missing HEALTHCHECK',
      ).not.toBeNull();
      if (!distinct) {
        throw new Error('Missing 4 distinct rule IDs for sudo, chmod 777, curl | sh, HEALTHCHECK');
      }
      expect(new Set(distinct.map((f) => f.id)).size).toBe(4);
    });

    await gotoRoute(page, '/pipeguard/dockerfile-linter/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(DF_HARDENING_FOUR);

    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(list).toContainText(/sudo/i);
    await expect(list).toContainText(/777|chmod/i);
    await expect(list).toContainText(/curl|pipe/i);
    await expect(list).toContainText(/healthcheck/i);
  });

  test('[PG-04] T1-5 Comprehensive insecure Dockerfile triggers >= 10 distinct rules and CLI exits 1 on --fail-on high', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const dfPath = await ws.writeFile('Dockerfile', DF_COMPREHENSIVE_VULNERABLE);
      const res = await runPipeguard([
        'audit',
        dfPath,
        '--type',
        'dockerfile',
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);

      expect(res.timedOut).toBe(false);
      expect(res.exitCode, `Expected exit 1 on --fail-on high (stderr: ${res.stderr})`).toBe(1);

      const findings = parseCliFindingsJson(res.stdout);
      expect(new Set(findings.map((f) => f.id)).size).toBeGreaterThanOrEqual(10);
      expect(findings.some((f) => f.severity === 'critical' || f.severity === 'high')).toBe(true);
      expect(findings.some((f) => f.standards.some((s) => /\bcis(?![a-z])/i.test(s)))).toBe(true);
    });

    await gotoRoute(page, '/pipeguard/dockerfile-linter/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(DF_COMPREHENSIVE_VULNERABLE);

    await expect(page.getByTestId(TEST_IDS.pgPostureGrade)).toHaveText(/\b[DEF]\b/);
    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(/critical|high/i);
  });
});

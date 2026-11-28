import { existsSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { expect, test } from '../../helpers/zero-egress';
import {
  REPO_ROOT,
  parseCliFindingsJson,
  runCli,
  runPipeguard,
  runRedactrail,
  withTempDir,
} from '../../helpers/cli';
import {
  PG_GHA_HARDENED,
  PG_GHA_VULNERABLE_RCE_COST,
  RT_MULTI_FORMAT,
  SYNTHETIC_SECRETS,
} from '../../helpers/data-fixtures';

const CRASH_TRACE_REGEX = /TypeError:|ReferenceError:|Cannot read properties/i;
const STACK_FRAME_REGEX = /^\s*at\s+\S+\s+\((?:file:\/\/|\/)/m;

test.describe('PL-05 Tier 2 — CLI Error Handling, Self-Dogfooding & Offline Isolation', () => {
  test('[PL-05] T2-1 Unknown CLI tool/subcommand or missing target exits deterministically with code 2', async () => {
    const cases = [
      { label: 'cli bogus-tool', run: () => runCli(['bogus-tool']) },
      {
        label: 'cli redactrail unknown-subcmd',
        run: () => runCli(['redactrail', 'unknown-subcmd']),
      },
      {
        label: 'cli pipeguard unknown-subcmd',
        run: () => runCli(['pipeguard', 'unknown-subcmd']),
      },
      {
        label: 'redactrail unknown-subcmd',
        run: () => runRedactrail(['unknown-subcmd']),
      },
      {
        label: 'pipeguard unknown-subcmd',
        run: () => runPipeguard(['unknown-subcmd']),
      },
      {
        label: 'redactrail scan missing target',
        run: () => runRedactrail(['scan']),
      },
      {
        label: 'pipeguard audit missing target',
        run: () => runPipeguard(['audit']),
      },
    ] as const;

    for (const tc of cases) {
      const res = await tc.run();
      expect(res.timedOut, `${tc.label}: timed out`).toBe(false);
      expect(
        res.exitCode,
        `${tc.label}: expected exit code 2 (got ${String(res.exitCode)}, stderr=${res.stderr})`,
      ).toBe(2);
      expect(
        res.stderr.trim().length,
        `${tc.label}: expected non-empty stderr`,
      ).toBeGreaterThan(0);
      expect(res.stderr, `${tc.label}: unexpected crash trace`).not.toMatch(
        CRASH_TRACE_REGEX,
      );
    }
  });

  test('[PL-05] T2-2 Missing input file path exits code 2 with concise stderr (no unhandled stack dump)', async () => {
    await withTempDir(async (ws) => {
      const missingEnv = ws.resolve('nonexistent-secrets.env');
      const missingWf = ws.resolve('missing-dir/nonexistent-workflow.yml');

      const invocations = [
        {
          label: 'redactrail missing env',
          run: () => runRedactrail(['scan', missingEnv, '--format', 'json']),
        },
        {
          label: 'pipeguard missing workflow',
          run: () => runPipeguard(['audit', missingWf, '--format', 'json']),
        },
        {
          label: 'cli pipeguard missing workflow',
          run: () => runCli(['pipeguard', 'audit', missingWf]),
        },
      ] as const;

      for (const inv of invocations) {
        const res = await inv.run();
        expect(res.timedOut, `${inv.label}: timed out`).toBe(false);
        expect(res.exitCode, `${inv.label}: expected exit 2`).toBe(2);
        expect(
          res.stderr.trim().length,
          `${inv.label}: stderr must be non-empty`,
        ).toBeGreaterThan(0);
        expect(
          res.stderr.length,
          `${inv.label}: stderr should stay concise (< 2000 chars)`,
        ).toBeLessThan(2000);
        expect(res.stderr, `${inv.label}: unhandled stack frame in stderr`).not.toMatch(
          STACK_FRAME_REGEX,
        );
        expect(res.stderr, `${inv.label}: JS crash trace in stderr`).not.toMatch(
          CRASH_TRACE_REGEX,
        );
      }
    }, 'pl05-t2-2-');
  });

  test("[PL-05] T2-3 Self-Dogfooding: pipeguard audit on repo's own .github/workflows/*.yml reports zero critical RCE/injection issues", async () => {
    // Falsifiability negative control: prove PipeGuard catches critical RCE in a vulnerable workflow
    await withTempDir(async (ws) => {
      const vulnPath = await ws.writeFile('vuln.yml', PG_GHA_VULNERABLE_RCE_COST);
      const ctrlRes = await runPipeguard([
        'audit',
        vulnPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'critical',
      ]);
      expect(ctrlRes.timedOut).toBe(false);
      expect(ctrlRes.exitCode).toBe(1);
      const ctrlFindings = parseCliFindingsJson(ctrlRes.stdout);
      expect(ctrlFindings.some((f) => f.severity === 'critical')).toBe(true);
    }, 'pl05-t2-3-ctrl-');

    const workflowsDir = path.resolve(REPO_ROOT, '.github', 'workflows');
    expect(existsSync(workflowsDir), `Missing ${workflowsDir}`).toBe(true);

    const files = readdirSync(workflowsDir)
      .filter((name) => /\.ya?ml$/i.test(name))
      .sort();
    expect(files.length).toBeGreaterThanOrEqual(4);
    for (const required of [
      'ci.yml',
      'deploy-pages.yml',
      'deploy-cloudflare.yml',
      'release.yml',
    ]) {
      expect(files).toContain(required);
    }

    const rceSignalRe =
      /pull_request_target|script injection|curl\s*\|\s*bash|write-all/i;

    for (const wfName of files) {
      const wfPath = path.join(workflowsDir, wfName);
      const res = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'critical',
      ]);
      expect(res.timedOut, `${wfName}: audit timed out`).toBe(false);
      expect(
        res.exitCode,
        `${wfName}: expected exit 0 on --fail-on critical (stdout=${res.stdout}, stderr=${res.stderr})`,
      ).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      const criticalFindings = findings.filter((f) => f.severity === 'critical');
      expect(
        criticalFindings,
        `${wfName}: critical findings detected: ${JSON.stringify(criticalFindings)}`,
      ).toHaveLength(0);

      const rceFindings = findings.filter(
        (f) =>
          f.category === 'rce' || rceSignalRe.test(`${f.title} ${f.message}`),
      );
      expect(
        rceFindings,
        `${wfName}: RCE/injection/write-all findings detected: ${JSON.stringify(rceFindings)}`,
      ).toHaveLength(0);
    }
  });

  test('[PL-05] T2-4 Unknown CLI flag (--nonexistent-flag) or dangling flag value (--format with no arg) exits code 2', async () => {
    await withTempDir(async (ws) => {
      const cleanEnv = await ws.writeFile('clean.env', 'APP_ENV=production\n');
      const cleanWf = await ws.writeFile('clean.yml', `${PG_GHA_HARDENED}\n`);

      const badFlagCases = [
        {
          label: 'redactrail --nonexistent-flag',
          run: () => runRedactrail(['scan', cleanEnv, '--nonexistent-flag']),
        },
        {
          label: 'pipeguard --nonexistent-flag',
          run: () => runPipeguard(['audit', cleanWf, '--nonexistent-flag']),
        },
        {
          label: 'cli redactrail --bogus-option=123',
          run: () =>
            runCli(['redactrail', 'scan', cleanEnv, '--bogus-option=123']),
        },
        {
          label: 'redactrail dangling --format',
          run: () => runRedactrail(['scan', cleanEnv, '--format']),
        },
        {
          label: 'redactrail dangling --mode',
          run: () => runRedactrail(['scan', cleanEnv, '--mode']),
        },
        {
          label: 'pipeguard dangling --format',
          run: () => runPipeguard(['audit', cleanWf, '--format']),
        },
        {
          label: 'pipeguard dangling --fail-on',
          run: () => runPipeguard(['audit', cleanWf, '--fail-on']),
        },
        {
          label: 'pipeguard --format followed by --autofix',
          run: () => runPipeguard(['audit', cleanWf, '--format', '--autofix']),
        },
      ] as const;

      for (const tc of badFlagCases) {
        const res = await tc.run();
        expect(res.timedOut, `${tc.label}: timed out`).toBe(false);
        expect(
          res.exitCode,
          `${tc.label}: expected exit 2 (got ${String(res.exitCode)}, stderr=${res.stderr})`,
        ).toBe(2);
        expect(
          res.stderr.trim().length,
          `${tc.label}: expected non-empty stderr`,
        ).toBeGreaterThan(0);
        expect(res.stderr, `${tc.label}: unexpected crash trace`).not.toMatch(
          CRASH_TRACE_REGEX,
        );
      }
    }, 'pl05-t2-4-');
  });

  test('[PL-05] T2-5 CLI executes completely offline in isolated env without external network dependency', async () => {
    await withTempDir(async (ws) => {
      const dirtyEnv = await ws.writeFile('dirty.env', RT_MULTI_FORMAT.env);
      const cleanOut = ws.resolve('clean.env');
      const wfPath = await ws.writeFile('wf.yml', PG_GHA_VULNERABLE_RCE_COST);
      const fixedWf = ws.resolve('fixed-wf.yml');

      const offlineEnv: Record<string, string> = {
        HTTP_PROXY: 'http://127.0.0.1:1',
        HTTPS_PROXY: 'http://127.0.0.1:1',
        ALL_PROXY: 'http://127.0.0.1:1',
        NO_PROXY: '',
        http_proxy: 'http://127.0.0.1:1',
        https_proxy: 'http://127.0.0.1:1',
        all_proxy: 'http://127.0.0.1:1',
        no_proxy: '',
        NODE_USE_ENV_PROXY: '1',
        HOME: ws.dir,
        XDG_CONFIG_HOME: ws.resolve('.config'),
        XDG_CACHE_HOME: ws.resolve('.cache'),
        npm_config_offline: 'true',
      };
      const netErrRe = /ECONNREFUSED|ENOTFOUND|EAI_AGAIN|fetch failed/i;

      const rtRes = await runRedactrail(
        [
          'scan',
          dirtyEnv,
          '--out',
          cleanOut,
          '--format',
          'json',
          '--fail-on',
          'high',
        ],
        { cwd: ws.dir, env: offlineEnv, timeoutMs: 10_000 },
      );
      expect(rtRes.timedOut).toBe(false);
      expect(rtRes.exitCode).toBe(1);
      expect(rtRes.stderr).not.toMatch(netErrRe);
      expect(parseCliFindingsJson(rtRes.stdout).length).toBeGreaterThanOrEqual(4);

      const sanitized = await ws.readFile('clean.env');
      expect(sanitized).not.toContain(SYNTHETIC_SECRETS.awsAccessKeyId);
      expect(sanitized).not.toContain(SYNTHETIC_SECRETS.stripeLive);

      const pgBefore = await runPipeguard(
        [
          'audit',
          wfPath,
          '--type',
          'github-actions',
          '--autofix',
          '--out',
          fixedWf,
          '--format',
          'json',
          '--fail-on',
          'high',
        ],
        { cwd: ws.dir, env: offlineEnv, timeoutMs: 10_000 },
      );
      expect(pgBefore.timedOut).toBe(false);
      expect(pgBefore.exitCode).toBe(1);
      expect(pgBefore.stderr).not.toMatch(netErrRe);
      const beforeCount = parseCliFindingsJson(pgBefore.stdout).length;
      expect(beforeCount).toBeGreaterThanOrEqual(5);

      const pgAfter = await runPipeguard(
        [
          'audit',
          fixedWf,
          '--type',
          'github-actions',
          '--format',
          'json',
          '--fail-on',
          'none',
        ],
        { cwd: ws.dir, env: offlineEnv, timeoutMs: 10_000 },
      );
      expect(pgAfter.timedOut).toBe(false);
      expect(pgAfter.exitCode).toBe(0);
      expect(pgAfter.stderr).not.toMatch(netErrRe);
      const afterCount = parseCliFindingsJson(pgAfter.stdout).length;
      expect(afterCount).toBeLessThan(beforeCount);
    }, 'pl05-offline-');
  });
});

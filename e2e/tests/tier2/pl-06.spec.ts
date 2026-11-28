import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { expect, test } from '../../helpers/zero-egress';
import {
  REPO_ROOT,
  parseCliFindingsJson,
  runPipeguard,
  runRedactrail,
  withTempDir,
} from '../../helpers/cli';
import { SYNTHETIC_SECRETS } from '../../helpers/data-fixtures';

const ACTIVE_LEMON_SQUEEZY_CHECKOUT_RE =
  /lemonsqueezy\.com\/(?:checkout|buy|products)|app\.lemonsqueezy\.com/i;
const LEMON_SQUEEZY_MENTION_RE = /lemonsqueezy|lemon\s*squeezy/i;
const HISTORICAL_REJECTION_CONTEXT_RE =
  /rejected|closed|not\s+use|do\s+not|shuts?\s*down|shutdown|removed|pivot|deprecated/i;
const LAUNCH_KIT_TEXT_EXT_RE =
  /\.(?:md|mdx|txt|html|json|ya?ml|svg|csv|env|sh|m?js|ts)$/i;

function walkRegularFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkRegularFiles(full));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out.sort();
}

function assertOnlyHistoricalRejectionMentions(
  content: string,
  label: string,
): void {
  expect(
    content,
    `${label}: must not contain active Lemon Squeezy checkout URLs`,
  ).not.toMatch(ACTIVE_LEMON_SQUEEZY_CHECKOUT_RE);

  const lines = content.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? '';
    if (LEMON_SQUEEZY_MENTION_RE.test(line)) {
      expect(
        HISTORICAL_REJECTION_CONTEXT_RE.test(line),
        `${label}:${i + 1}: Lemon Squeezy mention lacks explicit shutdown/rejection context: "${line.trim()}"`,
      ).toBe(true);
    }
  }
}

test.describe('PL-06 Tier 2 — Secret Hygiene, $0 Budget/Policy Compliance, Git Hygiene & Pulse Audit', () => {
  test('[PL-06] T2-1 Secret Hygiene Self-Scan: redactrail scan on STATE.json, LEDGER.md, HUMAN_CHECKPOINTS.md, README.md, and docs/launch-kit/ exits 0 (0 leaked secrets)', async () => {
    // Falsifiability negative control: prove redactrail catches real-format secrets at --fail-on high
    await withTempDir(async (ws) => {
      const leakPath = await ws.writeFile(
        'leak.env',
        [
          `AWS_ACCESS_KEY_ID=${SYNTHETIC_SECRETS.awsAccessKeyId}`,
          `GITHUB_TOKEN=${SYNTHETIC_SECRETS.githubPat}`,
        ].join('\n'),
      );
      const ctrlRes = await runRedactrail([
        'scan',
        leakPath,
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);
      expect(ctrlRes.timedOut).toBe(false);
      expect(ctrlRes.exitCode).toBe(1);
      expect(parseCliFindingsJson(ctrlRes.stdout).length).toBeGreaterThanOrEqual(
        2,
      );
    }, 'pl06-t2-1-ctrl-');

    const launchKitDir = path.resolve(REPO_ROOT, 'docs', 'launch-kit');
    expect(existsSync(launchKitDir), `Missing ${launchKitDir}`).toBe(true);
    expect(statSync(launchKitDir).isDirectory()).toBe(true);
    const launchKitFiles = walkRegularFiles(launchKitDir).filter((filePath) =>
      LAUNCH_KIT_TEXT_EXT_RE.test(filePath),
    );
    expect(launchKitFiles.length).toBeGreaterThanOrEqual(1);

    const targets = [
      path.resolve(REPO_ROOT, 'STATE.json'),
      path.resolve(REPO_ROOT, 'LEDGER.md'),
      path.resolve(REPO_ROOT, 'HUMAN_CHECKPOINTS.md'),
      path.resolve(REPO_ROOT, 'README.md'),
      path.resolve(REPO_ROOT, 'PRIVACY.md'),
      path.resolve(REPO_ROOT, 'SECURITY.md'),
      ...launchKitFiles,
    ];

    for (const filePath of targets) {
      const rel = path.relative(REPO_ROOT, filePath);
      expect(existsSync(filePath), `Missing target file ${rel}`).toBe(true);

      const res = await runRedactrail([
        'scan',
        filePath,
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);
      expect(res.timedOut, `${rel}: redactrail scan timed out`).toBe(false);
      expect(
        res.exitCode,
        `${rel}: redactrail detected critical/high leak (stdout=${res.stdout}, stderr=${res.stderr})`,
      ).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      const leakedSecrets = findings.filter(
        (f) =>
          f.severity === 'critical' ||
          f.severity === 'high' ||
          f.category === 'secret',
      );
      expect(
        leakedSecrets,
        `${rel}: leaked secret/high findings detected: ${JSON.stringify(leakedSecrets)}`,
      ).toEqual([]);
    }
  });

  test('[PL-06] T2-2 Budget & Policy Compliance: STATE.json, LEDGER.md, workflows & launch docs enforce $0 spend and zero active Lemon Squeezy usage', async () => {
    const stateRaw = readFileSync(path.resolve(REPO_ROOT, 'STATE.json'), 'utf8');
    const state = JSON.parse(stateRaw) as Record<string, unknown>;

    // Strict $0 hosting spend invariant
    expect(state.hosting_spend_usd).toBe(0);
    const revenue = state.revenue_usd as number;
    const cash = state.cash_balance_usd as number;
    expect(typeof revenue).toBe('number');
    expect(revenue).toBeGreaterThanOrEqual(0);
    expect(typeof cash).toBe('number');
    expect(cash).toBeGreaterThanOrEqual(0);
    expect(cash).toBe(revenue - (state.hosting_spend_usd as number));

    const ledgerRaw = readFileSync(path.resolve(REPO_ROOT, 'LEDGER.md'), 'utf8');
    expect(ledgerRaw).toMatch(/\*\*Starting Balance\*\*\s*\|\s*`?\$0(?:\.00)?`?/i);
    expect(ledgerRaw).toMatch(/\*\*Cumulative Spend\*\*\s*\|\s*`?\$0(?:\.00)?`?/i);

    const deltaLines = ledgerRaw
      .split('\n')
      .filter((line) => /Cost\s*\/\s*Revenue\s+Delta:/i.test(line));
    expect(deltaLines.length).toBeGreaterThanOrEqual(5);
    for (const line of deltaLines) {
      expect(
        line,
        `Non-zero spend delta found in LEDGER.md: "${line.trim()}"`,
      ).toMatch(/`?\$0(?:\.00)?`?\s*spend/i);
    }

    // Zero active Lemon Squeezy in STATE.json, LEDGER.md, HUMAN_CHECKPOINTS.md
    expect(JSON.stringify(state.deployment_tracks)).not.toMatch(
      LEMON_SQUEEZY_MENTION_RE,
    );
    expect(JSON.stringify(state.active_bets)).not.toMatch(
      LEMON_SQUEEZY_MENTION_RE,
    );
    assertOnlyHistoricalRejectionMentions(stateRaw, 'STATE.json');
    assertOnlyHistoricalRejectionMentions(ledgerRaw, 'LEDGER.md');
    expect(ledgerRaw).toMatch(/Polar\.sh|Creem|Gumroad/i);

    const checkpointsRaw = readFileSync(
      path.resolve(REPO_ROOT, 'HUMAN_CHECKPOINTS.md'),
      'utf8',
    );
    assertOnlyHistoricalRejectionMentions(checkpointsRaw, 'HUMAN_CHECKPOINTS.md');
    expect(checkpointsRaw).toMatch(/Polar\.sh|Creem|Gumroad/i);

    // Strict ZERO Lemon Squeezy mention across workflows, action, FUNDING, templates, README & launch-kit
    const strictZeroFiles: string[] = [
      path.resolve(REPO_ROOT, 'action.yml'),
      path.resolve(REPO_ROOT, '.github', 'FUNDING.yml'),
      path.resolve(REPO_ROOT, 'README.md'),
    ];

    const workflowsDir = path.resolve(REPO_ROOT, '.github', 'workflows');
    expect(existsSync(workflowsDir)).toBe(true);
    for (const f of readdirSync(workflowsDir).filter((n) => /\.ya?ml$/i.test(n))) {
      strictZeroFiles.push(path.join(workflowsDir, f));
    }

    const templatesDir = path.resolve(REPO_ROOT, '.github', 'ISSUE_TEMPLATE');
    expect(existsSync(templatesDir)).toBe(true);
    for (const f of readdirSync(templatesDir).filter((n) => /\.ya?ml$/i.test(n))) {
      strictZeroFiles.push(path.join(templatesDir, f));
    }

    const launchKitDir = path.resolve(REPO_ROOT, 'docs', 'launch-kit');
    expect(existsSync(launchKitDir)).toBe(true);
    const launchKitTextFiles = walkRegularFiles(launchKitDir).filter(
      (filePath) => LAUNCH_KIT_TEXT_EXT_RE.test(filePath),
    );
    expect(launchKitTextFiles.length).toBeGreaterThanOrEqual(1);
    strictZeroFiles.push(...launchKitTextFiles);

    for (const filePath of strictZeroFiles) {
      const rel = path.relative(REPO_ROOT, filePath);
      expect(existsSync(filePath), `Missing ${rel}`).toBe(true);
      const text = readFileSync(filePath, 'utf8');
      expect(
        text,
        `${rel}: prohibited Lemon Squeezy reference found`,
      ).not.toMatch(LEMON_SQUEEZY_MENTION_RE);
    }
  });

  test('[PL-06] T2-3 Git Hygiene: Zero files under .agents/teamwork/ are tracked in git index (git ls-files)', async () => {
    const teamworkTracked = spawnSync(
      'git',
      ['ls-files', '--', '.agents/teamwork'],
      { cwd: REPO_ROOT, encoding: 'utf8', timeout: 15_000 },
    );
    expect(teamworkTracked.status).toBe(0);
    expect(
      teamworkTracked.stdout.trim(),
      `Tracked files found under .agents/teamwork/:\n${teamworkTracked.stdout}`,
    ).toBe('');

    const secretFilesTracked = spawnSync(
      'git',
      ['ls-files', '--', '*.private.jwk.json', '.secrets', '.env.local'],
      { cwd: REPO_ROOT, encoding: 'utf8', timeout: 15_000 },
    );
    expect(secretFilesTracked.status).toBe(0);
    expect(
      secretFilesTracked.stdout.trim(),
      `Forbidden secret/key files tracked in git:\n${secretFilesTracked.stdout}`,
    ).toBe('');

    const envTracked = spawnSync(
      'git',
      ['ls-files', '--', '.agents/environment.json'],
      { cwd: REPO_ROOT, encoding: 'utf8', timeout: 15_000 },
    );
    expect(envTracked.status).toBe(0);
    expect(envTracked.stdout.trim()).toBe('.agents/environment.json');
  });

  test('[PL-06] T2-4 HUMAN_CHECKPOINTS.md contains zero personal credentials, private keys, or raw API tokens', async () => {
    const checkpointsPath = path.resolve(REPO_ROOT, 'HUMAN_CHECKPOINTS.md');
    expect(existsSync(checkpointsPath)).toBe(true);
    const content = readFileSync(checkpointsPath, 'utf8');

    const secretPatterns: ReadonlyArray<{ name: string; re: RegExp }> = [
      { name: 'AWS Access Key', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
      { name: 'GitHub PAT', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/ },
      {
        name: 'GitHub Fine-Grained PAT',
        re: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
      },
      { name: 'Stripe Key', re: /\bsk_(?:live|test)_[0-9A-Za-z]{16,}\b/ },
      {
        name: 'OpenAI/Anthropic Key',
        re: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b/,
      },
      {
        name: 'PEM/OpenSSH Private Key',
        re: /-----BEGIN (?:[A-Z ]*?)PRIVATE KEY-----/,
      },
      { name: 'Slack Token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
      {
        name: 'SendGrid Key',
        re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/,
      },
      { name: 'Google API Key', re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
      { name: 'Bearer Token', re: /\bBearer\s+[A-Za-z0-9._-]{20,}\b/ },
      {
        name: 'Credentialed DB URI',
        re: /[a-z]+:\/\/[^/\s:@]+:[^/\s@]+@[^\s]+/i,
      },
      {
        name: 'Signed License Key',
        re: /\bZS1E?\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/,
      },
    ];

    for (const pat of secretPatterns) {
      expect(
        content,
        `HUMAN_CHECKPOINTS.md leaked ${pat.name}`,
      ).not.toMatch(pat.re);
    }

    expect(content).toMatch(
      /offline|zero production secrets|outside this repository/i,
    );

    const scanRes = await runRedactrail([
      'scan',
      checkpointsPath,
      '--format',
      'json',
      '--fail-on',
      'high',
    ]);
    expect(scanRes.timedOut).toBe(false);
    expect(scanRes.exitCode).toBe(0);
    const findings = parseCliFindingsJson(scanRes.stdout);
    const bad = findings.filter(
      (f) =>
        f.severity === 'critical' ||
        f.severity === 'high' ||
        f.category === 'secret',
    );
    expect(bad).toEqual([]);
  });

  test('[PL-06] T2-5 venture-pulse.yml passes PipeGuard audit cleanly with zero critical/high RCE issues', async () => {
    const pulsePath = path.resolve(
      REPO_ROOT,
      '.github',
      'workflows',
      'venture-pulse.yml',
    );
    expect(existsSync(pulsePath), `Missing ${pulsePath}`).toBe(true);

    const res = await runPipeguard([
      'audit',
      pulsePath,
      '--type',
      'github-actions',
      '--format',
      'json',
      '--fail-on',
      'high',
    ]);
    expect(res.timedOut).toBe(false);
    expect(
      res.exitCode,
      `venture-pulse.yml failed PipeGuard --fail-on high (stdout=${res.stdout}, stderr=${res.stderr})`,
    ).toBe(0);

    const findings = parseCliFindingsJson(res.stdout);
    const highOrCrit = findings.filter(
      (f) => f.severity === 'critical' || f.severity === 'high',
    );
    expect(highOrCrit).toEqual([]);

    const rceSignalRe =
      /pull_request_target|script injection|curl\s*\|\s*bash|write-all/i;
    const rceFindings = findings.filter(
      (f) =>
        f.category === 'rce' || rceSignalRe.test(`${f.title} ${f.message}`),
    );
    expect(rceFindings).toEqual([]);

    // Direct workflow hardening checks
    const raw = readFileSync(pulsePath, 'utf8');
    expect(raw).toMatch(/^\s*permissions\s*:/m);
    expect(raw).not.toMatch(/permissions:\s*write-all/i);
    expect(raw).not.toMatch(/^\s*pull_request_target\s*:/m);
    expect(raw).toMatch(/^\s*timeout-minutes\s*:\s*\d+/m);
    expect(raw).not.toMatch(
      /\$\{\{\s*github\.event\.(?:issue|pull_request|comment)\b/,
    );
  });
});

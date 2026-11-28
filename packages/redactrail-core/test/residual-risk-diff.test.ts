import { describe, expect, it } from 'vitest';
import {
  buildRedactionDiff,
  BUILTIN_SAMPLES,
  INPUT_FORMATS,
  REDACTION_MODES,
  scanAndRedact,
  verifyResidualRisk,
  type InputFormat,
} from '../src/index.js';

const TOK_AWS = ['AKIA', '4R7Q9W2M8K5N3X6P'].join('');
const TOK_STRIPE = ['sk', 'live', '51N9xK2mQ8rV4wZ7pL3cT6bH1jF0yD9sA2eU4gW8nM3kP'].join('_');
const TOK_PG = ['postgresql://', 'admin', ':', 'P9xM4kR7vQ2nW8zL', '@db.meridian-pay.io:5432/app'].join('');

const FORMAT_FIXTURES: Readonly<Record<InputFormat, string>> = {
  har: BUILTIN_SAMPLES.find((s) => s.id === 'har-leak')!.content,
  json: JSON.stringify({
    email: 'maya.chen@meridian-pay.io',
    awsKey: TOK_AWS,
    stripe: TOK_STRIPE,
    card: '4532-8910-4726-3810',
  }, null, 2),
  jsonl:
    JSON.stringify({ email: 'maya.chen@meridian-pay.io', key: TOK_AWS }) +
    '\n' +
    JSON.stringify({ dsn: TOK_PG, ip: '198.51.100.17' }) +
    '\n',
  csv: BUILTIN_SAMPLES.find((s) => s.id === 'customer-csv')!.content,
  tsv: `id\temail\taws_key\tcard\n1\tmaya.chen@meridian-pay.io\t${TOK_AWS}\t4532-8910-4726-3810\n`,
  env: BUILTIN_SAMPLES.find((s) => s.id === 'prod-env')!.content,
  sql: `INSERT INTO users (email, stripe_key, ssn) VALUES ('maya.chen@meridian-pay.io', '${TOK_STRIPE}', '482-73-9104');\n`,
  log: BUILTIN_SAMPLES.find((s) => s.id === 'incident-log')!.content,
  text: BUILTIN_SAMPLES.find((s) => s.id === 'ai-prompt')!.content,
};

describe('RT-08: Unified Diff & Shift-Safe Residual-Risk Verification', () => {
  it('achieves 0 enabled residual findings across the full 36-cell (4 modes x 9 formats) matrix under explicit and auto format', () => {
    for (const fmt of INPUT_FORMATS) {
      const content = FORMAT_FIXTURES[fmt];
      for (const mode of REDACTION_MODES) {
        const res = scanAndRedact(content, { format: fmt, mode });
        expect(res.findings.length, `${fmt}/${mode} should detect findings`).toBeGreaterThan(0);
        expect(res.residualRisk.passed, `${fmt}/${mode} explicit residual check failed`).toBe(true);
        expect(res.residualRisk.enabledResidualCount, `${fmt}/${mode} residual count`).toBe(0);

        const autoCheck = verifyResidualRisk(res.sanitized, { format: 'auto' });
        expect(autoCheck.passed, `${fmt}/${mode} auto-format residual check failed`).toBe(true);
        expect(autoCheck.enabledResidualCount).toBe(0);
      }
    }
  });

  it('achieves 0 enabled residual findings across all 20 (5 samples x 4 modes) combinations', () => {
    for (const sample of BUILTIN_SAMPLES) {
      for (const mode of REDACTION_MODES) {
        const res = scanAndRedact(sample.content, { fileName: sample.fileName, mode });
        expect(res.findings.length).toBeGreaterThan(0);
        expect(res.residualRisk.passed, `${sample.id}/${mode} residual check failed`).toBe(true);
        expect(res.residualRisk.enabledResidualCount).toBe(0);
      }
    }
  });

  it('accounts shift-safely for disabled findings and catches leaked duplicate occurrences', () => {
    // Finding #1 (AWS key, 20 chars -> 26 chars, +6 shift) precedes Finding #2 (email, disabled)
    const input = `k=${TOK_AWS} first=maya.chen@meridian-pay.io second=maya.chen@meridian-pay.io`;
    const initial = scanAndRedact(input, { mode: 'mask' });
    const emails = initial.findings.filter((f) => f.type === 'EMAIL');
    expect(emails.length).toBe(2);

    // Disable ONLY the first email occurrence
    const toggled = scanAndRedact(input, {
      mode: 'mask',
      disabledFindingIds: [emails[0]!.findingId],
    });
    expect(toggled.sanitized).toBe(
      'k=[REDACTED:AWS_ACCESS_KEY] first=maya.chen@meridian-pay.io second=[REDACTED:EMAIL]',
    );
    expect(toggled.residualRisk.passed).toBe(true);
    expect(toggled.residualRisk.suppressedByToggleCount).toBe(1);
    expect(toggled.residualRisk.enabledResidualCount).toBe(0);

    // Now simulate a bug where BOTH emails remain unredacted even though only 1 was disabled!
    const brokenSanitized = 'k=[REDACTED:AWS_ACCESS_KEY] first=maya.chen@meridian-pay.io second=maya.chen@meridian-pay.io';
    const budgetCheck = verifyResidualRisk(brokenSanitized, {
      suppressedProjections: toggled.suppressedProjections,
    });
    expect(budgetCheck.passed).toBe(false);
    expect(budgetCheck.suppressedByToggleCount).toBe(1);
    expect(budgetCheck.enabledResidualCount).toBe(1);
  });

  it('detects injected residual secrets and produces clean unified diffs', () => {
    const cleanDiff = buildRedactionDiff('app.log', 'hello\n', 'hello\n');
    expect(cleanDiff).toBe('');

    const orig = `key=${TOK_AWS}\nstatus=ok\n`;
    const res = scanAndRedact(orig, { fileName: 'app.log', mode: 'mask' });
    expect(res.diff).toContain('--- a/app.log');
    expect(res.diff).toContain('+++ b/app.log');
    expect(res.diff).toContain('@@');
    expect(res.diff).toContain('+[REDACTED:AWS_ACCESS_KEY]'.replace('+', '+key='));

    const leaked = verifyResidualRisk(`${res.sanitized}\nleaked=${TOK_STRIPE}\n`);
    expect(leaked.passed).toBe(false);
    expect(leaked.enabledResidualCount).toBe(1);
  });

  it('forwards entropyEnabled: false to verifyResidualRisk() so disabled entropy never causes false failures (D1)', () => {
    const input = 'api_token=' + ['Zx9kLm2Pq7Rs4Tv8', 'Wx1Yz5Ab3Cd6Ef0Gh'].join('') + '\n';
    const res = scanAndRedact(input, { entropyEnabled: false, verifyResidual: true });
    expect(res.findings.length).toBe(0);
    expect(res.residualRisk.passed).toBe(true);
    expect(res.residualRisk.enabledResidualCount).toBe(0);
  });

  it('enforces single-use projection accounting so an unshifted disabled finding cannot hide a leaked duplicate (D2)', () => {
    const input = 'first=maya.chen@meridian-pay.io second=maya.chen@meridian-pay.io';
    const initial = scanAndRedact(input, { mode: 'mask' });
    expect(initial.findings.length).toBe(2);
    const f0 = initial.findings[0]!;

    const toggled = scanAndRedact(input, {
      mode: 'mask',
      disabledFindingIds: [f0.findingId],
    });
    expect(toggled.residualRisk.passed).toBe(true);
    expect(toggled.residualRisk.suppressedByToggleCount).toBe(1);

    // Simulate leaked duplicate occurrence #2 while occurrence #1 remained at its unshifted offset!
    const tamperedCheck = verifyResidualRisk(input, {
      format: toggled.format,
      fileName: toggled.fileName,
      disabledFindingIds: [f0.findingId],
      suppressedProjections: toggled.suppressedProjections,
    });
    expect(tamperedCheck.passed).toBe(false);
    expect(tamperedCheck.suppressedByToggleCount).toBe(1);
    expect(tamperedCheck.enabledResidualCount).toBe(1);
  });

  it('runs verifyResidualRisk() single-use projection accounting in O(R + P) linear time on 5,000 disabled findings (P2)', () => {
    const count = 5_000;
    const body = Array.from({ length: count }, (_, i) => `user${i}@acme.com`).join('\n');
    const shiftedInput = `lead=${TOK_AWS}\n${body}`;

    const first = scanAndRedact(shiftedInput, {
      format: 'text',
      mode: 'mask',
      includeDiff: false,
      verifyResidual: false,
    });
    const emailIds = first.findings.filter((f) => f.type === 'EMAIL').map((f) => f.findingId);
    expect(emailIds.length).toBe(count);

    const t0 = performance.now();
    const res = scanAndRedact(shiftedInput, {
      format: 'text',
      mode: 'mask',
      includeDiff: false,
      verifyResidual: true,
      disabledFindingIds: emailIds,
    });
    const elapsed = performance.now() - t0;

    expect(res.residualRisk.passed).toBe(true);
    expect(res.residualRisk.suppressedByToggleCount).toBe(count);
    expect(res.residualRisk.enabledResidualCount).toBe(0);
    expect(elapsed).toBeLessThan(3500);
  });
});

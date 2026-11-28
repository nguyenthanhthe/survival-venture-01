import React from 'react';
import { STRICT_META_CSP } from '@suite/config';

export function DocsPage() {
  return (
    <div className="space-y-8 max-w-4xl">
      <section className="space-y-2">
        <h1 className="text-2xl sm:text-3xl font-extrabold text-white">
          ZeroEgress CLI, GitHub Action &amp; Policy Documentation
        </h1>
        <p className="text-sm text-slate-300">
          Integrate RedacTrail secret/PII leak gates and PipeGuard CI/CD security + 2026 cost gates into
          local developer workflows, air-gapped networks, and GitHub Actions.
        </p>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
        <h2 className="text-lg font-bold text-emerald-300">Standalone Zero-Dependency ESM CLI</h2>
        <pre className="p-3 rounded-lg bg-slate-950 text-xs font-mono text-slate-200 overflow-x-auto">{`# RedacTrail single-file or stdin scan
node packages/cli/dist/redactrail.mjs scan sample.env --mode mask --out clean.env --format sarif --report-out rt.sarif

# RedacTrail AI response rehydration (plain or PBKDF2+AES-256-GCM encrypted vault)
node packages/cli/dist/redactrail.mjs rehydrate --input reply.txt --vault session.vault.json --passphrase "pass"

# PipeGuard audit with Nov 2026 cost simulator, autofix, and budget gate
node packages/cli/dist/pipeguard.mjs audit .github/workflows/ci.yml --runs-per-month 1000 --avg-seconds 65 --autofix --out ci.fixed.yml

# Unified entrypoint
node packages/cli/dist/cli.mjs pipeguard audit Dockerfile --type dockerfile --format json`}</pre>
        <div className="text-xs text-slate-300 space-y-1">
          <p><strong>Exit code 0:</strong> Zero findings above <code>--fail-on</code> threshold and within monthly budget.</p>
          <p><strong>Exit code 1:</strong> Findings above <code>--fail-on</code> threshold OR <code>--max-monthly-cost</code> exceeded.</p>
          <p><strong>Exit code 2:</strong> Usage error, missing file, parse error, invalid policy/baseline, or Pro feature without valid license.</p>
        </div>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
        <h2 className="text-lg font-bold text-cyan-300">Reusable GitHub Action</h2>
        <pre className="p-3 rounded-lg bg-slate-950 text-xs font-mono text-slate-200 overflow-x-auto">{`- name: Run PipeGuard Security & Cost Gate
  uses: nguyenthanhthe/survival-venture-01@v1
  with:
    tool: pipeguard
    path: .github/workflows/ci.yml
    format: sarif
    fail-on: high
    report-out: pipeguard.sarif`}</pre>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
        <h2 className="text-lg font-bold text-white">Policy YAML Schemas</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <h3 className="text-xs font-semibold text-emerald-300 mb-1">.redactrail.yml</h3>
            <pre className="p-3 rounded-lg bg-slate-950 text-xs font-mono text-slate-200 overflow-x-auto">{`version: 1
failClosed: true
allowlist:
  - "*@example.com"
customRules:
  - id: acme_account
    name: Acme Account ID
    pattern: "ACME-ACCT-[0-9]{6}"
    severity: high
    category: pii`}</pre>
          </div>
          <div>
            <h3 className="text-xs font-semibold text-cyan-300 mb-1">.pipeguard.yml</h3>
            <pre className="p-3 rounded-lg bg-slate-950 text-xs font-mono text-slate-200 overflow-x-auto">{`version: 1
requirePinnedSha: true
maxMonthlyCiCostUsd: 25
severityOverrides:
  PG-GHA-003: high
suppressions:
  - ruleId: PG-DF-015
    reason: Distroless base handles health externally
    expires: "2027-12-31"`}</pre>
          </div>
        </div>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-2">
        <h2 className="text-lg font-bold text-emerald-300">Strict Zero-Egress CSP</h2>
        <pre className="p-3 rounded-lg bg-slate-950 text-xs font-mono text-emerald-200 whitespace-pre-wrap break-all">
          {STRICT_META_CSP}
        </pre>
      </section>
    </div>
  );
}

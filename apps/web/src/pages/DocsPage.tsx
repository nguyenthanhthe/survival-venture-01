import React, { useState } from 'react';
import { STRICT_META_CSP } from '@suite/config';

function CopyCodeBlock({ title, code }: { title?: string; code: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(code);
      }
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between gap-2">
        {title ? <h3 className="text-xs font-semibold text-slate-300">{title}</h3> : <span />}
        <button
          type="button"
          onClick={() => void handleCopy()}
          className="px-2.5 py-1 rounded border border-slate-700 bg-slate-800 hover:bg-slate-700 text-[11px] font-medium text-slate-200 cursor-pointer"
        >
          {copied ? 'Copied!' : 'Copy'}
        </button>
      </div>
      <pre className="p-3 rounded-lg bg-slate-950 text-xs font-mono text-slate-200 overflow-x-auto">
        {code}
      </pre>
    </div>
  );
}

const RELEASE_CLI_SNIPPET = `# Download verified standalone Node 22+ ESM bundles (zero npm dependencies)
curl -sSLO https://github.com/nguyenthanhthe/survival-venture-01/releases/latest/download/redactrail.mjs
curl -sSLO https://github.com/nguyenthanhthe/survival-venture-01/releases/latest/download/pipeguard.mjs
curl -sSLO https://github.com/nguyenthanhthe/survival-venture-01/releases/latest/download/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt

# RedacTrail: sanitize HAR/logs/.env and emit SARIF 2.1.0
node redactrail.mjs scan sample.env --mode mask --out clean.env --format sarif --report-out rt.sarif

# RedacTrail: convert a browser .har capture into sanitized cURL commands (4xx/5xx errors only)
node redactrail.mjs scan capture.har --format curl --errors-only --fail-on none

# RedacTrail: rehydrate an AI response using a local or AES-256-GCM encrypted vault
node redactrail.mjs rehydrate --input reply.txt --vault session.vault.json --passphrase "$VAULT_PASSPHRASE"

# PipeGuard: audit GitHub Actions with Nov 2026 cost simulator, deterministic autofix & budget gate
node pipeguard.mjs audit .github/workflows/ci.yml --runs-per-month 1000 --avg-seconds 65 --autofix --out ci.fixed.yml

# PipeGuard: suppress legacy debt via baseline diffing (fail only on NEW regressions)
node pipeguard.mjs audit Dockerfile --baseline-out baseline.json
node pipeguard.mjs audit Dockerfile --baseline baseline.json --fail-on high`;

const GITHUB_ACTION_SNIPPET = `name: ZeroEgress DevSecOps Gate
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  devsec-gate:
    runs-on: ubuntu-24.04-arm
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6
        with:
          persist-credentials: false

      - name: Run PipeGuard Security & 2026 Cost Gate
        uses: nguyenthanhthe/survival-venture-01@v1
        with:
          tool: pipeguard
          path: .github/workflows/ci.yml
          format: sarif
          fail-on: high
          report-out: pipeguard.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: pipeguard.sarif`;

const PRE_COMMIT_SNIPPET = `# .pre-commit-config.yaml
repos:
  - repo: https://github.com/nguyenthanhthe/survival-venture-01
    rev: v1.3.0
    hooks:
      - id: redactrail-scan
      - id: pipeguard-audit`;

const REDACTRAIL_POLICY = `version: 1
failClosed: true
allowlist:
  - "*@example.com"
customRules:
  - id: acme_account
    name: Acme Account ID
    pattern: "ACME-ACCT-[0-9]{6}"
    severity: high
    category: pii`;

const PIPEGUARD_POLICY = `version: 1
requirePinnedSha: true
maxMonthlyCiCostUsd: 25
severityOverrides:
  PG-GHA-003: high
suppressions:
  - ruleId: PG-DF-015
    reason: Distroless base handles health externally
    expires: "2027-12-31"`;

export function DocsPage() {
  return (
    <div className="space-y-8 max-w-4xl">
      <section className="space-y-2">
        <h1 className="text-2xl sm:text-3xl font-extrabold text-white">
          ZeroEgress CLI, GitHub Action &amp; Policy Documentation
        </h1>
        <p className="text-sm text-slate-300">
          Integrate RedacTrail secret/PII leak gates and PipeGuard CI/CD security + Nov 2026 cost gates into
          local developer workflows, air-gapped networks, and GitHub Actions with zero cloud uploads.
        </p>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
        <h2 className="text-lg font-bold text-emerald-300">Standalone Zero-Dependency ESM CLI</h2>
        <CopyCodeBlock title="Download, verify SHA-256 & run locally (Node 22+)" code={RELEASE_CLI_SNIPPET} />
        <div className="text-xs text-slate-300 space-y-1 pt-1">
          <p><strong>Exit code 0:</strong> Zero findings above <code>--fail-on</code> threshold and within monthly budget.</p>
          <p><strong>Exit code 1:</strong> Findings above <code>--fail-on</code> threshold OR <code>--max-monthly-cost</code> exceeded.</p>
          <p><strong>Exit code 2:</strong> Usage error, missing file, parse error, invalid policy/baseline, or Pro feature without valid offline license.</p>
          <p className="pt-1 text-slate-400">
            Pass a Pro/Team offline key in CI via <code>--license-key &quot;$ZEROEGRESS_LICENSE_KEY&quot;</code> or the <code>ZEROEGRESS_LICENSE_KEY</code> environment variable (verified 100% offline).
          </p>
        </div>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
        <h2 className="text-lg font-bold text-cyan-300">Reusable GitHub Action + SARIF Code Scanning</h2>
        <CopyCodeBlock title=".github/workflows/devsec-gate.yml" code={GITHUB_ACTION_SNIPPET} />
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
        <h2 className="text-lg font-bold text-emerald-300">Local pre-commit Hooks (Zero Upload)</h2>
        <p className="text-xs text-slate-300">
          Block leaked secrets and insecure CI/Docker manifests before they ever enter git history. Self-bootstraps and SHA-256 verifies <code>devsec-kit.mjs</code> once into your local cache, then runs 100% offline.
        </p>
        <CopyCodeBlock title=".pre-commit-config.yaml" code={PRE_COMMIT_SNIPPET} />
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
        <h2 className="text-lg font-bold text-white">Policy YAML Schemas (Pro / Team)</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <CopyCodeBlock title=".redactrail.yml" code={REDACTRAIL_POLICY} />
          <CopyCodeBlock title=".pipeguard.yml" code={PIPEGUARD_POLICY} />
        </div>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
        <h2 className="text-lg font-bold text-amber-300">Nov 2026 GitHub Actions Runner Cost Reference</h2>
        <p className="text-xs text-slate-300">
          GitHub bills hosted runners in <strong>whole-minute increments</strong> (<code>Math.ceil(seconds / 60)</code>). A 65-second job pays for 120 seconds (45.8% rounding waste). Switching eligible Linux x64 jobs to ARM64 cuts per-minute spend by 16.7%, and migrating Linux-compatible macOS jobs cuts spend by 91.9%.
        </p>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-1.5 pr-4">Runner Label</th>
                <th className="py-1.5 pr-4">Nov 2026 Rate</th>
                <th className="py-1.5 pr-4">1,000 runs @ 65s (2 min billed)</th>
                <th className="py-1.5">Optimization Note</th>
              </tr>
            </thead>
            <tbody className="font-mono text-slate-200">
              <tr className="border-b border-slate-800/50">
                <td className="py-1.5 pr-4">ubuntu-24.04-arm</td>
                <td className="py-1.5 pr-4 text-emerald-300">$0.005/min</td>
                <td className="py-1.5 pr-4">$10.00/mo</td>
                <td className="py-1.5 font-sans text-slate-400">Lowest-cost hosted Linux runner</td>
              </tr>
              <tr className="border-b border-slate-800/50">
                <td className="py-1.5 pr-4">ubuntu-24.04 (x64)</td>
                <td className="py-1.5 pr-4">$0.006/min</td>
                <td className="py-1.5 pr-4">$12.00/mo</td>
                <td className="py-1.5 font-sans text-slate-400">Save 16.7% by moving to ARM64</td>
              </tr>
              <tr className="border-b border-slate-800/50">
                <td className="py-1.5 pr-4">windows-latest</td>
                <td className="py-1.5 pr-4">$0.010/min</td>
                <td className="py-1.5 pr-4">$20.00/mo</td>
                <td className="py-1.5 font-sans text-slate-400">Use only for Windows-specific builds</td>
              </tr>
              <tr>
                <td className="py-1.5 pr-4">macos-latest</td>
                <td className="py-1.5 pr-4 text-rose-300">$0.062/min</td>
                <td className="py-1.5 pr-4 text-rose-300">$124.00/mo</td>
                <td className="py-1.5 font-sans text-slate-400">10.3x Linux x64 — isolate signing/iOS steps</td>
              </tr>
            </tbody>
          </table>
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

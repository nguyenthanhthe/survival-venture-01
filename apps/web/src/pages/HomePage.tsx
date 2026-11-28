import React, { useState } from 'react';
import { withBase, type CommerceConfig, type SuiteRoute } from '@suite/config';

export interface HomePageProps {
  basePath: string;
  commerce: CommerceConfig;
  onNavigate: (route: SuiteRoute, hash?: string) => void;
}

const CLI_QUICKSTART = `# Zero-install CLI from GitHub Releases (Node 22+, zero npm deps)
curl -sSLO https://github.com/nguyenthanhthe/survival-venture-01/releases/latest/download/redactrail.mjs
curl -sSLO https://github.com/nguyenthanhthe/survival-venture-01/releases/latest/download/pipeguard.mjs

node redactrail.mjs scan app.har --mode tokenize --out clean.har
node pipeguard.mjs audit .github/workflows/ci.yml --runs-per-month 1000 --avg-seconds 65 --autofix`;

export function HomePage({ basePath, commerce, onNavigate }: HomePageProps) {
  const [copiedQuickstart, setCopiedQuickstart] = useState(false);

  const linkProps = (route: SuiteRoute, hash?: string) => ({
    href: `${withBase(route, basePath)}${hash ?? ''}`,
    onClick: (e: React.MouseEvent<HTMLAnchorElement>) => {
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
      e.preventDefault();
      onNavigate(route, hash);
    },
  });

  const handleCopyQuickstart = async () => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(CLI_QUICKSTART);
      }
      setCopiedQuickstart(true);
      setTimeout(() => setCopiedQuickstart(false), 2000);
    } catch {
      setCopiedQuickstart(false);
    }
  };

  return (
    <div className="space-y-10">
      <section className="rounded-2xl border border-slate-800 bg-gradient-to-br from-slate-900 via-slate-950 to-emerald-950/30 p-6 sm:p-10 space-y-5">
        <div className="inline-flex items-center gap-2 rounded-full border border-emerald-600/40 bg-emerald-950/60 px-3 py-1 text-xs font-medium text-emerald-300">
          Strict connect-src &apos;self&apos; CSP · 0 Bytes Uploaded · MIT + Offline Perpetual Pro
        </div>
        <h1 className="text-3xl sm:text-4xl font-extrabold tracking-tight text-white">
          Zero-Upload Developer Security, Privacy &amp; CI FinOps Suite
        </h1>
        <p className="max-w-3xl text-slate-300 text-sm sm:text-base leading-relaxed">
          Sanitize sensitive HAR traces, production logs, CSV exports, and AI prompts with{' '}
          <strong className="text-emerald-300">RedacTrail</strong> — or audit GitHub Actions, Dockerfiles,
          Kubernetes YAML, and Docker Compose for security risks and Nov 2026 CI cost waste with{' '}
          <strong className="text-cyan-300">PipeGuard</strong>. Everything runs 100% locally in your browser
          or standalone Node 22 ESM CLI.
        </p>
        <div className="flex flex-wrap gap-3 pt-1">
          <a
            {...linkProps('/redactrail/')}
            className="px-5 py-2.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold"
          >
            Launch RedacTrail Studio
          </a>
          <a
            {...linkProps('/pipeguard/')}
            className="px-5 py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-semibold"
          >
            Launch PipeGuard Studio
          </a>
          <a
            {...linkProps('/pricing/')}
            className="px-5 py-2.5 rounded-lg border border-cyan-600/60 bg-cyan-950/50 hover:bg-cyan-900/60 text-cyan-200 text-sm font-semibold"
          >
            {commerce.mode === 'commercial' ? 'Pro & Team Perpetual Plans ($29+)' : 'Free vs Pro & Team Plans'}
          </a>
          <a
            {...linkProps('/docs/')}
            className="px-5 py-2.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200 text-sm font-semibold"
          >
            CLI &amp; GitHub Action Docs
          </a>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2">
          <div className="rounded-lg border border-slate-800/80 bg-slate-950/70 p-3">
            <div className="text-lg font-extrabold font-mono text-emerald-300">100+</div>
            <div className="text-[11px] text-slate-400">Provider secret &amp; PII detectors</div>
          </div>
          <div className="rounded-lg border border-slate-800/80 bg-slate-950/70 p-3">
            <div className="text-lg font-extrabold font-mono text-cyan-300">70+</div>
            <div className="text-[11px] text-slate-400">GHA, Docker, K8s &amp; Compose rules</div>
          </div>
          <div className="rounded-lg border border-slate-800/80 bg-slate-950/70 p-3">
            <div className="text-lg font-extrabold font-mono text-amber-300">Nov 2026</div>
            <div className="text-[11px] text-slate-400">GHA runner cost &amp; rounding engine</div>
          </div>
          <div className="rounded-lg border border-slate-800/80 bg-slate-950/70 p-3">
            <div className="text-lg font-extrabold font-mono text-white">0 Bytes</div>
            <div className="text-[11px] text-slate-400">Uploaded — works in DevTools Offline</div>
          </div>
        </div>
      </section>

      {/* 1-Click Live Interactive Demos */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="text-lg font-bold text-white">Try Real-World Scenarios in 1 Click</h2>
          <span className="text-xs text-slate-400">Pre-loaded synthetic fixtures — zero uploads required</span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <a
            {...linkProps('/redactrail/har-sanitizer/', '#sample=har-leak')}
            className="rounded-xl border border-slate-800 bg-slate-900/70 hover:border-emerald-500/60 p-4 space-y-2 transition-colors"
          >
            <div className="text-[11px] font-bold uppercase tracking-wide text-emerald-400">RedacTrail · HAR 1.2</div>
            <div className="text-sm font-bold text-white">Scrub a Leaked HAR Trace</div>
            <p className="text-xs text-slate-400">
              Strip Bearer tokens, Cookies, JWTs &amp; query secrets while keeping valid HAR 1.2 structure.
            </p>
          </a>
          <a
            {...linkProps('/redactrail/ai-prompt-redactor/', '#sample=ai-prompt')}
            className="rounded-xl border border-slate-800 bg-slate-900/70 hover:border-emerald-500/60 p-4 space-y-2 transition-colors"
          >
            <div className="text-[11px] font-bold uppercase tracking-wide text-emerald-400">RedacTrail · LLM Vault</div>
            <div className="text-sm font-bold text-white">Tokenize AI Debug Prompt</div>
            <p className="text-xs text-slate-400">
              Replace PII &amp; keys with [EMAIL_01] tokens before prompting LLMs, then rehydrate locally.
            </p>
          </a>
          <a
            {...linkProps('/pipeguard/github-actions-audit/', '#sample=gha-rce-cost')}
            className="rounded-xl border border-slate-800 bg-slate-900/70 hover:border-cyan-500/60 p-4 space-y-2 transition-colors"
          >
            <div className="text-[11px] font-bold uppercase tracking-wide text-cyan-400">PipeGuard · GHA + FinOps</div>
            <div className="text-sm font-bold text-white">Fix RCE &amp; Cut CI Spend</div>
            <p className="text-xs text-slate-400">
              Catch pull_request_target RCE, unpinned actions &amp; whole-minute runner rounding waste.
            </p>
          </a>
          <a
            {...linkProps('/pipeguard/dockerfile-linter/', '#sample=dockerfile-root-bloated')}
            className="rounded-xl border border-slate-800 bg-slate-900/70 hover:border-cyan-500/60 p-4 space-y-2 transition-colors"
          >
            <div className="text-[11px] font-bold uppercase tracking-wide text-cyan-400">PipeGuard · CIS Docker</div>
            <div className="text-sm font-bold text-white">Harden Root Dockerfile</div>
            <p className="text-xs text-slate-400">
              Auto-generate git-apply patches for non-root USER, pinned base tags &amp; cache cleanup.
            </p>
          </a>
        </div>
      </section>

      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 space-y-4">
          <h2 className="text-xl font-bold text-emerald-300">RedacTrail — PII, Secret &amp; HAR Sanitizer</h2>
          <p className="text-sm text-slate-300">
            Format-preserving parsers for HAR 1.2, JSON, JSONL, RFC-4180 CSV, .env, SQL, and logs. Pair 100+
            provider secret detectors, Luhn/Mod-97 checksum PII checks, and Shannon entropy heuristics with
            reversible AI-prompt vaults and PBKDF2 + AES-256-GCM encrypted handoffs.
          </p>
          <div className="flex flex-wrap gap-2 text-xs">
            <a
              {...linkProps('/redactrail/har-sanitizer/')}
              className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-emerald-200"
            >
              HAR 1.2 Sanitizer →
            </a>
            <a
              {...linkProps('/redactrail/ai-prompt-redactor/')}
              className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-emerald-200"
            >
              AI Prompt Vault →
            </a>
            <a
              {...linkProps('/redactrail/log-env-scrubber/')}
              className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-emerald-200"
            >
              Log &amp; .env Scrubber →
            </a>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 space-y-4">
          <h2 className="text-xl font-bold text-cyan-300">PipeGuard — CI/CD &amp; Container Auditor</h2>
          <p className="text-sm text-slate-300">
            Exact line/column AST linting across GitHub Actions, multi-stage Dockerfiles, multi-doc Kubernetes
            YAML, and Docker Compose (OWASP CI/CD Top 10, CIS Docker, NSA/CISA K8s) plus Nov 2026 GitHub
            Actions whole-minute rounding cost simulation and deterministic git-apply auto-fix patches.
          </p>
          <div className="flex flex-wrap gap-2 text-xs">
            <a
              {...linkProps('/pipeguard/github-actions-audit/')}
              className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-cyan-200"
            >
              GitHub Actions Audit &amp; Cost →
            </a>
            <a
              {...linkProps('/pipeguard/dockerfile-linter/')}
              className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-cyan-200"
            >
              Dockerfile Linter →
            </a>
            <a
              {...linkProps('/pipeguard/k8s-hardening/')}
              className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-cyan-200"
            >
              K8s &amp; RBAC Hardening →
            </a>
          </div>
        </div>
      </section>

      {/* Zero-Install CLI Quickstart */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-bold text-white">Zero-Install Standalone CLI (Air-Gap &amp; CI Ready)</h2>
            <p className="text-xs text-slate-400">
              Single-file Node 22 ESM bundles with SHA-256 verification and deterministic exit codes (0 / 1 / 2).
            </p>
          </div>
          <button
            type="button"
            onClick={() => void handleCopyQuickstart()}
            className="px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-slate-200 cursor-pointer"
          >
            {copiedQuickstart ? 'Copied!' : 'Copy Quickstart'}
          </button>
        </div>
        <pre className="p-3 rounded-lg bg-slate-950 text-xs font-mono text-slate-200 overflow-x-auto">
          {CLI_QUICKSTART}
        </pre>
      </section>
    </div>
  );
}

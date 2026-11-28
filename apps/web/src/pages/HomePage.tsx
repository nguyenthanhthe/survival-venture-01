import React from 'react';
import { withBase, type SuiteRoute } from '@suite/config';

export interface HomePageProps {
  basePath: string;
  onNavigate: (route: SuiteRoute) => void;
}

export function HomePage({ basePath, onNavigate }: HomePageProps) {
  const linkProps = (route: SuiteRoute) => ({
    href: withBase(route, basePath),
    onClick: (e: React.MouseEvent<HTMLAnchorElement>) => {
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
      e.preventDefault();
      onNavigate(route);
    },
  });

  return (
    <div className="space-y-10">
      <section className="rounded-2xl border border-slate-800 bg-gradient-to-br from-slate-900 via-slate-950 to-emerald-950/30 p-6 sm:p-10 space-y-5">
        <div className="inline-flex items-center gap-2 rounded-full border border-emerald-600/40 bg-emerald-950/60 px-3 py-1 text-xs font-medium text-emerald-300">
          Strict connect-src &apos;self&apos; CSP · 0 Bytes Uploaded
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
            {...linkProps('/docs/')}
            className="px-5 py-2.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200 text-sm font-semibold"
          >
            CLI &amp; GitHub Action Docs
          </a>
        </div>
      </section>

      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 space-y-4">
          <h2 className="text-xl font-bold text-emerald-300">RedacTrail — PII, Secret &amp; HAR Sanitizer</h2>
          <p className="text-sm text-slate-300">
            Format-preserving parsers for HAR 1.2, JSON, JSONL, RFC-4180 CSV, .env, SQL, and logs. Pair 55+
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
    </div>
  );
}

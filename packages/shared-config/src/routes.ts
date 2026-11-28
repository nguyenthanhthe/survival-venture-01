import { buildCanonicalUrl, stripBase } from './basePath.js';
import { DEFAULT_BASE_PATH } from './constants.js';

export const SUITE_ROUTES = [
  '/',
  '/redactrail/',
  '/redactrail/har-sanitizer/',
  '/redactrail/ai-prompt-redactor/',
  '/redactrail/log-env-scrubber/',
  '/pipeguard/',
  '/pipeguard/github-actions-audit/',
  '/pipeguard/dockerfile-linter/',
  '/pipeguard/k8s-hardening/',
  '/pricing/',
  '/docs/',
] as const;

export type SuiteRoute = (typeof SUITE_ROUTES)[number];
export type RouteToolScope = 'suite' | 'redactrail' | 'pipeguard';

export interface RouteFaqItem {
  question: string;
  answer: string;
}

export interface RouteSeoMeta {
  route: SuiteRoute;
  tool: RouteToolScope;
  title: string;
  description: string;
  h1: string;
  ogTitle: string;
  ogDescription: string;
  ogImagePath: string;
  softwareCategory: 'SecurityApplication' | 'DeveloperApplication';
  keywords: readonly string[];
  defaultPreset?: string;
  faqItems: readonly RouteFaqItem[];
}

export const ROUTE_SEO_META: Readonly<Record<SuiteRoute, RouteSeoMeta>> = Object.freeze({
  '/': Object.freeze({
    route: '/',
    tool: 'suite',
    title: 'ZeroEgress DevSec Suite — Client-Side PII & CI Security Tools',
    description:
      '100% browser-local developer security suite combining RedacTrail (zero-upload PII, secret, HAR & AI-prompt sanitizer) and PipeGuard (CI/CD, Docker & K8s security + 2026 cost auditor).',
    h1: 'Zero-Upload Developer Security, Privacy & CI FinOps Suite',
    ogTitle: 'ZeroEgress DevSec Suite — Zero-Upload PII & CI/CD Security',
    ogDescription:
      'Sanitize HAR files, logs, and AI prompts or audit GitHub Actions, Dockerfiles, and Kubernetes YAML 100% locally under strict connect-src self CSP.',
    ogImagePath: '/og/suite.svg',
    softwareCategory: 'SecurityApplication',
    keywords: Object.freeze([
      'zero-egress security tools',
      'client-side PII redactor',
      'CI/CD security auditor',
      'GitHub Actions cost calculator',
      'offline DevSecOps suite',
    ]),
    faqItems: Object.freeze([
      Object.freeze({
        question: 'How does ZeroEgress guarantee that my files never leave my browser?',
        answer:
          "Every page enforces a strict Content-Security-Policy with connect-src 'self', script-src 'self', and form-action 'none', blocking third-party network egress at the browser engine level while executing all parsing and analysis locally in main-thread JS and Web Workers.",
      }),
      Object.freeze({
        question: 'What is the difference between RedacTrail and PipeGuard?',
        answer:
          'RedacTrail detects and redacts PII, 112 secret rules across 104+ providers, HAR cookies/headers/bodies, and AI prompt entities with reversible local tokenization, whereas PipeGuard statically audits GitHub Actions workflows, Dockerfiles, Kubernetes manifests, and Docker Compose files for security risks and 2026 CI runner cost waste.',
      }),
      Object.freeze({
        question: 'How does offline perpetual licensing work without phone-home API calls?',
        answer:
          'Pro and Team licenses are asymmetrically signed using ECDSA P-256 (ZS1.*) or Ed25519 (ZS1E.*) and verified locally via browser WebCrypto or Node 22 crypto with zero network requests.',
      }),
    ]),
  }),

  '/redactrail/': Object.freeze({
    route: '/redactrail/',
    tool: 'redactrail',
    title: 'RedacTrail — Zero-Upload PII, Secret & Trace Sanitizer',
    description:
      'Detect and sanitize PII, 112 secret rules across 104+ providers, HAR traces, JSON, CSV, SQL, logs, and .env files 100% client-side with reversible AI tokens and compliance receipts.',
    h1: 'RedacTrail: Browser-Local PII, Secret & Log Sanitizer',
    ogTitle: 'RedacTrail — 100% Client-Side PII & Secret Sanitizer',
    ogDescription:
      'Format-preserving redaction for HAR, JSON, CSV, .env, SQL, and logs with checksum-validated PII detection, entropy heuristics, and zero server uploads.',
    ogImagePath: '/og/redactrail.svg',
    softwareCategory: 'SecurityApplication',
    defaultPreset: 'auto',
    keywords: Object.freeze([
      'client-side PII redactor',
      'secret scanner browser',
      'HAR sanitizer',
      'reversible AI prompt redaction',
      'compliance sanitization certificate',
    ]),
    faqItems: Object.freeze([
      Object.freeze({
        question: 'Which file formats does RedacTrail parse without breaking syntax?',
        answer:
          'RedacTrail auto-detects and preserves structure across HAR 1.2 archives, JSON, JSONL, RFC-4180 CSV/TSV, .env files, SQL dumps, structured/unstructured logs, and plain text so outputs remain valid after redaction.',
      }),
      Object.freeze({
        question: 'What redaction modes are included and how does residual-risk verification work?',
        answer:
          'You can switch live between Category Mask ([REDACTED:TYPE]), Reversible Deterministic Token ([TYPE_01]), Partial Mask (AKIA****MPLE), and SHA-256 Pseudonym. After redacting, RedacTrail runs an automatic second-pass scan to confirm zero enabled residual findings remain.',
      }),
      Object.freeze({
        question: 'Can I enforce RedacTrail checks automatically in CI/CD pipelines?',
        answer:
          'Yes. The standalone zero-dependency redactrail ESM CLI, pre-commit hook, and reusable GitHub Action scan files, directories, or stdin locally and emit SARIF 2.1.0, Markdown, JUnit XML, or HTML compliance receipts with deterministic exit codes.',
      }),
    ]),
  }),

  '/redactrail/har-sanitizer/': Object.freeze({
    route: '/redactrail/har-sanitizer/',
    tool: 'redactrail',
    title: 'HAR File Sanitizer Online (100% Client-Side) — RedacTrail',
    description:
      'Active zero-upload replacement for archived HAR sanitizers. Inspect HAR 1.2 traces, scrub Authorization headers, Cookies, JWTs, query tokens & body PII, and export sanitized cURL commands locally.',
    h1: 'Client-Side HAR 1.2 Inspector & Selective Secret Sanitizer',
    ogTitle: 'Client-Side HAR 1.2 File Sanitizer — RedacTrail',
    ogDescription:
      'Scrub auth headers, session cookies, query tokens, JWTs, and response-body secrets from HAR files without uploading browser traces — plus 1-click sanitized cURL export.',
    ogImagePath: '/og/redactrail.svg',
    softwareCategory: 'SecurityApplication',
    defaultPreset: 'har-leak',
    keywords: Object.freeze([
      'HAR file sanitizer',
      'Google har-sanitizer alternative',
      'scrub HAR cookies locally',
      'client-side HAR redactor',
      'remove Authorization header HAR',
      'HAR to sanitized cURL',
      'sanitize HAR for ChatGPT Claude',
    ]),
    faqItems: Object.freeze([
      Object.freeze({
        question: 'Why should HAR files never be uploaded to third-party online sanitizers?',
        answer:
          'Browser HAR exports contain live session cookies, Bearer tokens, CSRF tokens, API keys, and full response bodies. RedacTrail processes HAR files strictly inside your browser memory under connect-src self CSP so no credentials ever touch a remote server.',
      }),
      Object.freeze({
        question: 'How does RedacTrail differ from Chrome sanitized HAR export or archived Google har-sanitizer?',
        answer:
          'Chrome built-in sanitized HAR export strips only three header types and empties cookies, leaving URL query tokens, form bodies, JWT claims, and response-body PII exposed. RedacTrail actively scrubs headers, query strings, request/response bodies, 102 secret rules, and checksum-verified PII while exporting valid HAR 1.2 or sanitized cURL commands.',
      }),
      Object.freeze({
        question: 'Does RedacTrail keep the sanitized HAR valid for Chrome DevTools and support tickets?',
        answer:
          'Yes. RedacTrail parses HAR 1.2 JSON structurally, lets you filter 4xx/5xx entries and inspect per-request secret counts, and preserves HTTP status codes, timings, and valid JSON syntax while scrubbing selected headers, query parameters, and body secrets.',
      }),
      Object.freeze({
        question: 'Can I generate an audit receipt proving a HAR trace was scrubbed before sharing?',
        answer:
          'RedacTrail Pro exports a self-contained HTML/Print-PDF and JSON Compliance Sanitization Certificate containing SHA-256 input/output digests, finding counts, and NIST SP 800-53 / SOC 2 CC6.1 / GDPR Art. 32 / ISO 27001 mappings with zero raw secrets.',
      }),
    ]),
  }),

  '/redactrail/ai-prompt-redactor/': Object.freeze({
    route: '/redactrail/ai-prompt-redactor/',
    tool: 'redactrail',
    title: 'AI Prompt PII Redactor & Reversible Vault — RedacTrail',
    description:
      'Tokenize emails, IPs, credentials, and customer PII into deterministic placeholders before pasting into LLMs, then rehydrate AI responses 100% locally.',
    h1: 'Reversible AI-Prompt PII Tokenizer & Local Rehydration Vault',
    ogTitle: 'Reversible AI Prompt PII Redactor — RedacTrail',
    ogDescription:
      'Replace sensitive customer data and secrets with consistent [EMAIL_01] / [IPV4_02] tokens for safe LLM debugging, then restore original values locally in one click.',
    ogImagePath: '/og/redactrail.svg',
    softwareCategory: 'SecurityApplication',
    defaultPreset: 'ai-prompt',
    keywords: Object.freeze([
      'AI prompt PII redactor',
      'LLM prompt anonymizer',
      'reversible tokenization vault',
      'local AI privacy tool',
      'AES-256-GCM encrypted vault',
    ]),
    faqItems: Object.freeze([
      Object.freeze({
        question: 'How does reversible deterministic tokenization help when debugging with LLMs?',
        answer:
          'Every unique entity receives a consistent placeholder such as [EMAIL_01] or [IPV4_02] across the entire prompt or stack trace, preserving relational context for the LLM while keeping real customer identifiers and secrets on your machine.',
      }),
      Object.freeze({
        question: 'How do I restore the original values in an AI-generated response?',
        answer:
          'Paste the AI output containing placeholders into the local Rehydrate panel and click Rehydrate. RedacTrail swaps placeholders back using your volatile in-browser vault with zero outbound network calls.',
      }),
      Object.freeze({
        question: 'Can I save a reversible vault securely across sessions or share it with a teammate?',
        answer:
          'RedacTrail Pro encrypts vault tables locally using WebCrypto PBKDF2 (600,000 SHA-256 iterations) and AES-256-GCM into a portable .vault.json file that deterministically rejects wrong passphrases or tampering.',
      }),
    ]),
  }),

  '/redactrail/log-env-scrubber/': Object.freeze({
    route: '/redactrail/log-env-scrubber/',
    tool: 'redactrail',
    title: 'Log, JSON & .env Secret Scanner in Browser — RedacTrail',
    description:
      'Scrub AWS, GitHub, Stripe, OpenAI, database URIs, PEM keys, Luhn cards, IBANs, and high-entropy secrets from logs, JSON, CSV, SQL, and .env files locally.',
    h1: 'Zero-Upload Log, JSON, CSV, SQL & .env Secret Scrubber',
    ogTitle: 'Client-Side Log, JSON & .env Secret Scrubber — RedacTrail',
    ogDescription:
      'Combine 112 secret rules across 104+ providers, checksum-verified PII detectors, and Shannon entropy heuristics without sending production logs off-device.',
    ogImagePath: '/og/redactrail.svg',
    softwareCategory: 'SecurityApplication',
    defaultPreset: 'env-prod',
    keywords: Object.freeze([
      'env secret scrubber',
      'production log PII cleaner',
      'Luhn credit card detector',
      'Shannon entropy secret scanner',
      'CSV JSON secret redaction',
    ]),
    faqItems: Object.freeze([
      Object.freeze({
        question: 'How does RedacTrail avoid false positives on numbers and IDs?',
        answer:
          'PII detectors validate mathematical checksums including Luhn for credit cards, ISO 7064 Mod-97 for IBANs, and valid US SSN area/group/serial rules, while the secret engine pairs 112 secret rules across 104+ providers with contextual key-name boosting and placeholder suppression.',
      }),
      Object.freeze({
        question: 'Will scrubbing a .env, JSON, or CSV file corrupt comments or column counts?',
        answer:
          'No. Format-preserving serializers keep .env variable names and comments intact, preserve RFC-4180 CSV quoting and column alignment, and output strictly JSON.parse()-valid JSON and JSONL.',
      }),
      Object.freeze({
        question: 'How does Shannon entropy detection handle unknown internal API keys?',
        answer:
          'Strings meeting the entropy threshold (default >= 4.2 bits/char and length >= 20) adjacent to sensitive key names like token, secret, password, or dsn are flagged while suppressing benign placeholders like YOUR_KEY_HERE and non-secret hashes.',
      }),
    ]),
  }),

  '/pipeguard/': Object.freeze({
    route: '/pipeguard/',
    tool: 'pipeguard',
    title: 'PipeGuard — Client-Side CI/CD & Container Security Auditor',
    description:
      'Audit GitHub Actions workflows, Dockerfiles, Kubernetes YAML, and Docker Compose locally with 70+ security rules, 2026 CI cost modeling, and deterministic auto-fix diffs.',
    h1: 'PipeGuard: Local GitHub Actions, Docker & K8s Security + Cost Auditor',
    ogTitle: 'PipeGuard — Client-Side CI/CD Security & 2026 Cost Auditor',
    ogDescription:
      'Catch workflow RCEs, unpinned actions, root containers, privileged pods, and GitHub Actions rounding waste 100% client-side with instant unified auto-fix patches.',
    ogImagePath: '/og/pipeguard.svg',
    softwareCategory: 'DeveloperApplication',
    defaultPreset: 'auto',
    keywords: Object.freeze([
      'GitHub Actions security linter',
      'Dockerfile CIS auditor',
      'Kubernetes hardening scanner',
      'Docker Compose security check',
      'CI FinOps cost optimizer',
    ]),
    faqItems: Object.freeze([
      Object.freeze({
        question: 'Which infrastructure and CI/CD configuration formats does PipeGuard support?',
        answer:
          'PipeGuard auto-detects and parses GitHub Actions workflows, multi-stage Dockerfiles (including line continuations and heredocs), multi-document Kubernetes YAML streams, and Docker Compose files with exact 1-indexed line and column diagnostics.',
      }),
      Object.freeze({
        question: 'Are PipeGuard auto-fix suggestions deterministic and git apply compatible?',
        answer:
          'Yes. Mechanical remediations such as top-level least-privilege permissions, timeout-minutes, concurrency cancellation, non-root Dockerfile USER instructions, and Kubernetes securityContext blocks produce valid patched configs and unified git apply diffs.',
      }),
      Object.freeze({
        question: 'How is the 0–100 Posture Score calculated and exported to CI?',
        answer:
          'PipeGuard weights findings by severity to compute an A–F posture grade, maps findings to OWASP CI/CD Top 10, CIS Docker Benchmark, and NSA/CISA Kubernetes Hardening, and exports GitHub Code Scanning SARIF 2.1.0, JUnit XML, and executive HTML/PDF reports.',
      }),
    ]),
  }),

  '/pipeguard/github-actions-audit/': Object.freeze({
    route: '/pipeguard/github-actions-audit/',
    tool: 'pipeguard',
    title: 'GitHub Actions Security Linter & 2026 Cost Calculator — PipeGuard',
    description:
      'Detect pull_request_target RCE, script injection, unpinned actions, and excessive runner costs using Nov 2026 GitHub Actions rates and whole-minute rounding math.',
    h1: 'GitHub Actions Security Linter & 2026 Runner Cost Simulator',
    ogTitle: 'GitHub Actions Security Audit & 2026 Cost Simulator — PipeGuard',
    ogDescription:
      'Audit workflows for OWASP CI/CD Top 10 vulnerabilities and calculate monthly Linux, ARM64, Windows, and macOS runner spend with whole-minute rounding waste analysis.',
    ogImagePath: '/og/pipeguard.svg',
    softwareCategory: 'DeveloperApplication',
    defaultPreset: 'gha-rce-cost',
    keywords: Object.freeze([
      'GitHub Actions security audit',
      'pull_request_target RCE detector',
      'GitHub Actions 2026 pricing calculator',
      'GitHub Actions whole minute rounding',
      'OWASP CI/CD Top 10 linter',
    ]),
    faqItems: Object.freeze([
      Object.freeze({
        question: 'What high-impact GitHub Actions vulnerabilities does PipeGuard detect?',
        answer:
          'PipeGuard flags pull_request_target combined with head ref checkout RCE, untrusted ${{ ... }} expression injection inside run scripts, unpinned third-party actions lacking 40-hex commit SHAs, write-all or missing permissions, secrets: inherit, and curl | bash patterns.',
      }),
      Object.freeze({
        question: 'How does the 2026 GitHub Actions cost and whole-minute rounding simulator work?',
        answer:
          'PipeGuard expands strategy.matrix combinations and runs-on labels against Nov 2026 per-minute rates ($0.006 Linux x64, $0.005 ARM64, $0.010 Windows, $0.062 macOS), quantifying billable whole-minute rounding overhead and savings from concurrency groups or ARM64 migration.',
      }),
      Object.freeze({
        question: 'Which workflow issues can PipeGuard auto-fix automatically?',
        answer:
          'PipeGuard deterministically inserts minimal top-level permissions: contents: read, adds safe job timeout-minutes guards, and configures cancel-in-progress concurrency blocks while generating a reviewable unified diff.',
      }),
    ]),
  }),

  '/pipeguard/dockerfile-linter/': Object.freeze({
    route: '/pipeguard/dockerfile-linter/',
    tool: 'pipeguard',
    title: 'Dockerfile CIS Security Linter & Cache Optimizer — PipeGuard',
    description:
      'Lint multi-stage Dockerfiles locally against CIS Docker Benchmark controls: non-root USER, pinned base images, secret ENV/ARG hygiene, apt cleanup, and layer caching.',
    h1: 'Client-Side Dockerfile CIS Security & Layer-Cache Linter',
    ogTitle: 'Dockerfile CIS Security & Cache Linter — PipeGuard',
    ogDescription:
      'Detect root containers, :latest tags, ENV secrets, busted COPY layer caches, and bloated apt layers with deterministic auto-fix diffs in your browser.',
    ogImagePath: '/og/pipeguard.svg',
    softwareCategory: 'DeveloperApplication',
    defaultPreset: 'dockerfile-root',
    keywords: Object.freeze([
      'Dockerfile security linter',
      'CIS Docker Benchmark checker',
      'Dockerfile layer cache optimizer',
      'non-root container check',
      'browser Dockerfile analyzer',
    ]),
    faqItems: Object.freeze([
      Object.freeze({
        question: 'Does PipeGuard understand multi-stage Dockerfiles, backslash continuations, and heredocs?',
        answer:
          'Yes. Its dedicated Dockerfile lexer and AST parser tracks build stages (FROM ... AS), resolves multiline backslash continuations, handles heredoc RUN/COPY blocks, and reports exact 1-indexed line and column spans.',
      }),
      Object.freeze({
        question: 'Which CIS Docker Benchmark security issues are checked?',
        answer:
          'PipeGuard enforces 20+ rules including missing non-root USER in final stages, unpinned or :latest base tags, secrets leaked via ENV or ARG, remote URL ADD instructions, chmod 777 or sudo usage, and missing HEALTHCHECK declarations.',
      }),
      Object.freeze({
        question: 'How does PipeGuard improve container build speed and image size?',
        answer:
          'It detects COPY . . placed before dependency installation (invalidating layer cache on every source edit), missing --no-install-recommends and /var/lib/apt/lists cleanup in apt-get commands, and heavy single-stage build toolchains.',
      }),
    ]),
  }),

  '/pipeguard/k8s-hardening/': Object.freeze({
    route: '/pipeguard/k8s-hardening/',
    tool: 'pipeguard',
    title: 'Kubernetes YAML Security Checker & RBAC Auditor — PipeGuard',
    description:
      'Audit multi-document Kubernetes manifests and Docker Compose files against NSA/CISA hardening guidance: privileged pods, capabilities, host mounts, limits, and wildcard RBAC.',
    h1: 'Multi-Document Kubernetes Hardening & RBAC Security Auditor',
    ogTitle: 'Kubernetes Hardening & RBAC YAML Auditor — PipeGuard',
    ogDescription:
      'Scan multi-doc Kubernetes YAML and Docker Compose stacks locally for privileged containers, hostPath mounts, cluster-admin bindings, and missing resource limits.',
    ogImagePath: '/og/pipeguard.svg',
    softwareCategory: 'DeveloperApplication',
    defaultPreset: 'k8s-privileged',
    keywords: Object.freeze([
      'Kubernetes YAML security scanner',
      'NSA CISA Kubernetes hardening',
      'Kubernetes RBAC wildcard audit',
      'Docker Compose security linter',
      'client-side K8s manifest checker',
    ]),
    faqItems: Object.freeze([
      Object.freeze({
        question: 'Can PipeGuard audit multi-document Kubernetes YAML files separated by ---?',
        answer:
          'Yes. PipeGuard parses every document in a multi-doc YAML stream with exact line-counter offsets across Deployment, Pod, DaemonSet, StatefulSet, CronJob, Ingress, Role, ClusterRole, and RoleBinding kinds.',
      }),
      Object.freeze({
        question: 'Which NSA/CISA Pod security and RBAC rules are enforced?',
        answer:
          'PipeGuard flags privileged containers, allowPrivilegeEscalation, missing runAsNonRoot, readOnlyRootFilesystem, or capabilities.drop: [ALL], hostNetwork/hostPID/hostPath usage, missing CPU/memory limits, :latest images, default namespace deployments, and wildcard or cluster-admin RBAC grants.',
      }),
      Object.freeze({
        question: 'Does PipeGuard also inspect Docker Compose files for container breakout risks?',
        answer:
          'Yes. Its Docker Compose analyzer detects privileged: true, /var/run/docker.sock mounts, network_mode: host, 0.0.0.0 database port exposures (5432/3306/6379/27017), plaintext passwords in environment maps, and missing read_only or cap_drop hardening.',
      }),
    ]),
  }),

  '/pricing/': Object.freeze({
    route: '/pricing/',
    tool: 'suite',
    title: 'Pricing & Offline Perpetual Licenses — ZeroEgress DevSec Suite',
    description:
      'Compare Free Community vs one-time perpetual Pro and Team offline licenses for RedacTrail ($29/$99), PipeGuard ($39/$129), and the ZeroEgress Suite Bundle ($59/$149).',
    h1: 'Transparent Free & One-Time Perpetual Pro/Team Licensing',
    ogTitle: 'ZeroEgress DevSec Suite Pricing — One-Time Perpetual Licenses',
    ogDescription:
      'No recurring SaaS subscriptions or telemetry lock-in. Unlock batch ZIP processing, policy YAML, encrypted vaults, SARIF/JUnit, and B2B invoices with an offline cryptographic key.',
    ogImagePath: '/og/suite.svg',
    softwareCategory: 'SecurityApplication',
    keywords: Object.freeze([
      'ZeroEgress pricing',
      'perpetual developer security license',
      'offline software license key',
      'B2B self-serve invoice generator',
      'RedacTrail PipeGuard Pro',
    ]),
    faqItems: Object.freeze([
      Object.freeze({
        question: 'Are Pro and Team licenses recurring subscriptions or one-time perpetual purchases?',
        answer:
          'All paid tiers are one-time perpetual licenses with zero recurring SaaS fees: RedacTrail ($29 Pro / $99 Team), PipeGuard ($39 Pro / $129 Team), and the combined ZeroEgress Suite Bundle ($59 Pro / $149 Team).',
      }),
      Object.freeze({
        question: 'Will my license work in air-gapped networks and CI runners without internet access?',
        answer:
          'Yes. Keys use offline ECDSA P-256 (ZS1.*) or Ed25519 (ZS1E.*) signatures verified purely via local WebCrypto or Node 22 crypto with zero license server phone-home calls.',
      }),
      Object.freeze({
        question: 'How do teams generate an invoice for procurement or expense reimbursement?',
        answer:
          'Every Pro and Team tier includes the built-in zero-egress B2B Invoice Generator on the Pricing page, outputting a printable HTML/Print-PDF accounting invoice with company name, Tax/VAT ID, seat count, and license reference.',
      }),
    ]),
  }),

  '/docs/': Object.freeze({
    route: '/docs/',
    tool: 'suite',
    title: 'CLI, GitHub Action, Policy YAML & CSP Docs — ZeroEgress Suite',
    description:
      'Reference guide for redactrail and pipeguard standalone ESM CLIs, reusable GitHub Action, .redactrail.yml / .pipeguard.yml policy packs, exit codes, and strict CSP proof.',
    h1: 'ZeroEgress CLI, Reusable GitHub Action & Policy Documentation',
    ogTitle: 'Documentation — ZeroEgress CLI, GitHub Action & Policy Packs',
    ogDescription:
      'Integrate zero-egress PII leak gates, CI/CD security linting, SARIF 2.1.0 uploads, and monthly CI spend budgets into local workflows and GitHub Actions.',
    ogImagePath: '/og/suite.svg',
    softwareCategory: 'DeveloperApplication',
    keywords: Object.freeze([
      'redactrail CLI documentation',
      'pipeguard GitHub Action',
      'SARIF 2.1.0 CI integration',
      'redactrail.yml pipeguard.yml schema',
      'Content-Security-Policy zero egress',
    ]),
    faqItems: Object.freeze([
      Object.freeze({
        question: 'What exit codes do the redactrail and pipeguard CLIs return in CI?',
        answer:
          'Both CLIs enforce deterministic exit codes: 0 when no findings exceed --fail-on (and CI budget passes), 1 when threshold findings or monthly cost limits are exceeded, and 2 on usage, parse, policy, or missing-license errors.',
      }),
      Object.freeze({
        question: 'How do I upload PipeGuard or RedacTrail findings to GitHub Code Scanning?',
        answer:
          'Run the CLI or reusable GitHub Action with --format sarif --report-out results.sarif and pass the OASIS SARIF 2.1.0 file directly to github/codeql-action/upload-sarif.',
      }),
      Object.freeze({
        question: 'How can security teams independently verify the web studio zero-egress guarantee?',
        answer:
          "Inspect the HTML <meta http-equiv=\"Content-Security-Policy\"> header (connect-src 'self'), open the Offline Trust Badge modal, or run the app in browser DevTools Offline mode — every scanner, diff engine, and cryptographic license check keeps working with zero network traffic.",
      }),
    ]),
  }),
});

const SUITE_ROUTE_SET: ReadonlySet<string> = new Set(SUITE_ROUTES);

export function isSuiteRoute(value: string): value is SuiteRoute {
  return SUITE_ROUTE_SET.has(value);
}

export function getRouteMeta(route: SuiteRoute): RouteSeoMeta {
  return ROUTE_SEO_META[route];
}

/**
 * Resolves a browser location pathname (with optional basePath and optional trailing slash)
 * to its matching RouteSeoMeta, or undefined for unknown paths.
 */
export function matchRouteMeta(
  pathname: string,
  basePath: string = DEFAULT_BASE_PATH,
): RouteSeoMeta | undefined {
  const stripped = stripBase(pathname, basePath);
  const normalized = stripped === '/' ? '/' : stripped.endsWith('/') ? stripped : `${stripped}/`;
  if (isSuiteRoute(normalized)) {
    return ROUTE_SEO_META[normalized];
  }
  return undefined;
}

export function getRouteCanonicalUrl(
  route: SuiteRoute,
  origin: string,
  basePath: string = DEFAULT_BASE_PATH,
): string {
  return buildCanonicalUrl(route, origin, basePath);
}

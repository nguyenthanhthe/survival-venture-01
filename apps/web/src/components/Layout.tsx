import React, { useEffect, useState } from 'react';
import {
  DEFAULT_COMMERCIAL_ORIGIN,
  getCheckoutUrl,
  REPO_URL,
  STRICT_META_CSP,
  SUITE_NAME,
  SUITE_VERSION,
  withBase,
  type CommerceConfig,
  type SuiteRoute,
} from '@suite/config';
import {
  DEV_TEST_DEMO_LICENSE_KEY,
  type ActiveLicenseState,
} from '../lib/licenseStore';

export interface LayoutProps {
  currentRoute: SuiteRoute;
  basePath: string;
  commerce: CommerceConfig;
  license: ActiveLicenseState;
  licenseModalOpen: boolean;
  onSetLicenseModalOpen: (open: boolean) => void;
  onActivateLicense: (key: string) => Promise<void>;
  onClearLicense: () => void;
  licenseFeedback: string;
  onNavigate: (route: SuiteRoute) => void;
  children: React.ReactNode;
}

export function Layout({
  currentRoute,
  basePath,
  commerce,
  license,
  licenseModalOpen,
  onSetLicenseModalOpen,
  onActivateLicense,
  onClearLicense,
  licenseFeedback,
  onNavigate,
  children,
}: LayoutProps) {
  const [trustModalOpen, setTrustModalOpen] = useState(false);
  const [keyInput, setKeyInput] = useState(license.key);
  const [externalOriginCount, setExternalOriginCount] = useState(0);
  const [metaCspText, setMetaCspText] = useState<string>(STRICT_META_CSP);

  useEffect(() => {
    setKeyInput(license.key);
  }, [license.key]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if (trustModalOpen) setTrustModalOpen(false);
        if (licenseModalOpen) onSetLicenseModalOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [trustModalOpen, licenseModalOpen, onSetLicenseModalOpen]);

  const openTrustModal = () => {
    try {
      const metaEl = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
      const content = metaEl?.getAttribute('content');
      if (content) setMetaCspText(content);

      const entries = performance.getEntriesByType('resource') as PerformanceResourceTiming[];
      const origin = window.location.origin;
      const extCount = entries.filter((entry) => {
        try {
          const u = new URL(entry.name);
          return u.origin !== origin && u.protocol !== 'data:' && u.protocol !== 'blob:';
        } catch {
          return false;
        }
      }).length;
      setExternalOriginCount(extCount);
    } catch {
      setExternalOriginCount(0);
    }
    setTrustModalOpen(true);
  };

  const handleNavClick = (route: SuiteRoute) => (e: React.MouseEvent<HTMLAnchorElement>) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
    e.preventDefault();
    onNavigate(route);
  };

  const isProActive = Boolean(license.result?.valid && license.result.payload);
  const licenseButtonLabel = isProActive
    ? `${license.result!.payload!.tier.toUpperCase()}${license.result!.isDemoKey ? ' (Demo)' : ''} Active`
    : 'Free Tier · Activate Pro';

  const navItems: Array<{ testId: string; route: SuiteRoute; label: string; active: boolean }> = [
    { testId: 'nav-home', route: '/', label: 'Home', active: currentRoute === '/' },
    {
      testId: 'nav-redactrail',
      route: '/redactrail/',
      label: 'RedacTrail',
      active: currentRoute.startsWith('/redactrail/'),
    },
    {
      testId: 'nav-pipeguard',
      route: '/pipeguard/',
      label: 'PipeGuard',
      active: currentRoute.startsWith('/pipeguard/'),
    },
    {
      testId: 'nav-pricing',
      route: '/pricing/',
      label: 'Pricing',
      active: currentRoute === '/pricing/',
    },
    {
      testId: 'nav-docs',
      route: '/docs/',
      label: 'Docs',
      active: currentRoute === '/docs/',
    },
  ];

  return (
    <div className="min-h-screen flex flex-col bg-slate-950 text-slate-100 overflow-x-hidden">
      <header className="sticky top-0 z-30 border-b border-slate-800 bg-slate-950/95 backdrop-blur">
        <div className="max-w-7xl mx-auto px-3 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2 sm:gap-4 min-w-0">
            <a
              href={withBase('/', basePath)}
              onClick={handleNavClick('/')}
              className="font-bold tracking-tight text-emerald-400 text-base sm:text-lg whitespace-nowrap"
            >
              ZeroEgress
            </a>
            <nav aria-label="Main navigation" className="flex flex-wrap items-center gap-1 sm:gap-2">
              {navItems.map((item) => (
                <a
                  key={item.route}
                  data-testid={item.testId}
                  href={withBase(item.route, basePath)}
                  onClick={handleNavClick(item.route)}
                  className={`px-2.5 py-1.5 rounded-md text-xs sm:text-sm font-medium transition-colors ${
                    item.active
                      ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                      : 'text-slate-300 hover:text-white hover:bg-slate-800/80'
                  }`}
                >
                  {item.label}
                </a>
              ))}
            </nav>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              data-testid="zero-egress-badge"
              onClick={openTrustModal}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-full text-xs font-semibold bg-emerald-950/80 text-emerald-300 border border-emerald-600/50 hover:bg-emerald-900/70 cursor-pointer"
            >
              <span className="inline-block w-2 h-2 rounded-full bg-emerald-400" />
              Zero-Egress · Offline Verified
            </button>

            <button
              type="button"
              data-testid="license-status-btn"
              onClick={() => onSetLicenseModalOpen(true)}
              className={`px-3 py-1.5 rounded-md text-xs font-semibold border cursor-pointer transition-colors ${
                isProActive
                  ? 'bg-cyan-950/80 text-cyan-200 border-cyan-500/50 hover:bg-cyan-900/70'
                  : 'bg-slate-800 text-slate-200 border-slate-700 hover:bg-slate-700'
              }`}
            >
              {licenseButtonLabel}
            </button>
          </div>
        </div>
      </header>

      <main className="flex-1 w-full max-w-7xl mx-auto px-3 sm:px-6 py-6 min-w-0">
        {children}
      </main>

      <footer className="border-t border-slate-800 bg-slate-950 py-5 text-xs text-slate-400">
        <div className="max-w-7xl mx-auto px-3 sm:px-6 flex flex-wrap items-center justify-between gap-2">
          <span>
            {SUITE_NAME} v{SUITE_VERSION} · Mode: <strong className="text-slate-300">{commerce.mode}</strong> · 100% Client-Side
          </span>
          <div className="flex flex-wrap items-center gap-4">
            <a href={REPO_URL} rel="noopener noreferrer" target="_blank" className="hover:text-emerald-300">
              GitHub Repository
            </a>
            <a
              href={commerce.sponsorsUrl}
              rel="noopener noreferrer"
              target="_blank"
              className="hover:text-emerald-300"
            >
              GitHub Sponsors
            </a>
          </div>
        </div>
      </footer>

      {trustModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Zero-Egress CSP & Offline Trust Proof"
          data-testid="trust-modal"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
        >
          <div className="w-full max-w-2xl rounded-xl border border-emerald-700/60 bg-slate-900 p-6 shadow-2xl space-y-4">
            <div className="flex items-start justify-between gap-4">
              <div>
                <h2 className="text-lg font-bold text-emerald-300">
                  Verifiable Zero-Egress &amp; Strict CSP Proof
                </h2>
                <p className="text-xs text-slate-400 mt-1">
                  All parsing, secret scanning, vault encryption, and license verification run locally on your device.
                </p>
              </div>
              <button
                type="button"
                aria-label="Close"
                onClick={() => setTrustModalOpen(false)}
                className="px-2.5 py-1 rounded bg-slate-800 text-slate-200 hover:bg-slate-700 text-xs cursor-pointer"
              >
                Close
              </button>
            </div>

            <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Runtime External Network Requests Observed</span>
                <span className="font-mono font-bold text-emerald-400">
                  {externalOriginCount} external requests
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Navigator Online State</span>
                <span className="font-mono text-slate-200">
                  {typeof navigator !== 'undefined' && navigator.onLine ? 'Online (offline-capable)' : 'Offline (full functionality active)'}
                </span>
              </div>
              <div className="pt-2 border-t border-slate-800">
                <div className="text-slate-400 mb-1">Active Meta Content-Security-Policy:</div>
                <pre className="p-2 rounded bg-slate-900 text-emerald-300 font-mono text-[11px] whitespace-pre-wrap break-all">
                  {metaCspText}
                </pre>
              </div>
            </div>

            <p className="text-xs text-slate-300">
              Try opening browser DevTools → Network → <strong>Offline</strong>. Every RedacTrail &amp; PipeGuard engine, Web Worker, diff viewer, and WebCrypto license check continues working locally.
            </p>
          </div>
        </div>
      )}

      {licenseModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Offline License Activation"
          data-testid="license-modal"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
        >
          <div className="w-full max-w-xl rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-2xl space-y-4">
            <div className="flex items-start justify-between gap-4">
              <div>
                <h2 className="text-lg font-bold text-cyan-300">
                  Offline Cryptographic License Activation
                </h2>
                <p className="text-xs text-slate-400 mt-1">
                  Verified 100% locally via WebCrypto ECDSA P-256 (<code>ZS1.*</code>) or Ed25519 (<code>ZS1E.*</code>) — zero phone-home calls.
                </p>
              </div>
              <button
                type="button"
                aria-label="Close"
                onClick={() => onSetLicenseModalOpen(false)}
                className="px-2.5 py-1 rounded bg-slate-800 text-slate-200 hover:bg-slate-700 text-xs cursor-pointer"
              >
                Close
              </button>
            </div>

            <div className="space-y-2">
              <label htmlFor="ze-license-key-input" className="block text-xs font-medium text-slate-300">
                License Key (ZS1.* or ZS1E.*)
              </label>
              <input
                id="ze-license-key-input"
                type="text"
                data-testid="license-key-input"
                value={keyInput}
                onChange={(e) => setKeyInput(e.target.value)}
                placeholder="ZS1.<payload>.<signature>"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                data-testid="license-activate-btn"
                onClick={() => void onActivateLicense(keyInput)}
                className="px-3.5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold cursor-pointer"
              >
                Activate License
              </button>
              <button
                type="button"
                data-testid="license-demo-btn"
                onClick={() => {
                  setKeyInput(DEV_TEST_DEMO_LICENSE_KEY);
                  void onActivateLicense(DEV_TEST_DEMO_LICENSE_KEY);
                }}
                className="px-3.5 py-2 rounded-lg bg-emerald-700 hover:bg-emerald-600 text-white text-xs font-semibold cursor-pointer"
              >
                Load Demo Pro Key
              </button>
              <button
                type="button"
                data-testid="license-clear-btn"
                onClick={() => {
                  setKeyInput('');
                  onClearLicense();
                }}
                className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold border border-slate-700 cursor-pointer"
              >
                Clear License
              </button>
            </div>

            <div
              data-testid="license-feedback"
              role="status"
              aria-live="polite"
              className={`rounded-lg border p-3 text-xs font-mono break-all ${
                license.result?.valid
                  ? 'border-emerald-700/60 bg-emerald-950/50 text-emerald-200'
                  : licenseFeedback
                    ? 'border-rose-700/60 bg-rose-950/50 text-rose-200'
                    : 'border-slate-800 bg-slate-950 text-slate-400'
              }`}
            >
              {licenseFeedback ||
                (license.result?.valid && license.result.payload
                  ? `Active: ${license.result.payload.prod} ${license.result.payload.tier.toUpperCase()} (${license.result.algorithm}${license.result.isDemoKey ? ', dev-test demo key' : ''}) — ${license.result.payload.seats} seat(s)`
                  : 'No active Pro license. Free single-file tools remain unlocked.')}
            </div>

            {commerce.mode === 'commercial' ? (
              <div className="rounded-lg border border-cyan-800/60 bg-cyan-950/30 p-3.5 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-bold text-cyan-200">
                    Need a Perpetual Offline License Key? (Instant Delivery)
                  </span>
                  <a
                    href={withBase('/pricing/', basePath)}
                    onClick={(e) => {
                      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
                      e.preventDefault();
                      onSetLicenseModalOpen(false);
                      onNavigate('/pricing/');
                    }}
                    className="text-[11px] font-semibold text-cyan-300 hover:underline"
                  >
                    Compare All 6 Plans &amp; B2B Invoice →
                  </a>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs">
                  {getCheckoutUrl(commerce, 'redactrailPro') && (
                    <a
                      href={getCheckoutUrl(commerce, 'redactrailPro')!}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-center py-1.5 px-2.5 rounded-md bg-emerald-700 hover:bg-emerald-600 text-white font-semibold"
                    >
                      RedacTrail Pro ($29)
                    </a>
                  )}
                  {getCheckoutUrl(commerce, 'pipeguardPro') && (
                    <a
                      href={getCheckoutUrl(commerce, 'pipeguardPro')!}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-center py-1.5 px-2.5 rounded-md bg-cyan-700 hover:bg-cyan-600 text-white font-semibold"
                    >
                      PipeGuard Pro ($39)
                    </a>
                  )}
                  {getCheckoutUrl(commerce, 'suitePro') && (
                    <a
                      href={getCheckoutUrl(commerce, 'suitePro')!}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-center py-1.5 px-2.5 rounded-md bg-indigo-600 hover:bg-indigo-500 text-white font-semibold"
                    >
                      Suite Bundle ($59)
                    </a>
                  )}
                </div>
              </div>
            ) : (
              <div className="text-[11px] text-slate-400 flex flex-wrap items-center justify-between gap-2">
                <span>Use &ldquo;Load Demo Pro Key&rdquo; to evaluate every Pro workflow offline.</span>
                <div className="flex items-center gap-3">
                  <a
                    href={withBase('/pricing/', basePath)}
                    onClick={(e) => {
                      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
                      e.preventDefault();
                      onSetLicenseModalOpen(false);
                      onNavigate('/pricing/');
                    }}
                    className="text-emerald-300 font-semibold hover:underline"
                  >
                    View Plans →
                  </a>
                  <a
                    href={`${DEFAULT_COMMERCIAL_ORIGIN}/pricing/`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-cyan-300 font-semibold hover:underline"
                  >
                    Commercial Storefront ↗
                  </a>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

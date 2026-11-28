import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  COMMERCIAL_CHECKOUT_URLS,
  COMMERCIAL_DEFAULT_PROVIDER,
  DEFAULT_BASE_PATH,
  getRouteMeta,
  matchRouteMeta,
  normalizeBasePath,
  resolveCommerceConfig,
  withBase,
  type SuiteRoute,
} from '@suite/config';
import { Layout } from './components/Layout';
import {
  loadStoredLicenseKey,
  saveStoredLicenseKey,
  verifyAndResolveLicense,
  type ActiveLicenseState,
} from './lib/licenseStore';
import { DocsPage } from './pages/DocsPage';
import { HomePage } from './pages/HomePage';
import { PipeGuardPage } from './pages/PipeGuardPage';
import { PricingPage } from './pages/PricingPage';
import { RedacTrailPage } from './pages/RedacTrailPage';

export function App() {
  const basePath = useMemo(
    () => normalizeBasePath(import.meta.env.BASE_URL ?? DEFAULT_BASE_PATH),
    [],
  );

  const commerce = useMemo(() => {
    const isCommercialBuild = import.meta.env.VITE_DEPLOY_MODE === 'commercial';
    return resolveCommerceConfig({
      VITE_DEPLOY_MODE: import.meta.env.VITE_DEPLOY_MODE,
      VITE_COMMERCE_PROVIDER:
        import.meta.env.VITE_COMMERCE_PROVIDER ||
        (isCommercialBuild ? COMMERCIAL_DEFAULT_PROVIDER : undefined),
      VITE_SPONSORS_URL: import.meta.env.VITE_SPONSORS_URL,
      VITE_PRO_REQUEST_ISSUE_URL: import.meta.env.VITE_PRO_REQUEST_ISSUE_URL,
      VITE_CHECKOUT_REDACTRAIL_PRO:
        import.meta.env.VITE_CHECKOUT_REDACTRAIL_PRO ||
        (isCommercialBuild ? COMMERCIAL_CHECKOUT_URLS.redactrailPro : undefined),
      VITE_CHECKOUT_REDACTRAIL_TEAM:
        import.meta.env.VITE_CHECKOUT_REDACTRAIL_TEAM ||
        (isCommercialBuild ? COMMERCIAL_CHECKOUT_URLS.redactrailTeam : undefined),
      VITE_CHECKOUT_PIPEGUARD_PRO:
        import.meta.env.VITE_CHECKOUT_PIPEGUARD_PRO ||
        (isCommercialBuild ? COMMERCIAL_CHECKOUT_URLS.pipeguardPro : undefined),
      VITE_CHECKOUT_PIPEGUARD_TEAM:
        import.meta.env.VITE_CHECKOUT_PIPEGUARD_TEAM ||
        (isCommercialBuild ? COMMERCIAL_CHECKOUT_URLS.pipeguardTeam : undefined),
      VITE_CHECKOUT_SUITE_PRO:
        import.meta.env.VITE_CHECKOUT_SUITE_PRO ||
        (isCommercialBuild ? COMMERCIAL_CHECKOUT_URLS.suitePro : undefined),
      VITE_CHECKOUT_SUITE_TEAM:
        import.meta.env.VITE_CHECKOUT_SUITE_TEAM ||
        (isCommercialBuild ? COMMERCIAL_CHECKOUT_URLS.suiteTeam : undefined),
    });
  }, []);

  const resolveCurrentRoute = useCallback((): SuiteRoute => {
    const matched = matchRouteMeta(window.location.pathname, basePath);
    return matched ? matched.route : '/';
  }, [basePath]);

  const [currentRoute, setCurrentRoute] = useState<SuiteRoute>(() => resolveCurrentRoute());
  const [license, setLicense] = useState<ActiveLicenseState>(() => ({
    key: loadStoredLicenseKey(),
    result: null,
  }));
  const [licenseModalOpen, setLicenseModalOpen] = useState(false);
  const [licenseFeedback, setLicenseFeedback] = useState('');

  // Verify any persisted license key offline on startup
  useEffect(() => {
    const stored = loadStoredLicenseKey();
    if (!stored) return;
    let cancelled = false;
    void verifyAndResolveLicense(stored).then((res) => {
      if (cancelled) return;
      if (res.valid) {
        setLicense({ key: stored, result: res });
      } else {
        saveStoredLicenseKey('');
        setLicense({ key: '', result: null });
      }
    });
    return () => {
      cancelled = true;
    };
  }, []);

  // Listen to browser back/forward navigation
  useEffect(() => {
    const onPopState = () => {
      setCurrentRoute(resolveCurrentRoute());
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, [resolveCurrentRoute]);

  // Keep <title> and canonical link synchronized on client-side navigation
  useEffect(() => {
    const meta = getRouteMeta(currentRoute);
    document.title = meta.title;
    const descEl = document.querySelector('meta[name="description"]');
    if (descEl) descEl.setAttribute('content', meta.description);
  }, [currentRoute]);

  const handleNavigate = useCallback(
    (route: SuiteRoute, hash?: string) => {
      const normalizedHash = hash ? (hash.startsWith('#') ? hash : `#${hash}`) : '';
      const targetPath = withBase(route, basePath);
      const targetUrl = `${targetPath}${normalizedHash}`;
      if (window.location.pathname !== targetPath || window.location.hash !== normalizedHash) {
        window.history.pushState(null, '', targetUrl);
      }
      setCurrentRoute(route);
      window.scrollTo({ top: 0 });
    },
    [basePath],
  );

  const handleActivateLicense = useCallback(async (rawKey: string) => {
    const trimmed = rawKey.trim();
    if (!trimmed) {
      setLicenseFeedback('Invalid license key: enter a valid ZS1.* or ZS1E.* key.');
      return;
    }
    const res = await verifyAndResolveLicense(trimmed);
    if (!res.valid || !res.payload) {
      setLicenseFeedback(
        `License rejected (${res.error ?? 'INVALID_FORMAT'}). Please check your key and try again.`,
      );
      return;
    }
    saveStoredLicenseKey(trimmed);
    setLicense({ key: trimmed, result: res });
    setLicenseFeedback(
      `Activated ${res.payload.prod} ${res.payload.tier.toUpperCase()} (${res.algorithm}${res.isDemoKey ? ', dev-test demo key' : ''}) — ${res.payload.seats} seat(s).`,
    );
  }, []);

  const handleClearLicense = useCallback(() => {
    saveStoredLicenseKey('');
    setLicense({ key: '', result: null });
    setLicenseFeedback('License cleared. Reverted to Free tier.');
  }, []);

  const handleRequirePro = useCallback((reason: string) => {
    setLicenseFeedback(`Pro license required for ${reason}. Activate a valid key or load the Demo Pro Key.`);
    setLicenseModalOpen(true);
  }, []);

  const renderPage = () => {
    if (currentRoute === '/') {
      return <HomePage basePath={basePath} commerce={commerce} onNavigate={handleNavigate} />;
    }
    if (currentRoute.startsWith('/redactrail/')) {
      return (
        <RedacTrailPage
          key={currentRoute}
          route={currentRoute}
          license={license}
          onRequirePro={handleRequirePro}
        />
      );
    }
    if (currentRoute.startsWith('/pipeguard/')) {
      return (
        <PipeGuardPage
          key={currentRoute}
          route={currentRoute}
          license={license}
          onRequirePro={handleRequirePro}
        />
      );
    }
    if (currentRoute === '/pricing/') {
      return (
        <PricingPage
          commerce={commerce}
          onOpenLicenseModal={() => setLicenseModalOpen(true)}
        />
      );
    }
    return <DocsPage />;
  };

  return (
    <Layout
      currentRoute={currentRoute}
      basePath={basePath}
      commerce={commerce}
      license={license}
      licenseModalOpen={licenseModalOpen}
      onSetLicenseModalOpen={setLicenseModalOpen}
      onActivateLicense={handleActivateLicense}
      onClearLicense={handleClearLicense}
      licenseFeedback={licenseFeedback}
      onNavigate={handleNavigate}
    >
      {renderPage()}
    </Layout>
  );
}

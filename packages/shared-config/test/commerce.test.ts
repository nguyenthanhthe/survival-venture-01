import { describe, expect, it } from 'vitest';
import {
  COMMERCIAL_CHECKOUT_URLS,
  COMMERCIAL_DEFAULT_PROVIDER,
  createCommerceConfig,
  DEFAULT_CHECKOUT_URLS,
  DEFAULT_COMMERCE_CONFIG,
  DEFAULT_PRO_REQUEST_ISSUE_URL,
  DEFAULT_SPONSORS_URL,
  detectCommerceProvider,
  getCheckoutUrl,
  hasLiveCheckout,
  isBlockedCheckoutHost,
  normalizeDeployMode,
  resolveCommerceConfig,
  sanitizeCheckoutUrl,
  sanitizeHttpsUrl,
  type CommerceConfig,
} from '../src/index.js';

describe('@suite/config commerce', () => {
  it('exposes ToS-safe oss-demo defaults with empty checkout URLs', () => {
    expect(DEFAULT_COMMERCE_CONFIG.mode).toBe('oss-demo');
    expect(DEFAULT_COMMERCE_CONFIG.provider).toBe('unconfigured');
    expect(DEFAULT_COMMERCE_CONFIG.sponsorsUrl).toBe(DEFAULT_SPONSORS_URL);
    expect(DEFAULT_COMMERCE_CONFIG.proRequestIssueUrl).toBe(DEFAULT_PRO_REQUEST_ISSUE_URL);
    expect(Object.values(DEFAULT_COMMERCE_CONFIG.checkoutUrls).every((u) => u === '')).toBe(true);
    expect(hasLiveCheckout(DEFAULT_COMMERCE_CONFIG)).toBe(false);
  });

  it('normalizes unknown deploy modes safely to oss-demo', () => {
    expect(normalizeDeployMode(undefined)).toBe('oss-demo');
    expect(normalizeDeployMode('')).toBe('oss-demo');
    expect(normalizeDeployMode('oss-demo')).toBe('oss-demo');
    expect(normalizeDeployMode('staging')).toBe('oss-demo');
    expect(normalizeDeployMode('commercial')).toBe('commercial');
    expect(normalizeDeployMode('  COMMERCIAL ')).toBe('commercial');
  });

  it('keeps provider as unconfigured when checkout URLs are empty even if explicit provider is supplied', () => {
    const cfg = createCommerceConfig({ mode: 'commercial', provider: 'polar' });
    expect(cfg.provider).toBe('unconfigured');
    expect(hasLiveCheckout(cfg)).toBe(false);
  });

  it('auto-detects Polar, Creem, and Gumroad from HTTPS URLs and rejects Lemon Squeezy', () => {
    const polarCfg = createCommerceConfig({
      mode: 'commercial',
      checkoutUrls: { suitePro: 'https://buy.polar.sh/polar_cl_example' },
    });
    expect(polarCfg.provider).toBe('polar');

    const creemCfg = createCommerceConfig({
      mode: 'commercial',
      checkoutUrls: { redactrailPro: 'https://checkout.creem.io/prod_123' },
    });
    expect(creemCfg.provider).toBe('creem');

    const gumroadCfg = createCommerceConfig({
      mode: 'commercial',
      checkoutUrls: { pipeguardPro: 'https://zeroegress.gumroad.com/l/pipeguard-pro' },
    });
    expect(gumroadCfg.provider).toBe('gumroad');

    const gumCoCfg = createCommerceConfig({
      mode: 'commercial',
      checkoutUrls: { pipeguardTeam: 'https://gum.co/pipeguard-team' },
    });
    expect(gumCoCfg.provider).toBe('gumroad');

    const customDomainExplicit = createCommerceConfig({
      mode: 'commercial',
      provider: 'creem',
      checkoutUrls: { suiteTeam: 'https://pay.zeroegress.dev/suite-team' },
    });
    expect(customDomainExplicit.provider).toBe('creem');
    expect(hasLiveCheckout(customDomainExplicit, 'suiteTeam')).toBe(true);

    const deprecatedProvider = createCommerceConfig({
      mode: 'commercial',
      provider: 'lemonsqueezy',
      checkoutUrls: { suitePro: 'https://zeroegress.lemonsqueezy.com/buy/abc' },
    });
    expect(deprecatedProvider.provider).toBe('unconfigured');
    expect(deprecatedProvider.checkoutUrls.suitePro).toBe('');
    expect(hasLiveCheckout(deprecatedProvider)).toBe(false);
    expect(getCheckoutUrl(deprecatedProvider, 'suitePro')).toBeNull();
    expect(
      detectCommerceProvider(deprecatedProvider.checkoutUrls, 'lemonsqueezy'),
    ).toBe('unconfigured');
  });

  it('blocks Lemon Squeezy hosts, unconfigured providers, and embedded URL credentials unconditionally', () => {
    // Embedded credentials rejected by sanitizeHttpsUrl & sanitizeCheckoutUrl
    expect(sanitizeHttpsUrl('https://user:pass@buy.polar.sh/checkout')).toBe('');
    expect(sanitizeHttpsUrl('https://user:@buy.polar.sh/checkout')).toBe('');
    expect(sanitizeHttpsUrl('https://:pass@buy.polar.sh/checkout')).toBe('');
    expect(sanitizeCheckoutUrl('https://user:pass@buy.polar.sh/checkout')).toBe('');

    // Lemon Squeezy host blocklist (root, subdomain, uppercase, FQDN trailing dot)
    expect(isBlockedCheckoutHost('lemonsqueezy.com')).toBe(true);
    expect(isBlockedCheckoutHost('zeroegress.lemonsqueezy.com')).toBe(true);
    expect(isBlockedCheckoutHost('STORE.LEMONSQUEEZY.COM.')).toBe(true);
    expect(isBlockedCheckoutHost('buy.polar.sh')).toBe(false);
    expect(isBlockedCheckoutHost('notlemonsqueezy.com')).toBe(false);
    expect(sanitizeCheckoutUrl('https://zeroegress.lemonsqueezy.com/buy/abc')).toBe('');
    expect(sanitizeCheckoutUrl('https://lemonsqueezy.com./checkout/buy/abc')).toBe('');

    // Case 1: explicit provider 'lemonsqueezy' + lemonsqueezy URL
    const cfg1 = createCommerceConfig({
      mode: 'commercial',
      provider: 'lemonsqueezy',
      checkoutUrls: { suitePro: 'https://zeroegress.lemonsqueezy.com/buy/abc' },
    });
    expect(cfg1.provider).toBe('unconfigured');
    expect(cfg1.checkoutUrls.suitePro).toBe('');
    expect(hasLiveCheckout(cfg1)).toBe(false);
    expect(getCheckoutUrl(cfg1, 'suitePro')).toBeNull();

    // Case 2: omitted provider + lemonsqueezy URL
    const cfg2 = createCommerceConfig({
      mode: 'commercial',
      checkoutUrls: { suitePro: 'https://store.lemonsqueezy.com/checkout/buy/abc' },
    });
    expect(cfg2.provider).toBe('unconfigured');
    expect(cfg2.checkoutUrls.suitePro).toBe('');
    expect(hasLiveCheckout(cfg2)).toBe(false);
    expect(getCheckoutUrl(cfg2, 'suitePro')).toBeNull();

    // Case 3: explicit provider 'polar' + lemonsqueezy URL
    const cfg3 = createCommerceConfig({
      mode: 'commercial',
      provider: 'polar',
      checkoutUrls: { suitePro: 'https://zeroegress.lemonsqueezy.com/buy/abc' },
    });
    expect(cfg3.provider).toBe('unconfigured');
    expect(cfg3.checkoutUrls.suitePro).toBe('');
    expect(hasLiveCheckout(cfg3)).toBe(false);
    expect(getCheckoutUrl(cfg3, 'suitePro')).toBeNull();

    // Case 4: omitted provider + arbitrary unrecognized host
    const cfg4 = createCommerceConfig({
      mode: 'commercial',
      checkoutUrls: { suitePro: 'https://evil-phish.example.com/pay' },
    });
    expect(cfg4.provider).toBe('unconfigured');
    expect(hasLiveCheckout(cfg4)).toBe(false);
    expect(hasLiveCheckout(cfg4, 'suitePro')).toBe(false);
    expect(getCheckoutUrl(cfg4, 'suitePro')).toBeNull();

    // Defense-in-depth against manually constructed CommerceConfig bypassing createCommerceConfig
    const manualLemon: CommerceConfig = {
      mode: 'commercial',
      provider: 'polar',
      sponsorsUrl: DEFAULT_SPONSORS_URL,
      proRequestIssueUrl: DEFAULT_PRO_REQUEST_ISSUE_URL,
      checkoutUrls: {
        ...DEFAULT_CHECKOUT_URLS,
        suitePro: 'https://zeroegress.lemonsqueezy.com/buy/abc',
      },
    };
    expect(hasLiveCheckout(manualLemon)).toBe(false);
    expect(hasLiveCheckout(manualLemon, 'suitePro')).toBe(false);
    expect(getCheckoutUrl(manualLemon, 'suitePro')).toBeNull();

    const manualUnconfigured: CommerceConfig = {
      mode: 'commercial',
      provider: 'unconfigured',
      sponsorsUrl: DEFAULT_SPONSORS_URL,
      proRequestIssueUrl: DEFAULT_PRO_REQUEST_ISSUE_URL,
      checkoutUrls: {
        ...DEFAULT_CHECKOUT_URLS,
        suitePro: 'https://buy.polar.sh/suite-pro',
      },
    };
    expect(hasLiveCheckout(manualUnconfigured)).toBe(false);
    expect(hasLiveCheckout(manualUnconfigured, 'suitePro')).toBe(false);
    expect(getCheckoutUrl(manualUnconfigured, 'suitePro')).toBeNull();
  });

  it('sanitizes and rejects non-HTTPS or XSS-bearing URLs', () => {
    expect(sanitizeHttpsUrl('http://polar.sh/checkout')).toBe('');
    expect(sanitizeHttpsUrl('javascript:alert(1)')).toBe('');
    expect(sanitizeHttpsUrl('data:text/html,<script>alert(1)</script>')).toBe('');
    expect(sanitizeHttpsUrl('not a url')).toBe('');
    expect(sanitizeHttpsUrl('https://buy.polar.sh/ok')).toBe('https://buy.polar.sh/ok');

    const cfg = createCommerceConfig({
      mode: 'commercial',
      sponsorsUrl: 'javascript:alert(1)',
      proRequestIssueUrl: 'http://insecure.example.com',
      checkoutUrls: {
        suitePro: 'javascript:alert(1)',
        redactrailPro: 'http://buy.polar.sh/insecure',
      },
    });
    expect(cfg.sponsorsUrl).toBe(DEFAULT_SPONSORS_URL);
    expect(cfg.proRequestIssueUrl).toBe(DEFAULT_PRO_REQUEST_ISSUE_URL);
    expect(cfg.checkoutUrls.suitePro).toBe('');
    expect(cfg.checkoutUrls.redactrailPro).toBe('');
    expect(cfg.provider).toBe('unconfigured');
  });

  it('enforces GitHub Pages ToS guard: oss-demo mode NEVER reports live checkout even with URLs set', () => {
    const ossWithUrls = createCommerceConfig({
      mode: 'oss-demo',
      checkoutUrls: {
        suitePro: 'https://buy.polar.sh/suite-pro',
        redactrailPro: 'https://buy.polar.sh/rt-pro',
      },
    });
    expect(ossWithUrls.mode).toBe('oss-demo');
    expect(ossWithUrls.provider).toBe('polar');
    expect(hasLiveCheckout(ossWithUrls)).toBe(false);
    expect(hasLiveCheckout(ossWithUrls, 'suitePro')).toBe(false);
    expect(getCheckoutUrl(ossWithUrls, 'suitePro')).toBeNull();
  });

  it('activates live checkout per-SKU in commercial mode', () => {
    const commercialCfg = createCommerceConfig({
      mode: 'commercial',
      checkoutUrls: {
        suitePro: 'https://buy.polar.sh/suite-pro',
      },
    });
    expect(hasLiveCheckout(commercialCfg)).toBe(true);
    expect(hasLiveCheckout(commercialCfg, 'suitePro')).toBe(true);
    expect(hasLiveCheckout(commercialCfg, 'suiteTeam')).toBe(false);
    expect(getCheckoutUrl(commercialCfg, 'suitePro')).toBe('https://buy.polar.sh/suite-pro');
    expect(getCheckoutUrl(commercialCfg, 'suiteTeam')).toBeNull();
  });

  it('resolves both Vite-prefixed and Node env maps cleanly and supports no-arg calls', () => {
    const fromVite = resolveCommerceConfig({
      VITE_DEPLOY_MODE: 'commercial',
      VITE_CHECKOUT_SUITE_PRO: 'https://buy.polar.sh/suite-pro',
      VITE_CHECKOUT_PIPEGUARD_TEAM: 'https://buy.polar.sh/pg-team',
      DEV: true,
    });
    expect(fromVite.mode).toBe('commercial');
    expect(fromVite.provider).toBe('polar');
    expect(getCheckoutUrl(fromVite, 'suitePro')).toBe('https://buy.polar.sh/suite-pro');
    expect(getCheckoutUrl(fromVite, 'pipeguardTeam')).toBe('https://buy.polar.sh/pg-team');

    const fromNode = resolveCommerceConfig({
      DEPLOY_MODE: 'commercial',
      COMMERCE_PROVIDER: 'creem',
      CHECKOUT_REDACTRAIL_PRO: 'https://checkout.creem.io/rt-pro',
    });
    expect(fromNode.mode).toBe('commercial');
    expect(fromNode.provider).toBe('creem');
    expect(getCheckoutUrl(fromNode, 'redactrailPro')).toBe('https://checkout.creem.io/rt-pro');

    const defaultCall = resolveCommerceConfig();
    expect(defaultCall.mode).toBe('oss-demo');
  });

  it('activates all 6 Gumroad MoR SKUs from COMMERCIAL_CHECKOUT_URLS in commercial mode only', () => {
    const liveCfg = createCommerceConfig({
      mode: 'commercial',
      provider: COMMERCIAL_DEFAULT_PROVIDER,
      checkoutUrls: COMMERCIAL_CHECKOUT_URLS,
    });
    expect(liveCfg.provider).toBe('gumroad');
    expect(hasLiveCheckout(liveCfg)).toBe(true);
    for (const sku of Object.keys(COMMERCIAL_CHECKOUT_URLS) as Array<keyof typeof COMMERCIAL_CHECKOUT_URLS>) {
      expect(getCheckoutUrl(liveCfg, sku)).toBe(COMMERCIAL_CHECKOUT_URLS[sku]);
    }

    const ossBlocked = createCommerceConfig({
      mode: 'oss-demo',
      provider: COMMERCIAL_DEFAULT_PROVIDER,
      checkoutUrls: COMMERCIAL_CHECKOUT_URLS,
    });
    expect(hasLiveCheckout(ossBlocked)).toBe(false);
    expect(getCheckoutUrl(ossBlocked, 'suitePro')).toBeNull();
  });
});

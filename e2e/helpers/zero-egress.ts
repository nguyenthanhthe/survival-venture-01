import { readFile } from 'node:fs/promises';
import { test as base, expect } from '@playwright/test';
import type {
  BrowserContext,
  ConsoleMessage,
  Locator,
  Page,
  Request,
  Response,
  Route,
  WebSocket,
  WebSocketRoute,
} from '@playwright/test';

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

/** Exhaustive Contract #6 data-testid catalog (all 76 verbatim stable opaque-box anchors). */
export const TEST_IDS = {
  // Global Navigation & Trust (14)
  navHome: 'nav-home',
  navRedactrail: 'nav-redactrail',
  navPipeguard: 'nav-pipeguard',
  navPricing: 'nav-pricing',
  navDocs: 'nav-docs',
  zeroEgressBadge: 'zero-egress-badge',
  trustModal: 'trust-modal',
  licenseStatusBtn: 'license-status-btn',
  licenseModal: 'license-modal',
  licenseKeyInput: 'license-key-input',
  licenseActivateBtn: 'license-activate-btn',
  licenseDemoBtn: 'license-demo-btn',
  licenseClearBtn: 'license-clear-btn',
  licenseFeedback: 'license-feedback',
  // RedacTrail Workbench /redactrail/* (28)
  rtInput: 'rt-input',
  rtFileInput: 'rt-file-input',
  rtFormatSelect: 'rt-format-select',
  rtModeSelect: 'rt-mode-select',
  rtSampleHar: 'rt-sample-har',
  rtSampleLog: 'rt-sample-log',
  rtSampleAi: 'rt-sample-ai',
  rtSampleCsv: 'rt-sample-csv',
  rtSampleEnv: 'rt-sample-env',
  rtOutput: 'rt-output',
  rtFindingsList: 'rt-findings-list',
  rtResidualBadge: 'rt-residual-badge',
  rtDiffView: 'rt-diff-view',
  rtHarTable: 'rt-har-table',
  rtHarFilterErrors: 'rt-har-filter-errors',
  rtRehydrateInput: 'rt-rehydrate-input',
  rtRehydrateBtn: 'rt-rehydrate-btn',
  rtRehydrateOutput: 'rt-rehydrate-output',
  rtPolicyInput: 'rt-policy-input',
  rtPolicyApplyBtn: 'rt-policy-apply-btn',
  rtVaultPassphrase: 'rt-vault-passphrase',
  rtVaultExportBtn: 'rt-vault-export-btn',
  rtVaultImportInput: 'rt-vault-import-input',
  rtExportReceiptBtn: 'rt-export-receipt-btn',
  rtExportSarifBtn: 'rt-export-sarif-btn',
  rtExportJunitBtn: 'rt-export-junit-btn',
  rtExportZipBtn: 'rt-export-zip-btn',
  rtCopyPresetBtn: 'rt-copy-preset-btn',
  // PipeGuard Workbench /pipeguard/* (28)
  pgInput: 'pg-input',
  pgFileInput: 'pg-file-input',
  pgTypeSelect: 'pg-type-select',
  pgSampleGha: 'pg-sample-gha',
  pgSampleDockerfile: 'pg-sample-dockerfile',
  pgSampleK8s: 'pg-sample-k8s',
  pgSampleCompose: 'pg-sample-compose',
  pgPostureScore: 'pg-posture-score',
  pgPostureGrade: 'pg-posture-grade',
  pgFindingsList: 'pg-findings-list',
  pgFilterSeverity: 'pg-filter-severity',
  pgFilterStandard: 'pg-filter-standard',
  pgRunsInput: 'pg-runs-input',
  pgDurationInput: 'pg-duration-input',
  pgMonthlyCost: 'pg-monthly-cost',
  pgRoundingWaste: 'pg-rounding-waste',
  pgSavingsEstimate: 'pg-savings-estimate',
  pgAutofixBtn: 'pg-autofix-btn',
  pgAutofixDiff: 'pg-autofix-diff',
  pgAutofixApplyBtn: 'pg-autofix-apply-btn',
  pgPolicyInput: 'pg-policy-input',
  pgPolicyApplyBtn: 'pg-policy-apply-btn',
  pgBudgetStatus: 'pg-budget-status',
  pgExportPatchBtn: 'pg-export-patch-btn',
  pgExportZipBtn: 'pg-export-zip-btn',
  pgExportReportBtn: 'pg-export-report-btn',
  pgExportSarifBtn: 'pg-export-sarif-btn',
  pgExportJunitBtn: 'pg-export-junit-btn',
  // Pricing & Invoice /pricing/ (6)
  pricingGrid: 'pricing-grid',
  invoiceForm: 'invoice-form',
  invoiceBuyerName: 'invoice-buyer-name',
  invoiceBuyerEmail: 'invoice-buyer-email',
  invoiceGenerateBtn: 'invoice-generate-btn',
  invoicePreview: 'invoice-preview',
} as const;

export type TestId = (typeof TEST_IDS)[keyof typeof TEST_IDS];

export interface EgressViolation {
  url: string;
  method: string;
  resourceType: string;
  source: 'route' | 'request' | 'websocket';
  timestamp: number;
}

export interface ZeroEgressGuard {
  readonly violations: readonly EgressViolation[];
  assertNoViolations(contextLabel?: string): void;
  clear(): void;
  dispose(): Promise<void>;
}

export interface DownloadedArtifact {
  filename: string;
  buffer: Buffer;
  text: string;
  sizeBytes: number;
}

export interface GotoRouteOptions {
  hash?: string;
  query?: string;
  waitUntil?: 'load' | 'domcontentloaded' | 'networkidle' | 'commit';
  /** Expected HTTP status code (default 200). Pass null to skip status assertion (e.g., 404 tests). */
  expectStatus?: number | null;
}

export interface DemoLicenseResult {
  key: string | null;
  feedbackText: string;
}

export interface ZeroEgressFixtures {
  zeroEgress: ZeroEgressGuard;
  pageErrors: Error[];
  consoleErrors: string[];
}

export interface ZeroEgressOptions {
  allowPageErrors: boolean;
}

const ALLOWED_LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]']);
const ALLOWED_LOCAL_SCHEMES = new Set(['data:', 'about:']);
const LICENSE_KEY_REGEX =
  /(?<![A-Za-z0-9_-])ZS1E?\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?![A-Za-z0-9_-])/;
const PRO_LOCK_TEXT_REGEX = /\bpro\b|license|upgrade|locked|activate/i;

/**
 * Strictly allows ONLY loopback HTTP (`127.0.0.1`, `localhost`, `[::1]`) without
 * embedded credentials, plus local schemes `data:` and `about:`, and `blob:` URLs
 * whose embedded origin is itself an allowed loopback HTTP origin.
 * Blocks all `https://`, external `http://`, foreign `blob:`, `ws://`, `wss://`,
 * `ftp://`, `file://`, and host-spoofing attempts.
 */
export function isAllowedEgressUrl(rawUrl: string): boolean {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return false;
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  if (parsed.protocol === 'blob:') {
    const inner = parsed.href.slice('blob:'.length);
    if (!/^http:/i.test(inner)) {
      return false;
    }
    return isAllowedEgressUrl(inner);
  }
  if (ALLOWED_LOCAL_SCHEMES.has(parsed.protocol)) {
    return true;
  }
  if (parsed.protocol === 'http:') {
    if (parsed.username || parsed.password) {
      return false;
    }
    return ALLOWED_LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  }
  return false;
}

/**
 * Installs a 3-layer zero-egress interceptor on a Playwright BrowserContext:
 * 1. `context.route('**\/*')` — aborts any disallowed HTTP/HTTPS request with `blockedbyclient`.
 * 2. `context.on('request')` — backup observer for redirects/preloads/service-worker requests.
 * 3. `context.routeWebSocket('**\/*')` + `page.on('websocket')` — blocks and records disallowed WS/WSS connections.
 */
export async function createZeroEgressGuard(
  context: BrowserContext,
): Promise<ZeroEgressGuard> {
  const violations: EgressViolation[] = [];
  const seenRequests = new WeakSet<Request>();
  const seenSockets = new WeakSet<WebSocket>();
  const attachedPages = new WeakSet<Page>();
  const wsRouteRecordedUrls = new Map<string, number>();

  const recordRequestViolation = (
    req: Request,
    source: 'route' | 'request',
  ): void => {
    if (seenRequests.has(req)) {
      return;
    }
    seenRequests.add(req);
    violations.push({
      url: req.url(),
      method: req.method(),
      resourceType: req.resourceType(),
      source,
      timestamp: Date.now(),
    });
  };

  const routeHandler = async (route: Route): Promise<void> => {
    const req = route.request();
    const url = req.url();
    if (!isAllowedEgressUrl(url)) {
      recordRequestViolation(req, 'route');
      await route.abort('blockedbyclient').catch(() => {});
      return;
    }
    await route.continue().catch(() => {});
  };

  const requestHandler = (req: Request): void => {
    if (!isAllowedEgressUrl(req.url())) {
      recordRequestViolation(req, 'request');
    }
  };

  const wsRouteHandler = (ws: WebSocketRoute): void => {
    const url = ws.url();
    if (!isAllowedEgressUrl(url)) {
      wsRouteRecordedUrls.set(url, Date.now());
      violations.push({
        url,
        method: 'WS',
        resourceType: 'websocket',
        source: 'websocket',
        timestamp: Date.now(),
      });
      void ws
        .close({ code: 1008, reason: 'Zero-egress violation' })
        .catch(() => {});
      return;
    }
    ws.connectToServer();
  };

  const wsPageHandler = (ws: WebSocket): void => {
    if (seenSockets.has(ws)) {
      return;
    }
    seenSockets.add(ws);
    const url = ws.url();
    if (!isAllowedEgressUrl(url)) {
      const routedAt = wsRouteRecordedUrls.get(url);
      if (routedAt !== undefined && Date.now() - routedAt < 1000) {
        return;
      }
      violations.push({
        url,
        method: 'WS',
        resourceType: 'websocket',
        source: 'websocket',
        timestamp: Date.now(),
      });
    }
  };

  const attachPageWs = (page: Page): void => {
    if (attachedPages.has(page)) {
      return;
    }
    attachedPages.add(page);
    page.on('websocket', wsPageHandler);
  };

  const pageHandler = (page: Page): void => {
    attachPageWs(page);
  };

  await context.route('**/*', routeHandler);
  context.on('request', requestHandler);

  let wsRouteInstalled = false;
  if (typeof context.routeWebSocket === 'function') {
    await context.routeWebSocket('**/*', wsRouteHandler);
    wsRouteInstalled = true;
  }

  for (const p of context.pages()) {
    attachPageWs(p);
  }
  context.on('page', pageHandler);

  return {
    get violations(): readonly EgressViolation[] {
      return violations;
    },
    assertNoViolations(contextLabel?: string): void {
      if (violations.length === 0) {
        return;
      }
      const header = contextLabel
        ? `Zero-egress violation(s) detected during "${contextLabel}":`
        : 'Zero-egress violation(s) detected:';
      const lines = violations.map(
        (v) => `  - [${v.source}] ${v.method} (${v.resourceType}) ${v.url}`,
      );
      throw new Error(`${header}\n${lines.join('\n')}`);
    },
    clear(): void {
      violations.length = 0;
      wsRouteRecordedUrls.clear();
    },
    async dispose(): Promise<void> {
      context.off('request', requestHandler);
      context.off('page', pageHandler);
      for (const p of context.pages()) {
        p.off('websocket', wsPageHandler);
      }
      await context.unroute('**/*', routeHandler).catch(() => {});
      if (wsRouteInstalled && typeof context.unrouteAll === 'function') {
        await context.unrouteAll({ behavior: 'ignoreErrors' }).catch(() => {});
      }
    },
  };
}

/**
 * Normalizes a mount base path to start and end with '/'.
 * When raw is omitted, reads process.env.E2E_BASE_PATH (defaulting to '/survival-venture-01/').
 * Explicit empty string "" normalizes to '/'.
 */
export function normalizeBasePath(raw?: string): string {
  const source =
    raw !== undefined
      ? raw
      : (process.env.E2E_BASE_PATH ?? '/survival-venture-01/');
  const trimmed = source.trim().replace(/\/+/g, '/');
  if (trimmed === '' || trimmed === '/') {
    return '/';
  }
  const withLeading = trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
  return withLeading.endsWith('/') ? withLeading : `${withLeading}/`;
}

export function getBasePath(): string {
  return normalizeBasePath(process.env.E2E_BASE_PATH);
}

/**
 * Joins a suite route (e.g. '/redactrail/') against the active mount base path
 * without double-prefixing or stripping subpaths.
 */
export function resolveRoutePath(
  route: SuiteRoute | string,
  basePath?: string,
): string {
  const bp = basePath !== undefined ? normalizeBasePath(basePath) : getBasePath();
  if (bp !== '/' && (route === bp || route.startsWith(bp))) {
    return route;
  }
  const clean = route.startsWith('/') ? route.slice(1) : route;
  return bp === '/' ? `/${clean}` : `${bp}${clean}`;
}

export const routeUrl = resolveRoutePath;

export async function gotoRoute(
  page: Page,
  route: SuiteRoute | string,
  options?: GotoRouteOptions,
): Promise<Response | null> {
  let target = resolveRoutePath(route);
  if (options?.query) {
    const q = options.query.startsWith('?') ? options.query : `?${options.query}`;
    target += q;
  }
  if (options?.hash) {
    const h = options.hash.startsWith('#') ? options.hash : `#${options.hash}`;
    target += h;
  }

  const response = await page.goto(target, {
    waitUntil: options?.waitUntil ?? 'domcontentloaded',
  });

  if (options?.expectStatus !== null) {
    const expected = options?.expectStatus ?? 200;
    expect(
      response?.status(),
      `Expected HTTP ${expected} navigating to ${target}`,
    ).toBe(expected);
  }
  return response;
}

/**
 * Triggers a browser download via clickAction and returns exact filename, Buffer, and UTF-8 text.
 */
export async function triggerDownload(
  page: Page,
  clickAction: () => Promise<void>,
  options?: { timeoutMs?: number },
): Promise<DownloadedArtifact> {
  const timeout = options?.timeoutMs ?? 15_000;
  const [download] = await Promise.all([
    page.waitForEvent('download', { timeout }),
    clickAction(),
  ]);

  const failure = await download.failure();
  if (failure) {
    throw new Error(`Browser download failed for "${download.suggestedFilename()}": ${failure}`);
  }

  let buffer: Buffer;
  const stream = await download.createReadStream();
  if (stream) {
    const chunks: Buffer[] = [];
    for await (const chunk of stream) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    buffer = Buffer.concat(chunks);
  } else {
    const filePath = await download.path();
    if (!filePath) {
      throw new Error(`Download "${download.suggestedFilename()}" yielded neither stream nor file path`);
    }
    buffer = await readFile(filePath);
  }

  return {
    filename: download.suggestedFilename(),
    buffer,
    text: buffer.toString('utf8'),
    sizeBytes: buffer.byteLength,
  };
}

/**
 * Tag-agnostic field text reader (G7): handles <textarea>/<input> via inputValue()
 * and <pre>/<code>/<div> via innerText().
 */
export async function readFieldText(locator: Locator): Promise<string> {
  const tagName = await locator.evaluate((el) => el.tagName.toUpperCase());
  if (tagName === 'TEXTAREA' || tagName === 'INPUT') {
    return await locator.inputValue();
  }
  return await locator.innerText();
}

interface ProGateDomSnapshot {
  modalVisible: boolean;
  feedbackVisible: boolean;
  feedbackText: string;
  dialogAlertTexts: string[];
  liveTexts: string[];
}

function hasNewMatchingText(
  prevTexts: readonly string[],
  currTexts: readonly string[],
  pattern: RegExp,
): boolean {
  const prevCounts = new Map<string, number>();
  for (const t of prevTexts) {
    prevCounts.set(t, (prevCounts.get(t) ?? 0) + 1);
  }
  const currCounts = new Map<string, number>();
  for (const t of currTexts) {
    currCounts.set(t, (currCounts.get(t) ?? 0) + 1);
  }
  for (const [text, count] of currCounts.entries()) {
    if (count > (prevCounts.get(text) ?? 0) && pattern.test(text)) {
      return true;
    }
  }
  return false;
}

async function captureProGateSnapshot(page: Page): Promise<ProGateDomSnapshot> {
  const modal = page.getByTestId(TEST_IDS.licenseModal);
  const feedback = page.getByTestId(TEST_IDS.licenseFeedback);
  const modalVisible = await modal.isVisible().catch(() => false);
  const feedbackVisible = await feedback.isVisible().catch(() => false);
  const feedbackText = feedbackVisible
    ? (await feedback.innerText().catch(() => '')).trim()
    : '';

  const regions = await page
    .evaluate(() => {
      const isVisuallyRendered = (el: Element): boolean => {
        const style = window.getComputedStyle(el);
        if (
          style.display === 'none' ||
          style.visibility === 'hidden' ||
          style.opacity === '0'
        ) {
          return false;
        }
        const rect = el.getBoundingClientRect();
        return rect.width > 0 && rect.height > 0;
      };

      const isNotHiddenLive = (el: Element): boolean => {
        const style = window.getComputedStyle(el);
        return style.display !== 'none' && style.visibility !== 'hidden';
      };

      const dialogAlertTexts: string[] = [];
      for (const el of document.querySelectorAll('[role="dialog"], [role="alert"]')) {
        if (isVisuallyRendered(el)) {
          const text = (el.textContent ?? '').replace(/\s+/g, ' ').trim();
          if (text.length > 0) {
            dialogAlertTexts.push(text);
          }
        }
      }

      const liveTexts: string[] = [];
      for (const el of document.querySelectorAll('[aria-live]')) {
        if (isNotHiddenLive(el)) {
          const text = (el.textContent ?? '').replace(/\s+/g, ' ').trim();
          if (text.length > 0) {
            liveTexts.push(text);
          }
        }
      }

      return { dialogAlertTexts, liveTexts };
    })
    .catch(() => ({
      dialogAlertTexts: [] as string[],
      liveTexts: [] as string[],
    }));

  return {
    modalVisible,
    feedbackVisible,
    feedbackText,
    dialogAlertTexts: regions.dialogAlertTexts,
    liveTexts: regions.liveTexts,
  };
}

/**
 * Verifies that a Pro-only action button is gated when no valid Pro license is active (G3).
 * Accepts EITHER disabled button state OR clicking the button triggering a genuine
 * post-click Pro-lock transition (never matching pre-existing DOM elements) while
 * ensuring zero synchronous or async file downloads fire.
 */
export async function assertProActionGated(
  page: Page,
  button: Locator,
): Promise<void> {
  await expect(button).toBeVisible();
  if (await button.isDisabled()) {
    return;
  }

  const prev = await captureProGateSnapshot(page);

  let downloadTriggered = false;
  const onDownload = (): void => {
    downloadTriggered = true;
  };
  page.on('download', onDownload);
  try {
    await button.click();

    await expect
      .poll(
        async () => {
          if (downloadTriggered) {
            return 'download';
          }
          const curr = await captureProGateSnapshot(page);
          const modalOpened = !prev.modalVisible && curr.modalVisible;
          const feedbackUpdated =
            curr.feedbackVisible &&
            curr.feedbackText.length > 0 &&
            (!prev.feedbackVisible || curr.feedbackText !== prev.feedbackText);
          const dialogOrAlertTriggered = hasNewMatchingText(
            prev.dialogAlertTexts,
            curr.dialogAlertTexts,
            PRO_LOCK_TEXT_REGEX,
          );
          const liveRegionTriggered = hasNewMatchingText(
            prev.liveTexts,
            curr.liveTexts,
            PRO_LOCK_TEXT_REGEX,
          );

          if (
            modalOpened ||
            feedbackUpdated ||
            dialogOrAlertTriggered ||
            liveRegionTriggered
          ) {
            return 'gated';
          }
          return 'pending';
        },
        {
          timeout: 5_000,
          message:
            'Expected locked Pro action to produce a post-click license modal or Pro-lock notice without downloading',
        },
      )
      .not.toBe('pending');

    // Bounded settle window ensures delayed async Blob/ZIP downloads (e.g., 80-250ms)
    // are always caught even if a buggy button also displays a lock notice.
    if (!downloadTriggered) {
      await page
        .waitForEvent('download', { timeout: 350 })
        .then(() => {
          downloadTriggered = true;
        })
        .catch(() => {});
    }

    expect(
      downloadTriggered,
      'Locked Pro button MUST NOT trigger a file download without an active license',
    ).toBe(false);
  } finally {
    page.off('download', onDownload);
  }
}

async function closeLicenseModalIfOpen(page: Page): Promise<void> {
  const modal = page.getByTestId(TEST_IDS.licenseModal);
  if (!(await modal.isVisible().catch(() => false))) {
    return;
  }
  await page.keyboard.press('Escape');
  if (!(await modal.isVisible().catch(() => false))) {
    return;
  }
  const closeBtn = modal
    .locator(
      'button[aria-label*="close" i], button:has-text("Close"), button:has-text("×"), button:has-text("Done")',
    )
    .first();
  if (await closeBtn.isVisible().catch(() => false)) {
    await closeBtn.click().catch(() => {});
  } else {
    await page.getByTestId(TEST_IDS.licenseStatusBtn).click().catch(() => {});
  }
  await expect(modal).toBeHidden({ timeout: 5_000 });
}

async function extractLicenseKeyFromStorage(page: Page): Promise<string | null> {
  const fromStorage = await page
    .evaluate(() => {
      const values: string[] = [];
      for (let i = 0; i < window.localStorage.length; i += 1) {
        const k = window.localStorage.key(i);
        if (k !== null) {
          const v = window.localStorage.getItem(k);
          if (v) values.push(v);
        }
      }
      return values;
    })
    .catch(() => [] as string[]);

  for (const raw of fromStorage) {
    const m = raw.match(LICENSE_KEY_REGEX);
    if (m) return m[0];
  }
  return null;
}

async function extractLicenseKeyFromPage(page: Page): Promise<string | null> {
  const fromStorage = await extractLicenseKeyFromStorage(page);
  if (fromStorage) return fromStorage;

  const keyInput = page.getByTestId(TEST_IDS.licenseKeyInput);
  if (await keyInput.isVisible().catch(() => false)) {
    const val = await keyInput.inputValue().catch(() => '');
    const m = val.match(LICENSE_KEY_REGEX);
    if (m) return m[0];
  }

  const feedback = page.getByTestId(TEST_IDS.licenseFeedback);
  if (await feedback.isVisible().catch(() => false)) {
    const txt = await feedback.innerText().catch(() => '');
    const m = txt.match(LICENSE_KEY_REGEX);
    if (m) return m[0];
  }

  return null;
}

/**
 * Activates the built-in dev-test demo Pro license strictly via Contract #6 UI controls.
 * Handles both one-click activation and fill-then-activate UX patterns cleanly, even
 * immediately after a negative license attempt left stale error text in license-feedback.
 */
export async function activateDemoLicense(page: Page): Promise<DemoLicenseResult> {
  const modal = page.getByTestId(TEST_IDS.licenseModal);
  if (!(await modal.isVisible().catch(() => false))) {
    await page.getByTestId(TEST_IDS.licenseStatusBtn).click();
    await expect(modal).toBeVisible();
  }

  const feedback = page.getByTestId(TEST_IDS.licenseFeedback);
  const keyInput = page.getByTestId(TEST_IDS.licenseKeyInput);

  const prevFeedback = (await feedback.isVisible().catch(() => false))
    ? (await feedback.innerText().catch(() => '')).trim()
    : '';
  const prevInput = (await keyInput.isVisible().catch(() => false))
    ? (await keyInput.inputValue().catch(() => '')).trim()
    : '';
  const prevKey = await extractLicenseKeyFromPage(page);
  const prevStorageKey = await extractLicenseKeyFromStorage(page);

  await page.getByTestId(TEST_IDS.licenseDemoBtn).click();

  await expect
    .poll(
      async () => {
        const modalVisible = await modal.isVisible().catch(() => false);
        if (!modalVisible) return 'closed';
        const fb = (await feedback.innerText().catch(() => '')).trim();
        if (fb.length > 0 && fb !== prevFeedback) return `feedback:${fb}`;
        const storageKey = await extractLicenseKeyFromStorage(page);
        if (storageKey !== null && storageKey !== prevStorageKey) return 'storage-updated';
        const val = (await keyInput.inputValue().catch(() => '')).trim();
        if (val !== prevInput && LICENSE_KEY_REGEX.test(val)) return 'prefilled';
        const newKey = await extractLicenseKeyFromPage(page);
        if (newKey !== null && newKey !== prevKey) return 'key-updated';
        return '';
      },
      { timeout: 10_000 },
    )
    .not.toBe('');

  // If demo button only filled the key input without auto-submitting, submit it now.
  if (await modal.isVisible().catch(() => false)) {
    const currentFb = (await feedback.innerText().catch(() => '')).trim();
    const currentInput = (await keyInput.inputValue().catch(() => '')).trim();
    const currentStorageKey = await extractLicenseKeyFromStorage(page);
    const hasNewStorageKey =
      currentStorageKey !== null && currentStorageKey !== prevStorageKey;
    if (
      (currentFb.length === 0 || currentFb === prevFeedback) &&
      !hasNewStorageKey &&
      LICENSE_KEY_REGEX.test(currentInput)
    ) {
      await page.getByTestId(TEST_IDS.licenseActivateBtn).click();
      await expect
        .poll(
          async () => {
            const modalVisible = await modal.isVisible().catch(() => false);
            if (!modalVisible) return 'closed';
            const fb = (await feedback.innerText().catch(() => '')).trim();
            if (fb.length > 0 && fb !== prevFeedback) return `feedback:${fb}`;
            const storageKey = await extractLicenseKeyFromStorage(page);
            if (storageKey !== null && storageKey !== prevStorageKey) {
              return 'storage-updated';
            }
            return '';
          },
          { timeout: 10_000 },
        )
        .not.toBe('');
    }
  }

  const feedbackText = (await feedback.isVisible().catch(() => false))
    ? (await feedback.innerText().catch(() => '')).trim()
    : '';
  const key = await extractLicenseKeyFromPage(page);

  await closeLicenseModalIfOpen(page);
  return { key, feedbackText };
}

/**
 * Enters an explicit license key via Contract #6 UI controls and clicks activate.
 * Leaves license-modal open so negative tests can inspect license-feedback directly.
 */
export async function activateLicenseKey(
  page: Page,
  key: string,
): Promise<{ feedbackText: string }> {
  const modal = page.getByTestId(TEST_IDS.licenseModal);
  const feedback = page.getByTestId(TEST_IDS.licenseFeedback);

  // If the modal is already open with stale feedback from a prior submission,
  // close and reopen it first so component-local feedback state resets cleanly.
  if (await modal.isVisible().catch(() => false)) {
    const existingFb = (await feedback.innerText().catch(() => '')).trim();
    if (existingFb.length > 0) {
      await closeLicenseModalIfOpen(page);
    }
  }

  if (!(await modal.isVisible().catch(() => false))) {
    await page.getByTestId(TEST_IDS.licenseStatusBtn).click();
    await expect(modal).toBeVisible();
  }

  const prevFeedback = (await feedback.isVisible().catch(() => false))
    ? (await feedback.innerText().catch(() => '')).trim()
    : '';
  const prevStorageKey = await extractLicenseKeyFromStorage(page);

  const keyInput = page.getByTestId(TEST_IDS.licenseKeyInput);
  await keyInput.fill(key);

  const feedbackMarkerId = '__zeLicenseFbMutated';
  if (prevFeedback.length > 0) {
    await page
      .evaluate((marker) => {
        const win = window as unknown as Record<string, unknown>;
        win[marker] = false;
        const el = document.querySelector('[data-testid="license-feedback"]');
        if (!el) return;
        const obs = new MutationObserver(() => {
          win[marker] = true;
          obs.disconnect();
        });
        obs.observe(el, {
          childList: true,
          characterData: true,
          subtree: true,
        });
        setTimeout(() => obs.disconnect(), 5_000);
      }, feedbackMarkerId)
      .catch(() => {});
  }

  const clickStartedAt = Date.now();
  await page.getByTestId(TEST_IDS.licenseActivateBtn).click();

  await expect
    .poll(
      async () => {
        const modalVisible = await modal.isVisible().catch(() => false);
        if (!modalVisible) return 'closed';

        const fb = (await feedback.innerText().catch(() => '')).trim();
        const storageKey = await extractLicenseKeyFromStorage(page);

        if (prevFeedback.length === 0) {
          if (fb.length > 0) return `feedback:${fb}`;
          if (storageKey !== null && storageKey !== prevStorageKey) {
            return 'storage-updated';
          }
          return '';
        }

        if (fb.length > 0 && fb !== prevFeedback) return `feedback:${fb}`;
        if (storageKey !== null && storageKey !== prevStorageKey) {
          return 'storage-updated';
        }
        const mutated = await page
          .evaluate((marker) => {
            const win = window as unknown as Record<string, unknown>;
            return win[marker] === true;
          }, feedbackMarkerId)
          .catch(() => false);
        if (mutated && fb.length > 0) {
          return `feedback:${fb}`;
        }
        if (Date.now() - clickStartedAt >= 500 && fb.length > 0) {
          return `feedback:${fb}`;
        }
        return '';
      },
      { timeout: 10_000 },
    )
    .not.toBe('');

  const feedbackText = (await feedback.isVisible().catch(() => false))
    ? (await feedback.innerText().catch(() => '')).trim()
    : '';
  return { feedbackText };
}

/**
 * Revokes any active license via Contract #6 UI controls and closes the modal.
 */
export async function clearLicense(page: Page): Promise<void> {
  const modal = page.getByTestId(TEST_IDS.licenseModal);
  if (!(await modal.isVisible().catch(() => false))) {
    await page.getByTestId(TEST_IDS.licenseStatusBtn).click();
    await expect(modal).toBeVisible();
  }

  await page.getByTestId(TEST_IDS.licenseClearBtn).click();
  await closeLicenseModalIfOpen(page);
}

/**
 * Extended Playwright test fixture enforcing zero-egress network isolation and
 * uncaught pageerror detection automatically on every browser test.
 */
export const test = base.extend<ZeroEgressFixtures & ZeroEgressOptions>({
  allowPageErrors: [false, { option: true }],

  zeroEgress: [
    async ({ context }, use, testInfo) => {
      const guard = await createZeroEgressGuard(context);
      try {
        await use(guard);
      } finally {
        let violationError: Error | undefined;
        try {
          guard.assertNoViolations(testInfo.title);
        } catch (err) {
          violationError = err instanceof Error ? err : new Error(String(err));
        } finally {
          await guard.dispose();
        }
        if (violationError) {
          throw violationError;
        }
      }
    },
    { auto: true },
  ],

  pageErrors: [
    async ({ context, allowPageErrors }, use, testInfo) => {
      const errors: Error[] = [];
      const trackedPages = new WeakSet<Page>();
      const onError = (err: Error): void => {
        errors.push(err);
      };
      const attach = (p: Page): void => {
        if (trackedPages.has(p)) return;
        trackedPages.add(p);
        p.on('pageerror', onError);
      };

      for (const p of context.pages()) {
        attach(p);
      }
      context.on('page', attach);

      try {
        await use(errors);
      } finally {
        context.off('page', attach);
        for (const p of context.pages()) {
          p.off('pageerror', onError);
        }
        if (!allowPageErrors && errors.length > 0) {
          const details = errors
            .map((e, idx) => `  [${idx + 1}] ${e.stack || e.message}`)
            .join('\n');
          throw new Error(
            `Uncaught pageerror(s) during "${testInfo.title}":\n${details}`,
          );
        }
      }
    },
    { auto: true },
  ],

  consoleErrors: [
    async ({ context }, use) => {
      const messages: string[] = [];
      const trackedPages = new WeakSet<Page>();
      const onConsole = (msg: ConsoleMessage): void => {
        if (msg.type() === 'error') {
          messages.push(msg.text());
        }
      };
      const attach = (p: Page): void => {
        if (trackedPages.has(p)) return;
        trackedPages.add(p);
        p.on('console', onConsole);
      };

      for (const p of context.pages()) {
        attach(p);
      }
      context.on('page', attach);

      try {
        await use(messages);
      } finally {
        context.off('page', attach);
        for (const p of context.pages()) {
          p.off('console', onConsole);
        }
      }
    },
    { auto: true },
  ],
});

export { expect };

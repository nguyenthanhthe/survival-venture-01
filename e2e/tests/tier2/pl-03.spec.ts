import type { Locator, Page } from '@playwright/test';
import {
  TEST_IDS,
  expect,
  gotoRoute,
  resolveRoutePath,
  test,
} from '../../helpers/zero-egress';
import { XSS_PAYLOADS } from '../../helpers/data-fixtures';

type DeployMode = 'oss-demo' | 'commercial';

interface InvoicePreviewSnapshot {
  text: string;
  html: string;
  dangerousElementCount: number;
  iframeXssValue: unknown;
}

const USD_AMOUNT_REGEX =
  /\$\s?\d[\d,]*(?:\.\d{2})?|\b\d[\d,]*(?:\.\d{2})?\s*USD\b/i;
const STRICT_VALIDATION_ERROR_REGEX =
  /\b(?:required|invalid|cannot be (?:empty|blank)|can't be (?:empty|blank)|must (?:be|enter|provide|include|contain)|missing|error|validation[ \t]+(?:error|failed)|not a valid|valid email|please[ \t]+(?:enter|provide|fill|specify)\b[^.!?\n]{0,60}\b(?:valid|buyer|name|email|field))\b/i;
const RAW_XSS_SCRIPT_TAG_REGEX = /<\s*script\b/i;
const RAW_XSS_IMG_ONERROR_REGEX = /<\s*img\b[^>]*\bonerror\s*=/i;
const RAW_XSS_SVG_ONLOAD_REGEX = /<\s*svg\b[^>]*\bonload\s*=/i;

function getDeployMode(): DeployMode {
  const raw = (process.env.E2E_DEPLOY_MODE ?? 'oss-demo').trim().toLowerCase();
  if (raw === 'commercial') return 'commercial';
  if (raw === 'oss-demo' || raw === '') return 'oss-demo';
  throw new Error(
    `Invalid E2E_DEPLOY_MODE "${raw}": expected "oss-demo" or "commercial"`,
  );
}

function safeDecode(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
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

async function waitForTwoAnimationFrames(page: Page): Promise<void> {
  await page.evaluate(
    () =>
      new Promise<void>((resolve) => {
        requestAnimationFrame(() => {
          requestAnimationFrame(() => resolve());
        });
      }),
  );
}

async function inspectInvoicePreview(
  page: Page,
): Promise<InvoicePreviewSnapshot> {
  const preview = page.getByTestId(TEST_IDS.invoicePreview);
  if ((await preview.count()) === 0) {
    return {
      text: '',
      html: '',
      dangerousElementCount: 0,
      iframeXssValue: undefined,
    };
  }

  return preview.evaluate((el) => {
    const BLOCK_TAGS = new Set([
      'ADDRESS',
      'ARTICLE',
      'ASIDE',
      'BLOCKQUOTE',
      'BR',
      'DD',
      'DIV',
      'DL',
      'DT',
      'FIELDSET',
      'FIGCAPTION',
      'FIGURE',
      'FOOTER',
      'FORM',
      'H1',
      'H2',
      'H3',
      'H4',
      'H5',
      'H6',
      'HEADER',
      'HR',
      'LI',
      'MAIN',
      'NAV',
      'OL',
      'P',
      'PRE',
      'SECTION',
      'TABLE',
      'TR',
      'UL',
    ]);
    const SKIP_TAGS = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE']);

    const countDangerousElements = (root: Document | Element): number => {
      let count = root.querySelectorAll(
        'script, object, embed, applet, base[href], meta[http-equiv="refresh" i]',
      ).length;
      for (const node of Array.from(root.querySelectorAll('*'))) {
        for (const attr of Array.from(node.attributes)) {
          const name = attr.name.toLowerCase();
          const val = attr.value.trim().toLowerCase();
          if (/^on[a-z]{3,}$/.test(name)) {
            count += 1;
          } else if (
            (name === 'href' ||
              name === 'src' ||
              name === 'action' ||
              name === 'formaction') &&
            val.startsWith('javascript:')
          ) {
            count += 1;
          }
        }
      }
      return count;
    };

    const extractReadableText = (root: Node | null): string => {
      if (!root) return '';
      const parts: string[] = [];
      const walk = (node: Node): void => {
        if (node.nodeType === Node.TEXT_NODE) {
          const val = node.nodeValue ?? '';
          if (val) parts.push(val);
          return;
        }
        if (node.nodeType !== Node.ELEMENT_NODE) return;
        const elNode = node as Element;
        const tag = elNode.tagName.toUpperCase();
        if (SKIP_TAGS.has(tag)) return;
        if (tag === 'BR') {
          parts.push('\n');
          return;
        }
        const isBlock = BLOCK_TAGS.has(tag);
        const isCell = tag === 'TD' || tag === 'TH';
        if (isBlock) parts.push('\n');
        for (const child of Array.from(elNode.childNodes)) {
          walk(child);
        }
        if (isBlock) parts.push('\n');
        else if (isCell) parts.push(' ');
      };
      walk(root);
      return parts
        .join('')
        .replace(/[ \t\r\f\v]+/g, ' ')
        .replace(/ *\n */g, '\n')
        .replace(/\n{2,}/g, '\n')
        .trim();
    };

    const iframe =
      el.tagName.toUpperCase() === 'IFRAME'
        ? (el as HTMLIFrameElement)
        : el.querySelector('iframe');
    if (iframe) {
      const srcdoc = iframe.getAttribute('srcdoc') ?? '';
      let docText = '';
      let docHtml = '';
      let liveDangerous = 0;
      let iframeXssValue: unknown = undefined;

      try {
        const doc = iframe.contentDocument;
        if (doc) {
          docText = (
            doc.body?.innerText ??
            doc.documentElement?.textContent ??
            ''
          ).trim();
          docHtml = doc.documentElement?.outerHTML ?? '';
          liveDangerous = countDangerousElements(doc);
        }
      } catch {
        // Sandboxed opaque-origin iframe cannot expose contentDocument.
      }
      try {
        const win = iframe.contentWindow as unknown as Record<
          string,
          unknown
        > | null;
        if (win) {
          iframeXssValue = win.__xss;
        }
      } catch {
        // Sandboxed opaque-origin iframe cannot expose window.__xss.
      }

      let srcdocText = '';
      let srcdocDangerous = 0;
      if (srcdoc.length > 0) {
        const parsedDoc = new DOMParser().parseFromString(srcdoc, 'text/html');
        srcdocText = extractReadableText(
          parsedDoc.body ?? parsedDoc.documentElement,
        );
        srcdocDangerous = countDangerousElements(parsedDoc);
      }

      return {
        text: docText || srcdocText,
        html: docHtml || srcdoc,
        dangerousElementCount: Math.max(liveDangerous, srcdocDangerous),
        iframeXssValue,
      };
    }

    return {
      text: ((el as HTMLElement).innerText ?? el.textContent ?? '').trim(),
      html: el.innerHTML,
      dangerousElementCount: countDangerousElements(el),
      iframeXssValue: undefined,
    };
  });
}

async function captureVisibleFormMessageTexts(page: Page): Promise<string[]> {
  return page.evaluate(() => {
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

    const texts: string[] = [];
    const seenEls = new Set<Element>();
    const form = document.querySelector('[data-testid="invoice-form"]');
    const preview = document.querySelector('[data-testid="invoice-preview"]');

    const pushElText = (el: Element, liveFallback: boolean): void => {
      if (seenEls.has(el)) return;
      seenEls.add(el);
      if (preview && (el === preview || preview.contains(el))) return;
      const visible = liveFallback
        ? isNotHiddenLive(el)
        : isVisuallyRendered(el);
      if (!visible) return;
      const text = (el.textContent ?? '').replace(/\s+/g, ' ').trim();
      if (text.length > 0 && text.length < 300) {
        texts.push(text);
      }
    };

    if (form) {
      for (const el of Array.from(
        form.querySelectorAll(
          '[role="alert"], [aria-live], .error, [data-error], [data-invalid]',
        ),
      )) {
        pushElText(el, el.hasAttribute('aria-live'));
      }
      for (const el of Array.from(
        form.querySelectorAll('p, span, div, small, li'),
      )) {
        if (el.closest('button, select, option')) continue;
        if (
          el.querySelector(
            'input, select, textarea, button, form, iframe, table',
          )
        ) {
          continue;
        }
        if (el.children.length > 2) continue;
        pushElText(el, false);
      }
    }

    for (const el of Array.from(
      document.querySelectorAll('[role="alert"], [aria-live]'),
    )) {
      pushElText(el, el.hasAttribute('aria-live'));
    }

    return texts;
  });
}

async function inspectNativeOrAriaInvalid(
  inputLocator: Locator,
  invalidEventFiredDuringClick: boolean,
): Promise<{ nativeRejected: boolean; ariaInvalid: boolean }> {
  const inputState = await inputLocator.evaluate((el) => {
    const input = el as HTMLInputElement;
    return {
      validityInvalid: Boolean(input.validity && !input.validity.valid),
      ariaInvalid: input.getAttribute('aria-invalid') === 'true',
      isFocused: document.activeElement === input,
    };
  });

  // Native HTML5 constraint validation must have actually fired an 'invalid' event
  // during the submit click AND focused the invalid control (matching native submit,
  // form.reportValidity(), and setCustomValidity() + reportValidity(), while rejecting
  // silent-drop onClick/onMouseDown preventDefault() and silent form.checkValidity()).
  const nativeRejected =
    invalidEventFiredDuringClick &&
    inputState.isFocused &&
    inputState.validityInvalid;

  return {
    nativeRejected,
    ariaInvalid: inputState.ariaInvalid,
  };
}

async function assertInvalidSubmitRejected(
  page: Page,
  inputLocator: Locator,
  formLocator: Locator,
  generateBtn: Locator,
  baselineTexts: readonly string[],
  previewBeforeText: string,
  invalidProbeText: string,
  failureMessage: string,
): Promise<void> {
  await expect(formLocator).toBeVisible();

  let invalidEventFiredDuringClick = false;
  if (!(await generateBtn.isDisabled())) {
    const probeKey = `__pl03InvalidProbe_${Date.now()}_${Math.random().toString(36).slice(2)}`;
    await inputLocator.evaluate(
      (targetEl, { key, formTestId }) => {
        const formEl = document.querySelector(`[data-testid="${formTestId}"]`);
        const state = {
          fired: false,
          handler: (ev: Event): void => {
            const target = ev.target;
            if (
              target instanceof Element &&
              (target === targetEl ||
                (formEl !== null && formEl.contains(target)))
            ) {
              state.fired = true;
            }
          },
        };
        document.addEventListener('invalid', state.handler, true);
        (window as unknown as Record<string, unknown>)[key] = state;
      },
      { key: probeKey, formTestId: TEST_IDS.invoiceForm },
    );
    try {
      await generateBtn.click();
    } finally {
      invalidEventFiredDuringClick = await page.evaluate((key) => {
        const win = window as unknown as Record<
          string,
          { fired: boolean; handler: (ev: Event) => void } | undefined
        >;
        const state = win[key];
        if (state) {
          document.removeEventListener('invalid', state.handler, true);
          delete win[key];
          return state.fired;
        }
        return false;
      }, probeKey);
    }
  }

  await expect
    .poll(
      async () => {
        if (await generateBtn.isDisabled()) {
          return true;
        }
        const { nativeRejected, ariaInvalid } =
          await inspectNativeOrAriaInvalid(
            inputLocator,
            invalidEventFiredDuringClick,
          );
        if (nativeRejected || ariaInvalid) {
          return true;
        }
        const currTexts = await captureVisibleFormMessageTexts(page);
        return hasNewMatchingText(
          baselineTexts,
          currTexts,
          STRICT_VALIDATION_ERROR_REGEX,
        );
      },
      {
        timeout: 3_000,
        message: failureMessage,
      },
    )
    .toBe(true);

  await waitForTwoAnimationFrames(page);
  const previewAfter = await inspectInvoicePreview(page);
  expect(previewAfter.text).not.toContain(invalidProbeText);
  const newlyRenderedInvoiceAmount =
    !USD_AMOUNT_REGEX.test(previewBeforeText) &&
    USD_AMOUNT_REGEX.test(previewAfter.text);
  expect(
    newlyRenderedInvoiceAmount,
    'Invalid submission must not generate a new invoice total in invoice-preview',
  ).toBe(false);
}

test.describe('PL-03 Tier 2 — Commerce ToS & Invoice Security/Validation Edge Cases', () => {
  test('[PL-03] T2-1 XSS Prevention: <script>/<img onerror> in invoice-buyer-name and invoice-buyer-email are strictly escaped in invoice-preview', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    await gotoRoute(page, '/pricing/');

    const buyerName = page.getByTestId(TEST_IDS.invoiceBuyerName);
    const buyerEmail = page.getByTestId(TEST_IDS.invoiceBuyerEmail);
    const generateBtn = page.getByTestId(TEST_IDS.invoiceGenerateBtn);

    // Sub-case A: XSS payload in buyer name with valid email guarantees preview renders escaped content
    const xssBuyerName = `${XSS_PAYLOADS.scriptTag} ${XSS_PAYLOADS.imgOnerror}`;
    await buyerName.fill(xssBuyerName);
    await buyerEmail.fill('xss-audit@acmecorp.invalid');
    await generateBtn.click();

    await expect
      .poll(
        async () => {
          const snap = await inspectInvoicePreview(page);
          return (
            snap.text.includes('xss-audit@acmecorp.invalid') &&
            snap.text.includes('window.__xss=1')
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    const previewA = await inspectInvoicePreview(page);
    const pageXssA = await page.evaluate(
      () => (window as unknown as Record<string, unknown>).__xss,
    );
    expect(pageXssA).toBeUndefined();
    expect(previewA.iframeXssValue).toBeUndefined();
    expect(previewA.dangerousElementCount).toBe(0);
    expect(await page.locator('img[onerror], svg[onload]').count()).toBe(0);
    expect(previewA.html).not.toContain(XSS_PAYLOADS.scriptTag);
    expect(previewA.html).not.toContain(XSS_PAYLOADS.imgOnerror);
    expect(previewA.html).not.toMatch(RAW_XSS_SCRIPT_TAG_REGEX);
    expect(previewA.html).not.toMatch(RAW_XSS_IMG_ONERROR_REGEX);
    expect(previewA.html).not.toMatch(RAW_XSS_SVG_ONLOAD_REGEX);
    expect(previewA.html).toMatch(/&lt;script&gt;|&#(?:60|x3c);script/i);
    expect(previewA.text).toContain('window.__xss=1');
    expect(previewA.text).toContain('window.__xss=2');

    // Sub-case B: Inspect each email XSS probe individually (whether blocked by validation or escaped)
    const emailXssProbes = [
      {
        buyer: 'Email XSS Probe One',
        email: XSS_PAYLOADS.imgOnerror,
        escapedRe: /&lt;img|&#(?:60|x3c);img/i,
      },
      {
        buyer: 'Email XSS Probe Two',
        email: 'xss+"<img src=x onerror=window.__xss=2>@acmecorp.invalid',
        escapedRe: /&lt;img|&#(?:60|x3c);img/i,
      },
      {
        buyer: 'Email XSS Probe Three',
        email: 'xss+<script>window.__xss=1</script>@acmecorp.invalid',
        escapedRe: /&lt;script|&#(?:60|x3c);script/i,
      },
    ] as const;

    for (const probe of emailXssProbes) {
      await buyerName.fill(probe.buyer);
      await buyerEmail.fill(probe.email);
      if (!(await generateBtn.isDisabled())) {
        await generateBtn.click();
      }
      await waitForTwoAnimationFrames(page);

      const previewB = await inspectInvoicePreview(page);
      const pageXssB = await page.evaluate(
        () => (window as unknown as Record<string, unknown>).__xss,
      );
      expect(pageXssB).toBeUndefined();
      expect(previewB.iframeXssValue).toBeUndefined();
      expect(previewB.dangerousElementCount).toBe(0);
      expect(await page.locator('img[onerror], svg[onload]').count()).toBe(0);
      expect(previewB.html).not.toContain(probe.email);
      expect(previewB.html).not.toMatch(RAW_XSS_SCRIPT_TAG_REGEX);
      expect(previewB.html).not.toMatch(RAW_XSS_IMG_ONERROR_REGEX);
      expect(previewB.html).not.toMatch(RAW_XSS_SVG_ONLOAD_REGEX);
      if (previewB.text.includes(probe.buyer)) {
        expect(previewB.html).toMatch(probe.escapedRe);
      }
    }

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-03 T2-1');
  });

  test('[PL-03] T2-2 Rejects empty buyer name or malformed email without generating broken invoice', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    await gotoRoute(page, '/pricing/');

    const form = page.getByTestId(TEST_IDS.invoiceForm);
    const buyerName = page.getByTestId(TEST_IDS.invoiceBuyerName);
    const buyerEmail = page.getByTestId(TEST_IDS.invoiceBuyerEmail);
    const generateBtn = page.getByTestId(TEST_IDS.invoiceGenerateBtn);

    // Case 1: Empty buyer name + valid email
    const baselineName = await captureVisibleFormMessageTexts(page);
    const previewBeforeName = await inspectInvoicePreview(page);
    await buyerName.fill('');
    await buyerEmail.fill('empty-name-probe@acmecorp.invalid');
    await assertInvalidSubmitRejected(
      page,
      buyerName,
      form,
      generateBtn,
      baselineName,
      previewBeforeName.text,
      'empty-name-probe@acmecorp.invalid',
      'Empty buyer name must be rejected by HTML5, ARIA, disabled submit, or new custom validation error',
    );

    // Reset form state cleanly before Case 2 so single-message React forms transition cleanly
    // and half-broken forms cannot inherit Case 1 error state.
    await gotoRoute(page, '/pricing/');

    // Case 2: Valid buyer name + malformed email
    const baselineEmail = await captureVisibleFormMessageTexts(page);
    const previewBeforeEmail = await inspectInvoicePreview(page);
    await buyerName.fill('Northstar Logistics Inc');
    await buyerEmail.fill('not-an-email');
    await assertInvalidSubmitRejected(
      page,
      buyerEmail,
      form,
      generateBtn,
      baselineEmail,
      previewBeforeEmail.text,
      'not-an-email',
      'Malformed buyer email must be rejected by HTML5, ARIA, disabled submit, or new custom validation error',
    );

    // Case 3: Clean recovery directly from Case 2 error state (no reload)
    await buyerName.fill('Northstar Logistics Inc');
    await buyerEmail.fill('valid-billing@acmecorp.invalid');
    await expect(generateBtn).toBeEnabled();
    await generateBtn.click();

    await expect
      .poll(
        async () => {
          const snap = await inspectInvoicePreview(page);
          return (
            snap.text.includes('Northstar Logistics Inc') &&
            snap.text.includes('valid-billing@acmecorp.invalid')
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-03 T2-2');
  });

  test('[PL-03] T2-3 oss-demo mode excludes prohibited commercial MoR checkout links (polar.sh/creem.io/gumroad.com); commercial mode uses only valid https:// links', async ({
    page,
    request,
    pageErrors,
    zeroEgress,
  }) => {
    const pricingPath = resolveRoutePath('/pricing/');
    const staticRes = await request.get(pricingPath);
    expect(staticRes.status()).toBe(200);
    const rawHtml = await staticRes.text();

    await gotoRoute(page, '/pricing/');
    const domHtml = await page.content();

    expect(rawHtml).not.toMatch(/lemon[\s_-]?squeezy/i);
    expect(domHtml).not.toMatch(/lemon[\s_-]?squeezy/i);

    const targets = await page.evaluate(() => {
      const urls: string[] = [];
      for (const a of Array.from(document.querySelectorAll('a[href]'))) {
        const h = (a.getAttribute('href') ?? '').trim();
        if (h) urls.push(h);
      }
      for (const f of Array.from(document.querySelectorAll('form[action]'))) {
        const act = (f.getAttribute('action') ?? '').trim();
        if (act) urls.push(act);
      }
      return urls;
    });

    for (const u of targets) {
      expect(
        u.toLowerCase().startsWith('javascript:'),
        `Disallowed javascript: URL on /pricing/: ${u}`,
      ).toBe(false);
    }

    const mode = getDeployMode();
    if (mode === 'oss-demo') {
      const prohibitedMorHostRe =
        /(?:^|\.)(?:polar\.sh|creem\.io|gumroad\.com|lemonsqueezy\.com|buy\.stripe\.com)$/i;
      for (const u of targets) {
        if (/^https?:\/\//i.test(u)) {
          const parsed = new URL(u);
          if (
            parsed.hostname !== '127.0.0.1' &&
            parsed.hostname !== 'localhost'
          ) {
            expect(
              prohibitedMorHostRe.test(parsed.hostname),
              `oss-demo must not link to prohibited commercial MoR host: ${u}`,
            ).toBe(false);
            expect(
              parsed.protocol,
              `External link in oss-demo must use https://: ${u}`,
            ).toBe('https:');
          }
        }
      }
      expect(rawHtml).not.toMatch(
        /href\s*=\s*["'][^"']*(?:polar\.sh|creem\.io|gumroad\.com)/i,
      );
      expect(
        targets.some((u) => /^https:\/\/github\.com\/sponsors\//i.test(u)),
        'oss-demo /pricing/ must retain GitHub Sponsors link',
      ).toBe(true);
    } else {
      const externalLinks = targets.filter((u) => {
        if (!/^https?:\/\//i.test(u)) return false;
        const parsed = new URL(u);
        return (
          parsed.hostname !== '127.0.0.1' && parsed.hostname !== 'localhost'
        );
      });
      expect(externalLinks.length).toBeGreaterThanOrEqual(1);

      for (const u of externalLinks) {
        const parsed = new URL(u);
        expect(parsed.protocol, `Commercial link must use https://: ${u}`).toBe(
          'https:',
        );
        expect(parsed.hostname.length).toBeGreaterThan(3);
        expect(parsed.hostname).not.toMatch(
          /(?:^|\.)(?:example\.com|lemonsqueezy\.com)$/i,
        );
      }

      const hasCommercialOrFallback = externalLinks.some(
        (u) =>
          /^https:\/\/(?:[^/]*\.)?(?:polar\.sh|creem\.io|gumroad\.com)\//i.test(
            u,
          ) || /^https:\/\/github\.com\/[^/]+\/[^/]+\/issues\/new/i.test(u),
      );
      expect(hasCommercialOrFallback).toBe(true);
    }

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-03 T2-3');
  });

  test('[PL-03] T2-4 Long Unicode/international buyer names (200 chars, diacritics, CJK) render cleanly in invoice-preview', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    await gotoRoute(page, '/pricing/');

    const prefix = '株式会社テスト・Élodie Müller-Štěpán 🛡️ ';
    const suffix = ' 国際請求先エンド';
    const fillerLen = 200 - prefix.length - suffix.length;
    const unicodeBuyerName = `${prefix}${'漢'.repeat(fillerLen)}${suffix}`;
    expect(unicodeBuyerName).toHaveLength(200);

    await page.getByTestId(TEST_IDS.invoiceBuyerName).fill(unicodeBuyerName);
    await page
      .getByTestId(TEST_IDS.invoiceBuyerEmail)
      .fill('unicode-billing@acmecorp.invalid');
    await page.getByTestId(TEST_IDS.invoiceGenerateBtn).click();

    await expect
      .poll(
        async () => (await inspectInvoicePreview(page)).text.includes(unicodeBuyerName),
        { timeout: 10_000 },
      )
      .toBe(true);

    const preview = await inspectInvoicePreview(page);
    expect(preview.text).toContain(unicodeBuyerName);
    expect(preview.text).toContain('株式会社テスト');
    expect(preview.text).toContain('国際請求先エンド');
    expect(preview.text).toContain('unicode-billing@acmecorp.invalid');
    expect(preview.text).not.toContain('\uFFFD');
    expect(preview.text).toMatch(USD_AMOUNT_REGEX);

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-03 T2-4');
  });

  test('[PL-03] T2-5 Invoice generation transmits zero buyer PII over network and never appends buyer data to URL', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const capturedRequests: Array<{ url: string; postData: string }> = [];
    const onRequest = (req: {
      url: () => string;
      postData: () => string | null;
    }): void => {
      capturedRequests.push({
        url: req.url(),
        postData: req.postData() ?? '',
      });
    };
    page.on('request', onRequest);

    try {
      await gotoRoute(page, '/pricing/');
      capturedRequests.length = 0;

      const sentinelName = 'SENTINEL_BUYER_PII_839201';
      const sentinelEmail = 'sentinel-pii-839201@private-org.invalid';

      await page.getByTestId(TEST_IDS.invoiceBuyerName).fill(sentinelName);
      await page.getByTestId(TEST_IDS.invoiceBuyerEmail).fill(sentinelEmail);
      await page.getByTestId(TEST_IDS.invoiceGenerateBtn).click();

      await expect
        .poll(
          async () => {
            const snap = await inspectInvoicePreview(page);
            return (
              snap.text.includes(sentinelName) &&
              snap.text.includes(sentinelEmail)
            );
          },
          { timeout: 10_000 },
        )
        .toBe(true);

      const currentUrl = page.url();
      const decodedUrl = safeDecode(currentUrl);
      expect(currentUrl).not.toContain(sentinelName);
      expect(currentUrl).not.toContain(sentinelEmail);
      expect(decodedUrl).not.toContain(sentinelName);
      expect(decodedUrl).not.toContain(sentinelEmail);

      const cookies = await page.evaluate(() => document.cookie);
      expect(cookies).not.toContain(sentinelName);
      expect(cookies).not.toContain(sentinelEmail);

      const encodedName = encodeURIComponent(sentinelName);
      const encodedEmail = encodeURIComponent(sentinelEmail);
      for (const req of capturedRequests) {
        const decodedReqUrl = safeDecode(req.url);
        expect(req.url).not.toContain(sentinelName);
        expect(req.url).not.toContain(sentinelEmail);
        expect(req.url).not.toContain(encodedName);
        expect(req.url).not.toContain(encodedEmail);
        expect(decodedReqUrl).not.toContain(sentinelName);
        expect(decodedReqUrl).not.toContain(sentinelEmail);
        expect(req.postData).not.toContain(sentinelName);
        expect(req.postData).not.toContain(sentinelEmail);
        expect(req.postData).not.toContain(encodedName);
        expect(req.postData).not.toContain(encodedEmail);
      }
    } finally {
      page.off('request', onRequest);
    }

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-03 T2-5');
  });
});

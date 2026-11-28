import type { Page } from '@playwright/test';
import {
  TEST_IDS,
  expect,
  getBasePath,
  gotoRoute,
  resolveRoutePath,
  test,
} from '../../helpers/zero-egress';

type DeployMode = 'oss-demo' | 'commercial';

interface InvoicePreviewSnapshot {
  text: string;
  html: string;
  dangerousElementCount: number;
  iframeXssValue: unknown;
}

const INVOICE_NUMBER_REGEX =
  /\b(?:INV(?:[-#:/]|[ \t])?[A-Z0-9/-]*\d[A-Z0-9/-]*|ZE(?:[-#:/]|[ \t])[A-Z0-9/-]*\d[A-Z0-9/-]*|Invoice[ \t]*(?:#|No\.?|Number)[ \t]*[:#-]?[ \t]*[A-Z0-9/-]*\d[A-Z0-9/-]*|Invoice[ \t]*[:#-][ \t]*[A-Z0-9/-]*\d[A-Z0-9/-]*|Invoice[ \t]+[A-Z0-9/-]*\d[A-Z0-9/-]*)(?!%)\b/i;
const ISSUE_DATE_REGEX =
  /\b20\d{2}-\d{2}-\d{2}\b|\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2},?\s+20\d{2}\b/i;
const USD_AMOUNT_REGEX =
  /\$\s?\d[\d,]*(?:\.\d{2})?|\b\d[\d,]*(?:\.\d{2})?\s*USD\b/i;

function getDeployMode(): DeployMode {
  const raw = (process.env.E2E_DEPLOY_MODE ?? 'oss-demo').trim().toLowerCase();
  if (raw === 'commercial') return 'commercial';
  if (raw === 'oss-demo' || raw === '') return 'oss-demo';
  throw new Error(
    `Invalid E2E_DEPLOY_MODE "${raw}": expected "oss-demo" or "commercial"`,
  );
}

function matchesRoutePathname(
  actualPathname: string,
  expectedRoutePath: string,
): boolean {
  const normActual = actualPathname.endsWith('/')
    ? actualPathname
    : `${actualPathname}/`;
  const normExpected = expectedRoutePath.endsWith('/')
    ? expectedRoutePath
    : `${expectedRoutePath}/`;
  return normActual === normExpected;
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

async function collectPageHrefs(page: Page): Promise<string[]> {
  return page.evaluate(() =>
    Array.from(document.querySelectorAll('a[href]'))
      .map((a) => (a.getAttribute('href') ?? '').trim())
      .filter((h) => h.length > 0),
  );
}

test.describe('PL-03 Tier 1 — Dual-Track Commerce & Self-Serve Invoice Generator', () => {
  test('[PL-03] T1-1 Renders pricing-grid on /pricing/ with Free/Pro/Team tiers and mode-appropriate ToS-compliant CTAs', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    await gotoRoute(page, '/pricing/');

    const pricingGrid = page.getByTestId(TEST_IDS.pricingGrid);
    await expect(pricingGrid).toBeVisible();

    const gridText = (await pricingGrid.innerText()).trim();
    expect(gridText).toMatch(/\bfree\b/i);
    expect(gridText).toMatch(/\bpro\b/i);
    expect(gridText).toMatch(/\bteam\b/i);

    const pageHrefs = await collectPageHrefs(page);
    const gridHrefs = await pricingGrid.evaluate((el) =>
      Array.from(el.querySelectorAll('a[href]'))
        .map((a) => (a.getAttribute('href') ?? '').trim())
        .filter((h) => h.length > 0),
    );
    const allHrefs = [...new Set([...pageHrefs, ...gridHrefs])];
    const mode = getDeployMode();

    if (mode === 'oss-demo') {
      expect(
        allHrefs.some((h) => /^https:\/\/github\.com\/sponsors\//i.test(h)),
        `oss-demo /pricing/ must include a GitHub Sponsors link (found: ${JSON.stringify(allHrefs)})`,
      ).toBe(true);
      expect(
        allHrefs.filter((h) => /(?:polar\.sh|creem\.io|gumroad\.com)/i.test(h)),
        'oss-demo /pricing/ MUST NOT expose commercial MoR checkout links',
      ).toEqual([]);
    } else {
      const hasCommercialCta = allHrefs.some(
        (h) =>
          /^https:\/\/(?:[^/]*\.)?(?:polar\.sh|creem\.io|gumroad\.com)\//i.test(
            h,
          ) || /^https:\/\/github\.com\/[^/]+\/[^/]+\/issues\/new/i.test(h),
      );
      expect(
        hasCommercialCta,
        `commercial /pricing/ must include MoR checkout or GitHub Issue Pro Request CTA (found: ${JSON.stringify(allHrefs)})`,
      ).toBe(true);

      for (const href of gridHrefs) {
        expect(href.toLowerCase().startsWith('javascript:')).toBe(false);
        if (/^[a-z][a-z0-9+.-]*:/i.test(href) && !href.startsWith('mailto:')) {
          const parsed = new URL(href);
          if (
            parsed.hostname !== '127.0.0.1' &&
            parsed.hostname !== 'localhost'
          ) {
            expect(
              parsed.protocol,
              `External pricing-grid CTA must use https://: ${href}`,
            ).toBe('https:');
          }
        }
      }
    }

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-03 T1-1');
  });

  test('[PL-03] T1-2 Generates self-serve B2B invoice locally via invoice-form populating invoice-preview with buyer details, invoice #, date & USD total', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    await gotoRoute(page, '/pricing/');

    const form = page.getByTestId(TEST_IDS.invoiceForm);
    const buyerName = page.getByTestId(TEST_IDS.invoiceBuyerName);
    const buyerEmail = page.getByTestId(TEST_IDS.invoiceBuyerEmail);
    const generateBtn = page.getByTestId(TEST_IDS.invoiceGenerateBtn);

    await expect(form).toBeVisible();
    await expect(buyerName).toBeVisible();
    await expect(buyerEmail).toBeVisible();
    await expect(generateBtn).toBeVisible();

    await buyerName.fill('Ada Lovelace — Analytical Labs');
    await buyerEmail.fill('billing@analyticallabs.invalid');
    await generateBtn.click();

    await expect
      .poll(
        async () => {
          const snap = await inspectInvoicePreview(page);
          return (
            snap.text.includes('Ada Lovelace — Analytical Labs') &&
            snap.text.includes('billing@analyticallabs.invalid')
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    await expect(page.getByTestId(TEST_IDS.invoicePreview)).toBeVisible();
    const preview = await inspectInvoicePreview(page);
    expect(preview.text).toContain('Ada Lovelace — Analytical Labs');
    expect(preview.text).toContain('billing@analyticallabs.invalid');
    expect(preview.text).toMatch(INVOICE_NUMBER_REGEX);
    expect(preview.text).toMatch(ISSUE_DATE_REGEX);
    expect(preview.text).toMatch(USD_AMOUNT_REGEX);

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-03 T1-2');
  });

  test('[PL-03] T1-3 Updating buyer details and re-submitting invoice-form deterministically refreshes invoice-preview', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    await gotoRoute(page, '/pricing/');

    const form = page.getByTestId(TEST_IDS.invoiceForm);
    const buyerName = page.getByTestId(TEST_IDS.invoiceBuyerName);
    const buyerEmail = page.getByTestId(TEST_IDS.invoiceBuyerEmail);
    const generateBtn = page.getByTestId(TEST_IDS.invoiceGenerateBtn);

    await buyerName.fill('Grace Hopper Systems');
    await buyerEmail.fill('grace@hopper-labs.invalid');
    await generateBtn.click();

    await expect
      .poll(
        async () => {
          const snap = await inspectInvoicePreview(page);
          return (
            snap.text.includes('Grace Hopper Systems') &&
            snap.text.includes('grace@hopper-labs.invalid')
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    const firstSnap = await inspectInvoicePreview(page);

    await buyerName.fill('Alan Turing Research');
    await buyerEmail.fill('alan@turing-labs.invalid');

    // Scoped optional update of tier select / seats input inside invoice-form if rendered
    const selectCount = await form.locator('select').count();
    for (let i = 0; i < selectCount; i += 1) {
      const sel = form.locator('select').nth(i);
      if (await sel.isVisible()) {
        const teamOptionValue = await sel.evaluate((el) => {
          const s = el as HTMLSelectElement;
          for (const opt of Array.from(s.options)) {
            if (/team/i.test(`${opt.value} ${opt.text}`) && opt.value !== s.value) {
              return opt.value;
            }
          }
          return null;
        });
        if (teamOptionValue !== null) {
          await sel.selectOption(teamOptionValue);
        }
      }
    }
    const numberInput = form.locator('input[type="number"]').first();
    if ((await numberInput.count()) > 0 && (await numberInput.isVisible())) {
      await numberInput.fill('5');
    }

    await generateBtn.click();

    await expect
      .poll(
        async () => {
          const snap = await inspectInvoicePreview(page);
          return (
            snap.text.includes('Alan Turing Research') &&
            snap.text.includes('alan@turing-labs.invalid') &&
            !snap.text.includes('Grace Hopper Systems') &&
            !snap.text.includes('grace@hopper-labs.invalid')
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    const updatedSnap = await inspectInvoicePreview(page);
    expect(updatedSnap.text).not.toBe(firstSnap.text);
    expect(updatedSnap.text).toMatch(INVOICE_NUMBER_REGEX);
    expect(updatedSnap.text).toMatch(USD_AMOUNT_REGEX);
    expect(updatedSnap.text).not.toContain('NaN');

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-03 T1-3');
  });

  test('[PL-03] T1-4 Global navigation reaches /pricing/ cleanly via nav-pricing from Home, RedacTrail, and PipeGuard', async ({
    page,
    consoleErrors,
    pageErrors,
    zeroEgress,
  }) => {
    const origins = ['/', '/redactrail/', '/pipeguard/'] as const;
    const basePath = getBasePath();
    const expectedPricingPath = resolveRoutePath('/pricing/', basePath);

    for (const origin of origins) {
      await gotoRoute(page, origin);
      const navPricing = page.getByTestId(TEST_IDS.navPricing);
      await expect(navPricing).toBeVisible();

      const hrefAttr = await navPricing.getAttribute('href');
      if (hrefAttr !== null && hrefAttr.trim().length > 0) {
        expect(hrefAttr).not.toContain('//');
        if (basePath !== '/' && hrefAttr.startsWith('/')) {
          expect(hrefAttr.startsWith(basePath)).toBe(true);
        }
      }

      await navPricing.click();
      await expect
        .poll(
          () => matchesRoutePathname(new URL(page.url()).pathname, expectedPricingPath),
          { timeout: 10_000 },
        )
        .toBe(true);

      const finalPathname = new URL(page.url()).pathname;
      expect(finalPathname.startsWith(basePath)).toBe(true);
      expect(finalPathname).not.toContain('//');
      await expect(page.getByTestId(TEST_IDS.pricingGrid)).toBeVisible();
      await expect(page.getByTestId(TEST_IDS.invoiceForm)).toBeVisible();
    }

    expect(consoleErrors).toHaveLength(0);
    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-03 T1-4');
  });

  test('[PL-03] T1-5 Enforces Nov 2026 ToS compliance strictly (ZERO Lemon Squeezy references; exact Sponsors/Pro-Request URLs per active mode)', async ({
    page,
    request,
    pageErrors,
    zeroEgress,
  }) => {
    const pricingTarget = resolveRoutePath('/pricing/');
    const staticRes = await request.get(pricingTarget);
    expect(staticRes.status(), `GET ${pricingTarget}`).toBe(200);
    const rawHtml = await staticRes.text();

    await gotoRoute(page, '/pricing/');
    const domHtml = await page.content();
    const bodyText = await page.locator('body').innerText();

    // Nov 2026 permanent ban on Lemon Squeezy across ALL surfaces & modes
    expect(rawHtml).not.toMatch(/lemon[\s_-]?squeezy/i);
    expect(domHtml).not.toMatch(/lemon[\s_-]?squeezy/i);
    expect(bodyText).not.toMatch(/lemon[\s_-]?squeezy/i);

    const hrefs = await collectPageHrefs(page);
    const mode = getDeployMode();

    if (mode === 'oss-demo') {
      expect(
        hrefs.some((h) =>
          /^https:\/\/github\.com\/sponsors\/nguyenthanhthe(?:\/|\?|$)/i.test(h),
        ),
        `oss-demo /pricing/ must include Contract #4 Sponsors URL (found: ${JSON.stringify(hrefs)})`,
      ).toBe(true);
      expect(
        hrefs.filter((h) => /(?:polar\.sh|creem\.io|gumroad\.com)/i.test(h)),
        'oss-demo /pricing/ must contain zero commercial MoR checkout links',
      ).toEqual([]);
    } else {
      const hasContractCommercialUrl = hrefs.some(
        (h) =>
          /^https:\/\/github\.com\/nguyenthanhthe\/survival-venture-01\/issues\/new(?:\?|$)/i.test(
            h,
          ) ||
          /^https:\/\/(?:[^/]*\.)?(?:polar\.sh|creem\.io|gumroad\.com)\//i.test(
            h,
          ),
      );
      expect(
        hasContractCommercialUrl,
        `commercial /pricing/ must include Pro Request Issue fallback or MoR checkout link (found: ${JSON.stringify(hrefs)})`,
      ).toBe(true);
    }

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-03 T1-5');
  });
});

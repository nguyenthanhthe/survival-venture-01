import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import type { Locator, Page } from '@playwright/test';
import {
  TEST_IDS,
  activateDemoLicense,
  activateLicenseKey,
  assertProActionGated,
  clearLicense,
  expect,
  gotoRoute,
  normalizeBasePath,
  readFieldText,
  resolveRoutePath,
  test,
  triggerDownload,
} from '../../helpers/zero-egress';
import {
  REPO_ROOT,
  assertValidJunitXml,
  assertValidSarif,
  parseCliFindingsJson,
  resolveDemoLicenseKey,
  runCli,
  runPipeguard,
  runRedactrail,
  withTempDir,
} from '../../helpers/cli';
import {
  forgedEd25519Key,
  tamperLicensePayload,
  tamperLicenseSignature,
} from '../../helpers/crypto-fixtures';
import { buildZip, parseZip } from '../../helpers/zip-fixtures';
import {
  ENTROPY_FIXTURES,
  PG_COMPOSE_VULNERABLE,
  PG_DOCKERFILE_VULNERABLE,
  PG_GHA_SINGLE_LINUX,
  PG_GHA_VULNERABLE_RCE_COST,
  PG_K8S_VULNERABLE_MULTIDOC,
  PII_FIXTURES,
  RT_MULTI_FORMAT,
  RT_POLICIES,
  RT_POLICY_TEST_INPUT,
  SYNTHETIC_SECRETS,
  XSS_PAYLOADS,
  parseRfc4180Csv,
} from '../../helpers/data-fixtures';

const TOKEN_PATTERN = /\[[A-Z0-9_]+_\d{2,}\]/;
const POSITIVE_RESIDUAL_REGEX =
  /(?:residual(?:\s+(?:risk|findings?|leaks?|count))?\s*[:=-]\s*[1-9]\d*|[1-9]\d*\s+(?:enabled\s+)?residual)/i;
const PRO_LOCK_TEXT_REGEX = /\bpro\b|license|upgrade|locked|activate/i;

interface InvoicePreviewSnapshot {
  text: string;
  html: string;
  dangerousElementCount: number;
  iframeXssValue: unknown;
}

const RAW_XSS_SCRIPT_TAG_REGEX = /<\s*script\b/i;
const RAW_XSS_IMG_ONERROR_REGEX = /<\s*img\b[^>]*\bonerror\s*=/i;
const RAW_XSS_SVG_ONLOAD_REGEX = /<\s*svg\b[^>]*\bonload\s*=/i;

function getDeployMode(): 'oss-demo' | 'commercial' {
  const raw = (process.env.E2E_DEPLOY_MODE ?? '').trim().toLowerCase() || 'oss-demo';
  expect(['oss-demo', 'commercial']).toContain(raw);
  return raw === 'commercial' ? 'commercial' : 'oss-demo';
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

async function inspectInvoicePreview(page: Page): Promise<InvoicePreviewSnapshot> {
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
        const win = iframe.contentWindow as unknown as Record<string, unknown> | null;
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
        srcdocText = extractReadableText(parsedDoc.body ?? parsedDoc.documentElement);
        srcdocDangerous = countDangerousElements(parsedDoc);
      }

      const wrapperDangerous = el === iframe ? 0 : countDangerousElements(el);
      return {
        text: docText || srcdocText,
        html: docHtml || srcdoc,
        dangerousElementCount: Math.max(liveDangerous, srcdocDangerous) + wrapperDangerous,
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

function assertCspStringSelfOnly(csp: string, label: string): void {
  expect(csp.length, `${label}: missing CSP content`).toBeGreaterThan(0);
  const connectDirective = csp
    .split(';')
    .map((part) => part.trim())
    .find((part) => /^connect-src\b/i.test(part));
  expect(connectDirective, `${label}: missing connect-src in CSP "${csp}"`).toBeDefined();
  expect(connectDirective ?? '').toMatch(/'self'/i);
  expect(connectDirective ?? '').not.toMatch(/(?:^|\s)\*(?:\s|$)/);
  expect(connectDirective ?? '').not.toMatch(/\bhttps?:/i);
}

async function assertCspMetaSelf(page: Page, label: string): Promise<void> {
  const csp = await page.evaluate(() => {
    const meta = document.querySelector('meta[http-equiv="Content-Security-Policy" i]');
    return meta?.getAttribute('content') ?? '';
  });
  assertCspStringSelfOnly(csp, label);
}

async function expectZeroResidualBadge(page: Page): Promise<string> {
  const badge = page.getByTestId(TEST_IDS.rtResidualBadge);
  await expect(badge).toBeVisible();
  let lastText = '';
  await expect
    .poll(
      async () => {
        lastText = (await readFieldText(badge)).replace(/\s+/g, ' ').trim();
        return /\b0\b/.test(lastText) && !POSITIVE_RESIDUAL_REGEX.test(lastText);
      },
      { timeout: 10_000 },
    )
    .toBe(true);
  return lastText;
}

const GRADE_CONTEXT = '(?:[Gg][Rr][Aa][Dd][Ee]|[Pp][Oo][Ss][Tt][Uu][Rr][Ee]|[Ss][Cc][Oo][Rr][Ee])';

function buildBidirectionalGradeRegex(gradePattern: string): RegExp {
  return new RegExp(
    `${GRADE_CONTEXT}[\\s\\S]{0,60}\\b(?:${gradePattern})\\b|\\b(?:${gradePattern})\\b[\\s\\S]{0,60}${GRADE_CONTEXT}`,
  );
}

function normalizeTrailingSlash(p: string): string {
  return p.endsWith('/') ? p : `${p}/`;
}

async function dismissTrustModal(page: Page): Promise<void> {
  const modal = page.getByTestId(TEST_IDS.trustModal);
  if (!(await modal.isVisible().catch(() => false))) {
    return;
  }
  await page.keyboard.press('Escape');
  if (await modal.isVisible().catch(() => false)) {
    const closeBtn = modal
      .locator(
        'button[aria-label*="close" i], button:has-text("Close"), button:has-text("×"), button:has-text("Done")',
      )
      .first();
    if (await closeBtn.isVisible().catch(() => false)) {
      await closeBtn.click();
    }
  }
  if (await modal.isVisible().catch(() => false)) {
    await page.getByTestId(TEST_IDS.zeroEgressBadge).click();
  }
  await expect(modal).toBeHidden({ timeout: 5_000 });
}

async function closeLicenseModalIfVisible(page: Page): Promise<void> {
  const modal = page.getByTestId(TEST_IDS.licenseModal);
  if (!(await modal.isVisible().catch(() => false))) {
    return;
  }
  await page.keyboard.press('Escape');
  if (await modal.isVisible().catch(() => false)) {
    const closeBtn = modal
      .locator(
        'button[aria-label*="close" i], button:has-text("Close"), button:has-text("×"), button:has-text("Done")',
      )
      .first();
    if (await closeBtn.isVisible().catch(() => false)) {
      await closeBtn.click();
    }
  }
  if (await modal.isVisible().catch(() => false)) {
    await page.getByTestId(TEST_IDS.licenseStatusBtn).click();
  }
  await expect(modal).toBeHidden({ timeout: 5_000 });
}

async function hasVisibleProLockAlert(page: Page): Promise<boolean> {
  return page.evaluate((rxSource) => {
    const rx = new RegExp(rxSource, 'i');
    for (const el of document.querySelectorAll('[role="alert"], [aria-live]')) {
      const style = window.getComputedStyle(el);
      if (style.display === 'none' || style.visibility === 'hidden') continue;
      const text = (el.textContent ?? '').replace(/\s+/g, ' ').trim();
      if (text.length > 0 && rx.test(text)) {
        return true;
      }
    }
    return false;
  }, PRO_LOCK_TEXT_REGEX.source);
}

function findEntryBySuffix(entries: Map<string, Buffer>, suffix: string): Buffer {
  const lower = suffix.toLowerCase();
  for (const [key, val] of entries.entries()) {
    if (key.toLowerCase().endsWith(lower)) {
      return val;
    }
  }
  throw new Error(
    `ZIP missing entry ending with "${suffix}". Found: ${Array.from(entries.keys()).join(', ')}`,
  );
}

function parseUsd(rawText: string): number {
  const normalized = rawText.replace(/,/g, '');
  const dollarMatch = /(-?)\$\s*(-?\d+(?:\.\d+)?)/.exec(normalized);
  const fallbackMatch = dollarMatch
    ? null
    : /(-?\d+(?:\.\d+)?)\s*(?:USD|\/mo)/i.exec(normalized);
  const numStr = dollarMatch
    ? `${dollarMatch[1] && !(dollarMatch[2] ?? '').startsWith('-') ? '-' : ''}${dollarMatch[2] ?? ''}`
    : fallbackMatch?.[1];
  if (!numStr) {
    throw new Error(`Unable to parse USD dollar amount from "${rawText}"`);
  }
  const value = Number.parseFloat(numStr);
  if (!Number.isFinite(value)) {
    throw new Error(`Non-finite USD value parsed from "${rawText}"`);
  }
  return value;
}

function parseScore(rawText: string): number {
  const match = rawText.trim().match(/-?\d+(?:\.\d+)?/);
  if (!match) {
    throw new Error(`Unable to parse numeric posture score from "${rawText}"`);
  }
  const val = Number(match[0]);
  if (!Number.isFinite(val)) {
    throw new Error(`Non-finite posture score: "${rawText}"`);
  }
  return val;
}

function parseGrade(rawText: string): string {
  const match = rawText.trim().match(/\b([A-DF])\b/);
  if (!match || !match[1]) {
    throw new Error(`Unable to parse posture grade from "${rawText}"`);
  }
  return match[1];
}

function extractVisibleHtmlBodyText(html: string): string {
  const withoutHidden = html
    .replace(/<style(?:\s[^<>]*)?>[\s\S]*?<\/style\s*>/gi, ' ')
    .replace(/<script(?:\s[^<>]*)?>[\s\S]*?<\/script\s*>/gi, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<head(?:\s[^<>]*)?>[\s\S]*?<\/head\s*>/gi, ' ');

  // Strictly O(n) quote-aware HTML tag stripper (zero ReDoS on unclosed `<`)
  const parts: string[] = [];
  let i = 0;
  const n = withoutHidden.length;
  while (i < n) {
    if (withoutHidden[i] === '<') {
      let j = i + 1;
      let quote = '';
      while (j < n) {
        const ch = withoutHidden[j]!;
        if (quote) {
          if (ch === quote) quote = '';
        } else if (ch === '"' || ch === "'") {
          quote = ch;
        } else if (ch === '>' || ch === '<') {
          break;
        }
        j += 1;
      }
      if (j < n && withoutHidden[j] === '>') {
        parts.push(' ');
        i = j + 1;
        continue;
      }
      parts.push(withoutHidden.slice(i, j));
      i = j;
      continue;
    }
    const nextLt = withoutHidden.indexOf('<', i);
    if (nextLt === -1) {
      parts.push(withoutHidden.slice(i));
      break;
    }
    parts.push(withoutHidden.slice(i, nextLt));
    i = nextLt;
  }

  return parts
    .join('')
    .replace(
      /&(?:nbsp|amp|lt|gt|quot|apos|#39|#(\d+)|#x([0-9a-fA-F]+));/gi,
      (m, dec: string | undefined, hex: string | undefined) => {
        const lower = m.toLowerCase();
        if (lower === '&nbsp;') return ' ';
        if (lower === '&amp;') return '&';
        if (lower === '&lt;') return '<';
        if (lower === '&gt;') return '>';
        if (lower === '&quot;') return '"';
        if (lower === '&apos;' || lower === '&#39;') return "'";
        const cp = dec ? Number.parseInt(dec, 10) : hex ? Number.parseInt(hex, 16) : -1;
        if (
          Number.isInteger(cp) &&
          cp >= 0x20 &&
          cp <= 0x10ffff &&
          (cp < 0xd800 || cp > 0xdfff)
        ) {
          return String.fromCodePoint(cp);
        }
        return m;
      },
    )
    .replace(/\s+/g, ' ')
    .trim();
}

async function fillIfEditable(locator: Locator, value: string): Promise<void> {
  if (await locator.isVisible().catch(() => false)) {
    if (await locator.isEditable().catch(() => false)) {
      await locator.fill(value);
    }
  }
}

const LEAKED_GHA_WORKFLOW =
  [
    'name: Cross-Product Secret Leak CI',
    'on:',
    '  pull_request_target:',
    '    types: [opened]',
    'permissions: write-all',
    'env:',
    `  AWS_ACCESS_KEY_ID: "${SYNTHETIC_SECRETS.awsAccessKeyId}"`,
    `  STRIPE_SECRET_KEY: "${SYNTHETIC_SECRETS.stripeLive}"`,
    'jobs:',
    '  deploy:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '        with:',
    '          ref: ${{ github.event.pull_request.head.sha }}',
    '      - name: Unsafe PR title echo',
    '        run: \'echo "PR: ${{ github.event.pull_request.title }}"\'',
  ].join('\n') + '\n';

test.describe('Tier 3 Pairwise — Platform & Cross-Product Interactions (T3-25..T3-36)', () => {
  test('[T3-25] PL-01 x RT-10: Offline flight-mode (setOffline(true)) executes RedacTrail multi-file ZIP batch scan and sanitized ZIP export locally', async ({
    page,
    context,
    pageErrors,
    zeroEgress,
  }) => {
    const forbiddenSecrets = [
      SYNTHETIC_SECRETS.awsAccessKeyId,
      SYNTHETIC_SECRETS.awsSecretKey,
      SYNTHETIC_SECRETS.stripeLive,
      SYNTHETIC_SECRETS.postgresUri,
      PII_FIXTURES.emails.valid.primary,
      PII_FIXTURES.creditCards.valid.visa16,
      PII_FIXTURES.ibans.valid.de,
    ] as const;

    const batchZip = buildZip(
      {
        'services/billing/prod.env': RT_MULTI_FORMAT.env,
        'services/api/config.json': RT_MULTI_FORMAT.json,
        'exports/customers.csv': RT_MULTI_FORMAT.csv,
      },
      { compress: true },
    );

    await gotoRoute(page, '/redactrail/', { waitUntil: 'networkidle' });
    await assertCspMetaSelf(page, 'T3-25 /redactrail/');
    await activateDemoLicense(page);

    // Warm up workbench worker while online (serve-static uses Cache-Control: no-store)
    await page.getByTestId(TEST_IDS.rtInput).fill('SERVICE=offline_warmup');
    await expect
      .poll(async () => readFieldText(page.getByTestId(TEST_IDS.rtOutput)), { timeout: 15_000 })
      .toContain('SERVICE=offline_warmup');

    try {
      await context.setOffline(true);
      expect(await page.evaluate(() => navigator.onLine)).toBe(false);

      // Trust modal works offline
      await page.getByTestId(TEST_IDS.zeroEgressBadge).click();
      const trustModal = page.getByTestId(TEST_IDS.trustModal);
      await expect(trustModal).toBeVisible();
      expect(await readFieldText(trustModal)).toMatch(/connect-src|zero.?egress|offline|csp/i);
      await dismissTrustModal(page);

      // Upload 3-file ZIP while strictly offline
      await page.getByTestId(TEST_IDS.rtFileInput).setInputFiles({
        name: 'offline-batch.zip',
        mimeType: 'application/zip',
        buffer: batchZip,
      });

      const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);
      await expect
        .poll(
          async () => {
            const text = await readFieldText(findingsList);
            return (
              text.includes('prod.env') &&
              text.includes('config.json') &&
              text.includes('customers.csv')
            );
          },
          { timeout: 15_000 },
        )
        .toBe(true);

      const findingsText = await readFieldText(findingsList);
      for (const secret of forbiddenSecrets) {
        expect(findingsText).not.toContain(secret);
      }

      const dl = await triggerDownload(
        page,
        () => page.getByTestId(TEST_IDS.rtExportZipBtn).click(),
        { timeoutMs: 20_000 },
      );
      expect(dl.filename).toMatch(/\.zip$/i);
      const entries = parseZip(dl.buffer);
      expect(entries.size).toBeGreaterThanOrEqual(3);

      const parsedJson = JSON.parse(
        findEntryBySuffix(entries, '.json').toString('utf8'),
      ) as { service: string; region: string };
      expect(parsedJson.service).toBe('checkout-api');
      expect(parsedJson.region).toBe('us-west-2');

      const csvRows = parseRfc4180Csv(findEntryBySuffix(entries, '.csv').toString('utf8'));
      expect(csvRows).toHaveLength(4);
      expect(csvRows.every((r) => r.length === 6)).toBe(true);

      const envText = findEntryBySuffix(entries, '.env').toString('utf8');
      expect(envText).toContain('# Production billing service configuration');
      expect(envText).toContain('AWS_ACCESS_KEY_ID=');

      for (const buf of entries.values()) {
        const text = buf.toString('utf8');
        for (const secret of forbiddenSecrets) {
          expect(text).not.toContain(secret);
        }
      }
    } finally {
      await context.setOffline(false);
    }

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T3-25');
  });

  test('[T3-26] PL-01 x PG-10: Offline flight-mode (setOffline(true)) executes PipeGuard repo ZIP batch audit and Executive HTML/SARIF exports locally', async ({
    page,
    context,
    pageErrors,
    zeroEgress,
  }) => {
    const forbiddenSecrets = [
      SYNTHETIC_SECRETS.githubPat,
      SYNTHETIC_SECRETS.stripeLive,
      SYNTHETIC_SECRETS.awsSecretKey,
      SYNTHETIC_SECRETS.npmToken,
      ENTROPY_FIXTURES.highEntropySecrets.dbPassword,
    ] as const;

    const repoZip = buildZip(
      {
        '.github/workflows/ci.yml': `${PG_GHA_VULNERABLE_RCE_COST}\n`,
        'services/api/Dockerfile': `${PG_DOCKERFILE_VULNERABLE}\n`,
        'k8s/payments.yaml': `${PG_K8S_VULNERABLE_MULTIDOC}\n`,
        'infra/docker-compose.yml': `${PG_COMPOSE_VULNERABLE}\n`,
      },
      { compress: true },
    );

    await gotoRoute(page, '/pipeguard/', { waitUntil: 'networkidle' });
    await assertCspMetaSelf(page, 'T3-26 /pipeguard/');
    await activateDemoLicense(page);

    // Warm up PipeGuard worker while online
    await page.getByTestId(TEST_IDS.pgInput).fill(`${PG_GHA_SINGLE_LINUX}\n`);
    await expect
      .poll(
        async () => {
          try {
            const score = parseScore(await readFieldText(page.getByTestId(TEST_IDS.pgPostureScore)));
            const monthlyCost = parseUsd(
              await readFieldText(page.getByTestId(TEST_IDS.pgMonthlyCost)),
            );
            const findingsListText = (
              await readFieldText(page.getByTestId(TEST_IDS.pgFindingsList))
            ).trim();
            return score >= 70 && score <= 100 && monthlyCost > 0 && findingsListText.length > 0;
          } catch {
            return false;
          }
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    try {
      await context.setOffline(true);
      expect(await page.evaluate(() => navigator.onLine)).toBe(false);

      await page.getByTestId(TEST_IDS.pgFileInput).setInputFiles({
        name: 'offline-repo.zip',
        mimeType: 'application/zip',
        buffer: repoZip,
      });

      const findingsList = page.getByTestId(TEST_IDS.pgFindingsList);
      await expect
        .poll(
          async () => {
            const text = await readFieldText(findingsList);
            return (
              text.includes('ci.yml') &&
              text.includes('Dockerfile') &&
              text.includes('payments.yaml') &&
              text.includes('docker-compose.yml')
            );
          },
          { timeout: 15_000 },
        )
        .toBe(true);

      await page.getByTestId(TEST_IDS.pgRunsInput).fill('1000');
      await page.getByTestId(TEST_IDS.pgDurationInput).fill('65');
      await expect
        .poll(
          async () => {
            try {
              return (
                parseUsd(await readFieldText(page.getByTestId(TEST_IDS.pgMonthlyCost))) >= 300
              );
            } catch {
              return false;
            }
          },
          { timeout: 15_000 },
        )
        .toBe(true);

      const score = parseScore(await readFieldText(page.getByTestId(TEST_IDS.pgPostureScore)));
      const grade = parseGrade(await readFieldText(page.getByTestId(TEST_IDS.pgPostureGrade)));
      expect(score).toBeGreaterThanOrEqual(0);
      expect(score).toBeLessThan(70);
      expect(grade).toMatch(/^[DF]$/);

      const htmlDl = await triggerDownload(
        page,
        () => page.getByTestId(TEST_IDS.pgExportReportBtn).click(),
        { timeoutMs: 20_000 },
      );
      expect(htmlDl.text).toMatch(/<html/i);
      expect(htmlDl.text).toMatch(/<\/html>/i);
      expect(htmlDl.text).not.toMatch(/<script[^>]+src=["']https?:\/\//i);
      expect(htmlDl.text).not.toMatch(/<link[^>]+href=["']https?:\/\//i);
      const bodyText = extractVisibleHtmlBodyText(htmlDl.text);
      expect(bodyText).toMatch(buildBidirectionalGradeRegex('[DF]'));
      expect(bodyText).toMatch(/OWASP/i);
      expect(bodyText).toMatch(/\bCIS(?![A-Za-z])/i);
      expect(bodyText).toMatch(/NSA|CISA/i);
      expect(bodyText).toMatch(/\$\s*\d+/);
      for (const secret of forbiddenSecrets) {
        expect(htmlDl.text).not.toContain(secret);
      }

      const sarifDl = await triggerDownload(
        page,
        () => page.getByTestId(TEST_IDS.pgExportSarifBtn).click(),
        { timeoutMs: 20_000 },
      );
      const sarif = assertValidSarif(sarifDl.text, {
        expectedTool: 'pipeguard',
        minResults: 10,
        forbiddenSecrets,
      });
      const distinctUris = new Set(
        (sarif.runs[0]?.results ?? [])
          .map((r) => r.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? '')
          .filter((u) => u.length > 0),
      );
      expect(distinctUris.size).toBeGreaterThanOrEqual(3);
    } finally {
      await context.setOffline(false);
    }

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T3-26');
  });

  test('[T3-27] PL-02 x RT-11/12/13: Offline license lifecycle (locked -> activate -> reload persist -> clear re-lock) governs RedacTrail Pro policy, vault, and compliance exports', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const awsKey = SYNTHETIC_SECRETS.awsAccessKeyId;
    const primaryEmail = PII_FIXTURES.emails.valid.primary;
    const seedInput = `${RT_POLICY_TEST_INPUT}\nAWS_ACCESS_KEY_ID=${awsKey}`;

    const seedLockedWorkbench = async (): Promise<void> => {
      await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('tokenize');
      await page.getByTestId(TEST_IDS.rtInput).fill(seedInput);
      await expect
        .poll(
          async () => {
            const out = await readFieldText(page.getByTestId(TEST_IDS.rtOutput));
            return !out.includes(awsKey) && out.includes('ACME-EMP-482910');
          },
          { timeout: 15_000 },
        )
        .toBe(true);
      await fillIfEditable(page.getByTestId(TEST_IDS.rtPolicyInput), RT_POLICIES.validYaml);
      await fillIfEditable(page.getByTestId(TEST_IDS.rtVaultPassphrase), 'RT-Lifecycle-2026!');
    };

    // Phase 1: Locked state
    await gotoRoute(page, '/redactrail/');
    await seedLockedWorkbench();

    const gatedButtons = [
      TEST_IDS.rtPolicyApplyBtn,
      TEST_IDS.rtVaultExportBtn,
      TEST_IDS.rtExportReceiptBtn,
    ] as const;

    for (const [i, btnId] of gatedButtons.entries()) {
      await assertProActionGated(page, page.getByTestId(btnId));
      await closeLicenseModalIfVisible(page);
      if (i < gatedButtons.length - 1 && (await hasVisibleProLockAlert(page))) {
        await page.reload({ waitUntil: 'domcontentloaded' });
        await seedLockedWorkbench();
      }
    }

    expect(await readFieldText(page.getByTestId(TEST_IDS.rtOutput))).toContain('ACME-EMP-482910');

    // Phase 2: Activate offline Demo Pro
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.rtPolicyInput).fill(RT_POLICIES.validYaml);
    await page.getByTestId(TEST_IDS.rtPolicyApplyBtn).click();
    await expect
      .poll(
        async () => {
          const out = await readFieldText(page.getByTestId(TEST_IDS.rtOutput));
          return (
            !out.includes('ACME-EMP-482910') &&
            out.includes(PII_FIXTURES.emails.valid.allowlistCandidate)
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    await page.getByTestId(TEST_IDS.rtVaultPassphrase).fill('RT-Lifecycle-2026!');
    const vaultDl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtVaultExportBtn).click(),
      { timeoutMs: 20_000 },
    );
    const parsedVault: unknown = JSON.parse(vaultDl.text);
    expect(parsedVault).not.toBeNull();
    expect(typeof parsedVault).toBe('object');
    expect(vaultDl.text).not.toContain(awsKey);
    expect(vaultDl.text).not.toContain(primaryEmail);
    expect(vaultDl.text).not.toContain('ACME-EMP-482910');

    const receiptDl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtExportReceiptBtn).click(),
      { timeoutMs: 20_000 },
    );
    expect(receiptDl.text).toMatch(/<html/i);
    expect((receiptDl.text.match(/[0-9a-fA-F]{64}/g) ?? []).length).toBeGreaterThanOrEqual(2);
    expect(receiptDl.text).not.toContain(awsKey);
    expect(receiptDl.text).not.toContain(primaryEmail);
    expect(receiptDl.text).not.toContain('ACME-EMP-482910');

    // Phase 3: Reload persistence (Pro stays active without re-activating)
    await page.reload({ waitUntil: 'domcontentloaded' });
    await expect
      .poll(
        async () =>
          /pro|team|demo|active|licensed|unlock/i.test(
            await readFieldText(page.getByTestId(TEST_IDS.licenseStatusBtn)),
          ),
        { timeout: 10_000 },
      )
      .toBe(true);
    await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
    await expect
      .poll(
        async () => {
          const out = await readFieldText(page.getByTestId(TEST_IDS.rtOutput));
          return !out.includes(awsKey) && out.includes('APP_ENV=production');
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const sarifDl = await triggerDownload(
      page,
      () => page.getByTestId(TEST_IDS.rtExportSarifBtn).click(),
      { timeoutMs: 20_000 },
    );
    assertValidSarif(sarifDl.text, {
      expectedTool: 'redactrail',
      minResults: 3,
      forbiddenSecrets: [
        SYNTHETIC_SECRETS.awsAccessKeyId,
        SYNTHETIC_SECRETS.awsSecretKey,
        SYNTHETIC_SECRETS.stripeLive,
        SYNTHETIC_SECRETS.postgresUri,
      ],
    });

    // Phase 4: Clear license -> immediate re-lock & re-lock persists across reload
    await clearLicense(page);
    await assertProActionGated(page, page.getByTestId(TEST_IDS.rtExportReceiptBtn));
    await closeLicenseModalIfVisible(page);

    await page.reload({ waitUntil: 'domcontentloaded' });
    await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
    await expect
      .poll(
        async () => {
          const out = await readFieldText(page.getByTestId(TEST_IDS.rtOutput));
          return !out.includes(awsKey) && out.includes('APP_ENV=production');
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    await assertProActionGated(page, page.getByTestId(TEST_IDS.rtExportReceiptBtn));
    await closeLicenseModalIfVisible(page);
    if (await hasVisibleProLockAlert(page)) {
      await page.reload({ waitUntil: 'domcontentloaded' });
      await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
    }
    await fillIfEditable(page.getByTestId(TEST_IDS.rtPolicyInput), RT_POLICIES.validYaml);
    await assertProActionGated(page, page.getByTestId(TEST_IDS.rtPolicyApplyBtn));

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T3-27');
  });

  test('[T3-28] PL-02 x PG-11/12/13: Offline license lifecycle (locked -> activate -> reload persist -> clear re-lock) governs PipeGuard Pro policy, patch, and executive exports', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const ghaInput = `${PG_GHA_VULNERABLE_RCE_COST}\n`;
    const budgetFailPolicyYaml = 'version: 1\nmaxMonthlyCiCostUsd: 50\n';

    const seedPipeguardLocked = async (): Promise<void> => {
      await page.getByTestId(TEST_IDS.pgInput).fill(ghaInput);
      await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(
        /permissions|write-all/i,
      );
      await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
      await expect
        .poll(
          async () =>
            /^@@\s+-\d+/m.test(await readFieldText(page.getByTestId(TEST_IDS.pgAutofixDiff))),
          { timeout: 15_000 },
        )
        .toBe(true);
      await fillIfEditable(page.getByTestId(TEST_IDS.pgPolicyInput), budgetFailPolicyYaml);
    };

    // Phase 1: Locked state
    await gotoRoute(page, '/pipeguard/');
    await seedPipeguardLocked();

    const gatedButtons = [
      TEST_IDS.pgPolicyApplyBtn,
      TEST_IDS.pgExportPatchBtn,
      TEST_IDS.pgExportReportBtn,
    ] as const;

    for (const [i, btnId] of gatedButtons.entries()) {
      await assertProActionGated(page, page.getByTestId(btnId));
      await closeLicenseModalIfVisible(page);
      if (i < gatedButtons.length - 1 && (await hasVisibleProLockAlert(page))) {
        await page.reload({ waitUntil: 'domcontentloaded' });
        await seedPipeguardLocked();
      }
    }

    // Phase 2: Activate offline Demo Pro
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.pgPolicyInput).fill(budgetFailPolicyYaml);
    await page.getByTestId(TEST_IDS.pgPolicyApplyBtn).click();
    await page.getByTestId(TEST_IDS.pgRunsInput).fill('1000');
    await page.getByTestId(TEST_IDS.pgDurationInput).fill('65');
    await expect
      .poll(
        async () =>
          /fail|exceed|over|breach/i.test(
            await readFieldText(page.getByTestId(TEST_IDS.pgBudgetStatus)),
          ),
        { timeout: 15_000 },
      )
      .toBe(true);

    if (!/^@@\s+-\d+/m.test(await readFieldText(page.getByTestId(TEST_IDS.pgAutofixDiff)))) {
      await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
      await expect
        .poll(
          async () =>
            /^@@\s+-\d+/m.test(await readFieldText(page.getByTestId(TEST_IDS.pgAutofixDiff))),
          { timeout: 15_000 },
        )
        .toBe(true);
    }

    const patchDl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportPatchBtn).click(),
    );
    expect(patchDl.text).toMatch(/^---\s+\S+/m);
    expect(patchDl.text).toMatch(/^\+\+\+\s+\S+/m);
    expect(patchDl.text).toMatch(/^@@\s+-\d+/m);

    const reportDl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportReportBtn).click(),
    );
    expect(reportDl.text).toMatch(/<html/i);
    const bodyText = extractVisibleHtmlBodyText(reportDl.text);
    expect(bodyText).toMatch(/OWASP/i);
    expect(bodyText).toMatch(/\$\s*\d+/);
    expect(reportDl.text).not.toContain(SYNTHETIC_SECRETS.githubPat);
    expect(reportDl.text).not.toContain(SYNTHETIC_SECRETS.stripeLive);

    // Phase 3: Reload persistence
    await page.reload({ waitUntil: 'domcontentloaded' });
    await expect
      .poll(
        async () =>
          /pro|team|demo|active|licensed|unlock/i.test(
            await readFieldText(page.getByTestId(TEST_IDS.licenseStatusBtn)),
          ),
        { timeout: 10_000 },
      )
      .toBe(true);
    await page.getByTestId(TEST_IDS.pgInput).fill(ghaInput);
    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(
      /permissions|write-all/i,
    );

    const sarifDl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportSarifBtn).click(),
    );
    assertValidSarif(sarifDl.text, {
      expectedTool: 'pipeguard',
      minResults: 5,
      forbiddenSecrets: [SYNTHETIC_SECRETS.githubPat, SYNTHETIC_SECRETS.stripeLive],
    });

    // Phase 4: Clear & Reload Re-Lock
    await clearLicense(page);
    await assertProActionGated(page, page.getByTestId(TEST_IDS.pgExportReportBtn));
    await closeLicenseModalIfVisible(page);

    await page.reload({ waitUntil: 'domcontentloaded' });
    await page.getByTestId(TEST_IDS.pgInput).fill(ghaInput);
    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(
      /permissions|write-all/i,
    );
    await assertProActionGated(page, page.getByTestId(TEST_IDS.pgExportReportBtn));
    await closeLicenseModalIfVisible(page);
    if (await hasVisibleProLockAlert(page)) {
      await page.reload({ waitUntil: 'domcontentloaded' });
      await page.getByTestId(TEST_IDS.pgInput).fill(ghaInput);
    }
    await fillIfEditable(page.getByTestId(TEST_IDS.pgPolicyInput), budgetFailPolicyYaml);
    await assertProActionGated(page, page.getByTestId(TEST_IDS.pgPolicyApplyBtn));

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T3-28');
  });

  test('[T3-29] PL-02 x PL-05: Identical valid key unlocks Web Studio and CLI (--license-key & ZEROEGRESS_LICENSE_KEY), while tampered/forged keys fail both', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const validKey = await resolveDemoLicenseKey({ page });
    const sigTampered = tamperLicenseSignature(validKey);
    const payloadTampered = tamperLicensePayload(validKey, (p) => ({
      ...p,
      seats: p.seats + 50,
    }));
    const forgedEd = (await forgedEd25519Key()).key;
    const badKeys = [sigTampered, payloadTampered, forgedEd] as const;

    // Reset Web storage cleanly
    await gotoRoute(page, '/redactrail/');
    await page.evaluate(() => window.localStorage.clear());
    await page.reload({ waitUntil: 'domcontentloaded' });

    // Web rejection parity for all 3 bad keys
    for (const badKey of badKeys) {
      const { feedbackText } = await activateLicenseKey(page, badKey);
      expect(feedbackText).toMatch(
        /invalid|signature|tamper|unknown|untrusted|reject|fail|error/i,
      );
      await closeLicenseModalIfVisible(page);

      await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
      await expect
        .poll(
          async () => {
            const out = await readFieldText(page.getByTestId(TEST_IDS.rtOutput));
            return (
              out.includes('APP_ENV=production') &&
              !out.includes(SYNTHETIC_SECRETS.awsAccessKeyId)
            );
          },
          { timeout: 10_000 },
        )
        .toBe(true);
      await assertProActionGated(page, page.getByTestId(TEST_IDS.rtExportSarifBtn));
      await closeLicenseModalIfVisible(page);
      if (await hasVisibleProLockAlert(page)) {
        await page.reload({ waitUntil: 'domcontentloaded' });
      }
    }

    // Web valid key activation parity (modal may auto-close immediately with empty feedbackText)
    const { feedbackText: validFeedback } = await activateLicenseKey(page, validKey);
    expect(validFeedback).toMatch(
      /^$|valid|active|activated|pro|team|unlocked|success|demo|licensed|accepted/i,
    );
    expect(validFeedback).not.toMatch(/invalid|reject|tamper|error|fail/i);
    await closeLicenseModalIfVisible(page);
    await expect
      .poll(
        async () =>
          /pro|team|demo|active|licensed|unlock/i.test(
            await readFieldText(page.getByTestId(TEST_IDS.licenseStatusBtn)),
          ),
        { timeout: 10_000 },
      )
      .toBe(true);
    const hasStoredValidKey = await page.evaluate(() => {
      for (let i = 0; i < window.localStorage.length; i += 1) {
        const k = window.localStorage.key(i);
        const v = k === null ? null : window.localStorage.getItem(k);
        if (v && /ZS1E?\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/.test(v)) return true;
      }
      return false;
    });
    expect(hasStoredValidKey).toBe(true);

    await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
    await expect
      .poll(
        async () => {
          const out = await readFieldText(page.getByTestId(TEST_IDS.rtOutput));
          return (
            out.includes('APP_ENV=production') &&
            !out.includes(SYNTHETIC_SECRETS.awsAccessKeyId)
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    const sarifDl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportSarifBtn).click(),
    );
    assertValidSarif(sarifDl.text, {
      expectedTool: 'redactrail',
      minResults: 3,
      forbiddenSecrets: [SYNTHETIC_SECRETS.awsAccessKeyId, SYNTHETIC_SECRETS.stripeLive],
    });

    // CLI valid (--license-key & ZEROEGRESS_LICENSE_KEY) and tampered/forged key parity
    await withTempDir(async (ws) => {
      const envPath = await ws.writeFile('prod.env', RT_MULTI_FORMAT.env);
      const policyPath = await ws.writeFile('policy.yml', RT_POLICIES.validYaml);
      const wfPath = await ws.writeFile('ci.yml', `${PG_GHA_VULNERABLE_RCE_COST}\n`);

      const rtOk = await runRedactrail([
        'scan',
        envPath,
        '--policy',
        policyPath,
        '--fail-on',
        'none',
        '--license-key',
        validKey,
      ]);
      expect(rtOk.timedOut).toBe(false);
      expect(rtOk.exitCode, `RT CLI valid key stderr: ${rtOk.stderr}`).toBe(0);

      const pgEnvOk = await runPipeguard(
        [
          'audit',
          wfPath,
          '--type',
          'github-actions',
          '--max-monthly-cost',
          '9999',
          '--fail-on',
          'none',
        ],
        { env: { ZEROEGRESS_LICENSE_KEY: validKey } },
      );
      expect(pgEnvOk.timedOut).toBe(false);
      expect(pgEnvOk.exitCode, `PG CLI env key stderr: ${pgEnvOk.stderr}`).toBe(0);

      for (const badKey of badKeys) {
        const rtBad = await runRedactrail([
          'scan',
          envPath,
          '--policy',
          policyPath,
          '--fail-on',
          'none',
          '--license-key',
          badKey,
        ]);
        expect(rtBad.timedOut).toBe(false);
        expect(rtBad.exitCode).toBe(2);
        expect(rtBad.stderr.trim().length).toBeGreaterThan(0);

        const pgBad = await runPipeguard([
          'audit',
          wfPath,
          '--max-monthly-cost',
          '500',
          '--fail-on',
          'none',
          '--license-key',
          badKey,
        ]);
        expect(pgBad.timedOut).toBe(false);
        expect(pgBad.exitCode).toBe(2);
        expect(pgBad.stderr.trim().length).toBeGreaterThan(0);
      }
    }, 't3-29-');

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T3-29');
  });

  test('[T3-30] PL-03 x PL-01: Dual-track /pricing/ ToS links and XSS-hardened B2B invoice generator enforce strict zero-egress CSP', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const deployMode = getDeployMode();
    const basePath = normalizeBasePath(process.env.E2E_BASE_PATH);

    await gotoRoute(page, '/pricing/');
    expect(normalizeTrailingSlash(new URL(page.url()).pathname)).toBe(
      normalizeTrailingSlash(resolveRoutePath('/pricing/', basePath)),
    );
    await assertCspMetaSelf(page, 'T3-30 /pricing/');

    // Trust modal proof
    await page.getByTestId(TEST_IDS.zeroEgressBadge).click();
    const trustModal = page.getByTestId(TEST_IDS.trustModal);
    await expect(trustModal).toBeVisible();
    expect(await readFieldText(trustModal)).toMatch(/connect-src|zero.?egress|offline|csp/i);
    await dismissTrustModal(page);

    const pricingGrid = page.getByTestId(TEST_IDS.pricingGrid);
    await expect(pricingGrid).toBeVisible();
    const gridText = await readFieldText(pricingGrid);
    expect(gridText).toMatch(/\bfree\b/i);
    expect(gridText).toMatch(/\bpro\b/i);
    expect(gridText).toMatch(/\bteam\b/i);

    const outerHtml = await page.evaluate(() => document.documentElement.outerHTML);
    expect(outerHtml).not.toMatch(/lemon\s*squeezy|lemonsqueezy/i);

    const allHrefs = await page.evaluate(() =>
      Array.from(document.querySelectorAll('a[href]'))
        .map((a) => a.getAttribute('href') ?? '')
        .filter((h) => h.length > 0),
    );
    const gridHrefs = await pricingGrid.evaluate((el) =>
      Array.from(el.querySelectorAll('a[href]'))
        .map((a) => a.getAttribute('href') ?? '')
        .filter((h) => h.length > 0),
    );

    if (deployMode === 'oss-demo') {
      expect(
        allHrefs.some((h) => h.includes('https://github.com/sponsors/nguyenthanhthe')),
      ).toBe(true);
      for (const href of allHrefs) {
        expect(href).not.toMatch(/polar\.sh|creem\.io|gumroad\.com|checkout\.stripe\.com/i);
      }
    } else {
      const hasCommercialOrFallback = allHrefs.some(
        (h) =>
          /^https:\/\/(?:[^/]+\.)?(?:polar\.sh|creem\.io|gumroad\.com)\//i.test(h) ||
          h.includes(
            'https://github.com/nguyenthanhthe/survival-venture-01/issues/new?template=pro-license-request.yml',
          ),
      );
      expect(hasCommercialOrFallback).toBe(true);
      for (const href of gridHrefs) {
        expect(href.toLowerCase().trim().startsWith('javascript:')).toBe(false);
      }
    }

    // XSS-hardened local B2B Invoice Generator
    await page
      .getByTestId(TEST_IDS.invoiceBuyerName)
      .fill(`Acme Corp ${XSS_PAYLOADS.scriptTag} ${XSS_PAYLOADS.imgOnerror}`);
    await page
      .getByTestId(TEST_IDS.invoiceBuyerEmail)
      .fill('billing+audit@acmecorp.invalid');
    await page.getByTestId(TEST_IDS.invoiceGenerateBtn).click();

    const invoicePreview = page.getByTestId(TEST_IDS.invoicePreview);
    await expect(invoicePreview).toBeVisible();
    await expect
      .poll(
        async () => {
          const snap = await inspectInvoicePreview(page);
          return (
            snap.text.includes('Acme Corp') &&
            snap.text.includes('billing+audit@acmecorp.invalid') &&
            /\$\s*\d+/.test(snap.text)
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    await waitForTwoAnimationFrames(page);
    const previewSnap = await inspectInvoicePreview(page);
    const xssFlag = await page.evaluate(
      () => (window as unknown as Record<string, unknown>).__xss,
    );
    expect(xssFlag).toBeUndefined();
    expect(previewSnap.iframeXssValue).toBeUndefined();
    expect(previewSnap.dangerousElementCount).toBe(0);
    expect(
      await invoicePreview.locator('script, img[onerror], svg[onload]').count(),
    ).toBe(0);
    expect(previewSnap.html).not.toMatch(RAW_XSS_SCRIPT_TAG_REGEX);
    expect(previewSnap.html).not.toMatch(RAW_XSS_IMG_ONERROR_REGEX);
    expect(previewSnap.html).not.toMatch(RAW_XSS_SVG_ONLOAD_REGEX);
    expect(page.url()).not.toContain('Acme');
    expect(page.url()).not.toContain('billing+audit@acmecorp.invalid');

    // Unicode buyer name regeneration
    await page
      .getByTestId(TEST_IDS.invoiceBuyerName)
      .fill('München Security GmbH 株式会社');
    await page.getByTestId(TEST_IDS.invoiceGenerateBtn).click();
    await expect
      .poll(
        async () => {
          const snap = await inspectInvoicePreview(page);
          return (
            snap.text.includes('München Security GmbH 株式会社') &&
            !snap.text.includes('Acme Corp')
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);
    await waitForTwoAnimationFrames(page);
    const regenSnap = await inspectInvoicePreview(page);
    expect(regenSnap.dangerousElementCount).toBe(0);
    expect(regenSnap.iframeXssValue).toBeUndefined();
    expect(
      await page.evaluate(() => (window as unknown as Record<string, unknown>).__xss),
    ).toBeUndefined();

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T3-30');
  });

  test('[T3-31] PL-04 x RT-09/PG-09: All 6 pre-rendered tool SEO subroutes return HTTP 200 with unique titles under active E2E_BASE_PATH and execute live scans', async ({
    page,
    request,
    pageErrors,
    consoleErrors,
    zeroEgress,
  }) => {
    const basePath = normalizeBasePath(process.env.E2E_BASE_PATH);
    const seoSubroutes = [
      '/redactrail/har-sanitizer/',
      '/redactrail/ai-prompt-redactor/',
      '/redactrail/log-env-scrubber/',
      '/pipeguard/github-actions-audit/',
      '/pipeguard/dockerfile-linter/',
      '/pipeguard/k8s-hardening/',
    ] as const;

    const failedAssetResponses: string[] = [];
    page.on('response', (res) => {
      if (res.status() >= 400) {
        failedAssetResponses.push(`${res.status()} ${res.url()}`);
      }
    });

    const titles = new Set<string>();

    for (const route of seoSubroutes) {
      const resolvedPath = resolveRoutePath(route, basePath);

      // 1. Direct static prerender HTTP check (no JS)
      const rawRes = await request.get(resolvedPath);
      expect(rawRes.status(), `Static GET ${resolvedPath}`).toBe(200);
      const html = await rawRes.text();
      expect(html).toMatch(/<title>[^<]+<\/title>/i);
      expect(
        /<meta[^>]+name=["']description["'][^>]+content=(?:"[^"]+"|'[^']+')/i.test(html) ||
          /<meta[^>]+content=(?:"[^"]+"|'[^']+')[^>]+name=["']description["']/i.test(html),
        `Static HTML ${route}: missing <meta name="description">`,
      ).toBe(true);
      expect(
        /<link[^>]+rel=["']canonical["'][^>]+href=(?:"[^"]+"|'[^']+')/i.test(html) ||
          /<link[^>]+href=(?:"[^"]+"|'[^']+')[^>]+rel=["']canonical["']/i.test(html),
        `Static HTML ${route}: missing <link rel="canonical">`,
      ).toBe(true);
      const cspMatch =
        /<meta[^>]+http-equiv=["']Content-Security-Policy["'][^>]+content=(?:"([^"]+)"|'([^']+)')/i.exec(
          html,
        ) ??
        /<meta[^>]+content=(?:"([^"]+)"|'([^']+)')[^>]+http-equiv=["']Content-Security-Policy["']/i.exec(
          html,
        );
      assertCspStringSelfOnly(cspMatch?.[1] ?? cspMatch?.[2] ?? '', `Static HTML ${route}`);

      // 2. Cold-load interactive browser check
      await gotoRoute(page, route, { expectStatus: 200 });
      expect(normalizeTrailingSlash(new URL(page.url()).pathname)).toBe(
        normalizeTrailingSlash(resolvedPath),
      );
      const title = (await page.title()).trim();
      expect(title.length).toBeGreaterThan(0);
      titles.add(title);

      // 3. Route-specific live workbench scan verification
      if (route === '/redactrail/har-sanitizer/') {
        await page.getByTestId(TEST_IDS.rtSampleHar).click();
        await expect
          .poll(
            async () => {
              const tableText = await readFieldText(page.getByTestId(TEST_IDS.rtHarTable));
              const out = await readFieldText(page.getByTestId(TEST_IDS.rtOutput));
              if (
                !/\b(?:GET|POST|PUT|PATCH|DELETE)\b/.test(tableText) ||
                !/\b[1-5]\d{2}\b/.test(tableText)
              ) {
                return false;
              }
              try {
                const parsed = JSON.parse(out) as { log?: { version?: string } };
                return parsed.log?.version === '1.2';
              } catch {
                return false;
              }
            },
            { timeout: 15_000 },
          )
          .toBe(true);
      } else if (route === '/redactrail/ai-prompt-redactor/') {
        await page.getByTestId(TEST_IDS.rtSampleAi).click();
        await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('tokenize');
        let firstToken = '';
        await expect
          .poll(
            async () => {
              const out = await readFieldText(page.getByTestId(TEST_IDS.rtOutput));
              const m = TOKEN_PATTERN.exec(out);
              firstToken = m?.[0] ?? '';
              return firstToken.length > 0;
            },
            { timeout: 15_000 },
          )
          .toBe(true);

        await page
          .getByTestId(TEST_IDS.rtRehydrateInput)
          .fill(`Restored value: ${firstToken}`);
        await page.getByTestId(TEST_IDS.rtRehydrateBtn).click();
        await expect
          .poll(
            async () => {
              const restored = await readFieldText(page.getByTestId(TEST_IDS.rtRehydrateOutput));
              return restored.includes('Restored value:') && !restored.includes(firstToken);
            },
            { timeout: 10_000 },
          )
          .toBe(true);
      } else if (route === '/redactrail/log-env-scrubber/') {
        await page.getByTestId(TEST_IDS.rtSampleEnv).click();
        await expect
          .poll(
            async () => {
              const inp = await readFieldText(page.getByTestId(TEST_IDS.rtInput));
              const out = await readFieldText(page.getByTestId(TEST_IDS.rtOutput));
              return inp.length > 0 && out.length > 0 && out !== inp;
            },
            { timeout: 15_000 },
          )
          .toBe(true);
        await expectZeroResidualBadge(page);
      } else if (route === '/pipeguard/github-actions-audit/') {
        await page.getByTestId(TEST_IDS.pgSampleGha).click();
        await expect
          .poll(
            async () => {
              const listText = await readFieldText(page.getByTestId(TEST_IDS.pgFindingsList));
              let cost = 0;
              try {
                cost = parseUsd(await readFieldText(page.getByTestId(TEST_IDS.pgMonthlyCost)));
              } catch {
                cost = 0;
              }
              return listText.trim().length > 20 && cost > 0;
            },
            { timeout: 15_000 },
          )
          .toBe(true);
      } else if (route === '/pipeguard/dockerfile-linter/') {
        await page.getByTestId(TEST_IDS.pgSampleDockerfile).click();
        await expect
          .poll(
            async () => {
              const inp = await readFieldText(page.getByTestId(TEST_IDS.pgInput));
              const listText = await readFieldText(page.getByTestId(TEST_IDS.pgFindingsList));
              try {
                const score = parseScore(
                  await readFieldText(page.getByTestId(TEST_IDS.pgPostureScore)),
                );
                return inp.includes('FROM') && listText.trim().length > 20 && score >= 0 && score <= 100;
              } catch {
                return false;
              }
            },
            { timeout: 15_000 },
          )
          .toBe(true);
      } else {
        await page.getByTestId(TEST_IDS.pgSampleK8s).click();
        await expect
          .poll(
            async () => {
              const inp = await readFieldText(page.getByTestId(TEST_IDS.pgInput));
              const listText = await readFieldText(page.getByTestId(TEST_IDS.pgFindingsList));
              try {
                const score = parseScore(
                  await readFieldText(page.getByTestId(TEST_IDS.pgPostureScore)),
                );
                return inp.includes('---') && listText.trim().length > 20 && score >= 0 && score <= 100;
              } catch {
                return false;
              }
            },
            { timeout: 15_000 },
          )
          .toBe(true);
      }
    }

    expect(titles.size).toBe(6);
    expect(failedAssetResponses).toEqual([]);
    expect(pageErrors).toHaveLength(0);
    expect(consoleErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T3-31');
  });

  test('[T3-32] RT-04 x PG-02/04/06: RedacTrail scrubs leaked keys from vulnerable GHA, Dockerfile, and Compose configs while preserving valid syntax for PipeGuard re-audit', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const awsKey = SYNTHETIC_SECRETS.awsAccessKeyId;
    const stripeKey = SYNTHETIC_SECRETS.stripeLive;
    const npmToken = SYNTHETIC_SECRETS.npmToken;
    const awsSecretKey = SYNTHETIC_SECRETS.awsSecretKey;
    const dbPassword = ENTROPY_FIXTURES.highEntropySecrets.dbPassword;

    await withTempDir(async (ws) => {
      const ciPath = await ws.writeFile('ci.yml', LEAKED_GHA_WORKFLOW);
      const dockerfilePath = await ws.writeFile('Dockerfile', `${PG_DOCKERFILE_VULNERABLE}\n`);
      const cleanDockerfilePath = ws.resolve('Dockerfile.clean');
      const composePath = await ws.writeFile('docker-compose.yml', `${PG_COMPOSE_VULNERABLE}\n`);
      const cleanComposePath = ws.resolve('clean-compose.yml');

      // 1. PipeGuard pre-sanitization audit on leaked GHA
      const preRes = await runPipeguard([
        'audit',
        ciPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(preRes.timedOut).toBe(false);
      expect(preRes.exitCode, `Pre-audit stderr: ${preRes.stderr}`).toBe(0);
      expect(preRes.stdout).not.toContain(awsKey);
      expect(preRes.stdout).not.toContain(stripeKey);
      const preFindings = parseCliFindingsJson(preRes.stdout);
      expect(preFindings.length).toBeGreaterThanOrEqual(4);
      expect(
        preFindings.some((f) => f.severity === 'critical' || f.severity === 'high'),
      ).toBe(true);

      // 2. RedacTrail Web sanitization of GHA workflow
      await gotoRoute(page, '/redactrail/');
      await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('mask');
      await page.getByTestId(TEST_IDS.rtInput).fill(LEAKED_GHA_WORKFLOW);

      let sanitizedGha = '';
      await expect
        .poll(
          async () => {
            sanitizedGha = await readFieldText(page.getByTestId(TEST_IDS.rtOutput));
            return (
              !sanitizedGha.includes(awsKey) &&
              !sanitizedGha.includes(stripeKey) &&
              sanitizedGha.includes('pull_request_target') &&
              sanitizedGha.includes('permissions: write-all') &&
              sanitizedGha.includes('actions/checkout@v4')
            );
          },
          { timeout: 15_000 },
        )
        .toBe(true);
      await expectZeroResidualBadge(page);

      // RedacTrail CLI sanitization of Dockerfile (PG-04)
      const rtDockerRes = await runRedactrail([
        'scan',
        dockerfilePath,
        '--mode',
        'mask',
        '--out',
        cleanDockerfilePath,
        '--fail-on',
        'none',
      ]);
      expect(rtDockerRes.timedOut).toBe(false);
      expect(rtDockerRes.exitCode, `RT dockerfile stderr: ${rtDockerRes.stderr}`).toBe(0);
      const cleanDockerfile = await ws.readFile('Dockerfile.clean');
      expect(cleanDockerfile).not.toContain(npmToken);
      expect(cleanDockerfile).not.toContain(awsSecretKey);
      expect(cleanDockerfile).toContain('FROM');
      expect(cleanDockerfile).toContain('AS builder');
      expect(cleanDockerfile).toContain('AS runtime');
      expect(cleanDockerfile).toContain('chmod 777');

      // RedacTrail CLI sanitization of Docker Compose (PG-06)
      const rtComposeRes = await runRedactrail([
        'scan',
        composePath,
        '--mode',
        'mask',
        '--out',
        cleanComposePath,
        '--fail-on',
        'none',
      ]);
      expect(rtComposeRes.timedOut).toBe(false);
      expect(rtComposeRes.exitCode, `RT compose stderr: ${rtComposeRes.stderr}`).toBe(0);
      const cleanCompose = await ws.readFile('clean-compose.yml');
      expect(cleanCompose).not.toContain(stripeKey);
      expect(cleanCompose).not.toContain(dbPassword);
      expect(cleanCompose).toContain('services:');
      expect(cleanCompose).toContain('privileged: true');
      expect(cleanCompose).toContain('network_mode: host');
      expect(cleanCompose).toContain(':5432:5432');
      expect(cleanCompose).toContain('docker.sock');

      // 3. PipeGuard post-sanitization CLI & Web re-audit
      const cleanCiPath = await ws.writeFile('clean-ci.yml', `${sanitizedGha.trimEnd()}\n`);

      const postGhaRes = await runPipeguard([
        'audit',
        cleanCiPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(postGhaRes.timedOut).toBe(false);
      expect(
        postGhaRes.exitCode,
        `Sanitized GHA must remain valid YAML; stderr: ${postGhaRes.stderr}`,
      ).toBe(0);
      expect(postGhaRes.stdout).not.toContain(awsKey);
      expect(postGhaRes.stdout).not.toContain(stripeKey);
      const postGhaFindings = parseCliFindingsJson(postGhaRes.stdout);
      expect(postGhaFindings.length).toBeGreaterThanOrEqual(3);
      expect(
        postGhaFindings.some((f) =>
          /pull_request_target|write-all|permissions|pin|sha/i.test(`${f.id} ${f.title} ${f.message}`),
        ),
      ).toBe(true);

      await gotoRoute(page, '/pipeguard/');
      await page.getByTestId(TEST_IDS.pgInput).fill(`${sanitizedGha.trimEnd()}\n`);
      await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(
        /permissions|pull_request_target|write-all/i,
      );
      const webScore = parseScore(await readFieldText(page.getByTestId(TEST_IDS.pgPostureScore)));
      expect(webScore).toBeGreaterThanOrEqual(0);
      expect(webScore).toBeLessThanOrEqual(100);

      const postDockerRes = await runPipeguard([
        'audit',
        cleanDockerfilePath,
        '--type',
        'dockerfile',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(postDockerRes.timedOut).toBe(false);
      expect(
        postDockerRes.exitCode,
        `Sanitized Dockerfile must remain valid for PipeGuard; stderr: ${postDockerRes.stderr}`,
      ).toBe(0);
      expect(postDockerRes.stdout).not.toContain(npmToken);
      expect(postDockerRes.stdout).not.toContain(awsSecretKey);
      const postDockerFindings = parseCliFindingsJson(postDockerRes.stdout);
      expect(postDockerFindings.length).toBeGreaterThanOrEqual(3);
      for (const f of postDockerFindings) {
        expect(f.tool).toBe('pipeguard');
        expect(f.id.trim().length).toBeGreaterThan(0);
        expect(f.line).toBeGreaterThanOrEqual(1);
        expect(f.column).toBeGreaterThanOrEqual(1);
        expect(Array.isArray(f.standards)).toBe(true);
        expect(typeof f.remediation).toBe('string');
        for (const surface of [f.maskedExcerpt ?? '', f.title, f.message, f.remediation]) {
          expect(surface).not.toContain(npmToken);
          expect(surface).not.toContain(awsSecretKey);
        }
      }
      expect(
        postDockerFindings.some((f) =>
          /latest|root|user|healthcheck|chmod|sudo|add/i.test(`${f.id} ${f.title} ${f.message}`),
        ),
      ).toBe(true);
      expect(
        postDockerFindings.some((f) => f.standards.some((std) => /cis/i.test(std))),
      ).toBe(true);

      const postComposeRes = await runPipeguard([
        'audit',
        cleanComposePath,
        '--type',
        'compose',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(postComposeRes.timedOut).toBe(false);
      expect(
        postComposeRes.exitCode,
        `Sanitized Compose must remain valid YAML; stderr: ${postComposeRes.stderr}`,
      ).toBe(0);
      expect(postComposeRes.stdout).not.toContain(stripeKey);
      expect(postComposeRes.stdout).not.toContain(dbPassword);
      const postComposeFindings = parseCliFindingsJson(postComposeRes.stdout);
      expect(postComposeFindings.length).toBeGreaterThanOrEqual(3);
      expect(
        postComposeFindings.some((f) =>
          /privileged|docker\.sock|network_mode|host|5432/i.test(`${f.id} ${f.title} ${f.message}`),
        ),
      ).toBe(true);
    }, 't3-32-');

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T3-32');
  });

  test('[T3-33] RT-13 x PG-13: RedacTrail and PipeGuard SARIF 2.1.0 and JUnit XML reports satisfy identical @suite/reporters schema invariants with zero raw secret leakage', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const rtSecrets = [
      SYNTHETIC_SECRETS.awsAccessKeyId,
      SYNTHETIC_SECRETS.awsSecretKey,
      SYNTHETIC_SECRETS.stripeLive,
      SYNTHETIC_SECRETS.postgresUri,
    ] as const;
    const pgSecrets = [SYNTHETIC_SECRETS.githubPat, SYNTHETIC_SECRETS.stripeLive] as const;

    const demoKey = await resolveDemoLicenseKey({ page });

    const assertSarifInvariants = (
      rawJson: string,
      expectedTool: 'redactrail' | 'pipeguard',
      minResults: number,
      forbiddenSecrets: readonly string[],
    ): void => {
      const sarif = assertValidSarif(rawJson, {
        expectedTool,
        minResults,
        forbiddenSecrets,
      });
      expect(sarif.version).toBe('2.1.0');
      expect(sarif.runs.length).toBeGreaterThanOrEqual(1);
      const run0 = sarif.runs[0];
      expect(run0).toBeDefined();
      expect(run0?.tool.driver.name.toLowerCase()).toContain(expectedTool);
      for (const r of run0?.results ?? []) {
        expect(r.ruleId.trim().length).toBeGreaterThan(0);
        expect(r.message.text.trim().length).toBeGreaterThan(0);
        const loc = r.locations?.[0]?.physicalLocation;
        expect(loc?.artifactLocation?.uri?.trim().length ?? 0).toBeGreaterThan(0);
        expect(loc?.region?.startLine).toBeGreaterThanOrEqual(1);
        expect(
          loc?.region?.startColumn === undefined || loc.region.startColumn >= 1,
        ).toBe(true);
      }
    };

    // 1. CLI cross-product reports (4 artifacts)
    await withTempDir(async (ws) => {
      const envPath = await ws.writeFile('prod.env', RT_MULTI_FORMAT.env);
      const wfPath = await ws.writeFile('ci.yml', `${PG_GHA_VULNERABLE_RCE_COST}\n`);
      const rtSarifPath = ws.resolve('rt.sarif');
      const rtJunitPath = ws.resolve('rt.xml');

      const rtSarifRes = await runRedactrail([
        'scan',
        envPath,
        '--format',
        'sarif',
        '--report-out',
        rtSarifPath,
        '--fail-on',
        'none',
        '--license-key',
        demoKey,
      ]);
      expect(rtSarifRes.exitCode, `RT SARIF stderr: ${rtSarifRes.stderr}`).toBe(0);
      assertSarifInvariants(await ws.readFile('rt.sarif'), 'redactrail', 3, rtSecrets);

      const rtJunitRes = await runRedactrail([
        'scan',
        envPath,
        '--format',
        'junit',
        '--report-out',
        rtJunitPath,
        '--fail-on',
        'none',
        '--license-key',
        demoKey,
      ]);
      expect(rtJunitRes.exitCode, `RT JUnit stderr: ${rtJunitRes.stderr}`).toBe(0);
      const rtJunit = assertValidJunitXml(await ws.readFile('rt.xml'), {
        expectedTool: 'redactrail',
        minFailures: 3,
        forbiddenSecrets: rtSecrets,
      });
      expect(rtJunit.testsuiteCount).toBeGreaterThanOrEqual(1);
      expect(rtJunit.testcaseCount).toBeGreaterThanOrEqual(rtJunit.failureCount);

      const pgSarifRes = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'sarif',
        '--fail-on',
        'none',
        '--license-key',
        demoKey,
      ]);
      expect(pgSarifRes.exitCode, `PG SARIF stderr: ${pgSarifRes.stderr}`).toBe(0);
      assertSarifInvariants(pgSarifRes.stdout, 'pipeguard', 5, pgSecrets);

      const pgJunitRes = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'junit',
        '--fail-on',
        'none',
        '--license-key',
        demoKey,
      ]);
      expect(pgJunitRes.exitCode, `PG JUnit stderr: ${pgJunitRes.stderr}`).toBe(0);
      const pgJunit = assertValidJunitXml(pgJunitRes.stdout, {
        expectedTool: 'pipeguard',
        minFailures: 5,
        forbiddenSecrets: pgSecrets,
      });
      expect(pgJunit.testsuiteCount).toBeGreaterThanOrEqual(1);
      expect(pgJunit.testcaseCount).toBeGreaterThanOrEqual(pgJunit.failureCount);
    }, 't3-33-');

    // 2. Web Studio cross-product reports (4 artifacts, Pro persists across nav)
    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);
    await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
    await expect
      .poll(
        async () => {
          const out = await readFieldText(page.getByTestId(TEST_IDS.rtOutput));
          return (
            out.includes('APP_ENV=production') &&
            !out.includes(SYNTHETIC_SECRETS.awsAccessKeyId)
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const webRtSarif = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportSarifBtn).click(),
    );
    assertSarifInvariants(webRtSarif.text, 'redactrail', 3, rtSecrets);

    const webRtJunit = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportJunitBtn).click(),
    );
    const webRtJunitSummary = assertValidJunitXml(webRtJunit.text, {
      expectedTool: 'redactrail',
      minFailures: 3,
      forbiddenSecrets: rtSecrets,
    });
    expect(webRtJunitSummary.testcaseCount).toBeGreaterThanOrEqual(
      webRtJunitSummary.failureCount,
    );

    await page.getByTestId(TEST_IDS.navPipeguard).click();
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    await page.getByTestId(TEST_IDS.pgInput).fill(`${PG_GHA_VULNERABLE_RCE_COST}\n`);
    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(
      /permissions|write-all/i,
    );

    const webPgSarif = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportSarifBtn).click(),
    );
    assertSarifInvariants(webPgSarif.text, 'pipeguard', 5, pgSecrets);

    const webPgJunit = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportJunitBtn).click(),
    );
    const webPgJunitSummary = assertValidJunitXml(webPgJunit.text, {
      expectedTool: 'pipeguard',
      minFailures: 5,
      forbiddenSecrets: pgSecrets,
    });
    expect(webPgJunitSummary.testcaseCount).toBeGreaterThanOrEqual(
      webPgJunitSummary.failureCount,
    );

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T3-33');
  });

  test('[T3-34] PL-05 x RT-13/PG-13: Unified cli.mjs matches standalone redactrail.mjs and pipeguard.mjs wrappers in exit codes, JSON findings, and SARIF output', async ({
    page,
    zeroEgress,
  }) => {
    const demoKey = await resolveDemoLicenseKey({ page });

    await withTempDir(async (ws) => {
      const envPath = await ws.writeFile('prod.env', RT_MULTI_FORMAT.env);
      const wfPath = await ws.writeFile('ci.yml', `${PG_GHA_VULNERABLE_RCE_COST}\n`);
      const rtSarifA = ws.resolve('rt-a.sarif');
      const rtSarifB = ws.resolve('rt-b.sarif');

      const normalizeKeys = (stdout: string): string[] =>
        parseCliFindingsJson(stdout)
          .map((f) => `${f.id}|${f.severity}|${f.line}|${f.column}`)
          .sort();

      // RedacTrail JSON + Exit 1 parity
      const rtJsonA = await runCli([
        'redactrail',
        'scan',
        envPath,
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);
      const rtJsonB = await runRedactrail([
        'scan',
        envPath,
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);
      expect(rtJsonA.exitCode).toBe(1);
      expect(rtJsonB.exitCode).toBe(1);
      expect(normalizeKeys(rtJsonA.stdout)).toEqual(normalizeKeys(rtJsonB.stdout));

      // RedacTrail SARIF parity
      const rtSarifResA = await runCli([
        'redactrail',
        'scan',
        envPath,
        '--format',
        'sarif',
        '--report-out',
        rtSarifA,
        '--fail-on',
        'none',
        '--license-key',
        demoKey,
      ]);
      const rtSarifResB = await runRedactrail([
        'scan',
        envPath,
        '--format',
        'sarif',
        '--report-out',
        rtSarifB,
        '--fail-on',
        'none',
        '--license-key',
        demoKey,
      ]);
      expect(rtSarifResA.exitCode).toBe(0);
      expect(rtSarifResB.exitCode).toBe(0);
      const parsedRtSarifA = assertValidSarif(await ws.readFile('rt-a.sarif'), {
        expectedTool: 'redactrail',
        minResults: 3,
      });
      const parsedRtSarifB = assertValidSarif(await ws.readFile('rt-b.sarif'), {
        expectedTool: 'redactrail',
        minResults: 3,
      });
      expect((parsedRtSarifA.runs[0]?.results ?? []).map((r) => r.ruleId).sort()).toEqual(
        (parsedRtSarifB.runs[0]?.results ?? []).map((r) => r.ruleId).sort(),
      );

      // PipeGuard JSON + Exit 1 parity
      const pgJsonA = await runCli([
        'pipeguard',
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);
      const pgJsonB = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);
      expect(pgJsonA.exitCode).toBe(1);
      expect(pgJsonB.exitCode).toBe(1);
      expect(normalizeKeys(pgJsonA.stdout)).toEqual(normalizeKeys(pgJsonB.stdout));

      // PipeGuard SARIF parity
      const pgSarifResA = await runCli([
        'pipeguard',
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'sarif',
        '--fail-on',
        'none',
        '--license-key',
        demoKey,
      ]);
      const pgSarifResB = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'sarif',
        '--fail-on',
        'none',
        '--license-key',
        demoKey,
      ]);
      expect(pgSarifResA.exitCode).toBe(0);
      expect(pgSarifResB.exitCode).toBe(0);
      const parsedPgSarifA = assertValidSarif(pgSarifResA.stdout, {
        expectedTool: 'pipeguard',
        minResults: 5,
      });
      const parsedPgSarifB = assertValidSarif(pgSarifResB.stdout, {
        expectedTool: 'pipeguard',
        minResults: 5,
      });
      expect((parsedPgSarifA.runs[0]?.results ?? []).map((r) => r.ruleId).sort()).toEqual(
        (parsedPgSarifB.runs[0]?.results ?? []).map((r) => r.ruleId).sort(),
      );

      // Missing-file exit-2 parity
      const missingPath = ws.resolve('does-not-exist-t334.txt');
      expect((await runCli(['redactrail', 'scan', missingPath])).exitCode).toBe(2);
      expect((await runRedactrail(['scan', missingPath])).exitCode).toBe(2);
      expect((await runCli(['pipeguard', 'audit', missingPath])).exitCode).toBe(2);
      expect((await runPipeguard(['audit', missingPath])).exitCode).toBe(2);
    }, 't3-34-');

    zeroEgress.assertNoViolations('T3-34');
  });

  test('[T3-35] PL-05 x PL-06: Unified repo self-dogfooding gate passes PipeGuard workflow audit (0 critical RCE) and RedacTrail venture state/docs scan (0 leaked secrets)', async ({
    zeroEgress,
  }) => {
    // Part A: PipeGuard dogfooding on .github/workflows/*.yml
    const workflowsDir = path.join(REPO_ROOT, '.github', 'workflows');
    expect(existsSync(workflowsDir)).toBe(true);
    const workflowFiles = readdirSync(workflowsDir).filter((f) => /\.(?:yml|yaml)$/i.test(f));
    const requiredWorkflows = [
      'ci.yml',
      'deploy-pages.yml',
      'deploy-cloudflare.yml',
      'release.yml',
      'venture-pulse.yml',
    ] as const;
    for (const reqWf of requiredWorkflows) {
      expect(workflowFiles, `Missing workflow ${reqWf}`).toContain(reqWf);
    }

    for (const wf of workflowFiles) {
      const fullPath = path.join(workflowsDir, wf);
      const res = await runPipeguard([
        'audit',
        fullPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'critical',
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode, `Workflow ${wf} failed critical gate: ${res.stderr}`).toBe(0);
      const findings = parseCliFindingsJson(res.stdout);
      expect(findings.filter((f) => f.severity === 'critical')).toHaveLength(0);
    }

    // Part B: RedacTrail secret hygiene self-scan on venture & legal docs
    const targetDocs = [
      'STATE.json',
      'LEDGER.md',
      'HUMAN_CHECKPOINTS.md',
      'PRIVACY.md',
      'SECURITY.md',
    ] as const;
    for (const doc of targetDocs) {
      const fullPath = path.join(REPO_ROOT, doc);
      expect(existsSync(fullPath), `Missing repo file ${doc}`).toBe(true);
      expect(readFileSync(fullPath, 'utf8').trim().length).toBeGreaterThan(0);

      const res = await runRedactrail(['scan', fullPath, '--format', 'json', '--fail-on', 'high']);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode, `Doc ${doc} leaked secret: ${res.stderr}`).toBe(0);
      const findings = parseCliFindingsJson(res.stdout);
      expect(
        findings.filter((f) => f.severity === 'critical' || f.severity === 'high'),
      ).toHaveLength(0);
    }

    // Part C: Durability & git hygiene invariants
    const parsedState: unknown = JSON.parse(
      readFileSync(path.join(REPO_ROOT, 'STATE.json'), 'utf8'),
    );
    expect(parsedState).not.toBeNull();
    expect(typeof parsedState).toBe('object');
    expect(existsSync(path.join(REPO_ROOT, 'action.yml'))).toBe(true);
    expect(existsSync(path.join(REPO_ROOT, '.agents', 'environment.json'))).toBe(true);

    const gitLs = spawnSync('git', ['ls-files', '.agents/teamwork'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    });
    expect(gitLs.status).toBe(0);
    expect((gitLs.stdout ?? '').trim()).toBe('');

    zeroEgress.assertNoViolations('T3-35');
  });

  test('[T3-36] PL-02 x PL-03: End-to-end journey from Home -> /pricing/ invoice -> offline demo Pro activation -> unlocked RedacTrail & PipeGuard studios', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const deployMode = getDeployMode();
    const basePath = normalizeBasePath(process.env.E2E_BASE_PATH);

    await gotoRoute(page, '/');
    await expect(page.getByTestId(TEST_IDS.navPricing)).toBeVisible();
    await expect(page.getByTestId(TEST_IDS.navRedactrail)).toBeVisible();
    await expect(page.getByTestId(TEST_IDS.navPipeguard)).toBeVisible();
    await expect(page.getByTestId(TEST_IDS.zeroEgressBadge)).toBeVisible();

    // Navigate to /pricing/
    await page.getByTestId(TEST_IDS.navPricing).click();
    await expect
      .poll(
        () => {
          try {
            return normalizeTrailingSlash(new URL(page.url()).pathname);
          } catch {
            return '';
          }
        },
        { timeout: 10_000 },
      )
      .toBe(normalizeTrailingSlash(resolveRoutePath('/pricing/', basePath)));

    await expect(page.getByTestId(TEST_IDS.pricingGrid)).toBeVisible();
    const outerHtml = await page.evaluate(() => document.documentElement.outerHTML);
    expect(outerHtml).not.toMatch(/lemon\s*squeezy|lemonsqueezy/i);

    const allHrefs = await page.evaluate(() =>
      Array.from(document.querySelectorAll('a[href]'))
        .map((a) => a.getAttribute('href') ?? '')
        .filter((h) => h.length > 0),
    );
    if (deployMode === 'oss-demo') {
      expect(
        allHrefs.some((h) => h.includes('https://github.com/sponsors/nguyenthanhthe')),
      ).toBe(true);
      for (const href of allHrefs) {
        expect(href).not.toMatch(/polar\.sh|creem\.io|gumroad\.com|checkout\.stripe\.com/i);
      }
    } else {
      expect(
        allHrefs.some(
          (h) =>
            /^https:\/\/(?:[^/]+\.)?(?:polar\.sh|creem\.io|gumroad\.com)\//i.test(h) ||
            h.includes(
              'https://github.com/nguyenthanhthe/survival-venture-01/issues/new?template=pro-license-request.yml',
            ),
        ),
      ).toBe(true);
    }

    // Generate B2B invoice locally
    await page.getByTestId(TEST_IDS.invoiceBuyerName).fill('Northstar Security Labs');
    await page.getByTestId(TEST_IDS.invoiceBuyerEmail).fill('procurement@northstar.invalid');
    await page.getByTestId(TEST_IDS.invoiceGenerateBtn).click();
    const invoicePreview = page.getByTestId(TEST_IDS.invoicePreview);
    await expect(invoicePreview).toBeVisible();
    await expect
      .poll(
        async () => {
          const snap = await inspectInvoicePreview(page);
          return (
            snap.text.includes('Northstar Security Labs') &&
            snap.text.includes('procurement@northstar.invalid') &&
            /\$\s*\d+/.test(snap.text)
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);
    await waitForTwoAnimationFrames(page);
    const invoiceSnap = await inspectInvoicePreview(page);
    expect(invoiceSnap.dangerousElementCount).toBe(0);
    expect(invoiceSnap.iframeXssValue).toBeUndefined();
    expect(
      await page.evaluate(() => (window as unknown as Record<string, unknown>).__xss),
    ).toBeUndefined();

    // Activate offline demo Pro
    await activateDemoLicense(page);

    // Traverse to RedacTrail Studio -> download Compliance Receipt
    await page.getByTestId(TEST_IDS.navRedactrail).click();
    await expect
      .poll(
        () => {
          try {
            return normalizeTrailingSlash(new URL(page.url()).pathname);
          } catch {
            return '';
          }
        },
        { timeout: 10_000 },
      )
      .toBe(normalizeTrailingSlash(resolveRoutePath('/redactrail/', basePath)));
    await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
    await expect
      .poll(
        async () => {
          const out = await readFieldText(page.getByTestId(TEST_IDS.rtOutput));
          return (
            out.includes('APP_ENV=production') &&
            !out.includes(SYNTHETIC_SECRETS.awsAccessKeyId)
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const rtReceipt = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportReceiptBtn).click(),
    );
    expect(rtReceipt.text).toMatch(/<html/i);
    expect((rtReceipt.text.match(/[0-9a-fA-F]{64}/g) ?? []).length).toBeGreaterThanOrEqual(2);
    expect(rtReceipt.text).not.toContain(SYNTHETIC_SECRETS.awsAccessKeyId);
    expect(rtReceipt.text).not.toContain(SYNTHETIC_SECRETS.stripeLive);

    // Traverse to PipeGuard Studio -> download Executive Report
    await page.getByTestId(TEST_IDS.navPipeguard).click();
    await expect
      .poll(
        () => {
          try {
            return normalizeTrailingSlash(new URL(page.url()).pathname);
          } catch {
            return '';
          }
        },
        { timeout: 10_000 },
      )
      .toBe(normalizeTrailingSlash(resolveRoutePath('/pipeguard/', basePath)));
    await page.getByTestId(TEST_IDS.pgInput).fill(`${PG_GHA_VULNERABLE_RCE_COST}\n`);
    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(
      /permissions|write-all/i,
    );

    const pgReport = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportReportBtn).click(),
    );
    expect(pgReport.text).toMatch(/<html/i);
    const pgBody = extractVisibleHtmlBodyText(pgReport.text);
    expect(pgBody).toMatch(/OWASP/i);
    expect(pgBody).toMatch(/\$\s*\d+/);
    expect(pgReport.text).not.toContain(SYNTHETIC_SECRETS.githubPat);
    expect(pgReport.text).not.toContain(SYNTHETIC_SECRETS.stripeLive);

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T3-36');
  });
});

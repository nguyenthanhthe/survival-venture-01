import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import type { Locator, Page } from '@playwright/test';
import ts from 'typescript';
import {
  SUITE_ROUTES,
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
  CLI_BINS,
  REPO_ROOT,
  assertBinaryExists,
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
  forgedP256Key,
  tamperLicenseSignature,
} from '../../helpers/crypto-fixtures';
import {
  PG_GHA_HARDENED,
  PG_GHA_VULNERABLE_RCE_COST,
  RT_MULTI_FORMAT,
  SYNTHETIC_SECRETS,
  XSS_PAYLOADS,
} from '../../helpers/data-fixtures';

const BASE_PATH = normalizeBasePath(process.env.E2E_BASE_PATH);

const POSITIVE_RESIDUAL_REGEX =
  /(?:residual(?:\s+(?:risk|findings?|leaks?|count))?\s*[:=-]\s*[1-9]\d*|[1-9]\d*\s+(?:enabled\s+)?residual)/i;
const RAW_XSS_SCRIPT_TAG_REGEX = /<\s*script\b/i;
const RAW_XSS_IMG_ONERROR_REGEX = /<\s*img\b[^>]*\bonerror\s*=/i;
const RAW_XSS_SVG_ONLOAD_REGEX = /<\s*svg\b[^>]*\bonload\s*=/i;

interface ParsedPatchInfo {
  hasABPrefix: boolean;
  targetRelPath: string;
}

interface InvoicePreviewSnapshot {
  text: string;
  html: string;
  dangerousElementCount: number;
  iframeXssValue: unknown;
}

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

const GRADE_CONTEXT = '(?:[Gg][Rr][Aa][Dd][Ee]|[Pp][Oo][Ss][Tt][Uu][Rr][Ee]|[Ss][Cc][Oo][Rr][Ee])';
const FORBIDDEN_DIST_KEY_EXTS = new Set(['.pem', '.key', '.p12', '.pfx']);
const READABLE_DIST_EXTS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.html',
  '.css',
  '.json',
  '.map',
  '.txt',
  '.xml',
  '.svg',
]);

function buildBidirectionalGradeRegex(gradePattern: string): RegExp {
  return new RegExp(
    `${GRADE_CONTEXT}[\\s\\S]{0,60}\\b(?:${gradePattern})\\b|\\b(?:${gradePattern})\\b[\\s\\S]{0,60}${GRADE_CONTEXT}`,
  );
}

function normalizeSlash(p: string): string {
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
    throw new Error(`Unable to parse USD amount from "${rawText}"`);
  }
  const value = Number.parseFloat(numStr);
  if (!Number.isFinite(value)) {
    throw new Error(`Non-finite USD value: "${rawText}"`);
  }
  return value;
}

function parseScore(rawText: string): number {
  const match = rawText.trim().match(/-?\d+(?:\.\d+)?/);
  if (!match) {
    throw new Error(`Unable to parse posture score from "${rawText}"`);
  }
  const val = Number(match[0]);
  if (!Number.isFinite(val)) {
    throw new Error(`Non-finite posture score: "${rawText}"`);
  }
  return val;
}

async function getRenderedFindings(listLocator: Locator): Promise<string[]> {
  return listLocator.evaluate((root) => {
    const severityRx = /\b(critical|high|medium|low|info)\b/i;
    const emptyStateRx =
      /^\s*(no\s+(?:matching\s+)?(?:findings|issues|results|vulnerabilities)|0\s+findings|all\s+clear|clean\s+config)/i;
    const summaryOnlyRx =
      /^\s*(?:\d+\s+(?:critical|high|medium|low|info)\b[\s·,•|/;-]*)+$/i;

    const collect = (els: Element[]): string[] =>
      els
        .map((el) => (el.textContent ?? '').replace(/\s+/g, ' ').trim())
        .filter(
          (t) =>
            t.length > 0 &&
            severityRx.test(t) &&
            !emptyStateRx.test(t) &&
            !summaryOnlyRx.test(t),
        );

    const trs = Array.from(root.querySelectorAll('tbody tr'));
    if (trs.length > 0) return collect(trs);

    const roleItems = Array.from(root.querySelectorAll('[role="listitem"]'));
    if (roleItems.length > 0) return collect(roleItems);

    const articles = Array.from(root.querySelectorAll('article'));
    if (articles.length > 0) return collect(articles);

    const listItems = Array.from(
      root.querySelectorAll(':scope > li, :scope > ul > li, :scope > ol > li'),
    );
    if (listItems.length > 0) return collect(listItems);

    const direct = Array.from(root.children);
    const [onlyChild] = direct;
    if (direct.length === 1 && onlyChild && onlyChild.children.length > 1) {
      return collect(Array.from(onlyChild.children));
    }
    return collect(direct);
  });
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

function inspectUnifiedPatch(patchText: string): ParsedPatchInfo {
  const oldMatch = /^---\s+([^\t\r\n]+)/m.exec(patchText);
  const newMatch = /^\+\+\+\s+([^\t\r\n]+)/m.exec(patchText);
  const hunkMatch = /^@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@/m.exec(patchText);
  expect(oldMatch, 'Patch missing --- header').not.toBeNull();
  expect(newMatch, 'Patch missing +++ header').not.toBeNull();
  expect(hunkMatch, 'Patch missing @@ hunk header').not.toBeNull();

  const rawOld = (oldMatch?.[1] ?? '').trim();
  const rawNew = (newMatch?.[1] ?? '').trim();
  expect(rawOld).not.toBe('/dev/null');
  expect(rawNew).not.toBe('/dev/null');

  const hasABPrefix = rawOld.startsWith('a/') && rawNew.startsWith('b/');
  const targetRelPath = hasABPrefix ? rawOld.slice(2) : rawOld;

  expect(targetRelPath.length).toBeGreaterThan(0);
  expect(targetRelPath.startsWith('/')).toBe(false);
  expect(targetRelPath.includes('..')).toBe(false);
  expect(targetRelPath.includes('\\')).toBe(false);

  return { hasABPrefix, targetRelPath };
}

function runGit(
  args: readonly string[],
  cwd: string,
): { status: number | null; stdout: string; stderr: string } {
  const res = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
  });
  return { status: res.status, stdout: res.stdout ?? '', stderr: res.stderr ?? '' };
}

function applyPatchWithGit(
  cwd: string,
  patchFilename: string,
  hasABPrefix: boolean,
): void {
  const baseArgs = hasABPrefix ? ['apply'] : ['apply', '-p0'];
  const check = runGit([...baseArgs, '--check', patchFilename], cwd);
  expect(
    check.status,
    `git apply --check failed (status=${String(check.status)}): ${check.stderr}`,
  ).toBe(0);

  const apply = runGit([...baseArgs, patchFilename], cwd);
  expect(
    apply.status,
    `git apply failed (status=${String(apply.status)}): ${apply.stderr}`,
  ).toBe(0);
}

function collectJsonLdTypes(node: unknown, out: Set<string>): void {
  if (Array.isArray(node)) {
    for (const item of node) {
      collectJsonLdTypes(item, out);
    }
    return;
  }
  if (node !== null && typeof node === 'object') {
    const obj = node as Record<string, unknown>;
    const rawType = obj['@type'];
    if (typeof rawType === 'string' && rawType.trim().length > 0) {
      out.add(rawType.trim());
    } else if (Array.isArray(rawType)) {
      for (const entry of rawType) {
        if (typeof entry === 'string' && entry.trim().length > 0) {
          out.add(entry.trim());
        }
      }
    }
    if (obj['@graph'] !== undefined) {
      collectJsonLdTypes(obj['@graph'], out);
    }
    for (const value of Object.values(obj)) {
      if (value !== null && typeof value === 'object') {
        collectJsonLdTypes(value, out);
      }
    }
  }
}

function stripYamlComments(rawYaml: string): string {
  return rawYaml
    .split(/\r?\n/)
    .map((line) => {
      let inSingle = false;
      let inDouble = false;
      for (let i = 0; i < line.length; i += 1) {
        const ch = line[i]!;
        if (inDouble) {
          if (ch === '\\') {
            i += 1;
            continue;
          }
          if (ch === '"') inDouble = false;
          continue;
        }
        if (inSingle) {
          if (ch === "'") {
            if (line[i + 1] === "'") {
              i += 1; // YAML escaped '' inside single quotes
              continue;
            }
            inSingle = false;
          }
          continue;
        }
        if (ch === '#' && (i === 0 || /\s/.test(line[i - 1]!))) {
          return line.slice(0, i).trimEnd();
        }
        if (ch === '"' || ch === "'") {
          // Only open quoted scalar at a YAML/shell token boundary so unquoted
          // apostrophes (e.g. `name: Team's CI # comment`) never corrupt quote state.
          const prev = i === 0 ? '' : line[i - 1]!;
          if (i === 0 || /[\s:,[\]{=\-]/.test(prev)) {
            if (ch === '"') inDouble = true;
            else inSingle = true;
          }
        }
      }
      return line;
    })
    .join('\n');
}

const PROTECTED_JS_LITERAL_KINDS = new Set<ts.SyntaxKind>([
  ts.SyntaxKind.StringLiteral,
  ts.SyntaxKind.RegularExpressionLiteral,
  ts.SyntaxKind.NoSubstitutionTemplateLiteral,
  ts.SyntaxKind.TemplateHead,
  ts.SyntaxKind.TemplateMiddle,
  ts.SyntaxKind.TemplateTail,
]);

function replaceNonLineBreaksWithSpaces(text: string): string {
  return text.replace(/[^\n\r\u2028\u2029]/g, ' ');
}

/**
 * Lexically analyzes JavaScript source using TypeScript's JS parser (with JSDoc
 * AST parsing disabled) so string, template, and regex literal spans are exact.
 * Produces two exact-offset strings (same UTF-16 length as `source`):
 * - `codeOnly`: strips single-line and block JS comments strictly outside literals
 *   while preserving 100% of string, template, and regex literal contents verbatim.
 * - `maskedCode`: additionally replaces literal spans with spaces so brace-matching
 *   on executable JS objects ignores braces inside strings, templates, regexes, and comments.
 */
function analyzeJsSource(source: string): { codeOnly: string; maskedCode: string } {
  const sf = ts.createSourceFile(
    'bundle.js',
    source,
    {
      languageVersion: ts.ScriptTarget.Latest,
      jsDocParsingMode: ts.JSDocParsingMode.ParseNone,
    },
    false,
    ts.ScriptKind.JS,
  );

  const protectedSpans: Array<readonly [number, number]> = [];

  // Protect optional hashbang (#!...) at offset 0 (or immediately after a UTF-8 BOM)
  const shebangStart = source.charCodeAt(0) === 0xfeff ? 1 : 0;
  if (source.startsWith('#!', shebangStart)) {
    let end = shebangStart + 2;
    while (end < source.length) {
      const c = source.charCodeAt(end);
      if (c === 10 || c === 13 || c === 0x2028 || c === 0x2029) {
        break;
      }
      end += 1;
    }
    protectedSpans.push([shebangStart, end]);
  }

  // Iterative AST walk avoids recursion-depth limits on large minified bundles
  const stack: ts.Node[] = [sf];
  const pushChild = (child: ts.Node): void => {
    stack.push(child);
  };
  while (stack.length > 0) {
    const node = stack.pop();
    if (!node) continue;
    if (PROTECTED_JS_LITERAL_KINDS.has(node.kind)) {
      const start = node.getStart(sf);
      if (node.end > start) {
        protectedSpans.push([start, node.end]);
      }
      continue;
    }
    ts.forEachChild(node, pushChild);
  }

  protectedSpans.sort((a, b) => a[0] - b[0]);

  const codeParts: string[] = [];
  const maskedParts: string[] = [];

  const emitGap = (gapStart: number, gapEnd: number): void => {
    let i = gapStart;
    let lastEmit = gapStart;
    while (i < gapEnd) {
      const slash = source.indexOf('/', i);
      if (slash === -1 || slash + 1 >= gapEnd) {
        break;
      }
      const next = source.charCodeAt(slash + 1);
      if (next === 47) {
        // Single-line comment (preserve trailing line terminator & exact length)
        if (slash > lastEmit) {
          const seg = source.slice(lastEmit, slash);
          codeParts.push(seg);
          maskedParts.push(seg);
        }
        let end = slash + 2;
        while (end < gapEnd) {
          const c = source.charCodeAt(end);
          if (c === 10 || c === 13 || c === 0x2028 || c === 0x2029) {
            break;
          }
          end += 1;
        }
        const blank = ' '.repeat(end - slash);
        codeParts.push(blank);
        maskedParts.push(blank);
        i = end;
        lastEmit = end;
      } else if (next === 42) {
        // Multi-line block comment (preserve line terminators & exact length)
        if (slash > lastEmit) {
          const seg = source.slice(lastEmit, slash);
          codeParts.push(seg);
          maskedParts.push(seg);
        }
        const close = source.indexOf('*/', slash + 2);
        const end = close === -1 || close + 2 > gapEnd ? gapEnd : close + 2;
        const blank = replaceNonLineBreaksWithSpaces(source.slice(slash, end));
        codeParts.push(blank);
        maskedParts.push(blank);
        i = end;
        lastEmit = end;
      } else {
        i = slash + 1;
      }
    }
    if (lastEmit < gapEnd) {
      const tail = source.slice(lastEmit, gapEnd);
      codeParts.push(tail);
      maskedParts.push(tail);
    }
  };

  let cursor = 0;
  for (const [pStart, pEnd] of protectedSpans) {
    if (pStart > cursor) {
      emitGap(cursor, pStart);
    }
    if (pEnd > cursor) {
      const emitStart = Math.max(cursor, pStart);
      const literalText = source.slice(emitStart, pEnd);
      codeParts.push(literalText);
      maskedParts.push(replaceNonLineBreaksWithSpaces(literalText));
      cursor = pEnd;
    }
  }
  if (cursor < source.length) {
    emitGap(cursor, source.length);
  }

  return {
    codeOnly: codeParts.join(''),
    maskedCode: maskedParts.join(''),
  };
}

function collectAllFilesSync(dirPath: string): string[] {
  const results: string[] = [];
  if (!existsSync(dirPath)) return results;
  for (const entry of readdirSync(dirPath, { withFileTypes: true })) {
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectAllFilesSync(full));
    } else if (entry.isFile()) {
      results.push(full);
    }
  }
  return results.sort();
}

function extractEnclosingObjectSnippet(
  content: string,
  matchIndex: number,
  matchLength = 1,
  maxRadius = 2048,
  maskedCode?: string,
): string {
  // Use masked JS code when the match span contains executable JS tokens (immune to
  // `{`/`}` inside strings/regexes/templates/comments, including quoted object keys
  // like `{ "kty": "EC" }` where `:` remains unmasked); fall back to raw `content`
  // when the entire match sits inside a string literal (e.g. JSON.parse('{"kty":"EC","d":"..."}'))
  // or for non-JS files.
  const safeLen = Math.max(1, matchLength);
  const useMasked =
    maskedCode !== undefined &&
    maskedCode.length === content.length &&
    maskedCode.slice(matchIndex, matchIndex + safeLen).trim().length > 0;
  const scanStr = useMasked ? maskedCode : content;
  const minStart = Math.max(0, matchIndex - maxRadius);
  const maxEnd = Math.min(content.length, matchIndex + maxRadius);

  let depth = 0;
  let start = -1;
  for (let i = matchIndex; i >= minStart; i -= 1) {
    const ch = scanStr[i];
    if (ch === '}') {
      depth += 1;
    } else if (ch === '{') {
      if (depth === 0) {
        start = i;
        break;
      }
      depth -= 1;
    }
  }

  depth = 0;
  let end = -1;
  for (let i = matchIndex; i < maxEnd; i += 1) {
    const ch = scanStr[i];
    if (ch === '{') {
      depth += 1;
    } else if (ch === '}') {
      if (depth === 0) {
        end = i + 1;
        break;
      }
      depth -= 1;
    }
  }

  if (start === -1 || end === -1) {
    return '';
  }
  return content.slice(start, end);
}

const T4_15_LEAKED_GHA_YAML =
  [
    'name: Leaked Deploy Pipeline',
    'on:',
    '  pull_request_target:',
    '    types: [opened, synchronize]',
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
    '      - name: Unsafe deploy echo',
    '        run: \'echo "Deploying: ${{ github.event.pull_request.title }}"\'',
  ].join('\n') + '\n';

const T4_15_LEAKED_COMPOSE_YAML =
  [
    'services:',
    '  billing:',
    '    image: ghcr.io/acme/billing:latest',
    '    privileged: true',
    '    network_mode: host',
    '    volumes:',
    '      - /var/run/docker.sock:/var/run/docker.sock',
    '    environment:',
    `      AWS_ACCESS_KEY_ID: "${SYNTHETIC_SECRETS.awsAccessKeyId}"`,
    `      STRIPE_SECRET_KEY: "${SYNTHETIC_SECRETS.stripeLive}"`,
    '  postgres:',
    '    image: postgres:latest',
    '    ports:',
    '      - "0.0.0.0:5432:5432"',
  ].join('\n') + '\n';

test.describe('Tier 4 Real-World Scenarios — Release Readiness, Commerce & Cross-Product Pipelines (T4-13..T4-16)', () => {
  test('[T4-13] Full 11-Route Pre-Rendered SEO, Zero-Egress & Offline Smoke Walk', async ({
    page,
    context,
    pageErrors,
    consoleErrors,
    zeroEgress,
  }) => {
    await gotoRoute(page, '/', { waitUntil: 'networkidle' });
    const origin = new URL(page.url()).origin;

    // 1. Direct pre-rendered static HTML & SEO assets via page.request.get
    for (const route of SUITE_ROUTES) {
      const targetUrl = `${origin}${resolveRoutePath(route, BASE_PATH)}`;
      const res = await page.request.get(targetUrl);
      expect(res.status(), `Static GET ${targetUrl}`).toBe(200);
      expect(res.headers()['content-type'] ?? '').toContain('text/html');
      const html = await res.text();
      expect(html.length).toBeGreaterThan(200);

      const cspMatch =
        /<meta[^>]+http-equiv=["']Content-Security-Policy["'][^>]+content=(?:"([^"]+)"|'([^']+)')/i.exec(
          html,
        ) ??
        /<meta[^>]+content=(?:"([^"]+)"|'([^']+)')[^>]+http-equiv=["']Content-Security-Policy["']/i.exec(
          html,
        );
      assertCspStringSelfOnly(cspMatch?.[1] ?? cspMatch?.[2] ?? '', `Prerendered ${route}`);
      expect(html).not.toMatch(/<script[^>]+src=["']https?:\/\//i);
      expect(html).not.toMatch(
        /fonts\.googleapis\.com|googletagmanager|google-analytics|plausible\.io|cdn\.jsdelivr/i,
      );
    }

    // sitemap.xml covers all 11 SUITE_ROUTES under BASE_PATH
    const sitemapUrl = `${origin}${resolveRoutePath('sitemap.xml', BASE_PATH)}`;
    const sitemapRes = await page.request.get(sitemapUrl);
    expect(sitemapRes.status(), `GET ${sitemapUrl}`).toBe(200);
    const sitemapXml = await sitemapRes.text();
    expect(sitemapXml).toContain('<urlset');
    const locMatches = Array.from(sitemapXml.matchAll(/<loc>([^<]+)<\/loc>/gi)).map((m) =>
      (m[1] ?? '').trim(),
    );
    expect(locMatches.length).toBeGreaterThanOrEqual(SUITE_ROUTES.length);

    const sitemapPaths = new Set(
      locMatches.map((loc) => {
        try {
          return normalizeSlash(new URL(loc).pathname);
        } catch {
          return normalizeSlash(loc);
        }
      }),
    );
    for (const route of SUITE_ROUTES) {
      const expectedRoutePath = normalizeSlash(resolveRoutePath(route, BASE_PATH));
      expect(
        sitemapPaths.has(expectedRoutePath),
        `sitemap.xml missing route "${expectedRoutePath}"`,
      ).toBe(true);
    }

    // robots.txt references sitemap.xml
    const robotsUrl = `${origin}${resolveRoutePath('robots.txt', BASE_PATH)}`;
    const robotsRes = await page.request.get(robotsUrl);
    expect(robotsRes.status(), `GET ${robotsUrl}`).toBe(200);
    expect(await robotsRes.text()).toMatch(/sitemap:\s*\S*sitemap\.xml/i);

    // Unknown route -> 404.html with link back home
    const notFoundUrl = `${origin}${resolveRoutePath('/nonexistent-t4-13-probe/', BASE_PATH)}`;
    const notFoundRes = await page.request.get(notFoundUrl);
    expect(notFoundRes.status()).toBe(404);
    const notFoundHtml = await notFoundRes.text();
    expect(notFoundHtml.trim().length).toBeGreaterThan(20);
    expect(
      notFoundHtml.includes(`href="${BASE_PATH}"`) ||
        notFoundHtml.includes(`href='${BASE_PATH}'`) ||
        /href=["'](?:\.?\/|index\.html)/i.test(notFoundHtml),
    ).toBe(true);

    // 2. Full browser walk across all 11 SUITE_ROUTES
    const failedAssets: string[] = [];
    page.on('response', (res) => {
      if (res.status() >= 400) {
        failedAssets.push(`${res.status()} ${res.url()}`);
      }
    });

    const titles = new Set<string>();
    const jsonLdTypes = new Set<string>();
    const localOgPaths = new Set<string>();

    for (const route of SUITE_ROUTES) {
      await gotoRoute(page, route, { waitUntil: 'networkidle' });
      expect(normalizeSlash(new URL(page.url()).pathname)).toBe(
        normalizeSlash(resolveRoutePath(route, BASE_PATH)),
      );

      const title = (await page.title()).trim();
      expect(title.length, `Empty <title> on ${route}`).toBeGreaterThan(0);
      titles.add(title);

      const metaDesc = await page.evaluate(
        () => document.querySelector('meta[name="description"]')?.getAttribute('content') ?? '',
      );
      expect(metaDesc.trim().length, `Empty meta description on ${route}`).toBeGreaterThan(0);

      const canonical = await page.evaluate(
        () => document.querySelector('link[rel="canonical"]')?.getAttribute('href') ?? '',
      );
      expect(canonical.trim().length, `Empty canonical href on ${route}`).toBeGreaterThan(0);

      await assertCspMetaSelf(page, `Browser ${route}`);

      const jsonLdScripts = await page.evaluate(() =>
        Array.from(document.querySelectorAll('script[type="application/ld+json"]')).map(
          (s) => s.textContent ?? '',
        ),
      );
      for (const rawJson of jsonLdScripts) {
        if (rawJson.trim().length > 0) {
          const parsed: unknown = JSON.parse(rawJson);
          collectJsonLdTypes(parsed, jsonLdTypes);
        }
      }

      const ogImg = await page.evaluate(
        () => document.querySelector('meta[property="og:image"]')?.getAttribute('content') ?? '',
      );
      if (ogImg.trim().length > 0) {
        const trimmed = ogImg.trim();
        const resolvedPathname = /^https?:\/\//i.test(trimmed)
          ? new URL(trimmed).pathname
          : new URL(trimmed, page.url()).pathname;
        const localOgPath =
          BASE_PATH !== '/' && resolvedPathname.startsWith(BASE_PATH)
            ? resolvedPathname
            : resolveRoutePath(resolvedPathname, BASE_PATH);
        localOgPaths.add(localOgPath);
      }
    }

    expect(titles.size).toBe(11);
    expect(jsonLdTypes.has('SoftwareApplication')).toBe(true);
    expect(jsonLdTypes.has('FAQPage')).toBe(true);
    expect(localOgPaths.size).toBeGreaterThanOrEqual(1);

    // Fetch each resolved og:image strictly from local origin (never external production host)
    for (const localOgPath of localOgPaths) {
      const imgRes = await page.request.get(`${origin}${localOgPath}`);
      expect(imgRes.status(), `Local OG image GET ${localOgPath}`).toBe(200);
      expect(imgRes.headers()['content-type'] ?? '').toMatch(/^image\//i);
      expect((await imgRes.body()).byteLength).toBeGreaterThan(0);
    }

    expect(failedAssets).toEqual([]);

    // 3. Trust Modal & 5-Button Global Nav Traversal
    await gotoRoute(page, '/', { waitUntil: 'networkidle' });
    await page.getByTestId(TEST_IDS.zeroEgressBadge).click();
    const trustModal = page.getByTestId(TEST_IDS.trustModal);
    await expect(trustModal).toBeVisible();
    expect(await readFieldText(trustModal)).toMatch(
      /content-security-policy|connect-src|zero-egress|offline|local/i,
    );
    await dismissTrustModal(page);

    const navWalk = [
      { testId: TEST_IDS.navRedactrail, route: '/redactrail/' },
      { testId: TEST_IDS.navPipeguard, route: '/pipeguard/' },
      { testId: TEST_IDS.navPricing, route: '/pricing/' },
      { testId: TEST_IDS.navDocs, route: '/docs/' },
      { testId: TEST_IDS.navHome, route: '/' },
    ] as const;

    for (const step of navWalk) {
      await page.getByTestId(step.testId).click();
      await expect
        .poll(
          () => {
            try {
              return normalizeSlash(new URL(page.url()).pathname);
            } catch {
              return '';
            }
          },
          { timeout: 10_000 },
        )
        .toBe(normalizeSlash(resolveRoutePath(step.route, BASE_PATH)));
    }

    // 4. Offline Flight-Mode Smoke on RedacTrail & PipeGuard Workbenches
    await gotoRoute(page, '/redactrail/', { waitUntil: 'networkidle' });
    await page.getByTestId(TEST_IDS.rtInput).fill('WARMUP=ok');
    await expect
      .poll(async () => readFieldText(page.getByTestId(TEST_IDS.rtOutput)), { timeout: 15_000 })
      .toContain('WARMUP=ok');

    try {
      await context.setOffline(true);
      expect(await page.evaluate(() => navigator.onLine)).toBe(false);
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
    } finally {
      await context.setOffline(false);
    }

    await gotoRoute(page, '/pipeguard/', { waitUntil: 'networkidle' });
    await page.getByTestId(TEST_IDS.pgInput).fill(`${PG_GHA_HARDENED}\n`);
    await expect
      .poll(
        async () => {
          try {
            const score = parseScore(await readFieldText(page.getByTestId(TEST_IDS.pgPostureScore)));
            const cost = parseUsd(await readFieldText(page.getByTestId(TEST_IDS.pgMonthlyCost)));
            const items = await getRenderedFindings(page.getByTestId(TEST_IDS.pgFindingsList));
            return score >= 0 && score <= 100 && cost > 0 && items.length === 0;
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
      await page.getByTestId(TEST_IDS.pgInput).fill(`${PG_GHA_VULNERABLE_RCE_COST}\n`);
      await expect
        .poll(
          async () => {
            const items = await getRenderedFindings(page.getByTestId(TEST_IDS.pgFindingsList));
            let cost = 0;
            try {
              cost = parseUsd(await readFieldText(page.getByTestId(TEST_IDS.pgMonthlyCost)));
            } catch {
              cost = 0;
            }
            return items.length >= 3 && cost > 0;
          },
          { timeout: 15_000 },
        )
        .toBe(true);
    } finally {
      await context.setOffline(false);
    }

    expect(pageErrors).toHaveLength(0);
    expect(consoleErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T4-13');
  });

  test('[T4-14] Dual-Track Commerce, B2B Self-Serve Procurement & Offline Pro Unlock Journey', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const deployMode = getDeployMode();

    // Step 1: Free evaluation + Pro gate verification
    await gotoRoute(page, '/redactrail/');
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

    await assertProActionGated(page, page.getByTestId(TEST_IDS.rtExportReceiptBtn));
    await closeLicenseModalIfVisible(page);

    // Step 2: Navigate to /pricing/ & enforce dual-track Nov 2026 ToS compliance
    await page.getByTestId(TEST_IDS.navPricing).click();
    await expect
      .poll(
        () => {
          try {
            return normalizeSlash(new URL(page.url()).pathname);
          } catch {
            return '';
          }
        },
        { timeout: 10_000 },
      )
      .toBe(normalizeSlash(resolveRoutePath('/pricing/', BASE_PATH)));

    const pricingGrid = page.getByTestId(TEST_IDS.pricingGrid);
    await expect(pricingGrid).toBeVisible();
    const gridText = await readFieldText(pricingGrid);
    expect(gridText).toMatch(/\bfree\b/i);
    expect(gridText).toMatch(/\bpro\b/i);
    expect(gridText).toMatch(/\bteam\b/i);

    const fullHtml = await page.evaluate(() => document.documentElement.outerHTML);
    expect(fullHtml).not.toMatch(/lemon\s*squeezy|lemonsqueezy/i);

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
        expect(href).not.toMatch(/polar\.sh|creem\.io|gumroad\.com/i);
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
      for (const href of gridHrefs) {
        expect(href.toLowerCase().trim().startsWith('javascript:')).toBe(false);
      }
    }

    // Step 3: B2B Self-Serve Invoice Generator (XSS escape + zero URL PII + refresh)
    await page
      .getByTestId(TEST_IDS.invoiceBuyerName)
      .fill(`Acme ${XSS_PAYLOADS.scriptTag} Corp ${XSS_PAYLOADS.imgOnerror}`);
    await page
      .getByTestId(TEST_IDS.invoiceBuyerEmail)
      .fill('procurement@acmecorp.invalid');
    await page.getByTestId(TEST_IDS.invoiceGenerateBtn).click();

    const invoicePreview = page.getByTestId(TEST_IDS.invoicePreview);
    await expect(invoicePreview).toBeVisible();
    await expect
      .poll(
        async () => {
          const snap = await inspectInvoicePreview(page);
          return (
            snap.text.includes('Acme') &&
            snap.text.includes('procurement@acmecorp.invalid') &&
            /\$\s*\d+/.test(snap.text)
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);
    await waitForTwoAnimationFrames(page);
    const previewSnap = await inspectInvoicePreview(page);
    expect(
      await page.evaluate(() => (window as unknown as Record<string, unknown>).__xss),
    ).toBeUndefined();
    expect(previewSnap.iframeXssValue).toBeUndefined();
    expect(previewSnap.dangerousElementCount).toBe(0);
    expect(
      await invoicePreview.locator('script, img[onerror], svg[onload]').count(),
    ).toBe(0);
    expect(previewSnap.html).not.toMatch(RAW_XSS_SCRIPT_TAG_REGEX);
    expect(previewSnap.html).not.toMatch(RAW_XSS_IMG_ONERROR_REGEX);
    expect(previewSnap.html).not.toMatch(RAW_XSS_SVG_ONLOAD_REGEX);
    expect(page.url()).not.toContain('procurement@acmecorp.invalid');
    expect(page.url()).not.toContain('__xss');

    await page
      .getByTestId(TEST_IDS.invoiceBuyerName)
      .fill('Elena Rostova — Acme Security GmbH');
    await page.getByTestId(TEST_IDS.invoiceBuyerEmail).fill('billing@acmesec.invalid');
    await page.getByTestId(TEST_IDS.invoiceGenerateBtn).click();
    await expect
      .poll(
        async () => {
          const snap = await inspectInvoicePreview(page);
          return (
            snap.text.includes('Elena Rostova') &&
            snap.text.includes('billing@acmesec.invalid') &&
            !snap.text.includes('procurement@acmecorp.invalid')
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

    // Step 4: Offline license forgery/tamper rejection -> valid activation -> reload persistence
    const forgedP256 = await forgedP256Key();
    const forgedEd = await forgedEd25519Key();

    const p256Res = await activateLicenseKey(page, forgedP256.key);
    expect(p256Res.feedbackText).toMatch(
      /invalid|unknown|untrusted|reject|fail|error|signature/i,
    );
    await closeLicenseModalIfVisible(page);

    const edRes = await activateLicenseKey(page, forgedEd.key);
    expect(edRes.feedbackText).toMatch(
      /invalid|unknown|untrusted|reject|fail|error|signature/i,
    );
    await closeLicenseModalIfVisible(page);

    const demo = await activateDemoLicense(page);
    const validKey = demo.key ?? (await resolveDemoLicenseKey({ page }));
    expect(validKey).toMatch(/^ZS1E?\./);

    await clearLicense(page);

    const tamperedRes = await activateLicenseKey(page, tamperLicenseSignature(validKey, 7));
    expect(tamperedRes.feedbackText).toMatch(
      /invalid|unknown|untrusted|reject|fail|error|signature|tamper/i,
    );
    await closeLicenseModalIfVisible(page);

    const manualRes = await activateLicenseKey(page, validKey);
    expect(manualRes.feedbackText).toMatch(
      /^$|valid|active|activated|pro|team|unlocked|success|demo|licensed|accepted/i,
    );
    expect(manualRes.feedbackText).not.toMatch(/invalid|reject|error|fail|tamper/i);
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

    await page.reload({ waitUntil: 'load' });
    await expect
      .poll(
        async () =>
          /pro|team|demo|active|licensed|unlock/i.test(
            await readFieldText(page.getByTestId(TEST_IDS.licenseStatusBtn)),
          ),
        { timeout: 10_000 },
      )
      .toBe(true);
    const persistedStorageValues = await page.evaluate(() =>
      Object.values(window.localStorage).join('\n'),
    );
    expect(persistedStorageValues).toContain(validKey);

    // Step 5: Dual-studio Pro unlock proof (RedacTrail Certificate + PipeGuard Executive Report)
    await page.getByTestId(TEST_IDS.navRedactrail).click();
    await expect(page.getByTestId(TEST_IDS.rtInput)).toBeVisible();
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
    expect(rtReceipt.text).toMatch(/[0-9a-f]{64}/i);
    expect(rtReceipt.text).toMatch(/NIST|SOC|GDPR|ISO/i);
    expect(rtReceipt.text).not.toContain(SYNTHETIC_SECRETS.awsAccessKeyId);
    expect(rtReceipt.text).not.toContain(SYNTHETIC_SECRETS.stripeLive);

    await page.getByTestId(TEST_IDS.navPipeguard).click();
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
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
    expect(pgBody).toMatch(buildBidirectionalGradeRegex('[A-DF]'));
    expect(pgReport.text).not.toContain(SYNTHETIC_SECRETS.githubPat);
    expect(pgReport.text).not.toContain(SYNTHETIC_SECRETS.stripeLive);

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T4-14');
  });

  test('[T4-15] Cross-Product Incident Pipeline (Sanitize Leaked Infra Config -> Audit & Auto-Fix -> Certify)', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const rawSecrets = [
      SYNTHETIC_SECRETS.awsAccessKeyId,
      SYNTHETIC_SECRETS.stripeLive,
    ] as const;

    // Stage 1: RedacTrail Web sanitization of leaked GHA & Compose configs
    await gotoRoute(page, '/redactrail/');
    const demo = await activateDemoLicense(page);
    const licenseKey = demo.key ?? (await resolveDemoLicenseKey({ page }));

    const rtInput = page.getByTestId(TEST_IDS.rtInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    await page.getByTestId(TEST_IDS.rtModeSelect).selectOption('mask');

    await rtInput.fill(T4_15_LEAKED_GHA_YAML);
    let sanitizedGhaYaml = '';
    await expect
      .poll(
        async () => {
          sanitizedGhaYaml = await readFieldText(rtOutput);
          return (
            rawSecrets.every((s) => !sanitizedGhaYaml.includes(s)) &&
            sanitizedGhaYaml.includes('Leaked Deploy Pipeline') &&
            sanitizedGhaYaml.includes('pull_request_target:') &&
            sanitizedGhaYaml.includes('jobs:') &&
            sanitizedGhaYaml.includes('deploy:')
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);
    await expectZeroResidualBadge(page);

    const rtCertDl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportReceiptBtn).click(),
    );
    expect(rtCertDl.text).toMatch(/<html/i);
    expect(rtCertDl.text).toMatch(/[0-9a-f]{64}/i);
    for (const secret of rawSecrets) {
      expect(rtCertDl.text).not.toContain(secret);
    }

    await rtInput.fill(T4_15_LEAKED_COMPOSE_YAML);
    let sanitizedComposeYaml = '';
    await expect
      .poll(
        async () => {
          sanitizedComposeYaml = await readFieldText(rtOutput);
          return (
            rawSecrets.every((s) => !sanitizedComposeYaml.includes(s)) &&
            sanitizedComposeYaml.includes('services:') &&
            sanitizedComposeYaml.includes('billing:') &&
            sanitizedComposeYaml.includes('postgres:')
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);
    await expectZeroResidualBadge(page);

    // Stage 2: PipeGuard Web audit, auto-fix, .patch & SARIF certification
    await page.getByTestId(TEST_IDS.navPipeguard).click();
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const pgList = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();

    await pgInput.fill(`${sanitizedGhaYaml.trimEnd()}\n`);
    let ghaBeforeCount = 0;
    let ghaBeforeScore = -1;
    await expect
      .poll(
        async () => {
          try {
            const items = await getRenderedFindings(pgList);
            ghaBeforeCount = items.length;
            const score = parseScore(
              await readFieldText(page.getByTestId(TEST_IDS.pgPostureScore)),
            );
            ghaBeforeScore = score;
            return (
              ghaBeforeCount >= 3 &&
              score >= 0 &&
              score <= 100 &&
              items.some((t) => /pull_request_target|write-all|permissions/i.test(t)) &&
              !items.some((t) =>
                /macOS|Hardcoded Secret|curl\|bash|secrets:\s*inherit|PG-GHA-008|PG-GHA-009|PG-GHA-010|PG-GHA-025/i.test(
                  t,
                ),
              )
            );
          } catch {
            return false;
          }
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
    await expect
      .poll(
        async () => /^@@\s+-\d+/m.test(await readFieldText(page.getByTestId(TEST_IDS.pgAutofixDiff))),
        { timeout: 15_000 },
      )
      .toBe(true);

    const webPatchDl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportPatchBtn).click(),
    );
    inspectUnifiedPatch(webPatchDl.text);
    for (const secret of rawSecrets) {
      expect(webPatchDl.text).not.toContain(secret);
    }

    await page.getByTestId(TEST_IDS.pgAutofixApplyBtn).click();
    await expect
      .poll(
        async () => {
          try {
            const updated = await readFieldText(pgInput);
            const count = (await getRenderedFindings(pgList)).length;
            const score = parseScore(
              await readFieldText(page.getByTestId(TEST_IDS.pgPostureScore)),
            );
            return (
              updated.trimEnd() !== sanitizedGhaYaml.trimEnd() &&
              count < ghaBeforeCount &&
              score > ghaBeforeScore
            );
          } catch {
            return false;
          }
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    const webPatchedGha = await readFieldText(pgInput);
    expect(webPatchedGha).toContain('jobs:');
    expect(webPatchedGha).toContain('deploy:');
    expect(webPatchedGha).toContain('actions/checkout');
    for (const secret of rawSecrets) {
      expect(webPatchedGha).not.toContain(secret);
    }

    const webSarifDl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportSarifBtn).click(),
    );
    assertValidSarif(webSarifDl.text, {
      expectedTool: 'pipeguard',
      minResults: 1,
      forbiddenSecrets: rawSecrets,
    });

    // Also audit & auto-fix sanitized Compose in PipeGuard Web
    await page.getByTestId(TEST_IDS.pgTypeSelect).selectOption('compose');
    await pgInput.fill(`${sanitizedComposeYaml.trimEnd()}\n`);
    let composeBeforeCount = 0;
    let composeBeforeScore = -1;
    await expect
      .poll(
        async () => {
          try {
            const items = await getRenderedFindings(pgList);
            composeBeforeCount = items.length;
            const score = parseScore(
              await readFieldText(page.getByTestId(TEST_IDS.pgPostureScore)),
            );
            composeBeforeScore = score;
            return (
              composeBeforeCount >= 3 &&
              score >= 0 &&
              score <= 100 &&
              items.some((t) =>
                /privileged|docker\.sock|network_mode|cap_drop|read_only|compose/i.test(t),
              ) &&
              !items.some((t) => /pull_request_target|actions\/checkout/i.test(t))
            );
          } catch {
            return false;
          }
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    await page.getByTestId(TEST_IDS.pgAutofixBtn).click();
    await expect
      .poll(
        async () => {
          const diff = await readFieldText(page.getByTestId(TEST_IDS.pgAutofixDiff));
          return (
            /^@@\s+-\d+/m.test(diff) &&
            /services|billing|postgres|cap_drop|read_only|privileged|security_opt/i.test(diff)
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);
    await page.getByTestId(TEST_IDS.pgAutofixApplyBtn).click();
    await expect
      .poll(
        async () => {
          try {
            const updated = await readFieldText(pgInput);
            const count = (await getRenderedFindings(pgList)).length;
            const score = parseScore(
              await readFieldText(page.getByTestId(TEST_IDS.pgPostureScore)),
            );
            return (
              updated.trimEnd() !== sanitizedComposeYaml.trimEnd() &&
              count < composeBeforeCount &&
              score > composeBeforeScore
            );
          } catch {
            return false;
          }
        },
        { timeout: 15_000 },
      )
      .toBe(true);
    const webPatchedCompose = await readFieldText(pgInput);
    for (const secret of rawSecrets) {
      expect(webPatchedCompose).not.toContain(secret);
    }

    // Stage 3: CLI End-to-End Cross-Product Pipeline + real git apply
    await withTempDir(async (ws) => {
      await ws.writeFile('leaked-gha.yml', T4_15_LEAKED_GHA_YAML);

      const rtCliRes = await runRedactrail(
        ['scan', 'leaked-gha.yml', '--mode', 'mask', '--out', 'clean-gha.yml', '--fail-on', 'none'],
        { cwd: ws.dir },
      );
      expect(rtCliRes.timedOut).toBe(false);
      expect(rtCliRes.exitCode, `CLI RedacTrail stderr: ${rtCliRes.stderr}`).toBe(0);
      const cleanGha = await ws.readFile('clean-gha.yml');
      for (const secret of rawSecrets) {
        expect(cleanGha).not.toContain(secret);
      }

      expect(runGit(['init', '-q'], ws.dir).status).toBe(0);

      const baseCliAudit = await runPipeguard(
        [
          'audit',
          'clean-gha.yml',
          '--type',
          'github-actions',
          '--format',
          'json',
          '--fail-on',
          'none',
        ],
        { cwd: ws.dir },
      );
      expect(baseCliAudit.exitCode, `CLI baseline PipeGuard stderr: ${baseCliAudit.stderr}`).toBe(0);
      const beforeCliCount = parseCliFindingsJson(baseCliAudit.stdout).length;
      expect(beforeCliCount).toBeGreaterThanOrEqual(3);

      const patchGenRes = await runPipeguard(
        [
          'audit',
          'clean-gha.yml',
          '--type',
          'github-actions',
          '--autofix',
          '--patch-out',
          'gha-fix.patch',
          '--fail-on',
          'none',
          '--license-key',
          licenseKey,
        ],
        { cwd: ws.dir },
      );
      expect(patchGenRes.exitCode, `CLI patch gen stderr: ${patchGenRes.stderr}`).toBe(0);
      const cliPatchText = await ws.readFile('gha-fix.patch');
      for (const secret of rawSecrets) {
        expect(cliPatchText).not.toContain(secret);
      }
      const { hasABPrefix } = inspectUnifiedPatch(cliPatchText);
      applyPatchWithGit(ws.dir, 'gha-fix.patch', hasABPrefix);

      const finalSarifRes = await runPipeguard(
        [
          'audit',
          'clean-gha.yml',
          '--type',
          'github-actions',
          '--format',
          'sarif',
          '--fail-on',
          'none',
          '--license-key',
          licenseKey,
        ],
        { cwd: ws.dir },
      );
      expect(finalSarifRes.exitCode, `Final SARIF stderr: ${finalSarifRes.stderr}`).toBe(0);
      const finalSarif = assertValidSarif(finalSarifRes.stdout, {
        expectedTool: 'pipeguard',
        minResults: 0,
        forbiddenSecrets: rawSecrets,
      });
      const afterSarifCount = finalSarif.runs[0]?.results.length ?? beforeCliCount;
      expect(afterSarifCount).toBeLessThan(beforeCliCount);
    }, 't4-15-');

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T4-15');
  });

  test('[T4-16] Autonomous Survival Venture Self-Audit & Release Readiness Gate', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    // Step 1: Standalone bundled CLI execution from isolated /tmp workspace
    assertBinaryExists(CLI_BINS.cli);
    assertBinaryExists(CLI_BINS.redactrail);
    assertBinaryExists(CLI_BINS.pipeguard);

    await withTempDir(async (ws) => {
      const cliHelp = await runCli(['--help'], { cwd: ws.dir });
      const rtHelp = await runRedactrail(['--help'], { cwd: ws.dir });
      const pgHelp = await runPipeguard(['--help'], { cwd: ws.dir });
      expect(cliHelp.exitCode).toBe(0);
      expect(cliHelp.stdout.trim().length).toBeGreaterThan(0);
      expect(rtHelp.exitCode).toBe(0);
      expect(rtHelp.stdout.trim().length).toBeGreaterThan(0);
      expect(pgHelp.exitCode).toBe(0);
      expect(pgHelp.stdout.trim().length).toBeGreaterThan(0);

      await ws.writeFile('probe.env', `AWS_ACCESS_KEY_ID=${SYNTHETIC_SECRETS.awsAccessKeyId}\n`);
      const probeRes = await runRedactrail(
        ['scan', 'probe.env', '--format', 'json', '--fail-on', 'high'],
        { cwd: ws.dir },
      );
      expect(probeRes.exitCode).toBe(1);
      expect(parseCliFindingsJson(probeRes.stdout).length).toBeGreaterThanOrEqual(1);

      await ws.writeFile('clean.yml', `${PG_GHA_HARDENED}\n`);
      const cleanRes = await runPipeguard(
        ['audit', 'clean.yml', '--type', 'github-actions', '--format', 'json', '--fail-on', 'high'],
        { cwd: ws.dir },
      );
      expect(cleanRes.exitCode, `Hardened GHA stderr: ${cleanRes.stderr}`).toBe(0);
    }, 't4-16-isolated-');

    // Step 2: action.yml, FUNDING.yml, ISSUE_TEMPLATE, & all 5 .github/workflows/*.yml
    const actionYmlPath = path.join(REPO_ROOT, 'action.yml');
    expect(existsSync(actionYmlPath)).toBe(true);
    const actionYml = readFileSync(actionYmlPath, 'utf8');
    expect(actionYml.trim().length).toBeGreaterThan(0);
    expect(actionYml).toContain('name:');
    expect(actionYml).toContain('description:');
    expect(actionYml).toContain('inputs:');
    expect(actionYml).toContain('outputs:');
    expect(actionYml).toContain('runs:');
    expect(actionYml).not.toMatch(/^\t+/m);

    const workflowsDir = path.join(REPO_ROOT, '.github', 'workflows');
    const requiredWorkflows = [
      'ci.yml',
      'deploy-pages.yml',
      'deploy-cloudflare.yml',
      'release.yml',
      'venture-pulse.yml',
    ] as const;

    for (const wf of requiredWorkflows) {
      const wfPath = path.join(workflowsDir, wf);
      expect(existsSync(wfPath), `Missing workflow ${wf}`).toBe(true);
      const rawWf = readFileSync(wfPath, 'utf8');
      const noComments = stripYamlComments(rawWf);

      if (wf === 'deploy-pages.yml') {
        expect(noComments).toContain('oss-demo');
        expect(noComments).toContain('/survival-venture-01/');
        expect(noComments).not.toMatch(/VITE_DEPLOY_MODE\s*[:=]\s*["']?commercial["']?/i);
      } else if (wf === 'deploy-cloudflare.yml') {
        expect(noComments).toMatch(/commercial|build:commercial/i);
      } else if (wf === 'venture-pulse.yml') {
        expect(noComments).toContain('schedule:');
      }

      const auditRes = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(auditRes.timedOut).toBe(false);
      expect(auditRes.exitCode, `Workflow ${wf} parse/audit stderr: ${auditRes.stderr}`).toBe(0);
      const findings = parseCliFindingsJson(auditRes.stdout);
      expect(
        findings.filter((f) => f.severity === 'critical'),
        `Workflow ${wf} has critical RCE findings`,
      ).toHaveLength(0);
    }

    const fundingPath = path.join(REPO_ROOT, '.github', 'FUNDING.yml');
    expect(existsSync(fundingPath)).toBe(true);
    expect(readFileSync(fundingPath, 'utf8')).toContain('nguyenthanhthe');

    const issueTemplatePath = path.join(
      REPO_ROOT,
      '.github',
      'ISSUE_TEMPLATE',
      'pro-license-request.yml',
    );
    expect(existsSync(issueTemplatePath)).toBe(true);
    expect(readFileSync(issueTemplatePath, 'utf8').trim().length).toBeGreaterThan(0);

    // Step 3: Venture durability artifacts & RedacTrail secret hygiene self-scan
    const stateRaw = readFileSync(path.join(REPO_ROOT, 'STATE.json'), 'utf8');
    const parsedState: unknown = JSON.parse(stateRaw);
    expect(parsedState).not.toBeNull();
    expect(typeof parsedState).toBe('object');
    expect(Array.isArray(parsedState)).toBe(false);
    const stateObj = parsedState as Record<string, unknown>;
    expect(stateObj.hosting_spend_usd).toBe(0);
    expect(typeof stateObj.cash_balance_usd).toBe('number');
    expect(stateObj.cash_balance_usd as number).toBeGreaterThanOrEqual(0);
    expect(typeof stateObj.revenue_usd).toBe('number');
    expect(stateObj.revenue_usd as number).toBeGreaterThanOrEqual(0);
    expect(stateObj.deployment_tracks).toBeDefined();
    expect(stateObj.active_bets).toBeDefined();
    // Active deployment tracks & bets MUST never point to shut-down Lemon Squeezy (historical CP-3 rejection rationale in blocked_checkpoints is preserved)
    const activeStateSurface = JSON.stringify({
      deployment_tracks: stateObj.deployment_tracks,
      active_bets: stateObj.active_bets,
    });
    expect(activeStateSurface).not.toMatch(/lemon\s*squeezy|lemonsqueezy/i);
    expect(stateRaw).toMatch(/runway/i);
    expect(stateRaw).toMatch(/bet/i);
    expect(stateRaw).toMatch(/metric|balance|revenue/i);
    expect(stateRaw).toMatch(/next/i);

    const ledgerText = readFileSync(path.join(REPO_ROOT, 'LEDGER.md'), 'utf8');
    expect(ledgerText.trim().length).toBeGreaterThan(0);
    expect(ledgerText).toMatch(/cumulative\s+spend[^\n]*\$0\.00/i);
    expect(ledgerText).toMatch(/\$0\.00/);

    const checkpointsText = readFileSync(path.join(REPO_ROOT, 'HUMAN_CHECKPOINTS.md'), 'utf8');
    for (const cp of ['CP-1', 'CP-2', 'CP-3', 'CP-4', 'CP-5']) {
      expect(checkpointsText).toContain(cp);
    }

    expect(readFileSync(path.join(REPO_ROOT, 'LICENSE'), 'utf8').trim().length).toBeGreaterThan(0);
    expect(readFileSync(path.join(REPO_ROOT, 'PRIVACY.md'), 'utf8')).toMatch(
      /zero-egress|local|privacy/i,
    );
    expect(readFileSync(path.join(REPO_ROOT, 'SECURITY.md'), 'utf8')).toMatch(
      /security|vulnerability|disclosure/i,
    );
    const readmeText = readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf8');
    expect(readmeText).toContain('RedacTrail');
    expect(readmeText).toContain('PipeGuard');

    const launchKitDir = path.join(REPO_ROOT, 'docs', 'launch-kit');
    expect(existsSync(launchKitDir)).toBe(true);
    const launchKitFiles = readdirSync(launchKitDir).filter((name) => {
      const full = path.join(launchKitDir, name);
      return statSync(full).isFile() && statSync(full).size > 0;
    });
    expect(launchKitFiles.length).toBeGreaterThanOrEqual(1);

    const telemetryPath = path.join(REPO_ROOT, 'scripts', 'venture-telemetry.mjs');
    expect(existsSync(telemetryPath)).toBe(true);
    const nodeCheck = spawnSync(process.execPath, ['--check', telemetryPath], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    });
    expect(nodeCheck.status, `node --check stderr: ${nodeCheck.stderr}`).toBe(0);

    const hygieneDocs = [
      'STATE.json',
      'LEDGER.md',
      'HUMAN_CHECKPOINTS.md',
      'PRIVACY.md',
      'SECURITY.md',
      'README.md',
    ] as const;
    for (const doc of hygieneDocs) {
      const docPath = path.join(REPO_ROOT, doc);
      const scanRes = await runRedactrail(['scan', docPath, '--format', 'json', '--fail-on', 'high']);
      expect(scanRes.timedOut).toBe(false);
      expect(scanRes.exitCode, `Secret scan failed on ${doc}: ${scanRes.stderr}`).toBe(0);
      const findings = parseCliFindingsJson(scanRes.stdout);
      expect(
        findings.filter((f) => f.severity === 'critical' || f.severity === 'high'),
        `Secret leaked in ${doc}`,
      ).toHaveLength(0);
    }

    // Step 4: Read-only git hygiene checks
    expect(existsSync(path.join(REPO_ROOT, '.agents', 'environment.json'))).toBe(true);
    expect(
      spawnSync('git', ['check-ignore', '-q', '.agents/teamwork/probe.md'], { cwd: REPO_ROOT })
        .status,
    ).toBe(0);
    expect(
      spawnSync('git', ['check-ignore', '-q', '.agents/environment.json'], { cwd: REPO_ROOT })
        .status,
    ).toBe(1);
    const lsTeamwork = spawnSync('git', ['ls-files', '.agents/teamwork'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    });
    expect(lsTeamwork.status).toBe(0);
    expect((lsTeamwork.stdout ?? '').trim()).toBe('');

    // Step 5: Cloudflare _headers CSP + built web private-key hygiene + live browser CSP
    const staticDir = process.env.E2E_STATIC_DIR?.trim()
      ? path.resolve(process.env.E2E_STATIC_DIR.trim())
      : path.resolve(REPO_ROOT, 'apps/web/dist');
    const headersPath = path.join(staticDir, '_headers');
    expect(existsSync(headersPath), `Missing _headers at ${headersPath}`).toBe(true);
    const headersText = readFileSync(headersPath, 'utf8');
    expect(headersText).toMatch(/Content-Security-Policy/i);
    const cspLine = headersText
      .split(/\r?\n/)
      .find((line) => /^\s*Content-Security-Policy\s*:/i.test(line));
    assertCspStringSelfOnly(
      (cspLine ?? '').replace(/^[^:]*:\s*/, ''),
      'Cloudflare _headers CSP',
    );

    const allDistFiles = collectAllFilesSync(staticDir);
    expect(allDistFiles.length).toBeGreaterThan(0);

    const distHygieneViolations: string[] = [];
    const readableDistFiles: string[] = [];
    for (const file of allDistFiles) {
      const ext = path.extname(file).toLowerCase();
      if (FORBIDDEN_DIST_KEY_EXTS.has(ext)) {
        distHygieneViolations.push(
          `Forbidden key artifact in dist: ${path.relative(staticDir, file)}`,
        );
      }
      if (READABLE_DIST_EXTS.has(ext)) {
        readableDistFiles.push(file);
      }
    }
    expect(readableDistFiles.length).toBeGreaterThan(0);

    const ktyRe =
      /(?:^|[{,\s]|\\[nrt])(?:(\\*["'])kty\1|kty)\s*:\s*(\\*["'])(?:EC|OKP|RSA)\2/g;
    const ktyTestRe =
      /(?:^|[{,\s]|\\[nrt])(?:(\\*["'])kty\1|kty)\s*:\s*(\\*["'])(?:EC|OKP|RSA)\2/;
    const crvTestRe =
      /(?:^|[{,\s]|\\[nrt])(?:(\\*["'])crv\1|crv)\s*:\s*(\\*["'])(?:P-256|P-384|P-521|Ed25519|Ed448)\2/;
    const prodKidPropRe =
      /(?:^|[{,\s]|\\[nrt])(?:(\\*["'])kid\1|kid)\s*:\s*(\\*["'])[^"'\\]*prod-k\d+[^"'\\]*\2/i;
    const jwkPrivateDRe =
      /(?:^|[{,\s]|\\[nrt])(?:(\\*["'])d\1|d)\s*:\s*(\\*["'])[A-Za-z0-9_-]{24,}\2/;
    const jwkPrivateDGlobalRe =
      /(?:^|[{,\s]|\\[nrt])(?:(\\*["'])d\1|d)\s*:\s*(\\*["'])[A-Za-z0-9_-]{24,}\2/g;
    const propBoundaryOffset = (matchText: string): number =>
      /^\\[nrt]/.test(matchText) ? 2 : /^[{,\s]/.test(matchText) ? 1 : 0;
    const prodKidRe = /prod-k\d+/gi;
    const pemPrivateKeyWithBodyRe =
      /-----BEGIN (?:[A-Z0-9 ]*?)PRIVATE KEY-----(?:[\r\n\s]|\\r|\\n)+[A-Za-z0-9+/=]{40,}/;
    const pkcs8P256Header = 'MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEH';
    const pkcs8Ed25519Header = 'MC4CAQAwBQYDK2VwBCIE';
    const lemonSqueezyBareRe = /lemon\s*squeezy|lemonsqueezy/i;
    const lemonSqueezyActiveUrlRe =
      /https?:\/\/[^"'`\s]*lemonsqueezy\.com|lemonsqueezy\.com\/(?:checkout|buy|products)|\b(?:app|store|checkout|api|www)\.lemonsqueezy\.com/i;
    const lemonSqueezyUiBrandingRe = /(?:\blemon\s+squeezy\b|(?<!\.)\blemonsqueezy\b(?!\.com))/i;

    for (const file of readableDistFiles) {
      const rel = path.relative(staticDir, file);
      const ext = path.extname(file).toLowerCase();
      const content = readFileSync(file, 'utf8');
      const isJsFile = ext === '.js' || ext === '.mjs' || ext === '.cjs';
      const analyzedJs = isJsFile ? analyzeJsSource(content) : undefined;
      const jsCodeOnly = analyzedJs ? analyzedJs.codeOnly : content;
      const jsMasked = analyzedJs ? analyzedJs.maskedCode : undefined;

      // Storefront build must never ship dead Lemon Squeezy links or UI branding.
      // Static/rendered assets (.html, .css, .svg, .xml, .txt, .json) keep the strict bare ban;
      // compiled JS/sourcemaps allow defensive runtime hostname blocklists while banning active
      // checkout/app/store URLs (checked on raw content before comment stripping) and (in JS
      // bundles, outside JS comments) storefront UI branding.
      if (!isJsFile && ext !== '.map') {
        if (lemonSqueezyBareRe.test(content)) {
          distHygieneViolations.push(`${rel}: forbidden Lemon Squeezy reference in built web dist`);
        }
      } else {
        if (lemonSqueezyActiveUrlRe.test(content)) {
          distHygieneViolations.push(
            `${rel}: forbidden Lemon Squeezy checkout/app URL in built JS/map`,
          );
        }
        if (isJsFile) {
          if (lemonSqueezyUiBrandingRe.test(jsCodeOnly)) {
            distHygieneViolations.push(
              `${rel}: forbidden Lemon Squeezy UI branding in built JS bundle`,
            );
          }
        }
      }

      // 1. Private JWK scalar "d" strictly inside kty: EC|OKP|RSA object (handles Vite minification & ignores SVG <path d="...">)
      ktyRe.lastIndex = 0;
      let km: RegExpExecArray | null;
      while ((km = ktyRe.exec(jsCodeOnly)) !== null) {
        const leadingOffset = propBoundaryOffset(km[0]);
        const ktyStart = km.index + leadingOffset;
        const ktyLen = km[0].length - leadingOffset;
        const snippet = extractEnclosingObjectSnippet(jsCodeOnly, ktyStart, ktyLen, 2048, jsMasked);
        if (jwkPrivateDRe.test(snippet)) {
          distHygieneViolations.push(`${rel}: private JWK scalar "d" found inside kty object`);
        }
      }

      // 2. prod-k<N> proximity guard (±1000 chars) for private JWK "d" (scoped to enclosing JWK object) or PEM private key with body
      prodKidRe.lastIndex = 0;
      let pm: RegExpExecArray | null;
      while ((pm = prodKidRe.exec(jsCodeOnly)) !== null) {
        const start = Math.max(0, pm.index - 1000);
        const end = Math.min(jsCodeOnly.length, pm.index + 1000);
        const windowText = jsCodeOnly.slice(start, end);
        const rawWindowText = content.slice(start, end);

        let hasLeakedPrivateJwk = false;
        jwkPrivateDGlobalRe.lastIndex = 0;
        let dm: RegExpExecArray | null;
        while ((dm = jwkPrivateDGlobalRe.exec(windowText)) !== null) {
          const dLeading = propBoundaryOffset(dm[0]);
          const dStartInContent = start + dm.index + dLeading;
          const dLen = dm[0].length - dLeading;
          const dObjSnippet = extractEnclosingObjectSnippet(
            jsCodeOnly,
            dStartInContent,
            dLen,
            2048,
            jsMasked,
          );
          if (
            ktyTestRe.test(dObjSnippet) ||
            crvTestRe.test(dObjSnippet) ||
            prodKidPropRe.test(dObjSnippet)
          ) {
            hasLeakedPrivateJwk = true;
            break;
          }
        }

        if (hasLeakedPrivateJwk || pemPrivateKeyWithBodyRe.test(rawWindowText)) {
          distHygieneViolations.push(
            `${rel}: private key material found in proximity to ${pm[0]}`,
          );
        }
      }

      // 3. Real ASN.1 PKCS#8 P-256 and Ed25519 private key headers
      if (content.includes(pkcs8P256Header)) {
        distHygieneViolations.push(`${rel}: real PKCS#8 P-256 private key header detected`);
      }
      if (content.includes(pkcs8Ed25519Header)) {
        distHygieneViolations.push(`${rel}: real PKCS#8 Ed25519 private key header detected`);
      }
    }
    expect(distHygieneViolations, distHygieneViolations.join('\n')).toEqual([]);

    await gotoRoute(page, '/', { waitUntil: 'networkidle' });
    await assertCspMetaSelf(page, 'T4-16 live /');

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('T4-16');
  });
});

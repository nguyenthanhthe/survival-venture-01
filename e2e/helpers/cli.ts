import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Page } from '@playwright/test';

export type CliBin = 'cli' | 'redactrail' | 'pipeguard';

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type FindingToolId = 'redactrail' | 'pipeguard';

export interface AuditFindingContract {
  id: string;
  tool: FindingToolId;
  severity: FindingSeverity;
  category: string;
  title: string;
  message: string;
  file: string;
  line: number;
  column: number;
  endLine?: number;
  endColumn?: number;
  standards: string[];
  remediation: string;
  fixable?: boolean;
  maskedExcerpt?: string;
}

export interface CliRunOptions {
  bin?: CliBin;
  stdin?: string | Buffer;
  env?: Record<string, string | undefined>;
  cwd?: string;
  timeoutMs?: number;
  /** Default true: strips ambient ZEROEGRESS_LICENSE_KEY so Free/negative tests stay isolated. */
  stripLicenseEnv?: boolean;
}

export interface CliRunResult {
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  timedOut: boolean;
  command: string;
}

export interface TempWorkspace {
  readonly dir: string;
  resolve(relPath: string): string;
  writeFile(relPath: string, content: string | Buffer | Uint8Array): Promise<string>;
  readFile(relPath: string): Promise<string>;
  readBuffer(relPath: string): Promise<Buffer>;
}

export interface SarifResultNode {
  ruleId: string;
  level?: string;
  message: { text: string };
  locations?: Array<{
    physicalLocation?: {
      artifactLocation?: { uri?: string };
      region?: { startLine?: number; startColumn?: number };
    };
  }>;
}

export interface SarifDocument {
  version: string;
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version?: string;
      };
    };
    results: SarifResultNode[];
  }>;
}

export interface JunitValidationSummary {
  xml: string;
  testsuiteCount: number;
  testcaseCount: number;
  failureCount: number;
}

export const REPO_ROOT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../..',
);

export const CLI_BINS: Readonly<Record<CliBin, string>> = Object.freeze({
  cli: path.resolve(REPO_ROOT, 'packages/cli/dist/cli.mjs'),
  redactrail: path.resolve(REPO_ROOT, 'packages/cli/dist/redactrail.mjs'),
  pipeguard: path.resolve(REPO_ROOT, 'packages/cli/dist/pipeguard.mjs'),
});

export const KEYGEN_BIN: string = path.resolve(
  REPO_ROOT,
  'tools/license-keygen.mjs',
);

const VALID_SEVERITIES = new Set<string>([
  'critical',
  'high',
  'medium',
  'low',
  'info',
]);
const VALID_TOOLS = new Set<string>(['redactrail', 'pipeguard']);
const VALID_SARIF_LEVELS = new Set<string>(['error', 'warning', 'note', 'none']);
const LICENSE_KEY_REGEX =
  /(?<![A-Za-z0-9_-])ZS1E?\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?![A-Za-z0-9_-])/;
const FORBIDDEN_JUNIT_HTML_TAGS = new Set<string>([
  'script',
  'img',
  'svg',
  'iframe',
  'object',
  'embed',
  'style',
  'link',
  'meta',
  'body',
  'html',
  'head',
  'form',
  'input',
  'button',
  'a',
  'div',
  'span',
  'video',
  'audio',
  'math',
  'details',
  'marquee',
]);
const XML_NAME_REGEX = /^[A-Za-z_][A-Za-z0-9_.:-]*/;
const XML_ENTITY_REGEX = /^&(?:(amp|lt|gt|quot|apos)|#(\d+)|#x([0-9a-fA-F]+));/;

let cachedDemoLicenseKey: string | null = null;

/**
 * Pre-flight binary guard: prevents Node's ERR_MODULE_NOT_FOUND exit code 1 from
 * ever being misinterpreted as Contract #5 exit code 1 ("findings detected").
 */
export function assertBinaryExists(binPath: string): void {
  if (!existsSync(binPath)) {
    throw new Error(
      `Missing bundled CLI binary at "${binPath}". Build the monorepo (pnpm build) before running CLI E2E tests.`,
    );
  }
}

function spawnNodeScript(
  scriptPath: string,
  args: readonly string[],
  options: {
    stdin?: string | Buffer;
    env?: Record<string, string | undefined>;
    cwd?: string;
    timeoutMs?: number;
    stripLicenseEnv?: boolean;
  } = {},
): Promise<CliRunResult> {
  assertBinaryExists(scriptPath);

  const timeoutMs = options.timeoutMs ?? 30_000;
  const cwd = options.cwd ?? REPO_ROOT;
  const childEnv: Record<string, string | undefined> = {
    ...process.env,
    NO_COLOR: '1',
  };

  if (options.stripLicenseEnv !== false) {
    delete childEnv.ZEROEGRESS_LICENSE_KEY;
  }
  if (options.env) {
    for (const [k, v] of Object.entries(options.env)) {
      if (v === undefined) {
        delete childEnv[k];
      } else {
        childEnv[k] = v;
      }
    }
  }

  const command = `${process.execPath} ${scriptPath} ${args.join(' ')}`.trim();

  return new Promise<CliRunResult>((resolve, reject) => {
    const start = performance.now();
    const child = spawn(process.execPath, [scriptPath, ...args], {
      cwd,
      env: childEnv as NodeJS.ProcessEnv,
      stdio: [options.stdin !== undefined ? 'pipe' : 'ignore', 'pipe', 'pipe'],
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let timedOut = false;
    let killGraceTimer: ReturnType<typeof setTimeout> | undefined;

    child.stdout?.on('data', (chunk: Buffer | string) => {
      stdoutChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    });
    child.stderr?.on('data', (chunk: Buffer | string) => {
      stderrChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    });

    if (options.stdin !== undefined && child.stdin) {
      // Suppress EPIPE when the CLI exits early (e.g., exit code 2 on invalid flags).
      child.stdin.on('error', () => {});
      child.stdin.end(options.stdin);
    }

    const timeoutTimer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGTERM');
      killGraceTimer = setTimeout(() => {
        child.kill('SIGKILL');
      }, 2_000);
      killGraceTimer.unref();
    }, timeoutMs);

    child.once('error', (err) => {
      clearTimeout(timeoutTimer);
      if (killGraceTimer) clearTimeout(killGraceTimer);
      reject(err);
    });

    child.once('close', (exitCode, signal) => {
      clearTimeout(timeoutTimer);
      if (killGraceTimer) clearTimeout(killGraceTimer);
      resolve({
        exitCode,
        signal,
        stdout: Buffer.concat(stdoutChunks).toString('utf8'),
        stderr: Buffer.concat(stderrChunks).toString('utf8'),
        durationMs: Math.round(performance.now() - start),
        timedOut,
        command,
      });
    });
  });
}

/**
 * Runs one of the bundled ESM CLI artifacts (`cli.mjs`, `redactrail.mjs`, `pipeguard.mjs`)
 * as an isolated opaque-box subprocess.
 */
export async function runCli(
  args: readonly string[],
  options: CliRunOptions = {},
): Promise<CliRunResult> {
  const bin: CliBin = options.bin ?? 'cli';
  const binPath = CLI_BINS[bin];
  return spawnNodeScript(binPath, args, options);
}

export async function runRedactrail(
  args: readonly string[],
  options: Omit<CliRunOptions, 'bin'> = {},
): Promise<CliRunResult> {
  return runCli(args, { ...options, bin: 'redactrail' });
}

export async function runPipeguard(
  args: readonly string[],
  options: Omit<CliRunOptions, 'bin'> = {},
): Promise<CliRunResult> {
  return runCli(args, { ...options, bin: 'pipeguard' });
}

/**
 * Creates an isolated temporary workspace directory with path-escape protection and
 * guaranteed cleanup in `finally` (even when `fn` throws).
 */
export async function withTempDir<T>(
  fn: (ws: TempWorkspace) => Promise<T>,
  prefix = 'teamwork_e2e_cli_',
): Promise<T> {
  const dir = await mkdtemp(path.join(os.tmpdir(), prefix));
  const canonicalDir = path.resolve(dir);

  const resolveSafe = (relPath: string): string => {
    const full = path.resolve(canonicalDir, relPath);
    const prefixWithSep = canonicalDir.endsWith(path.sep)
      ? canonicalDir
      : `${canonicalDir}${path.sep}`;
    if (full !== canonicalDir && !full.startsWith(prefixWithSep)) {
      throw new Error(
        `Refusing to resolve path "${relPath}" outside temp workspace "${canonicalDir}"`,
      );
    }
    return full;
  };

  const ws: TempWorkspace = {
    dir: canonicalDir,
    resolve: resolveSafe,
    async writeFile(
      relPath: string,
      content: string | Buffer | Uint8Array,
    ): Promise<string> {
      const full = resolveSafe(relPath);
      await mkdir(path.dirname(full), { recursive: true });
      await writeFile(full, content);
      return full;
    },
    async readFile(relPath: string): Promise<string> {
      return readFile(resolveSafe(relPath), 'utf8');
    },
    async readBuffer(relPath: string): Promise<Buffer> {
      return readFile(resolveSafe(relPath));
    },
  };

  try {
    return await fn(ws);
  } finally {
    await rm(canonicalDir, { recursive: true, force: true });
  }
}

function normalizeLocalBasePath(): string {
  const raw = process.env.E2E_BASE_PATH;
  if (raw === undefined) return '/survival-venture-01/';
  const trimmed = raw.trim().replace(/\/+/g, '/');
  if (trimmed === '' || trimmed === '/') return '/';
  const withLeading = trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
  return withLeading.endsWith('/') ? withLeading : `${withLeading}/`;
}

/**
 * 3-tier strictly opaque-box waterfall for acquiring a valid dev-test Pro license key
 * without ever importing packages/shared-license/src:
 * 1. In-process cache or explicit env vars (`E2E_DEMO_LICENSE_KEY`, `ZEROEGRESS_LICENSE_KEY`).
 * 2. Opaque-box subprocess probe of `tools/license-keygen.mjs`.
 * 3. Contract #6 Browser UI fallback (`license-status-btn` -> `license-demo-btn`).
 */
export async function resolveDemoLicenseKey(options?: {
  page?: Page;
  forceRefresh?: boolean;
}): Promise<string> {
  if (!options?.forceRefresh && cachedDemoLicenseKey) {
    return cachedDemoLicenseKey;
  }

  // Tier 1: Explicit environment variables
  for (const envName of ['E2E_DEMO_LICENSE_KEY', 'ZEROEGRESS_LICENSE_KEY'] as const) {
    const val = process.env[envName]?.trim();
    if (val) {
      const match = val.match(LICENSE_KEY_REGEX);
      if (match) {
        cachedDemoLicenseKey = match[0];
        return cachedDemoLicenseKey;
      }
    }
  }

  // Tier 2: Subprocess probe of tools/license-keygen.mjs
  if (existsSync(KEYGEN_BIN)) {
    const probes: ReadonlyArray<readonly string[]> = [
      ['demo'],
      ['--demo'],
      ['mint', '--demo'],
      ['mint', '--prod', 'suite', '--tier', 'pro'],
    ];
    for (const probeArgs of probes) {
      try {
        const res = await spawnNodeScript(KEYGEN_BIN, probeArgs, {
          timeoutMs: 10_000,
          stripLicenseEnv: true,
        });
        if (res.exitCode === 0) {
          const match = res.stdout.match(LICENSE_KEY_REGEX);
          if (match) {
            cachedDemoLicenseKey = match[0];
            return cachedDemoLicenseKey;
          }
        }
      } catch {
        // Continue probing next CLI convention.
      }
    }
  }

  // Tier 3: Opaque-box Contract #6 Browser UI extraction
  if (options?.page) {
    const page = options.page;
    if (page.url() === 'about:blank' || !page.url().startsWith('http')) {
      await page.goto(normalizeLocalBasePath(), { waitUntil: 'domcontentloaded' });
    }

    const modal = page.getByTestId('license-modal');
    if (!(await modal.isVisible().catch(() => false))) {
      await page.getByTestId('license-status-btn').click();
      await modal.waitFor({ state: 'visible', timeout: 10_000 });
    }

    await page.getByTestId('license-demo-btn').click();

    const extract = async (): Promise<string | null> => {
      const keyInput = page.getByTestId('license-key-input');
      if (await keyInput.isVisible().catch(() => false)) {
        const inputVal = await keyInput.inputValue().catch(() => '');
        const m = inputVal.match(LICENSE_KEY_REGEX);
        if (m) return m[0];
      }
      const storageValues = await page
        .evaluate(() => {
          const out: string[] = [];
          for (let i = 0; i < window.localStorage.length; i += 1) {
            const k = window.localStorage.key(i);
            if (k !== null) {
              const v = window.localStorage.getItem(k);
              if (v) out.push(v);
            }
          }
          return out;
        })
        .catch(() => [] as string[]);
      for (const raw of storageValues) {
        const m = raw.match(LICENSE_KEY_REGEX);
        if (m) return m[0];
      }
      const fb = page.getByTestId('license-feedback');
      if (await fb.isVisible().catch(() => false)) {
        const txt = await fb.innerText().catch(() => '');
        const m = txt.match(LICENSE_KEY_REGEX);
        if (m) return m[0];
      }
      return null;
    };

    const deadline = Date.now() + 8_000;
    let found: string | null = await extract();
    let clickedActivate = false;
    while (!found && Date.now() < deadline) {
      if (!clickedActivate && (await modal.isVisible().catch(() => false))) {
        const inputVal = await page
          .getByTestId('license-key-input')
          .inputValue()
          .catch(() => '');
        if (inputVal.trim().length > 0) {
          clickedActivate = true;
          await page.getByTestId('license-activate-btn').click().catch(() => {});
        }
      }
      await page.evaluate(
        () => new Promise<void>((resolve) => requestAnimationFrame(() => resolve())),
      );
      found = await extract();
    }

    if (found) {
      cachedDemoLicenseKey = found;
      return found;
    }
  }

  throw new Error(
    'Unable to resolve a dev-test Pro license key via opaque-box channels ' +
      '(checked: E2E_DEMO_LICENSE_KEY, ZEROEGRESS_LICENSE_KEY, tools/license-keygen.mjs, Contract #6 license-demo-btn UI).',
  );
}

/**
 * Parses CLI `--format json` output and validates every AuditFinding against Contract #2,
 * supporting both top-level `AuditFinding[]` and wrapper `{ findings: AuditFinding[] }` (G8).
 */
export function parseCliFindingsJson(stdout: string): AuditFindingContract[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stdout);
  } catch (err) {
    throw new Error(
      `CLI JSON output failed JSON.parse(): ${err instanceof Error ? err.message : String(err)}\nOutput snippet: ${stdout.slice(0, 300)}`,
    );
  }

  const rawFindings: unknown = Array.isArray(parsed)
    ? parsed
    : parsed && typeof parsed === 'object' && 'findings' in parsed
      ? (parsed as { findings: unknown }).findings
      : undefined;

  if (!Array.isArray(rawFindings)) {
    throw new Error(
      'CLI JSON output must be either an AuditFinding[] array or an object with a "findings" array.',
    );
  }

  const validated: AuditFindingContract[] = [];
  for (let i = 0; i < rawFindings.length; i += 1) {
    const item = rawFindings[i];
    if (!item || typeof item !== 'object') {
      throw new Error(`AuditFinding[${i}] is not an object.`);
    }
    const f = item as Record<string, unknown>;
    if (typeof f.id !== 'string' || f.id.trim().length === 0) {
      throw new Error(`AuditFinding[${i}].id must be a non-empty string.`);
    }
    if (typeof f.tool !== 'string' || !VALID_TOOLS.has(f.tool)) {
      throw new Error(`AuditFinding[${i}].tool invalid: "${String(f.tool)}".`);
    }
    if (typeof f.severity !== 'string' || !VALID_SEVERITIES.has(f.severity)) {
      throw new Error(
        `AuditFinding[${i}].severity invalid: "${String(f.severity)}".`,
      );
    }
    if (typeof f.category !== 'string' || f.category.trim().length === 0) {
      throw new Error(`AuditFinding[${i}].category must be a non-empty string.`);
    }
    if (typeof f.title !== 'string' || f.title.trim().length === 0) {
      throw new Error(`AuditFinding[${i}].title must be a non-empty string.`);
    }
    if (typeof f.message !== 'string' || f.message.trim().length === 0) {
      throw new Error(`AuditFinding[${i}].message must be a non-empty string.`);
    }
    if (typeof f.file !== 'string' || f.file.length === 0) {
      throw new Error(`AuditFinding[${i}].file must be a non-empty string.`);
    }
    if (typeof f.line !== 'number' || !Number.isInteger(f.line) || f.line < 1) {
      throw new Error(
        `AuditFinding[${i}].line must be a 1-indexed integer >= 1 (got ${String(f.line)}).`,
      );
    }
    if (
      typeof f.column !== 'number' ||
      !Number.isInteger(f.column) ||
      f.column < 1
    ) {
      throw new Error(
        `AuditFinding[${i}].column must be a 1-indexed integer >= 1 (got ${String(f.column)}).`,
      );
    }
    if (
      !Array.isArray(f.standards) ||
      !f.standards.every((s) => typeof s === 'string')
    ) {
      throw new Error(`AuditFinding[${i}].standards must be a string[].`);
    }
    if (typeof f.remediation !== 'string') {
      throw new Error(`AuditFinding[${i}].remediation must be a string.`);
    }
    if (
      f.endLine !== undefined &&
      (typeof f.endLine !== 'number' || !Number.isInteger(f.endLine) || f.endLine < f.line)
    ) {
      throw new Error(`AuditFinding[${i}].endLine must be an integer >= line when provided.`);
    }
    if (
      f.endColumn !== undefined &&
      (typeof f.endColumn !== 'number' || !Number.isInteger(f.endColumn) || f.endColumn < 1)
    ) {
      throw new Error(`AuditFinding[${i}].endColumn must be an integer >= 1 when provided.`);
    }
    if (f.fixable !== undefined && typeof f.fixable !== 'boolean') {
      throw new Error(`AuditFinding[${i}].fixable must be boolean when provided.`);
    }
    if (f.maskedExcerpt !== undefined && typeof f.maskedExcerpt !== 'string') {
      throw new Error(`AuditFinding[${i}].maskedExcerpt must be string when provided.`);
    }

    validated.push(item as AuditFindingContract);
  }

  return validated;
}

/**
 * Validates SARIF 2.1.0 schema structure, 1-indexed regions, and zero raw secret leakage.
 */
export function assertValidSarif(
  rawJson: string,
  options?: {
    expectedTool?: FindingToolId;
    minResults?: number;
    forbiddenSecrets?: readonly string[];
  },
): SarifDocument {
  let doc: unknown;
  try {
    doc = JSON.parse(rawJson);
  } catch (err) {
    throw new Error(
      `SARIF output is not valid JSON: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!doc || typeof doc !== 'object') {
    throw new Error('SARIF root must be a JSON object.');
  }

  const sarif = doc as Record<string, unknown>;
  if (sarif.version !== '2.1.0') {
    throw new Error(`SARIF version must be "2.1.0" (got "${String(sarif.version)}").`);
  }
  if (!Array.isArray(sarif.runs) || sarif.runs.length < 1) {
    throw new Error('SARIF runs must be a non-empty array.');
  }

  const run0 = sarif.runs[0] as Record<string, unknown> | undefined;
  const tool = run0?.tool as Record<string, unknown> | undefined;
  const driver = tool?.driver as Record<string, unknown> | undefined;
  if (typeof driver?.name !== 'string' || driver.name.trim().length === 0) {
    throw new Error('SARIF runs[0].tool.driver.name must be a non-empty string.');
  }
  if (
    options?.expectedTool &&
    !driver.name.toLowerCase().includes(options.expectedTool)
  ) {
    throw new Error(
      `Expected SARIF driver.name "${driver.name}" to identify "${options.expectedTool}".`,
    );
  }

  if (!Array.isArray(run0?.results)) {
    throw new Error('SARIF runs[0].results must be an array.');
  }
  const results = run0.results as unknown[];
  if (options?.minResults !== undefined && results.length < options.minResults) {
    throw new Error(
      `Expected at least ${options.minResults} SARIF result(s), found ${results.length}.`,
    );
  }

  for (let i = 0; i < results.length; i += 1) {
    const r = results[i] as Record<string, unknown> | undefined;
    if (!r || typeof r !== 'object') {
      throw new Error(`SARIF results[${i}] must be an object.`);
    }
    if (typeof r.ruleId !== 'string' || r.ruleId.trim().length === 0) {
      throw new Error(`SARIF results[${i}].ruleId must be a non-empty string.`);
    }
    const msg = r.message as Record<string, unknown> | undefined;
    if (typeof msg?.text !== 'string' || msg.text.trim().length === 0) {
      throw new Error(`SARIF results[${i}].message.text must be a non-empty string.`);
    }
    if (
      r.level !== undefined &&
      (typeof r.level !== 'string' || !VALID_SARIF_LEVELS.has(r.level))
    ) {
      throw new Error(`SARIF results[${i}].level invalid: "${String(r.level)}".`);
    }
    if (Array.isArray(r.locations) && r.locations.length > 0) {
      const loc0 = r.locations[0] as Record<string, unknown> | undefined;
      const phys = loc0?.physicalLocation as Record<string, unknown> | undefined;
      const artifact = phys?.artifactLocation as Record<string, unknown> | undefined;
      if (typeof artifact?.uri !== 'string' || artifact.uri.length === 0) {
        throw new Error(
          `SARIF results[${i}].locations[0].physicalLocation.artifactLocation.uri must be a non-empty string.`,
        );
      }
      const region = phys?.region as Record<string, unknown> | undefined;
      if (region) {
        if (
          typeof region.startLine !== 'number' ||
          !Number.isInteger(region.startLine) ||
          region.startLine < 1
        ) {
          throw new Error(
            `SARIF results[${i}] region.startLine must be >= 1 (got ${String(region.startLine)}).`,
          );
        }
        if (
          region.startColumn !== undefined &&
          (typeof region.startColumn !== 'number' ||
            !Number.isInteger(region.startColumn) ||
            region.startColumn < 1)
        ) {
          throw new Error(
            `SARIF results[${i}] region.startColumn must be >= 1 (got ${String(region.startColumn)}).`,
          );
        }
      }
    }
  }

  if (options?.forbiddenSecrets && options.forbiddenSecrets.length > 0) {
    const decodedStrings: string[] = [];
    collectJsonStringLeaves(doc, decodedStrings);
    for (const secret of options.forbiddenSecrets) {
      if (!secret) continue;
      const jsonEscaped = JSON.stringify(secret).slice(1, -1);
      if (
        rawJson.includes(secret) ||
        (jsonEscaped.length > 0 && rawJson.includes(jsonEscaped)) ||
        decodedStrings.some((leaf) => leaf.includes(secret))
      ) {
        throw new Error(
          `SARIF output leaked raw forbidden secret substring (len=${secret.length}).`,
        );
      }
    }
  }

  return doc as SarifDocument;
}

function collectJsonStringLeaves(node: unknown, out: string[]): void {
  if (typeof node === 'string') {
    out.push(node);
    return;
  }
  if (!node || typeof node !== 'object') {
    return;
  }
  if (Array.isArray(node)) {
    for (const item of node) {
      collectJsonStringLeaves(item, out);
    }
    return;
  }
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    out.push(k);
    collectJsonStringLeaves(v, out);
  }
}

function isXmlWhitespace(ch: string | undefined): boolean {
  return ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n';
}

function validateAndDecodeXmlText(text: string, contextLabel: string): string {
  let out = '';
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (ch === '&') {
      const m = XML_ENTITY_REGEX.exec(text.slice(i));
      if (!m) {
        throw new Error(
          `JUnit XML contains an unescaped bare "&" or invalid entity in ${contextLabel}.`,
        );
      }
      if (m[1]) {
        switch (m[1]) {
          case 'amp':
            out += '&';
            break;
          case 'lt':
            out += '<';
            break;
          case 'gt':
            out += '>';
            break;
          case 'quot':
            out += '"';
            break;
          case 'apos':
            out += "'";
            break;
        }
      } else {
        const cp = m[2] ? Number.parseInt(m[2], 10) : Number.parseInt(m[3] ?? '', 16);
        if (
          !Number.isInteger(cp) ||
          cp <= 0 ||
          cp > 0x10ffff ||
          (cp >= 0xd800 && cp <= 0xdfff)
        ) {
          throw new Error(
            `JUnit XML contains an invalid numeric character reference "${m[0]}" in ${contextLabel}.`,
          );
        }
        out += String.fromCodePoint(cp);
      }
      i += m[0].length;
    } else {
      out += ch;
      i += 1;
    }
  }
  return out;
}

/**
 * Validates well-formed JUnit XML structure using a zero-dependency XML tokenizer
 * and strict LIFO tag-stack validator, enforcing XML entity escaping, rejecting
 * unescaped `<` / XSS HTML tags / malformed nesting / trailing garbage, verifying
 * `<testsuite>` / `<testcase>` / `<failure>` counts, and checking zero secret leakage
 * across both raw XML and decoded XML entities.
 */
export function assertValidJunitXml(
  rawXml: string,
  options?: {
    expectedTool?: string;
    minFailures?: number;
    forbiddenSecrets?: readonly string[];
  },
): JunitValidationSummary {
  const xml = rawXml.replace(/^\uFEFF/, '').trim();
  if (!xml) {
    throw new Error('JUnit XML output is empty.');
  }

  const stack: string[] = [];
  const decodedTexts: string[] = [];
  let testsuiteCount = 0;
  let testcaseCount = 0;
  let failureCount = 0;
  let seenXmlDecl = false;
  let seenComment = false;
  let rootOpened = false;
  let rootClosed = false;

  const len = xml.length;
  let i = 0;

  while (i < len) {
    if (xml[i] !== '<') {
      const nextLt = xml.indexOf('<', i);
      const end = nextLt === -1 ? len : nextLt;
      const textChunk = xml.slice(i, end);
      i = end;

      if (stack.length === 0) {
        if (textChunk.trim().length > 0) {
          throw new Error(
            rootOpened
              ? `JUnit XML contains unexpected trailing content after root element: "${textChunk.trim().slice(0, 40)}".`
              : `JUnit XML contains unexpected content before root element: "${textChunk.trim().slice(0, 40)}".`,
          );
        }
        continue;
      }

      if (textChunk.includes(']]>')) {
        throw new Error('JUnit XML text node contains forbidden "]]>" sequence.');
      }
      decodedTexts.push(validateAndDecodeXmlText(textChunk, 'text node'));
      continue;
    }

    // 1. Optional <?xml ...?> prolog declaration (only allowed once at document start)
    if (xml.startsWith('<?xml', i) && (isXmlWhitespace(xml[i + 5]) || xml.startsWith('?>', i + 5))) {
      if (seenXmlDecl || rootOpened || seenComment) {
        throw new Error('JUnit XML declaration <?xml ...?> is only valid once at the start of the document.');
      }
      const closeIdx = xml.indexOf('?>', i + 5);
      if (closeIdx === -1) {
        throw new Error('JUnit XML contains an unterminated <?xml declaration.');
      }
      seenXmlDecl = true;
      i = closeIdx + 2;
      continue;
    }

    if (xml.startsWith('<?', i)) {
      throw new Error(`JUnit XML contains unsupported or malformed processing instruction at offset ${i}.`);
    }

    // 2. XML Comments <!-- ... -->
    if (xml.startsWith('<!--', i)) {
      const closeIdx = xml.indexOf('-->', i + 4);
      if (closeIdx === -1) {
        throw new Error('JUnit XML contains an unterminated comment.');
      }
      const commentBody = xml.slice(i + 4, closeIdx);
      if (commentBody.includes('--')) {
        throw new Error('JUnit XML comment must not contain "--" inside comment body.');
      }
      seenComment = true;
      i = closeIdx + 3;
      continue;
    }

    // 3. CDATA Sections <![CDATA[ ... ]]>
    if (xml.startsWith('<![CDATA[', i)) {
      if (stack.length === 0) {
        throw new Error('JUnit XML CDATA section is not allowed outside the root element.');
      }
      const closeIdx = xml.indexOf(']]>', i + 9);
      if (closeIdx === -1) {
        throw new Error('JUnit XML contains an unterminated CDATA section.');
      }
      decodedTexts.push(xml.slice(i + 9, closeIdx));
      i = closeIdx + 3;
      continue;
    }

    if (xml.startsWith('<!', i)) {
      throw new Error(`JUnit XML contains unsupported or malformed "<!" construct at offset ${i}.`);
    }

    // 4. Closing tag </name>
    if (xml.startsWith('</', i)) {
      i += 2;
      const nameMatch = XML_NAME_REGEX.exec(xml.slice(i));
      if (!nameMatch) {
        throw new Error(`JUnit XML contains a malformed closing tag at offset ${i - 2}.`);
      }
      const closeName = nameMatch[0];
      i += closeName.length;
      while (i < len && isXmlWhitespace(xml[i])) {
        i += 1;
      }
      if (xml[i] !== '>') {
        throw new Error(`JUnit XML closing tag </${closeName}> is missing ">".`);
      }
      i += 1;

      if (stack.length === 0) {
        throw new Error(`JUnit XML has unexpected closing tag </${closeName}> with no open element.`);
      }
      const expectedOpen = stack.pop();
      if (expectedOpen !== closeName) {
        throw new Error(
          `JUnit XML has mismatched closing tag </${closeName}> (expected </${expectedOpen}>).`,
        );
      }
      if (stack.length === 0) {
        rootClosed = true;
      }
      continue;
    }

    // 5. Opening or self-closing tag <name attr="val" ... />
    const tagStartOffset = i;
    i += 1;
    const tagMatch = XML_NAME_REGEX.exec(xml.slice(i));
    if (!tagMatch) {
      throw new Error(
        `JUnit XML contains an unescaped "<" or invalid element name at offset ${tagStartOffset}.`,
      );
    }
    const tagName = tagMatch[0];
    i += tagName.length;

    if (FORBIDDEN_JUNIT_HTML_TAGS.has(tagName.toLowerCase())) {
      throw new Error(
        `JUnit XML contains an unescaped HTML/XSS element <${tagName}> at offset ${tagStartOffset}.`,
      );
    }

    if (rootClosed) {
      throw new Error(
        `JUnit XML contains unexpected element <${tagName}> after root element closed.`,
      );
    }
    if (!rootOpened) {
      if (tagName !== 'testsuite' && tagName !== 'testsuites') {
        throw new Error(
          `JUnit XML root element must be <testsuite> or <testsuites> (got <${tagName}>).`,
        );
      }
      rootOpened = true;
    }

    const seenAttrs = new Set<string>();
    let selfClosing = false;
    let tagClosed = false;

    while (i < len) {
      const wsStart = i;
      while (i < len && isXmlWhitespace(xml[i])) {
        i += 1;
      }
      const hadWhitespace = i > wsStart;

      if (xml[i] === '>') {
        i += 1;
        tagClosed = true;
        break;
      }
      if (xml[i] === '/' && xml[i + 1] === '>') {
        i += 2;
        selfClosing = true;
        tagClosed = true;
        break;
      }
      if (!hadWhitespace) {
        throw new Error(
          `JUnit XML element <${tagName}> is missing whitespace before attribute at offset ${i}.`,
        );
      }

      const attrMatch = XML_NAME_REGEX.exec(xml.slice(i));
      if (!attrMatch) {
        throw new Error(
          `JUnit XML element <${tagName}> has malformed attribute at offset ${i}.`,
        );
      }
      const attrName = attrMatch[0];
      if (seenAttrs.has(attrName)) {
        throw new Error(
          `JUnit XML element <${tagName}> has duplicate attribute "${attrName}".`,
        );
      }
      seenAttrs.add(attrName);
      i += attrName.length;

      while (i < len && isXmlWhitespace(xml[i])) {
        i += 1;
      }
      if (xml[i] !== '=') {
        throw new Error(
          `JUnit XML attribute "${attrName}" on <${tagName}> is missing "=".`,
        );
      }
      i += 1;
      while (i < len && isXmlWhitespace(xml[i])) {
        i += 1;
      }

      const quote = xml[i];
      if (quote !== '"' && quote !== "'") {
        throw new Error(
          `JUnit XML attribute "${attrName}" on <${tagName}> must have a quoted value.`,
        );
      }
      i += 1;
      const valStart = i;
      while (i < len && xml[i] !== quote) {
        if (xml[i] === '<') {
          throw new Error(
            `JUnit XML attribute "${attrName}" on <${tagName}> contains an unescaped "<".`,
          );
        }
        i += 1;
      }
      if (i >= len) {
        throw new Error(
          `JUnit XML attribute "${attrName}" on <${tagName}> has an unterminated quoted value.`,
        );
      }
      const rawAttrVal = xml.slice(valStart, i);
      decodedTexts.push(
        validateAndDecodeXmlText(rawAttrVal, `attribute "${attrName}" on <${tagName}>`),
      );
      i += 1;
    }

    if (!tagClosed) {
      throw new Error(`JUnit XML contains an unterminated tag <${tagName}>.`);
    }

    if (tagName === 'testsuite') testsuiteCount += 1;
    else if (tagName === 'testcase') testcaseCount += 1;
    else if (tagName === 'failure') failureCount += 1;

    if (!selfClosing) {
      stack.push(tagName);
    } else if (stack.length === 0) {
      rootClosed = true;
    }
  }

  if (stack.length > 0) {
    throw new Error(
      `JUnit XML has unclosed element(s): ${stack.map((t) => `<${t}>`).join(', ')}.`,
    );
  }
  if (!rootOpened) {
    throw new Error('JUnit XML contains no root element.');
  }
  if (testsuiteCount < 1) {
    throw new Error('JUnit XML must contain at least one <testsuite> element.');
  }

  if (options?.minFailures !== undefined && failureCount < options.minFailures) {
    throw new Error(
      `Expected at least ${options.minFailures} JUnit <failure> element(s), found ${failureCount}.`,
    );
  }

  if (
    options?.expectedTool &&
    !xml.toLowerCase().includes(options.expectedTool.toLowerCase())
  ) {
    throw new Error(
      `Expected JUnit XML to identify tool "${options.expectedTool}".`,
    );
  }

  if (options?.forbiddenSecrets && options.forbiddenSecrets.length > 0) {
    for (const secret of options.forbiddenSecrets) {
      if (!secret) continue;
      if (
        rawXml.includes(secret) ||
        decodedTexts.some((chunk) => chunk.includes(secret))
      ) {
        throw new Error(
          `JUnit XML output leaked raw forbidden secret substring (len=${secret.length}).`,
        );
      }
    }
  }

  return {
    xml,
    testsuiteCount,
    testcaseCount,
    failureCount,
  };
}

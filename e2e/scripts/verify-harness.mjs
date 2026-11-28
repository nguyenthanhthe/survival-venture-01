import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { runScopedTypecheck } from './typecheck-scoped.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const E2E_ROOT = path.resolve(SCRIPT_DIR, '..');
const PLAYWRIGHT_BIN = path.join(E2E_ROOT, 'node_modules/.bin/playwright');
const TSC_BIN = path.join(E2E_ROOT, 'node_modules/.bin/tsc');

const ALL_RT_FEATURES = Array.from({ length: 13 }, (_, i) => `RT-${String(i + 1).padStart(2, '0')}`);
const ALL_PG_FEATURES = Array.from({ length: 13 }, (_, i) => `PG-${String(i + 1).padStart(2, '0')}`);
const ALL_PL_FEATURES = Array.from({ length: 6 }, (_, i) => `PL-${String(i + 1).padStart(2, '0')}`);
const ALL_32_FEATURES = [...ALL_RT_FEATURES, ...ALL_PG_FEATURES, ...ALL_PL_FEATURES];

const FORBIDDEN_IMPORT_PATTERNS = [/(^|\/)packages\//, /(^|\/)apps\//, /^@suite\//];
const FORBIDDEN_TEST_MODIFIERS = new Set(['skip', 'fixme', 'only', 'fail']);
const PLACEHOLDER_WORD_REGEX = /(EXAMPLE|DUMMY|FAKE|TEST|SAMPLE|PLACEHOLDER|YOUR_)/i;

function assert(condition, message) {
  if (!condition) {
    throw new Error(`Assertion failed: ${message}`);
  }
}

/**
 * Sends a raw HTTP GET preserving unnormalized request-line segments like `%2e%2e`
 * (WHATWG fetch() normalizes dot-segments client-side before sending on the wire).
 */
function rawHttpGet(port, rawPath) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port, path: rawPath, method: 'GET' },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.on('error', reject);
    req.end();
  });
}

function parseCliArgs(rawArgs) {
  const args = rawArgs.filter((a) => a !== '--');
  let mode = null;
  let scope = null;

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--mode') {
      const val = args[i + 1];
      if (!val || val.startsWith('-')) {
        return { error: 'Missing value for --mode (expected: infra | full)' };
      }
      mode = val;
      i += 1;
    } else if (arg.startsWith('--mode=')) {
      mode = arg.slice('--mode='.length);
    } else if (arg === '--scope') {
      const val = args[i + 1];
      if (!val || val.startsWith('-')) {
        return { error: 'Missing value for --scope (expected: rt | pg | pl | t34)' };
      }
      scope = val;
      i += 1;
    } else if (arg.startsWith('--scope=')) {
      scope = arg.slice('--scope='.length);
    } else {
      return { error: `Unknown argument: ${arg}` };
    }
  }

  if (mode !== null && scope !== null) {
    return { error: 'Conflicting flags: cannot specify both --mode and --scope.' };
  }

  if (mode !== null && mode !== 'infra' && mode !== 'full') {
    return { error: `Invalid --mode "${mode}": expected "infra" or "full".` };
  }

  if (scope !== null && !['rt', 'pg', 'pl', 't34'].includes(scope)) {
    return { error: `Invalid --scope "${scope}": expected "rt", "pg", "pl", or "t34".` };
  }

  if (mode === null && scope === null) {
    mode = 'full';
  }

  return { mode, scope };
}

function resolveBrowserExecutablePath() {
  if (process.env.E2E_USE_PLAYWRIGHT_CHROMIUM === '1') {
    return undefined;
  }
  const envPath = process.env.CHROME_EXECUTABLE?.trim();
  if (envPath && fs.existsSync(envPath)) {
    return envPath;
  }
  if (fs.existsSync('/usr/bin/google-chrome')) {
    return '/usr/bin/google-chrome';
  }
  return undefined;
}

function walkFiles(dir, predicate) {
  if (!fs.existsSync(dir)) return [];
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === 'test-results' || entry.name === 'playwright-report') {
      continue;
    }
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkFiles(full, predicate));
    } else if (entry.isFile() && predicate(full)) {
      results.push(full);
    }
  }
  return results.sort();
}

function resolveScopedSpecFiles(mode, scope) {
  const testsRoot = path.join(E2E_ROOT, 'tests');
  if (mode === 'infra') {
    return [];
  }
  const allSpecs = walkFiles(testsRoot, (f) => f.endsWith('.spec.ts'));
  if (mode === 'full') {
    return allSpecs;
  }
  if (scope === 'rt' || scope === 'pg' || scope === 'pl') {
    return allSpecs.filter((f) => {
      const rel = path.relative(testsRoot, f).replace(/\\/g, '/');
      return (
        (rel.startsWith(`tier1/${scope}-`) || rel.startsWith(`tier2/${scope}-`)) &&
        rel.endsWith('.spec.ts')
      );
    });
  }
  if (scope === 't34') {
    return allSpecs.filter((f) => {
      const rel = path.relative(testsRoot, f).replace(/\\/g, '/');
      return rel.startsWith('tier3/') || rel.startsWith('tier4/');
    });
  }
  return [];
}

function spawnStaticServer(envOverrides, activeServers) {
  const scriptPath = path.join(SCRIPT_DIR, 'serve-static.mjs');
  const child = spawn(process.execPath, [scriptPath], {
    cwd: E2E_ROOT,
    env: {
      ...process.env,
      ...envOverrides,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  activeServers.add(child);

  return new Promise((resolve, reject) => {
    let stdoutBuf = '';
    let stderrBuf = '';
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        reject(new Error(`Timed out waiting for serve-static.mjs ready line. stderr=${stderrBuf}`));
      }
    }, 5_000);

    child.stdout.on('data', (chunk) => {
      stdoutBuf += chunk.toString('utf8');
      const lines = stdoutBuf.split('\n');
      stdoutBuf = lines.pop() ?? '';
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          const parsed = JSON.parse(trimmed);
          if (parsed && parsed.ready === true && typeof parsed.port === 'number' && parsed.port > 0) {
            settled = true;
            clearTimeout(timer);
            resolve({ child, info: parsed });
            return;
          }
        } catch {
          // Ignore non-JSON lines if any.
        }
      }
    });

    child.stderr.on('data', (chunk) => {
      stderrBuf += chunk.toString('utf8');
    });

    child.once('exit', (code, signal) => {
      activeServers.delete(child);
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(
          new Error(
            `serve-static.mjs exited prematurely (code=${code}, signal=${signal}): ${stderrBuf}`,
          ),
        );
      }
    });
  });
}

async function stopServer(child, activeServers) {
  if (!child || child.exitCode !== null || child.killed) {
    activeServers.delete(child);
    return;
  }
  await new Promise((resolve) => {
    const forceTimer = setTimeout(() => {
      try {
        child.kill('SIGKILL');
      } catch {
        // Ignore already dead process.
      }
    }, 3_000);
    forceTimer.unref();

    child.once('exit', () => {
      clearTimeout(forceTimer);
      activeServers.delete(child);
      resolve();
    });
    try {
      child.kill('SIGTERM');
    } catch {
      clearTimeout(forceTimer);
      activeServers.delete(child);
      resolve();
    }
  });
}

async function stopAllServers(activeServers) {
  const servers = [...activeServers];
  await Promise.all(servers.map((s) => stopServer(s, activeServers)));
}

function buildMockStaticSite(tmpDir) {
  fs.mkdirSync(path.join(tmpDir, 'redactrail'), { recursive: true });
  fs.mkdirSync(path.join(tmpDir, 'assets'), { recursive: true });

  fs.writeFileSync(
    path.join(tmpDir, 'index.html'),
    '<!doctype html><html><head><title>Mock Home</title></head><body><main id="mock-home">Home OK</main><script src="./assets/app.js"></script></body></html>',
    'utf8',
  );
  fs.writeFileSync(
    path.join(tmpDir, 'redactrail/index.html'),
    '<!doctype html><html><head><title>Mock RedacTrail</title></head><body><main id="mock-rt">RedacTrail Ready</main><script src="../assets/app.js"></script></body></html>',
    'utf8',
  );
  fs.writeFileSync(
    path.join(tmpDir, '404.html'),
    '<!doctype html><html><head><title>404</title></head><body><main id="mock-404">Custom 404 Page</main></body></html>',
    'utf8',
  );
  fs.writeFileSync(
    path.join(tmpDir, 'assets/app.js'),
    "document.documentElement.dataset.mockAppLoaded = 'true';\n",
    'utf8',
  );
  fs.writeFileSync(
    path.join(tmpDir, 'assets/style.css'),
    'body { margin: 0; }\n',
    'utf8',
  );
  // Mock interactive page for Check 2 empirical browser verification of
  // assertProActionGated (B1/D2) and activateDemoLicense/activateLicenseKey (B2).
  fs.mkdirSync(path.join(tmpDir, 'pro-gate-mock'), { recursive: true });
  fs.writeFileSync(
    path.join(tmpDir, 'pro-gate-mock/index.html'),
    [
      '<!doctype html><html><head><title>Pro Gate Mock</title></head><body>',
      '<div aria-live="polite" id="status-live">Status ready</div>',
      '<p id="static-pro-label">Requires Pro license</p>',
      '<button type="button" data-testid="license-status-btn">License</button>',
      '<button type="button" data-testid="rt-export-sarif-btn">Ungated Async Download</button>',
      '<button type="button" data-testid="rt-export-junit-btn">Notice Plus Delayed Download</button>',
      '<button type="button" data-testid="rt-export-receipt-btn">Genuinely Gated</button>',
      '<div data-testid="license-modal" role="dialog" style="display:none">',
      '  <input data-testid="license-key-input" type="text" value="" />',
      '  <button type="button" data-testid="license-activate-btn">Activate</button>',
      '  <button type="button" data-testid="license-demo-btn">Demo</button>',
      '  <button type="button" data-testid="license-clear-btn">Clear</button>',
      '  <div data-testid="license-feedback"></div>',
      '  <button type="button" aria-label="Close">Close</button>',
      '</div>',
      '<div id="alert-host"></div>',
      '<script>',
      'const DEMO_KEY = "ZS1.eyJ2IjoxLCJpc3MiOiJzdXJ2aXZhbC12ZW50dXJlLTAxIiwicHJvZCI6InN1aXRlIiwidGllciI6InBybyJ9.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";',
      'const modal = document.querySelector("[data-testid=license-modal]");',
      'const keyInput = document.querySelector("[data-testid=license-key-input]");',
      'const fb = document.querySelector("[data-testid=license-feedback]");',
      'const alertHost = document.getElementById("alert-host");',
      'const triggerBlobDownload = (name) => {',
      '  const url = URL.createObjectURL(new Blob(["leaked-export"], { type: "text/plain" }));',
      '  const a = document.createElement("a");',
      '  a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();',
      '  setTimeout(() => URL.revokeObjectURL(url), 500);',
      '};',
      'const openModal = () => { modal.style.display = "block"; };',
      'const closeModal = () => { modal.style.display = "none"; if (!window.__keepFeedbackOnClose) fb.textContent = ""; };',
      'document.querySelector("[data-testid=license-status-btn]").addEventListener("click", () => {',
      '  if (modal.style.display === "none") openModal(); else closeModal();',
      '});',
      'document.querySelector("button[aria-label=Close]").addEventListener("click", closeModal);',
      'document.addEventListener("keydown", (e) => { if (e.key === "Escape" && modal.style.display !== "none") closeModal(); });',
      'document.querySelector("[data-testid=rt-export-sarif-btn]").addEventListener("click", () => {',
      '  setTimeout(() => triggerBlobDownload("ungated.sarif"), 80);',
      '});',
      'document.querySelector("[data-testid=rt-export-junit-btn]").addEventListener("click", () => {',
      '  alertHost.innerHTML = "<div role=\\"alert\\">Pro license required</div>";',
      '  setTimeout(() => triggerBlobDownload("leaked.xml"), 120);',
      '});',
      'document.querySelector("[data-testid=rt-export-receipt-btn]").addEventListener("click", () => {',
      '  openModal();',
      '});',
      'document.querySelector("[data-testid=license-activate-btn]").addEventListener("click", () => {',
      '  const val = keyInput.value.trim();',
      '  setTimeout(() => {',
      '    if (val === DEMO_KEY) {',
      '      localStorage.setItem("zeroegress_license", DEMO_KEY);',
      '      fb.textContent = "Pro license activated";',
      '    } else {',
      '      fb.textContent = "Invalid signature";',
      '    }',
      '  }, 60);',
      '});',
      'document.querySelector("[data-testid=license-demo-btn]").addEventListener("click", () => {',
      '  if (window.__demoFillOnly) {',
      '    keyInput.value = DEMO_KEY;',
      '    return;',
      '  }',
      '  setTimeout(() => {',
      '    localStorage.setItem("zeroegress_license", DEMO_KEY);',
      '    fb.textContent = "Demo Pro activated";',
      '  }, 60);',
      '});',
      'document.querySelector("[data-testid=license-clear-btn]").addEventListener("click", () => {',
      '  localStorage.removeItem("zeroegress_license");',
      '  keyInput.value = "";',
      '  fb.textContent = "License cleared";',
      '});',
      '</script></body></html>',
    ].join('\n'),
    'utf8',
  );
  // Create symlink escaping static root to verify Layer-3 symlink 403 guard.
  fs.symlinkSync('/etc/passwd', path.join(tmpDir, 'escape-link'));
}

// ============================================================================
// Check 0: node --check syntax check on scripts/*.mjs
// ============================================================================
function runScriptSyntaxChecks() {
  const scripts = [
    path.join(SCRIPT_DIR, 'serve-static.mjs'),
    path.join(SCRIPT_DIR, 'typecheck-scoped.mjs'),
    path.join(SCRIPT_DIR, 'verify-harness.mjs'),
  ];
  for (const script of scripts) {
    const res = spawnSync(process.execPath, ['--check', script], {
      cwd: E2E_ROOT,
      encoding: 'utf8',
    });
    assert(
      res.status === 0,
      `node --check failed on ${path.basename(script)}: ${res.stderr}`,
    );
  }
  console.log('[verify-harness] PASS Check 0: node --check on 3 ESM scripts');
}

// ============================================================================
// Check 1 & 2: Static Server /survival-venture-01/ Smoke + Real Chromium Zero-Egress
// ============================================================================
async function runSubpathServerAndBrowserSmoke(tmpDir, activeServers) {
  const { child, info } = await spawnStaticServer(
    {
      E2E_HOST: '127.0.0.1',
      E2E_PORT: '0',
      E2E_BASE_PATH: '/survival-venture-01/',
      E2E_STATIC_DIR: tmpDir,
    },
    activeServers,
  );

  try {
    const base = `http://127.0.0.1:${info.port}`;
    assert(info.basePath === '/survival-venture-01/', `Unexpected basePath: ${info.basePath}`);

    const rHome = await fetch(`${base}/survival-venture-01/`, { redirect: 'manual' });
    assert(rHome.status === 200, `GET /survival-venture-01/ expected 200, got ${rHome.status}`);
    assert(
      (rHome.headers.get('content-type') ?? '').includes('text/html'),
      'Expected text/html for /survival-venture-01/',
    );
    assert(
      rHome.headers.get('content-security-policy') === null,
      'serve-static.mjs MUST NOT inject a synthetic Content-Security-Policy header',
    );
    assert((await rHome.text()).includes('Home OK'), 'Expected Home OK body');

    const rMountRedirect = await fetch(`${base}/survival-venture-01`, { redirect: 'manual' });
    assert(rMountRedirect.status === 301, `GET /survival-venture-01 expected 301, got ${rMountRedirect.status}`);
    assert(
      rMountRedirect.headers.get('location') === '/survival-venture-01/',
      `Expected Location /survival-venture-01/, got ${rMountRedirect.headers.get('location')}`,
    );

    const rRt = await fetch(`${base}/survival-venture-01/redactrail/`, { redirect: 'manual' });
    assert(rRt.status === 200, `GET /survival-venture-01/redactrail/ expected 200, got ${rRt.status}`);
    assert((await rRt.text()).includes('RedacTrail Ready'), 'Expected RedacTrail Ready body');

    const rRtNoSlash = await fetch(`${base}/survival-venture-01/redactrail`, { redirect: 'manual' });
    assert(rRtNoSlash.status === 301, `GET /survival-venture-01/redactrail expected 301, got ${rRtNoSlash.status}`);
    assert(
      rRtNoSlash.headers.get('location') === '/survival-venture-01/redactrail/',
      `Expected Location /survival-venture-01/redactrail/, got ${rRtNoSlash.headers.get('location')}`,
    );

    const rRtQuery = await fetch(`${base}/survival-venture-01/redactrail?sample=har`, { redirect: 'manual' });
    assert(rRtQuery.status === 301, `GET /survival-venture-01/redactrail?sample=har expected 301, got ${rRtQuery.status}`);
    assert(
      rRtQuery.headers.get('location') === '/survival-venture-01/redactrail/?sample=har',
      `Expected query-preserving Location, got ${rRtQuery.headers.get('location')}`,
    );

    const rJs = await fetch(`${base}/survival-venture-01/assets/app.js`, { redirect: 'manual' });
    assert(rJs.status === 200, `GET app.js expected 200, got ${rJs.status}`);
    assert(
      (rJs.headers.get('content-type') ?? '').includes('javascript'),
      `Expected javascript MIME for app.js, got ${rJs.headers.get('content-type')}`,
    );

    // Outside mount -> plain 404 (NOT custom 404.html)
    for (const outsidePath of ['/', '/redactrail/', '/survival-venture-01-evil/']) {
      const rOut = await fetch(`${base}${outsidePath}`, { redirect: 'manual' });
      const body = await rOut.text();
      assert(rOut.status === 404, `GET ${outsidePath} expected 404, got ${rOut.status}`);
      assert(
        !body.includes('Custom 404 Page'),
        `Outside-mount ${outsidePath} must return plain 404, not mount 404.html`,
      );
    }

    // Inside mount nonexistent -> custom 404.html with status 404
    const r404 = await fetch(`${base}/survival-venture-01/nonexistent`, { redirect: 'manual' });
    assert(r404.status === 404, `GET nonexistent expected 404, got ${r404.status}`);
    assert((await r404.text()).includes('Custom 404 Page'), 'Expected Custom 404 Page body');

    // Path traversal (raw wire %2e%2e & backslash) & symlink escape -> 403
    const rTrav = await rawHttpGet(info.port, '/survival-venture-01/%2e%2e/%2e%2e/etc/passwd');
    assert(rTrav.status === 403, `Traversal probe expected 403, got ${rTrav.status}`);
    const rBackslash = await rawHttpGet(info.port, '/survival-venture-01/..%5c..%5cetc/passwd');
    assert(rBackslash.status === 403, `Backslash traversal probe expected 403, got ${rBackslash.status}`);
    const rSymlink = await fetch(`${base}/survival-venture-01/escape-link`, {
      redirect: 'manual',
    });
    assert(rSymlink.status === 403, `Symlink escape probe expected 403, got ${rSymlink.status}`);

    // HEAD & POST
    const rHead = await fetch(`${base}/survival-venture-01/`, { method: 'HEAD', redirect: 'manual' });
    assert(rHead.status === 200, `HEAD expected 200, got ${rHead.status}`);
    assert((await rHead.text()) === '', 'HEAD must return empty body');

    const rPost = await fetch(`${base}/survival-venture-01/`, { method: 'POST', redirect: 'manual' });
    assert(rPost.status === 405, `POST expected 405, got ${rPost.status}`);
    assert((rPost.headers.get('allow') ?? '').includes('GET'), 'POST 405 must include Allow header');

    console.log('[verify-harness] PASS Check 1: Static server /survival-venture-01/ mount smoke (15 assertions)');

    // Check 2: Real Playwright Chromium + Direct Import of ../helpers/zero-egress.ts
    const zeroEgressMod = await import('../helpers/zero-egress.ts');
    const {
      SUITE_ROUTES,
      TEST_IDS,
      isAllowedEgressUrl,
      createZeroEgressGuard,
      normalizeBasePath,
      resolveRoutePath,
      routeUrl,
      assertProActionGated,
      activateDemoLicense,
      activateLicenseKey,
      clearLicense,
    } = zeroEgressMod;

    assert(SUITE_ROUTES.length === 11, `Expected 11 SUITE_ROUTES, got ${SUITE_ROUTES.length}`);
    assert(Object.keys(TEST_IDS).length === 76, `Expected 76 TEST_IDS keys, got ${Object.keys(TEST_IDS).length}`);
    assert(new Set(Object.values(TEST_IDS)).size === 76, 'TEST_IDS values must be 76 unique anchors');
    assert(routeUrl === resolveRoutePath, 'routeUrl must alias resolveRoutePath');
    assert(normalizeBasePath('') === '/', 'normalizeBasePath("") must be "/"');
    assert(resolveRoutePath('/redactrail/', '/survival-venture-01/') === '/survival-venture-01/redactrail/', 'resolveRoutePath subpath failed');
    assert(resolveRoutePath('/', '/') === '/', 'resolveRoutePath root failed');

    // Unit-check isAllowedEgressUrl edge cases (including blob: inner-origin validation)
    const shouldAllow = [
      `http://127.0.0.1:${info.port}/survival-venture-01/`,
      'http://localhost:4173/',
      'http://[::1]:4173/redactrail/',
      'data:text/plain;base64,SGk=',
      `blob:http://127.0.0.1:${info.port}/1234-5678`,
      'blob:http://localhost:4173/1234-5678',
      'blob:http://[::1]:4173/1234-5678',
      'about:blank',
    ];
    for (const u of shouldAllow) {
      assert(isAllowedEgressUrl(u) === true, `Expected allowed URL: ${u}`);
    }
    const shouldBlock = [
      'https://127.0.0.1:4173/',
      'https://localhost:4173/',
      'http://localhost.evil.com/',
      'http://127.0.0.1.evil.com/',
      'http://127.0.0.1@evil.com/',
      'http://user:pass@127.0.0.1:4173/',
      'http://127.0.0.2:4173/',
      'http://0.0.0.0:4173/',
      'https://example.com/leak-probe',
      'blob:https://example.com/id',
      'blob:https://127.0.0.1:4173/id',
      'blob:null/id',
      'blob:data:text/plain,hi',
      'wss://example.com/ws',
      'ws://127.0.0.1:4173/ws',
      'file:///etc/passwd',
      '',
      'not-a-url',
    ];
    for (const u of shouldBlock) {
      assert(isAllowedEgressUrl(u) === false, `Expected blocked URL: ${u}`);
    }

    const { chromium } = await import('@playwright/test');
    const executablePath = resolveBrowserExecutablePath();
    const browser = await chromium.launch({
      headless: true,
      executablePath,
      args: ['--disable-dev-shm-usage'],
    });
    try {
      const context = await browser.newContext({ acceptDownloads: true });
      const guard = await createZeroEgressGuard(context);
      try {
        const page = await context.newPage();
        const pageErrors = [];
        page.on('pageerror', (err) => pageErrors.push(err));

        const navRes = await page.goto(`${base}/survival-venture-01/redactrail/`, {
          waitUntil: 'networkidle',
        });
        assert(navRes?.status() === 200, `Playwright goto expected 200, got ${navRes?.status()}`);
        const rtText = await page.locator('#mock-rt').innerText();
        assert(rtText.trim() === 'RedacTrail Ready', `Expected RedacTrail Ready, got "${rtText}"`);
        const appLoaded = await page.evaluate(
          () => document.documentElement.dataset.mockAppLoaded,
        );
        assert(appLoaded === 'true', 'Expected mockAppLoaded === "true"');
        assert(pageErrors.length === 0, `Unexpected pageErrors: ${pageErrors.map((e) => e.message).join('; ')}`);
        assert(guard.violations.length === 0, `Unexpected initial egress violations: ${JSON.stringify(guard.violations)}`);

        // Localhost, data:, and blob: fetches must succeed with 0 violations
        const localOk = await page.evaluate(async () => {
          const cssRes = await fetch('/survival-venture-01/assets/style.css');
          const dataRes = await fetch('data:text/plain,zero-egress-ok');
          const blobUrl = URL.createObjectURL(new Blob(['blob-ok'], { type: 'text/plain' }));
          const blobRes = await fetch(blobUrl);
          URL.revokeObjectURL(blobUrl);
          return {
            cssStatus: cssRes.status,
            dataText: await dataRes.text(),
            blobText: await blobRes.text(),
          };
        });
        assert(localOk.cssStatus === 200, `Local CSS fetch expected 200, got ${localOk.cssStatus}`);
        assert(localOk.dataText === 'zero-egress-ok', 'data: fetch failed');
        assert(localOk.blobText === 'blob-ok', 'blob: fetch failed');
        assert(guard.violations.length === 0, 'Local/data/blob requests triggered false violation');

        // Trigger external HTTPS fetch AND external WSS WebSocket — BOTH must be blocked & recorded!
        const leakProbeResult = await page.evaluate(async () => {
          let fetchRejected = false;
          try {
            await fetch('https://example.com/leak-probe');
          } catch {
            fetchRejected = true;
          }

          const wsResult = await new Promise((resolve) => {
            const ws = new WebSocket('wss://example.com/ws');
            const timer = setTimeout(() => resolve({ opened: false, closedOrErrored: false }), 3000);
            ws.onopen = () => {
              clearTimeout(timer);
              ws.close();
              resolve({ opened: true, closedOrErrored: false });
            };
            ws.onerror = () => {
              clearTimeout(timer);
              resolve({ opened: false, closedOrErrored: true });
            };
            ws.onclose = () => {
              clearTimeout(timer);
              resolve({ opened: false, closedOrErrored: true });
            };
          });

          return { fetchRejected, wsResult };
        });

        assert(leakProbeResult.fetchRejected === true, 'External fetch(' + "'https://example.com/leak-probe'" + ') was NOT blocked');
        assert(
          leakProbeResult.wsResult.opened === false && leakProbeResult.wsResult.closedOrErrored === true,
          `External WebSocket was NOT blocked cleanly: ${JSON.stringify(leakProbeResult.wsResult)}`,
        );
        assert(
          guard.violations.some((v) => v.url.includes('https://example.com/leak-probe')),
          `guard.violations did not record blocked fetch: ${JSON.stringify(guard.violations)}`,
        );
        assert(
          guard.violations.some((v) => v.url.includes('wss://example.com/ws')),
          `guard.violations did not record blocked WebSocket: ${JSON.stringify(guard.violations)}`,
        );

        let threwBoth = false;
        try {
          guard.assertNoViolations('verify-harness-smoke');
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          threwBoth =
            msg.includes('https://example.com/leak-probe') &&
            msg.includes('wss://example.com/ws');
        }
        assert(threwBoth, 'guard.assertNoViolations() must throw listing both offending URLs');

        // Empirical regression tests in real Chromium for assertProActionGated (B1/D2)
        // and activateLicenseKey / activateDemoLicense stale-feedback async races (B2).
        guard.clear();
        const mockRes = await page.goto(`${base}/survival-venture-01/pro-gate-mock/`, {
          waitUntil: 'domcontentloaded',
        });
        assert(mockRes?.status() === 200, 'Mock pro-gate page expected HTTP 200');

        // 1. Ungated button with pre-existing [aria-live] + static Pro text + 80ms async Blob download MUST FAIL
        let ungatedCaught = false;
        try {
          await assertProActionGated(page, page.getByTestId(TEST_IDS.rtExportSarifBtn));
        } catch {
          ungatedCaught = true;
        }
        assert(
          ungatedCaught,
          'assertProActionGated MUST fail on ungated button with pre-existing [aria-live] and 80ms async download',
        );

        // 2. Buggy button that displays [role="alert"] Pro notice AND fires 120ms async download MUST FAIL
        let noticePlusDownloadCaught = false;
        try {
          await assertProActionGated(page, page.getByTestId(TEST_IDS.rtExportJunitBtn));
        } catch {
          noticePlusDownloadCaught = true;
        }
        assert(
          noticePlusDownloadCaught,
          'assertProActionGated MUST fail when a delayed 120ms async download fires alongside a Pro notice',
        );

        // 3. Genuinely gated button opening license-modal with 0 downloads MUST PASS
        await assertProActionGated(page, page.getByTestId(TEST_IDS.rtExportReceiptBtn));

        // 4. Stale-feedback async race: negative -> demo one-click -> clear -> negative -> demo fill-only -> consecutive negatives
        const neg1 = await activateLicenseKey(page, 'ZS1.tampered.sig');
        assert(
          neg1.feedbackText === 'Invalid signature',
          `Expected initial invalid feedback, got "${neg1.feedbackText}"`,
        );
        const demoOneClick = await activateDemoLicense(page);
        assert(
          demoOneClick.feedbackText === 'Demo Pro activated' &&
            Boolean(demoOneClick.key?.startsWith('ZS1.')),
          `activateDemoLicense (one-click after stale error) failed: ${JSON.stringify(demoOneClick)}`,
        );

        await clearLicense(page);
        await page.evaluate(() => {
          window.__demoFillOnly = true;
        });
        const neg2 = await activateLicenseKey(page, 'ZS1.tampered2.sig');
        assert(
          neg2.feedbackText === 'Invalid signature',
          `Expected second invalid feedback, got "${neg2.feedbackText}"`,
        );
        const demoFillOnly = await activateDemoLicense(page);
        assert(
          demoFillOnly.feedbackText === 'Pro license activated' &&
            Boolean(demoFillOnly.key?.startsWith('ZS1.')),
          `activateDemoLicense (fill-only after stale error) failed: ${JSON.stringify(demoFillOnly)}`,
        );

        // Consecutive identical-error negative attempts when parent state keeps feedback on close
        await clearLicense(page);
        await page.evaluate(() => {
          window.__keepFeedbackOnClose = true;
        });
        const negA = await activateLicenseKey(page, 'ZS1.badA.sig');
        const negB = await activateLicenseKey(page, 'ZS1.badB.sig');
        assert(
          negA.feedbackText === 'Invalid signature' && negB.feedbackText === 'Invalid signature',
          'Consecutive identical-error activateLicenseKey calls failed',
        );
        const posAfterStale = await activateLicenseKey(
          page,
          demoOneClick.key ?? '',
        );
        assert(
          posAfterStale.feedbackText === 'Pro license activated',
          `activateLicenseKey(validKey) after stale error failed: ${JSON.stringify(posAfterStale)}`,
        );
        guard.assertNoViolations('pro-gate-and-license-mock');
      } finally {
        await guard.dispose();
        await context.close();
      }
    } finally {
      await browser.close();
    }

    console.log(
      `[verify-harness] PASS Check 2: Real Playwright Chromium (${executablePath ?? 'playwright-chromium'}) + zero-egress + Pro-gate & license race regressions verified`,
    );
    return new Set(Object.values(TEST_IDS));
  } finally {
    await stopServer(child, activeServers);
  }
}

// ============================================================================
// Check 3: Commercial Root Mount (E2E_BASE_PATH=/) Smoke
// ============================================================================
async function runCommercialRootServerSmoke(tmpDir, activeServers) {
  const { child, info } = await spawnStaticServer(
    {
      E2E_HOST: '',
      E2E_PORT: '0',
      E2E_BASE_PATH: '/',
      E2E_STATIC_DIR: tmpDir,
    },
    activeServers,
  );
  try {
    assert(
      info.host === '127.0.0.1',
      `Empty E2E_HOST="" must default to 127.0.0.1, got "${info.host}"`,
    );
    const base = `http://127.0.0.1:${info.port}`;
    assert(info.basePath === '/', `Expected commercial basePath '/', got ${info.basePath}`);

    const rHome = await fetch(`${base}/`, { redirect: 'manual' });
    assert(rHome.status === 200 && (await rHome.text()).includes('Home OK'), 'Commercial GET / failed');

    const rRt = await fetch(`${base}/redactrail/`, { redirect: 'manual' });
    assert(rRt.status === 200 && (await rRt.text()).includes('RedacTrail Ready'), 'Commercial GET /redactrail/ failed');

    const rRtRedir = await fetch(`${base}/redactrail`, { redirect: 'manual' });
    assert(
      rRtRedir.status === 301 && rRtRedir.headers.get('location') === '/redactrail/',
      `Commercial GET /redactrail expected 301 -> /redactrail/, got ${rRtRedir.status} -> ${rRtRedir.headers.get('location')}`,
    );

    const r404 = await fetch(`${base}/nonexistent`, { redirect: 'manual' });
    assert(r404.status === 404 && (await r404.text()).includes('Custom 404 Page'), 'Commercial custom 404 failed');

    const rTrav = await rawHttpGet(info.port, '/%2e%2e/etc/passwd');
    assert(rTrav.status === 403, `Commercial traversal expected 403, got ${rTrav.status}`);

    console.log('[verify-harness] PASS Check 3: Commercial root mount (/) server smoke');
  } finally {
    await stopServer(child, activeServers);
  }
}

// ============================================================================
// Check 4: Direct Node 22 ESM Self-Tests of All Helper Modules
// ============================================================================
async function runHelperSelfTests() {
  // 4a. crypto-fixtures.ts
  const cryptoMod = await import('../helpers/crypto-fixtures.ts');
  const p256 = await cryptoMod.forgedP256Key();
  assert(p256.key.startsWith('ZS1.'), 'forgedP256Key must start with ZS1.');
  assert(
    (await cryptoMod.verifyTestLicenseLocally(p256.key, p256.publicJwk)).valid === true,
    'forgedP256Key failed local verification',
  );
  const p256TamperedPayload = cryptoMod.tamperLicensePayload(p256.key, (p) => ({
    ...p,
    seats: 999,
  }));
  assert(
    (await cryptoMod.verifyTestLicenseLocally(p256TamperedPayload, p256.publicJwk)).valid === false,
    'tamperLicensePayload(P-256) must fail verification',
  );
  const p256TamperedSig = cryptoMod.tamperLicenseSignature(p256.key, 5);
  assert(
    (await cryptoMod.verifyTestLicenseLocally(p256TamperedSig, p256.publicJwk)).valid === false,
    'tamperLicenseSignature(P-256) must fail verification',
  );

  const ed = await cryptoMod.forgedEd25519Key();
  assert(ed.key.startsWith('ZS1E.'), 'forgedEd25519Key must start with ZS1E.');
  assert(
    (await cryptoMod.verifyTestLicenseLocally(ed.key, ed.publicJwk)).valid === true,
    'forgedEd25519Key failed local verification',
  );
  assert(
    (
      await cryptoMod.verifyTestLicenseLocally(
        cryptoMod.tamperLicensePayload(ed.key, (p) => ({ ...p, tier: 'team' })),
        ed.publicJwk,
      )
    ).valid === false,
    'tamperLicensePayload(Ed25519) must fail verification',
  );
  assert(
    (
      await cryptoMod.verifyTestLicenseLocally(
        cryptoMod.tamperLicenseSignature(ed.key, 12),
        ed.publicJwk,
      )
    ).valid === false,
    'tamperLicenseSignature(Ed25519) must fail verification',
  );

  const expKey = await cryptoMod.expiredLicenseKey('ES256');
  const expDecoded = cryptoMod.decodeLicenseKeyUnsafe(expKey);
  assert(
    typeof expDecoded.payload.exp === 'number' &&
      expDecoded.payload.exp < Math.floor(Date.now() / 1000),
    'expiredLicenseKey must have exp in the past',
  );
  const wrongProdKey = await cryptoMod.wrongProductLicenseKey('EdDSA', 'pipeguard');
  assert(
    cryptoMod.decodeLicenseKeyUnsafe(wrongProdKey).payload.prod === 'pipeguard',
    'wrongProductLicenseKey prod mismatch',
  );
  assert(cryptoMod.malformedLicenseKeys().length === 14, 'Expected 14 malformedLicenseKeys cases');
  assert(
    cryptoMod.sha256Hex('abc') ===
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    'sha256Hex("abc") mismatch',
  );

  // Full 600,000 PBKDF2 iterations + AES-256-GCM vault round-trip & failure checks
  const sampleEntries = { '[EMAIL_01]': 'alice.chen@acmecorp.io', '[IPV4_01]': '203.0.113.42' };
  const vault = await cryptoMod.buildSyntheticEncryptedVault(sampleEntries, 'Correct-Horse-42!');
  assert(vault.iterations === 600_000, 'Expected 600,000 PBKDF2 iterations');
  const decrypted = await cryptoMod.decryptSyntheticEncryptedVault(vault, 'Correct-Horse-42!');
  assert(
    decrypted['[EMAIL_01]'] === 'alice.chen@acmecorp.io' &&
      decrypted['[IPV4_01]'] === '203.0.113.42',
    'Encrypted vault decrypt round-trip mismatch',
  );
  let wrongPassFailed = false;
  try {
    await cryptoMod.decryptSyntheticEncryptedVault(vault, 'Wrong-Passphrase!');
  } catch {
    wrongPassFailed = true;
  }
  assert(wrongPassFailed, 'Wrong passphrase must fail AES-GCM decryption');

  const bitflippedVault = JSON.parse(
    cryptoMod.corruptVaultJson(JSON.stringify(vault), 'bitflip-ciphertext'),
  );
  let tamperDecryptFailed = false;
  try {
    await cryptoMod.decryptSyntheticEncryptedVault(bitflippedVault, 'Correct-Horse-42!');
  } catch {
    tamperDecryptFailed = true;
  }
  assert(tamperDecryptFailed, 'Bitflipped ciphertext must fail AES-GCM auth tag');

  // Regression tests: canonicalJsonStringify undefined array element + schema-agnostic corruptVaultJson
  assert(
    cryptoMod.canonicalJsonStringify([1, undefined, 2]) === '[1,null,2]',
    'canonicalJsonStringify must serialize undefined array elements as null',
  );
  const longDescVault = {
    description: 'D'.repeat(200),
    nested: {
      ct: vault.ciphertextB64,
      iv: vault.ivB64,
      salt: vault.saltB64,
      iterations: vault.iterations,
    },
  };
  const bitflippedNested = JSON.parse(
    cryptoMod.corruptVaultJson(JSON.stringify(longDescVault), 'bitflip-ciphertext'),
  );
  assert(
    bitflippedNested.description === longDescVault.description &&
      bitflippedNested.nested.ct !== longDescVault.nested.ct,
    'corruptVaultJson(bitflip-ciphertext) must prioritize ct over a 200-char description field',
  );
  let nestedTamperFailed = false;
  try {
    await cryptoMod.decryptSyntheticEncryptedVault(
      {
        ...vault,
        ciphertextB64: bitflippedNested.nested.ct,
      },
      'Correct-Horse-42!',
    );
  } catch {
    nestedTamperFailed = true;
  }
  assert(nestedTamperFailed, 'Bitflipped nested ct must fail AES-GCM decryption');

  const cryptoFirstVault = {
    ciphertext: vault.ciphertextB64,
    iv: vault.ivB64,
    salt: vault.saltB64,
    pbkdf2Iterations: vault.iterations,
    version: 1,
    algorithm: 'AES-256-GCM',
    exportedAt: '2026-11-27T00:00:00Z',
    tool: 'redactrail',
  };
  const strippedFirstHalf = JSON.parse(
    cryptoMod.corruptVaultJson(JSON.stringify(cryptoFirstVault), 'strip-fields'),
  );
  assert(
    !('ciphertext' in strippedFirstHalf) &&
      !('iv' in strippedFirstHalf) &&
      !('salt' in strippedFirstHalf),
    'corruptVaultJson(strip-fields) must strip crypto fields placed in the first half of object keys',
  );

  // Explicit Check 4 regression check for blob: origin validation
  const zeModCheck4 = await import('../helpers/zero-egress.ts');
  assert(
    zeModCheck4.isAllowedEgressUrl('blob:https://example.com/id') === false &&
      zeModCheck4.isAllowedEgressUrl('blob:http://127.0.0.1:4173/id') === true,
    'isAllowedEgressUrl must validate inner blob: origin',
  );

  // 4b. zip-fixtures.ts
  const zipMod = await import('../helpers/zip-fixtures.ts');
  assert(
    zipMod.crc32(Buffer.from('123456789')) === 0xcbf43926,
    'CRC-32 check vector failed',
  );
  const zipInput = {
    'café.txt': 'UTF-8 résumé secret line',
    'nested/app.env': 'APP_ENV=production\n',
    'empty.txt': '',
  };
  for (const compress of [false, true]) {
    const buf = zipMod.buildZip(zipInput, { compress });
    const parsed = zipMod.parseZip(buf);
    assert(parsed.size === 3, `ZIP round-trip (compress=${compress}) entry count mismatch`);
    assert(parsed.get('café.txt')?.toString('utf8') === zipInput['café.txt'], 'ZIP UTF-8 content mismatch');
    assert(parsed.get('nested/app.env')?.toString('utf8') === zipInput['nested/app.env'], 'ZIP nested content mismatch');
    assert(parsed.get('empty.txt')?.length === 0, 'ZIP empty file mismatch');
  }
  for (const kind of [
    'empty-bytes',
    'invalid-magic',
    'truncated-header',
    'truncated-data',
    'bad-crc',
    'random-garbage',
  ]) {
    let failed = false;
    try {
      zipMod.parseZip(zipMod.buildCorruptZip(kind));
    } catch {
      failed = true;
    }
    assert(failed, `buildCorruptZip("${kind}") should fail parseZip`);
  }
  const travZipMap = zipMod.parseZip(zipMod.buildPathTraversalZip());
  assert(travZipMap.has('../../evil.txt'), 'buildPathTraversalZip missing ../../evil.txt');

  // 4c. data-fixtures.ts
  const dataMod = await import('../helpers/data-fixtures.ts');
  for (const cc of Object.values(dataMod.PII_FIXTURES.creditCards.valid)) {
    assert(dataMod.luhnIsValid(cc) === true, `Valid CC failed Luhn: ${cc}`);
  }
  for (const cc of Object.values(dataMod.PII_FIXTURES.creditCards.invalid)) {
    assert(dataMod.luhnIsValid(cc) === false, `Invalid CC falsely passed Luhn: ${cc}`);
  }
  for (const iban of Object.values(dataMod.PII_FIXTURES.ibans.valid)) {
    assert(dataMod.ibanMod97IsValid(iban) === true, `Valid IBAN failed Mod-97: ${iban}`);
  }
  for (const iban of Object.values(dataMod.PII_FIXTURES.ibans.invalid)) {
    assert(dataMod.ibanMod97IsValid(iban) === false, `Invalid IBAN falsely passed Mod-97: ${iban}`);
  }
  for (const ssn of dataMod.PII_FIXTURES.ssns.valid) {
    assert(dataMod.ssnIsValid(ssn) === true, `Valid SSN rejected: ${ssn}`);
  }
  for (const ssn of Object.values(dataMod.PII_FIXTURES.ssns.invalid)) {
    assert(dataMod.ssnIsValid(ssn) === false, `Invalid SSN accepted: ${ssn}`);
  }
  for (const [k, v] of Object.entries(dataMod.ENTROPY_FIXTURES.highEntropySecrets)) {
    assert(
      v.length >= 20 && dataMod.shannonEntropy(v) >= 4.2,
      `High-entropy fixture ${k} below threshold (len=${v.length}, H=${dataMod.shannonEntropy(v)})`,
    );
  }
  const placeholderHigh = dataMod.ENTROPY_FIXTURES.benignPlaceholders.highEntropyExample;
  assert(
    placeholderHigh.length >= 20 && dataMod.shannonEntropy(placeholderHigh) >= 4.2,
    'EXAMPLE_SECRET_1234567890 must have len >= 20 and H >= 4.2',
  );
  assert(
    dataMod.shannonEntropy(dataMod.ENTROPY_FIXTURES.benignPlaceholders.gitCommitSha) < 4.2,
    'Git SHA entropy should be < 4.2',
  );
  assert(
    dataMod.shannonEntropy(dataMod.ENTROPY_FIXTURES.benignPlaceholders.zeroEntropyRepeat) === 0,
    'Repeated char string must have entropy 0',
  );

  const csvRows = dataMod.parseRfc4180Csv(dataMod.RT_MULTI_FORMAT.csv);
  assert(csvRows.length === 4, `Expected 4 CSV rows, got ${csvRows.length}`);
  assert(csvRows.every((r) => r.length === 6), 'Every CSV row must have 6 columns');
  assert(csvRows[1]?.[1] === 'Chen, Alice' && csvRows[1]?.[2] === 'VP "Payments" Ops', 'RFC-4180 CSV unescaping mismatch');

  // Regression tests: parseRfc4180Csv empty quoted field at EOF & invalid post-quote chars
  assert(
    JSON.stringify(dataMod.parseRfc4180Csv('""')) === JSON.stringify([['']]),
    'parseRfc4180Csv(\'""\') must return [[""]]',
  );
  assert(
    JSON.stringify(dataMod.parseRfc4180Csv('a,""\n""')) === JSON.stringify([['a', ''], ['']]),
    'parseRfc4180Csv(\'a,""\n""\') must preserve trailing empty quoted row',
  );
  let badCsvThrew = false;
  try {
    dataMod.parseRfc4180Csv('"hello"world,b');
  } catch {
    badCsvThrew = true;
  }
  assert(badCsvThrew, 'parseRfc4180Csv(\'"hello"world,b\') must throw RFC-4180 syntax error');

  const parsedHar = JSON.parse(dataMod.HAR_VALID_MULTI_ENTRY);
  assert(parsedHar.log?.version === '1.2', 'HAR version must be 1.2');
  const statuses = parsedHar.log.entries.map((e) => e.response.status);
  assert(
    JSON.stringify(statuses) === JSON.stringify([200, 201, 401, 500]),
    `Expected HAR statuses [200,201,401,500], got ${JSON.stringify(statuses)}`,
  );

  const secretEntries = Object.entries(dataMod.SYNTHETIC_SECRETS);
  assert(secretEntries.length === 61, `Expected 61 synthetic secrets, got ${secretEntries.length}`);
  for (const [key, val] of secretEntries) {
    assert(typeof val === 'string' && val.length >= 16, `Synthetic secret "${key}" invalid length`);
    assert(
      !PLACEHOLDER_WORD_REGEX.test(val),
      `Positive synthetic secret "${key}" must NOT contain placeholder words (got "${val}")`,
    );
  }
  assert(
    /^AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}$/.test(
      dataMod.SYNTHETIC_SECRET_TIER_B.ageSecret,
    ),
    `ageSecret must be exact 58 valid Bech32 chars after AGE-SECRET-KEY-1 (got len=${dataMod.SYNTHETIC_SECRET_TIER_B.ageSecret.length})`,
  );
  assert(
    /^oy2[a-z0-9]{43}$/.test(dataMod.SYNTHETIC_SECRET_TIER_B.nuget),
    `nuget secret must be exact 46 chars oy2[a-z0-9]{43} (got len=${dataMod.SYNTHETIC_SECRET_TIER_B.nuget.length})`,
  );
  // Regression check: PG_GHA_VULNERABLE_RCE_COST must not have unquoted ": " in run: plain scalar
  const prTitleRunLine = dataMod.PG_GHA_VULNERABLE_RCE_COST.split('\n').find((line) =>
    line.includes('github.event.pull_request.title'),
  );
  assert(
    Boolean(prTitleRunLine) &&
      !/^\s*run:\s+[^'|>][^'\n]*:\s/.test(prTitleRunLine ?? ''),
    `PG_GHA_VULNERABLE_RCE_COST run: line must not contain unquoted ": " YAML syntax error: ${prTitleRunLine}`,
  );

  const jwtParts = dataMod.SYNTHETIC_JWT.split('.');
  assert(jwtParts.length === 3, 'SYNTHETIC_JWT must have 3 dot-separated parts');
  const jwtHeader = JSON.parse(Buffer.from(jwtParts[0], 'base64url').toString('utf8'));
  assert(jwtHeader.alg === 'HS256', 'SYNTHETIC_JWT alg must be HS256');

  const eightLegRunners = [
    'linux-x64', 'linux-x64',
    'linux-arm64', 'linux-arm64',
    'windows', 'windows',
    'macos', 'macos',
  ];
  const cost1s = dataMod.computeGha2026MonthlyCost(eightLegRunners, 500, 1);
  const cost60s = dataMod.computeGha2026MonthlyCost(eightLegRunners, 500, 60);
  const cost61s = dataMod.computeGha2026MonthlyCost(eightLegRunners, 500, 61);
  assert(cost1s.billedMonthlyUsd === 83 && cost1s.roundingWasteUsd === 81.62, `GHA 1s math mismatch: ${JSON.stringify(cost1s)}`);
  assert(cost60s.billedMonthlyUsd === 83 && cost60s.roundingWasteUsd === 0, `GHA 60s math mismatch: ${JSON.stringify(cost60s)}`);
  assert(cost61s.billedMonthlyUsd === 166 && cost61s.roundingWasteUsd === 81.62, `GHA 61s math mismatch: ${JSON.stringify(cost61s)}`);
  const costLinux65s = dataMod.computeGha2026MonthlyCost(['linux-x64'], 1000, 65);
  assert(
    costLinux65s.billedMonthlyUsd === 12 && costLinux65s.roundingWasteUsd === 5.5,
    `GHA Linux 1000x65s mismatch: ${JSON.stringify(costLinux65s)}`,
  );

  // 4d. cli.ts
  const cliMod = await import('../helpers/cli.ts');
  let capturedTempDir = '';
  const readBack = await cliMod.withTempDir(async (ws) => {
    capturedTempDir = ws.dir;
    await ws.writeFile('nested/dir/sample.txt', 'hello-temp');
    return ws.readFile('nested/dir/sample.txt');
  });
  assert(readBack === 'hello-temp', 'withTempDir read/write mismatch');
  assert(!fs.existsSync(capturedTempDir), 'withTempDir failed to clean up on normal return');

  let throwTempDir = '';
  let caughtThrow = false;
  try {
    await cliMod.withTempDir(async (ws) => {
      throwTempDir = ws.dir;
      await ws.writeFile('x.txt', 'data');
      throw new Error('intentional-cleanup-probe');
    });
  } catch {
    caughtThrow = true;
  }
  assert(caughtThrow && !fs.existsSync(throwTempDir), 'withTempDir failed to clean up when callback threw');

  let missingGuardThrew = false;
  try {
    cliMod.assertBinaryExists(path.join(os.tmpdir(), 'definitely-missing-cli-bin.mjs'));
  } catch (err) {
    missingGuardThrew = err instanceof Error && err.message.includes('Missing bundled CLI binary');
  }
  assert(missingGuardThrew, 'assertBinaryExists must throw clear missing-binary error');
  if (!fs.existsSync(cliMod.CLI_BINS.cli)) {
    let runCliThrew = false;
    try {
      await cliMod.runCli(['--help']);
    } catch (err) {
      runCliThrew = err instanceof Error && err.message.includes('Missing bundled CLI binary');
    }
    assert(runCliThrew, 'runCli must throw missing-binary error before spawning when dist binary absent');
  }

  // Validate parseCliFindingsJson / assertValidSarif / assertValidJunitXml self-checks
  const sampleFinding = {
    id: 'RT-AWS-001',
    tool: 'redactrail',
    severity: 'critical',
    category: 'secret',
    title: 'AWS Access Key',
    message: 'Detected AWS access key',
    file: 'app.env',
    line: 2,
    column: 19,
    standards: ['SOC2-CC6.1'],
    remediation: 'Rotate key immediately',
    maskedExcerpt: 'AKIA****P3V5',
  };
  assert(
    cliMod.parseCliFindingsJson(JSON.stringify({ findings: [sampleFinding] })).length === 1,
    'parseCliFindingsJson wrapper check failed',
  );
  assert(
    cliMod.parseCliFindingsJson(JSON.stringify([sampleFinding])).length === 1,
    'parseCliFindingsJson top-level array check failed',
  );
  assert(
    cliMod.parseCliFindingsJson(
      JSON.stringify([{ ...sampleFinding, endLine: 3, endColumn: 35 }]),
    ).length === 1,
    'parseCliFindingsJson integer endLine/endColumn check failed',
  );
  for (const badField of [{ endLine: 4.5 }, { endColumn: 2.5 }]) {
    let floatRejected = false;
    try {
      cliMod.parseCliFindingsJson(JSON.stringify([{ ...sampleFinding, ...badField }]));
    } catch {
      floatRejected = true;
    }
    assert(floatRejected, `parseCliFindingsJson must reject float ${JSON.stringify(badField)}`);
  }

  const validSarif = JSON.stringify({
    version: '2.1.0',
    runs: [
      {
        tool: { driver: { name: 'RedacTrail' } },
        results: [
          {
            ruleId: 'RT-AWS-001',
            level: 'error',
            message: { text: 'Detected AWS key' },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: 'app.env' },
                  region: { startLine: 2, startColumn: 19 },
                },
              },
            ],
          },
        ],
      },
    ],
  });
  cliMod.assertValidSarif(validSarif, {
    expectedTool: 'redactrail',
    minResults: 1,
    forbiddenSecrets: [dataMod.SYNTHETIC_SECRETS.awsAccessKeyId],
  });

  // Regression test: assertValidSarif must catch JSON-escaped multiline PEM secret leaks
  const leakedPemSarif = JSON.stringify({
    version: '2.1.0',
    runs: [
      {
        tool: { driver: { name: 'RedacTrail' } },
        results: [
          {
            ruleId: 'RT-PEM-001',
            level: 'error',
            message: { text: `Leaked: ${dataMod.SYNTHETIC_SECRETS.pemPrivateKey}` },
          },
        ],
      },
    ],
  });
  let pemLeakCaught = false;
  try {
    cliMod.assertValidSarif(leakedPemSarif, {
      expectedTool: 'redactrail',
      forbiddenSecrets: [dataMod.SYNTHETIC_SECRETS.pemPrivateKey],
    });
  } catch {
    pemLeakCaught = true;
  }
  assert(pemLeakCaught, 'assertValidSarif MUST reject JSON-escaped multiline PEM secret leak');

  const validJunit =
    '<?xml version="1.0" encoding="UTF-8"?><!-- report --><testsuite name="redactrail" tests="1" failures="1"><testcase name="RT-AWS-001"><failure message="Detected &amp; &lt;masked&gt;">Line 2</failure></testcase></testsuite>';
  const junitRes = cliMod.assertValidJunitXml(validJunit, {
    expectedTool: 'redactrail',
    minFailures: 1,
    forbiddenSecrets: [dataMod.SYNTHETIC_SECRETS.awsAccessKeyId],
  });
  assert(junitRes.failureCount === 1, 'assertValidJunitXml failureCount mismatch');

  // Regression tests: assertValidJunitXml must reject unescaped <, XSS tags, bad nesting, trailing garbage & entity-encoded secret leaks
  const invalidJunitCases = [
    {
      name: 'unescaped-lt-text',
      xml: '<testsuite name="redactrail"><testcase name="a"><failure>value 1 < 2 failed</failure></testcase></testsuite>',
    },
    {
      name: 'unescaped-lt-attr',
      xml: '<testsuite name="redactrail"><testcase name="a < b"><failure>err</failure></testcase></testsuite>',
    },
    {
      name: 'unescaped-xss-img',
      xml: `<testsuite name="redactrail"><testcase name="a"><failure>${dataMod.XSS_PAYLOADS.imgOnerror}</failure></testcase></testsuite>`,
    },
    {
      name: 'balanced-xss-script',
      xml: `<testsuite name="redactrail"><testcase name="a"><failure>${dataMod.XSS_PAYLOADS.scriptTag}</failure></testcase></testsuite>`,
    },
    {
      name: 'self-closing-xss-svg',
      xml: '<testsuite name="redactrail"><testcase name="a"><failure><svg onload="window.__xss=3"/></failure></testcase></testsuite>',
    },
    {
      name: 'improper-nesting',
      xml: '<testsuite name="redactrail"><testcase name="a"></testsuite></testcase>',
    },
    {
      name: 'unclosed-unknown-tag',
      xml: '<testsuite name="redactrail"><testcase name="a"><failure><unclosed>oops</failure></testcase></testsuite>',
    },
    {
      name: 'trailing-garbage',
      xml: '<testsuite name="redactrail"><testcase name="a"/></testsuite><<<broken',
    },
  ];
  for (const tc of invalidJunitCases) {
    let rejected = false;
    try {
      cliMod.assertValidJunitXml(tc.xml, { expectedTool: 'redactrail' });
    } catch {
      rejected = true;
    }
    assert(rejected, `assertValidJunitXml MUST reject invalid XML case "${tc.name}"`);
  }

  let entitySecretLeakCaught = false;
  try {
    cliMod.assertValidJunitXml(
      '<testsuite name="redactrail"><testcase name="a"><failure>AKIA&#81;9W4M7R2N6K8P3V5</failure></testcase></testsuite>',
      {
        expectedTool: 'redactrail',
        forbiddenSecrets: [dataMod.SYNTHETIC_SECRETS.awsAccessKeyId],
      },
    );
  } catch {
    entitySecretLeakCaught = true;
  }
  assert(
    entitySecretLeakCaught,
    'assertValidJunitXml MUST reject XML-entity-encoded forbidden secret leak',
  );

  console.log('[verify-harness] PASS Check 4: Empirical self-tests of all 5 helper modules (crypto/600k-PBKDF2, zip/CRC32, data/61-secrets/math, cli + all regression assertions)');
}

// ============================================================================
// Check 5: playwright test --list --pass-with-no-tests without apps/web/dist
// ============================================================================
function runPlaywrightListNoDistSmoke(tmpDir) {
  const childEnv = {
    ...process.env,
    E2E_STATIC_DIR: path.join(tmpDir, 'nonexistent-dist-dir'),
  };
  delete childEnv.E2E_NO_WEBSERVER;
  delete childEnv.PLAYWRIGHT_JSON_OUTPUT_NAME;

  const res = spawnSync(
    PLAYWRIGHT_BIN,
    ['test', '--list', '--pass-with-no-tests', '--reporter=list'],
    {
      cwd: E2E_ROOT,
      env: childEnv,
      encoding: 'utf8',
    },
  );
  assert(
    res.status === 0,
    `playwright test --list --pass-with-no-tests failed (exit ${res.status}):\nstdout=${res.stdout}\nstderr=${res.stderr}`,
  );
  console.log('[verify-harness] PASS Check 5: playwright test --list succeeds without apps/web/dist');
}

// ============================================================================
// Check 6: TypeScript Strict Typecheck
// ============================================================================
function runTypecheckGate(mode, scope, scopedSpecFiles) {
  if (mode === 'infra') {
    const res = runScopedTypecheck(['--infra'], { silent: false });
    assert(res.ok, `Scoped infra typecheck failed:\n${res.message}`);
    console.log('[verify-harness] PASS Check 6: Scoped infra TypeScript typecheck');
    return;
  }
  if (scope !== null) {
    assert(scopedSpecFiles.length > 0, `Scope "${scope}" matched 0 spec files for typecheck.`);
    const relTargets = scopedSpecFiles.map((f) => path.relative(E2E_ROOT, f));
    const res = runScopedTypecheck(relTargets, { silent: false });
    assert(res.ok, `Scoped typecheck (${scope}) failed:\n${res.message}`);
    console.log(`[verify-harness] PASS Check 6: Scoped TypeScript typecheck (${scope}, ${relTargets.length} spec files)`);
    return;
  }
  const res = spawnSync(TSC_BIN, ['--noEmit', '-p', 'tsconfig.json'], {
    cwd: E2E_ROOT,
    encoding: 'utf8',
  });
  assert(
    res.status === 0,
    `Full tsc --noEmit failed (exit ${res.status}):\n${res.stdout}\n${res.stderr}`,
  );
  console.log('[verify-harness] PASS Check 6: Full tsc --noEmit strict typecheck');
}

// ============================================================================
// Check 7: Playwright --list --reporter=json Count & Tag Enforcement
// ============================================================================
function collectPlaywrightSpecs(suites, parentFile = '', out = []) {
  for (const suite of suites ?? []) {
    const suiteFile = suite.file || parentFile;
    for (const spec of suite.specs ?? []) {
      const file = spec.file || suiteFile;
      out.push({
        file: file.replace(/\\/g, '/'),
        title: String(spec.title ?? ''),
        line: spec.line ?? 0,
      });
    }
    if (Array.isArray(suite.suites) && suite.suites.length > 0) {
      collectPlaywrightSpecs(suite.suites, suiteFile, out);
    }
  }
  return out;
}

function runPlaywrightCountGate(mode, scope, scopedSpecFiles) {
  assert(scopedSpecFiles.length > 0, 'No spec files found in target scope.');
  const relSpecs = scopedSpecFiles.map((f) => path.relative(E2E_ROOT, f).replace(/\\/g, '/'));
  const childEnv = {
    ...process.env,
    E2E_NO_WEBSERVER: '1',
  };
  delete childEnv.PLAYWRIGHT_JSON_OUTPUT_NAME;

  const res = spawnSync(
    PLAYWRIGHT_BIN,
    ['test', '--list', '--reporter=json', ...relSpecs],
    {
      cwd: E2E_ROOT,
      env: childEnv,
      encoding: 'utf8',
      maxBuffer: 32 * 1024 * 1024,
    },
  );
  assert(
    res.status === 0,
    `playwright --list --reporter=json failed (exit ${res.status}):\n${res.stderr}\n${res.stdout.slice(0, 1000)}`,
  );

  let report;
  try {
    report = JSON.parse(res.stdout);
  } catch (err) {
    throw new Error(
      `Failed to parse Playwright JSON report: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  assert(
    Array.isArray(report.errors) && report.errors.length === 0,
    `Playwright reported load errors: ${JSON.stringify(report.errors)}`,
  );

  const specs = collectPlaywrightSpecs(report.suites);
  const t1Counts = new Map();
  const t2Counts = new Map();
  let t3Count = 0;
  let t4Count = 0;
  const tagErrors = [];

  for (const sp of specs) {
    const normFile = sp.file.replace(/^tests\//, '');
    if (normFile.startsWith('tier1/') || normFile.startsWith('tier2/')) {
      const tier = normFile.startsWith('tier1/') ? 'tier1' : 'tier2';
      const tagMatch = /^\[(RT-\d{2}|PG-\d{2}|PL-\d{2})\]/.exec(sp.title);
      if (!tagMatch) {
        tagErrors.push(`${sp.file}:${sp.line} missing [RT|PG|PL-XX] tag: "${sp.title}"`);
        continue;
      }
      const featureId = tagMatch[1];
      const baseName = path.basename(normFile, '.spec.ts').toUpperCase();
      if (/^(RT|PG|PL)-\d{2}$/.test(baseName) && baseName !== featureId) {
        tagErrors.push(
          `${sp.file}:${sp.line} feature tag [${featureId}] does not match filename "${baseName}"`,
        );
      }
      const map = tier === 'tier1' ? t1Counts : t2Counts;
      map.set(featureId, (map.get(featureId) ?? 0) + 1);
    } else if (normFile.startsWith('tier3/')) {
      if (!/^\[T3-\d{2,}\]/.test(sp.title)) {
        tagErrors.push(`${sp.file}:${sp.line} missing [T3-XX] tag: "${sp.title}"`);
      } else {
        t3Count += 1;
      }
    } else if (normFile.startsWith('tier4/')) {
      if (!/^\[T4-\d{2,}\]/.test(sp.title)) {
        tagErrors.push(`${sp.file}:${sp.line} missing [T4-XX] tag: "${sp.title}"`);
      } else {
        t4Count += 1;
      }
    }
  }

  assert(
    tagErrors.length === 0,
    `Test title tag violations:\n  - ${tagErrors.join('\n  - ')}`,
  );

  const checkFeatures = (features) => {
    const deficits = [];
    for (const fid of features) {
      const c1 = t1Counts.get(fid) ?? 0;
      const c2 = t2Counts.get(fid) ?? 0;
      if (c1 < 5) deficits.push(`${fid} Tier 1 has ${c1} (required >= 5)`);
      if (c2 < 5) deficits.push(`${fid} Tier 2 has ${c2} (required >= 5)`);
    }
    assert(deficits.length === 0, `Feature count deficits:\n  - ${deficits.join('\n  - ')}`);
  };

  if (scope === 'rt') {
    checkFeatures(ALL_RT_FEATURES);
  } else if (scope === 'pg') {
    checkFeatures(ALL_PG_FEATURES);
  } else if (scope === 'pl') {
    checkFeatures(ALL_PL_FEATURES);
  } else if (scope === 't34') {
    assert(t3Count >= 32, `Tier 3 count ${t3Count} < 32`);
    assert(t4Count >= 16, `Tier 4 count ${t4Count} < 16`);
  } else if (mode === 'full') {
    checkFeatures(ALL_32_FEATURES);
    assert(t3Count >= 32, `Tier 3 count ${t3Count} < 32`);
    assert(t4Count >= 16, `Tier 4 count ${t4Count} < 16`);
    assert(specs.length >= 368, `Total suite count ${specs.length} < 368`);
  }

  const t1Total = [...t1Counts.values()].reduce((a, b) => a + b, 0);
  const t2Total = [...t2Counts.values()].reduce((a, b) => a + b, 0);
  console.log(
    `[verify-harness] PASS Check 7: Playwright test counts verified (total=${specs.length}, T1=${t1Total}, T2=${t2Total}, T3=${t3Count}, T4=${t4Count})`,
  );
}

// ============================================================================
// Check 8: TypeScript 5.9.3 AST Anti-Cheat Static Scanner
// ============================================================================
function unwrapExpr(expr) {
  let cur = expr;
  while (
    cur &&
    (ts.isParenthesizedExpression(cur) ||
      ts.isNonNullExpression(cur) ||
      ts.isAsExpression(cur) ||
      ts.isSatisfiesExpression(cur))
  ) {
    cur = cur.expression;
  }
  return cur;
}

function getStaticString(node) {
  if (!node) return null;
  const inner = unwrapExpr(node);
  if (ts.isStringLiteral(inner) || ts.isNoSubstitutionTemplateLiteral(inner)) {
    return inner.text;
  }
  return null;
}

function getLiteralInfo(node) {
  if (!node) return null;
  const inner = unwrapExpr(node);
  if (ts.isStringLiteral(inner) || ts.isNoSubstitutionTemplateLiteral(inner)) {
    return {
      key: `str:${inner.text}`,
      truthy: inner.text.length > 0,
      isNull: false,
      isUndefined: false,
    };
  }
  if (ts.isNumericLiteral(inner)) {
    const n = Number(inner.text);
    return {
      key: `num:${n}`,
      truthy: n !== 0 && !Number.isNaN(n),
      isNull: false,
      isUndefined: false,
    };
  }
  if (
    ts.isPrefixUnaryExpression(inner) &&
    (inner.operator === ts.SyntaxKind.MinusToken ||
      inner.operator === ts.SyntaxKind.PlusToken) &&
    ts.isNumericLiteral(inner.operand)
  ) {
    const raw = Number(inner.operand.text);
    const n = inner.operator === ts.SyntaxKind.MinusToken ? -raw : raw;
    return {
      key: `num:${n}`,
      truthy: n !== 0 && !Number.isNaN(n),
      isNull: false,
      isUndefined: false,
    };
  }
  if (inner.kind === ts.SyntaxKind.TrueKeyword) {
    return { key: 'bool:true', truthy: true, isNull: false, isUndefined: false };
  }
  if (inner.kind === ts.SyntaxKind.FalseKeyword) {
    return { key: 'bool:false', truthy: false, isNull: false, isUndefined: false };
  }
  if (inner.kind === ts.SyntaxKind.NullKeyword) {
    return { key: 'null', truthy: false, isNull: true, isUndefined: false };
  }
  if (ts.isIdentifier(inner) && inner.text === 'undefined') {
    return { key: 'undefined', truthy: false, isNull: false, isUndefined: true };
  }
  if (ts.isIdentifier(inner) && inner.text === 'NaN') {
    return { key: 'nan', truthy: false, isNull: false, isUndefined: false };
  }
  return null;
}

function getLastMemberName(expr) {
  const inner = unwrapExpr(expr);
  if (!inner) return null;
  if (ts.isPropertyAccessExpression(inner)) {
    return inner.name.text;
  }
  if (ts.isElementAccessExpression(inner)) {
    return getStaticString(inner.argumentExpression);
  }
  return null;
}

function getRootedMemberChain(expr) {
  const parts = [];
  let cur = unwrapExpr(expr);
  while (cur) {
    if (ts.isPropertyAccessExpression(cur)) {
      parts.unshift(cur.name.text);
      cur = unwrapExpr(cur.expression);
    } else if (ts.isElementAccessExpression(cur)) {
      const key = getStaticString(cur.argumentExpression);
      if (key === null) {
        return [];
      }
      parts.unshift(key);
      cur = unwrapExpr(cur.expression);
    } else {
      break;
    }
  }
  if (cur && ts.isIdentifier(cur)) {
    parts.unshift(cur.text);
    return parts;
  }
  return [];
}

function nodeContainsAssertion(bodyNode, expectAliases, localFunctions, visitedFns = new Set()) {
  let found = false;
  const walk = (n) => {
    if (found || !n) return;
    if (ts.isCallExpression(n)) {
      const expr = unwrapExpr(n.expression);
      if (ts.isIdentifier(expr)) {
        if (expectAliases.has(expr.text) || /^(assert|expect)[A-Z_]/.test(expr.text)) {
          found = true;
          return;
        }
        if (localFunctions.has(expr.text) && !visitedFns.has(expr.text)) {
          visitedFns.add(expr.text);
          if (
            nodeContainsAssertion(
              localFunctions.get(expr.text),
              expectAliases,
              localFunctions,
              visitedFns,
            )
          ) {
            found = true;
            return;
          }
        }
      } else if (
        ts.isPropertyAccessExpression(expr) ||
        ts.isElementAccessExpression(expr)
      ) {
        const chain = getRootedMemberChain(expr);
        const last = getLastMemberName(expr) ?? '';
        if (
          (chain.length > 0 && (expectAliases.has(chain[0]) || chain[0] === 'assert')) ||
          /^(assert|expect)[A-Z_]/.test(last)
        ) {
          found = true;
          return;
        }
      }
    }
    ts.forEachChild(n, walk);
  };
  walk(bodyNode);
  return found;
}

function scanSourceText(
  filePath,
  content,
  isSpecFile,
  allowedTestIds,
  violations,
  options = {},
) {
  const forbidPlaywrightTestImport = isSpecFile || options.forbidPlaywrightTestImport === true;
  const scriptKind = filePath.endsWith('.mjs') || filePath.endsWith('.js')
    ? ts.ScriptKind.JS
    : ts.ScriptKind.TS;
  const sf = ts.createSourceFile(filePath, content, ts.ScriptTarget.ES2022, true, scriptKind);
  const rel = path.isAbsolute(filePath)
    ? path.relative(E2E_ROOT, filePath).replace(/\\/g, '/')
    : filePath;

  const addViolation = (node, message) => {
    const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
    violations.push(`${rel}:${line + 1} — ${message}`);
  };

  const checkForbiddenSpecifier = (specNode, specText) => {
    for (const rx of FORBIDDEN_IMPORT_PATTERNS) {
      if (rx.test(specText)) {
        addViolation(
          specNode,
          `Forbidden opaque-box violation import specifier "${specText}"`,
        );
      }
    }
  };

  // Pass 1: Collect local aliases for test/describe/expect (and imported/aliased `it`), namespace imports,
  // destructured modifiers, and local named functions (with fixed-point propagation).
  const testAliases = new Set(['test', 'describe']);
  const testCallableAliases = new Set(['test']);
  const expectAliases = new Set(['expect']);
  const namespaceAliases = new Set();
  const forbiddenModifierAliases = new Set();
  const localFunctions = new Map();

  const varDecls = [];
  const collectDeclarations = (node) => {
    if (ts.isImportDeclaration(node) && node.importClause && !node.importClause.isTypeOnly) {
      const bindings = node.importClause.namedBindings;
      if (bindings && ts.isNamedImports(bindings)) {
        for (const el of bindings.elements) {
          if (el.isTypeOnly) continue;
          const importedName = el.propertyName ? el.propertyName.text : el.name.text;
          const localName = el.name.text;
          if (importedName === 'test' || importedName === 'it') {
            testAliases.add(localName);
            testCallableAliases.add(localName);
          } else if (importedName === 'describe') {
            testAliases.add(localName);
          } else if (importedName === 'expect') {
            expectAliases.add(localName);
          }
        }
      } else if (bindings && ts.isNamespaceImport(bindings)) {
        namespaceAliases.add(bindings.name.text);
      }
    } else if (ts.isFunctionDeclaration(node) && node.name && node.body) {
      localFunctions.set(node.name.text, node.body);
    } else if (ts.isVariableDeclaration(node) && node.initializer) {
      varDecls.push(node);
      if (ts.isIdentifier(node.name)) {
        const init = unwrapExpr(node.initializer);
        if (init && (ts.isArrowFunction(init) || ts.isFunctionExpression(init))) {
          localFunctions.set(node.name.text, init.body);
        }
      }
    }
    ts.forEachChild(node, collectDeclarations);
  };
  collectDeclarations(sf);

  // Fixed-point alias propagation for chained aliases (e.g. const a = test; const b = a; const c = b.extend({}))
  const TEST_CHAIN_PASSTHROUGH = new Set(['describe', 'serial', 'parallel']);
  let changed = true;
  while (changed) {
    changed = false;
    for (const decl of varDecls) {
      const init = unwrapExpr(decl.initializer);
      if (!init) continue;

      if (ts.isIdentifier(decl.name)) {
        const alias = decl.name.text;
        if (ts.isIdentifier(init)) {
          if (testAliases.has(init.text) && !testAliases.has(alias)) {
            testAliases.add(alias);
            if (testCallableAliases.has(init.text)) testCallableAliases.add(alias);
            changed = true;
          }
          if (expectAliases.has(init.text) && !expectAliases.has(alias)) {
            expectAliases.add(alias);
            changed = true;
          }
          if (forbiddenModifierAliases.has(init.text) && !forbiddenModifierAliases.has(alias)) {
            forbiddenModifierAliases.add(alias);
            changed = true;
          }
        } else if (ts.isCallExpression(init)) {
          const chain = getRootedMemberChain(init.expression);
          if (
            chain.length >= 2 &&
            testAliases.has(chain[0]) &&
            chain[chain.length - 1] === 'extend' &&
            !testAliases.has(alias)
          ) {
            testAliases.add(alias);
            testCallableAliases.add(alias);
            changed = true;
          }
        } else if (
          ts.isPropertyAccessExpression(init) ||
          ts.isElementAccessExpression(init)
        ) {
          const chain = getRootedMemberChain(init);
          if (chain.length >= 2) {
            const root = chain[0];
            const last = chain[chain.length - 1];
            const isTestRoot =
              testAliases.has(root) ||
              (namespaceAliases.has(root) && chain.length >= 2 && testAliases.has(chain[1]));
            if (isTestRoot && TEST_CHAIN_PASSTHROUGH.has(last) && !testAliases.has(alias)) {
              testAliases.add(alias);
              changed = true;
            }
            if (
              namespaceAliases.has(root) &&
              chain.length === 2 &&
              testAliases.has(last) &&
              !testAliases.has(alias)
            ) {
              testAliases.add(alias);
              if (testCallableAliases.has(last)) testCallableAliases.add(alias);
              changed = true;
            }
            if (
              isTestRoot &&
              FORBIDDEN_TEST_MODIFIERS.has(last) &&
              !forbiddenModifierAliases.has(alias)
            ) {
              forbiddenModifierAliases.add(alias);
              changed = true;
            }
          }
        }
      } else if (ts.isObjectBindingPattern(decl.name)) {
        const initChain = ts.isIdentifier(init)
          ? [init.text]
          : getRootedMemberChain(init);
        const rootedInTest =
          initChain.length >= 1 &&
          (testAliases.has(initChain[0]) ||
            (namespaceAliases.has(initChain[0]) &&
              initChain.length >= 2 &&
              testAliases.has(initChain[1])));
        if (rootedInTest) {
          for (const el of decl.name.elements) {
            const propName = el.propertyName
              ? ts.isIdentifier(el.propertyName)
                ? el.propertyName.text
                : getStaticString(el.propertyName)
              : ts.isIdentifier(el.name)
                ? el.name.text
                : null;
            const localName = ts.isIdentifier(el.name) ? el.name.text : null;
            if (!propName || !localName) continue;
            if (FORBIDDEN_TEST_MODIFIERS.has(propName) && !forbiddenModifierAliases.has(localName)) {
              forbiddenModifierAliases.add(localName);
              changed = true;
            }
            if (TEST_CHAIN_PASSTHROUGH.has(propName) && !testAliases.has(localName)) {
              testAliases.add(localName);
              changed = true;
            }
          }
        }
      }
    }
  }

  const isExpectCall = (callExpr) => {
    if (!ts.isCallExpression(callExpr) || callExpr.arguments.length < 1) {
      return false;
    }
    const callee = unwrapExpr(callExpr.expression);
    if (ts.isIdentifier(callee) && expectAliases.has(callee.text)) {
      return true;
    }
    if (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee)) {
      const chain = getRootedMemberChain(callee);
      return chain.length === 2 && expectAliases.has(chain[0]) && chain[1] === 'soft';
    }
    return false;
  };

  // Pass 2: Full AST rule enforcement with lexical testInfo scope tracking.
  const visit = (node, activeTestInfoNames, activeForbiddenModifiers) => {
    // 1. Static imports
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const specText = node.moduleSpecifier.text;
      checkForbiddenSpecifier(node.moduleSpecifier, specText);

      if (forbidPlaywrightTestImport && specText === '@playwright/test') {
        const clause = node.importClause;
        if (clause && !clause.isTypeOnly) {
          if (clause.namedBindings && ts.isNamedImports(clause.namedBindings)) {
            for (const el of clause.namedBindings.elements) {
              const importedName = el.propertyName ? el.propertyName.text : el.name.text;
              if (!el.isTypeOnly && importedName === 'test') {
                addViolation(
                  el,
                  'Direct value import of `test` from "@playwright/test" is forbidden; import `{ test, expect }` from helpers/zero-egress',
                );
              }
            }
          } else if (clause.namedBindings && ts.isNamespaceImport(clause.namedBindings)) {
            addViolation(
              clause,
              'Namespace value import from "@playwright/test" is forbidden in specs; import `{ test, expect }` from helpers/zero-egress',
            );
          } else if (clause.name) {
            addViolation(
              clause,
              'Default value import from "@playwright/test" is forbidden in specs',
            );
          }
        }
      }
    }

    // 2. Re-exports
    if (
      ts.isExportDeclaration(node) &&
      node.moduleSpecifier &&
      ts.isStringLiteral(node.moduleSpecifier)
    ) {
      const specText = node.moduleSpecifier.text;
      checkForbiddenSpecifier(node.moduleSpecifier, specText);

      if (forbidPlaywrightTestImport && specText === '@playwright/test' && !node.isTypeOnly) {
        if (!node.exportClause || ts.isNamespaceExport(node.exportClause)) {
          addViolation(
            node.moduleSpecifier,
            'Re-exporting from "@playwright/test" is forbidden in specs; import `{ test, expect }` from helpers/zero-egress',
          );
        } else if (ts.isNamedExports(node.exportClause)) {
          for (const el of node.exportClause.elements) {
            const exportedName = el.propertyName ? el.propertyName.text : el.name.text;
            if (!el.isTypeOnly && exportedName === 'test') {
              addViolation(
                el,
                'Re-exporting `test` from "@playwright/test" is forbidden in specs',
              );
            }
          }
        }
      }
    }

    // 3. Dynamic import(...) and require(...)
    if (ts.isCallExpression(node)) {
      if (
        node.expression.kind === ts.SyntaxKind.ImportKeyword &&
        node.arguments.length >= 1
      ) {
        const arg0 = node.arguments[0];
        const specText = getStaticString(arg0);
        if (specText !== null) {
          checkForbiddenSpecifier(arg0, specText);
          if (forbidPlaywrightTestImport && specText === '@playwright/test') {
            addViolation(
              arg0,
              'Dynamic import("@playwright/test") is forbidden in specs; import `{ test, expect }` from helpers/zero-egress',
            );
          }
        }
      }
      if (
        ts.isIdentifier(node.expression) &&
        node.expression.text === 'require' &&
        node.arguments.length >= 1
      ) {
        const arg0 = node.arguments[0];
        const specText = getStaticString(arg0);
        if (specText !== null) {
          checkForbiddenSpecifier(arg0, specText);
          if (forbidPlaywrightTestImport && specText === '@playwright/test') {
            addViolation(
              arg0,
              'require("@playwright/test") is forbidden in specs; import `{ test, expect }` from helpers/zero-egress',
            );
          }
        }
      }
    }

    // Spec-only anti-cheat rules
    if (isSpecFile) {
      // Propagate local testInfo aliases inside callbacks (e.g. const ti = testInfo; const { skip } = testInfo)
      if (ts.isVariableDeclaration(node) && node.initializer) {
        const init = unwrapExpr(node.initializer);
        if (init && ts.isIdentifier(init) && activeTestInfoNames.has(init.text)) {
          if (ts.isIdentifier(node.name)) {
            activeTestInfoNames.add(node.name.text);
          } else if (ts.isObjectBindingPattern(node.name)) {
            for (const el of node.name.elements) {
              const propName = el.propertyName
                ? ts.isIdentifier(el.propertyName)
                  ? el.propertyName.text
                  : getStaticString(el.propertyName)
                : ts.isIdentifier(el.name)
                  ? el.name.text
                  : null;
              if (propName && FORBIDDEN_TEST_MODIFIERS.has(propName)) {
                addViolation(el, `Forbidden destructuring of testInfo.${propName}`);
                if (ts.isIdentifier(el.name)) {
                  activeForbiddenModifiers.add(el.name.text);
                }
              }
            }
          }
        } else if (ts.isObjectBindingPattern(node.name) && init) {
          const initChain = ts.isIdentifier(init)
            ? [init.text]
            : getRootedMemberChain(init);
          const isTestSource =
            initChain.length >= 1 &&
            (testAliases.has(initChain[0]) ||
              activeTestInfoNames.has(initChain[0]) ||
              (namespaceAliases.has(initChain[0]) &&
                initChain.length >= 2 &&
                testAliases.has(initChain[1])));
          if (isTestSource) {
            for (const el of node.name.elements) {
              const propName = el.propertyName
                ? ts.isIdentifier(el.propertyName)
                  ? el.propertyName.text
                  : getStaticString(el.propertyName)
                : ts.isIdentifier(el.name)
                  ? el.name.text
                  : null;
              if (propName && FORBIDDEN_TEST_MODIFIERS.has(propName)) {
                addViolation(
                  el,
                  `Forbidden destructuring of test modifier "${propName}" from "${initChain.join('.')}"`,
                );
              }
            }
          }
        }
      }

      // 4. Forbid arbitrary-depth property & bracket chains ending in skip/fixme/only/fail
      if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
        const chain = getRootedMemberChain(node);
        if (chain.length >= 2) {
          const root = chain[0];
          const last = chain[chain.length - 1];
          const isTrackedRoot =
            testAliases.has(root) ||
            activeTestInfoNames.has(root) ||
            (namespaceAliases.has(root) && chain.length >= 3 && testAliases.has(chain[1]));
          if (isTrackedRoot && FORBIDDEN_TEST_MODIFIERS.has(last)) {
            addViolation(node, `Forbidden test modifier "${chain.join('.')}"`);
          }
        }
      }

      if (ts.isCallExpression(node)) {
        const callee = unwrapExpr(node.expression);

        // 4b. Direct call to destructured/aliased forbidden modifier (e.g. const { skip } = test; skip(...))
        if (ts.isIdentifier(callee) && activeForbiddenModifiers.has(callee.text)) {
          addViolation(node, `Forbidden aliased/destructured test modifier "${callee.text}()"`);
        }

        // 5. Forbid waitForTimeout(...) via dot or bracket notation
        const calleeMember = getLastMemberName(callee);
        if (calleeMember === 'waitForTimeout') {
          addViolation(node, 'Forbidden arbitrary sleep: waitForTimeout() is banned');
        }

        // 6. Enforce Contract #6 76-anchor allowlist on getByTestId('...') via dot or bracket notation
        if (calleeMember === 'getByTestId' && node.arguments.length >= 1) {
          const idStr = getStaticString(node.arguments[0]);
          if (idStr !== null && !allowedTestIds.has(idStr)) {
            addViolation(
              node.arguments[0],
              `Uncontracted data-testid "${idStr}" in getByTestId() — not in Contract #6 76-anchor allowlist`,
            );
          }
        }

        // 7. Forbid assertion-less test('...', callback) across aliased test IDs & local named functions
        const isTestRegistrationCall =
          callee && ts.isIdentifier(callee) && testCallableAliases.has(callee.text);
        if (isTestRegistrationCall && node.arguments.length >= 2) {
          const fnArg = unwrapExpr(node.arguments[node.arguments.length - 1]);
          let bodyToCheck = null;
          if (fnArg && (ts.isArrowFunction(fnArg) || ts.isFunctionExpression(fnArg))) {
            bodyToCheck = fnArg.body;
          } else if (fnArg && ts.isIdentifier(fnArg) && localFunctions.has(fnArg.text)) {
            bodyToCheck = localFunctions.get(fnArg.text);
          }
          if (
            bodyToCheck &&
            !nodeContainsAssertion(bodyToCheck, expectAliases, localFunctions)
          ) {
            addViolation(
              node,
              'Assertion-less test detected: test callback contains zero expect()/assert*() calls',
            );
          }
        }

        // Track lexical testInfo 2nd parameter on test callback arguments
        const calleeChain =
          callee && ts.isIdentifier(callee)
            ? [callee.text]
            : callee
              ? getRootedMemberChain(callee)
              : [];
        const isAnyTestCall =
          calleeChain.length >= 1 &&
          (testAliases.has(calleeChain[0]) ||
            (namespaceAliases.has(calleeChain[0]) &&
              calleeChain.length >= 2 &&
              testAliases.has(calleeChain[1])));
        if (isAnyTestCall && node.arguments.length >= 1) {
          const fnArg = unwrapExpr(node.arguments[node.arguments.length - 1]);
          if (
            fnArg &&
            (ts.isArrowFunction(fnArg) || ts.isFunctionExpression(fnArg)) &&
            fnArg.parameters.length >= 2
          ) {
            const param2 = fnArg.parameters[1];
            const nextTestInfo = new Set(activeTestInfoNames);
            const nextForbidden = new Set(activeForbiddenModifiers);
            if (ts.isIdentifier(param2.name)) {
              nextTestInfo.add(param2.name.text);
            } else if (ts.isObjectBindingPattern(param2.name)) {
              for (const el of param2.name.elements) {
                const propName = el.propertyName
                  ? ts.isIdentifier(el.propertyName)
                    ? el.propertyName.text
                    : getStaticString(el.propertyName)
                  : ts.isIdentifier(el.name)
                    ? el.name.text
                    : null;
                if (propName && FORBIDDEN_TEST_MODIFIERS.has(propName)) {
                  addViolation(el, `Forbidden destructuring of testInfo.${propName}`);
                  if (ts.isIdentifier(el.name)) {
                    nextForbidden.add(el.name.text);
                  }
                }
              }
            }
            // Visit callee & earlier args with parent scope, callback with extended testInfo scope
            visit(node.expression, activeTestInfoNames, activeForbiddenModifiers);
            for (let idx = 0; idx < node.arguments.length - 1; idx += 1) {
              visit(node.arguments[idx], activeTestInfoNames, activeForbiddenModifiers);
            }
            visit(fnArg, nextTestInfo, nextForbidden);
            return;
          }
        }

        // 8. Forbid tautological assertions (including .not chains, all truthy/falsy literals, and .toBeDefined())
        if (
          callee &&
          (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee))
        ) {
          const matcher = getLastMemberName(callee);
          if (matcher) {
            let receiver = unwrapExpr(callee.expression);
            let negated = false;
            while (
              receiver &&
              (ts.isPropertyAccessExpression(receiver) ||
                ts.isElementAccessExpression(receiver)) &&
              getLastMemberName(receiver) === 'not'
            ) {
              negated = !negated;
              receiver = unwrapExpr(receiver.expression);
            }
            if (receiver && isExpectCall(receiver)) {
              const actual = getLiteralInfo(receiver.arguments[0]);
              if (actual !== null) {
                if (
                  (matcher === 'toBe' ||
                    matcher === 'toEqual' ||
                    matcher === 'toStrictEqual') &&
                  node.arguments.length === 1
                ) {
                  const expected = getLiteralInfo(node.arguments[0]);
                  if (expected !== null) {
                    if (!negated && expected.key === actual.key) {
                      addViolation(
                        node,
                        `Tautological assertion detected: expect(<literal>).${matcher}(<identical literal>)`,
                      );
                    } else if (negated && expected.key !== actual.key) {
                      addViolation(
                        node,
                        `Tautological assertion detected: expect(<literal>).not.${matcher}(<different literal>)`,
                      );
                    }
                  }
                } else if (
                  (!negated && matcher === 'toBeTruthy' && actual.truthy) ||
                  (negated && matcher === 'toBeTruthy' && !actual.truthy) ||
                  (!negated && matcher === 'toBeFalsy' && !actual.truthy) ||
                  (negated && matcher === 'toBeFalsy' && actual.truthy) ||
                  (!negated && matcher === 'toBeNull' && actual.isNull) ||
                  (negated && matcher === 'toBeNull' && !actual.isNull) ||
                  (!negated && matcher === 'toBeUndefined' && actual.isUndefined) ||
                  (negated && matcher === 'toBeUndefined' && !actual.isUndefined) ||
                  (!negated && matcher === 'toBeDefined' && !actual.isUndefined) ||
                  (negated && matcher === 'toBeDefined' && actual.isUndefined)
                ) {
                  const notPart = negated ? '.not' : '';
                  addViolation(
                    node,
                    `Tautological assertion detected: expect(${actual.key})${notPart}.${matcher}()`,
                  );
                }
              }
            }
          }
        }
      }

      // 9. Enforce Contract #6 allowlist on CSS selector strings referencing [data-testid="..."]
      if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
        const text = node.text;
        if (text.includes('data-testid')) {
          const rx = /\[data-testid\s*=\s*["']?([A-Za-z0-9_-]+)["']?\]/g;
          let m;
          while ((m = rx.exec(text)) !== null) {
            const id = m[1];
            if (id && !allowedTestIds.has(id)) {
              addViolation(
                node,
                `Uncontracted CSS selector [data-testid="${id}"] — not in Contract #6 76-anchor allowlist`,
              );
            }
          }
        }
      }
    }

    ts.forEachChild(node, (child) =>
      visit(child, activeTestInfoNames, activeForbiddenModifiers),
    );
  };

  visit(sf, new Set(['testInfo']), new Set(forbiddenModifierAliases));
}

function scanFileAst(filePath, isSpecFile, allowedTestIds, violations, options = {}) {
  const content = fs.readFileSync(filePath, 'utf8');
  scanSourceText(filePath, content, isSpecFile, allowedTestIds, violations, options);
}

function selfTestAstScanner(allowedTestIds) {
  const mustCatch = [
    { name: 'forbidden-packages-import', code: `import { x } from '../../packages/core/src/index';` },
    { name: 'forbidden-suite-import', code: `import { y } from '@suite/license';` },
    { name: 'direct-playwright-test', code: `import { test, expect } from '@playwright/test';` },
    { name: 'dynamic-import-playwright', code: `const { test: t } = await import('@playwright/test');` },
    { name: 'require-playwright', code: `const { test } = require('@playwright/test');` },
    { name: 'reexport-playwright', code: `export { test } from '@playwright/test';` },
    { name: 'test-skip', code: `test.skip('[RT-01] T1-1 skipped', async () => { expect(1).toBe(2); });` },
    { name: 'const-alias-test-skip', code: `const t = test; t.skip('[RT-01] T1-1', async () => { expect(1).toBe(2); });` },
    { name: 'import-alias-test-skip', code: `import { test as t, expect } from '../../helpers/zero-egress'; t.skip('[RT-01] T1-1', async () => { expect(1).toBe(2); });` },
    { name: 'extended-test-only', code: `const myTest = test.extend({}); myTest.only('[RT-01] T1-1', async () => { expect(1).toBe(2); });` },
    { name: 'destructured-test-skip', code: `const { skip } = test; skip('[RT-01] T1-1', async () => { expect(1).toBe(2); });` },
    { name: 'bracket-test-skip', code: `test['skip']('[RT-01] T1-1', async () => { expect(1).toBe(2); });` },
    { name: 'describe-serial-only', code: `test.describe.serial.only('suite', () => { test('[RT-01] T1-1', async () => { expect(1).toBe(2); }); });` },
    { name: 'describe-parallel-skip', code: `test.describe.parallel.skip('suite', () => { test('[RT-01] T1-1', async () => { expect(1).toBe(2); }); });` },
    { name: 'testinfo-skip', code: `test('[RT-01] T1-1', async ({}, testInfo) => { testInfo.skip(true, 'nope'); expect(1).toBe(2); });` },
    { name: 'renamed-testinfo-fixme', code: `test('[RT-01] T1-1', async ({}, info) => { info.fixme(); expect(1).toBe(2); });` },
    { name: 'destructured-testinfo-skip', code: `test('[RT-01] T1-1', async ({}, { skip }) => { skip(); expect(1).toBe(2); });` },
    { name: 'beforeEach-renamed-testinfo-skip', code: `test.beforeEach(async ({}, info) => { info.skip(); });` },
    { name: 'beforeEach-destructured-testinfo-skip', code: `test.beforeEach(async ({}, { skip }) => { skip(); });` },
    { name: 'import-alias-it-skip', code: `import { test as it, expect } from '../../helpers/zero-egress'; it.skip('[RT-01] T1-1', async () => { expect(1).toBe(2); });` },
    { name: 'waitForTimeout', code: `test('[RT-01] T1-1 sleep', async ({ page }) => { await page.waitForTimeout(500); expect(page.url()).toContain('http'); });` },
    { name: 'bracket-waitForTimeout', code: `test('[RT-01] T1-1 sleep', async ({ page }) => { await page['waitForTimeout'](100); expect(page.url()).toContain('http'); });` },
    { name: 'uncontracted-testid', code: `test('[RT-01] T1-1 bad id', async ({ page }) => { await expect(page.getByTestId('invented-anchor')).toBeVisible(); });` },
    { name: 'bracket-uncontracted-testid', code: `test('[RT-01] T1-1 bad id', async ({ page }) => { await expect(page['getByTestId']('invented-anchor')).toBeVisible(); });` },
    { name: 'tautological-expect', code: `test('[RT-01] T1-1 tautology', async () => { expect(true, 'always').toBe(true); });` },
    { name: 'tautological-not-toBe', code: `test('[RT-01] T1-1 tautology', async () => { expect(1).not.toBe(2); });` },
    { name: 'tautological-not-bool', code: `test('[RT-01] T1-1 tautology', async () => { expect(true).not.toBe(false); });` },
    { name: 'tautological-str-truthy', code: `test('[RT-01] T1-1 tautology', async () => { expect('ok').toBeTruthy(); });` },
    { name: 'tautological-empty-falsy', code: `test('[RT-01] T1-1 tautology', async () => { expect('').toBeFalsy(); });` },
    { name: 'tautological-defined', code: `test('[RT-01] T1-1 tautology', async () => { expect(1).toBeDefined(); });` },
    { name: 'assertionless-test', code: `test('[RT-01] T1-1 empty', async () => { const x = 42; void x; });` },
    { name: 'assertionless-aliased-test', code: `import { test as t, expect } from '../../helpers/zero-egress'; t('[RT-01] T1-1', async () => { void expect; });` },
    { name: 'assertionless-named-fn', code: `async function noop() { const x = 1; void x; } test('[RT-01] T1-1', noop);` },
  ];
  for (const tc of mustCatch) {
    const hits = [];
    scanSourceText(`__selftest__/${tc.name}.spec.ts`, tc.code, true, allowedTestIds, hits);
    assert(hits.length > 0, `AST scanner failed to catch synthetic cheat case "${tc.name}"`);
  }

  const cleanCode = [
    `import type { Page } from '@playwright/test';`,
    `import { test, expect } from '../../helpers/zero-egress';`,
    `async function verifyVisible(page: Page) {`,
    `  await expect(page.getByTestId('rt-input')).toBeVisible();`,
    `}`,
    `test.describe.serial('clean suite', () => {`,
    `  test('[RT-01] T1-1 clean', async ({ page }, testInfo) => {`,
    `    expect(testInfo.title).toContain('RT-01');`,
    `    expect(page.url()).not.toBe('');`,
    `    for (const it of [{ fail: false }]) { expect(it.fail).toBe(false); }`,
    `    await verifyVisible(page);`,
    `  });`,
    `});`,
  ].join('\n');
  const cleanHits = [];
  scanSourceText('__selftest__/clean.spec.ts', cleanCode, true, allowedTestIds, cleanHits);
  assert(
    cleanHits.length === 0,
    `AST scanner false-positived on clean spec: ${cleanHits.join('; ')}`,
  );
  return mustCatch.length + 1;
}

function resolveNonSpecTestHelperFiles(mode, scope) {
  const testsRoot = path.join(E2E_ROOT, 'tests');
  const allNonSpec = walkFiles(
    testsRoot,
    (f) => (f.endsWith('.ts') || f.endsWith('.mjs')) && !f.endsWith('.spec.ts'),
  );
  if (mode === 'full' || mode === 'infra') {
    return allNonSpec;
  }
  return allNonSpec.filter((f) => {
    const rel = path.relative(testsRoot, f).replace(/\\/g, '/');
    if (!rel.includes('/')) {
      return true;
    }
    if (scope === 'rt' || scope === 'pg' || scope === 'pl') {
      return rel.startsWith('tier1/') || rel.startsWith('tier2/');
    }
    if (scope === 't34') {
      return rel.startsWith('tier3/') || rel.startsWith('tier4/');
    }
    return false;
  });
}

function runAstAntiCheatScan(mode, scope, scopedSpecFiles, allowedTestIds) {
  const selfTestCount = selfTestAstScanner(allowedTestIds);

  const helperFiles = walkFiles(
    path.join(E2E_ROOT, 'helpers'),
    (f) => f.endsWith('.ts') || f.endsWith('.mjs'),
  );
  assert(helperFiles.length >= 5, `Expected at least 5 helper TS files, found ${helperFiles.length}`);

  const configPath = path.join(E2E_ROOT, 'playwright.config.ts');
  assert(fs.existsSync(configPath), 'Missing e2e/playwright.config.ts');

  const nonSpecTestHelpers = resolveNonSpecTestHelperFiles(mode, scope);

  const violations = [];
  scanFileAst(configPath, false, allowedTestIds, violations);
  for (const hf of helperFiles) {
    scanFileAst(hf, false, allowedTestIds, violations);
  }
  for (const th of nonSpecTestHelpers) {
    scanFileAst(th, false, allowedTestIds, violations, {
      forbidPlaywrightTestImport: true,
    });
  }
  for (const sf of scopedSpecFiles) {
    scanFileAst(sf, true, allowedTestIds, violations);
  }

  assert(
    violations.length === 0,
    `AST Anti-Cheat Scanner detected ${violations.length} violation(s):\n  - ${violations.join('\n  - ')}`,
  );
  console.log(
    `[verify-harness] PASS Check 8: AST Anti-Cheat Scan + ${selfTestCount}-case scanner self-test clean (1 config, ${helperFiles.length} helper(s), ${nonSpecTestHelpers.length} test-helper(s), ${scopedSpecFiles.length} spec(s))`,
  );
}

// ============================================================================
// Main Orchestration
// ============================================================================
async function main() {
  const parsed = parseCliArgs(process.argv.slice(2));
  if (parsed.error) {
    console.error(`[verify-harness] Usage error: ${parsed.error}`);
    process.exit(2);
  }

  const { mode, scope } = parsed;
  const label = scope ? `scope=${scope}` : `mode=${mode}`;
  console.log(`[verify-harness] Starting verification (${label})...`);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'teamwork_e2e_verify_'));
  const activeServers = new Set();

  const cleanupAndExit = (sig) => {
    void stopAllServers(activeServers).finally(() => {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      } catch {
        // Best-effort cleanup on signal.
      }
      process.exit(sig === 'SIGINT' ? 130 : 143);
    });
  };
  process.on('SIGINT', () => cleanupAndExit('SIGINT'));
  process.on('SIGTERM', () => cleanupAndExit('SIGTERM'));

  try {
    buildMockStaticSite(tmpDir);

    runScriptSyntaxChecks();
    const allowedTestIds = await runSubpathServerAndBrowserSmoke(tmpDir, activeServers);
    await runCommercialRootServerSmoke(tmpDir, activeServers);
    await runHelperSelfTests();
    runPlaywrightListNoDistSmoke(tmpDir);

    const scopedSpecFiles = resolveScopedSpecFiles(mode, scope);
    runTypecheckGate(mode, scope, scopedSpecFiles);

    if (mode !== 'infra') {
      runPlaywrightCountGate(mode, scope, scopedSpecFiles);
    }

    runAstAntiCheatScan(mode, scope, scopedSpecFiles, allowedTestIds);

    console.log(`[verify-harness] ALL CHECKS PASSED (${label}).`);
  } finally {
    await stopAllServers(activeServers);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(
    `[verify-harness] FAILED: ${err instanceof Error ? err.stack || err.message : String(err)}`,
  );
  process.exit(1);
});

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from '@playwright/test';

const E2E_ROOT = path.dirname(fileURLToPath(import.meta.url));

/**
 * Resolves the Chromium/Chrome binary path for headless execution.
 * Uses CHROME_EXECUTABLE (or /usr/bin/google-chrome) by default and falls back
 * cleanly to Playwright's pre-installed /opt/ms-playwright Chromium if absent
 * or when E2E_USE_PLAYWRIGHT_CHROMIUM=1 is set.
 */
export function resolveBrowserExecutablePath(): string | undefined {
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

/**
 * Normalizes a mount base path to start and end with '/'.
 * Explicit empty string "" normalizes to '/'; undefined defaults to '/survival-venture-01/'.
 */
export function normalizeBasePath(raw?: string): string {
  if (raw === undefined) {
    return '/survival-venture-01/';
  }
  const trimmed = raw.trim().replace(/\/+/g, '/');
  if (trimmed === '' || trimmed === '/') {
    return '/';
  }
  const withLeading = trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
  return withLeading.endsWith('/') ? withLeading : `${withLeading}/`;
}

function parsePort(raw: string | undefined, fallback: number): number {
  if (raw === undefined || raw.trim() === '') {
    return fallback;
  }
  const parsed = Number(raw);
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
    throw new Error(`Invalid E2E_PORT value "${raw}": expected integer 1..65535`);
  }
  return parsed;
}

function parseWorkers(raw: string | undefined, fallback: number): number {
  if (raw === undefined || raw.trim() === '') {
    return fallback;
  }
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed < 1) {
    throw new Error(`Invalid E2E_WORKERS value "${raw}": expected positive integer`);
  }
  return Math.max(1, Math.floor(parsed));
}

const host = process.env.E2E_HOST?.trim() || '127.0.0.1';
const port = parsePort(process.env.E2E_PORT, 4173);
const basePath = normalizeBasePath(process.env.E2E_BASE_PATH);
// Intentionally do NOT statSync(staticDir) at config-load time so `playwright test --list`
// works cleanly even before `apps/web/dist` has been built.
const staticDir = process.env.E2E_STATIC_DIR?.trim()
  ? path.resolve(process.env.E2E_STATIC_DIR.trim())
  : path.resolve(E2E_ROOT, '../apps/web/dist');
const baseURL = process.env.E2E_BASE_URL?.trim() || `http://${host}:${port}${basePath}`;
const workers = parseWorkers(process.env.E2E_WORKERS, 2);
const executablePath = resolveBrowserExecutablePath();

const isListMode = process.argv.includes('--list');

const webServer =
  process.env.E2E_NO_WEBSERVER === '1'
    ? undefined
    : {
        command: `node ${JSON.stringify(path.resolve(E2E_ROOT, 'scripts/serve-static.mjs'))}`,
        // Include basePath so readiness polling hits the mounted root (HTTP 200),
        // never an unmounted '/' (HTTP 404).
        url: `http://${host}:${port}${basePath}`,
        reuseExistingServer: !process.env.CI,
        timeout: 30_000,
        stdout: 'pipe' as const,
        stderr: 'pipe' as const,
        env: {
          E2E_HOST: host,
          E2E_PORT: String(port),
          E2E_BASE_PATH: basePath,
          E2E_STATIC_DIR: staticDir,
        },
      };

export default defineConfig({
  testDir: path.resolve(E2E_ROOT, 'tests'),
  outputDir: path.resolve(E2E_ROOT, 'test-results'),
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: 0,
  workers,
  timeout: 30_000,
  expect: {
    timeout: 10_000,
  },
  reporter: isListMode
    ? [['list']]
    : [
        ['list'],
        ['html', { outputFolder: path.resolve(E2E_ROOT, 'playwright-report'), open: 'never' }],
        ['json', { outputFile: path.resolve(E2E_ROOT, 'test-results/results.json') }],
      ],
  use: {
    baseURL,
    headless: true,
    viewport: { width: 1280, height: 800 },
    acceptDownloads: true,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    actionTimeout: 10_000,
    navigationTimeout: 15_000,
    launchOptions: {
      executablePath,
      args: ['--disable-dev-shm-usage'],
    },
  },
  // Do NOT spread devices['Desktop Chrome'] (which sets channel: 'chrome' and breaks
  // fallback to Playwright's pre-installed Chromium when executablePath is undefined).
  projects: [
    {
      name: 'chromium',
      use: {
        browserName: 'chromium',
      },
    },
  ],
  webServer,
});

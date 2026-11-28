#!/usr/bin/env node
/**
 * Submits all prerendered ZeroEgress DevSec Suite URLs to IndexNow
 * (Bing, DuckDuckGo, Yahoo, Ecosia, Seznam, Naver, Yandex).
 *
 * Usage:
 *   node scripts/submit-indexnow.mjs [--origin https://nguyenthanhthe.github.io] [--base /survival-venture-01/] [--dry-run]
 */

import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const INDEXNOW_KEY = '7c4e9b2a1f8d306e5a9c4d2b8f1e6a3c';
const INDEXNOW_ENDPOINT = 'https://api.indexnow.org/indexnow';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

const args = process.argv.slice(2);
const dryRun = args.includes('--dry-run');

function getFlag(name, fallback) {
  const idx = args.indexOf(name);
  if (idx !== -1 && args[idx + 1]) return args[idx + 1];
  return fallback;
}

const origin = getFlag('--origin', 'https://nguyenthanhthe.github.io').replace(/\/$/, '');
const rawBase = getFlag('--base', '/survival-venture-01/');
const basePath = rawBase.startsWith('/') ? (rawBase.endsWith('/') ? rawBase : `${rawBase}/`) : `/${rawBase}/`;

const configPkg = await import(
  pathToFileURL(path.join(repoRoot, 'packages/shared-config/dist/index.js')).href
);
const { SUITE_ROUTES, getRouteCanonicalUrl } = configPkg;

const host = new URL(origin).host;
const keyLocation = `${origin}${basePath}${INDEXNOW_KEY}.txt`;
const urlList = SUITE_ROUTES.map((route) => getRouteCanonicalUrl(route, origin, basePath));

const payload = {
  host,
  key: INDEXNOW_KEY,
  keyLocation,
  urlList,
};

if (dryRun) {
  console.log(JSON.stringify({ dryRun: true, endpoint: INDEXNOW_ENDPOINT, payload }, null, 2));
  process.exit(0);
}

// Verify key file is live and matches before notifying IndexNow
const keyCheck = await fetch(keyLocation);
const keyBody = (await keyCheck.text()).trim();
if (!keyCheck.ok || keyBody !== INDEXNOW_KEY) {
  console.error(
    `IndexNow key verification failed at ${keyLocation}: HTTP ${keyCheck.status} (body length ${keyBody.length})`,
  );
  process.exit(1);
}

const res = await fetch(INDEXNOW_ENDPOINT, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json; charset=utf-8' },
  body: JSON.stringify(payload),
});
const bodyText = await res.text();
console.log(
  JSON.stringify(
    {
      endpoint: INDEXNOW_ENDPOINT,
      status: res.status,
      ok: res.ok,
      submittedUrls: urlList.length,
      keyLocation,
      response: bodyText || '(empty)',
    },
    null,
    2,
  ),
);

if (!res.ok) {
  process.exit(1);
}

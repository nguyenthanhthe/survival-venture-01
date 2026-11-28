import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const appRoot = path.resolve(__dirname, '..');
const repoRoot = path.resolve(appRoot, '../..');
const distDir = path.join(appRoot, 'dist');

const configPkg = await import(
  pathToFileURL(path.join(repoRoot, 'packages/shared-config/dist/index.js')).href
);

const {
  DEFAULT_BASE_PATH,
  DEFAULT_COMMERCIAL_ORIGIN,
  DEFAULT_OSS_ORIGIN,
  ROUTE_SEO_META,
  STRICT_HEADER_CSP,
  STRICT_META_CSP,
  SUITE_NAME,
  SUITE_ROUTES,
  buildFaqPageJsonLd,
  buildSoftwareApplicationJsonLd,
  getRouteCanonicalUrl,
  normalizeBasePath,
  normalizeDeployMode,
  serializeJsonLd,
  withBase,
} = configPkg;

const deployMode = normalizeDeployMode(process.env.VITE_DEPLOY_MODE);
const basePath = normalizeBasePath(process.env.VITE_BASE_PATH ?? DEFAULT_BASE_PATH);
const siteOrigin =
  process.env.VITE_SITE_ORIGIN ||
  (deployMode === 'commercial' ? DEFAULT_COMMERCIAL_ORIGIN : DEFAULT_OSS_ORIGIN);

function escapeHtmlAttr(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function buildOgSvg(title, subtitle, accent) {
  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#020617"/>
      <stop offset="100%" stop-color="#0f172a"/>
    </linearGradient>
  </defs>
  <rect width="1200" height="630" fill="url(#bg)"/>
  <rect x="48" y="48" width="1104" height="534" rx="24" fill="none" stroke="${accent}" stroke-opacity="0.45" stroke-width="2"/>
  <text x="90" y="150" fill="${accent}" font-family="ui-sans-serif, system-ui, sans-serif" font-size="28" font-weight="700">ZERO-EGRESS · CONNECT-SRC 'SELF'</text>
  <text x="90" y="275" fill="#f8fafc" font-family="ui-sans-serif, system-ui, sans-serif" font-size="60" font-weight="800">${escapeHtmlAttr(title)}</text>
  <text x="90" y="355" fill="#cbd5e1" font-family="ui-sans-serif, system-ui, sans-serif" font-size="30">${escapeHtmlAttr(subtitle)}</text>
  <text x="90" y="510" fill="#94a3b8" font-family="ui-monospace, monospace" font-size="24">100% Client-Side · Offline WebCrypto Licensing · Standalone Node 22 CLI</text>
</svg>
`;
}

// 1. Emit static SVG OG images under dist/og/
const ogDir = path.join(distDir, 'og');
mkdirSync(ogDir, { recursive: true });
writeFileSync(
  path.join(ogDir, 'suite.svg'),
  buildOgSvg('ZeroEgress DevSec Suite', 'Browser-Local PII Sanitizer & CI/CD Security + 2026 Cost Auditor', '#10b981'),
  'utf8',
);
writeFileSync(
  path.join(ogDir, 'redactrail.svg'),
  buildOgSvg('RedacTrail', 'Zero-Upload HAR, Log, JSON, CSV & AI-Prompt PII/Secret Sanitizer', '#34d399'),
  'utf8',
);
writeFileSync(
  path.join(ogDir, 'pipeguard.svg'),
  buildOgSvg('PipeGuard', 'GitHub Actions, Dockerfile, K8s & Compose Auditor + 2026 CI Cost Sim', '#22d3ee'),
  'utf8',
);

// 2. Read base Vite HTML template
const templateHtml = readFileSync(path.join(distDir, 'index.html'), 'utf8');

function buildHeadTags(meta) {
  const canonical = getRouteCanonicalUrl(meta.route, siteOrigin, basePath);
  const ogImageUrl = withBase(meta.ogImagePath, basePath);
  const originBaseUrl = `${siteOrigin.replace(/\/$/, '')}${basePath}`;
  const softwareLd = serializeJsonLd(
    buildSoftwareApplicationJsonLd(meta.route, originBaseUrl, { mode: deployMode }),
  );
  const faqLd = serializeJsonLd(buildFaqPageJsonLd(meta.route));

  return [
    `<meta http-equiv="Content-Security-Policy" content="${escapeHtmlAttr(STRICT_META_CSP)}" />`,
    `<title>${escapeHtmlAttr(meta.title)}</title>`,
    `<meta name="description" content="${escapeHtmlAttr(meta.description)}" />`,
    `<meta name="keywords" content="${escapeHtmlAttr(meta.keywords.join(', '))}" />`,
    `<link rel="canonical" href="${escapeHtmlAttr(canonical)}" />`,
    `<meta property="og:type" content="website" />`,
    `<meta property="og:site_name" content="${escapeHtmlAttr(SUITE_NAME)}" />`,
    `<meta property="og:title" content="${escapeHtmlAttr(meta.ogTitle)}" />`,
    `<meta property="og:description" content="${escapeHtmlAttr(meta.ogDescription)}" />`,
    `<meta property="og:url" content="${escapeHtmlAttr(canonical)}" />`,
    `<meta property="og:image" content="${escapeHtmlAttr(ogImageUrl)}" />`,
    `<meta name="twitter:card" content="summary_large_image" />`,
    `<meta name="twitter:title" content="${escapeHtmlAttr(meta.ogTitle)}" />`,
    `<meta name="twitter:description" content="${escapeHtmlAttr(meta.ogDescription)}" />`,
    `<script type="application/ld+json">${softwareLd}</script>`,
    `<script type="application/ld+json">${faqLd}</script>`,
  ].join('\n    ');
}

function buildPrerenderFallback(meta) {
  const faqHtml = meta.faqItems
    .map(
      (f) =>
        `<details><summary>${escapeHtmlAttr(f.question)}</summary><p>${escapeHtmlAttr(f.answer)}</p></details>`,
    )
    .join('');
  return `<main class="max-w-4xl mx-auto p-6"><h1>${escapeHtmlAttr(meta.h1)}</h1><p>${escapeHtmlAttr(meta.description)}</p><section>${faqHtml}</section></main>`;
}

function renderRouteHtml(meta) {
  // Strip existing title, description, and meta CSP from Vite template before injecting route-specific head
  let html = templateHtml
    .replace(/<meta\s+http-equiv="Content-Security-Policy"[^>]*>/gi, '')
    .replace(/<title>[\s\S]*?<\/title>/i, '')
    .replace(/<meta\s+name="description"[^>]*>/gi, '');

  const headInject = buildHeadTags(meta);
  html = html.replace('</head>', `    ${headInject}\n  </head>`);
  html = html.replace('<div id="root"></div>', `<div id="root">${buildPrerenderFallback(meta)}</div>`);
  return html;
}

// 3. Emit all 11 static routes as HTTP 200 index.html directories
const sitemapEntries = [];
for (const route of SUITE_ROUTES) {
  const meta = ROUTE_SEO_META[route];
  const html = renderRouteHtml(meta);
  const relDir = route === '/' ? '' : route.replace(/^\/|\/$/g, '');
  const outDir = relDir ? path.join(distDir, relDir) : distDir;
  mkdirSync(outDir, { recursive: true });
  writeFileSync(path.join(outDir, 'index.html'), html, 'utf8');

  const canonical = getRouteCanonicalUrl(route, siteOrigin, basePath);
  sitemapEntries.push(`  <url>\n    <loc>${escapeHtmlAttr(canonical)}</loc>\n  </url>`);
}

// 4. Emit sitemap.xml
const sitemapXml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${sitemapEntries.join('\n')}
</urlset>
`;
writeFileSync(path.join(distDir, 'sitemap.xml'), sitemapXml, 'utf8');

// 5. Emit robots.txt
const sitemapCanonical = `${siteOrigin.replace(/\/$/, '')}${withBase('/sitemap.xml', basePath)}`;
const robotsTxt = `User-agent: *\nAllow: /\nSitemap: ${sitemapCanonical}\n`;
writeFileSync(path.join(distDir, 'robots.txt'), robotsTxt, 'utf8');

// 6. Emit 404.html with strict CSP and safe navigation back home
const homeHref = withBase('/', basePath);
const notFoundHtml = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <meta http-equiv="Content-Security-Policy" content="${escapeHtmlAttr(STRICT_META_CSP)}" />
    <title>404 — Page Not Found | ${escapeHtmlAttr(SUITE_NAME)}</title>
  </head>
  <body style="background:#020617;color:#e2e8f0;font-family:ui-sans-serif,system-ui,sans-serif;padding:48px;">
    <main style="max-width:640px;margin:0 auto;">
      <h1 style="font-size:2rem;margin-bottom:12px;">404 — Route Not Found</h1>
      <p style="color:#94a3b8;margin-bottom:24px;">The requested ZeroEgress DevSec Suite route does not exist.</p>
      <a href="${escapeHtmlAttr(homeHref)}" style="color:#34d399;font-weight:600;">Return to ZeroEgress Home</a>
    </main>
  </body>
</html>
`;
writeFileSync(path.join(distDir, '404.html'), notFoundHtml, 'utf8');

// 7. Emit Cloudflare Pages _headers with strict HTTP CSP
const headersContent = `/*
  Content-Security-Policy: ${STRICT_HEADER_CSP}
  X-Content-Type-Options: nosniff
  Referrer-Policy: no-referrer
  Permissions-Policy: camera=(), microphone=(), geolocation=()
`;
writeFileSync(path.join(distDir, '_headers'), headersContent, 'utf8');

console.log(
  `Prerendered ${SUITE_ROUTES.length} routes (${deployMode}, base=${basePath}) + OG SVGs, sitemap.xml, robots.txt, 404.html, _headers`,
);

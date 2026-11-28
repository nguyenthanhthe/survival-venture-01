import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_STATIC_DIR = path.resolve(SCRIPT_DIR, '../../apps/web/dist');

const MIME_TYPES = Object.freeze({
  '.html': 'text/html; charset=utf-8',
  '.htm': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.cjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.map': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.sarif': 'application/json; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.avif': 'image/avif',
  '.gif': 'image/gif',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.ttf': 'font/ttf',
  '.otf': 'font/otf',
  '.wasm': 'application/wasm',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/plain; charset=utf-8',
  '.yml': 'text/plain; charset=utf-8',
  '.yaml': 'text/plain; charset=utf-8',
  '.csv': 'text/csv; charset=utf-8',
  '.patch': 'text/plain; charset=utf-8',
  '.diff': 'text/plain; charset=utf-8',
  '.zip': 'application/zip',
  '.pdf': 'application/pdf',
});

/**
 * Normalizes a mount base path to start and end with '/'.
 * Explicit empty string "" normalizes to '/'; undefined defaults to '/survival-venture-01/'.
 */
export function normalizeBasePath(raw) {
  if (raw === undefined) {
    return '/survival-venture-01/';
  }
  const trimmed = String(raw).trim().replace(/\/+/g, '/');
  if (trimmed === '' || trimmed === '/') {
    return '/';
  }
  const withLeading = trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
  return withLeading.endsWith('/') ? withLeading : `${withLeading}/`;
}

function parsePort(raw, fallback = 4173) {
  if (raw === undefined || String(raw).trim() === '') {
    return fallback;
  }
  const port = Number(raw);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`Invalid E2E_PORT "${raw}": expected integer 0..65535`);
  }
  return port;
}

function getMimeType(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  return MIME_TYPES[ext] ?? 'application/octet-stream';
}

function isInsideRoot(canonicalRoot, candidatePath) {
  if (candidatePath === canonicalRoot) {
    return true;
  }
  const prefix = canonicalRoot.endsWith(path.sep)
    ? canonicalRoot
    : `${canonicalRoot}${path.sep}`;
  return candidatePath.startsWith(prefix);
}

function sendPlain(res, statusCode, body, method, extraHeaders = {}) {
  const buf = Buffer.from(body, 'utf8');
  // Deliberately omit Content-Security-Policy HTTP header so PL-01 genuinely
  // validates apps/web's own <meta http-equiv="Content-Security-Policy"> tag.
  res.writeHead(statusCode, {
    'Content-Type': 'text/plain; charset=utf-8',
    'Content-Length': String(buf.byteLength),
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  if (method === 'HEAD') {
    res.end();
  } else {
    res.end(buf);
  }
}

function streamFile(res, statusCode, filePath, stat, method) {
  // Deliberately omit Content-Security-Policy HTTP header (GitHub Pages parity).
  res.writeHead(statusCode, {
    'Content-Type': getMimeType(filePath),
    'Content-Length': String(stat.size),
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  });
  if (method === 'HEAD') {
    res.end();
    return;
  }
  const stream = fs.createReadStream(filePath);
  stream.on('error', () => {
    if (!res.headersSent) {
      sendPlain(res, 500, 'Internal Server Error', method);
    } else {
      res.destroy();
    }
  });
  stream.pipe(res);
}

function serveMount404(res, canonicalStaticDir, method) {
  const notFoundPath = path.join(canonicalStaticDir, '404.html');
  try {
    const real404 = fs.realpathSync(notFoundPath);
    if (isInsideRoot(canonicalStaticDir, real404)) {
      const stat = fs.statSync(real404);
      if (stat.isFile()) {
        streamFile(res, 404, real404, stat, method);
        return;
      }
    }
  } catch {
    // Fall through to plain text 404 when no custom 404.html exists.
  }
  sendPlain(res, 404, 'Not Found', method);
}

/**
 * Creates a zero-dependency Node HTTP static server with strict GitHub Pages
 * (/survival-venture-01/) and Cloudflare Pages (/) mount parity.
 */
export function createStaticServer(options = {}) {
  const staticDir = path.resolve(
    options.staticDir ?? process.env.E2E_STATIC_DIR ?? DEFAULT_STATIC_DIR,
  );
  if (!fs.existsSync(staticDir) || !fs.statSync(staticDir).isDirectory()) {
    throw new Error(
      `E2E_STATIC_DIR does not exist or is not a directory: ${staticDir}`,
    );
  }
  const canonicalStaticDir = fs.realpathSync(staticDir);
  const basePath = normalizeBasePath(
    options.basePath !== undefined ? options.basePath : process.env.E2E_BASE_PATH,
  );
  const mountNoTrail = basePath === '/' ? '' : basePath.slice(0, -1);

  const server = http.createServer((req, res) => {
    const method = req.method ?? 'GET';
    if (method !== 'GET' && method !== 'HEAD') {
      sendPlain(res, 405, 'Method Not Allowed', method, {
        Allow: 'GET, HEAD',
      });
      return;
    }

    const rawUrl = req.url ?? '/';
    // Reject protocol-relative or embedded null-byte paths before parsing.
    if (rawUrl.startsWith('//') || rawUrl.includes('\0')) {
      sendPlain(res, 400, 'Bad Request', method);
      return;
    }

    const queryIdx = rawUrl.indexOf('?');
    const rawPathname = queryIdx === -1 ? rawUrl : rawUrl.slice(0, queryIdx);
    const search = queryIdx === -1 ? '' : rawUrl.slice(queryIdx);

    if (rawPathname.startsWith('//')) {
      sendPlain(res, 400, 'Bad Request', method);
      return;
    }

    let decodedPath;
    try {
      decodedPath = decodeURIComponent(rawPathname);
    } catch {
      sendPlain(res, 400, 'Bad Request', method);
      return;
    }

    if (decodedPath.includes('\0') || decodedPath.startsWith('//')) {
      sendPlain(res, 400, 'Bad Request', method);
      return;
    }

    // Early traversal guard: reject backslashes or '..' segments anywhere in path with 403.
    if (decodedPath.includes('\\') || decodedPath.split('/').includes('..')) {
      sendPlain(res, 403, 'Forbidden', method);
      return;
    }

    // Exact mount without trailing slash -> 301 redirect preserving query string.
    if (basePath !== '/' && decodedPath === mountNoTrail) {
      res.writeHead(301, {
        Location: `${basePath}${search}`,
        'Content-Length': '0',
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': 'no-store',
      });
      res.end();
      return;
    }

    // Strict subpath mount boundary enforcement: anything outside basePath returns plain 404.
    if (!decodedPath.startsWith(basePath)) {
      sendPlain(res, 404, 'Not Found', method);
      return;
    }

    const relUrlPath = decodedPath.slice(basePath.length);

    // Layer 1 traversal guard: block backslashes and any '..' path segment.
    if (relUrlPath.includes('\\')) {
      sendPlain(res, 403, 'Forbidden', method);
      return;
    }
    const segments = relUrlPath.split('/');
    for (const seg of segments) {
      if (seg === '..') {
        sendPlain(res, 403, 'Forbidden', method);
        return;
      }
    }

    // Layer 2 traversal guard: resolved lexical path must stay inside canonicalStaticDir.
    const candidatePath = path.resolve(canonicalStaticDir, relUrlPath);
    if (!isInsideRoot(canonicalStaticDir, candidatePath)) {
      sendPlain(res, 403, 'Forbidden', method);
      return;
    }

    // Layer 3 symlink-escape guard: verify realpath stays inside canonicalStaticDir.
    let targetPath = candidatePath;
    let stat;
    try {
      const realCandidate = fs.realpathSync(candidatePath);
      if (!isInsideRoot(canonicalStaticDir, realCandidate)) {
        sendPlain(res, 403, 'Forbidden', method);
        return;
      }
      stat = fs.statSync(realCandidate);
      targetPath = realCandidate;
    } catch (err) {
      if (err && typeof err === 'object' && 'code' in err && err.code === 'ENOENT') {
        serveMount404(res, canonicalStaticDir, method);
        return;
      }
      sendPlain(res, 403, 'Forbidden', method);
      return;
    }

    if (stat.isDirectory()) {
      // Missing trailing slash on directory route -> 301 redirect preserving query string.
      if (!decodedPath.endsWith('/')) {
        const indexInDir = path.join(targetPath, 'index.html');
        try {
          const realIndex = fs.realpathSync(indexInDir);
          if (!isInsideRoot(canonicalStaticDir, realIndex)) {
            sendPlain(res, 403, 'Forbidden', method);
            return;
          }
          if (fs.statSync(realIndex).isFile()) {
            res.writeHead(301, {
              Location: `${rawPathname}/${search}`,
              'Content-Length': '0',
              'X-Content-Type-Options': 'nosniff',
              'Cache-Control': 'no-store',
            });
            res.end();
            return;
          }
        } catch {
          serveMount404(res, canonicalStaticDir, method);
          return;
        }
      }

      const indexFile = path.join(targetPath, 'index.html');
      try {
        const realIndex = fs.realpathSync(indexFile);
        if (!isInsideRoot(canonicalStaticDir, realIndex)) {
          sendPlain(res, 403, 'Forbidden', method);
          return;
        }
        const indexStat = fs.statSync(realIndex);
        if (!indexStat.isFile()) {
          serveMount404(res, canonicalStaticDir, method);
          return;
        }
        streamFile(res, 200, realIndex, indexStat, method);
        return;
      } catch {
        serveMount404(res, canonicalStaticDir, method);
        return;
      }
    }

    if (stat.isFile()) {
      streamFile(res, 200, targetPath, stat, method);
      return;
    }

    serveMount404(res, canonicalStaticDir, method);
  });

  return { server, canonicalStaticDir, basePath };
}

/**
 * Starts the static server and resolves with bound host/port/url metadata.
 */
export async function startStaticServer(options = {}) {
  const host = (options.host ?? process.env.E2E_HOST ?? '').trim() || '127.0.0.1';
  const port = parsePort(
    options.port !== undefined ? options.port : process.env.E2E_PORT,
    4173,
  );
  const { server, canonicalStaticDir, basePath } = createStaticServer(options);

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : port;
  const url = `http://${host}:${actualPort}${basePath}`;

  return {
    server,
    host,
    port: actualPort,
    basePath,
    url,
    staticDir: canonicalStaticDir,
  };
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  startStaticServer()
    .then(({ server, host, port, basePath, url, staticDir }) => {
      server.on('error', (err) => {
        console.error(`[serve-static] Server error: ${err.message}`);
        process.exit(1);
      });

      let closing = false;
      const shutdown = () => {
        if (closing) return;
        closing = true;
        server.closeAllConnections?.();
        server.close(() => {
          process.exit(0);
        });
        setTimeout(() => process.exit(0), 2000).unref();
      };

      process.on('SIGINT', shutdown);
      process.on('SIGTERM', shutdown);

      // Single-line JSON readiness announcement for E2E_PORT=0 consumers.
      process.stdout.write(
        `${JSON.stringify({
          ready: true,
          host,
          port,
          basePath,
          url,
          staticDir,
        })}\n`,
      );
    })
    .catch((err) => {
      console.error(`[serve-static] Error: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    });
}

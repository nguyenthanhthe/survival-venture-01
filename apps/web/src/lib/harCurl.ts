/**
 * Converts sanitized HAR 1.2 JSON into clean, shell-escaped cURL commands
 * 100% locally in the browser. Skips HTTP/2 pseudo-headers and Content-Length.
 */

interface HarHeader {
  name?: string;
  value?: string;
}

interface HarRequest {
  method?: string;
  url?: string;
  headers?: HarHeader[];
  postData?: {
    mimeType?: string;
    text?: string;
  };
}

interface HarEntry {
  request?: HarRequest;
  response?: {
    status?: number;
  };
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

const SKIP_HEADERS = new Set(['content-length', 'host', 'connection', 'accept-encoding']);

export function buildSanitizedCurlFromHar(
  sanitizedHarJson: string,
  options?: { errorsOnly?: boolean; maxEntries?: number },
): string {
  const maxEntries = options?.maxEntries ?? 10;
  let parsed: { log?: { entries?: HarEntry[] } };
  try {
    parsed = JSON.parse(sanitizedHarJson) as { log?: { entries?: HarEntry[] } };
  } catch {
    return '';
  }

  const rawEntries = Array.isArray(parsed?.log?.entries) ? parsed.log.entries : [];
  const filtered = options?.errorsOnly
    ? rawEntries.filter((e) => (e.response?.status ?? 0) >= 400)
    : rawEntries;

  const commands: string[] = [];
  for (const entry of filtered.slice(0, maxEntries)) {
    const req = entry.request;
    if (!req?.url) continue;

    const method = (req.method || 'GET').toUpperCase();
    const parts: string[] = [`curl -X ${shellQuote(method)} ${shellQuote(req.url)}`];

    if (Array.isArray(req.headers)) {
      for (const h of req.headers) {
        const name = (h.name || '').trim();
        if (!name || name.startsWith(':') || SKIP_HEADERS.has(name.toLowerCase())) continue;
        parts.push(`  -H ${shellQuote(`${name}: ${h.value ?? ''}`)}`);
      }
    }

    if (req.postData?.text && req.postData.text.length > 0) {
      parts.push(`  --data-raw ${shellQuote(req.postData.text)}`);
    }

    const statusComment =
      entry.response?.status !== undefined ? `# HTTP ${entry.response.status}\n` : '';
    commands.push(`${statusComment}${parts.join(' \\\n')}`);
  }

  return commands.join('\n\n');
}

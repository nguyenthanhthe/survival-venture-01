import type {
  HarEntrySummary,
  HarInspectionResult,
  HarSanitizeOptions,
} from '../types.js';

export const DEFAULT_HAR_SANITIZE_OPTIONS: Readonly<Required<HarSanitizeOptions>> = Object.freeze({
  errorsOnly: false,
  extraSensitiveHeaders: Object.freeze([] as string[]),
  extraSensitiveParams: Object.freeze([] as string[]),
});

export function isHarErrorStatus(status: number): boolean {
  return Number.isFinite(status) && status >= 400 && status < 600;
}

/**
 * Filters HAR entry summaries according to `errorsOnly` (HTTP 4xx/5xx strictly).
 */
export function filterHarEntries(
  entries: readonly HarEntrySummary[],
  errorsOnly: boolean,
): HarEntrySummary[] {
  if (!errorsOnly) return [...entries];
  return entries.filter((e) => e.isError);
}

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/**
 * Lightweight standalone HAR 1.2 inspector returning entry summaries & error counts.
 * Note: For sanitized URLs and accurate per-entry finding counts, prefer `scanAndRedact()`'s
 * `result.harInspection` (or pass the sanitized HAR JSON into `inspectHar()`).
 */
export function inspectHar(
  harJsonOrObj: string | unknown,
  options?: { errorsOnly?: boolean },
): HarInspectionResult {
  let raw: unknown = harJsonOrObj;
  if (typeof raw === 'string') {
    const clean = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
    raw = JSON.parse(clean);
  }
  if (!isPlainRecord(raw) || !isPlainRecord(raw['log']) || !Array.isArray(raw['log']['entries'])) {
    throw new Error('Invalid HAR 1.2 archive: expected { log: { entries: [] } }.');
  }

  const log = raw['log'];
  const version = typeof log['version'] === 'string' ? log['version'] : '1.2';
  const creator = isPlainRecord(log['creator']) ? log['creator'] : undefined;
  const creatorName = typeof creator?.['name'] === 'string' ? creator['name'] : undefined;
  const creatorVersion = typeof creator?.['version'] === 'string' ? creator['version'] : undefined;

  const rawEntries = log['entries'] as unknown[];
  const allEntries: HarEntrySummary[] = [];

  for (let i = 0; i < rawEntries.length; i += 1) {
    const rawEntry = rawEntries[i];
    const entry: Record<string, unknown> = isPlainRecord(rawEntry) ? rawEntry : {};
    const rawReq = entry['request'];
    const rawRes = entry['response'];
    const req: Record<string, unknown> = isPlainRecord(rawReq) ? rawReq : {};
    const res: Record<string, unknown> = isPlainRecord(rawRes) ? rawRes : {};
    const rawContent = res['content'];
    const content: Record<string, unknown> = isPlainRecord(rawContent) ? rawContent : {};

    const method = typeof req['method'] === 'string' ? req['method'] : 'UNKNOWN';
    const url = typeof req['url'] === 'string' ? req['url'] : '';
    const statusRaw = res['status'];
    const status = typeof statusRaw === 'number' && Number.isFinite(statusRaw) ? statusRaw : 0;
    const statusText = typeof res['statusText'] === 'string' ? res['statusText'] : '';
    const timeRaw = entry['time'];
    const timeMs = typeof timeRaw === 'number' && Number.isFinite(timeRaw) && timeRaw >= 0 ? timeRaw : 0;
    const startedDateTime = typeof entry['startedDateTime'] === 'string' ? entry['startedDateTime'] : '';
    const mimeType = typeof content['mimeType'] === 'string' ? content['mimeType'] : '';

    allEntries.push({
      index: i,
      method,
      url,
      status,
      statusText,
      timeMs,
      startedDateTime,
      mimeType,
      findingCount: 0,
      isError: isHarErrorStatus(status),
    });
  }

  const errorsOnly = options?.errorsOnly === true;
  const entries = filterHarEntries(allEntries, errorsOnly);
  const errorEntries = allEntries.filter((e) => e.isError).length;

  return {
    version,
    ...(creatorName !== undefined ? { creatorName } : {}),
    ...(creatorVersion !== undefined ? { creatorVersion } : {}),
    totalEntries: allEntries.length,
    errorEntries,
    filteredOutCount: allEntries.length - entries.length,
    errorsOnly,
    entries,
    allEntries,
  };
}

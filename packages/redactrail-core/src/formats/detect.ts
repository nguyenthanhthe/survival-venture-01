import type { FormatDetectionResult } from '../types.js';
import { parseDelimitedDocument } from './delimitedParser.js';
import { parseEnvDocument } from './envParser.js';

function getFileExtension(fileName?: string): string {
  if (!fileName) return '';
  const base = fileName.replace(/\\/g, '/').split('/').pop() ?? '';
  const dot = base.lastIndexOf('.');
  if (dot < 0) return '';
  return base.slice(dot).toLowerCase();
}

function isEnvFileName(fileName?: string): boolean {
  if (!fileName) return false;
  const base = (fileName.replace(/\\/g, '/').split('/').pop() ?? '').toLowerCase();
  return base === '.env' || base.startsWith('.env.') || base.endsWith('.env');
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function isValidHarEnvelope(parsed: unknown): boolean {
  if (!isPlainObject(parsed)) return false;
  const log = parsed['log'];
  if (!isPlainObject(log)) return false;
  const entries = log['entries'];
  if (!Array.isArray(entries)) return false;
  if (typeof log['version'] === 'string') return true;
  if (isPlainObject(log['creator'])) return true;
  if (entries.length > 0 && isPlainObject(entries[0])) {
    const req = entries[0]['request'];
    if (isPlainObject(req) && (typeof req['url'] === 'string' || typeof req['method'] === 'string')) {
      return true;
    }
  }
  return false;
}

const SQL_STATEMENT_START_RE =
  /^(?:SELECT\b|INSERT\s+INTO\b|UPDATE\s+\S+\s+SET\b|DELETE\s+FROM\b|CREATE\s+(?:OR\s+REPLACE\s+)?(?:TABLE|VIEW|INDEX|USER|ROLE|DATABASE|SCHEMA|FUNCTION|PROCEDURE|TRIGGER)\b|ALTER\s+(?:TABLE|USER|ROLE|DATABASE|SCHEMA)\b|DROP\s+(?:TABLE|VIEW|INDEX|USER|ROLE|DATABASE|SCHEMA)\b|GRANT\b|REVOKE\b|WITH\s+\S+\s+AS\b|COPY\s+\S+\s+FROM\b|MERGE\s+INTO\b|TRUNCATE\s+TABLE\b|BEGIN\s*;|COMMIT\s*;)/i;

const SQL_STRUCTURE_RE =
  /(?:;|\bVALUES\s*\(|\bFROM\s+[`"\[\w.]+|\bSET\s+\w+\s*=|\bWHERE\b|\bINTO\s+[`"\[\w.]+)/i;

const ISO_LOG_PREFIX_RE = /^\[?\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}/;
const SYSLOG_PREFIX_RE = /^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+/;
const CLF_LOG_PREFIX_RE = /^\d{1,3}(?:\.\d{1,3}){3}\s+\S+\s+\S+\s+\[\d{2}\/[A-Za-z]{3}\/\d{4}:/;
const LEVEL_LOG_PREFIX_RE =
  /^(?:\[[^\]]{1,40}\]\s*){0,2}\[?(?:TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|ERR|FATAL|CRITICAL)\]?(?:[:\s\]-]|$)/;
const LOGFMT_LINE_RE =
  /^(?:time|ts|t|timestamp|level|lvl|severity|msg|logger|service)=\S+(?:\s+[A-Za-z_][A-Za-z0-9_.-]*=\S+)+/i;
const STACK_CONT_RE = /^(?:\s+at\s+|Traceback\b|Caused by:|\s+\.\.\.\s+\d+\s+more)/;

function isPrimaryLogLine(line: string): boolean {
  return (
    ISO_LOG_PREFIX_RE.test(line) ||
    SYSLOG_PREFIX_RE.test(line) ||
    CLF_LOG_PREFIX_RE.test(line) ||
    LEVEL_LOG_PREFIX_RE.test(line) ||
    LOGFMT_LINE_RE.test(line)
  );
}

function stripSqlCommentsForDetect(text: string): string {
  let noBlock = text;
  const firstOpen = text.indexOf('/*');
  if (firstOpen >= 0) {
    const chunks: string[] = [];
    let cursor = 0;
    let open = firstOpen;
    while (open >= 0) {
      chunks.push(text.slice(cursor, open));
      const close = text.indexOf('*/', open + 2);
      if (close < 0) {
        chunks.push(text.slice(open));
        cursor = text.length;
        break;
      }
      cursor = close + 2;
      open = text.indexOf('/*', cursor);
    }
    if (cursor < text.length) {
      chunks.push(text.slice(cursor));
    }
    noBlock = chunks.join('');
  }
  return noBlock.includes('--') ? noBlock.replace(/--[^\r\n]*/g, '') : noBlock;
}

function checkDelimitedCandidate(
  input: string,
  delimiter: ',' | '\t',
  ext: string,
): { passed: boolean; cols: number; ratio: number } {
  const preview = parseDelimitedDocument(input, delimiter, 30);
  const nonEmptyRows = preview.rows.filter(
    (r) => r.length > 1 || (r.length === 1 && (r[0]?.trim().length ?? 0) > 0),
  );
  if (nonEmptyRows.length < 2) return { passed: false, cols: 0, ratio: 0 };
  const header = nonEmptyRows[0];
  if (!header || header.length < 2) return { passed: false, cols: 0, ratio: 0 };
  const headerCols = header.length;

  let matching = 0;
  for (let i = 0; i < nonEmptyRows.length; i += 1) {
    if (nonEmptyRows[i]?.length === headerCols) matching += 1;
  }
  const ratio = matching / nonEmptyRows.length;
  if (ratio < 0.85) return { passed: false, cols: headerCols, ratio };

  // Anti-2-line-prose guard
  const expectedExt = delimiter === '\t' ? '.tsv' : '.csv';
  if (nonEmptyRows.length === 2 && headerCols === 2 && ext !== expectedExt) {
    const looksLikeHeader = header.every((cell) => {
      const t = cell.trim();
      if (t.length === 0 || t.length > 40) return false;
      if (/[?!.]$/.test(t)) return false;
      return t.split(/\s+/).length <= 4;
    });
    if (!looksLikeHeader) return { passed: false, cols: headerCols, ratio };
  }

  // Reject if >= 50% of lines start with log timestamps
  const rawLines = input.split(/\r?\n/).filter((l) => l.trim().length > 0).slice(0, 30);
  let logTsCount = 0;
  for (const l of rawLines) {
    if (ISO_LOG_PREFIX_RE.test(l.trim()) || SYSLOG_PREFIX_RE.test(l.trim()) || CLF_LOG_PREFIX_RE.test(l.trim())) {
      logTsCount += 1;
    }
  }
  if (rawLines.length > 0 && logTsCount / rawLines.length >= 0.5 && ext !== expectedExt) {
    return { passed: false, cols: headerCols, ratio };
  }

  return { passed: true, cols: headerCols, ratio };
}

/**
 * Auto-detects input format using strict content-first precedence:
 * HAR 1.2 -> JSON -> JSONL -> .env (excluding logfmt) -> SQL -> TSV/CSV -> Log -> Text.
 */
export function detectFormat(input: string, fileName?: string): FormatDetectionResult {
  const withoutBom = input.charCodeAt(0) === 0xfeff ? input.slice(1) : input;
  const trimmed = withoutBom.trim();
  const ext = getFileExtension(fileName);

  if (trimmed.length === 0) {
    if (ext === '.har') return { format: 'har', confidence: 'low', reason: 'Empty file with .har extension' };
    if (ext === '.json') return { format: 'json', confidence: 'low', reason: 'Empty file with .json extension' };
    if (ext === '.jsonl' || ext === '.ndjson') return { format: 'jsonl', confidence: 'low', reason: 'Empty file with .jsonl extension' };
    if (ext === '.csv') return { format: 'csv', confidence: 'low', reason: 'Empty file with .csv extension' };
    if (ext === '.tsv') return { format: 'tsv', confidence: 'low', reason: 'Empty file with .tsv extension' };
    if (isEnvFileName(fileName)) return { format: 'env', confidence: 'low', reason: 'Empty .env file' };
    if (ext === '.sql') return { format: 'sql', confidence: 'low', reason: 'Empty .sql file' };
    if (ext === '.log') return { format: 'log', confidence: 'low', reason: 'Empty .log file' };
    return { format: 'text', confidence: 'low', reason: 'Empty input defaults to plain text' };
  }

  // 1. HAR 1.2 & 2. Generic JSON
  const looksJsonContainer =
    (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
    (trimmed.startsWith('[') && trimmed.endsWith(']'));
  if (looksJsonContainer) {
    try {
      const parsed: unknown = JSON.parse(withoutBom);
      if (parsed !== null && typeof parsed === 'object') {
        if (
          trimmed.startsWith('{') &&
          trimmed.includes('"log"') &&
          trimmed.includes('"entries"') &&
          isValidHarEnvelope(parsed)
        ) {
          return { format: 'har', confidence: 'high', reason: 'Valid HAR 1.2 JSON envelope' };
        }
        const nonEmptyLines = trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0);
        if ((ext === '.jsonl' || ext === '.ndjson') && nonEmptyLines.length === 1) {
          return { format: 'jsonl', confidence: 'high', reason: 'Single-line JSON with .jsonl/.ndjson extension' };
        }
        return { format: 'json', confidence: 'high', reason: 'Valid JSON document' };
      }
    } catch {
      // Fall through (might be JSONL with multiple lines)
    }
  }

  // 3. JSONL / NDJSON
  const nonEmptyLines = withoutBom
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  const sampled = nonEmptyLines.slice(0, 50);
  const firstLine = sampled[0] ?? '';
  if (firstLine.startsWith('{') || firstLine.startsWith('[')) {
    let validJsonLines = 0;
    for (let i = 0; i < sampled.length; i += 1) {
      const ln = sampled[i] ?? '';
      if (!ln.startsWith('{') && !ln.startsWith('[')) continue;
      try {
        const p: unknown = JSON.parse(ln);
        if (p !== null && typeof p === 'object') validJsonLines += 1;
      } catch {
        // tolerate occasional corrupt trailing line
      }
    }
    if (
      (validJsonLines >= 2 && validJsonLines / sampled.length >= 0.8) ||
      ((ext === '.jsonl' || ext === '.ndjson') && validJsonLines >= 1)
    ) {
      return { format: 'jsonl', confidence: 'high', reason: 'Line-delimited JSON objects' };
    }
  }

  // 4. .env (before CSV/TSV/SQL/Log, with logfmt disambiguation)
  {
    const envSummary = parseEnvDocument(withoutBom);
    const nonComments = envSummary.nonCommentEntryCount;
    const isLogfmt = nonComments > 0 && envSummary.logfmtLineCount / nonComments >= 0.5;
    if (nonComments === 0 && isEnvFileName(fileName)) {
      return { format: 'env', confidence: 'medium', reason: 'Comment-only .env file' };
    }
    if (
      !isLogfmt &&
      envSummary.assignmentCount >= 1 &&
      nonComments > 0 &&
      envSummary.assignmentCount / nonComments >= 0.85
    ) {
      const uppercaseRatio = envSummary.uppercaseKeyCount / envSummary.assignmentCount;
      if (
        isEnvFileName(fileName) ||
        envSummary.hasExportPrefix ||
        uppercaseRatio >= 0.6 ||
        (envSummary.assignmentCount >= 2 && envSummary.assignmentCount === nonComments)
      ) {
        return { format: 'env', confidence: 'high', reason: 'KEY=VALUE environment assignments' };
      }
    }
  }

  // 5. SQL (before CSV/TSV because INSERT statements contain uniform commas)
  {
    const noComments = stripSqlCommentsForDetect(withoutBom);
    const sqlLines = noComments
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);
    if (sqlLines.length > 0 && SQL_STRUCTURE_RE.test(noComments)) {
      let sqlStmtLines = 0;
      for (const l of sqlLines) {
        if (SQL_STATEMENT_START_RE.test(l)) sqlStmtLines += 1;
      }
      const firstIsSql = SQL_STATEMENT_START_RE.test(sqlLines[0] ?? '');
      const coverage = sqlStmtLines / sqlLines.length;
      if (
        (ext === '.sql' && sqlStmtLines >= 1) ||
        (sqlStmtLines >= 1 && firstIsSql && (sqlLines.length <= 4 || coverage >= 0.4))
      ) {
        return { format: 'sql', confidence: 'high', reason: 'SQL DDL/DML statements detected' };
      }
    }
  }

  // 6. RFC-4180 TSV & CSV
  {
    const tsv = checkDelimitedCandidate(withoutBom, '\t', ext);
    const csv = checkDelimitedCandidate(withoutBom, ',', ext);
    if (tsv.passed && csv.passed) {
      if (ext === '.csv') return { format: 'csv', confidence: 'high', reason: 'Consistent comma-delimited columns (.csv)' };
      if (ext === '.tsv' || (tsv.cols >= 2 && tsv.ratio >= 0.9)) {
        return { format: 'tsv', confidence: 'high', reason: 'Consistent tab-delimited columns' };
      }
      return { format: 'csv', confidence: 'high', reason: 'Consistent comma-delimited columns' };
    }
    if (tsv.passed) return { format: 'tsv', confidence: 'high', reason: 'Consistent tab-delimited columns' };
    if (csv.passed) return { format: 'csv', confidence: 'high', reason: 'Consistent comma-delimited columns' };
  }

  // 7. Structured Logs
  {
    let primaryLogLines = 0;
    let continuationLines = 0;
    for (let i = 0; i < sampled.length; i += 1) {
      const ln = sampled[i] ?? '';
      if (isPrimaryLogLine(ln)) {
        primaryLogLines += 1;
      } else if (primaryLogLines >= 1 && STACK_CONT_RE.test(ln)) {
        continuationLines += 1;
      }
    }
    if (
      ((ext === '.log' || ext === '.out') && sampled.length >= 1) ||
      (primaryLogLines >= 2 && (primaryLogLines + continuationLines) / sampled.length >= 0.4) ||
      (sampled.length === 1 && primaryLogLines === 1)
    ) {
      return { format: 'log', confidence: 'medium', reason: 'Timestamped or level-prefixed log entries' };
    }
  }

  // 8. Fallback: Plain Text
  return { format: 'text', confidence: 'low', reason: 'Plain text fallback' };
}

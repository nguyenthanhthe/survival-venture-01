import {
  isMap,
  isPair,
  isSeq,
  parseDocument,
  type Node,
} from 'yaml';
import { SEVERITY_ORDER, type AuditFinding, type Severity } from '@suite/reporters';
import { getScalarKeyString } from './parsers/yaml-ast.js';
import { computeBatchPostureScore, computePostureScore } from './posture.js';
import type {
  ApplyPolicyOptions,
  AuditResult,
  BatchAuditResult,
  BudgetGateResult,
  PipeGuardPolicy,
  PolicyEvaluationResult,
  PolicyParseResult,
  PolicySuppression,
  PolicyValidationError,
} from './types.js';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const ALLOWED_ROOT_KEYS = new Set([
  'version',
  'suppressions',
  'severityOverrides',
  'requirePinnedActions',
  'requirePinnedActionSha',
  'requirePinnedSha',
  'maxMonthlyCiCostUsd',
  'failOn',
]);
const ALLOWED_SUPPRESSION_KEYS = new Set(['ruleId', 'file', 'reason', 'expires']);

const RULE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$/;
const ISO_DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;

const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const PINNED_ACTION_RULE_IDS = new Set(['PG-GHA-004', 'PG-GHA-023']);

function isValidSeverity(val: unknown): val is Severity {
  return typeof val === 'string' && (SEVERITY_ORDER as readonly string[]).includes(val);
}

/**
 * Strict UTC calendar round-trip ISO date validator (`YYYY-MM-DD`).
 * Rejects impossible dates like `2026-02-30`, `2026-02-29`, `2026-04-31`, `2026-13-01`
 * while accepting valid leap days like `2024-02-29`.
 */
export function isValidIsoDate(input: string): boolean {
  const m = ISO_DATE_RE.exec(input);
  if (!m?.[1] || !m[2] || !m[3]) return false;
  const year = Number.parseInt(m[1], 10);
  const month = Number.parseInt(m[2], 10);
  const day = Number.parseInt(m[3], 10);
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;

  const dt = new Date(0);
  dt.setUTCFullYear(year, month - 1, day);
  return (
    dt.getUTCFullYear() === year &&
    dt.getUTCMonth() === month - 1 &&
    dt.getUTCDate() === day
  );
}

/**
 * Linear two-pointer wildcard matcher for a single path segment (`*` and `?`).
 * Zero regexes -> immune to ReDoS.
 */
function matchSegment(pattern: string, text: string): boolean {
  let p = 0;
  let t = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (t < text.length) {
    const pCh = pattern[p];
    if (p < pattern.length && (pCh === '?' || pCh === text[t])) {
      p += 1;
      t += 1;
    } else if (p < pattern.length && pCh === '*') {
      starIdx = p;
      matchIdx = t;
      p += 1;
    } else if (starIdx >= 0) {
      p = starIdx + 1;
      matchIdx += 1;
      t = matchIdx;
    } else {
      return false;
    }
  }

  while (p < pattern.length && pattern[p] === '*') {
    p += 1;
  }
  return p === pattern.length;
}

function normalizeGlobPath(raw: string): string {
  let s = raw.replace(/\\/g, '/').trim();
  while (s.startsWith('./')) s = s.slice(2);
  while (s.startsWith('/')) s = s.slice(1);
  return s.replace(/\/+/g, '/');
}

/**
 * ReDoS-free iterative O(S_p * S_f) segment-DP glob matcher supporting `**`, `*`, and `?`.
 */
export function matchGlob(pattern: string, filePath: string): boolean {
  const normPat = normalizeGlobPath(pattern);
  const normPath = normalizeGlobPath(filePath);
  if (normPat.length === 0) return false;

  const patSegs = normPat.split('/');
  const pathSegs = normPath.split('/');
  const m = patSegs.length;
  const n = pathSegs.length;

  // dp[j] = whether patSegs[0..i-1] matches pathSegs[0..j-1]
  let prev = new Array<boolean>(n + 1).fill(false);
  prev[0] = true;

  for (let i = 1; i <= m; i += 1) {
    const patSeg = patSegs[i - 1] ?? '';
    const curr = new Array<boolean>(n + 1).fill(false);

    if (patSeg === '**') {
      curr[0] = prev[0] ?? false;
      for (let j = 1; j <= n; j += 1) {
        curr[j] = (prev[j] ?? false) || (curr[j - 1] ?? false);
      }
    } else {
      for (let j = 1; j <= n; j += 1) {
        if ((prev[j - 1] ?? false) && matchSegment(patSeg, pathSegs[j - 1] ?? '')) {
          curr[j] = true;
        }
      }
    }
    prev = curr;
  }

  return prev[n] ?? false;
}

function scanAstForForbiddenKeys(
  node: Node | null | undefined,
  path: string,
  errors: PolicyValidationError[],
  depth = 0,
): void {
  if (!node || depth > 16) return;
  if (isMap(node)) {
    for (const item of node.items) {
      if (!isPair(item)) continue;
      const key = getScalarKeyString(item.key) ?? '';
      const childPath = path.length > 0 ? `${path}.${key}` : key;
      if (FORBIDDEN_KEYS.has(key)) {
        errors.push({
          path: childPath,
          message: `Forbidden key "${key}" is not permitted in .pipeguard.yml.`,
        });
      }
      scanAstForForbiddenKeys(item.value as Node | null, childPath, errors, depth + 1);
    }
  } else if (isSeq(node)) {
    for (let i = 0; i < node.items.length; i += 1) {
      scanAstForForbiddenKeys(
        node.items[i] as Node | null,
        `${path}[${i}]`,
        errors,
        depth + 1,
      );
    }
  }
}

/**
 * Validates an already-parsed policy object against `.pipeguard.yml` schema v1.
 */
export function validatePolicy(obj: unknown): PolicyParseResult {
  const errors: PolicyValidationError[] = [];

  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
    return {
      valid: false,
      errors: [{ path: '', message: 'Policy must be a YAML/JSON mapping object.' }],
    };
  }

  const root = obj as Record<string, unknown>;
  for (const key of Object.getOwnPropertyNames(root)) {
    if (FORBIDDEN_KEYS.has(key)) {
      errors.push({ path: key, message: `Forbidden key "${key}" is not allowed.` });
    } else if (!ALLOWED_ROOT_KEYS.has(key)) {
      errors.push({ path: key, message: `Unknown policy key "${key}".` });
    }
  }

  if (root['version'] !== 1) {
    errors.push({
      path: 'version',
      message: 'Policy `version` must be integer `1`.',
    });
  }

  // suppressions
  const suppressions: PolicySuppression[] = [];
  if (root['suppressions'] !== undefined) {
    if (!Array.isArray(root['suppressions'])) {
      errors.push({ path: 'suppressions', message: '`suppressions` must be an array.' });
    } else {
      for (let i = 0; i < root['suppressions'].length; i += 1) {
        const rawItem = root['suppressions'][i];
        const basePath = `suppressions[${i}]`;
        if (rawItem === null || typeof rawItem !== 'object' || Array.isArray(rawItem)) {
          errors.push({ path: basePath, message: 'Each suppression entry must be an object.' });
          continue;
        }
        const item = rawItem as Record<string, unknown>;
        for (const k of Object.getOwnPropertyNames(item)) {
          if (FORBIDDEN_KEYS.has(k)) {
            errors.push({ path: `${basePath}.${k}`, message: `Forbidden key "${k}".` });
          } else if (!ALLOWED_SUPPRESSION_KEYS.has(k)) {
            errors.push({ path: `${basePath}.${k}`, message: `Unknown suppression key "${k}".` });
          }
        }

        const ruleId = item['ruleId'];
        if (typeof ruleId !== 'string' || !RULE_ID_RE.test(ruleId.trim())) {
          errors.push({
            path: `${basePath}.ruleId`,
            message: '`ruleId` must be a valid rule identifier (e.g., "PG-GHA-004").',
          });
        }

        const reason = item['reason'];
        if (
          typeof reason !== 'string' ||
          reason.trim().length === 0 ||
          reason.trim().length > 500
        ) {
          errors.push({
            path: `${basePath}.reason`,
            message: '`reason` must be a non-empty string (<= 500 characters).',
          });
        }

        const file = item['file'];
        if (file !== undefined) {
          if (
            typeof file !== 'string' ||
            file.trim().length === 0 ||
            file.length > 260 ||
            CONTROL_CHARS_RE.test(file)
          ) {
            errors.push({
              path: `${basePath}.file`,
              message: '`file` glob must be a non-empty safe string (<= 260 characters).',
            });
          }
        }

        const expires = item['expires'];
        if (expires !== undefined) {
          if (typeof expires !== 'string' || !isValidIsoDate(expires)) {
            errors.push({
              path: `${basePath}.expires`,
              message: `Invalid calendar date "${String(expires)}"; expected valid YYYY-MM-DD.`,
            });
          }
        }

        if (typeof ruleId === 'string' && typeof reason === 'string') {
          suppressions.push({
            ruleId: ruleId.trim(),
            reason: reason.trim(),
            ...(typeof file === 'string' && file.trim().length > 0 ? { file: file.trim() } : {}),
            ...(typeof expires === 'string' && isValidIsoDate(expires) ? { expires } : {}),
          });
        }
      }
    }
  }

  // severityOverrides
  const severityOverrides = Object.create(null) as Record<string, Severity>;
  if (root['severityOverrides'] !== undefined) {
    const rawOverrides = root['severityOverrides'];
    if (
      rawOverrides === null ||
      typeof rawOverrides !== 'object' ||
      Array.isArray(rawOverrides)
    ) {
      errors.push({
        path: 'severityOverrides',
        message: '`severityOverrides` must be a mapping of ruleId -> severity.',
      });
    } else {
      const ov = rawOverrides as Record<string, unknown>;
      for (const key of Object.getOwnPropertyNames(ov)) {
        if (FORBIDDEN_KEYS.has(key)) {
          errors.push({
            path: `severityOverrides.${key}`,
            message: `Forbidden key "${key}" is not allowed.`,
          });
          continue;
        }
        if (!RULE_ID_RE.test(key)) {
          errors.push({
            path: `severityOverrides.${key}`,
            message: `Invalid ruleId "${key}" in severityOverrides.`,
          });
          continue;
        }
        const val = ov[key];
        if (!isValidSeverity(val)) {
          errors.push({
            path: `severityOverrides.${key}`,
            message: `Invalid severity "${String(val)}"; expected one of ${SEVERITY_ORDER.join(', ')}.`,
          });
          continue;
        }
        severityOverrides[key] = val;
      }
    }
  }

  // requirePinnedActions (accepting cross-track aliases requirePinnedActionSha & requirePinnedSha)
  let requirePinnedActions: boolean | undefined;
  for (const key of ['requirePinnedActions', 'requirePinnedActionSha', 'requirePinnedSha'] as const) {
    if (root[key] !== undefined) {
      if (typeof root[key] !== 'boolean') {
        errors.push({
          path: key,
          message: `\`${key}\` must be a boolean.`,
        });
      } else {
        requirePinnedActions =
          requirePinnedActions === undefined ? root[key] : requirePinnedActions || root[key];
      }
    }
  }

  // maxMonthlyCiCostUsd
  let maxMonthlyCiCostUsd: number | undefined;
  if (root['maxMonthlyCiCostUsd'] !== undefined) {
    const rawMax = root['maxMonthlyCiCostUsd'];
    if (typeof rawMax !== 'number' || !Number.isFinite(rawMax) || rawMax < 0) {
      errors.push({
        path: 'maxMonthlyCiCostUsd',
        message: '`maxMonthlyCiCostUsd` must be a finite number >= 0.',
      });
    } else {
      maxMonthlyCiCostUsd = rawMax;
    }
  }

  // failOn
  let failOn: Severity | 'none' | undefined;
  if (root['failOn'] !== undefined) {
    const rawFailOn = root['failOn'];
    if (rawFailOn !== 'none' && !isValidSeverity(rawFailOn)) {
      errors.push({
        path: 'failOn',
        message: `Invalid \`failOn\` value "${String(rawFailOn)}"; expected one of critical, high, medium, low, info, none.`,
      });
    } else {
      failOn = rawFailOn;
    }
  }

  if (errors.length > 0) {
    return { valid: false, errors };
  }

  // Convert null-prototype map to clean plain object (zero forbidden keys)
  const cleanOverrides: Record<string, Severity> = {};
  for (const k of Object.keys(severityOverrides)) {
    const v = severityOverrides[k];
    if (v !== undefined) cleanOverrides[k] = v;
  }

  const policy: PipeGuardPolicy = {
    version: 1,
    suppressions,
    severityOverrides: cleanOverrides,
    ...(requirePinnedActions !== undefined ? { requirePinnedActions } : {}),
    ...(maxMonthlyCiCostUsd !== undefined ? { maxMonthlyCiCostUsd } : {}),
    ...(failOn !== undefined ? { failOn } : {}),
  };

  return { valid: true, policy, errors: [] };
}

/**
 * Parses and strictly validates `.pipeguard.yml` YAML text (with alias bomb cap = 25).
 */
export function parsePolicy(yamlText: string): PolicyParseResult {
  if (typeof yamlText !== 'string' || yamlText.trim().length === 0) {
    return {
      valid: false,
      errors: [{ path: '', message: 'Policy file is empty.' }],
    };
  }

  const cleaned = yamlText.startsWith('\uFEFF') ? yamlText.slice(1) : yamlText;
  const doc = parseDocument(cleaned, {
    logLevel: 'silent',
    merge: true,
    uniqueKeys: true,
  });

  if (doc.errors.length > 0) {
    return {
      valid: false,
      errors: doc.errors.map((e) => ({
        path: '',
        message: `YAML parse error: ${e.message}`,
      })),
    };
  }

  // Check raw AST for prototype-pollution keys BEFORE toJS()
  const astErrors: PolicyValidationError[] = [];
  scanAstForForbiddenKeys(doc.contents, '', astErrors);
  if (astErrors.length > 0) {
    return { valid: false, errors: astErrors };
  }

  let jsValue: unknown;
  try {
    jsValue = doc.toJS({ maxAliasCount: 25 });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      valid: false,
      errors: [{ path: '', message: `Failed to evaluate YAML policy: ${msg}` }],
    };
  }

  return validatePolicy(jsValue);
}

const STRICT_ISO_DATETIME_RE =
  /^((\d{4})-(\d{2})-(\d{2}))[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?(Z|([+-])(\d{2}):?(\d{2}))$/i;

function formatUtcYmd(dt: Date): string {
  const y = String(dt.getUTCFullYear()).padStart(4, '0');
  const m = String(dt.getUTCMonth() + 1).padStart(2, '0');
  const d = String(dt.getUTCDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function parseStrictIsoDateTimeToUtcYmd(trimmed: string): string | null {
  // Longest valid match is `YYYY-MM-DDTHH:MM:SS.123456789+00:00` (35 chars)
  if (trimmed.length > 40) return null;

  const m = STRICT_ISO_DATETIME_RE.exec(trimmed);
  if (!m) return null;

  const datePart = m[1];
  const yearStr = m[2];
  const monthStr = m[3];
  const dayStr = m[4];
  const hourStr = m[5];
  const minStr = m[6];
  const secStr = m[7];
  const fracStr = m[8];
  const tzFull = m[9];
  const tzSign = m[10];
  const tzHourStr = m[11];
  const tzMinStr = m[12];

  if (!datePart || !yearStr || !monthStr || !dayStr || !hourStr || !minStr || !tzFull) {
    return null;
  }
  if (!isValidIsoDate(datePart)) {
    return null;
  }

  const year = Number.parseInt(yearStr, 10);
  const month = Number.parseInt(monthStr, 10);
  const day = Number.parseInt(dayStr, 10);
  const hour = Number.parseInt(hourStr, 10);
  const minute = Number.parseInt(minStr, 10);
  const second = secStr !== undefined ? Number.parseInt(secStr, 10) : 0;
  // Truncate sub-millisecond digits (never round up across midnight!)
  const ms = fracStr !== undefined ? Number.parseInt(fracStr.slice(0, 3).padEnd(3, '0'), 10) : 0;

  if (hour > 23 || minute > 59 || second > 59) {
    return null;
  }

  let offsetMs = 0;
  if (tzFull.toUpperCase() !== 'Z') {
    if (!tzSign || !tzHourStr || !tzMinStr) return null;
    const tzHour = Number.parseInt(tzHourStr, 10);
    const tzMin = Number.parseInt(tzMinStr, 10);
    if (tzHour > 23 || tzMin > 59) {
      return null;
    }
    // ISO-8601: local = UTC + offset  =>  UTC = local - offset
    const sign = tzSign === '+' ? 1 : -1;
    offsetMs = sign * (tzHour * 60 + tzMin) * 60_000;
  }

  const base = new Date(0);
  base.setUTCFullYear(year, month - 1, day);
  base.setUTCHours(hour, minute, second, ms);

  const utcDt = new Date(base.getTime() - offsetMs);
  if (!Number.isFinite(utcDt.getTime())) {
    return null;
  }
  const utcYear = utcDt.getUTCFullYear();
  if (utcYear < 0 || utcYear > 9999) {
    return null;
  }
  return formatUtcYmd(utcDt);
}

/**
 * Resolves `nowDate` into a deterministic UTC `YYYY-MM-DD` string using strict ISO-8601 validation
 * (zero reliance on V8's permissive `new Date(string)` parser).
 */
export function resolveNowYmd(nowDate: Date | string | undefined): string {
  if (nowDate instanceof Date && Number.isFinite(nowDate.getTime())) {
    const utcYear = nowDate.getUTCFullYear();
    if (utcYear >= 0 && utcYear <= 9999) {
      return formatUtcYmd(nowDate);
    }
  }

  if (typeof nowDate === 'string') {
    const trimmed = nowDate.trim();
    if (isValidIsoDate(trimmed)) {
      return trimmed;
    }
    const parsedYmd = parseStrictIsoDateTimeToUtcYmd(trimmed);
    if (parsedYmd !== null) {
      return parsedYmd;
    }
  }

  return formatUtcYmd(new Date());
}

function isBatchAuditResult(input: AuditResult | BatchAuditResult): input is BatchAuditResult {
  return 'files' in input && Array.isArray(input.files);
}

/**
 * Evaluates a validated `.pipeguard.yml` policy against a single-file `AuditResult` or
 * multi-file `BatchAuditResult`:
 * - Enforces UTC date expiry on suppressions (expired suppressions auto-reactivate)
 * - Enforces `requirePinnedActions: true`
 * - Applies non-mutating `severityOverrides`
 * - Evaluates cent-exact `maxMonthlyCiCostUsd` FinOps budget gate
 * - Computes `failOn` threshold pass/fail
 */
export function applyPolicy(
  result: AuditResult | BatchAuditResult,
  policy: PipeGuardPolicy,
  options?: ApplyPolicyOptions,
): PolicyEvaluationResult {
  const nowYmd = resolveNowYmd(options?.nowDate);
  const failOn: Severity | 'none' = options?.failOnOverride ?? policy.failOn ?? 'high';

  const activeSuppressions: PolicySuppression[] = [];
  const expiredSuppressions: PolicySuppression[] = [];

  for (const sup of policy.suppressions) {
    if (sup.expires !== undefined && nowYmd > sup.expires) {
      expiredSuppressions.push(sup);
    } else {
      activeSuppressions.push(sup);
    }
  }

  const overrideMap = new Map<string, Severity>();
  for (const [ruleId, sev] of Object.entries(policy.severityOverrides)) {
    overrideMap.set(ruleId.trim().toUpperCase(), sev);
  }

  const activeFindings: AuditFinding[] = [];
  const suppressedFindings: Array<{ finding: AuditFinding; suppression: PolicySuppression }> = [];

  for (const rawFinding of result.findings) {
    let effectiveSeverity: Severity = rawFinding.severity;
    const ruleUpper = rawFinding.id.trim().toUpperCase();

    // Apply explicit severity overrides
    const overrideSev = overrideMap.get(ruleUpper);
    if (overrideSev !== undefined) {
      effectiveSeverity = overrideSev;
    }

    const effectiveFinding: AuditFinding =
      effectiveSeverity === rawFinding.severity
        ? rawFinding
        : { ...rawFinding, severity: effectiveSeverity };

    const matchingSup = activeSuppressions.find((sup) => {
      if (sup.ruleId.trim().toUpperCase() !== ruleUpper) return false;
      if (sup.file !== undefined && !matchGlob(sup.file, effectiveFinding.file)) {
        return false;
      }
      return true;
    });

    if (matchingSup) {
      suppressedFindings.push({ finding: effectiveFinding, suppression: matchingSup });
    } else {
      activeFindings.push(effectiveFinding);
    }
  }

  // Evaluate failOn threshold
  const failOnFailingFindings: AuditFinding[] =
    failOn === 'none'
      ? []
      : activeFindings.filter((f) => SEVERITY_RANK[f.severity] <= SEVERITY_RANK[failOn]);
  const failOnPassed = failOnFailingFindings.length === 0;

  // Enforce requirePinnedActions as a mandatory policy gate regardless of failOn or
  // downward severityOverrides (while honoring active unexpired suppressions).
  const unpinnedActionFindings: AuditFinding[] =
    policy.requirePinnedActions === true
      ? activeFindings.filter((f) => PINNED_ACTION_RULE_IDS.has(f.id.trim().toUpperCase()))
      : [];
  const pinnedActionsPassed = unpinnedActionFindings.length === 0;

  const failingSet = new Set<AuditFinding>([...failOnFailingFindings, ...unpinnedActionFindings]);
  const failingFindings: AuditFinding[] = activeFindings.filter((f) => failingSet.has(f));

  // Evaluate cent-exact monthly CI spend budget gate
  const effectiveBudgetLimit =
    options?.maxMonthlyCiCostUsdOverride !== undefined &&
    Number.isFinite(options.maxMonthlyCiCostUsdOverride) &&
    options.maxMonthlyCiCostUsdOverride >= 0
      ? options.maxMonthlyCiCostUsdOverride
      : policy.maxMonthlyCiCostUsd;

  let budgetGate: BudgetGateResult | undefined;
  if (effectiveBudgetLimit !== undefined) {
    const actualUsd = isBatchAuditResult(result)
      ? (result.monthlyCostSummary?.currentUsd ?? 0)
      : (result.costSimulation?.monthlyBilledCostUsd ?? 0);

    const limitCents = Math.round(effectiveBudgetLimit * 100);
    const actualCents = Math.round(actualUsd * 100);
    const budgetPassed = actualCents <= limitCents;
    const overageUsd = budgetPassed ? 0 : Number(((actualCents - limitCents) / 100).toFixed(2));

    budgetGate = {
      limitUsd: Number((limitCents / 100).toFixed(2)),
      actualUsd: Number((actualCents / 100).toFixed(2)),
      passed: budgetPassed,
      overageUsd,
    };
  }

  // Compute updated posture score over active findings
  let posture;
  if (isBatchAuditResult(result)) {
    const perFileActive = result.files.map((entry) => {
      const fileActive = activeFindings.filter((f) => f.file === entry.file);
      return computePostureScore(fileActive);
    });
    posture = computeBatchPostureScore(perFileActive, activeFindings);
  } else {
    posture = computePostureScore(activeFindings);
  }

  const reasons: string[] = [];
  if (!failOnPassed) {
    reasons.push(
      `${failOnFailingFindings.length} active finding(s) meet or exceed failOn threshold "${failOn}".`,
    );
  }
  if (!pinnedActionsPassed) {
    reasons.push(
      `Policy requires SHA-pinned actions (requirePinnedActions: true), but ${unpinnedActionFindings.length} unpinned action finding(s) remain active.`,
    );
  }
  if (budgetGate && !budgetGate.passed) {
    reasons.push(
      `Estimated monthly CI spend ($${budgetGate.actualUsd.toFixed(2)}) exceeds budget limit ($${budgetGate.limitUsd.toFixed(2)}) by $${budgetGate.overageUsd.toFixed(2)}.`,
    );
  }
  if (expiredSuppressions.length > 0) {
    reasons.push(
      `${expiredSuppressions.length} policy suppression(s) expired as of ${nowYmd} and were auto-reactivated.`,
    );
  }

  const passed =
    failOnPassed &&
    pinnedActionsPassed &&
    (budgetGate === undefined || budgetGate.passed);

  return {
    passed,
    failOn,
    failOnPassed,
    failingFindings,
    activeFindings,
    suppressedFindings,
    expiredSuppressions,
    ...(budgetGate !== undefined ? { budgetGate } : {}),
    posture,
    reasons,
  };
}

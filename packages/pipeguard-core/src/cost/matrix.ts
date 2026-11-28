import { isMap, isScalar, isSeq, type Document, type Node, type YAMLMap } from 'yaml';
import {
  asYamlMap,
  getMapEntries,
  getMapEntry,
  getScalarStringOrNumber,
  getSeqItems,
  resolveNode,
} from '../parsers/yaml-ast.js';
import { extractGhaExpressions } from '../rules/gha/expressions.js';
import type { ExpandedMatrixResult } from '../types.js';

export const MAX_MATRIX_EXPANSION_PER_JOB = 256;

const MAX_JS_VALUE_DEPTH = 6;
const MAX_CELL_NODE_BUDGET = 512;
const MAX_JOB_NODE_BUDGET = 4096;
const MAX_RUNS_ON_DEPTH = 16;

interface NodeBudget {
  remaining: number;
}

/**
 * Safe bounded AST-to-JS conversion for matrix cells (never calls unconstrained doc.toJS()).
 * Enforces a shared mutable node budget across all recursive calls to defeat
 * exponential diamond/billion-laughs YAML alias trees in < 10 ms.
 */
function nodeToSafeValue(
  node: Node | null,
  doc: Document,
  depth = 0,
  budget: NodeBudget = { remaining: MAX_CELL_NODE_BUDGET },
): unknown {
  if (!node || depth > MAX_JS_VALUE_DEPTH || budget.remaining <= 0) return null;
  budget.remaining -= 1;

  const resolved = resolveNode(node, doc);
  if (!resolved) return null;

  if (isScalar(resolved)) {
    return resolved.value;
  }
  if (isSeq(resolved)) {
    const items = getSeqItems(resolved, doc);
    const limit = Math.min(items.length, 64);
    const out: unknown[] = [];
    for (let i = 0; i < limit; i += 1) {
      if (budget.remaining <= 0) break;
      out.push(nodeToSafeValue(items[i] ?? null, doc, depth + 1, budget));
    }
    return out;
  }
  if (isMap(resolved)) {
    const obj: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    for (const entry of getMapEntries(resolved, doc)) {
      if (budget.remaining <= 0) break;
      if (entry.key === '__proto__' || entry.key === 'constructor' || entry.key === 'prototype') {
        continue;
      }
      obj[entry.key] = nodeToSafeValue(entry.valueNode, doc, depth + 1, budget);
    }
    return obj;
  }
  return null;
}

function readCellWithBudgets(node: Node | null, doc: Document, jobBudget: NodeBudget): unknown {
  if (jobBudget.remaining <= 0) return null;
  const allowance = Math.min(MAX_CELL_NODE_BUDGET, jobBudget.remaining);
  const cellBudget: NodeBudget = { remaining: allowance };
  const val = nodeToSafeValue(node, doc, 0, cellBudget);
  const spent = allowance - cellBudget.remaining;
  jobBudget.remaining = Math.max(0, jobBudget.remaining - spent);
  return val;
}

function deepEqual(a: unknown, b: unknown, depth = 0): boolean {
  if (Object.is(a, b)) return true;
  if (depth > MAX_JS_VALUE_DEPTH) return false;
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') {
    // Allow string/number match if YAML serialized "20" vs 20 only when identical type fails?
    // GitHub Actions compares strict value types except stringify in display; keep strict equality.
    return false;
  }
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
      if (!deepEqual(a[i], b[i], depth + 1)) return false;
    }
    return true;
  }
  const aRec = a as Record<string, unknown>;
  const bRec = b as Record<string, unknown>;
  const aKeys = Object.keys(aRec);
  const bKeys = Object.keys(bRec);
  if (aKeys.length !== bKeys.length) return false;
  for (const k of aKeys) {
    if (!Object.prototype.hasOwnProperty.call(bRec, k)) return false;
    if (!deepEqual(aRec[k], bRec[k], depth + 1)) return false;
  }
  return true;
}

function cloneRow(row: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(row)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    out[k] = v;
  }
  return out;
}

function readObjectList(
  node: Node | null,
  doc: Document,
  jobBudget: NodeBudget,
): Array<Record<string, unknown>> {
  if (!isSeq(node)) return [];
  const list: Array<Record<string, unknown>> = [];
  for (const item of getSeqItems(node, doc)) {
    if (!isMap(item)) continue;
    const obj: Record<string, unknown> = {};
    for (const entry of getMapEntries(item, doc)) {
      if (entry.key === '__proto__' || entry.key === 'constructor' || entry.key === 'prototype') {
        continue;
      }
      obj[entry.key] = readCellWithBudgets(entry.valueNode, doc, jobBudget);
    }
    list.push(obj);
  }
  return list;
}

/**
 * Expands a GitHub Actions `strategy.matrix` block following official evaluation order:
 * 1. Base cartesian product (capped at MAX_MATRIX_EXPANSION_PER_JOB = 256)
 * 2. `exclude` applied BEFORE `include`
 * 3. `include` augments all matching rows, or appends a new row if 0 rows match
 */
export function expandJobMatrix(jobMap: YAMLMap, doc: Document): ExpandedMatrixResult {
  const strategyEntry = getMapEntry(jobMap, 'strategy', doc);
  const strategyMap = strategyEntry ? asYamlMap(strategyEntry.valueNode, doc) : null;
  if (!strategyMap) {
    return { rows: [{}], theoreticalCount: 1, truncated: false, isDynamic: false };
  }

  const matrixEntry = getMapEntry(strategyMap, 'matrix', doc);
  if (!matrixEntry || !matrixEntry.valueNode) {
    return { rows: [{}], theoreticalCount: 1, truncated: false, isDynamic: false };
  }

  if (isScalar(matrixEntry.valueNode)) {
    return { rows: [{}], theoreticalCount: 1, truncated: false, isDynamic: true };
  }

  const matrixMap = asYamlMap(matrixEntry.valueNode, doc);
  if (!matrixMap) {
    return { rows: [{}], theoreticalCount: 1, truncated: false, isDynamic: false };
  }

  const baseDimensions: Array<{ key: string; values: unknown[] }> = [];
  let excludeList: Array<Record<string, unknown>> = [];
  let includeList: Array<Record<string, unknown>> = [];
  let isDynamic = false;
  const jobBudget: NodeBudget = { remaining: MAX_JOB_NODE_BUDGET };

  for (const entry of getMapEntries(matrixMap, doc)) {
    if (entry.key === 'exclude') {
      excludeList = readObjectList(entry.valueNode, doc, jobBudget);
      continue;
    }
    if (entry.key === 'include') {
      includeList = readObjectList(entry.valueNode, doc, jobBudget);
      continue;
    }
    if (entry.key === '__proto__' || entry.key === 'constructor' || entry.key === 'prototype') {
      continue;
    }

    if (isSeq(entry.valueNode)) {
      const values = getSeqItems(entry.valueNode, doc).map((item) =>
        readCellWithBudgets(item, doc, jobBudget),
      );
      baseDimensions.push({ key: entry.key, values });
    } else if (isScalar(entry.valueNode)) {
      isDynamic = true;
      baseDimensions.push({ key: entry.key, values: [entry.valueNode.value] });
    }
  }

  let rows: Array<Record<string, unknown>> = [];
  let theoreticalCount = 1;
  let truncated = false;

  if (baseDimensions.length > 0) {
    for (const dim of baseDimensions) {
      if (dim.values.length === 0) {
        theoreticalCount = 0;
        break;
      }
      theoreticalCount = Math.min(Number.MAX_SAFE_INTEGER, theoreticalCount * dim.values.length);
    }

    if (theoreticalCount > 0) {
      rows = [{}];
      for (const dim of baseDimensions) {
        const nextRows: Array<Record<string, unknown>> = [];
        for (const row of rows) {
          for (const val of dim.values) {
            if (nextRows.length >= MAX_MATRIX_EXPANSION_PER_JOB) {
              truncated = true;
              break;
            }
            const nextRow = cloneRow(row);
            nextRow[dim.key] = val;
            nextRows.push(nextRow);
          }
          if (nextRows.length >= MAX_MATRIX_EXPANSION_PER_JOB) {
            if (theoreticalCount > MAX_MATRIX_EXPANSION_PER_JOB) {
              truncated = true;
            }
            break;
          }
        }
        rows = nextRows;
      }
    }
  } else {
    theoreticalCount = includeList.length > 0 ? includeList.length : 1;
    if (includeList.length === 0) {
      return { rows: [{}], theoreticalCount: 1, truncated: false, isDynamic };
    }
  }

  // Apply `exclude` BEFORE `include`
  if (excludeList.length > 0 && rows.length > 0) {
    rows = rows.filter((row) => {
      for (const excl of excludeList) {
        const exclEntries = Object.entries(excl);
        if (exclEntries.length === 0) continue;
        const allMatch = exclEntries.every(
          ([k, v]) => Object.prototype.hasOwnProperty.call(row, k) && deepEqual(row[k], v),
        );
        if (allMatch) return false;
      }
      return true;
    });
  }

  // Apply `include` AFTER `exclude`
  for (const inc of includeList) {
    const incKeys = Object.keys(inc);
    if (incKeys.length === 0) continue;

    let matchedAny = false;
    for (const row of rows) {
      const sharedKeys = incKeys.filter((k) => Object.prototype.hasOwnProperty.call(row, k));
      if (sharedKeys.length === 0) continue;
      const matches = sharedKeys.every((k) => deepEqual(row[k], inc[k]));
      if (matches) {
        matchedAny = true;
        for (const [k, v] of Object.entries(inc)) {
          row[k] = v;
        }
      }
    }

    if (!matchedAny) {
      if (rows.length < MAX_MATRIX_EXPANSION_PER_JOB) {
        rows.push(cloneRow(inc));
      } else {
        truncated = true;
      }
    }
  }

  if (rows.length === 0 && theoreticalCount === 0 && includeList.length === 0) {
    return { rows: [], theoreticalCount: 0, truncated, isDynamic };
  }

  return {
    rows,
    theoreticalCount: Math.max(theoreticalCount, rows.length),
    truncated: truncated || theoreticalCount > MAX_MATRIX_EXPANSION_PER_JOB,
    isDynamic,
  };
}

const MATRIX_ACCESS_SEGMENT_RE =
  /^(?:\.([A-Za-z0-9_-]+)|\s*\[\s*'([A-Za-z0-9_.-]+)'\s*\]|\s*\[\s*"([A-Za-z0-9_.-]+)"\s*\]|\s*\[\s*(\d+)\s*\])/;

function parseMatrixPathSegments(innerExpr: string): string[] | null {
  const trimmed = innerExpr.trim();
  if (!trimmed.startsWith('matrix')) return null;
  let rest = trimmed.slice('matrix'.length);
  if (rest.length === 0) return null;

  const parts: string[] = [];
  while (rest.length > 0) {
    const m = MATRIX_ACCESS_SEGMENT_RE.exec(rest);
    if (!m) return null;
    const seg = m[1] ?? m[2] ?? m[3] ?? m[4];
    if (seg === undefined) return null;
    parts.push(seg);
    rest = rest.slice(m[0].length);
  }
  return parts.length > 0 ? parts : null;
}

function getMatrixProperty(row: Record<string, unknown>, parts: readonly string[]): unknown {
  let current: unknown = row;
  for (const part of parts) {
    if (part === '__proto__' || part === 'constructor' || part === 'prototype') {
      return undefined;
    }
    if (current === null || typeof current !== 'object') {
      return undefined;
    }
    if (Array.isArray(current)) {
      if (!/^\d+$/.test(part)) return undefined;
      const idx = Number.parseInt(part, 10);
      if (idx < 0 || idx >= current.length) return undefined;
      current = current[idx];
      continue;
    }
    const rec = current as Record<string, unknown>;
    if (!Object.prototype.hasOwnProperty.call(rec, part)) {
      return undefined;
    }
    current = rec[part];
  }
  return current;
}

function interpolateMatrixExpression(raw: string, row: Record<string, unknown>): string | string[] {
  const trimmed = raw.trim();
  const exprs = extractGhaExpressions(trimmed);

  // Pure single expression `${{ matrix.os }}` or `${{ matrix.target['os'] }}` may resolve to string[]
  if (exprs.length === 1 && exprs[0]?.index === 0 && exprs[0].length === trimmed.length) {
    const parts = parseMatrixPathSegments(exprs[0].inner);
    if (parts !== null) {
      const resolved = getMatrixProperty(row, parts);
      if (Array.isArray(resolved)) {
        return resolved.map((item) => String(item));
      }
      if (resolved !== undefined && resolved !== null) {
        return String(resolved);
      }
      return trimmed;
    }
  }

  // Embedded interpolation(s)
  const rawExprs = extractGhaExpressions(raw);
  if (rawExprs.length === 0) return raw;

  let out = '';
  let lastEnd = 0;
  for (const expr of rawExprs) {
    out += raw.slice(lastEnd, expr.index);
    const parts = parseMatrixPathSegments(expr.inner);
    const resolved = parts !== null ? getMatrixProperty(row, parts) : undefined;
    if (resolved !== undefined && resolved !== null) {
      out += String(resolved);
    } else {
      out += expr.fullMatch;
    }
    lastEnd = expr.index + expr.length;
  }
  out += raw.slice(lastEnd);
  return out;
}

/**
 * Resolves a job's `runs-on` node against an expanded matrix row, supporting:
 * - scalar string (`ubuntu-latest`, `${{ matrix.os }}`)
 * - array of strings (`['self-hosted', 'linux']`)
 * - object `{ group: '...', labels: [...] }`
 */
export function resolveRunsOnLabels(
  runsOnNode: Node | null | undefined,
  doc: Document,
  matrixRow: Record<string, unknown>,
  depth = 0,
  visited: Set<unknown> = new Set(),
): string[] {
  if (!runsOnNode || depth > MAX_RUNS_ON_DEPTH || visited.has(runsOnNode)) return [];
  const resolved = resolveNode(runsOnNode, doc);
  if (!resolved || visited.has(resolved)) return [];

  const pushInterpolated = (val: string, out: string[]): void => {
    const res = interpolateMatrixExpression(val, matrixRow);
    if (Array.isArray(res)) {
      for (const item of res) {
        const t = item.trim();
        if (t.length > 0) out.push(t);
      }
    } else if (res.trim().length > 0) {
      out.push(res.trim());
    }
  };

  if (isScalar(resolved)) {
    const s = getScalarStringOrNumber(resolved, doc);
    if (s === undefined) return [];
    const out: string[] = [];
    pushInterpolated(s, out);
    return out;
  }

  if (isSeq(resolved)) {
    visited.add(runsOnNode);
    visited.add(resolved);
    const out: string[] = [];
    for (const item of getSeqItems(resolved, doc)) {
      if (!item || visited.has(item)) continue;
      const s = getScalarStringOrNumber(item, doc);
      if (s !== undefined) {
        pushInterpolated(s, out);
      } else if (isMap(item) || isSeq(item)) {
        out.push(...resolveRunsOnLabels(item, doc, matrixRow, depth + 1, visited));
      }
    }
    return out;
  }

  if (isMap(resolved)) {
    visited.add(runsOnNode);
    visited.add(resolved);
    const out: string[] = [];
    const labelsEntry = getMapEntry(resolved, 'labels', doc);
    if (labelsEntry?.valueNode) {
      out.push(...resolveRunsOnLabels(labelsEntry.valueNode, doc, matrixRow, depth + 1, visited));
    }
    const groupEntry = getMapEntry(resolved, 'group', doc);
    if (out.length === 0 && groupEntry?.valueNode) {
      const g = getScalarStringOrNumber(groupEntry.valueNode, doc);
      if (g !== undefined) pushInterpolated(g, out);
    }
    return out;
  }

  return [];
}

export function formatMatrixDisplayName(jobId: string, row: Record<string, unknown>): string {
  const entries = Object.entries(row);
  if (entries.length === 0) return jobId;
  const parts = entries.map(([, v]) => {
    if (v === null || v === undefined) return 'null';
    if (typeof v === 'object') return JSON.stringify(v);
    return String(v);
  });
  return `${jobId} (${parts.join(', ')})`;
}

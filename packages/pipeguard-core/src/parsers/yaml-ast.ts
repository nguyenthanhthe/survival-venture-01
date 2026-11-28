import {
  LineCounter,
  isAlias,
  isMap,
  isNode,
  isPair,
  isScalar,
  isSeq,
  parseAllDocuments,
  type Document,
  type Node,
  type Pair,
  type Range,
  type Scalar,
  type YAMLMap,
  type YAMLSeq,
} from 'yaml';
import type { ParseDiagnostic, ParseError, SourceLocation } from '../types.js';

export interface ParsedYamlStream {
  source: string;
  lineCounter: LineCounter;
  docs: Document.Parsed[];
  diagnostics: ParseDiagnostic[];
  errors: ParseError[];
}

export interface ResolvedMapEntry {
  key: string;
  pair: Pair;
  keyNode: Node | null;
  valueNode: Node | null;
  posNode: Node | Pair;
  fromMerge: boolean;
}

const MAX_ALIAS_DEPTH = 16;
const MAX_MERGE_DEPTH = 8;
const MAX_MAP_ENTRIES = 500;
const MAX_MERGE_VISITS = 256;

export function stripBom(input: string): string {
  return input.startsWith('\uFEFF') ? input.slice(1) : input;
}

export function clampLocation(loc: Partial<SourceLocation>): SourceLocation {
  const line = Math.max(1, Math.floor(loc.line ?? 1));
  const column = Math.max(1, Math.floor(loc.column ?? 1));
  const endLine = Math.max(line, Math.floor(loc.endLine ?? line));
  const rawEndCol = Math.max(1, Math.floor(loc.endColumn ?? column + 1));
  const endColumn = endLine === line ? Math.max(column + 1, rawEndCol) : rawEndCol;
  return { line, column, endLine, endColumn };
}

export function offsetToLineCol(
  offset: number,
  lineCounter: LineCounter,
  sourceLength: number,
): { line: number; col: number } {
  const safeOffset = Math.max(0, Math.min(offset, sourceLength));
  if (lineCounter.lineStarts.length === 0) {
    return { line: 1, col: safeOffset + 1 };
  }
  const pos = lineCounter.linePos(safeOffset);
  return {
    line: Math.max(1, pos.line),
    col: Math.max(1, pos.col),
  };
}

export function rangeToLocation(
  range: Range | null | undefined,
  lineCounter: LineCounter,
  source: string,
  fallback: SourceLocation = { line: 1, column: 1, endLine: 1, endColumn: 2 },
): SourceLocation {
  if (!range) return clampLocation(fallback);
  const start = Math.max(0, Math.min(range[0], source.length));
  const rawEnd = Math.max(start, Math.min(range[1], source.length));

  let lastChar = rawEnd > start ? rawEnd - 1 : start;
  while (lastChar > start && (source[lastChar] === '\n' || source[lastChar] === '\r')) {
    lastChar -= 1;
  }

  const startPos = offsetToLineCol(start, lineCounter, source.length);
  const endCharPos = offsetToLineCol(lastChar, lineCounter, source.length);
  const endColumn = rawEnd > start ? endCharPos.col + 1 : startPos.col + 1;

  return clampLocation({
    line: startPos.line,
    column: startPos.col,
    endLine: endCharPos.line,
    endColumn,
  });
}

export function getNodeLocation(
  node: Node | Pair | null | undefined,
  lineCounter: LineCounter,
  source: string,
  fallback: SourceLocation = { line: 1, column: 1, endLine: 1, endColumn: 2 },
): SourceLocation {
  if (!node) return clampLocation(fallback);

  if (isPair(node)) {
    return getPairLocation(node, lineCounter, source, fallback);
  }

  if (isNode(node) && node.range) {
    return rangeToLocation(node.range, lineCounter, source, fallback);
  }

  return clampLocation(fallback);
}

export function getPairLocation(
  pair: Pair,
  lineCounter: LineCounter,
  source: string,
  fallback: SourceLocation = { line: 1, column: 1, endLine: 1, endColumn: 2 },
): SourceLocation {
  const keyRange = isNode(pair.key) ? pair.key.range : null;
  const valRange = isNode(pair.value) ? pair.value.range : null;

  if (keyRange && valRange) {
    return rangeToLocation(
      [keyRange[0], valRange[1], valRange[2]],
      lineCounter,
      source,
      fallback,
    );
  }
  if (keyRange) {
    return rangeToLocation(keyRange, lineCounter, source, fallback);
  }
  if (valRange) {
    return rangeToLocation(valRange, lineCounter, source, fallback);
  }
  return clampLocation(fallback);
}

/**
 * Maps a character offset/length inside a Scalar's decoded string value back to
 * exact 1-indexed file line & column coordinates (including multiline block scalars `|`, `>`).
 */
export function locateSubstringInScalar(
  scalar: Scalar,
  matchIndexInValue: number,
  matchLength: number,
  lineCounter: LineCounter,
  source: string,
): SourceLocation {
  const fallback = getNodeLocation(scalar, lineCounter, source);
  if (typeof scalar.value !== 'string' || !scalar.range) {
    return fallback;
  }

  const value = scalar.value;
  const safeIndex = Math.max(0, Math.min(matchIndexInValue, value.length));
  const safeLen = Math.max(1, Math.min(matchLength, Math.max(1, value.length - safeIndex)));
  const rangeStart = Math.max(0, Math.min(scalar.range[0], source.length));
  const rangeEnd = Math.max(rangeStart, Math.min(scalar.range[1], source.length));
  const rawSlice = source.slice(rangeStart, rangeEnd);

  if (scalar.type === 'BLOCK_LITERAL' || scalar.type === 'BLOCK_FOLDED') {
    const firstNewline = rawSlice.indexOf('\n');
    if (firstNewline >= 0) {
      const contentOffset = rangeStart + firstNewline + 1;
      const contentStartPos = offsetToLineCol(contentOffset, lineCounter, source.length);
      const rawContent = source.slice(contentOffset, rangeEnd);
      const physicalLines = rawContent.split(/\r?\n/);

      if (scalar.type === 'BLOCK_LITERAL') {
        const valueLines = value.split('\n');

        // Determine the exact indentation stripped by YAML (handles `|`, `|-`, `|2`, etc.
        // without double-counting extra leading spaces preserved inside `scalar.value`).
        let fallbackStrippedIndent = 0;
        for (let idx = 0; idx < physicalLines.length; idx += 1) {
          const phys = physicalLines[idx] ?? '';
          const decoded = valueLines[idx] ?? '';
          if (decoded.length > 0 && phys.length >= decoded.length && phys.endsWith(decoded)) {
            const prefixLen = phys.length - decoded.length;
            if (/^ *$/.test(phys.slice(0, prefixLen))) {
              fallbackStrippedIndent = prefixLen;
              break;
            }
          }
          if (phys.trim().length > 0) {
            const indentMatch = /^( *)/.exec(phys);
            fallbackStrippedIndent = indentMatch?.[1]?.length ?? 0;
            break;
          }
        }

        const strippedIndentForLine = (lineIdx: number): number => {
          const phys = physicalLines[lineIdx] ?? '';
          const decoded = valueLines[lineIdx] ?? '';
          if (decoded.length > 0 && phys.length >= decoded.length && phys.endsWith(decoded)) {
            const prefixLen = phys.length - decoded.length;
            if (/^ *$/.test(phys.slice(0, prefixLen))) {
              return prefixLen;
            }
          }
          return fallbackStrippedIndent;
        };

        const before = value.slice(0, safeIndex);
        const beforeLines = before.split('\n');
        const relLineIdx = beforeLines.length - 1;
        const relCol = beforeLines[relLineIdx]?.length ?? 0;

        const matchedText = value.slice(safeIndex, safeIndex + safeLen);
        const matchedLines = matchedText.split('\n');
        const endRelLineIdx = relLineIdx + matchedLines.length - 1;
        const endRelCol =
          matchedLines.length === 1
            ? relCol + (matchedLines[0]?.length ?? 0)
            : (matchedLines[matchedLines.length - 1]?.length ?? 0);

        const targetLine = contentStartPos.line + relLineIdx;
        const targetEndLine = contentStartPos.line + endRelLineIdx;
        const physicalLine = physicalLines[relLineIdx] ?? '';
        const physicalEndLine = physicalLines[endRelLineIdx] ?? '';

        const startStrip = strippedIndentForLine(relLineIdx);
        const endStrip = strippedIndentForLine(endRelLineIdx);

        const col = Math.min(startStrip + relCol + 1, Math.max(1, physicalLine.length + 1));
        const endCol = Math.min(
          endStrip + endRelCol + 1,
          Math.max(col + 1, physicalEndLine.length + 2),
        );

        return clampLocation({
          line: targetLine,
          column: col,
          endLine: targetEndLine,
          endColumn: endCol,
        });
      }

      // BLOCK_FOLDED: search directly in rawContent starting at >= safeIndex to distinguish duplicates
      const snippet = value.slice(safeIndex, safeIndex + Math.min(safeLen, 64));
      if (snippet.length > 0) {
        const searchFrom = Math.min(rawContent.length, safeIndex);
        let foundIdx = rawContent.indexOf(snippet, searchFrom);
        if (foundIdx < 0) {
          foundIdx = rawContent.indexOf(snippet);
        }
        if (foundIdx >= 0) {
          return rangeToLocation(
            [
              contentOffset + foundIdx,
              contentOffset + foundIdx + safeLen,
              contentOffset + foundIdx + safeLen,
            ],
            lineCounter,
            source,
            fallback,
          );
        }
      }
    }
  }

  // Plain or quoted scalar: locate directly inside rawSlice starting at >= quoteOffset + safeIndex
  // (every YAML escape/fold sequence expands to <= its raw source length, so raw index >= quoteOffset + safeIndex)
  const quoteOffset =
    scalar.type === 'QUOTE_SINGLE' || scalar.type === 'QUOTE_DOUBLE' ? 1 : 0;
  const targetSnippet = value.slice(safeIndex, safeIndex + Math.min(safeLen, 80));
  if (targetSnippet.length > 0) {
    const searchFrom = Math.min(rawSlice.length, quoteOffset + safeIndex);
    let directIdx = rawSlice.indexOf(targetSnippet, searchFrom);
    if (directIdx < 0) {
      directIdx = rawSlice.indexOf(targetSnippet);
    }
    if (directIdx >= 0) {
      const absStart = rangeStart + directIdx;
      const absEnd = Math.min(rangeEnd, absStart + safeLen);
      return rangeToLocation([absStart, absEnd, absEnd], lineCounter, source, fallback);
    }
  }

  // Approximate for single-line quoted scalar with escapes
  const approxStart = Math.min(rangeEnd, rangeStart + quoteOffset + safeIndex);
  const approxEnd = Math.min(rangeEnd, approxStart + safeLen);
  return rangeToLocation([approxStart, approxEnd, approxEnd], lineCounter, source, fallback);
}

/**
 * Safely parses single-doc or multi-doc YAML using yaml v2 LineCounter with
 * console warnings silenced, merge keys enabled, and alias count capped.
 */
export function parseYamlStream(rawSource: string): ParsedYamlStream {
  const source = stripBom(rawSource);
  const lineCounter = new LineCounter();
  const docs = parseAllDocuments(source, {
    lineCounter,
    merge: true,
    logLevel: 'silent',
    prettyErrors: true,
    uniqueKeys: false,
    strict: false,
  });

  const diagnostics: ParseDiagnostic[] = [];
  const errors: ParseError[] = [];

  for (const doc of docs) {
    for (const err of doc.errors) {
      const startLinePos = err.linePos?.[0];
      const endLinePos = err.linePos?.[1];
      const fallbackPos = offsetToLineCol(err.pos[0], lineCounter, source.length);
      const line = Math.max(1, startLinePos?.line ?? fallbackPos.line);
      const column = Math.max(1, startLinePos?.col ?? fallbackPos.col);
      const endLine = Math.max(line, endLinePos?.line ?? line);
      const endColumn = Math.max(column + 1, endLinePos?.col ?? column + 1);

      diagnostics.push({
        severity: 'error',
        message: err.message,
        location: { line, column, endLine, endColumn },
      });
      errors.push({
        message: err.message,
        line,
        column,
      });
    }

    for (const warn of doc.warnings) {
      const startLinePos = warn.linePos?.[0];
      const fallbackPos = offsetToLineCol(warn.pos[0], lineCounter, source.length);
      const line = Math.max(1, startLinePos?.line ?? fallbackPos.line);
      const column = Math.max(1, startLinePos?.col ?? fallbackPos.col);
      diagnostics.push({
        severity: 'warning',
        message: warn.message,
        location: { line, column, endLine: line, endColumn: column + 1 },
      });
    }
  }

  return { source, lineCounter, docs, diagnostics, errors };
}

export function isYamlMergeKey(node: unknown): boolean {
  if (!isScalar(node)) return false;
  if (node.value === '<<') return true;
  if (
    typeof node.value === 'symbol' &&
    (node.source === '<<' || node.value.description === '<<')
  ) {
    return true;
  }
  return false;
}

export function getScalarKeyString(node: unknown): string | null {
  if (typeof node === 'string') return node;
  if (typeof node === 'number' && Number.isFinite(node)) return String(node);
  if (typeof node === 'boolean') return String(node);
  if (!isScalar(node)) return null;
  if (isYamlMergeKey(node)) return '<<';
  if (typeof node.value === 'string') return node.value;
  if (typeof node.value === 'boolean') {
    if (typeof node.source === 'string' && node.source.length > 0) {
      return node.source;
    }
    return String(node.value);
  }
  if (typeof node.value === 'number' && Number.isFinite(node.value)) {
    return String(node.value);
  }
  return null;
}

/**
 * Matches GitHub Actions root `on:` key in both YAML 1.2 (string `'on'`)
 * and YAML 1.1 (`%YAML 1.1` where bare `on:` parses as boolean `true` with `source: 'on'`).
 */
export function isGhaOnKey(node: unknown): boolean {
  if (node === 'on') return true;
  if (!isScalar(node)) return false;
  if (node.value === 'on') return true;
  if (
    node.value === true &&
    typeof node.source === 'string' &&
    node.source.trim().toLowerCase() === 'on'
  ) {
    return true;
  }
  return false;
}

interface DocumentAliasIndex {
  /** Maps each parsed Alias AST node in `doc` to its pre-order YAML 1.2 target (or `null`). */
  aliasTargets: WeakMap<object, Node | null>;
  /** Maps each anchor name to its last anchored Node in document order (O(1) fallback for unattached aliases). */
  anchorByName: Map<string, Node>;
}

const docAliasIndexCache = new WeakMap<Document, DocumentAliasIndex>();

/**
 * Maps cloned Alias instances created by `cloneDetached()` back to their canonical original
 * AST Alias node (path-compressed) so cloned subtrees resolve in O(1) with exact document-order
 * semantics even before re-attachment or when anchors are redefined later in the document.
 */
const clonedAliasOrigin = new WeakMap<object, object>();

function getOrBuildDocumentAliasIndex(doc: Document): DocumentAliasIndex {
  const cached = docAliasIndexCache.get(doc);
  if (cached) return cached;

  const aliasTargets = new WeakMap<object, Node | null>();
  const anchorByName = new Map<string, Node>();
  const index: DocumentAliasIndex = { aliasTargets, anchorByName };
  docAliasIndexCache.set(doc, index);

  if (doc.contents == null) {
    return index;
  }

  // Explicit LIFO stack simulating exact pre-order DFS matching yaml v2 `visit(doc)`:
  // - Record `&anchor` on a node BEFORE visiting its children (self-refs resolve to self).
  // - For `YAMLMap` / `YAMLSeq`: push items in reverse (`length - 1 .. 0`) so index 0 pops first.
  // - For `Pair`: push `value` first, then `key`, so `key` pops strictly before `value`.
  const stack: unknown[] = [doc.contents];
  const visited = new Set<object>();

  while (stack.length > 0) {
    const current = stack.pop();
    if (current == null || typeof current !== 'object') continue;
    if (visited.has(current)) continue;
    visited.add(current);

    if (isAlias(current)) {
      aliasTargets.set(current, anchorByName.get(current.source) ?? null);
      continue;
    }

    if (isScalar(current)) {
      if (current.anchor) {
        anchorByName.set(current.anchor, current);
      }
      continue;
    }

    if (isMap(current) || isSeq(current)) {
      if (current.anchor) {
        anchorByName.set(current.anchor, current);
      }
      const items = current.items;
      for (let i = items.length - 1; i >= 0; i -= 1) {
        const item = items[i];
        if (item != null && typeof item === 'object') {
          stack.push(item);
        }
      }
      continue;
    }

    if (isPair(current)) {
      if (current.value != null && typeof current.value === 'object') {
        stack.push(current.value);
      }
      if (current.key != null && typeof current.key === 'object') {
        stack.push(current.key);
      }
    }
  }

  return index;
}

/**
 * Builds (or returns the cached) single-pass iterative O(|V|) per-document YAML alias index.
 * Auto-fixers call this immediately after parsing to snapshot pristine anchor bindings before
 * any AST mutations occur.
 */
export function buildDocumentAliasIndex(doc: Document): WeakMap<object, Node | null> {
  return getOrBuildDocumentAliasIndex(doc).aliasTargets;
}

function resolveAliasOnce(alias: Node, doc: Document): Node | null {
  if (!isAlias(alias)) return alias;
  const index = getOrBuildDocumentAliasIndex(doc);
  const canonical = clonedAliasOrigin.get(alias) ?? alias;
  if (index.aliasTargets.has(canonical)) {
    return index.aliasTargets.get(canonical) ?? null;
  }
  return index.anchorByName.get(alias.source) ?? null;
}

export function resolveNode(node: unknown, doc: Document, depth = 0): Node | null {
  if (!isNode(node)) return null;
  if (!isAlias(node)) return node;
  if (depth >= MAX_ALIAS_DEPTH) return null;
  const resolved = resolveAliasOnce(node, doc);
  if (!resolved) return null;
  return resolveNode(resolved, doc, depth + 1);
}

/**
 * Returns resolved map entries with own keys taking precedence over `<<:` merged maps.
 * For merged entries, `posNode` points to the `<<` pair inside the consuming map
 * so line/col diagnostics point inside the affected resource/service.
 */
export function getMapEntries(
  map: YAMLMap,
  doc: Document,
  depth = 0,
  expandedMaps: Set<YAMLMap> = new Set(),
  visitBudget: { remaining: number } = { remaining: MAX_MERGE_VISITS },
): ResolvedMapEntry[] {
  if (depth > MAX_MERGE_DEPTH || expandedMaps.has(map) || visitBudget.remaining <= 0) return [];
  expandedMaps.add(map);
  visitBudget.remaining -= 1;

  const entries: ResolvedMapEntry[] = [];
  const seenKeys = new Set<string>();
  const mergePairs: Pair[] = [];

  for (const item of map.items) {
    if (!isPair(item)) continue;
    const keyStr = getScalarKeyString(item.key);
    if (keyStr === null) continue;

    if (keyStr === '<<') {
      mergePairs.push(item);
      continue;
    }

    if (entries.length >= MAX_MAP_ENTRIES) break;
    const normalizedSeen = isGhaOnKey(item.key) ? 'on' : keyStr;
    seenKeys.add(normalizedSeen);

    entries.push({
      key: keyStr,
      pair: item,
      keyNode: isNode(item.key) ? item.key : null,
      valueNode: resolveNode(item.value, doc),
      posNode: item,
      fromMerge: false,
    });
  }

  // Process `<<:` merge pairs after own keys (explicit own keys win).
  // Sharing `expandedMaps` + `visitBudget` prevents exponential diamond DAG alias bombs
  // while remaining exact for YAML merge semantics (first expansion already populates `seenKeys`).
  for (const mergePair of mergePairs) {
    if (entries.length >= MAX_MAP_ENTRIES || visitBudget.remaining <= 0) break;
    const rawMergeTarget = resolveNode(mergePair.value, doc);
    const mergeMaps: YAMLMap[] = [];

    if (isMap(rawMergeTarget)) {
      if (!expandedMaps.has(rawMergeTarget)) {
        mergeMaps.push(rawMergeTarget);
      }
    } else if (isSeq(rawMergeTarget)) {
      const localSeen = new Set<YAMLMap>();
      for (const seqItem of rawMergeTarget.items) {
        const resolvedItem = resolveNode(seqItem, doc);
        if (isMap(resolvedItem) && !expandedMaps.has(resolvedItem) && !localSeen.has(resolvedItem)) {
          localSeen.add(resolvedItem);
          mergeMaps.push(resolvedItem);
        }
      }
    }

    for (const targetMap of mergeMaps) {
      if (entries.length >= MAX_MAP_ENTRIES || visitBudget.remaining <= 0) break;
      const mergedEntries = getMapEntries(targetMap, doc, depth + 1, expandedMaps, visitBudget);
      for (const merged of mergedEntries) {
        if (entries.length >= MAX_MAP_ENTRIES) break;
        const normalizedSeen = isGhaOnKey(merged.pair.key) ? 'on' : merged.key;
        if (seenKeys.has(normalizedSeen)) continue;
        seenKeys.add(normalizedSeen);
        entries.push({
          ...merged,
          posNode: mergePair,
          fromMerge: true,
        });
      }
    }
  }

  return entries;
}

export function getMapEntry(
  map: YAMLMap,
  key: string,
  doc: Document,
): ResolvedMapEntry | undefined {
  const entries = getMapEntries(map, doc);
  for (const entry of entries) {
    if (key === 'on' && isGhaOnKey(entry.pair.key)) {
      return entry;
    }
    if (entry.key === key) {
      return entry;
    }
  }
  return undefined;
}

export function getScalarString(node: unknown, doc: Document): string | undefined {
  const resolved = resolveNode(node, doc);
  if (!isScalar(resolved)) return undefined;
  if (typeof resolved.value === 'string') return resolved.value;
  return undefined;
}

export function getScalarStringOrNumber(node: unknown, doc: Document): string | undefined {
  const resolved = resolveNode(node, doc);
  if (!isScalar(resolved)) return undefined;
  if (typeof resolved.value === 'string') return resolved.value;
  if (typeof resolved.value === 'number' && Number.isFinite(resolved.value)) {
    return String(resolved.value);
  }
  return undefined;
}

export function getScalarBool(node: unknown, doc: Document): boolean | undefined {
  const resolved = resolveNode(node, doc);
  if (!isScalar(resolved)) return undefined;
  if (typeof resolved.value === 'boolean') return resolved.value;
  return undefined;
}

export function getScalarNumber(node: unknown, doc: Document): number | undefined {
  const resolved = resolveNode(node, doc);
  if (!isScalar(resolved)) return undefined;
  if (typeof resolved.value === 'number' && Number.isFinite(resolved.value)) {
    return resolved.value;
  }
  return undefined;
}

export function getScalarInt(node: unknown, doc: Document): number | undefined {
  const resolved = resolveNode(node, doc);
  if (!isScalar(resolved)) return undefined;
  if (typeof resolved.value === 'number' && Number.isInteger(resolved.value)) {
    return resolved.value;
  }
  if (typeof resolved.value === 'string' && /^\d+$/.test(resolved.value.trim())) {
    const parsed = Number.parseInt(resolved.value.trim(), 10);
    if (Number.isSafeInteger(parsed)) return parsed;
  }
  return undefined;
}

export function getSeqItems(node: unknown, doc: Document): Array<Node | null> {
  const resolved = resolveNode(node, doc);
  if (!isSeq(resolved)) return [];
  return resolved.items.map((item) => resolveNode(item, doc));
}

export function asYamlMap(node: unknown, doc: Document): YAMLMap | null {
  const resolved = resolveNode(node, doc);
  return isMap(resolved) ? resolved : null;
}

export function asYamlSeq(node: unknown, doc: Document): YAMLSeq | null {
  const resolved = resolveNode(node, doc);
  return isSeq(resolved) ? resolved : null;
}

export function asYamlScalar(node: unknown, doc: Document): Scalar | null {
  const resolved = resolveNode(node, doc);
  return isScalar(resolved) ? resolved : null;
}

/**
 * Clones a YAMLMap or YAMLSeq, strips all nested `&anchor` definitions iteratively so
 * detached clones never mutate shared anchors or emit duplicate YAML anchors, and records
 * cloned `Alias` origins so `resolveNode()` resolves aliases inside detached clones in O(1).
 */
export function cloneDetached<T extends YAMLMap | YAMLSeq>(node: T): T {
  const cloned = node.clone() as T;
  const stack: Array<[unknown, unknown]> = [[node, cloned]];

  while (stack.length > 0) {
    const entry = stack.pop();
    if (!entry) continue;
    const [orig, copy] = entry;

    if (isAlias(orig) && isAlias(copy)) {
      clonedAliasOrigin.set(copy, clonedAliasOrigin.get(orig) ?? orig);
      continue;
    }

    if (isScalar(copy)) {
      delete copy.anchor;
      continue;
    }

    if (isMap(copy) || isSeq(copy)) {
      delete copy.anchor;
      const origItems = isMap(orig) || isSeq(orig) ? orig.items : null;
      const copyItems = copy.items;
      for (let i = copyItems.length - 1; i >= 0; i -= 1) {
        const copyItem = copyItems[i];
        const origItem = origItems ? origItems[i] : undefined;
        if (copyItem != null && typeof copyItem === 'object') {
          stack.push([origItem, copyItem]);
        }
      }
      continue;
    }

    if (isPair(copy)) {
      const origPair = isPair(orig) ? orig : null;
      if (copy.value != null && typeof copy.value === 'object') {
        stack.push([origPair ? origPair.value : undefined, copy.value]);
      }
      if (copy.key != null && typeof copy.key === 'object') {
        stack.push([origPair ? origPair.key : undefined, copy.key]);
      }
    }
  }

  return cloned;
}

/**
 * Two-pass iterative O(|V|) pre-serialization guard that resolves any `Alias` node whose
 * `&anchor` definition was removed, replaced, or shadowed by an earlier/later anchor of the
 * same name during auto-fix AST mutations, using the exact pre-mutation target `Node` identity
 * snapshotted in `docAliasIndexCache`:
 * 1. Pass 1 pre-scans `remainingAnchors` still defined anywhere in the mutated `doc`.
 * 2. Pass 2 walks `doc` in pre-order DFS tracking `activeAnchorTarget: Map<string, Node>`
 *    (mapping each currently in-scope anchor name to the exact canonical AST `Node` it binds to)
 *    plus `rehomedByTarget: Map<Node, string>` and `replacementOrigin: Map<Node, Node>`:
 *    - Originally undefined or forward aliases (`resolveNode === null`) are left untouched so
 *      `safeSerializeYamlDoc()` reports them cleanly as parse errors.
 *    - Valid aliases whose in-scope `activeAnchorTarget.get(aliasName) === target` are left untouched.
 *    - Dangling or shadowed aliases whose `target` was already re-homed retarget `current.source`
 *      in O(1) (also handling self-cycles & 70..N repeated aliases with a single materialization).
 *    - Otherwise clones `target` once, claims `aliasName` ONLY when `!remainingAnchors.has(aliasName)`
 *      or allocates a fresh non-colliding `pg_anchor_N`, updates `remainingAnchors`,
 *      `activeAnchorTarget`, `rehomedByTarget`, and `replacementOrigin` BEFORE traversing children.
 */
export function materializeDanglingAliases(doc: Document): void {
  if (doc.contents == null) return;
  const index = docAliasIndexCache.get(doc);
  if (!index) return;

  // Pass 1: single iterative O(|V|) pre-scan collecting all anchor names still defined in `doc`.
  const remainingAnchors = new Set<string>();
  {
    const preStack: unknown[] = [doc.contents];
    const preVisited = new Set<object>();
    while (preStack.length > 0) {
      const node = preStack.pop();
      if (node == null || typeof node !== 'object') continue;
      if (preVisited.has(node)) continue;
      preVisited.add(node);

      if (isScalar(node)) {
        if (node.anchor) remainingAnchors.add(node.anchor);
      } else if (isMap(node) || isSeq(node)) {
        if (node.anchor) remainingAnchors.add(node.anchor);
        const items = node.items;
        for (let i = items.length - 1; i >= 0; i -= 1) {
          const item = items[i];
          if (item != null && typeof item === 'object') preStack.push(item);
        }
      } else if (isPair(node)) {
        if (node.value != null && typeof node.value === 'object') preStack.push(node.value);
        if (node.key != null && typeof node.key === 'object') preStack.push(node.key);
      }
    }
  }

  // Pass 2: pre-order DFS materializing & re-homing dangling/shadowed aliases in O(|V|).
  const activeAnchorTarget = new Map<string, Node>();
  const rehomedByTarget = new Map<Node, string>();
  const replacementOrigin = new Map<Node, Node>();
  const visited = new Set<object>();
  let nextSyntheticAnchorId = 0;

  const allocSyntheticAnchor = (): string => {
    while (true) {
      const cand = `pg_anchor_${nextSyntheticAnchorId}`;
      nextSyntheticAnchorId += 1;
      if (!remainingAnchors.has(cand) && !activeAnchorTarget.has(cand)) {
        return cand;
      }
    }
  };

  type Frame =
    | { kind: 'root'; node: unknown }
    | { kind: 'pairKey'; pair: Pair }
    | { kind: 'pairValue'; pair: Pair }
    | { kind: 'seqItem'; seq: YAMLSeq; idx: number };

  const stack: Frame[] = [{ kind: 'root', node: doc.contents }];

  const cloneTargetWithoutAnchors = (target: Node): Node | null => {
    if (isMap(target) || isSeq(target)) {
      return cloneDetached(target);
    }
    if (isScalar(target)) {
      const cloned = target.clone();
      if (isScalar(cloned)) {
        delete cloned.anchor;
        return cloned;
      }
      return null;
    }
    return null;
  };

  while (stack.length > 0) {
    const frame = stack.pop();
    if (!frame) continue;

    let current: unknown;
    if (frame.kind === 'root') current = frame.node;
    else if (frame.kind === 'pairKey') current = frame.pair.key;
    else if (frame.kind === 'pairValue') current = frame.pair.value;
    else current = frame.seq.items[frame.idx];

    if (current == null || typeof current !== 'object') continue;

    if (isAlias(current)) {
      const aliasName = current.source;
      const target = resolveNode(current, doc);
      if (!target || isAlias(target) || activeAnchorTarget.get(aliasName) === target) {
        continue;
      }

      const existingAnchor = rehomedByTarget.get(target);
      if (existingAnchor !== undefined) {
        current.source = existingAnchor;
        continue;
      }

      const replacement = cloneTargetWithoutAnchors(target);
      if (replacement) {
        const assignedName = !remainingAnchors.has(aliasName)
          ? aliasName
          : allocSyntheticAnchor();
        replacement.anchor = assignedName;
        remainingAnchors.add(assignedName);
        activeAnchorTarget.set(assignedName, target);
        rehomedByTarget.set(target, assignedName);
        replacementOrigin.set(replacement, target);

        if (frame.kind === 'root') {
          doc.contents = replacement;
          frame.node = replacement;
        } else if (frame.kind === 'pairKey') {
          frame.pair.key = replacement;
        } else if (frame.kind === 'pairValue') {
          frame.pair.value = replacement;
        } else {
          frame.seq.items[frame.idx] = replacement;
        }
        stack.push(frame);
      }
      continue;
    }

    if (visited.has(current)) continue;
    visited.add(current);

    if (isScalar(current)) {
      if (current.anchor) {
        activeAnchorTarget.set(current.anchor, replacementOrigin.get(current) ?? current);
      }
      continue;
    }

    if (isMap(current)) {
      if (current.anchor) {
        activeAnchorTarget.set(current.anchor, replacementOrigin.get(current) ?? current);
      }
      for (let i = current.items.length - 1; i >= 0; i -= 1) {
        const item = current.items[i];
        if (isPair(item)) {
          stack.push({ kind: 'pairValue', pair: item });
          stack.push({ kind: 'pairKey', pair: item });
        }
      }
      continue;
    }

    if (isSeq(current)) {
      if (current.anchor) {
        activeAnchorTarget.set(current.anchor, replacementOrigin.get(current) ?? current);
      }
      for (let i = current.items.length - 1; i >= 0; i -= 1) {
        stack.push({ kind: 'seqItem', seq: current, idx: i });
      }
    }
  }
}

/**
 * Safely serializes a YAML `Document` without throwing uncaught exceptions when the
 * original input contains broken/undefined/forward YAML aliases.
 */
export function safeSerializeYamlDoc(
  doc: Document,
): { ok: true; text: string } | { ok: false; error: string } {
  try {
    return { ok: true, text: doc.toString({ lineWidth: 0 }) };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return { ok: false, error: message };
  }
}

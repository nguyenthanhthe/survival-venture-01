import type { PolicyValidationError, RedacTrailPolicy } from '../types.js';

export const MAX_POLICY_BYTES = 256 * 1024;
export const MAX_POLICY_DEPTH = 16;

const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);

export interface YamlNode {
  value: unknown;
  line: number;
  column: number;
  entries?: Map<string, { keyLine: number; keyColumn: number; node: YamlNode }>;
  items?: YamlNode[];
}

export interface YamlParseOutcome {
  ok: boolean;
  root?: YamlNode;
  errors: PolicyValidationError[];
}

interface SourceLine {
  lineNumber: number;
  indent: number;
  content: string;
}

class YamlSyntaxError extends Error {
  constructor(
    readonly code: PolicyValidationError['code'],
    message: string,
    readonly line: number,
    readonly column: number,
  ) {
    super(message);
    this.name = 'YamlSyntaxError';
  }
}

function stripInlineComment(raw: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw.charAt(i);
    if (inSingle) {
      if (ch === "'") {
        if (raw.charAt(i + 1) === "'") {
          i += 1;
        } else {
          inSingle = false;
        }
      }
      continue;
    }
    if (inDouble) {
      if (ch === '\\') {
        i += 1;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (ch === "'") {
      inSingle = true;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === '#') {
      if (i === 0 || raw.charAt(i - 1) === ' ' || raw.charAt(i - 1) === '\t') {
        return raw.slice(0, i).trimEnd();
      }
    }
  }
  return raw.trimEnd();
}

function findUnquotedColon(text: string): number {
  let inSingle = false;
  let inDouble = false;
  let braceDepth = 0;
  let bracketDepth = 0;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text.charAt(i);
    if (inSingle) {
      if (ch === "'") {
        if (text.charAt(i + 1) === "'") i += 1;
        else inSingle = false;
      }
      continue;
    }
    if (inDouble) {
      if (ch === '\\') i += 1;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === '{') braceDepth += 1;
    else if (ch === '}') braceDepth = Math.max(0, braceDepth - 1);
    else if (ch === '[') bracketDepth += 1;
    else if (ch === ']') bracketDepth = Math.max(0, bracketDepth - 1);
    else if (ch === ':' && braceDepth === 0 && bracketDepth === 0) {
      const next = text.charAt(i + 1);
      if (next === '' || next === ' ' || next === '\t') {
        return i;
      }
    }
  }
  return -1;
}

function unescapeDoubleQuoted(inner: string, line: number, column: number): string {
  let out = '';
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner.charAt(i);
    if (ch === '"') {
      throw new YamlSyntaxError(
        'SYNTAX_ERROR',
        'Unexpected unescaped double quote inside double-quoted string.',
        line,
        column,
      );
    }
    if (ch !== '\\') {
      out += ch;
      continue;
    }
    if (i + 1 >= inner.length) {
      throw new YamlSyntaxError('SYNTAX_ERROR', 'Unterminated escape in double-quoted string.', line, column);
    }
    const esc = inner.charAt(i + 1);
    i += 1;
    switch (esc) {
      case '\\':
        out += '\\';
        break;
      case '"':
        out += '"';
        break;
      case '/':
        out += '/';
        break;
      case 'n':
        out += '\n';
        break;
      case 'r':
        out += '\r';
        break;
      case 't':
        out += '\t';
        break;
      case '0':
        out += '\0';
        break;
      case 'x': {
        const hex = inner.slice(i + 1, i + 3);
        if (!/^[0-9a-fA-F]{2}$/.test(hex)) {
          throw new YamlSyntaxError('SYNTAX_ERROR', 'Invalid \\xHH escape in double-quoted string.', line, column);
        }
        out += String.fromCharCode(parseInt(hex, 16));
        i += 2;
        break;
      }
      case 'u': {
        const hex = inner.slice(i + 1, i + 5);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
          throw new YamlSyntaxError('SYNTAX_ERROR', 'Invalid \\uHHHH escape in double-quoted string.', line, column);
        }
        out += String.fromCharCode(parseInt(hex, 16));
        i += 4;
        break;
      }
      default:
        // Keep backslash for regex-like escapes if someone double-quoted a pattern
        out += `\\${esc}`;
        break;
    }
  }
  return out;
}

function splitFlowElements(inner: string, line: number, column: number): string[] {
  const parts: string[] = [];
  let inSingle = false;
  let inDouble = false;
  let braceDepth = 0;
  let bracketDepth = 0;
  let start = 0;

  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner.charAt(i);
    if (inSingle) {
      if (ch === "'") {
        if (inner.charAt(i + 1) === "'") i += 1;
        else inSingle = false;
      }
      continue;
    }
    if (inDouble) {
      if (ch === '\\') i += 1;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === '{') braceDepth += 1;
    else if (ch === '}') {
      braceDepth -= 1;
      if (braceDepth < 0) throw new YamlSyntaxError('SYNTAX_ERROR', 'Unmatched "}" in flow collection.', line, column);
    } else if (ch === '[') bracketDepth += 1;
    else if (ch === ']') {
      bracketDepth -= 1;
      if (bracketDepth < 0) throw new YamlSyntaxError('SYNTAX_ERROR', 'Unmatched "]" in flow collection.', line, column);
    } else if (ch === ',' && braceDepth === 0 && bracketDepth === 0) {
      parts.push(inner.slice(start, i).trim());
      start = i + 1;
    }
  }

  if (inSingle || inDouble || braceDepth !== 0 || bracketDepth !== 0) {
    throw new YamlSyntaxError('SYNTAX_ERROR', 'Unterminated quote or flow collection.', line, column);
  }

  const tail = inner.slice(start).trim();
  if (tail.length > 0) {
    parts.push(tail);
  }
  return parts;
}

function unescapeSingleQuoted(inner: string, line: number, column: number): string {
  for (let i = 0; i < inner.length; i += 1) {
    if (inner.charAt(i) === "'") {
      if (inner.charAt(i + 1) === "'") {
        i += 1;
      } else {
        throw new YamlSyntaxError(
          'SYNTAX_ERROR',
          'Unexpected single quote inside single-quoted string.',
          line,
          column,
        );
      }
    }
  }
  return inner.replace(/''/g, "'");
}

function parseYamlKey(rawKey: string, line: number, column: number): string {
  const trimmed = rawKey.trim();
  if (trimmed.length === 0) {
    throw new YamlSyntaxError('SYNTAX_ERROR', 'Empty mapping key is not allowed.', line, column);
  }
  let key: string;
  if (trimmed.startsWith("'")) {
    if (!trimmed.endsWith("'") || trimmed.length < 2) {
      throw new YamlSyntaxError('SYNTAX_ERROR', 'Unterminated single-quoted mapping key.', line, column);
    }
    key = unescapeSingleQuoted(trimmed.slice(1, -1), line, column);
  } else if (trimmed.startsWith('"')) {
    if (!trimmed.endsWith('"') || trimmed.length < 2) {
      throw new YamlSyntaxError('SYNTAX_ERROR', 'Unterminated double-quoted mapping key.', line, column);
    }
    key = unescapeDoubleQuoted(trimmed.slice(1, -1), line, column);
  } else {
    if (trimmed.startsWith('&') || trimmed.startsWith('*') || trimmed.startsWith('!')) {
      throw new YamlSyntaxError(
        'SYNTAX_ERROR',
        'YAML anchors (&), aliases (*), and tags (!) are forbidden in mapping keys.',
        line,
        column,
      );
    }
    key = trimmed;
  }
  if (FORBIDDEN_KEYS.has(key)) {
    throw new YamlSyntaxError(
      'PROTOTYPE_KEY',
      `Forbidden prototype-polluting key "${key}".`,
      line,
      column,
    );
  }
  return key;
}

function parseScalarOrFlow(raw: string, line: number, column: number, depth: number): YamlNode {
  if (depth > MAX_POLICY_DEPTH) {
    throw new YamlSyntaxError(
      'LIMIT_EXCEEDED',
      `Policy nesting depth exceeds maximum of ${MAX_POLICY_DEPTH}.`,
      line,
      column,
    );
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return { value: null, line, column };
  }

  // Quoted strings first (allows *, &, ! inside quotes!)
  if (trimmed.startsWith("'")) {
    if (!trimmed.endsWith("'") || trimmed.length < 2) {
      throw new YamlSyntaxError('SYNTAX_ERROR', 'Unterminated single-quoted string.', line, column);
    }
    return { value: unescapeSingleQuoted(trimmed.slice(1, -1), line, column), line, column };
  }

  if (trimmed.startsWith('"')) {
    if (!trimmed.endsWith('"') || trimmed.length < 2) {
      throw new YamlSyntaxError('SYNTAX_ERROR', 'Unterminated double-quoted string.', line, column);
    }
    return { value: unescapeDoubleQuoted(trimmed.slice(1, -1), line, column), line, column };
  }

  // Reject YAML anchors, aliases, and ALL tags (including !!, !<...>, and non-specific !)
  if (trimmed.startsWith('&') || trimmed.startsWith('!')) {
    throw new YamlSyntaxError(
      'SYNTAX_ERROR',
      'YAML anchors (&) and tags (!) are forbidden for security.',
      line,
      column,
    );
  }
  if (trimmed.startsWith('*')) {
    throw new YamlSyntaxError(
      'SYNTAX_ERROR',
      'YAML aliases (*) are forbidden; quote glob patterns like "*@example.com".',
      line,
      column,
    );
  }

  // Flow array [...]
  if (trimmed.startsWith('[')) {
    if (!trimmed.endsWith(']')) {
      throw new YamlSyntaxError('SYNTAX_ERROR', 'Unterminated flow sequence "[".', line, column);
    }
    const inner = trimmed.slice(1, -1).trim();
    if (inner.length === 0) {
      return { value: [], items: [], line, column };
    }
    const parts = splitFlowElements(inner, line, column);
    const items: YamlNode[] = [];
    const values: unknown[] = [];
    for (const part of parts) {
      const node = parseScalarOrFlow(part, line, column, depth + 1);
      items.push(node);
      values.push(node.value);
    }
    return { value: values, items, line, column };
  }

  // Flow object {...}
  if (trimmed.startsWith('{')) {
    if (!trimmed.endsWith('}')) {
      throw new YamlSyntaxError('SYNTAX_ERROR', 'Unterminated flow mapping "{".', line, column);
    }
    const inner = trimmed.slice(1, -1).trim();
    const obj: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    const entries = new Map<string, { keyLine: number; keyColumn: number; node: YamlNode }>();
    if (inner.length === 0) {
      return { value: obj, entries, line, column };
    }
    const parts = splitFlowElements(inner, line, column);
    for (const part of parts) {
      const colonIdx = findUnquotedColon(part);
      if (colonIdx < 0) {
        throw new YamlSyntaxError('SYNTAX_ERROR', 'Expected "key: value" inside flow mapping.', line, column);
      }
      const key = parseYamlKey(part.slice(0, colonIdx), line, column);
      if (entries.has(key)) {
        throw new YamlSyntaxError('SYNTAX_ERROR', `Duplicate key "${key}" in mapping.`, line, column);
      }
      const valNode = parseScalarOrFlow(part.slice(colonIdx + 1), line, column, depth + 1);
      entries.set(key, { keyLine: line, keyColumn: column, node: valNode });
      obj[key] = valNode.value;
    }
    return { value: obj, entries, line, column };
  }

  // Strict YAML 1.2 unquoted scalars (no YAML 1.1 yes/no!)
  if (trimmed === 'true') return { value: true, line, column };
  if (trimmed === 'false') return { value: false, line, column };
  if (trimmed === 'null' || trimmed === '~') return { value: null, line, column };
  if (/^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(trimmed)) {
    const n = Number(trimmed);
    if (Number.isFinite(n)) {
      return { value: n, line, column };
    }
  }
  return { value: trimmed, line, column };
}

class YamlBlockParser {
  private pos = 0;

  constructor(private readonly lines: readonly SourceLine[]) {}

  parseRoot(): YamlNode {
    if (this.lines.length === 0) {
      return {
        value: Object.create(null) as Record<string, unknown>,
        entries: new Map(),
        line: 1,
        column: 1,
      };
    }
    const first = this.lines[0];
    if (!first) {
      return { value: Object.create(null) as Record<string, unknown>, entries: new Map(), line: 1, column: 1 };
    }
    const root =
      first.content.startsWith('- ') || first.content === '-'
        ? this.parseSequence(first.indent, 1)
        : this.parseMapping(first.indent, 1);
    if (this.pos < this.lines.length) {
      const stray = this.lines[this.pos];
      throw new YamlSyntaxError(
        'SYNTAX_ERROR',
        `Unexpected trailing top-level YAML content "${stray?.content ?? ''}".`,
        stray?.lineNumber ?? 1,
        (stray?.indent ?? 0) + 1,
      );
    }
    return root;
  }

  private parseMapping(expectedIndent: number, depth: number): YamlNode {
    if (depth > MAX_POLICY_DEPTH) {
      const cur = this.lines[this.pos];
      throw new YamlSyntaxError(
        'LIMIT_EXCEEDED',
        `Policy nesting depth exceeds maximum of ${MAX_POLICY_DEPTH}.`,
        cur?.lineNumber ?? 1,
        (cur?.indent ?? 0) + 1,
      );
    }

    const startLine = this.lines[this.pos];
    const obj: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    const entries = new Map<string, { keyLine: number; keyColumn: number; node: YamlNode }>();

    while (this.pos < this.lines.length) {
      const line = this.lines[this.pos];
      if (!line) break;
      if (line.indent < expectedIndent) break;
      if (line.indent > expectedIndent) {
        throw new YamlSyntaxError(
          'SYNTAX_ERROR',
          `Unexpected indentation (expected ${expectedIndent}, got ${line.indent}).`,
          line.lineNumber,
          line.indent + 1,
        );
      }
      if (line.content === '-' || line.content.startsWith('- ')) {
        break;
      }

      const colonIdx = findUnquotedColon(line.content);
      if (colonIdx < 0) {
        throw new YamlSyntaxError(
          'SYNTAX_ERROR',
          'Expected "key: value" mapping entry.',
          line.lineNumber,
          line.indent + 1,
        );
      }

      const key = parseYamlKey(line.content.slice(0, colonIdx), line.lineNumber, line.indent + 1);
      if (entries.has(key)) {
        throw new YamlSyntaxError(
          'SYNTAX_ERROR',
          `Duplicate key "${key}" in YAML mapping.`,
          line.lineNumber,
          line.indent + 1,
        );
      }

      const rest = line.content.slice(colonIdx + 1).trim();
      this.pos += 1;

      let valueNode: YamlNode;
      if (rest.length > 0) {
        valueNode = parseScalarOrFlow(rest, line.lineNumber, line.indent + colonIdx + 2, depth + 1);
      } else {
        const nextLine = this.lines[this.pos];
        if (!nextLine || nextLine.indent < expectedIndent) {
          valueNode = { value: null, line: line.lineNumber, column: line.indent + 1 };
        } else if (nextLine.indent === expectedIndent) {
          if (nextLine.content === '-' || nextLine.content.startsWith('- ')) {
            // Zero-indent sequence directly under parent key
            valueNode = this.parseSequence(nextLine.indent, depth + 1);
          } else {
            valueNode = { value: null, line: line.lineNumber, column: line.indent + 1 };
          }
        } else if (nextLine.content === '-' || nextLine.content.startsWith('- ')) {
          valueNode = this.parseSequence(nextLine.indent, depth + 1);
        } else {
          valueNode = this.parseMapping(nextLine.indent, depth + 1);
        }
      }

      entries.set(key, { keyLine: line.lineNumber, keyColumn: line.indent + 1, node: valueNode });
      obj[key] = valueNode.value;
    }

    return {
      value: obj,
      entries,
      line: startLine?.lineNumber ?? 1,
      column: (startLine?.indent ?? 0) + 1,
    };
  }

  private parseSequence(expectedIndent: number, depth: number): YamlNode {
    if (depth > MAX_POLICY_DEPTH) {
      const cur = this.lines[this.pos];
      throw new YamlSyntaxError(
        'LIMIT_EXCEEDED',
        `Policy nesting depth exceeds maximum of ${MAX_POLICY_DEPTH}.`,
        cur?.lineNumber ?? 1,
        (cur?.indent ?? 0) + 1,
      );
    }

    const startLine = this.lines[this.pos];
    const items: YamlNode[] = [];
    const values: unknown[] = [];

    while (this.pos < this.lines.length) {
      const line = this.lines[this.pos];
      if (!line) break;
      if (line.indent < expectedIndent) break;
      if (line.indent > expectedIndent) {
        throw new YamlSyntaxError(
          'SYNTAX_ERROR',
          `Unexpected indentation inside sequence (expected ${expectedIndent}, got ${line.indent}).`,
          line.lineNumber,
          line.indent + 1,
        );
      }
      if (line.content !== '-' && !line.content.startsWith('- ')) {
        break;
      }

      const afterDash = line.content === '-' ? '' : line.content.slice(2);
      const itemText = afterDash.trim();
      const itemIndent = line.indent + 2;
      this.pos += 1;

      let itemNode: YamlNode;
      if (itemText.length === 0) {
        const nextLine = this.lines[this.pos];
        if (!nextLine || nextLine.indent <= expectedIndent) {
          itemNode = { value: null, line: line.lineNumber, column: itemIndent + 1 };
        } else if (nextLine.content === '-' || nextLine.content.startsWith('- ')) {
          itemNode = this.parseSequence(nextLine.indent, depth + 1);
        } else {
          itemNode = this.parseMapping(nextLine.indent, depth + 1);
        }
      } else {
        const colonIdx = findUnquotedColon(itemText);
        if (colonIdx >= 0 && !itemText.startsWith('{') && !itemText.startsWith('[') && !itemText.startsWith("'") && !itemText.startsWith('"')) {
          // Compact sequence-of-mappings: `- id: RULE_1\n  pattern: '...'`
          itemNode = this.parseCompactSequenceMapping(line.lineNumber, itemIndent, itemText, depth + 1);
        } else {
          itemNode = parseScalarOrFlow(itemText, line.lineNumber, itemIndent + 1, depth + 1);
        }
      }

      items.push(itemNode);
      values.push(itemNode.value);
    }

    return {
      value: values,
      items,
      line: startLine?.lineNumber ?? 1,
      column: (startLine?.indent ?? 0) + 1,
    };
  }

  private parseCompactSequenceMapping(
    firstLineNumber: number,
    entryIndent: number,
    firstEntryText: string,
    depth: number,
  ): YamlNode {
    if (depth > MAX_POLICY_DEPTH) {
      throw new YamlSyntaxError(
        'LIMIT_EXCEEDED',
        `Policy nesting depth exceeds maximum of ${MAX_POLICY_DEPTH}.`,
        firstLineNumber,
        entryIndent + 1,
      );
    }

    const obj: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    const entries = new Map<string, { keyLine: number; keyColumn: number; node: YamlNode }>();

    const colonIdx = findUnquotedColon(firstEntryText);
    const firstKey = parseYamlKey(firstEntryText.slice(0, colonIdx), firstLineNumber, entryIndent + 1);
    const firstRest = firstEntryText.slice(colonIdx + 1).trim();

    let firstValNode: YamlNode;
    if (firstRest.length > 0) {
      firstValNode = parseScalarOrFlow(firstRest, firstLineNumber, entryIndent + colonIdx + 2, depth + 1);
    } else {
      const nextLine = this.lines[this.pos];
      if (!nextLine || nextLine.indent <= entryIndent) {
        firstValNode = { value: null, line: firstLineNumber, column: entryIndent + 1 };
      } else if (nextLine.content === '-' || nextLine.content.startsWith('- ')) {
        firstValNode = this.parseSequence(nextLine.indent, depth + 1);
      } else {
        firstValNode = this.parseMapping(nextLine.indent, depth + 1);
      }
    }
    entries.set(firstKey, { keyLine: firstLineNumber, keyColumn: entryIndent + 1, node: firstValNode });
    obj[firstKey] = firstValNode.value;

    // Parse remaining keys aligned at >= entryIndent
    const nextLine = this.lines[this.pos];
    if (nextLine && nextLine.indent >= entryIndent && nextLine.content !== '-' && !nextLine.content.startsWith('- ')) {
      const restMap = this.parseMapping(nextLine.indent, depth);
      if (restMap.entries) {
        for (const [k, v] of restMap.entries.entries()) {
          if (entries.has(k)) {
            throw new YamlSyntaxError(
              'SYNTAX_ERROR',
              `Duplicate key "${k}" in YAML sequence mapping.`,
              v.keyLine,
              v.keyColumn,
            );
          }
          entries.set(k, v);
          obj[k] = v.node.value;
        }
      }
    }

    return {
      value: obj,
      entries,
      line: firstLineNumber,
      column: entryIndent + 1,
    };
  }
}

function validateJsonDepthAndKeys(
  raw: unknown,
  depth: number,
  errors: PolicyValidationError[],
  path: string,
): void {
  if (depth > MAX_POLICY_DEPTH) {
    errors.push({
      code: 'LIMIT_EXCEEDED',
      path,
      message: `JSON nesting depth exceeds maximum of ${MAX_POLICY_DEPTH}.`,
    });
    return;
  }
  if (Array.isArray(raw)) {
    for (let i = 0; i < raw.length; i += 1) {
      validateJsonDepthAndKeys(raw[i], depth + 1, errors, `${path}[${i}]`);
    }
  } else if (typeof raw === 'object' && raw !== null) {
    for (const key of Object.keys(raw as Record<string, unknown>)) {
      if (FORBIDDEN_KEYS.has(key)) {
        errors.push({
          code: 'PROTOTYPE_KEY',
          path: path ? `${path}.${key}` : key,
          message: `Forbidden prototype-polluting key "${key}".`,
        });
        continue;
      }
      validateJsonDepthAndKeys(
        (raw as Record<string, unknown>)[key],
        depth + 1,
        errors,
        path ? `${path}.${key}` : key,
      );
    }
  }
}

function buildYamlNodeFromJson(val: unknown): YamlNode {
  if (Array.isArray(val)) {
    const items = val.map(buildYamlNodeFromJson);
    return { value: val, items, line: 1, column: 1 };
  }
  if (typeof val === 'object' && val !== null) {
    const entries = new Map<string, { keyLine: number; keyColumn: number; node: YamlNode }>();
    const rec = val as Record<string, unknown>;
    const cleanObj: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    for (const k of Object.keys(rec)) {
      if (FORBIDDEN_KEYS.has(k)) continue;
      const child = buildYamlNodeFromJson(rec[k]);
      entries.set(k, { keyLine: 1, keyColumn: 1, node: child });
      cleanObj[k] = child.value;
    }
    return { value: cleanObj, entries, line: 1, column: 1 };
  }
  return { value: val, line: 1, column: 1 };
}

/**
 * Parses a `.redactrail.yml` (YAML subset) or `.redactrail.json` string into a
 * location-tracked YamlNode AST with strict security limits.
 */
export function parseYamlOrJsonPolicyDocument(rawText: string): YamlParseOutcome {
  if (typeof rawText !== 'string') {
    return {
      ok: false,
      errors: [{ code: 'SYNTAX_ERROR', path: '', message: 'Policy input must be a string.', line: 1, column: 1 }],
    };
  }
  const byteLen = new TextEncoder().encode(rawText).byteLength;
  if (byteLen > MAX_POLICY_BYTES) {
    return {
      ok: false,
      errors: [
        {
          code: 'LIMIT_EXCEEDED',
          path: '',
          message: `Policy document (${byteLen} bytes) exceeds limit of ${MAX_POLICY_BYTES} bytes.`,
          line: 1,
          column: 1,
        },
      ],
    };
  }

  const text = rawText.charCodeAt(0) === 0xfeff ? rawText.slice(1) : rawText;
  const trimmed = text.trim();
  if (trimmed.length === 0) {
    return {
      ok: true,
      root: { value: Object.create(null) as Record<string, unknown>, entries: new Map(), line: 1, column: 1 },
      errors: [],
    };
  }

  // JSON fast path
  if (trimmed.startsWith('{')) {
    // Reject raw prototype keys even before JSON.parse handles __proto__ specially
    if (/"(?:__proto__|constructor|prototype)"\s*:/.test(trimmed)) {
      return {
        ok: false,
        errors: [
          {
            code: 'PROTOTYPE_KEY',
            path: '',
            message: 'Forbidden prototype-polluting key detected in JSON policy.',
            line: 1,
            column: 1,
          },
        ],
      };
    }
    try {
      const parsed: unknown = JSON.parse(trimmed);
      const errors: PolicyValidationError[] = [];
      validateJsonDepthAndKeys(parsed, 1, errors, '');
      if (errors.length > 0) {
        return { ok: false, errors };
      }
      return { ok: true, root: buildYamlNodeFromJson(parsed), errors: [] };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Invalid JSON policy document';
      return {
        ok: false,
        errors: [{ code: 'SYNTAX_ERROR', path: '', message: msg, line: 1, column: 1 }],
      };
    }
  }

  // YAML subset parser
  const physicalLines = text.split(/\r\n|\n|\r/);
  const sourceLines: SourceLine[] = [];
  let seenContent = false;
  let endedDoc = false;

  for (let i = 0; i < physicalLines.length; i += 1) {
    const rawLine = physicalLines[i] ?? '';
    const lineNumber = i + 1;

    // Reject tab indentation
    let indent = 0;
    while (indent < rawLine.length) {
      const c = rawLine.charCodeAt(indent);
      if (c === 0x20) {
        indent += 1;
      } else if (c === 0x09) {
        return {
          ok: false,
          errors: [
            {
              code: 'SYNTAX_ERROR',
              path: '',
              message: 'Tab characters are not allowed for YAML indentation.',
              line: lineNumber,
              column: indent + 1,
            },
          ],
        };
      } else {
        break;
      }
    }

    const stripped = stripInlineComment(rawLine.slice(indent));
    if (stripped.length === 0) continue;

    if (indent === 0 && stripped === '---') {
      if (seenContent) {
        return {
          ok: false,
          errors: [
            {
              code: 'SYNTAX_ERROR',
              path: '',
              message: 'Multi-document YAML ("---") is not supported in RedacTrail policies.',
              line: lineNumber,
              column: 1,
            },
          ],
        };
      }
      continue;
    }

    if (indent === 0 && stripped === '...') {
      endedDoc = true;
      continue;
    }

    if (endedDoc) {
      return {
        ok: false,
        errors: [
          {
            code: 'SYNTAX_ERROR',
            path: '',
            message: 'Unexpected content after YAML document end marker ("...").',
            line: lineNumber,
            column: 1,
          },
        ],
      };
    }

    seenContent = true;
    sourceLines.push({ lineNumber, indent, content: stripped });
  }

  try {
    const parser = new YamlBlockParser(sourceLines);
    const root = parser.parseRoot();
    return { ok: true, root, errors: [] };
  } catch (err) {
    if (err instanceof YamlSyntaxError) {
      return {
        ok: false,
        errors: [
          {
            code: err.code,
            path: '',
            message: err.message,
            line: err.line,
            column: err.column,
          },
        ],
      };
    }
    return {
      ok: false,
      errors: [
        {
          code: 'SYNTAX_ERROR',
          path: '',
          message: err instanceof Error ? err.message : 'Failed to parse YAML policy.',
          line: 1,
          column: 1,
        },
      ],
    };
  }
}

// eslint-disable-next-line no-control-regex
const NEEDS_DOUBLE_QUOTE_RE = /[\u0000-\u001F\u007F]/;

function yamlSingleQuote(str: string): string {
  if (NEEDS_DOUBLE_QUOTE_RE.test(str)) {
    let out = '"';
    for (let i = 0; i < str.length; i += 1) {
      const ch = str.charAt(i);
      const code = str.charCodeAt(i);
      if (ch === '\\') out += '\\\\';
      else if (ch === '"') out += '\\"';
      else if (ch === '\n') out += '\\n';
      else if (ch === '\r') out += '\\r';
      else if (ch === '\t') out += '\\t';
      else if (code === 0) out += '\\0';
      else if (code < 0x20 || code === 0x7f) {
        out += `\\x${code.toString(16).padStart(2, '0')}`;
      } else {
        out += ch;
      }
    }
    return `${out}"`;
  }
  return `'${str.replace(/'/g, "''")}'`;
}

/**
 * Serializes a RedacTrailPolicy to clean, valid `.redactrail.yml` YAML.
 */
export function serializePolicyYaml(policy: RedacTrailPolicy): string {
  const lines: string[] = [];
  lines.push(`version: ${policy.version ?? 1}`);

  if (policy.failClosed !== undefined) {
    lines.push(`failClosed: ${policy.failClosed ? 'true' : 'false'}`);
  }

  if (policy.entropy) {
    lines.push('entropy:');
    if (policy.entropy.enabled !== undefined) {
      lines.push(`  enabled: ${policy.entropy.enabled ? 'true' : 'false'}`);
    }
    if (policy.entropy.threshold !== undefined) {
      lines.push(`  threshold: ${policy.entropy.threshold}`);
    }
    if (policy.entropy.minLength !== undefined) {
      lines.push(`  minLength: ${policy.entropy.minLength}`);
    }
  }

  if (policy.disabledCategories && policy.disabledCategories.length > 0) {
    lines.push('disabledCategories:');
    for (const cat of policy.disabledCategories) {
      lines.push(`  - ${cat}`);
    }
  }

  if (policy.severityOverrides && Object.keys(policy.severityOverrides).length > 0) {
    lines.push('severityOverrides:');
    for (const key of Object.keys(policy.severityOverrides).sort()) {
      const sev = policy.severityOverrides[key];
      const safeKey = /^[A-Za-z0-9_.-]+$/.test(key) ? key : yamlSingleQuote(key);
      if (sev) lines.push(`  ${safeKey}: ${sev}`);
    }
  }

  if (policy.allowlist) {
    const al = policy.allowlist;
    const hasAny =
      (al.values?.length ?? 0) > 0 ||
      (al.patterns?.length ?? 0) > 0 ||
      (al.domains?.length ?? 0) > 0 ||
      (al.ruleIds?.length ?? 0) > 0 ||
      (al.paths?.length ?? 0) > 0;
    if (hasAny) {
      lines.push('allowlist:');
      const writeStrList = (label: string, arr?: string[]) => {
        if (!arr || arr.length === 0) return;
        lines.push(`  ${label}:`);
        for (const item of arr) {
          lines.push(`    - ${yamlSingleQuote(item)}`);
        }
      };
      writeStrList('values', al.values);
      writeStrList('patterns', al.patterns);
      writeStrList('domains', al.domains);
      writeStrList('ruleIds', al.ruleIds);
      writeStrList('paths', al.paths);
    }
  }

  if (policy.customRules && policy.customRules.length > 0) {
    lines.push('customRules:');
    for (const r of policy.customRules) {
      lines.push(`  - id: ${yamlSingleQuote(r.id)}`);
      lines.push(`    name: ${yamlSingleQuote(r.name)}`);
      lines.push(`    pattern: ${yamlSingleQuote(r.pattern)}`);
      if (r.flags) lines.push(`    flags: ${yamlSingleQuote(r.flags)}`);
      if (r.severity) lines.push(`    severity: ${r.severity}`);
      if (r.category) lines.push(`    category: ${r.category}`);
      if (r.tokenType) lines.push(`    tokenType: ${yamlSingleQuote(r.tokenType)}`);
      if (r.captureGroup !== undefined) lines.push(`    captureGroup: ${r.captureGroup}`);
      if (r.remediation) lines.push(`    remediation: ${yamlSingleQuote(r.remediation)}`);
      if (r.standards && r.standards.length > 0) {
        lines.push('    standards:');
        for (const std of r.standards) {
          lines.push(`      - ${yamlSingleQuote(std)}`);
        }
      }
    }
  }

  return `${lines.join('\n')}\n`;
}

export function serializePolicyJson(policy: RedacTrailPolicy): string {
  return `${JSON.stringify(policy, null, 2)}\n`;
}

export const DEFAULT_POLICY_YAML = `version: 1
failClosed: false
entropy:
  enabled: true
  threshold: 4.2
  minLength: 20
allowlist:
  domains:
    - 'example.com'
  patterns:
    - '*@example.org'
customRules:
  - id: 'CUSTOM-ACME-001'
    name: 'Internal ACME Service Token'
    pattern: '\\bACME_[A-Za-z0-9]{20,40}\\b'
    severity: high
    tokenType: 'ACME_TOKEN'
`;

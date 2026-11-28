import { normalizeTypeLabel } from '../redaction/placeholders.js';
import type { ReversibleVault, VaultEntry } from '../types.js';

export const VAULT_SCHEMA_VERSION = 1 as const;

const COUNTER_KEY_RE = /^[A-Z0-9_]{1,40}$/;
const TOKEN_MARKER_RE = /\[[A-Z0-9_]{1,40}_\d+\]/g;

/**
 * Creates an empty prototype-safe v1 ReversibleVault.
 */
export function createVault(createdAt?: string): ReversibleVault {
  return {
    version: VAULT_SCHEMA_VERSION,
    createdAt: typeof createdAt === 'string' && createdAt.length > 0 ? createdAt : new Date().toISOString(),
    counters: {},
    entries: [],
  };
}

/**
 * Deep-clones a ReversibleVault so scanning never mutates the caller's vault in place.
 */
export function cloneVault(vault: ReversibleVault): ReversibleVault {
  const counters: Record<string, number> = {};
  for (const key of Object.keys(vault.counters)) {
    if (COUNTER_KEY_RE.test(key)) {
      const val = vault.counters[key];
      if (typeof val === 'number' && Number.isInteger(val) && val >= 0) {
        counters[key] = val;
      }
    }
  }
  const entries: VaultEntry[] = vault.entries.map((e) => ({
    token: e.token,
    type: e.type,
    category: e.category,
    original: e.original,
    count: e.count,
  }));
  return {
    version: VAULT_SCHEMA_VERSION,
    createdAt: vault.createdAt,
    counters,
    entries,
  };
}

/**
 * Extracts all preexisting RedacTrail-shaped token markers in input text so newly assigned
 * tokens never collide with literal text like "[EMAIL_01]" already present in the input.
 */
export function collectReservedTokens(text: string): Set<string> {
  const reserved = new Set<string>();
  const re = new RegExp(TOKEN_MARKER_RE.source, TOKEN_MARKER_RE.flags);
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    reserved.add(m[0]);
  }
  return reserved;
}

/**
 * Mutable single-scan session backed by Maps for O(1) deterministic token reuse.
 */
export class VaultSession {
  private readonly createdAt: string;
  private readonly counters = new Map<string, number>();
  private readonly entries: VaultEntry[] = [];
  private readonly byKey = new Map<string, VaultEntry>();
  private readonly usedTokens = new Set<string>();
  private readonly reservedTokens: ReadonlySet<string>;

  constructor(baseVault?: ReversibleVault, reservedTokens?: ReadonlySet<string>) {
    this.reservedTokens = reservedTokens ?? new Set<string>();
    if (baseVault) {
      const cloned = cloneVault(baseVault);
      this.createdAt = cloned.createdAt;
      for (const key of Object.keys(cloned.counters)) {
        const c = cloned.counters[key];
        if (typeof c === 'number' && Number.isInteger(c) && c >= 0) {
          this.counters.set(key, c);
        }
      }
      for (const entry of cloned.entries) {
        const normType = normalizeTypeLabel(entry.type);
        const composite = `${normType}\u0000${entry.original}`;
        const copy: VaultEntry = { ...entry, type: normType };
        this.entries.push(copy);
        this.byKey.set(composite, copy);
        this.usedTokens.add(copy.token);
      }
    } else {
      this.createdAt = new Date().toISOString();
    }
  }

  /**
   * Assigns or reuses a deterministic consistent `[TYPE_NN]` token for `(type, original)`.
   * Increments `entry.count` on reuse and skips any token already present in `reservedTokens`
   * or `usedTokens` to guarantee collision-free lossless rehydration.
   */
  assign(rawType: string, category: string, original: string): string {
    const normType = normalizeTypeLabel(rawType);
    const composite = `${normType}\u0000${original}`;
    const existing = this.byKey.get(composite);
    if (existing) {
      existing.count += 1;
      return existing.token;
    }

    let next = (this.counters.get(normType) ?? 0) + 1;
    let candidate = `[${normType}_${String(next).padStart(2, '0')}]`;
    while (this.usedTokens.has(candidate) || this.reservedTokens.has(candidate)) {
      next += 1;
      candidate = `[${normType}_${String(next).padStart(2, '0')}]`;
    }

    this.counters.set(normType, next);
    this.usedTokens.add(candidate);
    const entry: VaultEntry = {
      token: candidate,
      type: normType,
      category,
      original,
      count: 1,
    };
    this.entries.push(entry);
    this.byKey.set(composite, entry);
    return candidate;
  }

  /**
   * Exports a plain JSON-serializable ReversibleVault snapshot.
   */
  toVault(): ReversibleVault {
    const countersObj: Record<string, number> = {};
    const sortedKeys = Array.from(this.counters.keys()).sort();
    for (const k of sortedKeys) {
      const val = this.counters.get(k);
      if (val !== undefined) {
        countersObj[k] = val;
      }
    }
    return {
      version: VAULT_SCHEMA_VERSION,
      createdAt: this.createdAt,
      counters: countersObj,
      entries: this.entries.map((e) => ({ ...e })),
    };
  }
}

/**
 * Serializes a ReversibleVault to canonical pretty-printed JSON.
 */
export function serializeVault(vault: ReversibleVault): string {
  const normalized = parseVault(vault);
  return `${JSON.stringify(normalized, null, 2)}\n`;
}

/**
 * Parses and strictly validates a v1 ReversibleVault from a JSON string or JS object.
 * Prototype-safe: rejects invalid versions, malformed counters/entries, and duplicate tokens.
 */
export function parseVault(jsonOrObj: string | unknown): ReversibleVault {
  let raw: unknown;
  if (typeof jsonOrObj === 'string') {
    try {
      raw = JSON.parse(jsonOrObj);
    } catch {
      throw new Error('Invalid ReversibleVault JSON');
    }
  } else {
    raw = jsonOrObj;
  }

  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new Error('Invalid ReversibleVault: expected a plain object');
  }
  const rec = raw as Record<string, unknown>;
  if (rec['version'] !== VAULT_SCHEMA_VERSION) {
    throw new Error('Invalid ReversibleVault: unsupported version');
  }
  if (typeof rec['createdAt'] !== 'string' || rec['createdAt'].length === 0) {
    throw new Error('Invalid ReversibleVault: createdAt must be a non-empty string');
  }

  const rawCounters = rec['counters'];
  if (typeof rawCounters !== 'object' || rawCounters === null || Array.isArray(rawCounters)) {
    throw new Error('Invalid ReversibleVault: counters must be an object');
  }
  const countersObj: Record<string, number> = {};
  const counterRec = rawCounters as Record<string, unknown>;
  for (const key of Object.keys(counterRec)) {
    if (!Object.prototype.hasOwnProperty.call(counterRec, key)) continue;
    if (!COUNTER_KEY_RE.test(key)) {
      throw new Error(`Invalid ReversibleVault: invalid counter key "${key}"`);
    }
    const val = counterRec[key];
    if (typeof val !== 'number' || !Number.isInteger(val) || val < 0) {
      throw new Error(`Invalid ReversibleVault: counter "${key}" must be a non-negative integer`);
    }
    countersObj[key] = val;
  }

  const rawEntries = rec['entries'];
  if (!Array.isArray(rawEntries)) {
    throw new Error('Invalid ReversibleVault: entries must be an array');
  }

  const seenTokens = new Map<string, string>();
  const entries: VaultEntry[] = [];
  for (let i = 0; i < rawEntries.length; i += 1) {
    const item = rawEntries[i];
    if (typeof item !== 'object' || item === null || Array.isArray(item)) {
      throw new Error(`Invalid ReversibleVault: entry at index ${i} must be an object`);
    }
    const e = item as Record<string, unknown>;
    const token = e['token'];
    const type = e['type'];
    const category = e['category'];
    const original = e['original'];
    const count = e['count'];

    if (typeof token !== 'string' || token.length === 0) {
      throw new Error(`Invalid ReversibleVault: entry ${i} token must be a non-empty string`);
    }
    if (typeof type !== 'string' || type.length === 0) {
      throw new Error(`Invalid ReversibleVault: entry ${i} type must be a non-empty string`);
    }
    if (typeof category !== 'string' || category.length === 0) {
      throw new Error(`Invalid ReversibleVault: entry ${i} category must be a non-empty string`);
    }
    if (typeof original !== 'string') {
      throw new Error(`Invalid ReversibleVault: entry ${i} original must be a string`);
    }
    if (typeof count !== 'number' || !Number.isInteger(count) || count < 0) {
      throw new Error(`Invalid ReversibleVault: entry ${i} count must be a non-negative integer`);
    }

    const prevOriginal = seenTokens.get(token);
    if (prevOriginal !== undefined && prevOriginal !== original) {
      throw new Error(`Invalid ReversibleVault: conflicting duplicate token "${token}"`);
    }
    if (prevOriginal === undefined) {
      seenTokens.set(token, original);
      entries.push({
        token,
        type: normalizeTypeLabel(type),
        category,
        original,
        count,
      });
    }
  }

  return {
    version: VAULT_SCHEMA_VERSION,
    createdAt: rec['createdAt'],
    counters: countersObj,
    entries,
  };
}

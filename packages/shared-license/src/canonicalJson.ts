function serializeCanonical(value: unknown, seen: Set<object>): string {
  if (value === null) {
    return 'null';
  }

  const valueType = typeof value;

  if (valueType === 'boolean') {
    return value ? 'true' : 'false';
  }

  if (valueType === 'number') {
    const num = value as number;
    if (!Number.isFinite(num)) {
      throw new TypeError(`canonicalJson does not support non-finite number: ${String(num)}`);
    }
    return Object.is(num, -0) ? '0' : JSON.stringify(num);
  }

  if (valueType === 'string') {
    return JSON.stringify(value);
  }

  if (valueType !== 'object') {
    throw new TypeError(`canonicalJson does not support value of type "${valueType}"`);
  }

  const obj = value as object;
  if (seen.has(obj)) {
    throw new TypeError('canonicalJson does not support circular references');
  }
  seen.add(obj);

  try {
    if (Array.isArray(obj)) {
      const elements: string[] = [];
      for (let i = 0; i < obj.length; i += 1) {
        const item = obj[i];
        if (item === undefined) {
          elements.push('null');
        } else {
          elements.push(serializeCanonical(item, seen));
        }
      }
      return `[${elements.join(',')}]`;
    }

    const record = obj as Record<string, unknown>;
    const keys = Object.keys(record).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const entries: string[] = [];

    for (const key of keys) {
      const propVal = record[key];
      if (propVal === undefined) {
        continue;
      }
      entries.push(`${JSON.stringify(key)}:${serializeCanonical(propVal, seen)}`);
    }

    return `{${entries.join(',')}}`;
  } finally {
    seen.delete(obj);
  }
}

/**
 * Deterministic RFC 8785 (JCS)-compatible canonical JSON serializer:
 * - Object keys sorted lexicographically by UTF-16 code units.
 * - Undefined object properties omitted; undefined array elements encoded as null.
 * - Rejects NaN, Infinity, -Infinity, BigInt, functions, symbols, and circular refs.
 * - Normalizes -0 to 0 with zero insignificant whitespace.
 */
export function canonicalJson(value: unknown): string {
  if (value === undefined) {
    throw new TypeError('canonicalJson cannot serialize top-level undefined');
  }
  return serializeCanonical(value, new Set<object>());
}

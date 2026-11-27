import { describe, expect, it } from 'vitest';
import { canonicalJson } from '../src/index.js';

describe('@suite/license canonicalJson', () => {
  it('produces identical output regardless of key insertion order', () => {
    const a = canonicalJson({ b: 1, a: 2, c: { z: true, m: null } });
    const b = canonicalJson({ c: { m: null, z: true }, a: 2, b: 1 });
    expect(a).toBe('{"a":2,"b":1,"c":{"m":null,"z":true}}');
    expect(a).toBe(b);
  });

  it('preserves array order, maps undefined array items to null, omits undefined object keys, and normalizes -0', () => {
    expect(
      canonicalJson({
        keep: [3, undefined, 1, -0],
        drop: undefined,
        unicode: 'café \n "quoted"',
      }),
    ).toBe('{"keep":[3,null,1,0],"unicode":"café \\n \\"quoted\\""}');
  });

  it('rejects non-finite numbers and unsupported JavaScript types', () => {
    expect(() => canonicalJson(Number.NaN)).toThrow(TypeError);
    expect(() => canonicalJson(Number.POSITIVE_INFINITY)).toThrow(TypeError);
    expect(() => canonicalJson(Number.NEGATIVE_INFINITY)).toThrow(TypeError);
    expect(() => canonicalJson(BigInt(1))).toThrow(TypeError);
    expect(() => canonicalJson(() => {})).toThrow(TypeError);
    expect(() => canonicalJson(Symbol('x'))).toThrow(TypeError);
    expect(() => canonicalJson(undefined)).toThrow(TypeError);
  });
});

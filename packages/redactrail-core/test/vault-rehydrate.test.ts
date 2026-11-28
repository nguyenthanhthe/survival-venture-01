import { describe, expect, it } from 'vitest';
import {
  createVault,
  parseVault,
  rehydrateText,
  scanAndRedact,
  serializeVault,
} from '../src/index.js';

describe('RT-07: Reversible AI-Prompt Vault & Safe Single-Pass Rehydration', () => {
  it('assigns deterministic consistent tokens across repeated values and preserves vault immutability across documents', () => {
    const doc1 =
      'User maya.chen@meridian-pay.io called from 198.51.100.17. Retry for maya.chen@meridian-pay.io via 198.51.100.17 and 198.51.100.42.';
    const res1 = scanAndRedact(doc1, { mode: 'tokenize' });

    expect(res1.sanitized).toBe(
      'User [EMAIL_01] called from [IPV4_01]. Retry for [EMAIL_01] via [IPV4_01] and [IPV4_02].',
    );
    expect(res1.vault.entries.find((e) => e.token === '[EMAIL_01]')?.count).toBe(2);
    expect(res1.vault.entries.find((e) => e.token === '[IPV4_01]')?.count).toBe(2);

    // Snapshot vault1 before passing into doc2 to verify non-mutation
    const snapshotBefore = serializeVault(res1.vault);
    const doc2 = 'Escalated maya.chen@meridian-pay.io and devon@cobalt-ops.net from 198.51.100.17.';
    const res2 = scanAndRedact(doc2, { mode: 'tokenize', vault: res1.vault });

    expect(serializeVault(res1.vault)).toBe(snapshotBefore);
    expect(res2.sanitized).toBe('Escalated [EMAIL_01] and [EMAIL_02] from [IPV4_01].');

    // Lossless JSON round-trip of vault
    const reparsed = parseVault(serializeVault(res2.vault));
    const rehydrated = rehydrateText(
      'AI suggestion: Check [EMAIL_02], notify [EMAIL_01], block [IPV4_01], ignore [EMAIL_99].',
      reparsed,
    );
    expect(rehydrated.text).toBe(
      'AI suggestion: Check devon@cobalt-ops.net, notify maya.chen@meridian-pay.io, block 198.51.100.17, ignore [EMAIL_99].',
    );
    expect(rehydrated.replacedCount).toBe(3);
    expect(rehydrated.restoredTokens).toEqual(['[EMAIL_02]', '[EMAIL_01]', '[IPV4_01]']);
    expect(rehydrated.unresolvedTokens).toEqual(['[EMAIL_99]']);
  });

  it('prevents recursive re-expansion, JS $-pattern corruption, and prototype-property hazards', () => {
    const vault = createVault('2026-11-27T10:00:00.000Z');
    vault.counters['SECRET'] = 4;
    vault.entries.push(
      { token: '[SECRET_01]', type: 'SECRET', category: 'secret', original: 'contains [SECRET_02] literally', count: 1 },
      { token: '[SECRET_02]', type: 'SECRET', category: 'secret', original: 'MUST_NOT_EXPAND', count: 1 },
      { token: '[SECRET_03]', type: 'SECRET', category: 'secret', original: 'price $& $$ $1 $` $\' end', count: 1 },
      { token: '[SECRET_04]', type: 'SECRET', category: 'secret', original: '__proto__ constructor toString hasOwnProperty', count: 1 },
    );

    const out = rehydrateText('A=[SECRET_01] | B=[SECRET_03] | C=[SECRET_04] | D=[__proto__]', vault);
    expect(out.text).toBe(
      'A=contains [SECRET_02] literally | B=price $& $$ $1 $` $\' end | C=__proto__ constructor toString hasOwnProperty | D=[__proto__]',
    );
    expect(out.text).not.toContain('MUST_NOT_EXPAND');
    expect(out.replacedCount).toBe(3);
  });

  it('avoids preexisting literal token collisions so round-trip rehydration is 100% lossless', () => {
    const input = 'Literal marker [EMAIL_01] already existed before real email maya.chen@meridian-pay.io arrived.';
    const res = scanAndRedact(input, { mode: 'tokenize' });

    // Must skip [EMAIL_01] and allocate [EMAIL_02]!
    expect(res.sanitized).toBe(
      'Literal marker [EMAIL_01] already existed before real email [EMAIL_02] arrived.',
    );
    const restored = rehydrateText(res.sanitized, res.vault);
    expect(restored.text).toBe(input);
    expect(restored.unresolvedTokens).toContain('[EMAIL_01]');
  });

  it('rejects malformed, prototype-polluting, or conflicting-token vaults in parseVault()', () => {
    expect(() => parseVault('not-json')).toThrow();
    expect(() => parseVault({ version: 2, createdAt: '2026-01-01T00:00:00Z', counters: {}, entries: [] })).toThrow();
    expect(() =>
      parseVault('{"version":1,"createdAt":"2026-01-01T00:00:00Z","counters":{"__proto__":1},"entries":[]}'),
    ).toThrow();
    expect(() =>
      parseVault({
        version: 1,
        createdAt: '2026-01-01T00:00:00Z',
        counters: { EMAIL: 1 },
        entries: [
          { token: '[EMAIL_01]', type: 'EMAIL', category: 'pii', original: 'a@b.io', count: 1 },
          { token: '[EMAIL_01]', type: 'EMAIL', category: 'pii', original: 'c@d.io', count: 1 },
        ],
      }),
    ).toThrow();
  });
});

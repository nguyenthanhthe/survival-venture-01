import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { createUnifiedDiff } from '../src/index.js';

function applyPatchWithGit(filePath: string, original: string, patch: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'zeroegress-diff-test-'));
  try {
    const absTarget = join(dir, filePath);
    mkdirSync(dirname(absTarget), { recursive: true });
    writeFileSync(absTarget, original, 'utf8');
    const patchFile = join(dir, 'change.patch');
    writeFileSync(patchFile, patch, 'utf8');

    execFileSync('git', ['apply', '--whitespace=nowarn', patchFile], {
      cwd: dir,
      stdio: 'pipe',
    });

    return readFileSync(absTarget, 'utf8');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe('@suite/reporters createUnifiedDiff', () => {
  it('returns empty string for identical inputs', () => {
    expect(createUnifiedDiff('a.yml', '', '')).toBe('');
    expect(createUnifiedDiff('a.yml', 'line1\nline2\n', 'line1\nline2\n')).toBe('');
  });

  it('emits standard unified diff header, 3-line context, and single-line change', () => {
    const orig = '1\n2\n3\n4\n5\n6\n7\n8\n9\n';
    const next = '1\n2\n3\n4\nFIVE\n6\n7\n8\n9\n';
    const diff = createUnifiedDiff('.github/workflows/ci.yml', orig, next);

    expect(diff).toContain('--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n');
    expect(diff).toContain('@@ -2,7 +2,7 @@\n');
    expect(diff).toContain(' 2\n 3\n 4\n-5\n+FIVE\n 6\n 7\n 8\n');
  });

  it('handles pure addition and pure deletion hunks accurately', () => {
    const addDiff = createUnifiedDiff('new.txt', '', 'a\nb\n');
    expect(addDiff).toContain('@@ -0,0 +1,2 @@\n+a\n+b\n');

    const delDiff = createUnifiedDiff('old.txt', 'a\nb\n', '');
    expect(delDiff).toContain('@@ -1,2 +0,0 @@\n-a\n-b\n');
  });

  it('merges adjacent hunks separated by 6 equal lines and splits when separated by 7 equal lines', () => {
    const sixGapOrig = ['A', '1', '2', '3', '4', '5', '6', 'B'].join('\n') + '\n';
    const sixGapNext = ['A2', '1', '2', '3', '4', '5', '6', 'B2'].join('\n') + '\n';
    const mergedDiff = createUnifiedDiff('gap6.txt', sixGapOrig, sixGapNext);
    expect(mergedDiff.match(/^@@ /gm)).toHaveLength(1);

    const sevenGapOrig = ['A', '1', '2', '3', '4', '5', '6', '7', 'B'].join('\n') + '\n';
    const sevenGapNext = ['A2', '1', '2', '3', '4', '5', '6', '7', 'B2'].join('\n') + '\n';
    const splitDiff = createUnifiedDiff('gap7.txt', sevenGapOrig, sevenGapNext);
    expect(splitDiff.match(/^@@ /gm)).toHaveLength(2);
  });

  it('emits byte-exact "\\ No newline at end of file" markers for missing EOF newline cases', () => {
    const removeNl = createUnifiedDiff('nl.txt', 'a\n', 'a');
    expect(removeNl).toContain('\\ No newline at end of file\n');

    const addNl = createUnifiedDiff('nl.txt', 'a', 'a\n');
    expect(addNl).toContain('\\ No newline at end of file\n');

    const keepNoNlContext = createUnifiedDiff('nl.txt', 'a\nb', 'x\nb');
    expect(keepNoNlContext).toContain(' b\n\\ No newline at end of file\n');
  });

  it('sanitizes traversal, drive letters, and header-injection control characters in patch paths', () => {
    const d1 = createUnifiedDiff('./.github/workflows/ci.yml', 'a\n', 'b\n');
    expect(d1.startsWith('--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n')).toBe(
      true,
    );

    const d2 = createUnifiedDiff('..\\..\\evil.yml', 'a\n', 'b\n');
    expect(d2.startsWith('--- a/evil.yml\n+++ b/evil.yml\n')).toBe(true);

    const d3 = createUnifiedDiff('C:\\dir\\Dockerfile', 'a\n', 'b\n');
    expect(d3.startsWith('--- a/dir/Dockerfile\n+++ b/dir/Dockerfile\n')).toBe(true);

    const d4 = createUnifiedDiff('foo.yml\n+++ b/pwned', 'a\n', 'b\n');
    expect(d4).not.toContain('\n+++ b/pwned');
  });

  it('handles giant diffs (> 2100 differing lines) swiftly via optimal fast path and bounded fallback', () => {
    const orig = Array.from({ length: 2200 }, (_, i) => `old-line-${i}`).join('\n') + '\n';
    const next = Array.from({ length: 2200 }, (_, i) => `new-line-${i}`).join('\n') + '\n';
    const start = performance.now();
    const diff = createUnifiedDiff('large.txt', orig, next);
    const elapsedMs = performance.now() - start;

    expect(diff).toContain('@@ -1,2200 +1,2200 @@\n');
    expect(elapsedMs).toBeLessThan(100);

    // Interleaved common line with edit distance > MAX_MYERS_D (exercises Myers loop limit fallback)
    const origWithShared =
      Array.from({ length: 1200 }, (_, i) => `left-${i}`).join('\n') +
      '\nSHARED-MIDDLE-ANCHOR\n' +
      Array.from({ length: 1200 }, (_, i) => `left-tail-${i}`).join('\n') +
      '\n';
    const nextWithShared =
      Array.from({ length: 1200 }, (_, i) => `right-${i}`).join('\n') +
      '\nSHARED-MIDDLE-ANCHOR\n' +
      Array.from({ length: 1200 }, (_, i) => `right-tail-${i}`).join('\n') +
      '\n';
    const fallbackDiff = createUnifiedDiff('large-shared.txt', origWithShared, nextWithShared);
    expect(fallbackDiff).toContain('@@ -1,2401 +1,2401 @@\n');
    expect(applyPatchWithGit('large-shared.txt', origWithShared, fallbackDiff)).toBe(
      nextWithShared,
    );
  });

  it('passes real `git apply` byte-for-byte across CRLF, no-EOL, pure add/delete, multi-hunk, and randomized fuzz cases', () => {
    const edgeCases: Array<{ name: string; file: string; original: string; updated: string }> = [
      {
        name: 'single line',
        file: 'workflows/ci.yml',
        original: 'name: CI\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n',
        updated: 'name: CI\npermissions:\n  contents: read\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n',
      },
      {
        name: 'pure add to empty file',
        file: 'added.txt',
        original: '',
        updated: 'first\nsecond\n',
      },
      {
        name: 'pure delete to empty file',
        file: 'deleted.txt',
        original: 'first\nsecond\n',
        updated: '',
      },
      {
        name: 'remove trailing newline',
        file: 'noeol1.txt',
        original: 'alpha\nbeta\n',
        updated: 'alpha\nbeta',
      },
      {
        name: 'add trailing newline',
        file: 'noeol2.txt',
        original: 'alpha\nbeta',
        updated: 'alpha\nbeta\n',
      },
      {
        name: 'edit with missing trailing newline on unchanged line',
        file: 'noeol3.txt',
        original: 'a\nb',
        updated: 'x\nb',
      },
      {
        name: 'append line without trailing newline',
        file: 'noeol4.txt',
        original: 'a\nb',
        updated: 'a\nb\nc',
      },
      {
        name: 'CRLF preserved',
        file: 'win.txt',
        original: 'one\r\ntwo\r\nthree\r\n',
        updated: 'one\r\nTWO\r\nthree\r\n',
      },
      {
        name: 'CRLF converted to LF',
        file: 'crlf2lf.txt',
        original: 'one\r\ntwo\r\n',
        updated: 'one\ntwo\n',
      },
      {
        name: 'literal diff markers in content',
        file: 'markers.txt',
        original: '--- old\n+++ new\n\\ No newline at end of file\nkeep\n',
        updated: '--- old\n+++ updated\n\\ No newline at end of file\nkeep\n',
      },
      {
        name: 'multi-hunk 7-line split',
        file: 'split.txt',
        original: 'a\n1\n2\n3\n4\n5\n6\n7\nb\n',
        updated: 'A\n1\n2\n3\n4\n5\n6\n7\nB\n',
      },
      {
        name: 'bounded fallback (>2100 differing lines)',
        file: 'big.txt',
        original: Array.from({ length: 2150 }, (_, i) => `a${i}`).join('\n') + '\n',
        updated: Array.from({ length: 2150 }, (_, i) => `b${i}`).join('\n') + '\n',
      },
    ];

    for (const tc of edgeCases) {
      const patch = createUnifiedDiff(tc.file, tc.original, tc.updated);
      expect(patch.length, `expected non-empty patch for ${tc.name}`).toBeGreaterThan(0);
      const applied = applyPatchWithGit(tc.file, tc.original, patch);
      expect(applied, `git apply mismatch on case: ${tc.name}`).toBe(tc.updated);
    }

    // Deterministic seeded PRNG fuzzing (25 randomized multi-hunk/CRLF/no-EOL cases)
    let seed = 0x5eed1234;
    const rand = (): number => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed / 0x100000000;
    };

    for (let trial = 0; trial < 25; trial += 1) {
      const eol = trial % 3 === 0 ? '\r\n' : '\n';
      const origLines = Array.from({ length: 24 }, (_, i) => `row-${i}-${Math.floor(rand() * 5)}`);
      const nextLines: string[] = [];
      for (const line of origLines) {
        const r = rand();
        if (r < 0.15) {
          // delete line
          continue;
        } else if (r < 0.3) {
          // modify line
          nextLines.push(`${line}-mod`);
        } else if (r < 0.42) {
          // insert before keeping
          nextLines.push(`inserted-${Math.floor(rand() * 100)}`);
          nextLines.push(line);
        } else {
          nextLines.push(line);
        }
      }

      const origTrailing = trial % 4 !== 0 ? eol : '';
      const nextTrailing = trial % 5 !== 0 ? eol : '';
      const original = origLines.join(eol) + origTrailing;
      const updated = nextLines.join(eol) + nextTrailing;

      if (original === updated) continue;
      const patch = createUnifiedDiff(`fuzz/case-${trial}.txt`, original, updated);
      const applied = applyPatchWithGit(`fuzz/case-${trial}.txt`, original, patch);
      expect(applied, `git apply mismatch on fuzz trial ${trial}`).toBe(updated);
    }
  });
});

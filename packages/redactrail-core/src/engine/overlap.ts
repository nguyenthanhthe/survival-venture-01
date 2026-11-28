import type { Severity } from '@suite/reporters';
import type { RawCandidate } from '../types.js';

const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

/**
 * Deterministic total order for selecting winning non-overlapping candidates:
 * 1. priorityTier DESC (Explicit secret 500 > JWT 400 > PII 300 > Custom 200 > HAR 150 > Entropy 100)
 * 2. span length DESC (within same tier, enclosing span wins automatically)
 * 3. specificity DESC
 * 4. severity rank ASC (critical < high < medium < low < info)
 * 5. confidence DESC
 * 6. start offset ASC (leftmost wins)
 * 7. ruleId lexicographical ASC
 */
export function compareForSelection(a: RawCandidate, b: RawCandidate): number {
  if (a.priorityTier !== b.priorityTier) return b.priorityTier - a.priorityTier;
  const lenA = a.end - a.start;
  const lenB = b.end - b.start;
  if (lenA !== lenB) return lenB - lenA;
  if (a.specificity !== b.specificity) return b.specificity - a.specificity;
  const sevA = SEVERITY_RANK[a.severity] ?? 4;
  const sevB = SEVERITY_RANK[b.severity] ?? 4;
  if (sevA !== sevB) return sevA - sevB;
  if (a.confidence !== b.confidence) return b.confidence - a.confidence;
  if (a.start !== b.start) return a.start - b.start;
  return a.ruleId < b.ruleId ? -1 : a.ruleId > b.ruleId ? 1 : 0;
}

interface IntervalBucket {
  items: RawCandidate[];
  maxEnd: number;
}

const BUCKET_SPLIT_THRESHOLD = 256;

/**
 * Priority-tiered overlap & deduplication resolver running in O(M log M) worst-case
 * via chunked sorted buckets. Returns strictly disjoint candidates sorted in document
 * reading order (start ASC).
 */
export function resolveOverlaps(candidates: readonly RawCandidate[]): RawCandidate[] {
  const valid: RawCandidate[] = [];
  for (let i = 0; i < candidates.length; i += 1) {
    const c = candidates[i];
    if (c !== undefined && c.end > c.start && c.start >= 0) {
      valid.push(c);
    }
  }
  if (valid.length <= 1) {
    return valid;
  }

  valid.sort(compareForSelection);

  const buckets: IntervalBucket[] = [];

  for (let i = 0; i < valid.length; i += 1) {
    const c = valid[i];
    if (!c) continue;

    if (buckets.length === 0) {
      buckets.push({ items: [c], maxEnd: c.end });
      continue;
    }

    // Binary search for the first bucket whose maxEnd > c.start
    let bLo = 0;
    let bHi = buckets.length;
    while (bLo < bHi) {
      const bMid = (bLo + bHi) >>> 1;
      const b = buckets[bMid];
      if (b !== undefined && b.maxEnd <= c.start) {
        bLo = bMid + 1;
      } else {
        bHi = bMid;
      }
    }

    if (bLo === buckets.length) {
      // Strictly after all accepted intervals
      const lastBucket = buckets[buckets.length - 1];
      if (lastBucket) {
        lastBucket.items.push(c);
        lastBucket.maxEnd = c.end;
        if (lastBucket.items.length >= BUCKET_SPLIT_THRESHOLD) {
          splitBucket(buckets, buckets.length - 1);
        }
      }
      continue;
    }

    const bucket = buckets[bLo];
    if (!bucket) continue;
    const items = bucket.items;

    // Binary search within bucket for the first item with item.end > c.start
    let lo = 0;
    let hi = items.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      const it = items[mid];
      if (it !== undefined && it.end <= c.start) {
        lo = mid + 1;
      } else {
        hi = mid;
      }
    }

    const nextItem = items[lo];
    if (nextItem !== undefined && nextItem.start < c.end) {
      // Overlaps existing higher-priority interval -> discard
      continue;
    }

    // Also verify no overlap with first item of next bucket if inserting at end of bucket
    if (lo === items.length && bLo + 1 < buckets.length) {
      const nextBucketFirst = buckets[bLo + 1]?.items[0];
      if (nextBucketFirst !== undefined && nextBucketFirst.start < c.end) {
        continue;
      }
    }

    items.splice(lo, 0, c);
    if (c.end > bucket.maxEnd) {
      bucket.maxEnd = c.end;
    }
    if (items.length >= BUCKET_SPLIT_THRESHOLD) {
      splitBucket(buckets, bLo);
    }
  }

  const result: RawCandidate[] = [];
  for (let i = 0; i < buckets.length; i += 1) {
    const b = buckets[i];
    if (!b) continue;
    for (let j = 0; j < b.items.length; j += 1) {
      const item = b.items[j];
      if (item) result.push(item);
    }
  }
  return result;
}

function splitBucket(buckets: IntervalBucket[], index: number): void {
  const bucket = buckets[index];
  if (!bucket || bucket.items.length < 2) return;
  const mid = bucket.items.length >>> 1;
  const rightItems = bucket.items.splice(mid);
  const leftLast = bucket.items[bucket.items.length - 1];
  const rightLast = rightItems[rightItems.length - 1];
  bucket.maxEnd = leftLast ? leftLast.end : 0;
  buckets.splice(index + 1, 0, {
    items: rightItems,
    maxEnd: rightLast ? rightLast.end : 0,
  });
}

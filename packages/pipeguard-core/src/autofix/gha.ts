import {
  Pair,
  Scalar,
  YAMLMap,
  isAlias,
  isMap,
  isPair,
  isScalar,
  isSeq,
  parseDocument,
  type Document,
} from 'yaml';
import {
  asYamlMap,
  buildDocumentAliasIndex,
  cloneDetached,
  getMapEntries,
  getMapEntry,
  getScalarBool,
  getScalarKeyString,
  getScalarString,
  isGhaOnKey,
  materializeDanglingAliases,
  safeSerializeYamlDoc,
  stripBom,
} from '../parsers/yaml-ast.js';
import {
  inspectWorkflowConcurrency,
  shouldRequireWorkflowConcurrency,
} from '../rules/gha/expressions.js';
import type { AppliedFix, ParseError } from '../types.js';

export interface ArtifactAutofixOutcome {
  fixed: string;
  changed: boolean;
  appliedFixes: AppliedFix[];
  parseErrors: ParseError[];
}

function makeOwnedKeyScalar(keyNode: unknown, fallbackKey: string): Scalar {
  if (
    isScalar(keyNode) &&
    (typeof keyNode.value === 'string' ||
      typeof keyNode.value === 'number' ||
      typeof keyNode.value === 'boolean')
  ) {
    return new Scalar(keyNode.value);
  }
  return new Scalar(fallbackKey);
}

function findOwnPairIndex(map: YAMLMap, key: string): number {
  for (let i = 0; i < map.items.length; i += 1) {
    const item = map.items[i];
    if (!isPair(item)) continue;
    if (key === 'on' && isGhaOnKey(item.key)) return i;
    if (getScalarKeyString(item.key) === key) return i;
  }
  return -1;
}

function insertPairAt(map: YAMLMap, index: number, key: string, value: unknown): void {
  const pair = new Pair(new Scalar(key), value);
  const clampedIdx = Math.max(0, Math.min(index, map.items.length));
  map.items.splice(clampedIdx, 0, pair);
}

function createReadOnlyPermissionsMap(doc: Document): YAMLMap {
  const m = new YAMLMap();
  m.set('contents', doc.createNode('read'));
  return m;
}

function createConcurrencyMap(): YAMLMap {
  const m = new YAMLMap();
  const groupScalar = new Scalar('${{ github.workflow }}-${{ github.ref }}');
  groupScalar.type = Scalar.QUOTE_SINGLE;
  m.items.push(new Pair(new Scalar('group'), groupScalar));
  m.items.push(new Pair(new Scalar('cancel-in-progress'), new Scalar(true)));
  return m;
}

/**
 * Deterministic GitHub Actions auto-fixer synchronized 1:1 with `fixable: true` rules:
 * - `PG-GHA-005` (top-level & job-level `permissions: write-all` -> `{ contents: read }`)
 * - `PG-GHA-006` (missing top-level `permissions` -> `{ contents: read }`)
 * - `PG-GHA-016` (`actions/checkout` -> `with.persist-credentials: false`)
 * - `PG-GHA-017` (missing `timeout-minutes` on non-reusable jobs -> `timeout-minutes: 30`)
 * - `PG-GHA-018` (missing `concurrency` on qualifying CI workflows)
 */
export function autofixGitHubActions(original: string): ArtifactAutofixOutcome {
  const hasBom = original.startsWith('\uFEFF');
  const hasCrlf = original.includes('\r\n');
  const cleaned = stripBom(original);

  const doc = parseDocument(cleaned, {
    logLevel: 'silent',
    merge: true,
    keepSourceTokens: true,
    uniqueKeys: false,
    strict: false,
  });

  if (doc.errors.length > 0) {
    return {
      fixed: original,
      changed: false,
      appliedFixes: [],
      parseErrors: doc.errors.map((e) => ({
        message: e.message,
        line: Math.max(1, e.linePos?.[0]?.line ?? 1),
        column: Math.max(1, e.linePos?.[0]?.col ?? 1),
      })),
    };
  }

  if (!doc.contents || !isMap(doc.contents)) {
    return { fixed: original, changed: false, appliedFixes: [], parseErrors: [] };
  }

  buildDocumentAliasIndex(doc);

  const rootMap: YAMLMap = doc.contents;
  const appliedFixes: AppliedFix[] = [];

  // 1. Root permissions: PG-GHA-005 / PG-GHA-006
  const rootPermsEntry = getMapEntry(rootMap, 'permissions', doc);
  if (!rootPermsEntry) {
    const onIdx = findOwnPairIndex(rootMap, 'on');
    const nameIdx = findOwnPairIndex(rootMap, 'name');
    const insertIdx = onIdx >= 0 ? onIdx + 1 : nameIdx >= 0 ? nameIdx + 1 : 0;
    insertPairAt(rootMap, insertIdx, 'permissions', createReadOnlyPermissionsMap(doc));
    appliedFixes.push({
      ruleId: 'PG-GHA-006',
      description: 'Added least-privilege top-level `permissions: { contents: read }`.',
      target: 'workflow:root',
    });
  } else {
    const permStr = getScalarString(rootPermsEntry.valueNode, doc);
    if (permStr !== undefined && permStr.trim().toLowerCase() === 'write-all') {
      rootMap.set('permissions', createReadOnlyPermissionsMap(doc));
      appliedFixes.push({
        ruleId: 'PG-GHA-005',
        description: 'Replaced top-level `permissions: write-all` with `{ contents: read }`.',
        target: 'workflow:root',
      });
    }
  }

  // 2. Root concurrency: PG-GHA-018 (exact same predicate as rule!)
  if (shouldRequireWorkflowConcurrency(rootMap, doc)) {
    const concInfo = inspectWorkflowConcurrency(rootMap, doc);
    if (!concInfo.hasConcurrency) {
      const existingConcIdx = findOwnPairIndex(rootMap, 'concurrency');
      if (existingConcIdx >= 0) {
        rootMap.set('concurrency', createConcurrencyMap());
      } else {
        const permsIdx = findOwnPairIndex(rootMap, 'permissions');
        const onIdx = findOwnPairIndex(rootMap, 'on');
        const jobsIdx = findOwnPairIndex(rootMap, 'jobs');
        const insertIdx =
          permsIdx >= 0
            ? permsIdx + 1
            : onIdx >= 0
              ? onIdx + 1
              : jobsIdx >= 0
                ? jobsIdx
                : 0;
        insertPairAt(rootMap, insertIdx, 'concurrency', createConcurrencyMap());
      }
      appliedFixes.push({
        ruleId: 'PG-GHA-018',
        description:
          'Added top-level `concurrency` group with `cancel-in-progress: true` to stop redundant runs.',
        target: 'workflow:root',
      });
    }
  }

  // 3. Per-job fixes: PG-GHA-005 (job-level write-all), PG-GHA-017 (timeout-minutes), PG-GHA-016 (checkout)
  const jobsEntry = getMapEntry(rootMap, 'jobs', doc);
  let jobsMap = jobsEntry ? asYamlMap(jobsEntry.valueNode, doc) : null;
  let jobsIsShared = Boolean(
    jobsEntry && (jobsEntry.fromMerge || isAlias(jobsEntry.pair.value)),
  );
  const getMutableJobsMap = (): YAMLMap => {
    if (jobsIsShared && jobsMap) {
      jobsMap = cloneDetached(jobsMap);
      rootMap.set(new Scalar('jobs'), jobsMap);
      jobsIsShared = false;
    }
    return jobsMap!;
  };

  if (jobsMap) {
    const jobsOriginallyShared = jobsIsShared;
    for (const jobEntry of getMapEntries(jobsMap, doc)) {
      const jobId = jobEntry.key;
      let jobMap = asYamlMap(jobEntry.valueNode, doc);
      if (!jobMap) continue;

      let jobIsShared =
        jobEntry.fromMerge || isAlias(jobEntry.pair.value) || jobsOriginallyShared;
      const getMutableJobMap = (): YAMLMap => {
        if (jobIsShared && jobMap) {
          const ownedJobs = getMutableJobsMap();
          jobMap = cloneDetached(jobMap);
          ownedJobs.set(makeOwnedKeyScalar(jobEntry.keyNode, jobId), jobMap);
          jobIsShared = false;
        }
        return jobMap!;
      };

      // Job-level permissions: write-all -> { contents: read } (PG-GHA-005)
      const jpEntry = getMapEntry(jobMap, 'permissions', doc);
      if (jpEntry) {
        const jpStr = getScalarString(jpEntry.valueNode, doc);
        if (jpStr !== undefined && jpStr.trim().toLowerCase() === 'write-all') {
          getMutableJobMap().set('permissions', createReadOnlyPermissionsMap(doc));
          appliedFixes.push({
            ruleId: 'PG-GHA-005',
            description: `Replaced \`permissions: write-all\` with \`{ contents: read }\` on job "${jobId}".`,
            target: `job:${jobId}`,
          });
        }
      }

      // Skip reusable workflow caller jobs for timeout-minutes (GHA rejects timeout-minutes on uses: jobs)
      const usesEntry = getMapEntry(jobMap, 'uses', doc);
      const runsOnEntry = getMapEntry(jobMap, 'runs-on', doc);
      const stepsEntry = getMapEntry(jobMap, 'steps', doc);
      const isReusableCaller =
        usesEntry !== undefined && runsOnEntry === undefined && stepsEntry === undefined;

      if (!isReusableCaller && (runsOnEntry !== undefined || stepsEntry !== undefined)) {
        const timeoutEntry = getMapEntry(jobMap, 'timeout-minutes', doc);
        if (!timeoutEntry) {
          const ownedJob = getMutableJobMap();
          const runsOnIdx = findOwnPairIndex(ownedJob, 'runs-on');
          const insertIdx = runsOnIdx >= 0 ? runsOnIdx + 1 : 0;
          insertPairAt(ownedJob, insertIdx, 'timeout-minutes', new Scalar(30));
          appliedFixes.push({
            ruleId: 'PG-GHA-017',
            description: `Set \`timeout-minutes: 30\` on job "${jobId}".`,
            target: `job:${jobId}`,
          });
        }
      }

      // actions/checkout persist-credentials: false (PG-GHA-016)
      const currentStepsEntry = getMapEntry(jobMap, 'steps', doc);
      if (currentStepsEntry && isSeq(currentStepsEntry.valueNode)) {
        const stepsNeedsDetach =
          currentStepsEntry.fromMerge || isAlias(currentStepsEntry.pair.value) || jobIsShared;
        const workStepsSeq = stepsNeedsDetach
          ? cloneDetached(currentStepsEntry.valueNode)
          : currentStepsEntry.valueNode;
        let stepsMutated = false;

        for (let sIdx = 0; sIdx < workStepsSeq.items.length; sIdx += 1) {
          const rawStep = workStepsSeq.items[sIdx];
          const stepIsAlias = isAlias(rawStep);
          const stepMap = asYamlMap(rawStep, doc);
          if (!stepMap) continue;
          const stepUsesEntry = getMapEntry(stepMap, 'uses', doc);
          const stepUses = stepUsesEntry ? getScalarString(stepUsesEntry.valueNode, doc) : undefined;
          if (!stepUses || !/^actions\/checkout(?:@.+)?$/i.test(stepUses.trim())) continue;

          const withEntry = getMapEntry(stepMap, 'with', doc);
          const withMap = withEntry ? asYamlMap(withEntry.valueNode, doc) : null;
          const persistEntry = withMap ? getMapEntry(withMap, 'persist-credentials', doc) : undefined;
          const persistBool = persistEntry ? getScalarBool(persistEntry.valueNode, doc) : undefined;
          const persistStr = persistEntry
            ? getScalarString(persistEntry.valueNode, doc)?.trim().toLowerCase()
            : undefined;

          if (persistBool === false || persistStr === 'false') continue;

          const ownedStepMap = stepIsAlias ? cloneDetached(stepMap) : stepMap;
          if (stepIsAlias) {
            workStepsSeq.items[sIdx] = ownedStepMap;
          }

          const ownedWithEntry = getMapEntry(ownedStepMap, 'with', doc);
          const ownedWithMap = ownedWithEntry ? asYamlMap(ownedWithEntry.valueNode, doc) : null;
          if (ownedWithMap) {
            if (ownedWithEntry?.fromMerge || isAlias(ownedWithEntry?.pair.value)) {
              const clonedWith = cloneDetached(ownedWithMap);
              clonedWith.set('persist-credentials', new Scalar(false));
              ownedStepMap.set(new Scalar('with'), clonedWith);
            } else {
              ownedWithMap.set('persist-credentials', new Scalar(false));
            }
          } else {
            const newWith = new YAMLMap();
            newWith.set('persist-credentials', new Scalar(false));
            ownedStepMap.set(new Scalar('with'), newWith);
          }

          stepsMutated = true;
          appliedFixes.push({
            ruleId: 'PG-GHA-016',
            description: `Disabled \`persist-credentials\` on \`actions/checkout\` in job "${jobId}" step #${sIdx + 1}.`,
            target: `job:${jobId}:step:${sIdx + 1}`,
          });
        }

        if (stepsMutated && stepsNeedsDetach) {
          getMutableJobMap().set(new Scalar('steps'), workStepsSeq);
        }
      }
    }
  }

  // No-op preservation invariant: NEVER serialize AST if zero fixes were applied!
  if (appliedFixes.length === 0) {
    return { fixed: original, changed: false, appliedFixes: [], parseErrors: [] };
  }

  materializeDanglingAliases(doc);
  const ser = safeSerializeYamlDoc(doc);
  if (!ser.ok) {
    return {
      fixed: original,
      changed: false,
      appliedFixes: [],
      parseErrors: [{ message: ser.error, line: 1, column: 1 }],
    };
  }
  let serialized = ser.text;
  if (hasCrlf) {
    serialized = serialized.replace(/\r?\n/g, '\r\n');
  }
  if (!original.endsWith('\n') && serialized.endsWith(hasCrlf ? '\r\n' : '\n')) {
    serialized = serialized.slice(0, -(hasCrlf ? 2 : 1));
  }
  if (hasBom) {
    serialized = `\uFEFF${serialized}`;
  }

  return {
    fixed: serialized,
    changed: serialized !== original,
    appliedFixes,
    parseErrors: [],
  };
}

import {
  Scalar,
  YAMLMap,
  YAMLSeq,
  isAlias,
  isMap,
  isSeq,
  parseAllDocuments,
  type Document,
} from 'yaml';
import {
  asYamlMap,
  buildDocumentAliasIndex,
  cloneDetached,
  getMapEntry,
  getScalarBool,
  getScalarInt,
  getScalarString,
  getScalarStringOrNumber,
  getSeqItems,
  materializeDanglingAliases,
  safeSerializeYamlDoc,
  stripBom,
} from '../parsers/yaml-ast.js';
import { isDangerousCapability } from '../shared/capabilities.js';
import type { AppliedFix, ParseError } from '../types.js';
import type { ArtifactAutofixOutcome } from './gha.js';

const MAX_LIST_DEPTH = 4;
const MAX_AUTOFIX_K8S_VISITS = 500;
const MAX_IDENTICAL_ALIAS_EXPANSIONS = 16;

/**
 * Parses Kubernetes CPU quantity into millicores (including scientific notation like "2e3m", "1e0").
 */
function parseCpuMillicores(raw: string): number | null {
  const s = raw.trim();
  const milliMatch = /^((?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?)m$/.exec(s);
  if (milliMatch?.[1] !== undefined) {
    const n = Number.parseFloat(milliMatch[1]);
    return Number.isFinite(n) && n >= 0 ? n : null;
  }
  const unitMatch = /^((?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?)$/.exec(s);
  if (unitMatch?.[1] !== undefined) {
    const n = Number.parseFloat(unitMatch[1]);
    return Number.isFinite(n) && n >= 0 ? n * 1000 : null;
  }
  return null;
}

const MEM_MULTIPLIERS: Readonly<Record<string, number>> = {
  '': 1,
  Ki: 1024,
  Mi: 1024 ** 2,
  Gi: 1024 ** 3,
  Ti: 1024 ** 4,
  Pi: 1024 ** 5,
  Ei: 1024 ** 6,
  k: 1000,
  K: 1000,
  M: 1000 ** 2,
  G: 1000 ** 3,
  T: 1000 ** 4,
  P: 1000 ** 5,
  E: 1000 ** 6,
};

/**
 * Parses Kubernetes memory quantity into bytes (including scientific notation like "1e9", "500e6").
 */
function parseMemoryBytes(raw: string): number | null {
  const m =
    /^((?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?)(Ki|Mi|Gi|Ti|Pi|Ei|k|K|M|G|T|P|E)?$/.exec(
      raw.trim(),
    );
  if (!m?.[1]) return null;
  const num = Number.parseFloat(m[1]);
  const unit = m[2] ?? '';
  const mult = Object.prototype.hasOwnProperty.call(MEM_MULTIPLIERS, unit)
    ? (MEM_MULTIPLIERS[unit] ?? 1)
    : 1;
  const total = num * mult;
  return Number.isFinite(total) && total >= 0 ? total : null;
}

function ensureMap(parent: YAMLMap, key: string, doc: Document): YAMLMap {
  const existing = getMapEntry(parent, key, doc);
  const existingMap = existing ? asYamlMap(existing.valueNode, doc) : null;
  if (existingMap) {
    if (existing?.fromMerge || isAlias(existing?.pair.value)) {
      const cloned = cloneDetached(existingMap);
      parent.set(new Scalar(key), cloned);
      return cloned;
    }
    return existingMap;
  }
  const created = new YAMLMap();
  parent.set(new Scalar(key), created);
  return created;
}

function getPodSpecPathKeys(kind: string): readonly string[] | null {
  if (kind === 'Pod') return ['spec'];
  if (
    kind === 'Deployment' ||
    kind === 'DaemonSet' ||
    kind === 'StatefulSet' ||
    kind === 'ReplicaSet' ||
    kind === 'ReplicationController' ||
    kind === 'Job'
  ) {
    return ['spec', 'template', 'spec'];
  }
  if (kind === 'CronJob') {
    return ['spec', 'jobTemplate', 'spec', 'template', 'spec'];
  }
  if (kind === 'PodTemplate') {
    return ['template', 'spec'];
  }
  return null;
}

function inspectPodSpecPath(
  kind: string,
  rootMap: YAMLMap,
  doc: Document,
): { podSpec: YAMLMap; pathKeys: readonly string[]; pathHasShared: boolean } | null {
  const pathKeys = getPodSpecPathKeys(kind);
  if (!pathKeys) return null;

  let current: YAMLMap = rootMap;
  let pathHasShared = false;
  for (const key of pathKeys) {
    const entry = getMapEntry(current, key, doc);
    const nextMap = entry ? asYamlMap(entry.valueNode, doc) : null;
    if (!nextMap) return null;
    if (entry?.fromMerge || isAlias(entry?.pair.value)) {
      pathHasShared = true;
    }
    current = nextMap;
  }

  return { podSpec: current, pathKeys, pathHasShared };
}

function fixK8sResource(
  initialRootMap: YAMLMap,
  doc: Document,
  docIndex: number,
  appliedFixes: AppliedFix[],
  visitBudget: { remaining: number },
  activeAncestors: Set<YAMLMap>,
  visitedListMaps: Set<YAMLMap>,
  rootIsShared = false,
  detachRoot?: () => YAMLMap,
  depth = 0,
): void {
  if (depth > MAX_LIST_DEPTH || visitBudget.remaining <= 0 || activeAncestors.has(initialRootMap)) {
    return;
  }
  visitBudget.remaining -= 1;
  activeAncestors.add(initialRootMap);

  try {
    let rootMap = initialRootMap;
    let rootOwned = !rootIsShared;
    const getMutableRootMap = (): YAMLMap => {
      if (!rootOwned && detachRoot) {
        rootMap = detachRoot();
        rootOwned = true;
      }
      return rootMap;
    };

    const kind = getScalarString(getMapEntry(rootMap, 'kind', doc)?.valueNode, doc)?.trim();
    if (!kind) return;

    if (kind === 'List') {
      if (visitedListMaps.has(initialRootMap)) return;
      visitedListMaps.add(initialRootMap);

      const itemsEntry = getMapEntry(rootMap, 'items', doc);
      if (itemsEntry && isSeq(itemsEntry.valueNode)) {
        const itemsNeedsDetach =
          itemsEntry.fromMerge || isAlias(itemsEntry.pair.value) || !rootOwned;
        const workItemsSeq = itemsNeedsDetach
          ? cloneDetached(itemsEntry.valueNode)
          : itemsEntry.valueNode;
        let itemsMutated = false;

        const itemAliasCounts = new Map<YAMLMap, number>();
        for (let idx = 0; idx < workItemsSeq.items.length; idx += 1) {
          if (visitBudget.remaining <= 0) break;
          const rawItem = workItemsSeq.items[idx];
          const itemIsAlias = isAlias(rawItem);
          const itemMap = asYamlMap(rawItem, doc);
          if (!itemMap) continue;
          if (visitedListMaps.has(itemMap)) continue;
          const seenCount = itemAliasCounts.get(itemMap) ?? 0;
          if (seenCount >= MAX_IDENTICAL_ALIAS_EXPANSIONS) continue;
          itemAliasCounts.set(itemMap, seenCount + 1);

          const fixesBefore = appliedFixes.length;
          fixK8sResource(
            itemMap,
            doc,
            docIndex,
            appliedFixes,
            visitBudget,
            activeAncestors,
            visitedListMaps,
            itemIsAlias,
            itemIsAlias
              ? () => {
                  const cloned = cloneDetached(itemMap);
                  workItemsSeq.items[idx] = cloned;
                  itemsMutated = true;
                  return cloned;
                }
              : undefined,
            depth + 1,
          );
          if (appliedFixes.length > fixesBefore) {
            itemsMutated = true;
          }
        }

        if (itemsMutated && itemsNeedsDetach) {
          getMutableRootMap().set(new Scalar('items'), workItemsSeq);
        }
      }
      return;
    }

    const metaMap = asYamlMap(getMapEntry(rootMap, 'metadata', doc)?.valueNode, doc);
    const resName =
      (metaMap ? getScalarString(getMapEntry(metaMap, 'name', doc)?.valueNode, doc) : undefined) ??
      '<unnamed>';
    const docTarget = `doc[${docIndex}] ${kind}/${resName}`;

    // ServiceAccount PG-K8S-015
    if (kind === 'ServiceAccount') {
      const automountVal = getScalarBool(
        getMapEntry(rootMap, 'automountServiceAccountToken', doc)?.valueNode,
        doc,
      );
      if (automountVal !== false) {
        getMutableRootMap().set('automountServiceAccountToken', new Scalar(false));
        appliedFixes.push({
          ruleId: 'PG-K8S-015',
          description: `Set \`automountServiceAccountToken: false\` on ${kind}/${resName}.`,
          target: docTarget,
        });
      }
      return;
    }

    const podSpecInfo = inspectPodSpecPath(kind, rootMap, doc);
    if (!podSpecInfo) return;

    let podSpec = podSpecInfo.podSpec;
    let podSpecOwned = !podSpecInfo.pathHasShared && rootOwned;
    const getMutablePodSpec = (): YAMLMap => {
      if (!podSpecOwned) {
        let curr = getMutableRootMap();
        for (const key of podSpecInfo.pathKeys) {
          curr = ensureMap(curr, key, doc);
        }
        podSpec = curr;
        podSpecOwned = true;
      }
      return podSpec;
    };

    // PG-K8S-015: automountServiceAccountToken: false on podSpec
    const automountVal = getScalarBool(
      getMapEntry(podSpec, 'automountServiceAccountToken', doc)?.valueNode,
      doc,
    );
    if (automountVal !== false) {
      getMutablePodSpec().set('automountServiceAccountToken', new Scalar(false));
      appliedFixes.push({
        ruleId: 'PG-K8S-015',
        description: `Disabled \`automountServiceAccountToken\` on ${kind}/${resName}.`,
        target: docTarget,
      });
    }

    // Inspect existing pod securityContext
    let podSecMap = asYamlMap(getMapEntry(podSpec, 'securityContext', doc)?.valueNode, doc);
    let podRunAsNonRoot = podSecMap
      ? getScalarBool(getMapEntry(podSecMap, 'runAsNonRoot', doc)?.valueNode, doc)
      : undefined;
    const podRunAsUser = podSecMap
      ? getScalarInt(getMapEntry(podSecMap, 'runAsUser', doc)?.valueNode, doc)
      : undefined;
    const podRunAsGroup = podSecMap
      ? getScalarInt(getMapEntry(podSecMap, 'runAsGroup', doc)?.valueNode, doc)
      : undefined;
    let podSeccompType = podSecMap
      ? getScalarString(
          getMapEntry(
            asYamlMap(getMapEntry(podSecMap, 'seccompProfile', doc)?.valueNode, doc) ??
              new YAMLMap(),
            'type',
            doc,
          )?.valueNode,
          doc,
        )
      : undefined;

    // PG-K8S-004 (Pod-level runAsUser: 0)
    if (podRunAsUser === 0) {
      podSecMap = ensureMap(getMutablePodSpec(), 'securityContext', doc);
      podSecMap.set('runAsUser', new Scalar(10001));
      if (podRunAsGroup === 0) {
        podSecMap.set('runAsGroup', new Scalar(10001));
      }
      appliedFixes.push({
        ruleId: 'PG-K8S-004',
        description: `Changed pod \`runAsUser: 0\` to non-root \`10001\` on ${kind}/${resName}.`,
        target: docTarget,
      });
    }

  // Traverse containers, initContainers, ephemeralContainers
  const containerLists: Array<{
    name: 'containers' | 'initContainers' | 'ephemeralContainers';
    isEphemeral: boolean;
  }> = [
    { name: 'containers', isEphemeral: false },
    { name: 'initContainers', isEphemeral: false },
    { name: 'ephemeralContainers', isEphemeral: true },
  ];

  // Clean-pod guard: only mutate pod-level runAsNonRoot / seccompProfile if at least one
  // container would actually trigger PG-K8S-003 / PG-K8S-016 (avoid mutating clean pods!).
  let anyContainerNeedsRunAsNonRoot = false;
  let anyContainerNeedsSeccomp = false;
  const seenPreScan = new Set<YAMLMap>();
  for (const { name: listName } of containerLists) {
    if (anyContainerNeedsRunAsNonRoot && anyContainerNeedsSeccomp) break;
    const listEntry = getMapEntry(podSpec, listName, doc);
    if (!listEntry || !isSeq(listEntry.valueNode)) continue;
    for (const ctrNode of getSeqItems(listEntry.valueNode, doc)) {
      const ctrMap = asYamlMap(ctrNode, doc);
      if (!ctrMap || seenPreScan.has(ctrMap)) continue;
      seenPreScan.add(ctrMap);
      const cSecMap = asYamlMap(getMapEntry(ctrMap, 'securityContext', doc)?.valueNode, doc);
      const cRanr = cSecMap
        ? getScalarBool(getMapEntry(cSecMap, 'runAsNonRoot', doc)?.valueNode, doc)
        : undefined;
      if ((cRanr !== undefined ? cRanr : podRunAsNonRoot) !== true) {
        anyContainerNeedsRunAsNonRoot = true;
      }
      const cSpMap = cSecMap
        ? asYamlMap(getMapEntry(cSecMap, 'seccompProfile', doc)?.valueNode, doc)
        : null;
      const cSpType = cSpMap
        ? getScalarString(getMapEntry(cSpMap, 'type', doc)?.valueNode, doc)
        : undefined;
      const effSp = cSpType ?? podSeccompType;
      if (effSp !== 'RuntimeDefault' && effSp !== 'Localhost') {
        anyContainerNeedsSeccomp = true;
      }
      if (anyContainerNeedsRunAsNonRoot && anyContainerNeedsSeccomp) break;
    }
  }

  // Fix explicit pod-level runAsNonRoot: false or seccompProfile.type: Unconfined when needed
  if (podRunAsNonRoot === false && anyContainerNeedsRunAsNonRoot) {
    podSecMap = ensureMap(getMutablePodSpec(), 'securityContext', doc);
    podSecMap.set(new Scalar('runAsNonRoot'), new Scalar(true));
    podRunAsNonRoot = true;
    appliedFixes.push({
      ruleId: 'PG-K8S-003',
      description: `Set pod \`securityContext.runAsNonRoot: true\` on ${kind}/${resName}.`,
      target: docTarget,
    });
  }

  if (podSeccompType === 'Unconfined' && anyContainerNeedsSeccomp) {
    podSecMap = ensureMap(getMutablePodSpec(), 'securityContext', doc);
    const spMap = ensureMap(podSecMap, 'seccompProfile', doc);
    spMap.set(new Scalar('type'), new Scalar('RuntimeDefault'));
    podSeccompType = 'RuntimeDefault';
    appliedFixes.push({
      ruleId: 'PG-K8S-016',
      description: `Set pod \`seccompProfile.type: RuntimeDefault\` on ${kind}/${resName}.`,
      target: docTarget,
    });
  }

  for (const { name: listName, isEphemeral } of containerLists) {
    const listEntry = getMapEntry(podSpec, listName, doc);
    if (!listEntry || !isSeq(listEntry.valueNode)) continue;

    const seqNeedsDetach =
      listEntry.fromMerge || isAlias(listEntry.pair.value) || !podSpecOwned;
    const workSeq = seqNeedsDetach ? cloneDetached(listEntry.valueNode) : listEntry.valueNode;
    let seqMutated = false;
    const ctrAliasCounts = new Map<YAMLMap, number>();

    for (let cIdx = 0; cIdx < workSeq.items.length; cIdx += 1) {
      if (visitBudget.remaining <= 0) break;
      const rawCtr = workSeq.items[cIdx];
      let ctrIsAlias = isAlias(rawCtr);
      let ctrMap = asYamlMap(rawCtr, doc);
      if (!ctrMap) continue;
      const seenCount = ctrAliasCounts.get(ctrMap) ?? 0;
      if (seenCount >= MAX_IDENTICAL_ALIAS_EXPANSIONS) continue;
      ctrAliasCounts.set(ctrMap, seenCount + 1);
      if (ctrIsAlias) {
        visitBudget.remaining -= 1;
      }
      const ctrName =
        getScalarString(getMapEntry(ctrMap, 'name', doc)?.valueNode, doc) ?? '<unnamed>';
      const ctrTarget = `${docTarget} container:${ctrName}`;

      const getMutableCtrMap = (): YAMLMap => {
        if (ctrIsAlias && ctrMap) {
          ctrMap = cloneDetached(ctrMap);
          workSeq.items[cIdx] = ctrMap;
          ctrIsAlias = false;
        }
        seqMutated = true;
        return ctrMap!;
      };

      const initialSecEntry = getMapEntry(ctrMap, 'securityContext', doc);
      let secMap = initialSecEntry ? asYamlMap(initialSecEntry.valueNode, doc) : null;
      let secNeedsOwnClone =
        ctrIsAlias ||
        (initialSecEntry !== undefined &&
          (initialSecEntry.fromMerge || isAlias(initialSecEntry.pair.value)));
      const getOrCreateSecMap = (): YAMLMap => {
        const ownedCtr = getMutableCtrMap();
        if (!secMap || secNeedsOwnClone) {
          secMap = ensureMap(ownedCtr, 'securityContext', doc);
          secNeedsOwnClone = false;
        }
        return secMap;
      };

      // PG-K8S-001: privileged: true -> false
      const privVal = secMap
        ? getScalarBool(getMapEntry(secMap, 'privileged', doc)?.valueNode, doc)
        : undefined;
      if (privVal === true) {
        getOrCreateSecMap().set('privileged', new Scalar(false));
        appliedFixes.push({
          ruleId: 'PG-K8S-001',
          description: `Disabled \`privileged\` mode on container "${ctrName}".`,
          target: ctrTarget,
        });
      }

      // PG-K8S-002: allowPrivilegeEscalation !== false -> false
      const apeVal = secMap
        ? getScalarBool(getMapEntry(secMap, 'allowPrivilegeEscalation', doc)?.valueNode, doc)
        : undefined;
      if (apeVal !== false) {
        getOrCreateSecMap().set('allowPrivilegeEscalation', new Scalar(false));
        appliedFixes.push({
          ruleId: 'PG-K8S-002',
          description: `Set \`allowPrivilegeEscalation: false\` on container "${ctrName}".`,
          target: ctrTarget,
        });
      }

      // PG-K8S-003: effectiveRunAsNonRoot !== true -> runAsNonRoot: true
      const ctrRanr = secMap
        ? getScalarBool(getMapEntry(secMap, 'runAsNonRoot', doc)?.valueNode, doc)
        : undefined;
      const effectiveRanr = ctrRanr !== undefined ? ctrRanr : podRunAsNonRoot;
      if (effectiveRanr !== true) {
        getOrCreateSecMap().set('runAsNonRoot', new Scalar(true));
        appliedFixes.push({
          ruleId: 'PG-K8S-003',
          description: `Enforced \`runAsNonRoot: true\` on container "${ctrName}".`,
          target: ctrTarget,
        });
      }

      // PG-K8S-004: container runAsUser: 0 -> 10001
      const ctrRau = secMap
        ? getScalarInt(getMapEntry(secMap, 'runAsUser', doc)?.valueNode, doc)
        : undefined;
      if (ctrRau === 0) {
        const sm = getOrCreateSecMap();
        sm.set('runAsUser', new Scalar(10001));
        const ctrRag = getScalarInt(getMapEntry(sm, 'runAsGroup', doc)?.valueNode, doc);
        if (ctrRag === 0) {
          sm.set('runAsGroup', new Scalar(10001));
        }
        appliedFixes.push({
          ruleId: 'PG-K8S-004',
          description: `Changed container \`runAsUser: 0\` to non-root \`10001\` on container "${ctrName}".`,
          target: ctrTarget,
        });
      }

      // PG-K8S-005: readOnlyRootFilesystem !== true -> true
      const rorfVal = secMap
        ? getScalarBool(getMapEntry(secMap, 'readOnlyRootFilesystem', doc)?.valueNode, doc)
        : undefined;
      if (rorfVal !== true) {
        getOrCreateSecMap().set('readOnlyRootFilesystem', new Scalar(true));
        appliedFixes.push({
          ruleId: 'PG-K8S-005',
          description: `Enabled \`readOnlyRootFilesystem: true\` on container "${ctrName}".`,
          target: ctrTarget,
        });
      }

      // PG-K8S-006: capabilities.drop must contain ALL
      const existingCapMap = secMap
        ? asYamlMap(getMapEntry(secMap, 'capabilities', doc)?.valueNode, doc)
        : null;
      const dropEntry = existingCapMap ? getMapEntry(existingCapMap, 'drop', doc) : undefined;
      const dropSeq = dropEntry && isSeq(dropEntry.valueNode) ? dropEntry.valueNode : null;
      const hasDropAll =
        dropSeq !== null &&
        getSeqItems(dropSeq, doc).some(
          (n) => getScalarString(n, doc)?.trim().toUpperCase() === 'ALL',
        );

      if (!hasDropAll) {
        const sm = getOrCreateSecMap();
        const capMap = ensureMap(sm, 'capabilities', doc);
        const ownDropEntry = getMapEntry(capMap, 'drop', doc);
        const ownDropSeq =
          ownDropEntry && isSeq(ownDropEntry.valueNode) ? ownDropEntry.valueNode : null;
        if (ownDropSeq && !ownDropEntry?.fromMerge && !isAlias(ownDropEntry?.pair.value)) {
          ownDropSeq.items.push(new Scalar('ALL'));
        } else if (ownDropSeq) {
          const clonedDrop = cloneDetached(ownDropSeq);
          clonedDrop.items.push(new Scalar('ALL'));
          capMap.set(new Scalar('drop'), clonedDrop);
        } else {
          const newDrop = new YAMLSeq();
          newDrop.items.push(new Scalar('ALL'));
          capMap.set(new Scalar('drop'), newDrop);
        }
        appliedFixes.push({
          ruleId: 'PG-K8S-006',
          description: `Added \`capabilities.drop: ["ALL"]\` on container "${ctrName}".`,
          target: ctrTarget,
        });
      }

      // PG-K8S-007: strip dangerous entries from capabilities.add
      const capMapBeforeAdd = secMap
        ? asYamlMap(getMapEntry(secMap, 'capabilities', doc)?.valueNode, doc)
        : null;
      const addEntry = capMapBeforeAdd ? getMapEntry(capMapBeforeAdd, 'add', doc) : undefined;
      if (capMapBeforeAdd && addEntry && isSeq(addEntry.valueNode)) {
        const origItems = addEntry.valueNode.items;
        const keptItems = origItems.filter((item) => {
          const capStr = getScalarString(item, doc);
          return !(capStr !== undefined && isDangerousCapability(capStr));
        });
        if (keptItems.length < origItems.length) {
          const removedCount = origItems.length - keptItems.length;
          const sm = getOrCreateSecMap();
          const capMapOwned = ensureMap(sm, 'capabilities', doc);
          const ownAddEntry = getMapEntry(capMapOwned, 'add', doc);
          if (keptItems.length === 0 && ownAddEntry && !ownAddEntry.fromMerge) {
            capMapOwned.delete('add');
          } else {
            const clonedAdd = cloneDetached(addEntry.valueNode);
            clonedAdd.items = clonedAdd.items.filter((item) => {
              const capStr = getScalarString(item, doc);
              return !(capStr !== undefined && isDangerousCapability(capStr));
            });
            capMapOwned.set(new Scalar('add'), clonedAdd);
          }
          appliedFixes.push({
            ruleId: 'PG-K8S-007',
            description: `Stripped ${removedCount} dangerous Linux capability(ies) from \`capabilities.add\` on container "${ctrName}".`,
            target: ctrTarget,
          });
        }
      }

      // PG-K8S-016: effectiveSeccompType must be RuntimeDefault or Localhost
      const ctrSeccompMap = secMap
        ? asYamlMap(getMapEntry(secMap, 'seccompProfile', doc)?.valueNode, doc)
        : null;
      const ctrSeccompType = ctrSeccompMap
        ? getScalarString(getMapEntry(ctrSeccompMap, 'type', doc)?.valueNode, doc)
        : undefined;
      const effectiveSeccomp = ctrSeccompType ?? podSeccompType;
      if (effectiveSeccomp !== 'RuntimeDefault' && effectiveSeccomp !== 'Localhost') {
        const sm = getOrCreateSecMap();
        const spMap = ensureMap(sm, 'seccompProfile', doc);
        spMap.set('type', new Scalar('RuntimeDefault'));
        appliedFixes.push({
          ruleId: 'PG-K8S-016',
          description: `Set \`seccompProfile.type: RuntimeDefault\` on container "${ctrName}".`,
          target: ctrTarget,
        });
      }

      // PG-K8S-011 & PG-K8S-012: resources.limits & resources.requests (skip ephemeralContainers!)
      if (!isEphemeral) {
        const existingRes = asYamlMap(getMapEntry(ctrMap, 'resources', doc)?.valueNode, doc);
        const existingLimits = existingRes
          ? asYamlMap(getMapEntry(existingRes, 'limits', doc)?.valueNode, doc)
          : null;
        const existingReqs = existingRes
          ? asYamlMap(getMapEntry(existingRes, 'requests', doc)?.valueNode, doc)
          : null;

        const limCpu = existingLimits
          ? getScalarStringOrNumber(getMapEntry(existingLimits, 'cpu', doc)?.valueNode, doc)?.trim()
          : undefined;
        const limMem = existingLimits
          ? getScalarStringOrNumber(getMapEntry(existingLimits, 'memory', doc)?.valueNode, doc)?.trim()
          : undefined;
        const reqCpu = existingReqs
          ? getScalarStringOrNumber(getMapEntry(existingReqs, 'cpu', doc)?.valueNode, doc)?.trim()
          : undefined;
        const reqMem = existingReqs
          ? getScalarStringOrNumber(getMapEntry(existingReqs, 'memory', doc)?.valueNode, doc)?.trim()
          : undefined;

        const missingLimCpu = !limCpu || limCpu.length === 0;
        const missingLimMem = !limMem || limMem.length === 0;
        const missingReqCpu = !reqCpu || reqCpu.length === 0;
        const missingReqMem = !reqMem || reqMem.length === 0;

        if (missingLimCpu || missingLimMem || missingReqCpu || missingReqMem) {
          const resMap = ensureMap(getMutableCtrMap(), 'resources', doc);

          if (missingReqCpu || missingReqMem) {
            const reqMap = ensureMap(resMap, 'requests', doc);
            if (missingReqCpu) {
              // Ensure requests.cpu <= existing limits.cpu (admission validity guard!)
              let chosenReqCpu = '100m';
              if (limCpu) {
                const limMilli = parseCpuMillicores(limCpu);
                if (limMilli !== null && limMilli < 100) {
                  chosenReqCpu = limCpu;
                }
              }
              reqMap.set('cpu', new Scalar(chosenReqCpu));
            }
            if (missingReqMem) {
              // Ensure requests.memory <= existing limits.memory
              let chosenReqMem = '128Mi';
              if (limMem) {
                const limBytes = parseMemoryBytes(limMem);
                if (limBytes !== null && limBytes < 128 * 1024 * 1024) {
                  chosenReqMem = limMem;
                }
              }
              reqMap.set('memory', new Scalar(chosenReqMem));
            }
            appliedFixes.push({
              ruleId: 'PG-K8S-012',
              description: `Added missing CPU/memory \`resources.requests\` on container "${ctrName}".`,
              target: ctrTarget,
            });
          }

          if (missingLimCpu || missingLimMem) {
            const limMap = ensureMap(resMap, 'limits', doc);
            if (missingLimCpu) {
              // Ensure limits.cpu >= existing requests.cpu
              let chosenLimCpu = '500m';
              if (reqCpu) {
                const reqMilli = parseCpuMillicores(reqCpu);
                if (reqMilli !== null && reqMilli > 500) {
                  chosenLimCpu = reqCpu;
                }
              }
              limMap.set('cpu', new Scalar(chosenLimCpu));
            }
            if (missingLimMem) {
              // Ensure limits.memory >= existing requests.memory
              let chosenLimMem = '512Mi';
              if (reqMem) {
                const reqBytes = parseMemoryBytes(reqMem);
                if (reqBytes !== null && reqBytes > 512 * 1024 * 1024) {
                  chosenLimMem = reqMem;
                }
              }
              limMap.set('memory', new Scalar(chosenLimMem));
            }
            appliedFixes.push({
              ruleId: 'PG-K8S-011',
              description: `Added missing CPU/memory \`resources.limits\` on container "${ctrName}".`,
              target: ctrTarget,
            });
          }
        }
      }
    }

    if (seqMutated && seqNeedsDetach) {
      getMutablePodSpec().set(new Scalar(listName), workSeq);
    }
  }
  } finally {
    activeAncestors.delete(initialRootMap);
  }
}

/**
 * Deterministic multi-document Kubernetes auto-fixer synchronized 1:1 with PG-05 fixable rules.
 */
export function autofixKubernetes(original: string): ArtifactAutofixOutcome {
  const hasBom = original.startsWith('\uFEFF');
  const hasCrlf = original.includes('\r\n');
  const cleaned = stripBom(original);

  const docs = parseAllDocuments(cleaned, {
    logLevel: 'silent',
    merge: true,
    keepSourceTokens: true,
    uniqueKeys: false,
    strict: false,
  });

  const parseErrors: ParseError[] = [];
  for (const d of docs) {
    for (const e of d.errors) {
      parseErrors.push({
        message: e.message,
        line: Math.max(1, e.linePos?.[0]?.line ?? 1),
        column: Math.max(1, e.linePos?.[0]?.col ?? 1),
      });
    }
  }

  if (parseErrors.length > 0) {
    return { fixed: original, changed: false, appliedFixes: [], parseErrors };
  }

  const appliedFixes: AppliedFix[] = [];
  const visitBudget = { remaining: MAX_AUTOFIX_K8S_VISITS };
  const activeAncestors = new Set<YAMLMap>();
  const visitedListMaps = new Set<YAMLMap>();
  for (let i = 0; i < docs.length; i += 1) {
    if (visitBudget.remaining <= 0) break;
    const doc = docs[i];
    if (!doc || !doc.contents || !isMap(doc.contents)) continue;
    buildDocumentAliasIndex(doc);
    fixK8sResource(
      doc.contents,
      doc,
      i,
      appliedFixes,
      visitBudget,
      activeAncestors,
      visitedListMaps,
      false,
      undefined,
      0,
    );
  }

  if (appliedFixes.length === 0) {
    return { fixed: original, changed: false, appliedFixes: [], parseErrors: [] };
  }

  // Multi-doc serialization preserving `---` separators cleanly without duplication
  const parts: string[] = [];
  for (let i = 0; i < docs.length; i += 1) {
    const d = docs[i];
    if (!d) continue;
    if (i > 0) {
      d.directives.docStart = true;
    }
    materializeDanglingAliases(d);
    const ser = safeSerializeYamlDoc(d);
    if (!ser.ok) {
      return {
        fixed: original,
        changed: false,
        appliedFixes: [],
        parseErrors: [{ message: ser.error, line: 1, column: 1 }],
      };
    }
    let chunk = ser.text;
    if (i < docs.length - 1 && !chunk.endsWith('\n')) {
      chunk += '\n';
    }
    parts.push(chunk);
  }

  let serialized = parts.join('');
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

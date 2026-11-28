import {
  Scalar,
  YAMLMap,
  YAMLSeq,
  isAlias,
  isMap,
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
  getScalarString,
  getScalarStringOrNumber,
  getSeqItems,
  materializeDanglingAliases,
  safeSerializeYamlDoc,
  stripBom,
} from '../parsers/yaml-ast.js';
import { isDangerousCapability } from '../shared/capabilities.js';
import {
  SENSITIVE_COMPOSE_PORTS,
  extractNumericPortsFromSegment,
  formatLoopbackShortComposePort,
  isWildcardHostIp,
  parseShortComposePort,
} from '../shared/ports.js';
import type { AppliedFix } from '../types.js';
import type { ArtifactAutofixOutcome } from './gha.js';

const NO_NEW_PRIVILEGES_ENABLED_RE = /^no-new-privileges(?:[:=]true)?$/i;
const NO_NEW_PRIVILEGES_DISABLED_RE = /^no-new-privileges[:=]false$/i;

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

/**
 * Deterministic Docker Compose auto-fixer synchronized 1:1 with PG-06 fixable rules:
 * - `PG-DC-001` (`privileged: true` -> `false`)
 * - `PG-DC-005` (sensitive wildcard DB/admin ports -> `127.0.0.1:...` / `host_ip: 127.0.0.1`)
 * - `PG-DC-007` (`read_only: true`)
 * - `PG-DC-008` (`cap_drop: ["ALL"]`)
 * - `PG-DC-009` (strip dangerous entries from `cap_add`)
 * - `PG-DC-010` (`security_opt: ["no-new-privileges:true"]`)
 * - `PG-DC-012` (`deploy.resources.limits.memory: "512M"`)
 * - `PG-DC-014` (`restart: unless-stopped`)
 */
export function autofixCompose(original: string): ArtifactAutofixOutcome {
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
  const servicesEntry = getMapEntry(rootMap, 'services', doc);
  let servicesMap = servicesEntry ? asYamlMap(servicesEntry.valueNode, doc) : null;
  if (!servicesMap) {
    return { fixed: original, changed: false, appliedFixes: [], parseErrors: [] };
  }

  let servicesIsShared = Boolean(
    servicesEntry && (servicesEntry.fromMerge || isAlias(servicesEntry.pair.value)),
  );
  const getMutableServicesMap = (): YAMLMap => {
    if (servicesIsShared && servicesMap) {
      servicesMap = cloneDetached(servicesMap);
      rootMap.set(new Scalar('services'), servicesMap);
      servicesIsShared = false;
    }
    return servicesMap!;
  };

  const appliedFixes: AppliedFix[] = [];
  const servicesOriginallyShared = servicesIsShared;

  for (const svcEntry of getMapEntries(servicesMap, doc)) {
    const svcName = svcEntry.key;
    if (svcName.startsWith('x-')) continue;
    let svcMap = asYamlMap(svcEntry.valueNode, doc);
    if (!svcMap) continue;
    const target = `service:${svcName}`;

    let svcIsShared =
      svcEntry.fromMerge || isAlias(svcEntry.pair.value) || servicesOriginallyShared;
    const getMutableSvcMap = (): YAMLMap => {
      if (svcIsShared && svcMap) {
        const ownedServices = getMutableServicesMap();
        svcMap = cloneDetached(svcMap);
        ownedServices.set(makeOwnedKeyScalar(svcEntry.keyNode, svcName), svcMap);
        svcIsShared = false;
      }
      return svcMap!;
    };

    // PG-DC-001: privileged: true -> false
    const privEntry = getMapEntry(svcMap, 'privileged', doc);
    if (privEntry && getScalarBool(privEntry.valueNode, doc) === true) {
      getMutableSvcMap().set('privileged', new Scalar(false));
      appliedFixes.push({
        ruleId: 'PG-DC-001',
        description: `Disabled \`privileged\` mode on service "${svcName}".`,
        target,
      });
    }

    // PG-DC-007: read_only !== true -> true
    const roEntry = getMapEntry(svcMap, 'read_only', doc);
    if (getScalarBool(roEntry?.valueNode, doc) !== true) {
      getMutableSvcMap().set('read_only', new Scalar(true));
      appliedFixes.push({
        ruleId: 'PG-DC-007',
        description: `Enabled \`read_only: true\` on service "${svcName}".`,
        target,
      });
    }

    // PG-DC-008: cap_drop must contain ALL
    const capDropEntry = getMapEntry(svcMap, 'cap_drop', doc);
    const capDropSeq = capDropEntry && isSeq(capDropEntry.valueNode) ? capDropEntry.valueNode : null;
    const hasDropAll =
      capDropSeq !== null &&
      getSeqItems(capDropSeq, doc).some(
        (n) => getScalarString(n, doc)?.trim().toUpperCase() === 'ALL',
      );
    if (!hasDropAll) {
      const ownedSvc = getMutableSvcMap();
      const ownCapDropEntry = getMapEntry(ownedSvc, 'cap_drop', doc);
      const ownCapDropSeq =
        ownCapDropEntry && isSeq(ownCapDropEntry.valueNode) ? ownCapDropEntry.valueNode : null;
      if (ownCapDropSeq && !ownCapDropEntry?.fromMerge && !isAlias(ownCapDropEntry?.pair.value)) {
        ownCapDropSeq.items.push(new Scalar('ALL'));
      } else if (ownCapDropSeq) {
        const clonedDrop = cloneDetached(ownCapDropSeq);
        clonedDrop.items.push(new Scalar('ALL'));
        ownedSvc.set(new Scalar('cap_drop'), clonedDrop);
      } else {
        const nextDrop = new YAMLSeq();
        nextDrop.items.push(new Scalar('ALL'));
        ownedSvc.set(new Scalar('cap_drop'), nextDrop);
      }
      appliedFixes.push({
        ruleId: 'PG-DC-008',
        description: `Added \`cap_drop: ["ALL"]\` on service "${svcName}".`,
        target,
      });
    }

    // PG-DC-009: strip dangerous capabilities from cap_add
    const capAddEntry = getMapEntry(svcMap, 'cap_add', doc);
    if (capAddEntry && isSeq(capAddEntry.valueNode)) {
      const origItems = capAddEntry.valueNode.items;
      const keptItems = origItems.filter((item) => {
        const capStr = getScalarString(item, doc);
        return !(capStr !== undefined && isDangerousCapability(capStr));
      });
      if (keptItems.length < origItems.length) {
        const removed = origItems.length - keptItems.length;
        const ownedSvc = getMutableSvcMap();
        const ownCapAddEntry = getMapEntry(ownedSvc, 'cap_add', doc);
        if (keptItems.length === 0 && ownCapAddEntry && !ownCapAddEntry.fromMerge) {
          ownedSvc.delete('cap_add');
        } else {
          const clonedAdd = cloneDetached(capAddEntry.valueNode);
          clonedAdd.items = clonedAdd.items.filter((item) => {
            const capStr = getScalarString(item, doc);
            return !(capStr !== undefined && isDangerousCapability(capStr));
          });
          ownedSvc.set(new Scalar('cap_add'), clonedAdd);
        }
        appliedFixes.push({
          ruleId: 'PG-DC-009',
          description: `Stripped ${removed} dangerous capability(ies) from \`cap_add\` on service "${svcName}".`,
          target,
        });
      }
    }

    // PG-DC-010: security_opt must contain no-new-privileges:true
    const secOptEntry = getMapEntry(svcMap, 'security_opt', doc);
    const secOptSeq = secOptEntry && isSeq(secOptEntry.valueNode) ? secOptEntry.valueNode : null;
    const hasNoNewPrivs =
      secOptSeq !== null &&
      getSeqItems(secOptSeq, doc).some((n) => {
        const s = getScalarString(n, doc);
        return s !== undefined && NO_NEW_PRIVILEGES_ENABLED_RE.test(s.replace(/\s+/g, ''));
      });

    if (!hasNoNewPrivs) {
      const ownedSvc = getMutableSvcMap();
      const ownSecOptEntry = getMapEntry(ownedSvc, 'security_opt', doc);
      const ownSecOptSeq =
        ownSecOptEntry && isSeq(ownSecOptEntry.valueNode) ? ownSecOptEntry.valueNode : null;
      if (ownSecOptSeq) {
        const needsClone = Boolean(
          ownSecOptEntry?.fromMerge || isAlias(ownSecOptEntry?.pair.value),
        );
        const targetSeq = needsClone ? cloneDetached(ownSecOptSeq) : ownSecOptSeq;
        let replacedFalse = false;
        for (let i = 0; i < targetSeq.items.length; i += 1) {
          const s = getScalarString(targetSeq.items[i], doc);
          if (s !== undefined && NO_NEW_PRIVILEGES_DISABLED_RE.test(s.replace(/\s+/g, ''))) {
            targetSeq.items[i] = new Scalar('no-new-privileges:true');
            replacedFalse = true;
          }
        }
        if (!replacedFalse) {
          targetSeq.items.push(new Scalar('no-new-privileges:true'));
        }
        if (needsClone) {
          ownedSvc.set(new Scalar('security_opt'), targetSeq);
        }
      } else {
        const nextSecOpt = new YAMLSeq();
        nextSecOpt.items.push(new Scalar('no-new-privileges:true'));
        ownedSvc.set(new Scalar('security_opt'), nextSecOpt);
      }
      appliedFixes.push({
        ruleId: 'PG-DC-010',
        description: `Enabled \`no-new-privileges:true\` in \`security_opt\` on service "${svcName}".`,
        target,
      });
    }

    // PG-DC-005: Restrict wildcard sensitive DB/admin ports to 127.0.0.1
    const portsEntry = getMapEntry(svcMap, 'ports', doc);
    if (portsEntry && isSeq(portsEntry.valueNode)) {
      const portsNeedsClone =
        portsEntry.fromMerge || isAlias(portsEntry.pair.value) || svcIsShared;
      const seq = portsNeedsClone
        ? cloneDetached(portsEntry.valueNode)
        : portsEntry.valueNode;
      let portsModified = false;
      for (let i = 0; i < seq.items.length; i += 1) {
        const item = seq.items[i];
        const rawPort = getScalarStringOrNumber(item, doc);
        if (rawPort !== undefined) {
          const parsedPort = parseShortComposePort(rawPort);
          if (
            parsedPort &&
            parsedPort.isWildcard &&
            parsedPort.matchedSensitivePorts.length > 0
          ) {
            const rewritten = formatLoopbackShortComposePort(parsedPort);
            const quoted = new Scalar(rewritten);
            quoted.type = Scalar.QUOTE_DOUBLE;
            seq.items[i] = quoted;
            portsModified = true;
            appliedFixes.push({
              ruleId: 'PG-DC-005',
              description: `Bound sensitive port "${rawPort}" to loopback "${rewritten}" on service "${svcName}".`,
              target,
            });
          }
          continue;
        }
        const portMap = asYamlMap(item, doc);
        if (portMap) {
          const hostIp = getScalarString(getMapEntry(portMap, 'host_ip', doc)?.valueNode, doc);
          if (!isWildcardHostIp(hostIp)) continue;
          const published = getScalarStringOrNumber(
            getMapEntry(portMap, 'published', doc)?.valueNode,
            doc,
          );
          const targetPort = getScalarStringOrNumber(
            getMapEntry(portMap, 'target', doc)?.valueNode,
            doc,
          );
          const nums = new Set<number>();
          if (published !== undefined) {
            for (const p of extractNumericPortsFromSegment(published)) nums.add(p);
          }
          if (targetPort !== undefined) {
            for (const p of extractNumericPortsFromSegment(targetPort)) nums.add(p);
          }
          const matchedSensitive = Array.from(nums).filter((p) => SENSITIVE_COMPOSE_PORTS.has(p));
          if (matchedSensitive.length > 0) {
            const ownedPortMap = isAlias(item) ? cloneDetached(portMap) : portMap;
            ownedPortMap.set(new Scalar('host_ip'), new Scalar('127.0.0.1'));
            if (isAlias(item)) {
              seq.items[i] = ownedPortMap;
            }
            portsModified = true;
            appliedFixes.push({
              ruleId: 'PG-DC-005',
              description: `Set \`host_ip: "127.0.0.1"\` on sensitive port mapping for service "${svcName}".`,
              target,
            });
          }
        }
      }
      if (portsModified && portsNeedsClone) {
        getMutableSvcMap().set(new Scalar('ports'), seq);
      }
    }

    // PG-DC-012: Missing memory limit -> deploy.resources.limits.memory: '512M'
    const memLimitVal = getScalarStringOrNumber(
      getMapEntry(svcMap, 'mem_limit', doc)?.valueNode,
      doc,
    )?.trim();
    const existingDeploy = asYamlMap(getMapEntry(svcMap, 'deploy', doc)?.valueNode, doc);
    const existingRes = existingDeploy
      ? asYamlMap(getMapEntry(existingDeploy, 'resources', doc)?.valueNode, doc)
      : null;
    const existingLimits = existingRes
      ? asYamlMap(getMapEntry(existingRes, 'limits', doc)?.valueNode, doc)
      : null;
    const deployMemVal = existingLimits
      ? getScalarStringOrNumber(getMapEntry(existingLimits, 'memory', doc)?.valueNode, doc)?.trim()
      : undefined;

    const hasMemLimit =
      (memLimitVal !== undefined && memLimitVal.length > 0) ||
      (deployMemVal !== undefined && deployMemVal.length > 0);
    if (!hasMemLimit) {
      const ownedSvc = getMutableSvcMap();
      const deployMap = ensureMap(ownedSvc, 'deploy', doc);
      const resMap = ensureMap(deployMap, 'resources', doc);
      const limMap = ensureMap(resMap, 'limits', doc);
      limMap.set('memory', new Scalar('512M'));
      appliedFixes.push({
        ruleId: 'PG-DC-012',
        description: `Added \`deploy.resources.limits.memory: "512M"\` on service "${svcName}".`,
        target,
      });
    }

    // PG-DC-014: Missing or empty/null restart policy -> restart: unless-stopped
    const restartEntry = getMapEntry(svcMap, 'restart', doc);
    const restartStr = restartEntry ? getScalarString(restartEntry.valueNode, doc)?.trim() : undefined;
    const restartBool = restartEntry ? getScalarBool(restartEntry.valueNode, doc) : undefined;
    const deployAfter = asYamlMap(getMapEntry(svcMap, 'deploy', doc)?.valueNode, doc);
    const restartPolicyEntry = deployAfter
      ? getMapEntry(deployAfter, 'restart_policy', doc)
      : undefined;
    const restartPolicyMap = restartPolicyEntry
      ? asYamlMap(restartPolicyEntry.valueNode, doc)
      : null;
    const hasRestart =
      (restartStr !== undefined && restartStr.length > 0) ||
      restartBool === false ||
      restartPolicyMap !== null;
    if (!hasRestart) {
      getMutableSvcMap().set(new Scalar('restart'), new Scalar('unless-stopped'));
      appliedFixes.push({
        ruleId: 'PG-DC-014',
        description: `Set \`restart: unless-stopped\` on service "${svcName}".`,
        target,
      });
    }
  }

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

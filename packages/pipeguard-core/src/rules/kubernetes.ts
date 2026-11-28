import { isMap, isSeq, type Document, type Node, type Pair, type YAMLMap } from 'yaml';
import type { AuditFinding } from '@suite/reporters';
import {
  asYamlMap,
  getMapEntries,
  getMapEntry,
  getNodeLocation,
  getScalarBool,
  getScalarInt,
  getScalarString,
  getScalarStringOrNumber,
  getSeqItems,
  type ParsedYamlStream,
} from '../parsers/yaml-ast.js';
import { getCapabilityRisk, normalizeCapabilityName } from '../shared/capabilities.js';
import { parseImageRef } from '../shared/imageRef.js';
import { buildMaskedSecretExcerpt, detectHardcodedSecret } from '../shared/secrets.js';
import { createFinding, sortFindingsDeterministically } from './helpers.js';

const NAMESPACED_KINDS = new Set([
  'Pod',
  'Deployment',
  'DaemonSet',
  'StatefulSet',
  'ReplicaSet',
  'ReplicationController',
  'Job',
  'CronJob',
  'Service',
  'Ingress',
  'Role',
  'RoleBinding',
  'ServiceAccount',
  'ConfigMap',
  'Secret',
  'NetworkPolicy',
  'HorizontalPodAutoscaler',
  'PodDisruptionBudget',
  'PersistentVolumeClaim',
]);

const SENSITIVE_HOST_PATHS = [
  '/etc',
  '/proc',
  '/sys',
  '/dev',
  '/root',
  '/boot',
  '/usr',
  '/lib',
  '/lib64',
  '/sbin',
  '/bin',
  '/var/run/docker.sock',
  '/run/docker.sock',
  '/var/run/containerd',
  '/run/containerd',
  '/var/run/crio',
  '/run/crio',
  '/var/run',
  '/run',
  '/var/lib/kubelet',
  '/var/lib/etcd',
  '/var/log',
];

const ANONYMOUS_SUBJECTS = new Set(['system:unauthenticated', 'system:anonymous']);
const SECRET_READ_VERBS = new Set(['get', 'list', 'watch', '*']);
const MAX_LIST_DEPTH = 4;
const MAX_K8S_RESOURCE_VISITS = 500;
const MAX_K8S_SEQ_ITEMS = 500;

interface K8sTraversalContext {
  visitedMaps: Set<YAMLMap>;
  visitedSeqs: Set<unknown>;
  visitCount: number;
}

function normalizeHostPath(rawPath: string): string {
  const trimmed = rawPath.trim();
  if (trimmed.length === 0) return '';
  const isAbsolute = trimmed.startsWith('/');
  const segments = trimmed.split('/');
  const resolved: string[] = [];

  for (const seg of segments) {
    if (seg.length === 0 || seg === '.') continue;
    if (seg === '..') {
      if (resolved.length > 0 && resolved[resolved.length - 1] !== '..') {
        resolved.pop();
      } else if (!isAbsolute) {
        resolved.push('..');
      }
      continue;
    }
    resolved.push(seg);
  }

  if (isAbsolute) {
    return `/${resolved.join('/')}`;
  }
  return resolved.length > 0 ? resolved.join('/') : '.';
}

function isSensitiveHostPath(rawPath: string | undefined): boolean {
  if (!rawPath) return false;
  const norm = normalizeHostPath(rawPath);
  if (norm === '/') return true;
  return SENSITIVE_HOST_PATHS.some((prefix) => norm === prefix || norm.startsWith(`${prefix}/`));
}

function extractPodSpec(
  kind: string,
  rootMap: YAMLMap,
  doc: Document,
): { podSpec: YAMLMap; podSpecNode: Node | Pair } | null {
  if (kind === 'Pod') {
    const specEntry = getMapEntry(rootMap, 'spec', doc);
    const specMap = specEntry ? asYamlMap(specEntry.valueNode, doc) : null;
    return specMap && specEntry ? { podSpec: specMap, podSpecNode: specEntry.posNode } : null;
  }

  if (
    kind === 'Deployment' ||
    kind === 'DaemonSet' ||
    kind === 'StatefulSet' ||
    kind === 'ReplicaSet' ||
    kind === 'ReplicationController' ||
    kind === 'Job'
  ) {
    const specEntry = getMapEntry(rootMap, 'spec', doc);
    const specMap = specEntry ? asYamlMap(specEntry.valueNode, doc) : null;
    const tplEntry = specMap ? getMapEntry(specMap, 'template', doc) : undefined;
    const tplMap = tplEntry ? asYamlMap(tplEntry.valueNode, doc) : null;
    const podSpecEntry = tplMap ? getMapEntry(tplMap, 'spec', doc) : undefined;
    const podSpecMap = podSpecEntry ? asYamlMap(podSpecEntry.valueNode, doc) : null;
    return podSpecMap && podSpecEntry
      ? { podSpec: podSpecMap, podSpecNode: podSpecEntry.posNode }
      : null;
  }

  if (kind === 'CronJob') {
    const specEntry = getMapEntry(rootMap, 'spec', doc);
    const specMap = specEntry ? asYamlMap(specEntry.valueNode, doc) : null;
    const jobTplEntry = specMap ? getMapEntry(specMap, 'jobTemplate', doc) : undefined;
    const jobTplMap = jobTplEntry ? asYamlMap(jobTplEntry.valueNode, doc) : null;
    const jobSpecEntry = jobTplMap ? getMapEntry(jobTplMap, 'spec', doc) : undefined;
    const jobSpecMap = jobSpecEntry ? asYamlMap(jobSpecEntry.valueNode, doc) : null;
    const tplEntry = jobSpecMap ? getMapEntry(jobSpecMap, 'template', doc) : undefined;
    const tplMap = tplEntry ? asYamlMap(tplEntry.valueNode, doc) : null;
    const podSpecEntry = tplMap ? getMapEntry(tplMap, 'spec', doc) : undefined;
    const podSpecMap = podSpecEntry ? asYamlMap(podSpecEntry.valueNode, doc) : null;
    return podSpecMap && podSpecEntry
      ? { podSpec: podSpecMap, podSpecNode: podSpecEntry.posNode }
      : null;
  }

  if (kind === 'PodTemplate') {
    const tplEntry = getMapEntry(rootMap, 'template', doc);
    const tplMap = tplEntry ? asYamlMap(tplEntry.valueNode, doc) : null;
    const podSpecEntry = tplMap ? getMapEntry(tplMap, 'spec', doc) : undefined;
    const podSpecMap = podSpecEntry ? asYamlMap(podSpecEntry.valueNode, doc) : null;
    return podSpecMap && podSpecEntry
      ? { podSpec: podSpecMap, podSpecNode: podSpecEntry.posNode }
      : null;
  }

  return null;
}

function analyzePodSpec(
  kind: string,
  resourceName: string,
  podSpec: YAMLMap,
  podSpecNode: Node | Pair,
  doc: Document,
  parsed: ParsedYamlStream,
  file: string,
  findings: AuditFinding[],
): void {
  const resLabel = `${kind}/${resourceName}`;

  // PG-K8S-008: hostNetwork: true (fixable: false — architectural decision)
  const hostNetworkEntry = getMapEntry(podSpec, 'hostNetwork', doc);
  if (hostNetworkEntry && getScalarBool(hostNetworkEntry.valueNode, doc) === true) {
    findings.push(
      createFinding({
        id: 'PG-K8S-008',
        severity: 'critical',
        category: 'security',
        title: 'Pod Uses Host Network Namespace (hostNetwork: true)',
        message: `${resLabel} enables \`hostNetwork: true\`, exposing host network interfaces and bypassing Kubernetes NetworkPolicies.`,
        file,
        location: getNodeLocation(hostNetworkEntry.posNode, parsed.lineCounter, parsed.source),
        standards: ['NSA-K8S-3', 'CIS-K8S-5.2.4'],
        remediation: 'Remove `hostNetwork: true` and expose services via Kubernetes Service/Ingress resources.',
        fixable: false,
        maskedExcerpt: 'hostNetwork: true',
      }),
    );
  }

  // PG-K8S-009: hostPID / hostIPC (fixable: false — architectural decision)
  const hostPidEntry = getMapEntry(podSpec, 'hostPID', doc);
  if (hostPidEntry && getScalarBool(hostPidEntry.valueNode, doc) === true) {
    findings.push(
      createFinding({
        id: 'PG-K8S-009',
        severity: 'critical',
        category: 'security',
        title: 'Pod Shares Host PID or IPC Namespace (hostPID / hostIPC)',
        message: `${resLabel} enables \`hostPID: true\`, allowing containers to inspect and signal host processes.`,
        file,
        location: getNodeLocation(hostPidEntry.posNode, parsed.lineCounter, parsed.source),
        standards: ['NSA-K8S-3', 'CIS-K8S-5.2.2', 'CIS-K8S-5.2.3'],
        remediation: 'Set `hostPID: false` (or remove it) so pods remain isolated in their own PID namespace.',
        fixable: false,
        maskedExcerpt: 'hostPID: true',
      }),
    );
  }

  const hostIpcEntry = getMapEntry(podSpec, 'hostIPC', doc);
  if (hostIpcEntry && getScalarBool(hostIpcEntry.valueNode, doc) === true) {
    findings.push(
      createFinding({
        id: 'PG-K8S-022',
        severity: 'critical',
        category: 'security',
        title: 'Pod Shares Host IPC Namespace (hostIPC: true)',
        message: `${resLabel} enables \`hostIPC: true\`, exposing host shared memory segments to container workloads.`,
        file,
        location: getNodeLocation(hostIpcEntry.posNode, parsed.lineCounter, parsed.source),
        standards: ['NSA-K8S-3', 'CIS-K8S-5.2.3'],
        remediation: 'Set `hostIPC: false` (or remove it) so pods remain isolated in their own IPC namespace.',
        fixable: false,
        maskedExcerpt: 'hostIPC: true',
      }),
    );
  }

  // PG-K8S-010: hostPath volume mounts
  const volumesEntry = getMapEntry(podSpec, 'volumes', doc);
  if (volumesEntry && isSeq(volumesEntry.valueNode)) {
    const seenVolumes = new Set<YAMLMap>();
    const volItems = getSeqItems(volumesEntry.valueNode, doc);
    const volLimit = Math.min(volItems.length, MAX_K8S_SEQ_ITEMS);
    for (let vIdx = 0; vIdx < volLimit; vIdx += 1) {
      const volMap = asYamlMap(volItems[vIdx], doc);
      if (!volMap || seenVolumes.has(volMap)) continue;
      seenVolumes.add(volMap);
      const hostPathEntry = getMapEntry(volMap, 'hostPath', doc);
      if (!hostPathEntry) continue;
      const hpMap = asYamlMap(hostPathEntry.valueNode, doc);
      const pathEntry = hpMap ? getMapEntry(hpMap, 'path', doc) : undefined;
      const rawPath = pathEntry ? getScalarString(pathEntry.valueNode, doc) : undefined;
      const sensitive = isSensitiveHostPath(rawPath);

      findings.push(
        createFinding({
          id: 'PG-K8S-010',
          severity: sensitive ? 'critical' : 'high',
          category: 'security',
          title: 'hostPath Volume Mount Exposed to Pod',
          message: rawPath
            ? `${resLabel} mounts host filesystem path "${rawPath}" via \`hostPath\`.`
            : `${resLabel} defines a \`hostPath\` volume exposing the host filesystem.`,
          file,
          location: getNodeLocation(
            pathEntry?.posNode ?? hostPathEntry.posNode,
            parsed.lineCounter,
            parsed.source,
          ),
          standards: ['NSA-K8S-2', 'CIS-K8S-5.2.11'],
          remediation:
            'Replace `hostPath` volumes with `emptyDir`, `ConfigMap`, `Secret`, or CSI `PersistentVolumeClaim` mounts.',
          fixable: false,
          maskedExcerpt: rawPath ? `hostPath.path: ${rawPath}` : 'hostPath: {}',
        }),
      );
    }
  }

  // PG-K8S-015: automountServiceAccountToken not false
  const automountEntry = getMapEntry(podSpec, 'automountServiceAccountToken', doc);
  const automountVal = automountEntry ? getScalarBool(automountEntry.valueNode, doc) : undefined;
  if (automountVal !== false) {
    findings.push(
      createFinding({
        id: 'PG-K8S-015',
        severity: 'medium',
        category: 'security',
        title: 'Service Account Token Auto-Mount Not Disabled',
        message: `${resLabel} does not set \`automountServiceAccountToken: false\`, exposing API bearer tokens inside pods.`,
        file,
        location: getNodeLocation(
          automountEntry?.posNode ?? podSpecNode,
          parsed.lineCounter,
          parsed.source,
        ),
        standards: ['NSA-K8S-5', 'CIS-K8S-5.1.6'],
        remediation: 'Set `automountServiceAccountToken: false` on the pod spec unless the workload explicitly calls the Kubernetes API.',
        fixable: true,
        maskedExcerpt:
          automountEntry !== undefined
            ? `automountServiceAccountToken: ${String(automountVal)}`
            : 'automountServiceAccountToken: <missing>',
      }),
    );
  }

  // Pod-level securityContext
  const podSecEntry = getMapEntry(podSpec, 'securityContext', doc);
  const podSecMap = podSecEntry ? asYamlMap(podSecEntry.valueNode, doc) : null;

  const podRunAsNonRootEntry = podSecMap ? getMapEntry(podSecMap, 'runAsNonRoot', doc) : undefined;
  const podRunAsNonRoot = podRunAsNonRootEntry
    ? getScalarBool(podRunAsNonRootEntry.valueNode, doc)
    : undefined;

  const podSeccompEntry = podSecMap ? getMapEntry(podSecMap, 'seccompProfile', doc) : undefined;
  const podSeccompMap = podSeccompEntry ? asYamlMap(podSeccompEntry.valueNode, doc) : null;
  const podSeccompTypeEntry = podSeccompMap ? getMapEntry(podSeccompMap, 'type', doc) : undefined;
  const podSeccompType = podSeccompTypeEntry
    ? getScalarString(podSeccompTypeEntry.valueNode, doc)
    : undefined;

  // PG-K8S-004 (Pod-level runAsUser: 0)
  const podRunAsUserEntry = podSecMap ? getMapEntry(podSecMap, 'runAsUser', doc) : undefined;
  const podRunAsUser = podRunAsUserEntry ? getScalarInt(podRunAsUserEntry.valueNode, doc) : undefined;
  if (podRunAsUserEntry && podRunAsUser === 0) {
    findings.push(
      createFinding({
        id: 'PG-K8S-004',
        severity: 'critical',
        category: 'security',
        title: 'Root UID Explicitly Configured (runAsUser: 0)',
        message: `${resLabel} pod \`securityContext\` explicitly configures \`runAsUser: 0\` (root).`,
        file,
        location: getNodeLocation(podRunAsUserEntry.posNode, parsed.lineCounter, parsed.source),
        standards: ['NSA-K8S-1', 'CIS-K8S-5.2.6'],
        remediation: 'Configure a non-zero UID (e.g., `runAsUser: 10001`) alongside `runAsNonRoot: true`.',
        fixable: true,
        maskedExcerpt: 'runAsUser: 0',
      }),
    );
  }

  // Traverse containers, initContainers, and ephemeralContainers
  const containerLists: Array<{ listName: 'containers' | 'initContainers' | 'ephemeralContainers'; isEphemeral: boolean }> = [
    { listName: 'containers', isEphemeral: false },
    { listName: 'initContainers', isEphemeral: false },
    { listName: 'ephemeralContainers', isEphemeral: true },
  ];

  for (const { listName, isEphemeral } of containerLists) {
    const listEntry = getMapEntry(podSpec, listName, doc);
    if (!listEntry || !isSeq(listEntry.valueNode)) continue;

    const seenContainers = new Set<YAMLMap>();
    const ctrItems = getSeqItems(listEntry.valueNode, doc);
    const ctrLimit = Math.min(ctrItems.length, MAX_K8S_SEQ_ITEMS);
    for (let cIdx = 0; cIdx < ctrLimit; cIdx += 1) {
      const ctrMap = asYamlMap(ctrItems[cIdx], doc);
      if (!ctrMap || seenContainers.has(ctrMap)) continue;
      seenContainers.add(ctrMap);

      const nameEntry = getMapEntry(ctrMap, 'name', doc);
      const ctrName = nameEntry ? (getScalarString(nameEntry.valueNode, doc) ?? '<unnamed>') : '<unnamed>';
      const ctrAnchor: Node | Pair = nameEntry?.posNode ?? ctrMap;
      const ctrLabel = `${resLabel} container "${ctrName}"`;

      const secEntry = getMapEntry(ctrMap, 'securityContext', doc);
      const secMap = secEntry ? asYamlMap(secEntry.valueNode, doc) : null;
      const secAnchor: Node | Pair = secEntry?.posNode ?? ctrAnchor;

      // PG-K8S-001: privileged: true
      const privEntry = secMap ? getMapEntry(secMap, 'privileged', doc) : undefined;
      if (privEntry && getScalarBool(privEntry.valueNode, doc) === true) {
        findings.push(
          createFinding({
            id: 'PG-K8S-001',
            severity: 'critical',
            category: 'security',
            title: 'Privileged Container Enabled (privileged: true)',
            message: `${ctrLabel} runs with \`securityContext.privileged: true\`, granting full root access to the host node.`,
            file,
            location: getNodeLocation(privEntry.posNode, parsed.lineCounter, parsed.source),
            standards: ['NSA-K8S-1', 'CIS-K8S-5.2.1'],
            remediation: 'Set `securityContext.privileged: false` and grant only specific least-privilege capabilities if strictly needed.',
            fixable: true,
            maskedExcerpt: 'privileged: true',
          }),
        );
      }

      // PG-K8S-002: allowPrivilegeEscalation not false
      const apeEntry = secMap ? getMapEntry(secMap, 'allowPrivilegeEscalation', doc) : undefined;
      const apeVal = apeEntry ? getScalarBool(apeEntry.valueNode, doc) : undefined;
      if (apeVal !== false) {
        findings.push(
          createFinding({
            id: 'PG-K8S-002',
            severity: 'high',
            category: 'security',
            title: 'Privilege Escalation Not Explicitly Disabled',
            message: `${ctrLabel} does not set \`allowPrivilegeEscalation: false\`, permitting setuid/capability escalation.`,
            file,
            location: getNodeLocation(
              apeEntry?.posNode ?? secAnchor,
              parsed.lineCounter,
              parsed.source,
            ),
            standards: ['NSA-K8S-1', 'CIS-K8S-5.2.5'],
            remediation: 'Set `securityContext.allowPrivilegeEscalation: false` on every container.',
            fixable: true,
            maskedExcerpt:
              apeEntry !== undefined
                ? `allowPrivilegeEscalation: ${String(apeVal)}`
                : 'allowPrivilegeEscalation: <missing>',
          }),
        );
      }

      // PG-K8S-003: effectiveRunAsNonRoot !== true
      const ctrRanrEntry = secMap ? getMapEntry(secMap, 'runAsNonRoot', doc) : undefined;
      const ctrRanr = ctrRanrEntry ? getScalarBool(ctrRanrEntry.valueNode, doc) : undefined;
      const effectiveRunAsNonRoot = ctrRanr !== undefined ? ctrRanr : podRunAsNonRoot;
      if (effectiveRunAsNonRoot !== true) {
        const targetNode: Node | Pair =
          ctrRanr === false && ctrRanrEntry
            ? ctrRanrEntry.posNode
            : podRunAsNonRoot === false && podRunAsNonRootEntry
              ? podRunAsNonRootEntry.posNode
              : secAnchor;
        findings.push(
          createFinding({
            id: 'PG-K8S-003',
            severity: 'high',
            category: 'security',
            title: 'Container Not Enforcing Non-Root Execution (runAsNonRoot: true)',
            message: `${ctrLabel} does not enforce \`runAsNonRoot: true\` at container or pod level.`,
            file,
            location: getNodeLocation(targetNode, parsed.lineCounter, parsed.source),
            standards: ['NSA-K8S-1', 'CIS-K8S-5.2.6'],
            remediation: 'Set `runAsNonRoot: true` in pod and/or container `securityContext`.',
            fixable: true,
            maskedExcerpt:
              effectiveRunAsNonRoot === false ? 'runAsNonRoot: false' : 'runAsNonRoot: <missing>',
          }),
        );
      }

      // PG-K8S-004: Container runAsUser: 0
      const ctrRauEntry = secMap ? getMapEntry(secMap, 'runAsUser', doc) : undefined;
      const ctrRau = ctrRauEntry ? getScalarInt(ctrRauEntry.valueNode, doc) : undefined;
      if (ctrRauEntry && ctrRau === 0) {
        findings.push(
          createFinding({
            id: 'PG-K8S-004',
            severity: 'critical',
            category: 'security',
            title: 'Root UID Explicitly Configured (runAsUser: 0)',
            message: `${ctrLabel} explicitly sets \`securityContext.runAsUser: 0\` (root).`,
            file,
            location: getNodeLocation(ctrRauEntry.posNode, parsed.lineCounter, parsed.source),
            standards: ['NSA-K8S-1', 'CIS-K8S-5.2.6'],
            remediation: 'Set `securityContext.runAsUser` to a non-root UID (e.g., `10001`).',
            fixable: true,
            maskedExcerpt: 'runAsUser: 0',
          }),
        );
      }

      // PG-K8S-005: readOnlyRootFilesystem !== true
      const rorfEntry = secMap ? getMapEntry(secMap, 'readOnlyRootFilesystem', doc) : undefined;
      const rorfVal = rorfEntry ? getScalarBool(rorfEntry.valueNode, doc) : undefined;
      if (rorfVal !== true) {
        findings.push(
          createFinding({
            id: 'PG-K8S-005',
            severity: 'medium',
            category: 'security',
            title: 'Writable Root Filesystem (readOnlyRootFilesystem Not true)',
            message: `${ctrLabel} does not set \`readOnlyRootFilesystem: true\`, allowing runtime binary/filesystem tampering.`,
            file,
            location: getNodeLocation(
              rorfEntry?.posNode ?? secAnchor,
              parsed.lineCounter,
              parsed.source,
            ),
            standards: ['NSA-K8S-2', 'CIS-K8S-5.2.12'],
            remediation: 'Set `securityContext.readOnlyRootFilesystem: true` and mount `emptyDir` volumes for writable temp paths.',
            fixable: true,
            maskedExcerpt:
              rorfEntry !== undefined
                ? `readOnlyRootFilesystem: ${String(rorfVal)}`
                : 'readOnlyRootFilesystem: <missing>',
          }),
        );
      }

      // PG-K8S-006 & PG-K8S-007: capabilities.drop / capabilities.add
      const capEntry = secMap ? getMapEntry(secMap, 'capabilities', doc) : undefined;
      const capMap = capEntry ? asYamlMap(capEntry.valueNode, doc) : null;
      const dropEntry = capMap ? getMapEntry(capMap, 'drop', doc) : undefined;
      const dropItems =
        dropEntry && isSeq(dropEntry.valueNode)
          ? getSeqItems(dropEntry.valueNode, doc)
              .map((n) => getScalarString(n, doc)?.trim().toUpperCase())
              .filter((s): s is string => s !== undefined)
          : [];

      if (!dropItems.includes('ALL')) {
        findings.push(
          createFinding({
            id: 'PG-K8S-006',
            severity: 'high',
            category: 'security',
            title: 'Container Does Not Drop All Capabilities (capabilities.drop: ["ALL"])',
            message: `${ctrLabel} does not drop all Linux capabilities via \`capabilities.drop: ["ALL"]\`.`,
            file,
            location: getNodeLocation(
              dropEntry?.posNode ?? capEntry?.posNode ?? secAnchor,
              parsed.lineCounter,
              parsed.source,
            ),
            standards: ['NSA-K8S-1', 'CIS-K8S-5.2.7', 'CIS-K8S-5.2.9'],
            remediation: 'Set `securityContext.capabilities.drop: ["ALL"]` and only add back strictly necessary capabilities.',
            fixable: true,
            maskedExcerpt: 'capabilities.drop missing ALL',
          }),
        );
      }

      const addEntry = capMap ? getMapEntry(capMap, 'add', doc) : undefined;
      if (addEntry && isSeq(addEntry.valueNode)) {
        for (const capNode of getSeqItems(addEntry.valueNode, doc)) {
          const capStr = getScalarString(capNode, doc);
          if (!capStr || !capNode) continue;
          const risk = getCapabilityRisk(capStr);
          if (!risk) continue;

          findings.push(
            createFinding({
              id: 'PG-K8S-007',
              severity: risk,
              category: 'security',
              title: 'Dangerous Linux Capability Added (capabilities.add)',
              message: `${ctrLabel} adds dangerous Linux capability \`${normalizeCapabilityName(capStr)}\`.`,
              file,
              location: getNodeLocation(capNode, parsed.lineCounter, parsed.source),
              standards: ['NSA-K8S-1', 'CIS-K8S-5.2.8'],
              remediation: `Remove \`${capStr.trim()}\` from \`securityContext.capabilities.add\`.`,
              fixable: true,
              maskedExcerpt: `capabilities.add: ${capStr.trim()}`,
            }),
          );
        }
      }

      // PG-K8S-011 & PG-K8S-012: resources.limits & resources.requests (skip ephemeralContainers)
      if (!isEphemeral) {
        const resEntry = getMapEntry(ctrMap, 'resources', doc);
        const resMap = resEntry ? asYamlMap(resEntry.valueNode, doc) : null;

        const limitsEntry = resMap ? getMapEntry(resMap, 'limits', doc) : undefined;
        const limitsMap = limitsEntry ? asYamlMap(limitsEntry.valueNode, doc) : null;
        const limitCpu = limitsMap ? getScalarStringOrNumber(getMapEntry(limitsMap, 'cpu', doc)?.valueNode, doc) : undefined;
        const limitMem = limitsMap ? getScalarStringOrNumber(getMapEntry(limitsMap, 'memory', doc)?.valueNode, doc) : undefined;
        const missingLimits: string[] = [];
        if (!limitCpu || limitCpu.trim().length === 0) missingLimits.push('cpu');
        if (!limitMem || limitMem.trim().length === 0) missingLimits.push('memory');

        if (missingLimits.length > 0) {
          findings.push(
            createFinding({
              id: 'PG-K8S-011',
              severity: 'medium',
              category: 'cost',
              title: 'Container Missing CPU and/or Memory Resource Limits',
              message: `${ctrLabel} omits \`resources.limits\` for ${missingLimits.join(' and ')}, risking noisy-neighbor node exhaustion.`,
              file,
              location: getNodeLocation(
                limitsEntry?.posNode ?? resEntry?.posNode ?? ctrAnchor,
                parsed.lineCounter,
                parsed.source,
              ),
              standards: ['NSA-K8S-4', 'CIS-K8S-5.2.13', 'FINOPS-K8S-01'],
              remediation: 'Define explicit `resources.limits.cpu` and `resources.limits.memory` on every container.',
              fixable: true,
              maskedExcerpt: `resources.limits missing: ${missingLimits.join(', ')}`,
            }),
          );
        }

        const reqsEntry = resMap ? getMapEntry(resMap, 'requests', doc) : undefined;
        const reqsMap = reqsEntry ? asYamlMap(reqsEntry.valueNode, doc) : null;
        const reqCpu = reqsMap ? getScalarStringOrNumber(getMapEntry(reqsMap, 'cpu', doc)?.valueNode, doc) : undefined;
        const reqMem = reqsMap ? getScalarStringOrNumber(getMapEntry(reqsMap, 'memory', doc)?.valueNode, doc) : undefined;
        const missingReqs: string[] = [];
        if (!reqCpu || reqCpu.trim().length === 0) missingReqs.push('cpu');
        if (!reqMem || reqMem.trim().length === 0) missingReqs.push('memory');

        if (missingReqs.length > 0) {
          findings.push(
            createFinding({
              id: 'PG-K8S-012',
              severity: 'low',
              category: 'cost',
              title: 'Container Missing CPU and/or Memory Resource Requests',
              message: `${ctrLabel} omits \`resources.requests\` for ${missingReqs.join(' and ')}, impairing scheduler placement and autoscaling.`,
              file,
              location: getNodeLocation(
                reqsEntry?.posNode ?? resEntry?.posNode ?? ctrAnchor,
                parsed.lineCounter,
                parsed.source,
              ),
              standards: ['NSA-K8S-4', 'FINOPS-K8S-01'],
              remediation: 'Define explicit `resources.requests.cpu` and `resources.requests.memory` matching workload baseline demand.',
              fixable: true,
              maskedExcerpt: `resources.requests missing: ${missingReqs.join(', ')}`,
            }),
          );
        }
      }

      // PG-K8S-013: Container image uses :latest or mutable untagged reference
      const imageEntry = getMapEntry(ctrMap, 'image', doc);
      const imageStr = imageEntry ? getScalarString(imageEntry.valueNode, doc) : undefined;
      if (imageEntry && imageStr !== undefined) {
        const ref = parseImageRef(imageStr);
        if (ref.isLatestOrUntagged) {
          findings.push(
            createFinding({
              id: 'PG-K8S-013',
              severity: 'high',
              category: 'security',
              title: 'Container Image Uses :latest or Mutable Untagged Reference',
              message: `${ctrLabel} uses mutable or untagged image "${imageStr.trim()}".`,
              file,
              location: getNodeLocation(imageEntry.posNode, parsed.lineCounter, parsed.source),
              standards: ['NSA-K8S-1', 'CIS-K8S-5.5.1', 'OWASP-CICD-3'],
              remediation: 'Pin container images to an immutable `@sha256:...` digest or explicit immutable release tag.',
              fixable: false,
              maskedExcerpt: `image: ${imageStr.trim()}`,
            }),
          );
        }
      }

      // PG-K8S-016: Missing hardened seccomp profile
      const ctrSeccompEntry = secMap ? getMapEntry(secMap, 'seccompProfile', doc) : undefined;
      const ctrSeccompMap = ctrSeccompEntry ? asYamlMap(ctrSeccompEntry.valueNode, doc) : null;
      const ctrSeccompType = ctrSeccompMap
        ? getScalarString(getMapEntry(ctrSeccompMap, 'type', doc)?.valueNode, doc)
        : undefined;
      const effectiveSeccomp = ctrSeccompType ?? podSeccompType;
      if (effectiveSeccomp !== 'RuntimeDefault' && effectiveSeccomp !== 'Localhost') {
        const seccompTarget: Node | Pair =
          ctrSeccompType === 'Unconfined' && ctrSeccompEntry
            ? ctrSeccompEntry.posNode
            : podSeccompType === 'Unconfined' && podSeccompEntry
              ? podSeccompEntry.posNode
              : secAnchor;
        findings.push(
          createFinding({
            id: 'PG-K8S-016',
            severity: 'medium',
            category: 'security',
            title: 'Missing Hardened Seccomp Profile (RuntimeDefault / Localhost)',
            message: `${ctrLabel} does not enable a \`RuntimeDefault\` or \`Localhost\` seccomp profile.`,
            file,
            location: getNodeLocation(seccompTarget, parsed.lineCounter, parsed.source),
            standards: ['NSA-K8S-1', 'CIS-K8S-5.7.2'],
            remediation: 'Set `securityContext.seccompProfile.type: RuntimeDefault` at pod or container level.',
            fixable: true,
            maskedExcerpt:
              effectiveSeccomp !== undefined
                ? `seccompProfile.type: ${effectiveSeccomp}`
                : 'seccompProfile: <missing>',
          }),
        );
      }

      // PG-K8S-017: Hardcoded secret in container env: plaintext value:
      const envEntry = getMapEntry(ctrMap, 'env', doc);
      if (envEntry && isSeq(envEntry.valueNode)) {
        const seenEnvMaps = new Set<YAMLMap>();
        const envItems = getSeqItems(envEntry.valueNode, doc);
        const envLimit = Math.min(envItems.length, MAX_K8S_SEQ_ITEMS);
        for (let eIdx = 0; eIdx < envLimit; eIdx += 1) {
          const envMap = asYamlMap(envItems[eIdx], doc);
          if (!envMap || seenEnvMaps.has(envMap)) continue;
          seenEnvMaps.add(envMap);
          const envNameEntry = getMapEntry(envMap, 'name', doc);
          const envValEntry = getMapEntry(envMap, 'value', doc);
          if (!envNameEntry || !envValEntry) continue; // skips valueFrom.secretKeyRef / configMapKeyRef / fieldRef
          const envName = getScalarString(envNameEntry.valueNode, doc);
          const envVal = getScalarStringOrNumber(envValEntry.valueNode, doc);
          if (!envName || envVal === undefined) continue;

          const secretMatch = detectHardcodedSecret(envName, envVal);
          if (!secretMatch) continue;

          findings.push(
            createFinding({
              id: 'PG-K8S-017',
              severity: 'critical',
              category: 'security',
              title: 'Hardcoded Secret in Container env: Plaintext value:',
              message: `${ctrLabel}: ${secretMatch.reason}`,
              file,
              location: getNodeLocation(envValEntry.posNode, parsed.lineCounter, parsed.source),
              standards: ['NSA-K8S-6', 'CIS-K8S-5.4.1', 'OWASP-CICD-6', 'SOC2-CC6.1'],
              remediation:
                'Replace plaintext `env[].value` with `valueFrom.secretKeyRef` backed by an encrypted Kubernetes Secret or external secrets manager.',
              fixable: false,
              maskedExcerpt: buildMaskedSecretExcerpt('env:', envName),
            }),
          );
        }
      }

      // PG-K8S-024: Container exposes hostPort
      const portsEntry = getMapEntry(ctrMap, 'ports', doc);
      if (portsEntry && isSeq(portsEntry.valueNode)) {
        const seenPortMaps = new Set<YAMLMap>();
        const portItems = getSeqItems(portsEntry.valueNode, doc);
        const portLimit = Math.min(portItems.length, MAX_K8S_SEQ_ITEMS);
        for (let pIdx = 0; pIdx < portLimit; pIdx += 1) {
          const portMap = asYamlMap(portItems[pIdx], doc);
          if (!portMap || seenPortMaps.has(portMap)) continue;
          seenPortMaps.add(portMap);
          const hpEntry = getMapEntry(portMap, 'hostPort', doc);
          const hpVal = hpEntry ? getScalarInt(hpEntry.valueNode, doc) : undefined;
          if (hpEntry && hpVal !== undefined && hpVal > 0) {
            findings.push(
              createFinding({
                id: 'PG-K8S-024',
                severity: 'high',
                category: 'security',
                title: 'Container Exposes Host Port (hostPort)',
                message: `${ctrLabel} binds directly to node \`hostPort: ${hpVal}\`, widening host attack surface and limiting scheduling.`,
                file,
                location: getNodeLocation(hpEntry.posNode, parsed.lineCounter, parsed.source),
                standards: ['NSA-K8S-3', 'CIS-K8S-5.2.4'],
                remediation: 'Remove `hostPort` and route external traffic through a Kubernetes Service or Ingress controller.',
                fixable: false,
                maskedExcerpt: `hostPort: ${hpVal}`,
              }),
            );
          }
        }
      }
    }
  }
}

function analyzeK8sResource(
  rootMap: YAMLMap,
  doc: Document,
  parsed: ParsedYamlStream,
  file: string,
  findings: AuditFinding[],
  ctx: K8sTraversalContext,
  depth = 0,
): void {
  if (depth > MAX_LIST_DEPTH) return;
  if (ctx.visitCount >= MAX_K8S_RESOURCE_VISITS || ctx.visitedMaps.has(rootMap)) return;
  ctx.visitedMaps.add(rootMap);
  ctx.visitCount += 1;

  const kindEntry = getMapEntry(rootMap, 'kind', doc);
  const kind = kindEntry ? getScalarString(kindEntry.valueNode, doc)?.trim() : undefined;
  if (!kind) return;

  // Recursively unwrap kind: List (guarded against cyclic/diamond YAML alias bombs)
  if (kind === 'List') {
    const itemsEntry = getMapEntry(rootMap, 'items', doc);
    if (itemsEntry && isSeq(itemsEntry.valueNode) && !ctx.visitedSeqs.has(itemsEntry.valueNode)) {
      ctx.visitedSeqs.add(itemsEntry.valueNode);
      for (const item of getSeqItems(itemsEntry.valueNode, doc)) {
        if (ctx.visitCount >= MAX_K8S_RESOURCE_VISITS) break;
        const itemMap = asYamlMap(item, doc);
        if (itemMap && !ctx.visitedMaps.has(itemMap)) {
          analyzeK8sResource(itemMap, doc, parsed, file, findings, ctx, depth + 1);
        }
      }
    }
    return;
  }

  const metaEntry = getMapEntry(rootMap, 'metadata', doc);
  const metaMap = metaEntry ? asYamlMap(metaEntry.valueNode, doc) : null;
  const nameEntry = metaMap ? getMapEntry(metaMap, 'name', doc) : undefined;
  const resourceName = nameEntry ? (getScalarString(nameEntry.valueNode, doc) ?? '<unnamed>') : '<unnamed>';

  // PG-K8S-014: Namespaced resource missing explicit non-default namespace
  if (NAMESPACED_KINDS.has(kind)) {
    const nsEntry = metaMap ? getMapEntry(metaMap, 'namespace', doc) : undefined;
    const nsVal = nsEntry ? getScalarString(nsEntry.valueNode, doc)?.trim() : undefined;
    if (!nsVal || nsVal === 'default') {
      findings.push(
        createFinding({
          id: 'PG-K8S-014',
          severity: 'low',
          category: 'security',
          title: 'Namespaced Resource Missing Explicit Non-Default Namespace',
          message:
            nsVal === 'default'
              ? `${kind}/${resourceName} targets the shared \`default\` namespace.`
              : `${kind}/${resourceName} omits \`metadata.namespace\` and may deploy into the shared \`default\` namespace.`,
          file,
          location: getNodeLocation(
            nsEntry?.posNode ?? metaEntry?.posNode ?? kindEntry?.posNode ?? rootMap,
            parsed.lineCounter,
            parsed.source,
          ),
          standards: ['NSA-K8S-3', 'CIS-K8S-5.7.4'],
          remediation: 'Assign every namespaced workload to an explicit, dedicated application `metadata.namespace`.',
          fixable: false,
          maskedExcerpt: nsVal ? `namespace: ${nsVal}` : 'metadata.namespace: <missing>',
        }),
      );
    }
  }

  // Workload PodSpec checks (PG-K8S-001..013, 015..017, 024)
  const podSpecResult = extractPodSpec(kind, rootMap, doc);
  if (podSpecResult) {
    analyzePodSpec(
      kind,
      resourceName,
      podSpecResult.podSpec,
      podSpecResult.podSpecNode,
      doc,
      parsed,
      file,
      findings,
    );
  }

  // ServiceAccount: PG-K8S-015
  if (kind === 'ServiceAccount') {
    const automountEntry = getMapEntry(rootMap, 'automountServiceAccountToken', doc);
    const automountVal = automountEntry ? getScalarBool(automountEntry.valueNode, doc) : undefined;
    if (automountVal !== false) {
      findings.push(
        createFinding({
          id: 'PG-K8S-015',
          severity: 'medium',
          category: 'security',
          title: 'Service Account Token Auto-Mount Not Disabled',
          message: `ServiceAccount/${resourceName} does not set \`automountServiceAccountToken: false\`.`,
          file,
          location: getNodeLocation(
            automountEntry?.posNode ?? metaEntry?.posNode ?? rootMap,
            parsed.lineCounter,
            parsed.source,
          ),
          standards: ['NSA-K8S-5', 'CIS-K8S-5.1.6'],
          remediation: 'Set `automountServiceAccountToken: false` on ServiceAccounts that do not require Kubernetes API access.',
          fixable: true,
          maskedExcerpt:
            automountEntry !== undefined
              ? `automountServiceAccountToken: ${String(automountVal)}`
              : 'automountServiceAccountToken: <missing>',
        }),
      );
    }
  }

  // Ingress: PG-K8S-018
  if (kind === 'Ingress') {
    const specEntry = getMapEntry(rootMap, 'spec', doc);
    const specMap = specEntry ? asYamlMap(specEntry.valueNode, doc) : null;
    const tlsEntry = specMap ? getMapEntry(specMap, 'tls', doc) : undefined;
    let hasValidTls = false;

    if (tlsEntry && isSeq(tlsEntry.valueNode)) {
      const tlsItems = getSeqItems(tlsEntry.valueNode, doc);
      const tlsLimit = Math.min(tlsItems.length, MAX_K8S_SEQ_ITEMS);
      const seenTls = new Set<YAMLMap>();
      for (let tIdx = 0; tIdx < tlsLimit; tIdx += 1) {
        const m = asYamlMap(tlsItems[tIdx], doc);
        if (!m || seenTls.has(m)) continue;
        seenTls.add(m);
        const secretName = getScalarString(getMapEntry(m, 'secretName', doc)?.valueNode, doc);
        const hostsEntry = getMapEntry(m, 'hosts', doc);
        const hasHosts =
          hostsEntry !== undefined &&
          isSeq(hostsEntry.valueNode) &&
          getSeqItems(hostsEntry.valueNode, doc).length > 0;
        if ((secretName !== undefined && secretName.trim().length > 0) || hasHosts) {
          hasValidTls = true;
          break;
        }
      }
    }

    if (!hasValidTls) {
      findings.push(
        createFinding({
          id: 'PG-K8S-018',
          severity: 'high',
          category: 'security',
          title: 'Ingress Missing TLS Encryption (spec.tls)',
          message: `Ingress/${resourceName} does not configure \`spec.tls\`, exposing HTTP traffic in cleartext.`,
          file,
          location: getNodeLocation(
            tlsEntry?.posNode ?? specEntry?.posNode ?? rootMap,
            parsed.lineCounter,
            parsed.source,
          ),
          standards: ['NSA-K8S-3', 'CIS-K8S-5.3.2'],
          remediation: 'Configure `spec.tls` with a valid TLS certificate `secretName` and host list.',
          fixable: false,
          maskedExcerpt: 'spec.tls: <missing>',
        }),
      );
    }
  }

  // Service: PG-K8S-019
  if (kind === 'Service') {
    const specEntry = getMapEntry(rootMap, 'spec', doc);
    const specMap = specEntry ? asYamlMap(specEntry.valueNode, doc) : null;
    if (specMap) {
      const typeEntry = getMapEntry(specMap, 'type', doc);
      const typeVal = typeEntry ? getScalarString(typeEntry.valueNode, doc)?.trim() : undefined;
      if (typeEntry && typeVal === 'NodePort') {
        findings.push(
          createFinding({
            id: 'PG-K8S-019',
            severity: 'medium',
            category: 'security',
            title: 'Service Exposes NodePort or externalIPs',
            message: `Service/${resourceName} uses \`type: NodePort\`, opening a high port across every cluster node.`,
            file,
            location: getNodeLocation(typeEntry.posNode, parsed.lineCounter, parsed.source),
            standards: ['NSA-K8S-3', 'CIS-K8S-5.3.2'],
            remediation: 'Use `type: ClusterIP` behind an authenticated TLS Ingress or LoadBalancer.',
            fixable: false,
            maskedExcerpt: 'type: NodePort',
          }),
        );
      }

      const extIpsEntry = getMapEntry(specMap, 'externalIPs', doc);
      if (
        extIpsEntry &&
        isSeq(extIpsEntry.valueNode) &&
        getSeqItems(extIpsEntry.valueNode, doc).length > 0
      ) {
        findings.push(
          createFinding({
            id: 'PG-K8S-019',
            severity: 'high',
            category: 'security',
            title: 'Service Exposes NodePort or externalIPs',
            message: `Service/${resourceName} configures \`spec.externalIPs\`, creating CVE-2020-8554 traffic interception risk.`,
            file,
            location: getNodeLocation(extIpsEntry.posNode, parsed.lineCounter, parsed.source),
            standards: ['NSA-K8S-3', 'CIS-K8S-5.3.2'],
            remediation: 'Remove `spec.externalIPs` and use a managed LoadBalancer or Ingress controller.',
            fixable: false,
            maskedExcerpt: 'spec.externalIPs configured',
          }),
        );
      }
    }
  }

  // Role / ClusterRole: PG-K8S-020, PG-K8S-021, PG-K8S-022
  if (kind === 'Role' || kind === 'ClusterRole') {
    const isCluster = kind === 'ClusterRole';
    const rbacSeverity = isCluster ? 'critical' : 'high';
    const rulesEntry = getMapEntry(rootMap, 'rules', doc);
    if (rulesEntry && isSeq(rulesEntry.valueNode)) {
      const seenRuleMaps = new Set<YAMLMap>();
      const ruleItems = getSeqItems(rulesEntry.valueNode, doc);
      const ruleLimit = Math.min(ruleItems.length, MAX_K8S_SEQ_ITEMS);
      for (let rIdx = 0; rIdx < ruleLimit; rIdx += 1) {
        const ruleMap = asYamlMap(ruleItems[rIdx], doc);
        if (!ruleMap || seenRuleMaps.has(ruleMap)) continue;
        seenRuleMaps.add(ruleMap);

        const verbsEntry = getMapEntry(ruleMap, 'verbs', doc);
        const resourcesEntry = getMapEntry(ruleMap, 'resources', doc);
        const apiGroupsEntry = getMapEntry(ruleMap, 'apiGroups', doc);

        const verbItems: Array<{ value: string; node: Node }> = [];
        if (verbsEntry && isSeq(verbsEntry.valueNode)) {
          for (const vNode of getSeqItems(verbsEntry.valueNode, doc)) {
            const vStr = getScalarString(vNode, doc)?.trim();
            if (vStr !== undefined && vNode) {
              verbItems.push({ value: vStr, node: vNode });
            }
          }
        }

        // PG-K8S-020: Wildcard verbs ["*"]
        const wildcardVerb = verbItems.find((v) => v.value === '*');
        if (wildcardVerb) {
          findings.push(
            createFinding({
              id: 'PG-K8S-020',
              severity: rbacSeverity,
              category: 'security',
              title: 'RBAC Role Grants Wildcard Verbs (verbs: ["*"])',
              message: `${kind}/${resourceName} grants wildcard verbs (\`"*"\`), enabling unrestricted actions.`,
              file,
              location: getNodeLocation(wildcardVerb.node, parsed.lineCounter, parsed.source),
              standards: ['NSA-K8S-5', 'CIS-K8S-5.1.3', 'SOC2-CC6.1'],
              remediation: 'Replace wildcard verbs with the exact minimal verbs required (e.g., `["get", "list"]`).',
              fixable: false,
              maskedExcerpt: 'verbs: ["*"]',
            }),
          );
        }

        const resourceItems: Array<{ value: string; node: Node }> = [];
        if (resourcesEntry && isSeq(resourcesEntry.valueNode)) {
          for (const rNode of getSeqItems(resourcesEntry.valueNode, doc)) {
            const rStr = getScalarString(rNode, doc)?.trim();
            if (rStr !== undefined && rNode) {
              resourceItems.push({ value: rStr, node: rNode });
            }
          }
        }

        // PG-K8S-021: Wildcard resources ["*"] or apiGroups ["*"] (empty "" is core group -> SAFE)
        const wildcardRes = resourceItems.find((r) => r.value === '*');
        if (wildcardRes) {
          findings.push(
            createFinding({
              id: 'PG-K8S-021',
              severity: rbacSeverity,
              category: 'security',
              title: 'RBAC Role Grants Wildcard Resources or API Groups',
              message: `${kind}/${resourceName} grants wildcard \`resources: ["*"]\`.`,
              file,
              location: getNodeLocation(wildcardRes.node, parsed.lineCounter, parsed.source),
              standards: ['NSA-K8S-5', 'CIS-K8S-5.1.3', 'SOC2-CC6.1'],
              remediation: 'Enumerate specific resource types instead of `"*"` in RBAC rules.',
              fixable: false,
              maskedExcerpt: 'resources: ["*"]',
            }),
          );
        }

        if (apiGroupsEntry && isSeq(apiGroupsEntry.valueNode)) {
          for (const agNode of getSeqItems(apiGroupsEntry.valueNode, doc)) {
            const agStr = getScalarString(agNode, doc)?.trim();
            if (agStr === '*' && agNode) {
              findings.push(
                createFinding({
                  id: 'PG-K8S-021',
                  severity: rbacSeverity,
                  category: 'security',
                  title: 'RBAC Role Grants Wildcard Resources or API Groups',
                  message: `${kind}/${resourceName} grants wildcard \`apiGroups: ["*"]\`.`,
                  file,
                  location: getNodeLocation(agNode, parsed.lineCounter, parsed.source),
                  standards: ['NSA-K8S-5', 'CIS-K8S-5.1.3', 'SOC2-CC6.1'],
                  remediation: 'Specify explicit API groups (e.g., `""` for core v1 or `"apps"`) instead of `"*"`.',
                  fixable: false,
                  maskedExcerpt: 'apiGroups: ["*"]',
                }),
              );
              break;
            }
          }
        }

        // PG-K8S-022: Read/wildcard access to secrets
        const hasSecretReadVerb = verbItems.some((v) =>
          SECRET_READ_VERBS.has(v.value.toLowerCase()),
        );
        if (hasSecretReadVerb) {
          const secretsRes = resourceItems.find((r) => r.value.toLowerCase() === 'secrets');
          if (secretsRes) {
            findings.push(
              createFinding({
                id: 'PG-K8S-022',
                severity: rbacSeverity,
                category: 'security',
                title: 'RBAC Role Grants Read/Wildcard Access to secrets',
                message: `${kind}/${resourceName} grants read/wildcard access to Kubernetes \`secrets\`.`,
                file,
                location: getNodeLocation(secretsRes.node, parsed.lineCounter, parsed.source),
                standards: ['NSA-K8S-5', 'CIS-K8S-5.1.2', 'SOC2-CC6.1'],
                remediation:
                  'Avoid broad access to `secrets`; restrict via `resourceNames` or mount specific secrets directly into pods.',
                fixable: false,
                maskedExcerpt: 'resources: ["secrets"]',
              }),
            );
          }
        }
      }
    }
  }

  // RoleBinding / ClusterRoleBinding: PG-K8S-023
  if (kind === 'RoleBinding' || kind === 'ClusterRoleBinding') {
    const roleRefEntry = getMapEntry(rootMap, 'roleRef', doc);
    const roleRefMap = roleRefEntry ? asYamlMap(roleRefEntry.valueNode, doc) : null;
    const roleNameEntry = roleRefMap ? getMapEntry(roleRefMap, 'name', doc) : undefined;
    const roleName = roleNameEntry ? getScalarString(roleNameEntry.valueNode, doc)?.trim() : undefined;

    if (roleNameEntry && roleName === 'cluster-admin') {
      findings.push(
        createFinding({
          id: 'PG-K8S-023',
          severity: 'critical',
          category: 'security',
          title: 'RBAC Binding Grants cluster-admin or Anonymous Access',
          message: `${kind}/${resourceName} binds the superuser \`cluster-admin\` role, granting full cluster control.`,
          file,
          location: getNodeLocation(roleNameEntry.posNode, parsed.lineCounter, parsed.source),
          standards: ['NSA-K8S-5', 'CIS-K8S-5.1.1', 'SOC2-CC6.1'],
          remediation: 'Replace `cluster-admin` with a custom least-privilege Role/ClusterRole.',
          fixable: false,
          maskedExcerpt: 'roleRef.name: cluster-admin',
        }),
      );
    }

    const subjectsEntry = getMapEntry(rootMap, 'subjects', doc);
    if (subjectsEntry && isSeq(subjectsEntry.valueNode)) {
      const seenSubjects = new Set<YAMLMap>();
      const subjItems = getSeqItems(subjectsEntry.valueNode, doc);
      const subjLimit = Math.min(subjItems.length, MAX_K8S_SEQ_ITEMS);
      for (let sIdx = 0; sIdx < subjLimit; sIdx += 1) {
        const subjMap = asYamlMap(subjItems[sIdx], doc);
        if (!subjMap || seenSubjects.has(subjMap)) continue;
        seenSubjects.add(subjMap);
        const subjNameEntry = getMapEntry(subjMap, 'name', doc);
        const subjName = subjNameEntry
          ? getScalarString(subjNameEntry.valueNode, doc)?.trim()
          : undefined;
        if (subjNameEntry && subjName && ANONYMOUS_SUBJECTS.has(subjName)) {
          findings.push(
            createFinding({
              id: 'PG-K8S-023',
              severity: 'critical',
              category: 'security',
              title: 'RBAC Binding Grants cluster-admin or Anonymous Access',
              message: `${kind}/${resourceName} binds RBAC privileges to unauthenticated/anonymous subject "${subjName}".`,
              file,
              location: getNodeLocation(subjNameEntry.posNode, parsed.lineCounter, parsed.source),
              standards: ['NSA-K8S-5', 'CIS-K8S-5.1.1', 'SOC2-CC6.1'],
              remediation: `Remove "${subjName}" from RBAC binding subjects.`,
              fixable: false,
              maskedExcerpt: `subjects[].name: ${subjName}`,
            }),
          );
        }
      }
    }
  }
}

/**
 * Analyzes single-doc or multi-doc (`---`) Kubernetes YAML manifests against all
 * 24 hardening & RBAC rules (`PG-K8S-001`..`PG-K8S-024`).
 */
export function analyzeKubernetes(parsed: ParsedYamlStream, file: string): AuditFinding[] {
  const findings: AuditFinding[] = [];
  const ctx: K8sTraversalContext = {
    visitedMaps: new Set<YAMLMap>(),
    visitedSeqs: new Set<unknown>(),
    visitCount: 0,
  };

  for (const doc of parsed.docs) {
    if (ctx.visitCount >= MAX_K8S_RESOURCE_VISITS) break;
    if (!doc.contents || !isMap(doc.contents)) continue;
    analyzeK8sResource(doc.contents, doc, parsed, file, findings, ctx, 0);
  }

  return sortFindingsDeterministically(findings);
}

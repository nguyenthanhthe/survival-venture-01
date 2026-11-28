import { isMap, isScalar, isSeq, type Document, type Node, type Pair, type YAMLMap } from 'yaml';
import type { AuditFinding } from '@suite/reporters';
import {
  asYamlMap,
  getMapEntries,
  getMapEntry,
  getNodeLocation,
  getScalarBool,
  getScalarString,
  getScalarStringOrNumber,
  getSeqItems,
  type ParsedYamlStream,
} from '../parsers/yaml-ast.js';
import { getCapabilityRisk, normalizeCapabilityName } from '../shared/capabilities.js';
import { parseImageRef } from '../shared/imageRef.js';
import {
  DOCKER_DAEMON_PORTS,
  SENSITIVE_COMPOSE_PORTS,
  extractNumericPortsFromSegment,
  isWildcardHostIp,
  parseShortComposePort,
} from '../shared/ports.js';
import { buildMaskedSecretExcerpt, detectHardcodedSecret } from '../shared/secrets.js';
import { createFinding, sortFindingsDeterministically } from './helpers.js';

const DANGEROUS_RUNTIME_SOCKETS = new Set([
  '/var/run/docker.sock',
  '/run/docker.sock',
  '/var/run/docker.sock.raw',
  '/var/run/containerd/containerd.sock',
  '/run/containerd/containerd.sock',
  '/var/run/podman/podman.sock',
  '/run/podman/podman.sock',
]);

const NO_NEW_PRIVILEGES_ENABLED_RE = /^no-new-privileges(?:[:=]true)?$/i;

function normalizeSocketPath(rawPath: string): string {
  const trimmed = rawPath.trim();
  if (trimmed.length === 0) return '';
  const isAbsolute = trimmed.startsWith('/');
  const resolved: string[] = [];
  for (const seg of trimmed.split('/')) {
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
  return isAbsolute ? `/${resolved.join('/')}` : (resolved.length > 0 ? resolved.join('/') : '.');
}

function isDangerousSocketMount(volNode: Node, doc: Document): string | null {
  if (isScalar(volNode)) {
    const raw = getScalarString(volNode, doc);
    if (!raw) return null;
    const trimmed = raw.trim();
    const withoutDrive = trimmed.replace(/^[A-Za-z]:/, '');
    const parts = withoutDrive.split(':');
    const source = parts[0] ? normalizeSocketPath(parts[0]) : '';
    const target = parts[1] ? normalizeSocketPath(parts[1]) : '';
    if (DANGEROUS_RUNTIME_SOCKETS.has(source)) return source;
    if (DANGEROUS_RUNTIME_SOCKETS.has(target)) return target;
    return null;
  }

  if (isMap(volNode)) {
    const src = getScalarString(getMapEntry(volNode, 'source', doc)?.valueNode, doc);
    const tgt = getScalarString(getMapEntry(volNode, 'target', doc)?.valueNode, doc);
    if (src && DANGEROUS_RUNTIME_SOCKETS.has(normalizeSocketPath(src))) {
      return normalizeSocketPath(src);
    }
    if (tgt && DANGEROUS_RUNTIME_SOCKETS.has(normalizeSocketPath(tgt))) {
      return normalizeSocketPath(tgt);
    }
  }

  return null;
}

function stripMatchingQuotes(value: string): string {
  const trimmed = value.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function isComposeRootUser(rawUser: string): boolean {
  const trimmed = stripMatchingQuotes(rawUser);
  if (trimmed.length === 0) return true;
  const colonIdx = trimmed.indexOf(':');
  const rawUid = colonIdx >= 0 ? trimmed.slice(0, colonIdx) : trimmed;
  const uidPart = stripMatchingQuotes(rawUid).toLowerCase();
  if (uidPart === 'root') return true;
  if (/^\d+$/.test(uidPart) && Number(uidPart) === 0) return true;
  return false;
}

/**
 * Analyzes a parsed Docker Compose YAML file against all 14 hardening rules (`PG-DC-001`..`PG-DC-014`).
 */
export function analyzeCompose(parsed: ParsedYamlStream, file: string): AuditFinding[] {
  const doc = parsed.docs[0];
  if (!doc || !doc.contents || !isMap(doc.contents)) {
    return [];
  }

  const rootMap = doc.contents;
  const servicesEntry = getMapEntry(rootMap, 'services', doc);
  const servicesMap = servicesEntry ? asYamlMap(servicesEntry.valueNode, doc) : null;
  if (!servicesMap) return [];

  const findings: AuditFinding[] = [];

  for (const svcEntry of getMapEntries(servicesMap, doc)) {
    const serviceName = svcEntry.key;
    if (serviceName.startsWith('x-')) continue;

    const svcMap = asYamlMap(svcEntry.valueNode, doc);
    if (!svcMap) continue;
    const svcAnchor: Node | Pair = svcEntry.posNode;

    // PG-DC-001: privileged: true
    const privEntry = getMapEntry(svcMap, 'privileged', doc);
    if (privEntry && getScalarBool(privEntry.valueNode, doc) === true) {
      findings.push(
        createFinding({
          id: 'PG-DC-001',
          severity: 'critical',
          category: 'security',
          title: 'Service Runs in Privileged Mode (privileged: true)',
          message: `Service "${serviceName}" enables \`privileged: true\`, granting full root host access.`,
          file,
          location: getNodeLocation(privEntry.posNode, parsed.lineCounter, parsed.source),
          standards: ['CIS-DOCKER-5.4', 'OWASP-CICD-7'],
          remediation: 'Set `privileged: false` (or remove it) and rely on `cap_drop: ["ALL"]` with minimal capabilities.',
          fixable: true,
          maskedExcerpt: 'privileged: true',
        }),
      );
    }

    // PG-DC-002: Host container runtime socket mounted (docker.sock, containerd.sock, podman.sock)
    const volumesEntry = getMapEntry(svcMap, 'volumes', doc);
    if (volumesEntry && isSeq(volumesEntry.valueNode)) {
      for (const volNode of getSeqItems(volumesEntry.valueNode, doc)) {
        if (!volNode) continue;
        const matchedSocket = isDangerousSocketMount(volNode, doc);
        if (matchedSocket) {
          findings.push(
            createFinding({
              id: 'PG-DC-002',
              severity: 'critical',
              category: 'security',
              title: 'Host Container Runtime Socket Mounted (docker.sock)',
              message: `Service "${serviceName}" mounts host container runtime socket "${matchedSocket}", enabling instant host root escape (even if mounted :ro).`,
              file,
              location: getNodeLocation(
                volumesEntry.fromMerge ? volumesEntry.posNode : volNode,
                parsed.lineCounter,
                parsed.source,
              ),
              standards: ['CIS-DOCKER-5.31', 'OWASP-CICD-7'],
              remediation: 'Remove the host Docker/containerd/Podman socket mount or isolate API calls behind a strictly filtered socket proxy.',
              fixable: false,
              maskedExcerpt: `volumes: ${matchedSocket}`,
            }),
          );
        }
      }
    }

    // PG-DC-003: network_mode: host
    const netModeEntry = getMapEntry(svcMap, 'network_mode', doc);
    const netModeVal = netModeEntry
      ? getScalarString(netModeEntry.valueNode, doc)?.trim().toLowerCase()
      : undefined;
    if (netModeEntry && netModeVal === 'host') {
      findings.push(
        createFinding({
          id: 'PG-DC-003',
          severity: 'critical',
          category: 'security',
          title: 'Service Uses Host Network Mode (network_mode: host)',
          message: `Service "${serviceName}" uses \`network_mode: host\`, bypassing Docker network isolation.`,
          file,
          location: getNodeLocation(netModeEntry.posNode, parsed.lineCounter, parsed.source),
          standards: ['CIS-DOCKER-5.9', 'OWASP-CICD-7'],
          remediation: 'Remove `network_mode: host` and connect services via dedicated user-defined Compose bridge networks.',
          fixable: false,
          maskedExcerpt: 'network_mode: host',
        }),
      );
    }

    // PG-DC-004: pid: host / ipc: host
    const pidEntry = getMapEntry(svcMap, 'pid', doc);
    if (pidEntry && getScalarString(pidEntry.valueNode, doc)?.trim().toLowerCase() === 'host') {
      findings.push(
        createFinding({
          id: 'PG-DC-004',
          severity: 'high',
          category: 'security',
          title: 'Service Uses Host PID or IPC Namespace (pid: host / ipc: host)',
          message: `Service "${serviceName}" sets \`pid: host\`, exposing host processes to the container.`,
          file,
          location: getNodeLocation(pidEntry.posNode, parsed.lineCounter, parsed.source),
          standards: ['CIS-DOCKER-5.15', 'CIS-DOCKER-5.16', 'OWASP-CICD-7'],
          remediation: 'Remove `pid: host` so the container remains isolated in its own PID namespace.',
          fixable: false,
          maskedExcerpt: 'pid: host',
        }),
      );
    }

    const ipcEntry = getMapEntry(svcMap, 'ipc', doc);
    if (ipcEntry && getScalarString(ipcEntry.valueNode, doc)?.trim().toLowerCase() === 'host') {
      findings.push(
        createFinding({
          id: 'PG-DC-004',
          severity: 'high',
          category: 'security',
          title: 'Service Uses Host PID or IPC Namespace (pid: host / ipc: host)',
          message: `Service "${serviceName}" sets \`ipc: host\`, sharing host IPC memory segments with the container.`,
          file,
          location: getNodeLocation(ipcEntry.posNode, parsed.lineCounter, parsed.source),
          standards: ['CIS-DOCKER-5.15', 'CIS-DOCKER-5.16', 'OWASP-CICD-7'],
          remediation: 'Remove `ipc: host` so the container remains isolated in its own IPC namespace.',
          fixable: false,
          maskedExcerpt: 'ipc: host',
        }),
      );
    }

    // PG-DC-005: Sensitive DB/admin port bound to wildcard interface
    const portsEntry = getMapEntry(svcMap, 'ports', doc);
    if (portsEntry && isSeq(portsEntry.valueNode)) {
      for (const portNode of getSeqItems(portsEntry.valueNode, doc)) {
        if (!portNode) continue;

        if (isScalar(portNode)) {
          const rawPort = getScalarStringOrNumber(portNode, doc);
          if (rawPort === undefined) continue;
          const parsedPort = parseShortComposePort(rawPort);
          if (
            parsedPort &&
            parsedPort.isWildcard &&
            parsedPort.matchedSensitivePorts.length > 0
          ) {
            const isDockerDaemon = parsedPort.matchedSensitivePorts.some((p) =>
              DOCKER_DAEMON_PORTS.has(p),
            );
            findings.push(
              createFinding({
                id: 'PG-DC-005',
                severity: isDockerDaemon ? 'critical' : 'high',
                category: 'security',
                title: 'Sensitive Database or Admin Port Bound to Wildcard Interface',
                message: `Service "${serviceName}" exposes sensitive port(s) ${parsedPort.matchedSensitivePorts.join(', ')} on all host interfaces ("${rawPort}").`,
                file,
                location: getNodeLocation(
                  portsEntry.fromMerge ? portsEntry.posNode : portNode,
                  parsed.lineCounter,
                  parsed.source,
                ),
                standards: ['CIS-DOCKER-5.13', 'OWASP-CICD-7'],
                remediation: `Bind sensitive database/admin ports to loopback (\`127.0.0.1:...\`) or remove host port publication.`,
                fixable: true,
                maskedExcerpt: `ports: "${rawPort}"`,
              }),
            );
          }
        } else if (isMap(portNode)) {
          const hostIp = getScalarString(getMapEntry(portNode, 'host_ip', doc)?.valueNode, doc);
          if (!isWildcardHostIp(hostIp)) continue;

          const published = getScalarStringOrNumber(
            getMapEntry(portNode, 'published', doc)?.valueNode,
            doc,
          );
          const target = getScalarStringOrNumber(
            getMapEntry(portNode, 'target', doc)?.valueNode,
            doc,
          );
          const ports = new Set<number>();
          if (published !== undefined) {
            for (const p of extractNumericPortsFromSegment(published)) ports.add(p);
          }
          if (target !== undefined) {
            for (const p of extractNumericPortsFromSegment(target)) ports.add(p);
          }
          const matchedSensitive = Array.from(ports).filter((p) => SENSITIVE_COMPOSE_PORTS.has(p));
          if (matchedSensitive.length > 0) {
            const isDockerDaemon = matchedSensitive.some((p) => DOCKER_DAEMON_PORTS.has(p));
            findings.push(
              createFinding({
                id: 'PG-DC-005',
                severity: isDockerDaemon ? 'critical' : 'high',
                category: 'security',
                title: 'Sensitive Database or Admin Port Bound to Wildcard Interface',
                message: `Service "${serviceName}" publishes sensitive port(s) ${matchedSensitive.join(', ')} without loopback \`host_ip: 127.0.0.1\`.`,
                file,
                location: getNodeLocation(
                  portsEntry.fromMerge ? portsEntry.posNode : portNode,
                  parsed.lineCounter,
                  parsed.source,
                ),
                standards: ['CIS-DOCKER-5.13', 'OWASP-CICD-7'],
                remediation: 'Set `host_ip: "127.0.0.1"` on the port mapping or remove public host port exposure.',
                fixable: true,
                maskedExcerpt: `ports: target=${target ?? '?'} published=${published ?? '?'}`,
              }),
            );
          }
        }
      }
    }

    // PG-DC-006: Plaintext secret in environment: (map or seq)
    const envEntry = getMapEntry(svcMap, 'environment', doc);
    if (envEntry?.valueNode) {
      if (isMap(envEntry.valueNode)) {
        for (const ePair of getMapEntries(envEntry.valueNode, doc)) {
          const val = getScalarStringOrNumber(ePair.valueNode, doc);
          if (val === undefined || val.trim().length === 0) continue; // host passthrough / null
          const secretMatch = detectHardcodedSecret(ePair.key, val);
          if (!secretMatch) continue;
          findings.push(
            createFinding({
              id: 'PG-DC-006',
              severity: 'critical',
              category: 'security',
              title: 'Plaintext Secret or Credential in Service environment:',
              message: `Service "${serviceName}": ${secretMatch.reason}`,
              file,
              location: getNodeLocation(
                envEntry.fromMerge ? envEntry.posNode : ePair.posNode,
                parsed.lineCounter,
                parsed.source,
              ),
              standards: ['CIS-DOCKER-4.10', 'OWASP-CICD-6', 'SOC2-CC6.1'],
              remediation:
                'Use Docker Compose `secrets:` mounted under `/run/secrets/` or external `${VAR}` environment substitution instead of hardcoded credentials.',
              fixable: false,
              maskedExcerpt: buildMaskedSecretExcerpt('environment:', ePair.key),
            }),
          );
        }
      } else if (isSeq(envEntry.valueNode)) {
        for (const itemNode of getSeqItems(envEntry.valueNode, doc)) {
          const rawItem = getScalarString(itemNode, doc);
          if (!rawItem || !itemNode) continue;
          const eqIdx = rawItem.indexOf('=');
          if (eqIdx <= 0) continue; // host env passthrough `- DB_PASSWORD`
          const key = rawItem.slice(0, eqIdx).trim();
          const val = stripMatchingQuotes(rawItem.slice(eqIdx + 1));
          const secretMatch = detectHardcodedSecret(key, val);
          if (!secretMatch) continue;

          findings.push(
            createFinding({
              id: 'PG-DC-006',
              severity: 'critical',
              category: 'security',
              title: 'Plaintext Secret or Credential in Service environment:',
              message: `Service "${serviceName}": ${secretMatch.reason}`,
              file,
              location: getNodeLocation(
                envEntry.fromMerge ? envEntry.posNode : itemNode,
                parsed.lineCounter,
                parsed.source,
              ),
              standards: ['CIS-DOCKER-4.10', 'OWASP-CICD-6', 'SOC2-CC6.1'],
              remediation:
                'Use Docker Compose `secrets:` mounted under `/run/secrets/` or `${VAR}` substitution instead of plaintext credentials.',
              fixable: false,
              maskedExcerpt: buildMaskedSecretExcerpt('environment:', key),
            }),
          );
        }
      }
    }

    // PG-DC-007: read_only not true
    const roEntry = getMapEntry(svcMap, 'read_only', doc);
    const roVal = roEntry ? getScalarBool(roEntry.valueNode, doc) : undefined;
    if (roVal !== true) {
      findings.push(
        createFinding({
          id: 'PG-DC-007',
          severity: 'medium',
          category: 'security',
          title: 'Service Root Filesystem Not Read-Only (read_only Not true)',
          message: `Service "${serviceName}" does not set \`read_only: true\`, leaving the container root filesystem writable.`,
          file,
          location: getNodeLocation(roEntry?.posNode ?? svcAnchor, parsed.lineCounter, parsed.source),
          standards: ['CIS-DOCKER-5.12'],
          remediation: 'Set `read_only: true` and mount `tmpfs` or explicit named volumes for writable paths.',
          fixable: true,
          maskedExcerpt: roEntry ? `read_only: ${String(roVal)}` : 'read_only: <missing>',
        }),
      );
    }

    // PG-DC-008: cap_drop missing ALL
    const capDropEntry = getMapEntry(svcMap, 'cap_drop', doc);
    const capDropList =
      capDropEntry && isSeq(capDropEntry.valueNode)
        ? getSeqItems(capDropEntry.valueNode, doc)
            .map((n) => getScalarString(n, doc)?.trim().toUpperCase())
            .filter((s): s is string => s !== undefined)
        : [];
    if (!capDropList.includes('ALL')) {
      findings.push(
        createFinding({
          id: 'PG-DC-008',
          severity: 'high',
          category: 'security',
          title: 'Service Does Not Drop All Capabilities (cap_drop: ["ALL"])',
          message: `Service "${serviceName}" does not drop all Linux capabilities via \`cap_drop: ["ALL"]\`.`,
          file,
          location: getNodeLocation(
            capDropEntry?.posNode ?? svcAnchor,
            parsed.lineCounter,
            parsed.source,
          ),
          standards: ['CIS-DOCKER-5.3', 'OWASP-CICD-7'],
          remediation: 'Add `cap_drop: ["ALL"]` and only grant back minimal required capabilities.',
          fixable: true,
          maskedExcerpt: 'cap_drop missing ALL',
        }),
      );
    }

    // PG-DC-009: Dangerous Linux capability added (cap_add) — fixable: true (auto-fixer strips dangerous caps!)
    const capAddEntry = getMapEntry(svcMap, 'cap_add', doc);
    if (capAddEntry && isSeq(capAddEntry.valueNode)) {
      for (const capNode of getSeqItems(capAddEntry.valueNode, doc)) {
        const capStr = getScalarString(capNode, doc);
        if (!capStr || !capNode) continue;
        const risk = getCapabilityRisk(capStr);
        if (!risk) continue;

        findings.push(
          createFinding({
            id: 'PG-DC-009',
            severity: risk,
            category: 'security',
            title: 'Dangerous Linux Capability Added (cap_add)',
            message: `Service "${serviceName}" adds dangerous Linux capability \`${normalizeCapabilityName(capStr)}\`.`,
            file,
            location: getNodeLocation(
              capAddEntry.fromMerge ? capAddEntry.posNode : capNode,
              parsed.lineCounter,
              parsed.source,
            ),
            standards: ['CIS-DOCKER-5.3', 'OWASP-CICD-7'],
            remediation: `Remove \`${capStr.trim()}\` from \`cap_add\`.`,
            fixable: true,
            maskedExcerpt: `cap_add: ${capStr.trim()}`,
          }),
        );
      }
    }

    // PG-DC-010: Missing no-new-privileges:true in security_opt
    const secOptEntry = getMapEntry(svcMap, 'security_opt', doc);
    const hasNoNewPrivs =
      secOptEntry !== undefined &&
      isSeq(secOptEntry.valueNode) &&
      getSeqItems(secOptEntry.valueNode, doc).some((n) => {
        const s = getScalarString(n, doc);
        if (!s) return false;
        const compact = s.replace(/\s+/g, '');
        return NO_NEW_PRIVILEGES_ENABLED_RE.test(compact);
      });

    if (!hasNoNewPrivs) {
      findings.push(
        createFinding({
          id: 'PG-DC-010',
          severity: 'high',
          category: 'security',
          title: 'Missing no-new-privileges:true in security_opt',
          message: `Service "${serviceName}" does not enable \`no-new-privileges:true\` in \`security_opt\`.`,
          file,
          location: getNodeLocation(
            secOptEntry?.posNode ?? svcAnchor,
            parsed.lineCounter,
            parsed.source,
          ),
          standards: ['CIS-DOCKER-5.25', 'OWASP-CICD-7'],
          remediation: 'Add `"no-new-privileges:true"` under `security_opt:` to block setuid/setgid privilege escalation.',
          fixable: true,
          maskedExcerpt: 'security_opt missing no-new-privileges:true',
        }),
      );
    }

    // PG-DC-011: Service image uses :latest or untagged (skip build-only services)
    const imageEntry = getMapEntry(svcMap, 'image', doc);
    const imageStr = imageEntry ? getScalarString(imageEntry.valueNode, doc) : undefined;
    if (imageEntry && imageStr !== undefined) {
      const ref = parseImageRef(imageStr);
      if (ref.isLatestOrUntagged) {
        findings.push(
          createFinding({
            id: 'PG-DC-011',
            severity: 'high',
            category: 'security',
            title: 'Service Image Uses :latest or Mutable Untagged Reference',
            message: `Service "${serviceName}" uses mutable or untagged image "${imageStr.trim()}".`,
            file,
            location: getNodeLocation(imageEntry.posNode, parsed.lineCounter, parsed.source),
            standards: ['CIS-DOCKER-4.1', 'OWASP-CICD-3'],
            remediation: 'Pin `image:` to an explicit release tag and immutable `@sha256:...` digest.',
            fixable: false,
            maskedExcerpt: `image: ${imageStr.trim()}`,
          }),
        );
      }
    }

    // PG-DC-012: Service missing memory resource limit
    const memLimitEntry = getMapEntry(svcMap, 'mem_limit', doc);
    const memLimitVal = memLimitEntry
      ? getScalarStringOrNumber(memLimitEntry.valueNode, doc)?.trim()
      : undefined;

    const deployEntry = getMapEntry(svcMap, 'deploy', doc);
    const deployMap = deployEntry ? asYamlMap(deployEntry.valueNode, doc) : null;
    const resourcesEntry = deployMap ? getMapEntry(deployMap, 'resources', doc) : undefined;
    const resourcesMap = resourcesEntry ? asYamlMap(resourcesEntry.valueNode, doc) : null;
    const limitsEntry = resourcesMap ? getMapEntry(resourcesMap, 'limits', doc) : undefined;
    const limitsMap = limitsEntry ? asYamlMap(limitsEntry.valueNode, doc) : null;
    const deployMemVal = limitsMap
      ? getScalarStringOrNumber(getMapEntry(limitsMap, 'memory', doc)?.valueNode, doc)?.trim()
      : undefined;

    const hasMemLimit =
      (memLimitVal !== undefined && memLimitVal.length > 0) ||
      (deployMemVal !== undefined && deployMemVal.length > 0);

    if (!hasMemLimit) {
      findings.push(
        createFinding({
          id: 'PG-DC-012',
          severity: 'medium',
          category: 'cost',
          title: 'Service Missing Memory Resource Limit',
          message: `Service "${serviceName}" omits \`deploy.resources.limits.memory\` and \`mem_limit\`, risking host OOM exhaustion.`,
          file,
          location: getNodeLocation(
            deployEntry?.fromMerge
              ? deployEntry.posNode
              : (limitsEntry?.posNode ?? resourcesEntry?.posNode ?? deployEntry?.posNode ?? svcAnchor),
            parsed.lineCounter,
            parsed.source,
          ),
          standards: ['CIS-DOCKER-5.10', 'FINOPS-IMG-01'],
          remediation: 'Configure `deploy.resources.limits.memory` (e.g. `"512M"`) on every service.',
          fixable: true,
          maskedExcerpt: 'deploy.resources.limits.memory: <missing>',
        }),
      );
    }

    // PG-DC-013: Service runs as root (user missing -> medium; explicit root/0 -> high)
    const userEntry = getMapEntry(svcMap, 'user', doc);
    const userVal = userEntry ? getScalarStringOrNumber(userEntry.valueNode, doc)?.trim() : undefined;
    if (userVal === undefined || userVal.length === 0) {
      findings.push(
        createFinding({
          id: 'PG-DC-013',
          severity: 'medium',
          category: 'security',
          title: 'Service Runs as Root (user Missing or Root)',
          message: `Service "${serviceName}" does not specify a non-root \`user:\` UID/GID.`,
          file,
          location: getNodeLocation(userEntry?.posNode ?? svcAnchor, parsed.lineCounter, parsed.source),
          standards: ['CIS-DOCKER-4.1', 'CIS-DOCKER-5.4'],
          remediation: 'Specify a non-root `user: "10001:10001"` (or image-specific non-root UID) on the service.',
          fixable: false,
          maskedExcerpt: 'user: <missing>',
        }),
      );
    } else if (!userVal.includes('$') && isComposeRootUser(userVal)) {
      findings.push(
        createFinding({
          id: 'PG-DC-013',
          severity: 'high',
          category: 'security',
          title: 'Service Runs as Root (user Missing or Root)',
          message: `Service "${serviceName}" explicitly runs as root (\`user: "${userVal}"\`).`,
          file,
          location: getNodeLocation(userEntry?.posNode ?? svcAnchor, parsed.lineCounter, parsed.source),
          standards: ['CIS-DOCKER-4.1', 'CIS-DOCKER-5.4'],
          remediation: 'Change `user:` to a non-zero UID/GID (e.g., `"10001:10001"`).',
          fixable: false,
          maskedExcerpt: `user: ${userVal}`,
        }),
      );
    }

    // PG-DC-014: Service missing restart policy (explicit restart: "no" is respected, null/empty is flagged!)
    const restartEntry = getMapEntry(svcMap, 'restart', doc);
    const restartStr = restartEntry ? getScalarString(restartEntry.valueNode, doc)?.trim() : undefined;
    const restartBool = restartEntry ? getScalarBool(restartEntry.valueNode, doc) : undefined;
    const restartPolicyEntry = deployMap ? getMapEntry(deployMap, 'restart_policy', doc) : undefined;
    const restartPolicyMap = restartPolicyEntry ? asYamlMap(restartPolicyEntry.valueNode, doc) : null;
    const hasRestart =
      (restartStr !== undefined && restartStr.length > 0) ||
      restartBool === false ||
      restartPolicyMap !== null;

    if (!hasRestart) {
      findings.push(
        createFinding({
          id: 'PG-DC-014',
          severity: 'low',
          category: 'reliability',
          title: 'Service Missing restart Policy',
          message: `Service "${serviceName}" omits \`restart\` and \`deploy.restart_policy\`, preventing automatic recovery after crashes.`,
          file,
          location: getNodeLocation(svcAnchor, parsed.lineCounter, parsed.source),
          standards: ['CIS-DOCKER-5.14'],
          remediation: 'Set `restart: unless-stopped` (or `restart: "no"` explicitly for one-shot init/migration containers).',
          fixable: true,
          maskedExcerpt: 'restart: <missing>',
        }),
      );
    }
  }

  return sortFindingsDeterministically(findings);
}

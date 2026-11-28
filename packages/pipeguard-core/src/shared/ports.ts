/**
 * Canonical sensitive database & admin ports shared 1:1 between
 * PG-DC-005 (Compose analyzer) and PG-07 (Compose auto-fixer).
 */
export const SENSITIVE_COMPOSE_PORTS: ReadonlySet<number> = new Set([
  5432,  // PostgreSQL
  3306,  // MySQL / MariaDB
  6379,  // Redis
  27017, // MongoDB
  9200,  // Elasticsearch HTTP
  9300,  // Elasticsearch Transport
  2375,  // Docker Daemon unencrypted
  2376,  // Docker Daemon TLS
  2379,  // etcd client
  1433,  // SQL Server
  5984,  // CouchDB
  11211, // Memcached
  5672,  // RabbitMQ AMQP
  15672, // RabbitMQ Management
  9042,  // Cassandra CQL
  5050,  // pgAdmin / Mesos
]);

export const DOCKER_DAEMON_PORTS: ReadonlySet<number> = new Set([2375, 2376]);

export function isLoopbackHostIp(ip: string | undefined): boolean {
  if (ip === undefined) return false;
  const trimmed = ip.trim().toLowerCase();
  if (
    trimmed === '127.0.0.1' ||
    trimmed === 'localhost' ||
    trimmed === '::1' ||
    trimmed === '[::1]'
  ) {
    return true;
  }
  return /^127\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(
    trimmed,
  );
}

function isIpv6Unspecified(raw: string): boolean {
  let addr = raw.trim().toLowerCase();
  if (addr.startsWith('[') && addr.endsWith(']')) {
    addr = addr.slice(1, -1);
  }
  if (addr.length === 0 || !/^[0-9a-f:.]+$/.test(addr)) return false;
  if (!addr.includes(':') || addr.includes(':::')) return false;

  // Reject malformed leading/trailing single colons (only `::` is valid at start/end)
  if (addr.startsWith(':') && !addr.startsWith('::')) return false;
  if (addr.endsWith(':') && !addr.endsWith('::')) return false;

  let hasZeroIpv4Tail = false;
  let ipv6Part = addr;
  let targetHextets = 8;

  if (addr.includes('.')) {
    const lastColon = addr.lastIndexOf(':');
    if (lastColon < 0) return false;
    const ipv4Tail = addr.slice(lastColon + 1);
    if (ipv4Tail !== '0.0.0.0') return false;

    hasZeroIpv4Tail = true;
    targetHextets = 6;
    // Preserve `::` if the address ends with `::0.0.0.0`; otherwise take everything before `:0.0.0.0`
    if (lastColon >= 1 && addr[lastColon - 1] === ':') {
      ipv6Part = addr.slice(0, lastColon + 1);
    } else {
      ipv6Part = addr.slice(0, lastColon);
    }
    if (ipv6Part.length === 0 || ipv6Part.includes('.')) return false;
    if (ipv6Part.startsWith(':') && !ipv6Part.startsWith('::')) return false;
    if (ipv6Part.endsWith(':') && !ipv6Part.endsWith('::')) return false;
  }

  const doubleColonParts = ipv6Part.split('::');
  if (doubleColonParts.length > 2) return false;

  let hextets: string[];
  if (doubleColonParts.length === 1) {
    hextets = ipv6Part.split(':');
    if (hextets.length !== targetHextets) return false;
  } else {
    const leftStr = doubleColonParts[0] ?? '';
    const rightStr = doubleColonParts[1] ?? '';
    const left = leftStr.length > 0 ? leftStr.split(':') : [];
    const right = rightStr.length > 0 ? rightStr.split(':') : [];
    if (left.length + right.length >= targetHextets) return false;
    const missing = targetHextets - left.length - right.length;
    hextets = [...left, ...Array<string>(missing).fill('0'), ...right];
  }

  for (const h of hextets) {
    if (!/^[0-9a-f]{1,4}$/.test(h)) return false;
  }

  // Pure unspecified (::, 0:0:0:0:0:0:0:0, 0::0, ::0.0.0.0, 0:0:0:0:0:0:0.0.0.0)
  if (hextets.every((h) => /^0{1,4}$/.test(h))) {
    return true;
  }

  // RFC 4291 IPv4-mapped unspecified (::ffff:0.0.0.0, 0:0:0:0:0:ffff:0.0.0.0, ::ffff:0:0)
  const firstFiveZero = hextets.slice(0, 5).every((h) => /^0{1,4}$/.test(h));
  if (firstFiveZero && hextets[5] === 'ffff') {
    if (hasZeroIpv4Tail) {
      return true;
    }
    if (/^0{1,4}$/.test(hextets[6] ?? '') && /^0{1,4}$/.test(hextets[7] ?? '')) {
      return true;
    }
  }

  return false;
}

export function isWildcardHostIp(ip: string | undefined): boolean {
  if (ip === undefined) return true;
  const trimmed = ip.trim();
  return (
    trimmed === '' ||
    trimmed === '0.0.0.0' ||
    trimmed === '*' ||
    isIpv6Unspecified(trimmed)
  );
}

export interface ParsedShortComposePort {
  hostIp?: string;
  publishedRaw?: string;
  targetRaw: string;
  protocol?: string;
  numericPorts: number[];
  matchedSensitivePorts: number[];
  isWildcard: boolean;
}

/**
 * Splits a string on top-level `:` outside `${...}` variable substitutions.
 */
function splitPortSegments(input: string): string[] {
  const segments: string[] = [];
  let current = '';
  let braceDepth = 0;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i] ?? '';
    const next = input[i + 1] ?? '';

    if (ch === '$' && next === '{') {
      braceDepth += 1;
      current += '${';
      i += 1;
      continue;
    }
    if (ch === '}' && braceDepth > 0) {
      braceDepth -= 1;
      current += ch;
      continue;
    }
    if (ch === ':' && braceDepth === 0) {
      segments.push(current);
      current = '';
      continue;
    }
    current += ch;
  }
  segments.push(current);
  return segments;
}

/**
 * Extracts numeric port(s) from a Compose port spec segment such as:
 * "5432", "5430-5435", "${PG_PORT:-5432}", or "${PG_PORT-5432}".
 */
export function extractNumericPortsFromSegment(segment: string): number[] {
  const trimmed = segment.trim();
  if (trimmed.length === 0) return [];

  // Unwrap ${VAR:-5432} or ${VAR-5432} fallback default port if present
  const envDefaultMatch = /^\$\{[A-Za-z_][A-Za-z0-9_]*:?-(.+)\}$/.exec(trimmed);
  const effective = envDefaultMatch?.[1] !== undefined ? envDefaultMatch[1].trim() : trimmed;

  const singleMatch = /^(\d{1,5})$/.exec(effective);
  if (singleMatch?.[1] !== undefined) {
    const num = Number.parseInt(singleMatch[1], 10);
    if (num >= 1 && num <= 65535) return [num];
    return [];
  }

  const rangeMatch = /^(\d{1,5})-(\d{1,5})$/.exec(effective);
  if (rangeMatch?.[1] !== undefined && rangeMatch[2] !== undefined) {
    const start = Number.parseInt(rangeMatch[1], 10);
    const end = Number.parseInt(rangeMatch[2], 10);
    if (start >= 1 && end <= 65535 && start <= end) {
      // Bound range checks cleanly while always checking sensitive ports within [start, end]
      const ports: number[] = [];
      for (const sensitive of SENSITIVE_COMPOSE_PORTS) {
        if (sensitive >= start && sensitive <= end) {
          ports.push(sensitive);
        }
      }
      if (ports.length > 0) return ports;
      return [start, end];
    }
  }

  return [];
}

export function parseShortComposePort(rawInput: string | number): ParsedShortComposePort | null {
  const raw = String(rawInput).trim();
  if (raw.length === 0) return null;

  let body = raw;
  let protocol: string | undefined;
  const protoMatch = /\/(tcp|udp|sctp)$/i.exec(body);
  if (protoMatch?.[1] !== undefined) {
    protocol = protoMatch[1].toLowerCase();
    body = body.slice(0, protoMatch.index);
  }

  let hostIp: string | undefined;
  let rest = body;

  const ipv6Bracket = /^\[([^\]]+)\]:(.*)$/.exec(body);
  if (ipv6Bracket?.[1] !== undefined && ipv6Bracket[2] !== undefined) {
    hostIp = ipv6Bracket[1];
    rest = ipv6Bracket[2];
  } else if (body.startsWith(':::')) {
    hostIp = '::';
    rest = body.slice(3);
  }

  const segments = splitPortSegments(rest);
  let publishedRaw: string | undefined;
  let targetRaw = '';

  if (hostIp !== undefined) {
    if (segments.length === 1) {
      targetRaw = (segments[0] ?? '').trim();
    } else if (segments.length === 2) {
      publishedRaw = (segments[0] ?? '').trim();
      targetRaw = (segments[1] ?? '').trim();
    } else {
      return null;
    }
  } else if (segments.length === 1) {
    targetRaw = (segments[0] ?? '').trim();
  } else if (segments.length === 2) {
    publishedRaw = (segments[0] ?? '').trim();
    targetRaw = (segments[1] ?? '').trim();
  } else if (segments.length === 3) {
    hostIp = (segments[0] ?? '').trim();
    publishedRaw = (segments[1] ?? '').trim();
    targetRaw = (segments[2] ?? '').trim();
  } else {
    return null;
  }

  if (targetRaw.length === 0) return null;

  const numericSet = new Set<number>();
  if (publishedRaw !== undefined) {
    for (const p of extractNumericPortsFromSegment(publishedRaw)) {
      numericSet.add(p);
    }
  }
  for (const p of extractNumericPortsFromSegment(targetRaw)) {
    numericSet.add(p);
  }

  const numericPorts = Array.from(numericSet);
  const matchedSensitivePorts = numericPorts.filter((p) => SENSITIVE_COMPOSE_PORTS.has(p));

  return {
    ...(hostIp !== undefined ? { hostIp } : {}),
    ...(publishedRaw !== undefined ? { publishedRaw } : {}),
    targetRaw,
    ...(protocol !== undefined ? { protocol } : {}),
    numericPorts,
    matchedSensitivePorts,
    isWildcard: isWildcardHostIp(hostIp),
  };
}

export function formatLoopbackShortComposePort(parsed: ParsedShortComposePort): string {
  const pub = parsed.publishedRaw !== undefined && parsed.publishedRaw.length > 0
    ? parsed.publishedRaw
    : parsed.targetRaw;
  const protoSuffix = parsed.protocol !== undefined ? `/${parsed.protocol}` : '';
  return `127.0.0.1:${pub}:${parsed.targetRaw}${protoSuffix}`;
}

import type { Severity } from '@suite/reporters';

export const CRITICAL_CAPABILITIES: ReadonlySet<string> = new Set([
  'ALL',
  'SYS_ADMIN',
  'SYS_MODULE',
  'SYS_PTRACE',
  'BPF',
  'SYS_RAWIO',
]);

export const HIGH_CAPABILITIES: ReadonlySet<string> = new Set([
  'NET_ADMIN',
  'NET_RAW',
  'DAC_OVERRIDE',
  'DAC_READ_SEARCH',
  'PERFMON',
  'SYS_BOOT',
  'SYS_TIME',
  'SYS_CHROOT',
  'MAC_ADMIN',
  'MAC_OVERRIDE',
  'SETUID',
  'SETGID',
  'MKNOD',
  'FOWNER',
  'LINUX_IMMUTABLE',
  'AUDIT_CONTROL',
]);

export function normalizeCapabilityName(cap: string): string {
  return cap.trim().toUpperCase().replace(/^CAP_/, '');
}

/**
 * Returns `'critical'` or `'high'` for dangerous Linux capabilities,
 * or `null` for benign least-privilege capabilities (e.g. `NET_BIND_SERVICE`, `CHOWN`, `KILL`).
 */
export function getCapabilityRisk(cap: string): Extract<Severity, 'critical' | 'high'> | null {
  const normalized = normalizeCapabilityName(cap);
  if (CRITICAL_CAPABILITIES.has(normalized)) return 'critical';
  if (HIGH_CAPABILITIES.has(normalized)) return 'high';
  return null;
}

export function isDangerousCapability(cap: string): boolean {
  return getCapabilityRisk(cap) !== null;
}

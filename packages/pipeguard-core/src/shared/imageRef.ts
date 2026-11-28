export interface ParsedImageRef {
  raw: string;
  repository: string;
  baseName: string;
  tag?: string;
  digest?: string;
  hasValidDigest: boolean;
  isScratch: boolean;
  isDynamic: boolean;
  isLatestOrUntagged: boolean;
}

const VALID_DIGEST_RE = /^sha(?:256:[0-9a-f]{64}|512:[0-9a-f]{128})$/i;

function stripMatchingQuotes(value: string): string {
  const trimmed = value.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

/**
 * Port-safe & digest-aware container image reference parser.
 * Correctly handles registry host:port (e.g. `registry.internal:5000/team/app:1.2`),
 * digest-only refs (`alpine@sha256:...`), `scratch`, and template/ARG variables.
 */
export function parseImageRef(rawInput: string): ParsedImageRef {
  const raw = stripMatchingQuotes(rawInput);

  if (raw.length === 0) {
    return {
      raw,
      repository: '',
      baseName: '',
      hasValidDigest: false,
      isScratch: false,
      isDynamic: false,
      isLatestOrUntagged: false,
    };
  }

  const isDynamic =
    raw.includes('$') ||
    raw.includes('{{') ||
    raw.includes('}}');

  const isScratch = raw.toLowerCase() === 'scratch';

  const atIdx = raw.indexOf('@');
  const beforeDigest = atIdx >= 0 ? raw.slice(0, atIdx) : raw;
  const digest = atIdx >= 0 ? raw.slice(atIdx + 1).trim() : undefined;
  const hasValidDigest = digest !== undefined && VALID_DIGEST_RE.test(digest);

  const lastSlash = beforeDigest.lastIndexOf('/');
  const colonIdx = beforeDigest.indexOf(':', lastSlash + 1);
  const repository = colonIdx >= 0 ? beforeDigest.slice(0, colonIdx) : beforeDigest;
  const rawTag = colonIdx >= 0 ? beforeDigest.slice(colonIdx + 1).trim() : undefined;
  const tag = rawTag !== undefined && rawTag.length > 0 ? rawTag : undefined;

  const repoSlash = repository.lastIndexOf('/');
  const baseName = (repoSlash >= 0 ? repository.slice(repoSlash + 1) : repository).toLowerCase();

  const isLatestOrUntagged =
    !isScratch &&
    !isDynamic &&
    !hasValidDigest &&
    (tag === undefined || tag.toLowerCase() === 'latest');

  return {
    raw,
    repository,
    baseName,
    ...(tag !== undefined ? { tag } : {}),
    ...(digest !== undefined ? { digest } : {}),
    hasValidDigest,
    isScratch,
    isDynamic,
    isLatestOrUntagged,
  };
}

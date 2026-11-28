export class CliUsageError extends Error {
  readonly exitCode = 2;

  constructor(message: string) {
    super(message);
    this.name = 'CliUsageError';
  }
}

export interface FlagSchema {
  readonly booleanFlags: ReadonlySet<string>;
  readonly valueFlags: ReadonlySet<string>;
}

export interface ParsedArgs {
  readonly flags: Map<string, string | boolean>;
  readonly positionals: string[];
}

export function parseArgv(argv: readonly string[], schema: FlagSchema): ParsedArgs {
  const flags = new Map<string, string | boolean>();
  const positionals: string[] = [];
  let stopFlags = false;

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === undefined) continue;

    if (stopFlags) {
      positionals.push(token);
      continue;
    }
    if (token === '--') {
      stopFlags = true;
      continue;
    }
    if (token === '-h') {
      flags.set('help', true);
      continue;
    }
    if (token === '-v') {
      flags.set('version', true);
      continue;
    }
    if (token.startsWith('--')) {
      const eqIdx = token.indexOf('=');
      const name = eqIdx >= 0 ? token.slice(2, eqIdx) : token.slice(2);
      const inlineValue = eqIdx >= 0 ? token.slice(eqIdx + 1) : undefined;

      if (schema.booleanFlags.has(name)) {
        if (inlineValue !== undefined) {
          if (inlineValue === 'true' || inlineValue === '1') {
            flags.set(name, true);
          } else if (inlineValue === 'false' || inlineValue === '0') {
            flags.set(name, false);
          } else {
            throw new CliUsageError(`Flag --${name} does not accept value "${inlineValue}".`);
          }
        } else {
          flags.set(name, true);
        }
        continue;
      }

      if (schema.valueFlags.has(name)) {
        if (inlineValue !== undefined) {
          flags.set(name, inlineValue);
        } else {
          const next = argv[i + 1];
          if (next === undefined || (next.startsWith('--') && next.length > 2 && !/^-?\d/.test(next))) {
            throw new CliUsageError(`Flag --${name} requires a value.`);
          }
          flags.set(name, next);
          i += 1;
        }
        continue;
      }

      throw new CliUsageError(`Unknown flag: --${name}`);
    }

    if (token.startsWith('-') && token.length > 1) {
      throw new CliUsageError(`Unknown flag: ${token}`);
    }

    positionals.push(token);
  }

  return { flags, positionals };
}

export function getStringFlag(flags: ReadonlyMap<string, string | boolean>, name: string): string | undefined {
  const v = flags.get(name);
  return typeof v === 'string' ? v : undefined;
}

export function getBooleanFlag(flags: ReadonlyMap<string, string | boolean>, name: string): boolean {
  return flags.get(name) === true;
}

export function parseNonNegativeNumberFlag(
  flags: ReadonlyMap<string, string | boolean>,
  name: string,
): number | undefined {
  const raw = getStringFlag(flags, name);
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || !/^-?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?$/i.test(trimmed)) {
    throw new CliUsageError(`Invalid numeric value for --${name}: "${raw}"`);
  }
  const num = Number(trimmed);
  if (!Number.isFinite(num) || num < 0) {
    throw new CliUsageError(`Flag --${name} must be a non-negative finite number (got "${raw}").`);
  }
  return num;
}

export function validateEnumFlag<T extends string>(
  raw: string | undefined,
  allowed: readonly T[],
  fallback: T,
  flagName: string,
): T {
  if (raw === undefined) return fallback;
  const normalized = raw.trim().toLowerCase();
  if ((allowed as readonly string[]).includes(normalized)) {
    return normalized as T;
  }
  throw new CliUsageError(
    `Invalid value for --${flagName}: "${raw}". Expected one of: ${allowed.join(', ')}.`,
  );
}

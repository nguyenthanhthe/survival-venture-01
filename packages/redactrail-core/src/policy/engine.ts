import type { Severity } from '@suite/reporters';
import { normalizeTypeLabel } from '../redaction/placeholders.js';
import { matchGlob, matchPathGlob } from './glob.js';
import { checkRegexSafety } from './redosGuard.js';
import { MAX_POLICY_DEPTH, parseYamlOrJsonPolicyDocument, type YamlNode } from './yamlParser.js';
import type {
  CompiledCustomRule,
  CompiledPolicy,
  CustomPolicyRule,
  FindingCategory,
  PolicyValidationError,
  PolicyParseResult,
  PolicyValidationResult,
  RawCandidate,
  RedacTrailPolicy,
} from '../types.js';

const MAX_CUSTOM_RULES = 100;
const MAX_ALLOWLIST_ENTRIES = 500;
const MAX_GLOB_LENGTH = 256;

const ALLOWED_TOP_KEYS = new Set([
  'version',
  'customRules',
  'allowlist',
  'severityOverrides',
  'entropy',
  'disabledCategories',
  'failClosed',
]);

const ALLOWED_ALLOWLIST_KEYS = new Set(['values', 'patterns', 'domains', 'ruleIds', 'paths']);
const ALLOWED_ENTROPY_KEYS = new Set(['enabled', 'threshold', 'minLength']);
const ALLOWED_RULE_KEYS = new Set([
  'id',
  'name',
  'pattern',
  'flags',
  'severity',
  'category',
  'tokenType',
  'standards',
  'remediation',
  'captureGroup',
]);

const VALID_SEVERITIES: ReadonlySet<string> = new Set(['critical', 'high', 'medium', 'low', 'info']);
const VALID_CATEGORIES: ReadonlySet<string> = new Set(['secret', 'pii', 'entropy', 'custom', 'har']);
const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);
const RULE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$/;
const TOKEN_TYPE_RE = /^[A-Z0-9_]{2,48}$/;

const DEFAULT_CUSTOM_STANDARDS: readonly string[] = Object.freeze([
  'NIST-800-53-SC-28',
  'SOC2-CC6.1',
  'GDPR-Art-32',
  'ISO-27001-A.8.11',
]);

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function loc(node?: YamlNode): { line?: number; column?: number } {
  return node ? { line: node.line, column: node.column } : {};
}

function validateAst(rootNode: YamlNode): PolicyValidationResult {
  const errors: PolicyValidationError[] = [];
  const raw = rootNode.value;

  if (!isPlainObject(raw)) {
    errors.push({
      code: 'SCHEMA_ERROR',
      path: '',
      message: 'Policy root must be a YAML mapping / JSON object.',
      ...loc(rootNode),
    });
    return { valid: false, errors };
  }

  const entriesMap = rootNode.entries;
  const getFieldNode = (key: string): YamlNode | undefined => entriesMap?.get(key)?.node;

  for (const key of Object.keys(raw)) {
    if (FORBIDDEN_KEYS.has(key)) {
      errors.push({
        code: 'PROTOTYPE_KEY',
        path: key,
        message: `Forbidden prototype key "${key}".`,
        ...loc(getFieldNode(key)),
      });
      continue;
    }
    if (!ALLOWED_TOP_KEYS.has(key)) {
      const entryLoc = entriesMap?.get(key);
      errors.push({
        code: 'SCHEMA_ERROR',
        path: key,
        message: `Unknown top-level policy key "${key}".`,
        line: entryLoc?.keyLine ?? rootNode.line,
        column: entryLoc?.keyColumn ?? rootNode.column,
      });
    }
  }

  const normalizedPolicy: RedacTrailPolicy = {};

  // version
  if (Object.prototype.hasOwnProperty.call(raw, 'version') && raw['version'] !== undefined) {
    if (raw['version'] !== 1) {
      errors.push({
        code: 'SCHEMA_ERROR',
        path: 'version',
        message: 'Policy version must be 1.',
        ...loc(getFieldNode('version')),
      });
    } else {
      normalizedPolicy.version = 1;
    }
  } else {
    normalizedPolicy.version = 1;
  }

  // failClosed
  let failClosed = false;
  if (Object.prototype.hasOwnProperty.call(raw, 'failClosed') && raw['failClosed'] !== undefined) {
    if (typeof raw['failClosed'] !== 'boolean') {
      errors.push({
        code: 'SCHEMA_ERROR',
        path: 'failClosed',
        message: 'failClosed must be a boolean.',
        ...loc(getFieldNode('failClosed')),
      });
    } else {
      failClosed = raw['failClosed'];
      normalizedPolicy.failClosed = failClosed;
    }
  }

  // entropy
  const entropyOut: { enabled?: boolean; threshold?: number; minLength?: number } = {};
  if (Object.prototype.hasOwnProperty.call(raw, 'entropy') && raw['entropy'] !== undefined && raw['entropy'] !== null) {
    const entNode = getFieldNode('entropy');
    const ent = raw['entropy'];
    if (!isPlainObject(ent)) {
      errors.push({
        code: 'SCHEMA_ERROR',
        path: 'entropy',
        message: 'entropy must be an object.',
        ...loc(entNode),
      });
    } else {
      for (const k of Object.keys(ent)) {
        if (!ALLOWED_ENTROPY_KEYS.has(k)) {
          errors.push({
            code: 'SCHEMA_ERROR',
            path: `entropy.${k}`,
            message: `Unknown entropy key "${k}".`,
            ...loc(entNode?.entries?.get(k)?.node ?? entNode),
          });
        }
      }
      if (ent['enabled'] !== undefined) {
        if (typeof ent['enabled'] !== 'boolean') {
          errors.push({
            code: 'SCHEMA_ERROR',
            path: 'entropy.enabled',
            message: 'entropy.enabled must be a boolean.',
            ...loc(entNode?.entries?.get('enabled')?.node ?? entNode),
          });
        } else {
          entropyOut.enabled = ent['enabled'];
        }
      }
      if (ent['threshold'] !== undefined) {
        if (typeof ent['threshold'] !== 'number' || !Number.isFinite(ent['threshold']) || ent['threshold'] < 1.0 || ent['threshold'] > 8.0) {
          errors.push({
            code: 'SCHEMA_ERROR',
            path: 'entropy.threshold',
            message: 'entropy.threshold must be a finite number between 1.0 and 8.0.',
            ...loc(entNode?.entries?.get('threshold')?.node ?? entNode),
          });
        } else {
          entropyOut.threshold = ent['threshold'];
        }
      }
      if (ent['minLength'] !== undefined) {
        if (typeof ent['minLength'] !== 'number' || !Number.isInteger(ent['minLength']) || ent['minLength'] < 8 || ent['minLength'] > 256) {
          errors.push({
            code: 'SCHEMA_ERROR',
            path: 'entropy.minLength',
            message: 'entropy.minLength must be an integer between 8 and 256.',
            ...loc(entNode?.entries?.get('minLength')?.node ?? entNode),
          });
        } else {
          entropyOut.minLength = ent['minLength'];
        }
      }
      normalizedPolicy.entropy = { ...entropyOut };
    }
  }

  // disabledCategories
  const disabledCategories = new Set<FindingCategory>();
  if (Object.prototype.hasOwnProperty.call(raw, 'disabledCategories') && raw['disabledCategories'] !== undefined && raw['disabledCategories'] !== null) {
    const dcNode = getFieldNode('disabledCategories');
    const dc = raw['disabledCategories'];
    if (!Array.isArray(dc)) {
      errors.push({
        code: 'SCHEMA_ERROR',
        path: 'disabledCategories',
        message: 'disabledCategories must be an array.',
        ...loc(dcNode),
      });
    } else {
      const catList: FindingCategory[] = [];
      for (let i = 0; i < dc.length; i += 1) {
        const item = dc[i];
        const itemNode = dcNode?.items?.[i] ?? dcNode;
        if (typeof item !== 'string' || !VALID_CATEGORIES.has(item)) {
          errors.push({
            code: 'SCHEMA_ERROR',
            path: `disabledCategories[${i}]`,
            message: `Invalid category "${String(item)}". Expected one of: secret, pii, entropy, custom, har.`,
            ...loc(itemNode),
          });
        } else {
          const cat = item as FindingCategory;
          if (!disabledCategories.has(cat)) {
            disabledCategories.add(cat);
            catList.push(cat);
          }
        }
      }
      normalizedPolicy.disabledCategories = catList;
    }
  }

  // severityOverrides
  const severityOverridesMap = new Map<string, Severity>();
  if (Object.prototype.hasOwnProperty.call(raw, 'severityOverrides') && raw['severityOverrides'] !== undefined && raw['severityOverrides'] !== null) {
    const soNode = getFieldNode('severityOverrides');
    const so = raw['severityOverrides'];
    if (!isPlainObject(so)) {
      errors.push({
        code: 'SCHEMA_ERROR',
        path: 'severityOverrides',
        message: 'severityOverrides must be an object mapping ruleId to severity.',
        ...loc(soNode),
      });
    } else {
      const outOverrides: Record<string, Severity> = {};
      for (const ruleKey of Object.keys(so)) {
        if (FORBIDDEN_KEYS.has(ruleKey)) {
          errors.push({
            code: 'PROTOTYPE_KEY',
            path: `severityOverrides.${ruleKey}`,
            message: `Forbidden prototype key "${ruleKey}".`,
            ...loc(soNode?.entries?.get(ruleKey)?.node ?? soNode),
          });
          continue;
        }
        const sev = so[ruleKey];
        if (typeof sev !== 'string' || !VALID_SEVERITIES.has(sev)) {
          errors.push({
            code: 'SCHEMA_ERROR',
            path: `severityOverrides.${ruleKey}`,
            message: `Invalid severity "${String(sev)}". Expected critical, high, medium, low, or info.`,
            ...loc(soNode?.entries?.get(ruleKey)?.node ?? soNode),
          });
        } else {
          severityOverridesMap.set(ruleKey, sev as Severity);
          outOverrides[ruleKey] = sev as Severity;
        }
      }
      normalizedPolicy.severityOverrides = outOverrides;
    }
  }

  // allowlist
  const allowlistValues = new Set<string>();
  const allowlistPatterns: string[] = [];
  const allowlistDomains: string[] = [];
  const allowlistRuleIds = new Set<string>();
  const allowlistPaths: string[] = [];

  if (Object.prototype.hasOwnProperty.call(raw, 'allowlist') && raw['allowlist'] !== undefined && raw['allowlist'] !== null) {
    const alNode = getFieldNode('allowlist');
    const al = raw['allowlist'];
    if (Array.isArray(al)) {
      if (al.length > MAX_ALLOWLIST_ENTRIES) {
        errors.push({
          code: 'LIMIT_EXCEEDED',
          path: 'allowlist',
          message: `allowlist exceeds limit of ${MAX_ALLOWLIST_ENTRIES} entries.`,
          ...loc(alNode),
        });
      } else {
        const pats: string[] = [];
        for (let i = 0; i < al.length; i += 1) {
          const entry = al[i];
          const itemNode = alNode?.items?.[i] ?? alNode;
          if (typeof entry !== 'string' || entry.length === 0) {
            errors.push({
              code: 'SCHEMA_ERROR',
              path: `allowlist[${i}]`,
              message: `allowlist[${i}] must be a non-empty string.`,
              ...loc(itemNode),
            });
            continue;
          }
          if (entry.length > MAX_GLOB_LENGTH) {
            errors.push({
              code: 'INVALID_GLOB',
              path: `allowlist[${i}]`,
              message: `Glob pattern exceeds ${MAX_GLOB_LENGTH} characters.`,
              ...loc(itemNode),
            });
            continue;
          }
          pats.push(entry);
        }
        allowlistPatterns.push(...pats);
        normalizedPolicy.allowlist = { patterns: pats };
      }
    } else if (!isPlainObject(al)) {
      errors.push({
        code: 'SCHEMA_ERROR',
        path: 'allowlist',
        message: 'allowlist must be an object or an array of glob pattern strings.',
        ...loc(alNode),
      });
    } else {
      for (const k of Object.keys(al)) {
        if (!ALLOWED_ALLOWLIST_KEYS.has(k)) {
          errors.push({
            code: 'SCHEMA_ERROR',
            path: `allowlist.${k}`,
            message: `Unknown allowlist key "${k}".`,
            ...loc(alNode?.entries?.get(k)?.node ?? alNode),
          });
        }
      }

      const validateStringList = (
        field: 'values' | 'patterns' | 'domains' | 'ruleIds' | 'paths',
        isGlob: boolean,
      ): string[] | undefined => {
        const val = al[field];
        if (val === undefined || val === null) return undefined;
        const fieldNode = alNode?.entries?.get(field)?.node ?? alNode;
        if (!Array.isArray(val)) {
          errors.push({
            code: 'SCHEMA_ERROR',
            path: `allowlist.${field}`,
            message: `allowlist.${field} must be an array of strings.`,
            ...loc(fieldNode),
          });
          return undefined;
        }
        if (val.length > MAX_ALLOWLIST_ENTRIES) {
          errors.push({
            code: 'LIMIT_EXCEEDED',
            path: `allowlist.${field}`,
            message: `allowlist.${field} exceeds limit of ${MAX_ALLOWLIST_ENTRIES} entries.`,
            ...loc(fieldNode),
          });
          return undefined;
        }
        const out: string[] = [];
        for (let i = 0; i < val.length; i += 1) {
          const entry = val[i];
          const itemNode = fieldNode?.items?.[i] ?? fieldNode;
          if (typeof entry !== 'string' || entry.length === 0) {
            errors.push({
              code: 'SCHEMA_ERROR',
              path: `allowlist.${field}[${i}]`,
              message: `allowlist.${field}[${i}] must be a non-empty string.`,
              ...loc(itemNode),
            });
            continue;
          }
          if (isGlob && entry.length > MAX_GLOB_LENGTH) {
            errors.push({
              code: 'INVALID_GLOB',
              path: `allowlist.${field}[${i}]`,
              message: `Glob pattern exceeds ${MAX_GLOB_LENGTH} characters.`,
              ...loc(itemNode),
            });
            continue;
          }
          out.push(entry);
        }
        return out;
      };

      const vals = validateStringList('values', false);
      const pats = validateStringList('patterns', true);
      const doms = validateStringList('domains', false);
      const rids = validateStringList('ruleIds', false);
      const pths = validateStringList('paths', true);

      const normAl: NonNullable<RedacTrailPolicy['allowlist']> = {};
      if (vals) {
        normAl.values = vals;
        for (const v of vals) allowlistValues.add(v);
      }
      if (pats) {
        normAl.patterns = pats;
        allowlistPatterns.push(...pats);
      }
      if (doms) {
        normAl.domains = doms.map((d) => d.trim().toLowerCase().replace(/^\./, ''));
        allowlistDomains.push(...normAl.domains);
      }
      if (rids) {
        normAl.ruleIds = rids;
        for (const r of rids) allowlistRuleIds.add(r);
      }
      if (pths) {
        normAl.paths = pths;
        allowlistPaths.push(...pths);
      }
      normalizedPolicy.allowlist = normAl;
    }
  }

  // customRules
  const compiledRules: CompiledCustomRule[] = [];
  if (Object.prototype.hasOwnProperty.call(raw, 'customRules') && raw['customRules'] !== undefined && raw['customRules'] !== null) {
    const crNode = getFieldNode('customRules');
    const cr = raw['customRules'];
    if (!Array.isArray(cr)) {
      errors.push({
        code: 'SCHEMA_ERROR',
        path: 'customRules',
        message: 'customRules must be an array.',
        ...loc(crNode),
      });
    } else if (cr.length > MAX_CUSTOM_RULES) {
      errors.push({
        code: 'LIMIT_EXCEEDED',
        path: 'customRules',
        message: `customRules exceeds maximum of ${MAX_CUSTOM_RULES} rules.`,
        ...loc(crNode),
      });
    } else {
      const seenRuleIds = new Set<string>();
      const normRules: CustomPolicyRule[] = [];

      for (let i = 0; i < cr.length; i += 1) {
        const item = cr[i];
        const ruleNode = crNode?.items?.[i] ?? crNode;
        const basePath = `customRules[${i}]`;
        if (!isPlainObject(item)) {
          errors.push({
            code: 'SCHEMA_ERROR',
            path: basePath,
            message: 'Each custom rule must be an object.',
            ...loc(ruleNode),
          });
          continue;
        }

        for (const k of Object.keys(item)) {
          if (FORBIDDEN_KEYS.has(k)) {
            errors.push({
              code: 'PROTOTYPE_KEY',
              path: `${basePath}.${k}`,
              message: `Forbidden prototype key "${k}".`,
              ...loc(ruleNode?.entries?.get(k)?.node ?? ruleNode),
            });
          } else if (!ALLOWED_RULE_KEYS.has(k)) {
            errors.push({
              code: 'SCHEMA_ERROR',
              path: `${basePath}.${k}`,
              message: `Unknown custom rule key "${k}".`,
              ...loc(ruleNode?.entries?.get(k)?.node ?? ruleNode),
            });
          }
        }

        const id = item['id'];
        const name = item['name'];
        const pattern = item['pattern'];
        const flags = item['flags'] === undefined ? '' : item['flags'];
        const severity = item['severity'] === undefined ? 'high' : item['severity'];
        const category = item['category'] === undefined ? 'custom' : item['category'];
        const tokenTypeRaw = item['tokenType'];
        const captureGroup = item['captureGroup'] === undefined ? 0 : item['captureGroup'];
        const remediation =
          item['remediation'] === undefined
            ? 'Remove or redact sensitive data matching custom policy rule.'
            : item['remediation'];
        const standardsRaw = item['standards'];

        let ruleValid = true;

        if (typeof id !== 'string' || !RULE_ID_RE.test(id)) {
          errors.push({
            code: 'SCHEMA_ERROR',
            path: `${basePath}.id`,
            message: 'Rule id must match /^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$/.',
            ...loc(ruleNode?.entries?.get('id')?.node ?? ruleNode),
          });
          ruleValid = false;
        } else if (seenRuleIds.has(id)) {
          errors.push({
            code: 'SCHEMA_ERROR',
            path: `${basePath}.id`,
            message: `Duplicate custom rule id "${id}".`,
            ...loc(ruleNode?.entries?.get('id')?.node ?? ruleNode),
          });
          ruleValid = false;
        } else {
          seenRuleIds.add(id);
        }

        if (typeof name !== 'string' || name.trim().length === 0 || name.length > 120) {
          errors.push({
            code: 'SCHEMA_ERROR',
            path: `${basePath}.name`,
            message: 'Rule name must be a non-empty string (<= 120 chars).',
            ...loc(ruleNode?.entries?.get('name')?.node ?? ruleNode),
          });
          ruleValid = false;
        }

        if (typeof flags !== 'string') {
          errors.push({
            code: 'INVALID_REGEX',
            path: `${basePath}.flags`,
            message: 'Rule flags must be a string.',
            ...loc(ruleNode?.entries?.get('flags')?.node ?? ruleNode),
          });
          ruleValid = false;
        }

        let capturingGroups = 0;
        if (typeof pattern !== 'string' || pattern.length === 0) {
          errors.push({
            code: 'INVALID_REGEX',
            path: `${basePath}.pattern`,
            message: 'Rule pattern must be a non-empty regex string.',
            ...loc(ruleNode?.entries?.get('pattern')?.node ?? ruleNode),
          });
          ruleValid = false;
        } else if (typeof flags === 'string') {
          const safety = checkRegexSafety(pattern, flags);
          if (!safety.safe) {
            errors.push({
              code: safety.code ?? 'REDOS_UNSAFE',
              path: `${basePath}.pattern`,
              message: safety.reason ?? 'Unsafe or invalid regular expression.',
              ...loc(ruleNode?.entries?.get('pattern')?.node ?? ruleNode),
            });
            ruleValid = false;
          } else {
            capturingGroups = safety.capturingGroups ?? 0;
          }
        }

        if (typeof severity !== 'string' || !VALID_SEVERITIES.has(severity)) {
          errors.push({
            code: 'SCHEMA_ERROR',
            path: `${basePath}.severity`,
            message: `Invalid severity "${String(severity)}".`,
            ...loc(ruleNode?.entries?.get('severity')?.node ?? ruleNode),
          });
          ruleValid = false;
        }

        if (typeof category !== 'string' || !VALID_CATEGORIES.has(category)) {
          errors.push({
            code: 'SCHEMA_ERROR',
            path: `${basePath}.category`,
            message: `Invalid category "${String(category)}".`,
            ...loc(ruleNode?.entries?.get('category')?.node ?? ruleNode),
          });
          ruleValid = false;
        }

        let resolvedType = '';
        if (tokenTypeRaw !== undefined) {
          if (typeof tokenTypeRaw !== 'string' || !TOKEN_TYPE_RE.test(tokenTypeRaw)) {
            errors.push({
              code: 'SCHEMA_ERROR',
              path: `${basePath}.tokenType`,
              message: 'tokenType must match /^[A-Z0-9_]{2,48}$/.',
              ...loc(ruleNode?.entries?.get('tokenType')?.node ?? ruleNode),
            });
            ruleValid = false;
          } else {
            resolvedType = normalizeTypeLabel(tokenTypeRaw);
          }
        } else if (typeof id === 'string') {
          resolvedType = normalizeTypeLabel(id);
        }

        if (typeof captureGroup !== 'number' || !Number.isInteger(captureGroup) || captureGroup < 0 || captureGroup > capturingGroups) {
          errors.push({
            code: 'SCHEMA_ERROR',
            path: `${basePath}.captureGroup`,
            message: `captureGroup must be an integer between 0 and ${capturingGroups}.`,
            ...loc(ruleNode?.entries?.get('captureGroup')?.node ?? ruleNode),
          });
          ruleValid = false;
        }

        if (typeof remediation !== 'string' || remediation.trim().length === 0) {
          errors.push({
            code: 'SCHEMA_ERROR',
            path: `${basePath}.remediation`,
            message: 'remediation must be a non-empty string.',
            ...loc(ruleNode?.entries?.get('remediation')?.node ?? ruleNode),
          });
          ruleValid = false;
        }

        let standards: string[] = [...DEFAULT_CUSTOM_STANDARDS];
        if (standardsRaw !== undefined) {
          if (!Array.isArray(standardsRaw) || standardsRaw.some((s) => typeof s !== 'string' || s.trim().length === 0)) {
            errors.push({
              code: 'SCHEMA_ERROR',
              path: `${basePath}.standards`,
              message: 'standards must be an array of non-empty strings.',
              ...loc(ruleNode?.entries?.get('standards')?.node ?? ruleNode),
            });
            ruleValid = false;
          } else {
            standards = standardsRaw as string[];
          }
        }

        if (
          ruleValid &&
          typeof id === 'string' &&
          typeof name === 'string' &&
          typeof pattern === 'string' &&
          typeof flags === 'string' &&
          typeof severity === 'string' &&
          typeof category === 'string' &&
          typeof captureGroup === 'number' &&
          typeof remediation === 'string'
        ) {
          const normRule: CustomPolicyRule = {
            id,
            name: name.trim(),
            pattern,
            severity: severity as Severity,
            category: category as FindingCategory,
            tokenType: resolvedType,
            standards,
            remediation: remediation.trim(),
            captureGroup,
          };
          if (flags.length > 0) normRule.flags = flags;
          normRules.push(normRule);

          const effectiveFlags = flags.includes('g') ? flags : `${flags}g`;
          compiledRules.push({
            id,
            name: name.trim(),
            type: resolvedType,
            category: category as FindingCategory,
            severity: severity as Severity,
            standards,
            remediation: remediation.trim(),
            source: pattern,
            flags: effectiveFlags,
            captureGroup,
          });
        }
      }

      normalizedPolicy.customRules = normRules;
    }
  }

  if (errors.length > 0) {
    return { valid: false, errors };
  }

  const compiled: CompiledPolicy = {
    __compiled: true,
    policy: normalizedPolicy,
    customRules: compiledRules,
    allowlistValues,
    allowlistPatterns,
    allowlistDomains,
    allowlistRuleIds,
    allowlistPaths,
    severityOverrides: severityOverridesMap,
    disabledCategories,
    entropy: entropyOut,
    failClosed,
  };

  return {
    valid: true,
    policy: normalizedPolicy,
    compiled,
    errors: [],
  };
}

const MAX_SYNTHETIC_NODES = 10_000;

class PolicyBuildLimitError extends Error {
  constructor(
    message: string,
    readonly path: string,
  ) {
    super(message);
    this.name = 'PolicyBuildLimitError';
  }
}

function buildSyntheticNode(
  val: unknown,
  depth = 1,
  ancestors = new WeakSet<object>(),
  path = '',
  state = { nodes: 0 },
): YamlNode {
  state.nodes += 1;
  if (state.nodes > MAX_SYNTHETIC_NODES) {
    throw new PolicyBuildLimitError(
      `Policy object exceeds maximum node limit of ${MAX_SYNTHETIC_NODES}.`,
      path,
    );
  }
  if (depth > MAX_POLICY_DEPTH) {
    throw new PolicyBuildLimitError(
      `Policy nesting depth exceeds maximum of ${MAX_POLICY_DEPTH}.`,
      path,
    );
  }
  if (Array.isArray(val)) {
    if (ancestors.has(val)) {
      throw new PolicyBuildLimitError('Circular reference detected in policy object.', path);
    }
    ancestors.add(val);
    const items = val.map((item, idx) =>
      buildSyntheticNode(item, depth + 1, ancestors, `${path}[${idx}]`, state),
    );
    ancestors.delete(val);
    return { value: val, items, line: 1, column: 1 };
  }
  if (isPlainObject(val)) {
    if (ancestors.has(val)) {
      throw new PolicyBuildLimitError('Circular reference detected in policy object.', path);
    }
    ancestors.add(val);
    const entries = new Map<string, { keyLine: number; keyColumn: number; node: YamlNode }>();
    for (const k of Object.keys(val)) {
      const childPath = path ? `${path}.${k}` : k;
      entries.set(k, {
        keyLine: 1,
        keyColumn: 1,
        node: buildSyntheticNode(val[k], depth + 1, ancestors, childPath, state),
      });
    }
    ancestors.delete(val);
    return { value: val, entries, line: 1, column: 1 };
  }
  return { value: val, line: 1, column: 1 };
}

/**
 * Parses and validates a `.redactrail.yml` or `.redactrail.json` policy string.
 */
export function parsePolicy(rawText: string): PolicyParseResult {
  const parsed = parseYamlOrJsonPolicyDocument(rawText);
  if (!parsed.ok || !parsed.root) {
    return { ok: false, errors: parsed.errors };
  }
  const validated = validateAst(parsed.root);
  if (!validated.valid || !validated.policy || !validated.compiled) {
    return { ok: false, errors: validated.errors };
  }
  return {
    ok: true,
    policy: validated.policy,
    compiled: validated.compiled,
    errors: [],
  };
}

/**
 * Validates and compiles an in-memory RedacTrailPolicy object.
 */
export function validatePolicy(policy: unknown): PolicyValidationResult {
  try {
    return validateAst(buildSyntheticNode(policy));
  } catch (err) {
    if (err instanceof PolicyBuildLimitError) {
      return {
        valid: false,
        errors: [
          {
            code: 'LIMIT_EXCEEDED',
            path: err.path,
            message: err.message,
            line: 1,
            column: 1,
          },
        ],
      };
    }
    throw err;
  }
}

export function isCompiledPolicy(value: unknown): value is CompiledPolicy {
  return isPlainObject(value) && value['__compiled'] === true;
}

/**
 * Checks whether an entire file path is allowlisted by `policy.allowlist.paths`.
 */
export function isFileAllowlisted(fileName: string, compiled?: CompiledPolicy): boolean {
  if (!compiled || compiled.allowlistPaths.length === 0) return false;
  for (let i = 0; i < compiled.allowlistPaths.length; i += 1) {
    const glob = compiled.allowlistPaths[i];
    if (glob && matchPathGlob(glob, fileName)) {
      return true;
    }
  }
  return false;
}

function extractDomainFromCandidate(candidate: RawCandidate): string | null {
  const val = candidate.rawValue.trim();
  if (candidate.type === 'EMAIL') {
    const at = val.lastIndexOf('@');
    if (at > 0 && at < val.length - 1) {
      return val.slice(at + 1).toLowerCase();
    }
    return null;
  }
  if (
    candidate.type === 'DB_URI' ||
    candidate.type === 'HTTP_AUTH_URI' ||
    candidate.type === 'SLACK_WEBHOOK_URL' ||
    candidate.type === 'DISCORD_WEBHOOK_URL' ||
    candidate.type === 'CLOUDINARY_URL'
  ) {
    const schemeEnd = val.indexOf('://');
    if (schemeEnd < 0) return null;
    const afterScheme = val.slice(schemeEnd + 3);
    const slashIdx = afterScheme.search(/[/?#]/);
    const authority = slashIdx >= 0 ? afterScheme.slice(0, slashIdx) : afterScheme;
    const atIdx = authority.lastIndexOf('@');
    const hostPort = atIdx >= 0 ? authority.slice(atIdx + 1) : authority;
    if (hostPort.startsWith('[')) {
      const close = hostPort.indexOf(']');
      return close > 0 ? hostPort.slice(1, close).toLowerCase() : null;
    }
    const colon = hostPort.indexOf(':');
    return (colon >= 0 ? hostPort.slice(0, colon) : hostPort).toLowerCase();
  }
  return null;
}

/**
 * Evaluates policy allowlist rules AFTER overlap resolution so allowlisting a provider rule
 * or value never lets lower-priority entropy heuristics resurrect the suppressed finding!
 */
export function isCandidateAllowlisted(candidate: RawCandidate, compiled?: CompiledPolicy): boolean {
  if (!compiled) return false;
  if (compiled.allowlistRuleIds.has(candidate.ruleId)) {
    return true;
  }
  if (compiled.allowlistValues.has(candidate.rawValue)) {
    return true;
  }
  for (let i = 0; i < compiled.allowlistPatterns.length; i += 1) {
    const pat = compiled.allowlistPatterns[i];
    if (pat && matchGlob(pat, candidate.rawValue, false)) {
      return true;
    }
  }
  if (compiled.allowlistDomains.length > 0) {
    const host = extractDomainFromCandidate(candidate);
    if (host) {
      for (let i = 0; i < compiled.allowlistDomains.length; i += 1) {
        const domain = compiled.allowlistDomains[i];
        if (!domain) continue;
        if (host === domain || host.endsWith(`.${domain}`)) {
          return true;
        }
      }
    }
  }
  return false;
}

/**
 * Applies `policy.severityOverrides` (checking `ruleId` first, then `type` if present).
 */
export function applySeverityOverride(candidate: RawCandidate, compiled?: CompiledPolicy): RawCandidate {
  if (!compiled || compiled.severityOverrides.size === 0) return candidate;
  const override =
    compiled.severityOverrides.get(candidate.ruleId) ??
    compiled.severityOverrides.get(candidate.ruleId.toLowerCase()) ??
    compiled.severityOverrides.get(candidate.type) ??
    compiled.severityOverrides.get(candidate.type.toLowerCase()) ??
    compiled.severityOverrides.get(candidate.type.toUpperCase());
  if (override && override !== candidate.severity) {
    return { ...candidate, severity: override };
  }
  return candidate;
}

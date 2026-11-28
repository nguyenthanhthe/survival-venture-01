import { isMap, isScalar, isSeq, type Document, type Node, type Pair, type YAMLMap } from 'yaml';
import {
  asYamlMap,
  getMapEntries,
  getMapEntry,
  getScalarBool,
  getScalarString,
  getSeqItems,
  type ResolvedMapEntry,
} from '../../parsers/yaml-ast.js';

export interface GhaExpressionMatch {
  fullMatch: string;
  inner: string;
  index: number;
  length: number;
}

export interface UntrustedExprMatch extends GhaExpressionMatch {
  contextPath: string;
}

export interface WorkflowTriggersInfo {
  triggers: Set<string>;
  triggerNodes: Map<string, Node | Pair>;
  onEntry?: ResolvedMapEntry;
  workflowDispatchInputs: Map<string, { type?: string; options?: string[] }>;
}

/**
 * Extracts all `${{ ... }}` expressions from a string using a quote-aware linear scanner
 * (ReDoS-safe; tracks GHA `'...'` string literals and escaped `''` quotes so `}}` inside
 * string literals does not prematurely terminate an expression).
 */
export function extractGhaExpressions(text: string): GhaExpressionMatch[] {
  const matches: GhaExpressionMatch[] = [];
  let cursor = 0;

  while (cursor < text.length) {
    const start = text.indexOf('${{', cursor);
    if (start < 0) break;

    let i = start + 3;
    let inSingleQuote = false;
    let end = -1;

    while (i < text.length) {
      const ch = text[i];
      if (inSingleQuote) {
        if (ch === "'") {
          if (text[i + 1] === "'") {
            // Escaped single quote (`''`) inside GHA string literal
            i += 2;
            continue;
          }
          inSingleQuote = false;
        }
        i += 1;
        continue;
      }

      if (ch === "'") {
        inSingleQuote = true;
        i += 1;
        continue;
      }

      if (ch === '}' && text[i + 1] === '}') {
        end = i;
        break;
      }
      i += 1;
    }

    if (end < 0) break;

    const fullMatch = text.slice(start, end + 2);
    const inner = text.slice(start + 3, end).trim();
    matches.push({
      fullMatch,
      inner,
      index: start,
      length: fullMatch.length,
    });
    cursor = end + 2;
  }

  return matches;
}

/**
 * Normalizes bracket property accesses inside GHA expressions into canonical dot paths, e.g.:
 * `github.event.pull_request['title']` -> `github.event.pull_request.title`
 * `github.event.commits[0].message` -> `github.event.commits.*.message`
 */
export function normalizeGhaExpressionPath(expr: string): string {
  return expr
    .replace(/\s*\[\s*['"]([A-Za-z0-9_.-]+)['"]\s*\]/g, '.$1')
    .replace(/\s*\[\s*\d+\s*\]/g, '.*')
    .replace(/\s+/g, ' ');
}

// OWASP CI/CD-4 / GitHub Security Lab untrusted contexts
const UNTRUSTED_CONTEXT_PATTERNS: readonly RegExp[] = [
  /\bgithub\.event\.issue\.(?:title|body)\b/i,
  /\bgithub\.event\.pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch|head\.repo\.full_name)\b/i,
  /\bgithub\.event\.(?:comment|review|review_comment)\.body\b/i,
  /\bgithub\.event\.discussion\.(?:title|body)\b/i,
  /\bgithub\.event\.pages(?:\.[*0-9]+)?\.page_name\b/i,
  /\bgithub\.event\.(?:commits(?:\.[*0-9]+)?|head_commit)\.(?:message|author\.name|author\.email)\b/i,
  /\bgithub\.event\.workflow_run\.(?:head_branch|head_commit\.message|head_commit\.author\.name|pull_requests(?:\.[*0-9]+)?\.head\.ref)\b/i,
  /\bgithub\.event\.release\.(?:name|body)\b/i,
  /\bgithub\.head_ref\b/i,
];

const WORKFLOW_INPUT_EXPR_RE =
  /\b(?:github\.event\.inputs|inputs)\.([A-Za-z0-9_-]+)\b/i;

export function findUntrustedExpressions(
  text: string,
  options?: { includeInputs?: boolean },
): UntrustedExprMatch[] {
  const results: UntrustedExprMatch[] = [];
  const exprs = extractGhaExpressions(text);

  for (const expr of exprs) {
    const normalized = normalizeGhaExpressionPath(expr.inner);
    let matchedPath: string | null = null;

    for (const pattern of UNTRUSTED_CONTEXT_PATTERNS) {
      const m = pattern.exec(normalized);
      if (m?.[0] !== undefined) {
        matchedPath = m[0];
        break;
      }
    }

    if (matchedPath === null && options?.includeInputs) {
      const inputMatch = WORKFLOW_INPUT_EXPR_RE.exec(normalized);
      if (inputMatch?.[0] !== undefined) {
        matchedPath = inputMatch[0];
      }
    }

    if (matchedPath !== null) {
      results.push({
        ...expr,
        contextPath: matchedPath,
      });
    }
  }

  return results;
}

export function findWorkflowInputExpressions(
  text: string,
): Array<GhaExpressionMatch & { inputName: string; contextPath: string }> {
  const results: Array<GhaExpressionMatch & { inputName: string; contextPath: string }> = [];
  const exprs = extractGhaExpressions(text);

  for (const expr of exprs) {
    const normalized = normalizeGhaExpressionPath(expr.inner);
    const m = WORKFLOW_INPUT_EXPR_RE.exec(normalized);
    if (m?.[0] !== undefined && m[1] !== undefined) {
      results.push({
        ...expr,
        inputName: m[1],
        contextPath: m[0],
      });
    }
  }

  return results;
}

/**
 * Normalizes all 3 valid GitHub Actions `on:` forms (scalar, sequence, map)
 * plus YAML 1.1 boolean `on:` key and extracts `workflow_dispatch.inputs` metadata.
 */
export function extractWorkflowTriggers(
  rootMap: YAMLMap,
  doc: Document,
): WorkflowTriggersInfo {
  const triggers = new Set<string>();
  const triggerNodes = new Map<string, Node | Pair>();
  const workflowDispatchInputs = new Map<string, { type?: string; options?: string[] }>();

  const onEntry = getMapEntry(rootMap, 'on', doc);
  if (!onEntry) {
    return { triggers, triggerNodes, workflowDispatchInputs };
  }

  const val = onEntry.valueNode;
  if (isScalar(val) && typeof val.value === 'string') {
    const name = val.value.trim();
    if (name.length > 0) {
      triggers.add(name);
      triggerNodes.set(name, val);
    }
  } else if (isSeq(val)) {
    for (const item of getSeqItems(val, doc)) {
      const name = getScalarString(item, doc)?.trim();
      if (name && name.length > 0 && item) {
        triggers.add(name);
        triggerNodes.set(name, item);
      }
    }
  } else if (isMap(val)) {
    for (const entry of getMapEntries(val, doc)) {
      const name = entry.key.trim();
      if (name.length === 0) continue;
      triggers.add(name);
      triggerNodes.set(name, entry.posNode);

      if (name === 'workflow_dispatch') {
        const wdMap = asYamlMap(entry.valueNode, doc);
        const inputsEntry = wdMap ? getMapEntry(wdMap, 'inputs', doc) : undefined;
        const inputsMap = inputsEntry ? asYamlMap(inputsEntry.valueNode, doc) : null;
        if (inputsMap) {
          for (const inp of getMapEntries(inputsMap, doc)) {
            const inpMap = asYamlMap(inp.valueNode, doc);
            if (!inpMap) {
              workflowDispatchInputs.set(inp.key, {});
              continue;
            }
            const typeEntry = getMapEntry(inpMap, 'type', doc);
            const inpType = typeEntry ? getScalarString(typeEntry.valueNode, doc)?.trim().toLowerCase() : undefined;
            const optsEntry = getMapEntry(inpMap, 'options', doc);
            let options: string[] | undefined;
            if (optsEntry && isSeq(optsEntry.valueNode)) {
              options = [];
              for (const optNode of getSeqItems(optsEntry.valueNode, doc)) {
                const s = getScalarString(optNode, doc);
                if (s !== undefined) options.push(s);
              }
            }
            workflowDispatchInputs.set(inp.key, {
              ...(inpType !== undefined ? { type: inpType } : {}),
              ...(options !== undefined ? { options } : {}),
            });
          }
        }
      }
    }
  }

  return { triggers, triggerNodes, onEntry, workflowDispatchInputs };
}

const DEPLOY_WORKFLOW_RE = /\b(?:deploy|release|publish|cd)\b/i;

/**
 * Shared predicate used 1:1 by PG-GHA-018, PG-03 (`add-concurrency`), and PG-07 (`autofix/gha.ts`).
 * Returns true iff the workflow should declare `concurrency` with `cancel-in-progress: true`.
 */
export function shouldRequireWorkflowConcurrency(rootMap: YAMLMap, doc: Document): boolean {
  const { triggers } = extractWorkflowTriggers(rootMap, doc);
  const hasPrTrigger =
    triggers.has('pull_request') || triggers.has('pull_request_target');
  const hasPushTrigger = triggers.has('push');

  if (!hasPrTrigger && !hasPushTrigger) {
    return false;
  }

  // PR workflows should always cancel stale runs on force-push / new commits.
  if (hasPrTrigger) {
    return true;
  }

  // Push-only workflows: skip deploy/release/publish workflows to avoid cancelling live deployments.
  const nameEntry = getMapEntry(rootMap, 'name', doc);
  const workflowName = nameEntry ? (getScalarString(nameEntry.valueNode, doc) ?? '') : '';
  if (DEPLOY_WORKFLOW_RE.test(workflowName)) {
    return false;
  }

  const jobsEntry = getMapEntry(rootMap, 'jobs', doc);
  const jobsMap = jobsEntry ? asYamlMap(jobsEntry.valueNode, doc) : null;
  if (jobsMap) {
    const jobEntries = getMapEntries(jobsMap, doc);
    if (jobEntries.length > 0) {
      const allJobsAreDeploy = jobEntries.every((je) => {
        const jMap = asYamlMap(je.valueNode, doc);
        const jNameEntry = jMap ? getMapEntry(jMap, 'name', doc) : undefined;
        const jName = jNameEntry ? (getScalarString(jNameEntry.valueNode, doc) ?? '') : '';
        const hasEnv = jMap ? getMapEntry(jMap, 'environment', doc) !== undefined : false;
        return hasEnv || DEPLOY_WORKFLOW_RE.test(je.key) || DEPLOY_WORKFLOW_RE.test(jName);
      });
      if (allJobsAreDeploy) {
        return false;
      }
    }
  }

  return true;
}

/**
 * Checks whether a workflow declares `concurrency` and whether `cancel-in-progress: true` is active.
 */
export function inspectWorkflowConcurrency(
  rootMap: YAMLMap,
  doc: Document,
): { hasConcurrency: boolean; cancelInProgressTrue: boolean; entry?: ResolvedMapEntry } {
  const entry = getMapEntry(rootMap, 'concurrency', doc);
  if (!entry || entry.valueNode === null) {
    return { hasConcurrency: false, cancelInProgressTrue: false };
  }

  if (isScalar(entry.valueNode)) {
    const val = getScalarString(entry.valueNode, doc);
    if (val === undefined || val.trim().length === 0) {
      return { hasConcurrency: false, cancelInProgressTrue: false, entry };
    }
    return { hasConcurrency: true, cancelInProgressTrue: false, entry };
  }

  if (isMap(entry.valueNode)) {
    const cipEntry = getMapEntry(entry.valueNode, 'cancel-in-progress', doc);
    const cipBool = cipEntry ? getScalarBool(cipEntry.valueNode, doc) : undefined;
    const cipStr = cipEntry ? getScalarString(cipEntry.valueNode, doc) : undefined;
    const isExpr = cipStr !== undefined && cipStr.includes('${{');
    return {
      hasConcurrency: true,
      cancelInProgressTrue: cipBool === true || isExpr,
      entry,
    };
  }

  return { hasConcurrency: true, cancelInProgressTrue: false, entry };
}

const APPLE_WORKLOAD_RE =
  /\b(?:xcode|xcrun|xcodebuild|swift|cocoapods|pod|brew|homebrew|codesign|notarytool|fastlane|macos|osx|darwin|ios|ipados|tvos|watchos|dmg|pkgbuild|productbuild|electron|tauri|apple|xcpretty|simctl)\b/i;

/**
 * Shared predicate for PG-GHA-025 and PG-03 (`macos-to-linux` recommendation).
 */
export function isAppleWorkloadJob(
  jobId: string,
  jobName: string,
  stepUsesList: readonly string[],
  stepRunsList: readonly string[],
): boolean {
  if (APPLE_WORKLOAD_RE.test(jobId) || APPLE_WORKLOAD_RE.test(jobName)) {
    return true;
  }
  for (const uses of stepUsesList) {
    if (APPLE_WORKLOAD_RE.test(uses)) return true;
  }
  for (const run of stepRunsList) {
    if (APPLE_WORKLOAD_RE.test(run)) return true;
  }
  return false;
}

export const CURL_PIPE_SHELL_PATTERNS: readonly RegExp[] = [
  /\b(?:curl|wget)\b[^\n|;&]{0,300}\|\s*(?:sudo\s+)?(?:\/[A-Za-z0-9_./-]+\/)?(?:env\s+)?(?:sh|bash|zsh|dash|ash|ksh|python3?|node|perl|ruby|pwsh|powershell)\b/i,
  /\b(?:sh|bash|zsh|dash|ash)\s+<\(\s*(?:curl|wget)\b/i,
  /\beval\s+["']?\$\(\s*(?:curl|wget)\b/i,
  /\b(?:iex|Invoke-Expression)\s*(?:\(|\s).{0,120}\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b/i,
];

export const DEPRECATED_GHA_COMMAND_RE =
  /::(set-output|save-state|set-env|add-path)(?:\s|::)/i;

export const DANGEROUS_GITHUB_ENV_VARS_RE =
  /\b(?:LD_PRELOAD|LD_LIBRARY_PATH|NODE_OPTIONS|PYTHONPATH|BASH_ENV|ENV|PERL5OPT|RUBYOPT)\s*=/i;

export const SECURITY_CHECK_TERMS_RE =
  /\b(?:test|lint|audit|scan|codeql|trivy|semgrep|snyk|gitleaks|typecheck|security|verify|sbom|check)\b/i;

export const DEPENDENCY_INSTALL_RE =
  /\b(?:npm\s+(?:ci|install)|pnpm\s+(?:i|install)|yarn(?:\s+install|\s+--frozen-lockfile)?(?=\s|$|&&|;)|pip3?\s+install|poetry\s+install|uv\s+sync|cargo\s+(?:build|test|fetch)|go\s+(?:build|test|mod\s+download)|mvn\s+|gradle\s+|\.\/gradlew\b|bundle\s+install|composer\s+install)\b/i;

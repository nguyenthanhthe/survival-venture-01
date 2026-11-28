import { isMap } from 'yaml';
import type { ArtifactTypeOption, DetectionResult } from '../types.js';
import {
  asYamlMap,
  getMapEntries,
  getMapEntry,
  getScalarString,
  parseYamlStream,
  stripBom,
  type ParsedYamlStream,
} from './yaml-ast.js';

const GHA_PATH_RE = /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i;
const DOCKERFILE_NAME_RE =
  /^(?:dockerfile(?:\.[a-z0-9._-]+)?|[a-z0-9._-]+\.dockerfile|containerfile(?:\.[a-z0-9._-]+)?|[a-z0-9._-]+\.containerfile)$/i;
const COMPOSE_NAME_RE = /^(?:docker-)?compose(?:\.[a-z0-9._-]+)?\.ya?ml$/i;
const K8S_PATH_HINT_RE =
  /(?:^|\/)(?:k8s|kubernetes|manifests)\/|\/?(?:deployment|statefulset|daemonset|cronjob|ingress|rbac|clusterrole|serviceaccount|pod|k8s)[a-z0-9._-]*\.ya?ml$/i;

const DOCKERFILE_DIRECTIVE_RE = /^[ \t]*#[ \t]*(?:syntax|escape|check)[ \t]*=/i;
const YAML_DIRECTIVE_RE = /^[ \t]*%(?:YAML|TAG)\b/;
const YAML_DOC_START_RE = /^[ \t]*---(?:[ \t]*(?:#.*)?)?$/;
const YAML_MAPPING_KEY_RE = /^[ \t]*[A-Za-z0-9_.-]+[ \t]*:/;
const DOCKERFILE_START_RE = /^[ \t]*(?:FROM|ARG)[ \t]+\S+/i;
const DOCKERFILE_FROM_LINE_RE = /^[ \t]*FROM[ \t]+\S+/i;
const DOCKERFILE_INSTR_RE =
  /^[ \t]*(?:FROM|RUN|CMD|ENTRYPOINT|WORKDIR|COPY|ADD|ENV|ARG|USER|EXPOSE|VOLUME|LABEL|HEALTHCHECK|SHELL|STOPSIGNAL|ONBUILD)[ \t]+\S/i;

function normalizeFilePath(fileName: string | undefined): { path: string; baseName: string } {
  if (!fileName) return { path: '', baseName: '' };
  const normalized = fileName.replace(/\\/g, '/').trim();
  const slashIdx = normalized.lastIndexOf('/');
  const baseName = slashIdx >= 0 ? normalized.slice(slashIdx + 1) : normalized;
  return { path: normalized, baseName };
}

function checkDockerfileContent(cleaned: string): {
  isDockerfile: boolean;
  instructionCount: number;
  hasFrom: boolean;
  hasDirective: boolean;
} {
  const lines = cleaned.split(/\r\n|\n|\r/);
  let hasDirective = false;
  let directivePhase = true;
  let firstContentLine: string | null = null;
  let hasFrom = false;
  let instructionCount = 0;

  for (const line of lines) {
    if (directivePhase && DOCKERFILE_DIRECTIVE_RE.test(line)) {
      hasDirective = true;
      continue;
    }
    directivePhase = false;

    if (/^[ \t]*(?:#.*)?$/.test(line)) continue;

    if (firstContentLine === null) {
      firstContentLine = line;
      // Guard against YAML documents or YAML block scalars containing FROM
      if (
        YAML_DIRECTIVE_RE.test(line) ||
        YAML_DOC_START_RE.test(line) ||
        YAML_MAPPING_KEY_RE.test(line)
      ) {
        return { isDockerfile: false, instructionCount: 0, hasFrom: false, hasDirective };
      }
      if (!DOCKERFILE_START_RE.test(line) && !hasDirective) {
        return { isDockerfile: false, instructionCount: 0, hasFrom: false, hasDirective };
      }
    }

    if (!YAML_MAPPING_KEY_RE.test(line)) {
      if (DOCKERFILE_FROM_LINE_RE.test(line)) {
        hasFrom = true;
      }
      if (DOCKERFILE_INSTR_RE.test(line)) {
        instructionCount += 1;
      }
    }
  }

  const isDockerfile = hasFrom || (hasDirective && instructionCount >= 1);
  return { isDockerfile, instructionCount, hasFrom, hasDirective };
}

function startsWithYamlLine(cleaned: string): boolean {
  const lines = cleaned.split(/\r\n|\n|\r/);
  for (const line of lines) {
    if (/^[ \t]*(?:#.*)?$/.test(line)) continue;
    return (
      YAML_DIRECTIVE_RE.test(line) ||
      YAML_DOC_START_RE.test(line) ||
      YAML_MAPPING_KEY_RE.test(line)
    );
  }
  return false;
}

/**
 * Multi-signal auto-detector returning both the `DetectionResult` and any already-parsed
 * `ParsedYamlStream` so `auditConfig()` avoids double-parsing large YAML inputs.
 */
export function detectArtifactTypeWithParsedYaml(
  content: string,
  fileName?: string,
  override?: ArtifactTypeOption,
): { detection: DetectionResult; parsedYaml?: ParsedYamlStream } {
  if (override !== undefined && override !== 'auto') {
    return {
      detection: {
        type: override,
        confidence: 1.0,
        reason: 'Manual artifact type override',
        source: 'override',
      },
    };
  }

  const cleaned = stripBom(content);
  const { path, baseName } = normalizeFilePath(fileName);

  const isGhaPath = GHA_PATH_RE.test(path);
  const isDockerfileName = DOCKERFILE_NAME_RE.test(baseName);
  const isComposeName = COMPOSE_NAME_RE.test(baseName);
  const isK8sHint = K8S_PATH_HINT_RE.test(path);

  // Empty / whitespace-only content -> strong filename fallback
  if (cleaned.trim().length === 0) {
    if (isGhaPath) {
      return {
        detection: {
          type: 'github-actions',
          confidence: 0.4,
          reason: 'Empty file matched .github/workflows/ path',
          source: 'filename',
        },
      };
    }
    if (isDockerfileName) {
      return {
        detection: {
          type: 'dockerfile',
          confidence: 0.4,
          reason: 'Empty file matched Dockerfile filename',
          source: 'filename',
        },
      };
    }
    if (isComposeName) {
      return {
        detection: {
          type: 'compose',
          confidence: 0.4,
          reason: 'Empty file matched Docker Compose filename',
          source: 'filename',
        },
      };
    }
    return {
      detection: {
        type: 'unknown',
        confidence: 0,
        reason: 'Empty content without recognizable DevOps config filename',
        source: 'none',
      },
    };
  }

  // 1. Dockerfile content check (guarded against YAML keys and `---`)
  const dfCheck = checkDockerfileContent(cleaned);
  if (dfCheck.isDockerfile) {
    const confidence = isDockerfileName
      ? 0.99
      : dfCheck.instructionCount >= 2
        ? 0.95
        : 0.88;
    return {
      detection: {
        type: 'dockerfile',
        confidence,
        reason: isDockerfileName
          ? 'Matched Dockerfile filename and FROM instruction'
          : 'Matched Dockerfile FROM/instruction syntax',
        source: isDockerfileName ? 'filename+content' : 'content',
      },
    };
  }

  // 2. YAML AST Content Check (single-doc & multi-doc)
  const parsedYaml = parseYamlStream(cleaned);
  let hasRootMap = false;

  for (const doc of parsedYaml.docs) {
    if (!doc.contents || !isMap(doc.contents)) continue;
    hasRootMap = true;
    const rootMap = doc.contents;

    // 2a. Kubernetes: apiVersion + kind (unique to K8s/CRDs)
    const apiVersionEntry = getMapEntry(rootMap, 'apiVersion', doc);
    const kindEntry = getMapEntry(rootMap, 'kind', doc);
    const apiVersionStr = apiVersionEntry
      ? getScalarString(apiVersionEntry.valueNode, doc)
      : undefined;
    const kindStr = kindEntry ? getScalarString(kindEntry.valueNode, doc) : undefined;

    if (apiVersionStr !== undefined && apiVersionStr.trim().length > 0 && kindStr !== undefined && kindStr.trim().length > 0) {
      return {
        detection: {
          type: 'kubernetes',
          confidence: isK8sHint ? 0.99 : 0.98,
          reason: `Matched Kubernetes manifest (apiVersion: ${apiVersionStr}, kind: ${kindStr})`,
          source: isK8sHint ? 'filename+content' : 'content',
        },
        parsedYaml,
      };
    }

    // Secondary K8s snippet: kind + (metadata | spec | rules | roleRef)
    if (
      kindStr !== undefined &&
      kindStr.trim().length > 0 &&
      (getMapEntry(rootMap, 'metadata', doc) !== undefined ||
        getMapEntry(rootMap, 'spec', doc) !== undefined ||
        getMapEntry(rootMap, 'rules', doc) !== undefined ||
        getMapEntry(rootMap, 'roleRef', doc) !== undefined)
    ) {
      return {
        detection: {
          type: 'kubernetes',
          confidence: 0.9,
          reason: `Matched Kubernetes manifest snippet (kind: ${kindStr})`,
          source: isK8sHint ? 'filename+content' : 'content',
        },
        parsedYaml,
      };
    }

    // 2b. GitHub Actions: root `jobs` + `on` (supports YAML 1.1 boolean `on:`)
    const jobsEntry = getMapEntry(rootMap, 'jobs', doc);
    const onEntry = getMapEntry(rootMap, 'on', doc);
    const jobsMap = jobsEntry ? asYamlMap(jobsEntry.valueNode, doc) : null;

    if (jobsMap !== null && onEntry !== undefined) {
      return {
        detection: {
          type: 'github-actions',
          confidence: isGhaPath ? 0.99 : 0.97,
          reason: isGhaPath
            ? 'Matched .github/workflows/ path with on: and jobs: keys'
            : 'Matched GitHub Actions workflow root on: and jobs: keys',
          source: isGhaPath ? 'filename+content' : 'content',
        },
        parsedYaml,
      };
    }

    // Partial GHA: jobs map containing job with runs-on / steps / uses
    if (jobsMap !== null) {
      const jobEntries = getMapEntries(jobsMap, doc);
      const looksLikeGhaJobs = jobEntries.some((je) => {
        const jMap = asYamlMap(je.valueNode, doc);
        if (!jMap) return false;
        return (
          getMapEntry(jMap, 'runs-on', doc) !== undefined ||
          getMapEntry(jMap, 'steps', doc) !== undefined ||
          getMapEntry(jMap, 'uses', doc) !== undefined
        );
      });
      if (looksLikeGhaJobs) {
        return {
          detection: {
            type: 'github-actions',
            confidence: isGhaPath ? 0.96 : 0.9,
            reason: 'Matched GitHub Actions jobs with runs-on/steps/uses keys',
            source: isGhaPath ? 'filename+content' : 'content',
          },
          parsedYaml,
        };
      }
    }

    // 2c. Docker Compose: root `services:` map without apiVersion/kind or jobs+on
    const servicesEntry = getMapEntry(rootMap, 'services', doc);
    const servicesMap = servicesEntry ? asYamlMap(servicesEntry.valueNode, doc) : null;
    if (servicesMap !== null) {
      return {
        detection: {
          type: 'compose',
          confidence: isComposeName ? 0.99 : 0.96,
          reason: isComposeName
            ? 'Matched Docker Compose filename and services: block'
            : 'Matched Docker Compose root services: block',
          source: isComposeName ? 'filename+content' : 'content',
        },
        parsedYaml,
      };
    }

    // Legacy Compose v1 when filename explicitly says compose
    if (isComposeName) {
      const rootEntries = getMapEntries(rootMap, doc);
      const looksLikeLegacyCompose = rootEntries.some((re) => {
        const svc = asYamlMap(re.valueNode, doc);
        if (!svc) return false;
        return (
          getMapEntry(svc, 'image', doc) !== undefined ||
          getMapEntry(svc, 'build', doc) !== undefined ||
          getMapEntry(svc, 'ports', doc) !== undefined
        );
      });
      if (looksLikeLegacyCompose) {
        return {
          detection: {
            type: 'compose',
            confidence: 0.85,
            reason: 'Matched legacy Docker Compose v1 service definitions',
            source: 'filename+content',
          },
          parsedYaml,
        };
      }
    }
  }

  // 3. Malformed-syntax regex fallback (graceful degradation when YAML AST failed)
  if (!hasRootMap || parsedYaml.errors.length > 0) {
    if (/(?:^|\n)[ \t]*apiVersion[ \t]*:[ \t]*\S+/.test(cleaned) && /(?:^|\n)[ \t]*kind[ \t]*:[ \t]*\S+/.test(cleaned)) {
      return {
        detection: {
          type: 'kubernetes',
          confidence: 0.75,
          reason: 'Matched Kubernetes apiVersion/kind syntax (malformed YAML fallback)',
          source: 'content',
        },
        parsedYaml,
      };
    }
    if (/(?:^|\n)[ \t]*on[ \t]*:/.test(cleaned) && /(?:^|\n)[ \t]*jobs[ \t]*:/.test(cleaned)) {
      return {
        detection: {
          type: 'github-actions',
          confidence: 0.75,
          reason: 'Matched GitHub Actions on/jobs syntax (malformed YAML fallback)',
          source: 'content',
        },
        parsedYaml,
      };
    }
    if (/(?:^|\n)[ \t]*services[ \t]*:/.test(cleaned)) {
      return {
        detection: {
          type: 'compose',
          confidence: 0.7,
          reason: 'Matched Docker Compose services: syntax (malformed YAML fallback)',
          source: 'content',
        },
        parsedYaml,
      };
    }
    if (
      !startsWithYamlLine(cleaned) &&
      /(?:^|\n)[ \t]*FROM[ \t]+\S+/i.test(cleaned) &&
      !/(?:^|\n)[ \t]*from[ \t]*:/i.test(cleaned)
    ) {
      return {
        detection: {
          type: 'dockerfile',
          confidence: 0.7,
          reason: 'Matched Dockerfile FROM syntax (fallback)',
          source: 'content',
        },
      };
    }
  }

  // 4. Strong filename-only fallback
  if (isGhaPath) {
    return {
      detection: {
        type: 'github-actions',
        confidence: 0.5,
        reason: 'Matched .github/workflows/ path fallback',
        source: 'filename',
      },
      parsedYaml,
    };
  }
  if (isDockerfileName) {
    return {
      detection: {
        type: 'dockerfile',
        confidence: 0.5,
        reason: 'Matched Dockerfile filename fallback',
        source: 'filename',
      },
    };
  }
  if (isComposeName) {
    return {
      detection: {
        type: 'compose',
        confidence: 0.5,
        reason: 'Matched Docker Compose filename fallback',
        source: 'filename',
      },
      parsedYaml,
    };
  }

  return {
    detection: {
      type: 'unknown',
      confidence: 0,
      reason: 'Could not identify artifact as GitHub Actions, Dockerfile, Kubernetes, or Docker Compose',
      source: 'none',
    },
    parsedYaml,
  };
}

/**
 * Multi-signal auto-detector for GitHub Actions, Dockerfile, Kubernetes, and Docker Compose.
 * Supports explicit manual override, filename + content scoring, YAML 1.1 `on:` keys,
 * multi-doc `---` K8s manifests, and malformed-syntax regex fallback.
 */
export function detectArtifactType(
  content: string,
  fileName?: string,
  override?: ArtifactTypeOption,
): DetectionResult {
  return detectArtifactTypeWithParsedYaml(content, fileName, override).detection;
}

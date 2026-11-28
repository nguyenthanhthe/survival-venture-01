import type { AuditFinding } from '@suite/reporters';
import { simulateGhaCost } from './cost/simulator.js';
import { detectArtifactTypeWithParsedYaml } from './parsers/detect.js';
import { parseDockerfile } from './parsers/dockerfile.js';
import { parseYamlStream, type ParsedYamlStream } from './parsers/yaml-ast.js';
import { computePostureScore } from './posture.js';
import { analyzeCompose } from './rules/compose.js';
import { analyzeDockerfile } from './rules/dockerfile.js';
import { analyzeGitHubActions } from './rules/gha/rules.js';
import { analyzeKubernetes } from './rules/kubernetes.js';
import type {
  AuditOptions,
  AuditResult,
  CostSimulationOptions,
  CostSimulationResult,
  DetectedArtifactType,
  DetectionResult,
  ParseError,
} from './types.js';

export function defaultFileNameForType(type: DetectedArtifactType): string {
  switch (type) {
    case 'github-actions':
      return '.github/workflows/workflow.yml';
    case 'dockerfile':
      return 'Dockerfile';
    case 'kubernetes':
      return 'k8s/manifest.yaml';
    case 'compose':
      return 'docker-compose.yml';
    case 'unknown':
      return 'config.txt';
  }
}

/**
 * Internal pre-detected single-file audit helper allowing `auditBatchFiles()` to reuse
 * the read-only `ParsedYamlStream` produced by `detectArtifactTypeWithParsedYaml()`
 * without parsing YAML files twice.
 */
export function auditConfigWithPreDetected(
  content: string,
  detection: DetectionResult,
  parsedYaml: ParsedYamlStream | undefined,
  options?: { fileName?: string; costOptions?: CostSimulationOptions },
): AuditResult {
  const artifactType = detection.type;
  const file =
    options?.fileName !== undefined && options.fileName.trim().length > 0
      ? options.fileName.trim()
      : defaultFileNameForType(artifactType);

  let findings: AuditFinding[] = [];
  let parseErrors: ParseError[] = [];
  let costSimulation: CostSimulationResult | undefined;

  switch (artifactType) {
    case 'github-actions': {
      const parsed = parsedYaml ?? parseYamlStream(content);
      parseErrors = parsed.errors;
      findings = analyzeGitHubActions(parsed, file);
      costSimulation = simulateGhaCost(parsed, options?.costOptions);
      break;
    }
    case 'dockerfile': {
      const parsed = parseDockerfile(content);
      parseErrors = parsed.errors;
      findings = analyzeDockerfile(parsed, file);
      break;
    }
    case 'kubernetes': {
      const parsed = parsedYaml ?? parseYamlStream(content);
      parseErrors = parsed.errors;
      findings = analyzeKubernetes(parsed, file);
      break;
    }
    case 'compose': {
      const parsed = parsedYaml ?? parseYamlStream(content);
      parseErrors = parsed.errors;
      findings = analyzeCompose(parsed, file);
      break;
    }
    case 'unknown': {
      break;
    }
  }

  const posture = computePostureScore(findings);

  return {
    file,
    artifactType,
    detection,
    findings,
    posture,
    ...(costSimulation !== undefined ? { costSimulation } : {}),
    parseErrors,
  };
}

/**
 * Top-level single-file PipeGuard audit orchestrator (`PG-01`..`PG-06`, `PG-08`).
 * Auto-detects artifact type (or honors manual override), parses with exact 1-indexed
 * line/col tracking, executes the matching rule engine + 2026 GHA cost simulator,
 * and computes the weighted 0-100 posture score.
 */
export function auditConfig(content: string, options?: AuditOptions): AuditResult {
  const { detection, parsedYaml } = detectArtifactTypeWithParsedYaml(
    content,
    options?.fileName,
    options?.type,
  );
  return auditConfigWithPreDetected(content, detection, parsedYaml, {
    ...(options?.fileName !== undefined ? { fileName: options.fileName } : {}),
    ...(options?.costOptions !== undefined ? { costOptions: options.costOptions } : {}),
  });
}

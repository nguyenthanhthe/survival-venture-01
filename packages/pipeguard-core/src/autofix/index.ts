import { createUnifiedDiff } from '@suite/reporters';
import { defaultFileNameForType } from '../audit.js';
import { detectArtifactType } from '../parsers/detect.js';
import type { AutofixOptions, AutofixResult } from '../types.js';
import { autofixCompose } from './compose.js';
import { autofixDockerfile } from './dockerfile.js';
import { autofixGitHubActions, type ArtifactAutofixOutcome } from './gha.js';
import { autofixKubernetes } from './kubernetes.js';

/**
 * Generates deterministic, idempotent mechanical security & FinOps fixes plus a
 * standard unified `---`/`+++` diff (via `@suite/reporters` `createUnifiedDiff`)
 * across GitHub Actions, Dockerfile, Kubernetes, and Docker Compose artifacts.
 */
export function autofixConfig(content: string, options?: AutofixOptions): AutofixResult {
  const detection = detectArtifactType(content, options?.fileName, options?.type);
  const artifactType = detection.type;
  const effectiveFileName =
    options?.fileName !== undefined && options.fileName.trim().length > 0
      ? options.fileName.trim()
      : defaultFileNameForType(artifactType);

  let outcome: ArtifactAutofixOutcome;
  switch (artifactType) {
    case 'github-actions':
      outcome = autofixGitHubActions(content);
      break;
    case 'dockerfile':
      outcome = autofixDockerfile(content);
      break;
    case 'kubernetes':
      outcome = autofixKubernetes(content);
      break;
    case 'compose':
      outcome = autofixCompose(content);
      break;
    case 'unknown':
      outcome = {
        fixed: content,
        changed: false,
        appliedFixes: [],
        parseErrors: [],
      };
      break;
  }

  const diff = outcome.changed
    ? createUnifiedDiff(effectiveFileName, content, outcome.fixed)
    : '';

  return {
    artifactType,
    original: content,
    fixed: outcome.fixed,
    changed: outcome.changed,
    diff,
    appliedFixes: outcome.appliedFixes,
    parseErrors: outcome.parseErrors,
  };
}

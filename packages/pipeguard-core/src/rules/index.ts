export { createFinding, safeExcerpt, sortFindingsDeterministically } from './helpers.js';
export { analyzeGitHubActions } from './gha/index.js';
export {
  analyzeDockerfile,
  classifyAddInstruction,
  isProjectNpmInstallSegment,
  isWorldWritableMode,
} from './dockerfile.js';
export { analyzeKubernetes } from './kubernetes.js';
export { analyzeCompose } from './compose.js';

export const PIPEGUARD_RULE_COUNTS = Object.freeze({
  'github-actions': 25,
  dockerfile: 24,
  kubernetes: 24,
  compose: 14,
  total: 87,
});

export { analyzeGitHubActions } from './rules.js';
export {
  extractGhaExpressions,
  normalizeGhaExpressionPath,
  findUntrustedExpressions,
  findWorkflowInputExpressions,
  extractWorkflowTriggers,
  shouldRequireWorkflowConcurrency,
  inspectWorkflowConcurrency,
  isAppleWorkloadJob,
  type GhaExpressionMatch,
  type UntrustedExprMatch,
  type WorkflowTriggersInfo,
} from './expressions.js';

import { isMap, isScalar, isSeq, type Document, type Node, type Pair, type Scalar, type YAMLMap } from 'yaml';
import type { AuditFinding } from '@suite/reporters';
import { expandJobMatrix, resolveRunsOnLabels } from '../../cost/matrix.js';
import { resolveRunnerRate } from '../../cost/rates-2026.js';
import {
  asYamlMap,
  asYamlScalar,
  getMapEntries,
  getMapEntry,
  getNodeLocation,
  getScalarBool,
  getScalarNumber,
  getScalarString,
  getScalarStringOrNumber,
  getSeqItems,
  locateSubstringInScalar,
  type ParsedYamlStream,
} from '../../parsers/yaml-ast.js';
import { parseImageRef } from '../../shared/imageRef.js';
import {
  buildMaskedSecretExcerpt,
  detectHardcodedSecret,
  detectProviderSecretInText,
} from '../../shared/secrets.js';
import { createFinding, sortFindingsDeterministically } from '../helpers.js';
import {
  CURL_PIPE_SHELL_PATTERNS,
  DANGEROUS_GITHUB_ENV_VARS_RE,
  DEPRECATED_GHA_COMMAND_RE,
  SECURITY_CHECK_TERMS_RE,
  extractGhaExpressions,
  extractWorkflowTriggers,
  findUntrustedExpressions,
  findWorkflowInputExpressions,
  inspectWorkflowConcurrency,
  isAppleWorkloadJob,
  normalizeGhaExpressionPath,
  shouldRequireWorkflowConcurrency,
} from './expressions.js';

const FULL_SHA_RE = /^[0-9a-f]{40}$/i;
const DOCKER_SHA256_RE = /@sha256:[0-9a-f]{64}$/i;
const SAFE_CHOICE_OPTION_RE = /^[A-Za-z0-9._-]+$/;

const UNTRUSTED_PR_TRIGGERS = new Set([
  'pull_request',
  'pull_request_target',
  'issue_comment',
  'issues',
  'discussion',
  'discussion_comment',
  'fork',
  'public',
]);

const HIGH_RISK_PR_WRITE_SCOPES = new Set([
  'contents',
  'packages',
  'id-token',
  'security-events',
  'actions',
]);

const DANGEROUS_CONTAINER_OPTIONS_RE =
  /(?:--privileged\b|--cap-add(?:=|\s+)(?:ALL|SYS_ADMIN)\b|--net(?:work)?(?:=|\s+)host\b|--pid(?:=|\s+)host\b)/i;

const DANGEROUS_HOST_VOLUMES_RE =
  /(?:^|\s)(?:\/var\/run\/docker\.sock|\/run\/docker\.sock|\/var\/run\/containerd\/containerd\.sock|\/:\/)/i;

const PR_HEAD_REF_RE =
  /github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|refs\/pull\/(?:\$\{\{[^/\n]+\}\}|[^/\s]+)\/(?:head|merge)/i;

const PR_HEAD_REPO_RE = /github\.event\.pull_request\.head\.repo\.full_name/i;

const WORKFLOW_RUN_HEAD_RE =
  /github\.event\.workflow_run\.(?:head_sha|head_branch|head_repository\.full_name)/i;

const CHECKSUM_VERIFY_RE =
  /\b(?:sha256sum\s+-c|sha512sum\s+-c|shasum\s+-a\s+\d+\s+-c|gh\s+attestation\s+verify|cosign\s+verify|gpg\s+--verify)\b/i;

const SAFE_PRT_IF_RE =
  /(?:labeled|contains\s*\(\s*github\.event\.pull_request\.labels|head\.repo\.full_name\s*==\s*github\.repository|head\.repo\.fork\s*==\s*false|author_association\s*==)/i;

function checkEnvOrWithSecrets(
  map: YAMLMap,
  doc: Document,
  contextPrefix: string,
  file: string,
  parsed: ParsedYamlStream,
  findings: AuditFinding[],
): void {
  for (const entry of getMapEntries(map, doc)) {
    const val = getScalarStringOrNumber(entry.valueNode, doc);
    if (val === undefined) continue;
    const match = detectHardcodedSecret(entry.key, val, {
      skipPathLikeValues: true,
    });
    if (!match) continue;

    findings.push(
      createFinding({
        id: 'PG-GHA-010',
        severity: 'critical',
        category: 'security',
        title: 'Hardcoded Secret or Credential in Workflow',
        message: match.reason,
        file,
        location: getNodeLocation(entry.posNode, parsed.lineCounter, parsed.source),
        standards: ['OWASP-CICD-6', 'SOC2-CC6.1'],
        remediation:
          'Move this credential into GitHub Actions Encrypted Secrets and reference it via `${{ secrets.<NAME> }}`.',
        fixable: false,
        maskedExcerpt: buildMaskedSecretExcerpt(contextPrefix, entry.key),
      }),
    );
  }
}

function checkImageRefPinning(
  rawImage: string,
  posNode: Node | Pair,
  label: string,
  file: string,
  parsed: ParsedYamlStream,
  findings: AuditFinding[],
): void {
  const trimmed = rawImage.trim();
  if (trimmed.length === 0) return;
  const hasGhaExpr = trimmed.includes('${{');
  if (hasGhaExpr && !/:latest\s*$/i.test(trimmed)) return;

  const ref = parseImageRef(trimmed);
  if (ref.isLatestOrUntagged || (hasGhaExpr && /:latest\s*$/i.test(trimmed))) {
    findings.push(
      createFinding({
        id: 'PG-GHA-012',
        severity: 'medium',
        category: 'security',
        title: 'Unpinned container: or services: Image',
        message: `${label} uses mutable or untagged image "${trimmed}".`,
        file,
        location: getNodeLocation(posNode, parsed.lineCounter, parsed.source),
        standards: ['OWASP-CICD-8', 'CIS-DOCKER-4.1'],
        remediation:
          'Pin container and service images to an explicit version tag and immutable `@sha256:...` digest.',
        fixable: false,
        maskedExcerpt: `${label}: ${trimmed}`,
      }),
    );
  }
}

function checkContainerHardening(
  containerMap: YAMLMap,
  doc: Document,
  label: string,
  file: string,
  parsed: ParsedYamlStream,
  findings: AuditFinding[],
): void {
  const imgEntry = getMapEntry(containerMap, 'image', doc);
  const imgStr = imgEntry ? getScalarString(imgEntry.valueNode, doc) : undefined;
  if (imgEntry && imgStr !== undefined) {
    checkImageRefPinning(imgStr, imgEntry.posNode, `${label}.image`, file, parsed, findings);
  }

  const optsEntry = getMapEntry(containerMap, 'options', doc);
  const optsStr = optsEntry ? getScalarString(optsEntry.valueNode, doc) : undefined;
  if (optsEntry && optsStr !== undefined && DANGEROUS_CONTAINER_OPTIONS_RE.test(optsStr)) {
    findings.push(
      createFinding({
        id: 'PG-GHA-024',
        severity: 'high',
        category: 'security',
        title: 'Privileged Job Container or Host Docker Socket Mount',
        message: `${label}.options grants privileged host access (${optsStr.trim()}).`,
        file,
        location: getNodeLocation(optsEntry.posNode, parsed.lineCounter, parsed.source),
        standards: ['OWASP-CICD-7', 'CIS-DOCKER-5.4'],
        remediation:
          'Remove `--privileged`, `--cap-add=ALL/SYS_ADMIN`, `--network=host`, and `--pid=host` from job container options.',
        fixable: false,
        maskedExcerpt: `options: ${optsStr.trim()}`,
      }),
    );
  }

  const volsEntry = getMapEntry(containerMap, 'volumes', doc);
  if (volsEntry && isSeq(volsEntry.valueNode)) {
    for (const item of getSeqItems(volsEntry.valueNode, doc)) {
      const volStr = getScalarString(item, doc);
      if (volStr !== undefined && item && DANGEROUS_HOST_VOLUMES_RE.test(volStr)) {
        findings.push(
          createFinding({
            id: 'PG-GHA-024',
            severity: 'high',
            category: 'security',
            title: 'Privileged Job Container or Host Docker Socket Mount',
            message: `${label}.volumes mounts a sensitive host runtime socket or root filesystem ("${volStr.trim()}").`,
            file,
            location: getNodeLocation(item, parsed.lineCounter, parsed.source),
            standards: ['OWASP-CICD-7', 'CIS-DOCKER-5.4'],
            remediation:
              'Remove host Docker/containerd socket and root filesystem mounts from CI job containers.',
            fixable: false,
            maskedExcerpt: `volumes: ${volStr.trim()}`,
          }),
        );
      }
    }
  }
}

function checkActionUsesRef(
  usesStr: string,
  posNode: Node | Pair,
  file: string,
  parsed: ParsedYamlStream,
  findings: AuditFinding[],
): void {
  const trimmed = usesStr.trim();
  if (trimmed.length === 0) return;

  // Local actions (./ or ../) are in-repo and safe from external tag mutation
  if (trimmed.startsWith('./') || trimmed.startsWith('../')) {
    return;
  }

  // PG-GHA-023: docker:// action image without immutable @sha256 digest
  if (trimmed.toLowerCase().startsWith('docker://')) {
    if (!DOCKER_SHA256_RE.test(trimmed)) {
      findings.push(
        createFinding({
          id: 'PG-GHA-023',
          severity: 'high',
          category: 'security',
          title: 'Unpinned docker:// Action Image in uses:',
          message: `Docker action "${trimmed}" is not pinned to an immutable @sha256 digest.`,
          file,
          location: getNodeLocation(posNode, parsed.lineCounter, parsed.source),
          standards: ['OWASP-CICD-8', 'CIS-DOCKER-4.1'],
          remediation:
            'Pin `docker://` action images to a full 64-hex `@sha256:<digest>` reference.',
          fixable: false,
          maskedExcerpt: `uses: ${trimmed}`,
        }),
      );
    }
    return;
  }

  // PG-GHA-004: owner/repo[/path]@ref where ref is NOT a 40-char hex SHA
  const atIdx = trimmed.lastIndexOf('@');
  if (atIdx <= 0) {
    findings.push(
      createFinding({
        id: 'PG-GHA-004',
        severity: 'high',
        category: 'security',
        title: 'Unpinned GitHub Action Reference (Mutable Tag/Branch)',
        message: `Action reference "${trimmed}" is missing an immutable 40-character commit SHA.`,
        file,
        location: getNodeLocation(posNode, parsed.lineCounter, parsed.source),
        standards: ['OWASP-CICD-8', 'OWASP-CICD-3', 'ISO-27001-A.8.25'],
        remediation:
          'Pin third-party actions and reusable workflows to a full 40-character commit SHA (e.g., `actions/checkout@<40-hex-sha> # v4`).',
        fixable: false,
        maskedExcerpt: `uses: ${trimmed}`,
      }),
    );
    return;
  }

  const ref = trimmed.slice(atIdx + 1).trim();
  if (!FULL_SHA_RE.test(ref)) {
    findings.push(
      createFinding({
        id: 'PG-GHA-004',
        severity: 'high',
        category: 'security',
        title: 'Unpinned GitHub Action Reference (Mutable Tag/Branch)',
        message: `Action "${trimmed}" is pinned to mutable ref "${ref}" instead of a full 40-character commit SHA.`,
        file,
        location: getNodeLocation(posNode, parsed.lineCounter, parsed.source),
        standards: ['OWASP-CICD-8', 'OWASP-CICD-3', 'ISO-27001-A.8.25'],
        remediation:
          'Replace the mutable tag or branch with the exact 40-character Git commit SHA and add the version tag as an inline comment.',
        fixable: false,
        maskedExcerpt: `uses: ${trimmed}`,
      }),
    );
  }
}

/**
 * Analyzes a parsed GitHub Actions workflow against all 25 rules (`PG-GHA-001`..`PG-GHA-025`).
 */
export function analyzeGitHubActions(
  parsed: ParsedYamlStream,
  file: string,
): AuditFinding[] {
  const doc = parsed.docs[0];
  if (!doc || !doc.contents || !isMap(doc.contents)) {
    return [];
  }

  const rootMap = doc.contents;
  const findings: AuditFinding[] = [];

  const triggersInfo = extractWorkflowTriggers(rootMap, doc);
  const { triggers, triggerNodes, onEntry, workflowDispatchInputs } = triggersInfo;

  const hasPrTargetOrComment =
    triggers.has('pull_request_target') || triggers.has('issue_comment');
  const hasPrTarget = triggers.has('pull_request_target');
  const hasWorkflowRun = triggers.has('workflow_run');
  const hasUntrustedTrigger = Array.from(triggers).some((t) => UNTRUSTED_PR_TRIGGERS.has(t));

  // Top-level env secrets (PG-GHA-010)
  const rootEnvEntry = getMapEntry(rootMap, 'env', doc);
  const rootEnvMap = rootEnvEntry ? asYamlMap(rootEnvEntry.valueNode, doc) : null;
  if (rootEnvMap) {
    checkEnvOrWithSecrets(rootEnvMap, doc, 'env:', file, parsed, findings);
  }

  const jobsEntry = getMapEntry(rootMap, 'jobs', doc);
  const jobsMap = jobsEntry ? asYamlMap(jobsEntry.valueNode, doc) : null;
  const jobEntries = jobsMap ? getMapEntries(jobsMap, doc) : [];

  // -------------------------------------------------------------------------
  // Top-level permissions checks: PG-GHA-005, PG-GHA-006, PG-GHA-007
  // -------------------------------------------------------------------------
  const rootPermsEntry = getMapEntry(rootMap, 'permissions', doc);
  if (!rootPermsEntry) {
    const allJobsHavePerms =
      jobEntries.length > 0 &&
      jobEntries.every((je) => {
        const jMap = asYamlMap(je.valueNode, doc);
        return jMap !== null && getMapEntry(jMap, 'permissions', doc) !== undefined;
      });

    const targetNode = onEntry?.posNode ?? jobsEntry?.posNode ?? rootMap;
    findings.push(
      createFinding({
        id: 'PG-GHA-006',
        severity: allJobsHavePerms ? 'low' : 'high',
        category: 'security',
        title: 'Missing Top-Level permissions Block',
        message: allJobsHavePerms
          ? 'Workflow omits top-level `permissions:` block (all jobs declare permissions, but top-level least-privilege default is recommended).'
          : 'Workflow omits top-level `permissions:` block; GITHUB_TOKEN may inherit broad default write scopes.',
        file,
        location: getNodeLocation(targetNode, parsed.lineCounter, parsed.source),
        standards: ['OWASP-CICD-2', 'SOC2-CC6.1'],
        remediation: 'Add a top-level `permissions: { contents: read }` block and grant write scopes only to individual jobs that need them.',
        fixable: true,
        maskedExcerpt: 'permissions: <missing>',
      }),
    );
  } else {
    const permScalar = getScalarString(rootPermsEntry.valueNode, doc);
    if (permScalar !== undefined && permScalar.trim().toLowerCase() === 'write-all') {
      findings.push(
        createFinding({
          id: 'PG-GHA-005',
          severity: 'critical',
          category: 'security',
          title: 'Overly Permissive permissions: write-all',
          message: 'Top-level `permissions: write-all` grants write access to every GitHub API scope across all jobs.',
          file,
          location: getNodeLocation(rootPermsEntry.posNode, parsed.lineCounter, parsed.source),
          standards: ['OWASP-CICD-2', 'SOC2-CC6.1'],
          remediation: 'Replace `permissions: write-all` with least-privilege `permissions: { contents: read }`.',
          fixable: true,
          maskedExcerpt: 'permissions: write-all',
        }),
      );
    } else if (isMap(rootPermsEntry.valueNode)) {
      const writeEntries = getMapEntries(rootPermsEntry.valueNode, doc).filter(
        (e) => getScalarString(e.valueNode, doc)?.trim().toLowerCase() === 'write',
      );
      for (const we of writeEntries) {
        findings.push(
          createFinding({
            id: 'PG-GHA-007',
            severity: 'high',
            category: 'security',
            title: 'Broad Write Scope in permissions',
            message: `Top-level \`permissions\` grants \`${we.key}: write\` to every job in the workflow.`,
            file,
            location: getNodeLocation(we.posNode, parsed.lineCounter, parsed.source),
            standards: ['OWASP-CICD-2', 'SOC2-CC6.1'],
            remediation: `Restrict top-level \`permissions\` to read-only (\`contents: read\`) and scope \`${we.key}: write\` only to the specific job that requires it.`,
            fixable: false,
            maskedExcerpt: `${we.key}: write`,
          }),
        );
      }
    }
  }

  // -------------------------------------------------------------------------
  // PG-GHA-018: Missing concurrency with cancel-in-progress: true
  // -------------------------------------------------------------------------
  if (shouldRequireWorkflowConcurrency(rootMap, doc)) {
    const concInfo = inspectWorkflowConcurrency(rootMap, doc);
    if (!concInfo.hasConcurrency) {
      const anchor = onEntry?.posNode ?? jobsEntry?.posNode ?? rootMap;
      findings.push(
        createFinding({
          id: 'PG-GHA-018',
          severity: 'medium',
          category: 'cost',
          title: 'Missing concurrency with cancel-in-progress: true',
          message:
            'Workflow triggered by push/PR omits top-level `concurrency` with `cancel-in-progress: true`, causing duplicate runs to waste CI minutes.',
          file,
          location: getNodeLocation(anchor, parsed.lineCounter, parsed.source),
          standards: ['FINOPS-GHA-CONCURRENCY'],
          remediation:
            'Add top-level `concurrency: { group: "${{ github.workflow }}-${{ github.ref }}", cancel-in-progress: true }`.',
          fixable: true,
          maskedExcerpt: 'concurrency: <missing>',
        }),
      );
    } else if (!concInfo.cancelInProgressTrue && concInfo.entry) {
      findings.push(
        createFinding({
          id: 'PG-GHA-018',
          severity: 'low',
          category: 'cost',
          title: 'Missing concurrency with cancel-in-progress: true',
          message:
            'Workflow declares `concurrency` without `cancel-in-progress: true`, leaving superseded runs queued/billed.',
          file,
          location: getNodeLocation(concInfo.entry.posNode, parsed.lineCounter, parsed.source),
          standards: ['FINOPS-GHA-CONCURRENCY'],
          remediation: 'Set `cancel-in-progress: true` under top-level `concurrency:` for non-deployment CI workflows.',
          fixable: false,
          maskedExcerpt: 'concurrency: cancel-in-progress not true',
        }),
      );
    }
  }

  // -------------------------------------------------------------------------
  // PG-GHA-021: Ungated pull_request_target Trigger
  // -------------------------------------------------------------------------
  if (hasPrTarget) {
    let prtLabeledOnly = false;
    if (onEntry && isMap(onEntry.valueNode)) {
      const prtEntry = getMapEntry(onEntry.valueNode, 'pull_request_target', doc);
      const prtMap = prtEntry ? asYamlMap(prtEntry.valueNode, doc) : null;
      const typesEntry = prtMap ? getMapEntry(prtMap, 'types', doc) : undefined;
      if (typesEntry && isSeq(typesEntry.valueNode)) {
        const types = getSeqItems(typesEntry.valueNode, doc)
          .map((n) => getScalarString(n, doc)?.trim().toLowerCase())
          .filter((s): s is string => s !== undefined);
        if (types.length > 0 && types.every((t) => t === 'labeled')) {
          prtLabeledOnly = true;
        }
      }
    }

    const allJobsGated =
      jobEntries.length > 0 &&
      jobEntries.every((je) => {
        const jMap = asYamlMap(je.valueNode, doc);
        if (!jMap) return false;
        if (getMapEntry(jMap, 'environment', doc) !== undefined) return true;
        const ifEntry = getMapEntry(jMap, 'if', doc);
        const ifStr = ifEntry ? (getScalarString(ifEntry.valueNode, doc) ?? '') : '';
        return SAFE_PRT_IF_RE.test(ifStr);
      });

    if (!prtLabeledOnly && !allJobsGated) {
      const prtNode = triggerNodes.get('pull_request_target') ?? onEntry?.posNode ?? rootMap;
      findings.push(
        createFinding({
          id: 'PG-GHA-021',
          severity: 'high',
          category: 'security',
          title: 'Ungated pull_request_target Trigger',
          message:
            'Workflow triggers on `pull_request_target` without `types: [labeled]`, environment approval, or trusted label/repo `if:` gating.',
          file,
          location: getNodeLocation(prtNode, parsed.lineCounter, parsed.source),
          standards: ['OWASP-CICD-1', 'OWASP-CICD-4'],
          remediation:
            'Prefer `pull_request` when write secrets are not required, or gate `pull_request_target` jobs with `types: [labeled]` plus an approval `environment:`.',
          fixable: false,
          maskedExcerpt: 'on: pull_request_target',
        }),
      );
    }
  }

  // -------------------------------------------------------------------------
  // Per-Job Traversal
  // -------------------------------------------------------------------------
  for (const jobEntry of jobEntries) {
    const jobId = jobEntry.key;
    const jobMap = asYamlMap(jobEntry.valueNode, doc);
    if (!jobMap) continue;

    const jobNameEntry = getMapEntry(jobMap, 'name', doc);
    const jobName = jobNameEntry ? (getScalarString(jobNameEntry.valueNode, doc) ?? '') : '';

    const jobUsesEntry = getMapEntry(jobMap, 'uses', doc);
    const runsOnEntry = getMapEntry(jobMap, 'runs-on', doc);
    const stepsEntry = getMapEntry(jobMap, 'steps', doc);
    const isReusableCaller =
      jobUsesEntry !== undefined && runsOnEntry === undefined && stepsEntry === undefined;

    // Reusable workflow caller checks: PG-GHA-004 / PG-GHA-008
    if (jobUsesEntry) {
      const usesStr = getScalarString(jobUsesEntry.valueNode, doc);
      if (usesStr !== undefined) {
        checkActionUsesRef(usesStr, jobUsesEntry.posNode, file, parsed, findings);
      }

      const secretsEntry = getMapEntry(jobMap, 'secrets', doc);
      const secretsStr = secretsEntry ? getScalarString(secretsEntry.valueNode, doc) : undefined;
      if (secretsEntry && secretsStr !== undefined && secretsStr.trim().toLowerCase() === 'inherit') {
        findings.push(
          createFinding({
            id: 'PG-GHA-008',
            severity: 'high',
            category: 'security',
            title: 'Unrestricted secrets: inherit in Reusable Workflow',
            message: `Job "${jobId}" passes \`secrets: inherit\` to reusable workflow, exposing all repository/org secrets.`,
            file,
            location: getNodeLocation(secretsEntry.posNode, parsed.lineCounter, parsed.source),
            standards: ['OWASP-CICD-6', 'SOC2-CC6.1'],
            remediation:
              'Pass only the exact required secrets explicitly under `secrets: { MY_SECRET: ${{ secrets.MY_SECRET }} }`.',
            fixable: false,
            maskedExcerpt: 'secrets: inherit',
          }),
        );
      }
    }

    // Job-level env secrets (PG-GHA-010)
    const jobEnvEntry = getMapEntry(jobMap, 'env', doc);
    const jobEnvMap = jobEnvEntry ? asYamlMap(jobEnvEntry.valueNode, doc) : null;
    if (jobEnvMap) {
      checkEnvOrWithSecrets(jobEnvMap, doc, `jobs.${jobId}.env:`, file, parsed, findings);
    }

    // Job-level permissions: PG-GHA-005 & PG-GHA-007
    const jobPermsEntry = getMapEntry(jobMap, 'permissions', doc);
    if (jobPermsEntry) {
      const jpScalar = getScalarString(jobPermsEntry.valueNode, doc);
      if (jpScalar !== undefined && jpScalar.trim().toLowerCase() === 'write-all') {
        findings.push(
          createFinding({
            id: 'PG-GHA-005',
            severity: 'critical',
            category: 'security',
            title: 'Overly Permissive permissions: write-all',
            message: `Job "${jobId}" specifies \`permissions: write-all\`, granting write access to all GitHub scopes.`,
            file,
            location: getNodeLocation(jobPermsEntry.posNode, parsed.lineCounter, parsed.source),
            standards: ['OWASP-CICD-2', 'SOC2-CC6.1'],
            remediation: 'Replace `permissions: write-all` with minimal read-only or explicitly scoped permissions.',
            fixable: true,
            maskedExcerpt: 'permissions: write-all',
          }),
        );
      } else if (isMap(jobPermsEntry.valueNode)) {
        const writeEntries = getMapEntries(jobPermsEntry.valueNode, doc).filter(
          (e) => getScalarString(e.valueNode, doc)?.trim().toLowerCase() === 'write',
        );
        const writeNames = writeEntries.map((e) => e.key.toLowerCase());

        if (hasPrTargetOrComment) {
          const dangerousWrites = writeEntries.filter((e) =>
            HIGH_RISK_PR_WRITE_SCOPES.has(e.key.toLowerCase()),
          );
          for (const dw of dangerousWrites) {
            findings.push(
              createFinding({
                id: 'PG-GHA-007',
                severity: 'high',
                category: 'security',
                title: 'Broad Write Scope in permissions',
                message: `Job "${jobId}" grants \`${dw.key}: write\` under privileged trigger (\`pull_request_target\` / \`issue_comment\`).`,
                file,
                location: getNodeLocation(dw.posNode, parsed.lineCounter, parsed.source),
                standards: ['OWASP-CICD-2', 'SOC2-CC6.1'],
                remediation: `Avoid granting \`${dw.key}: write\` in jobs triggered by external PRs or comments.`,
                fixable: false,
                maskedExcerpt: `${dw.key}: write`,
              }),
            );
          }
        } else if (
          writeNames.includes('actions') ||
          writeNames.includes('workflows') ||
          writeEntries.length >= 4
        ) {
          findings.push(
            createFinding({
              id: 'PG-GHA-007',
              severity: 'medium',
              category: 'security',
              title: 'Broad Write Scope in permissions',
              message: `Job "${jobId}" grants broad write permissions (${writeNames.join(', ')}).`,
              file,
              location: getNodeLocation(jobPermsEntry.posNode, parsed.lineCounter, parsed.source),
              standards: ['OWASP-CICD-2', 'SOC2-CC6.1'],
              remediation: 'Scope job permissions to only the minimum required scopes and avoid `actions: write` / `workflows: write`.',
              fixable: false,
              maskedExcerpt: `permissions: ${writeNames.join(', ')}: write`,
            }),
          );
        }
      }
    }

    // Job-level continue-on-error: true (PG-GHA-019)
    const jobCoeEntry = getMapEntry(jobMap, 'continue-on-error', doc);
    if (jobCoeEntry && getScalarBool(jobCoeEntry.valueNode, doc) === true) {
      const isSecurityCheck =
        SECURITY_CHECK_TERMS_RE.test(jobId) || SECURITY_CHECK_TERMS_RE.test(jobName);
      findings.push(
        createFinding({
          id: 'PG-GHA-019',
          severity: isSecurityCheck ? 'high' : 'medium',
          category: 'reliability',
          title: 'continue-on-error: true Silencing Security/Verification Checks',
          message: `Job "${jobId}" sets literal \`continue-on-error: true\`, masking CI failures.`,
          file,
          location: getNodeLocation(jobCoeEntry.posNode, parsed.lineCounter, parsed.source),
          standards: ['OWASP-CICD-9', 'OWASP-CICD-10'],
          remediation: 'Remove `continue-on-error: true` or restrict it to an explicit experimental matrix flag.',
          fixable: false,
          maskedExcerpt: 'continue-on-error: true',
        }),
      );
    }

    // PG-GHA-017: Missing or Excessive Job timeout-minutes (normal jobs only)
    if (!isReusableCaller && (runsOnEntry !== undefined || stepsEntry !== undefined)) {
      const timeoutEntry = getMapEntry(jobMap, 'timeout-minutes', doc);
      if (!timeoutEntry) {
        findings.push(
          createFinding({
            id: 'PG-GHA-017',
            severity: 'medium',
            category: 'reliability',
            title: 'Missing or Excessive Job timeout-minutes',
            message: `Job "${jobId}" omits \`timeout-minutes\` and defaults to 360 minutes (6 hours), risking runaway runner charges.`,
            file,
            location: getNodeLocation(
              runsOnEntry?.posNode ?? jobEntry.posNode,
              parsed.lineCounter,
              parsed.source,
            ),
            standards: ['FINOPS-GHA-TIMEOUT', 'OWASP-CICD-7'],
            remediation: 'Set an explicit `timeout-minutes` value (e.g., `timeout-minutes: 30`) on every job.',
            fixable: true,
            maskedExcerpt: `jobs.${jobId}: timeout-minutes <missing>`,
          }),
        );
      } else {
        const timeoutNum = getScalarNumber(timeoutEntry.valueNode, doc);
        if (timeoutNum !== undefined && timeoutNum > 120) {
          findings.push(
            createFinding({
              id: 'PG-GHA-017',
              severity: 'low',
              category: 'reliability',
              title: 'Missing or Excessive Job timeout-minutes',
              message: `Job "${jobId}" sets \`timeout-minutes: ${timeoutNum}\` (> 120 minutes), exposing CI spend to hung jobs.`,
              file,
              location: getNodeLocation(timeoutEntry.posNode, parsed.lineCounter, parsed.source),
              standards: ['FINOPS-GHA-TIMEOUT', 'OWASP-CICD-7'],
              remediation: 'Reduce `timeout-minutes` to match normal job duration plus safety margin (<= 120 minutes).',
              fixable: false,
              maskedExcerpt: `timeout-minutes: ${timeoutNum}`,
            }),
          );
        }
      }
    }

    // Job container & services: PG-GHA-012 & PG-GHA-024
    const containerEntry = getMapEntry(jobMap, 'container', doc);
    if (containerEntry?.valueNode) {
      const containerStr = getScalarString(containerEntry.valueNode, doc);
      if (containerStr !== undefined) {
        checkImageRefPinning(
          containerStr,
          containerEntry.posNode,
          `jobs.${jobId}.container`,
          file,
          parsed,
          findings,
        );
      } else if (isMap(containerEntry.valueNode)) {
        checkContainerHardening(
          containerEntry.valueNode,
          doc,
          `jobs.${jobId}.container`,
          file,
          parsed,
          findings,
        );
      }
    }

    const servicesEntry = getMapEntry(jobMap, 'services', doc);
    const servicesMap = servicesEntry ? asYamlMap(servicesEntry.valueNode, doc) : null;
    if (servicesMap) {
      for (const svcEntry of getMapEntries(servicesMap, doc)) {
        const svcMap = asYamlMap(svcEntry.valueNode, doc);
        if (svcMap) {
          checkContainerHardening(
            svcMap,
            doc,
            `jobs.${jobId}.services.${svcEntry.key}`,
            file,
            parsed,
            findings,
          );
        }
      }
    }

    // Collect step summaries first (needed for Apple check, workflow_run, and artifact verify check)
    const stepNodes = stepsEntry && isSeq(stepsEntry.valueNode)
      ? getSeqItems(stepsEntry.valueNode, doc)
      : [];

    const stepUsesList: string[] = [];
    const stepRunsList: string[] = [];
    let jobHasChecksumVerification = false;
    let jobHasShellRun = false;
    let jobDownloadsWorkflowRunArtifactsOrHead = false;
    let workflowRunDownloadNode: Node | Pair | null = null;

    for (const sNode of stepNodes) {
      const sMap = asYamlMap(sNode, doc);
      if (!sMap) continue;
      const uEntry = getMapEntry(sMap, 'uses', doc);
      const uStr = uEntry ? (getScalarString(uEntry.valueNode, doc) ?? '') : '';
      const rEntry = getMapEntry(sMap, 'run', doc);
      const rStr = rEntry ? (getScalarString(rEntry.valueNode, doc) ?? '') : '';

      if (uStr.length > 0) stepUsesList.push(uStr);
      if (rStr.length > 0) {
        stepRunsList.push(rStr);
        jobHasShellRun = true;
        if (CHECKSUM_VERIFY_RE.test(rStr)) {
          jobHasChecksumVerification = true;
        }
        if (/\bgh\s+run\s+download\b/i.test(rStr)) {
          jobDownloadsWorkflowRunArtifactsOrHead = true;
          workflowRunDownloadNode = workflowRunDownloadNode ?? rEntry?.posNode ?? sMap;
        }
      }
    }

    // Matrix expansion for runs-on checks (PG-GHA-011 self-hosted & PG-GHA-025 macOS)
    if (!isReusableCaller && runsOnEntry) {
      const matrix = expandJobMatrix(jobMap, doc);
      let flaggedSelfHosted = false;
      let flaggedMacos = false;

      for (const row of matrix.rows) {
        const labels = resolveRunsOnLabels(runsOnEntry.valueNode, doc, row);
        const runner = resolveRunnerRate(labels);

        if (!flaggedSelfHosted && hasUntrustedTrigger && runner.isSelfHosted) {
          flaggedSelfHosted = true;
          findings.push(
            createFinding({
              id: 'PG-GHA-011',
              severity: 'critical',
              category: 'security',
              title: 'self-hosted Runner Exposed to Untrusted PR/Public Triggers',
              message: `Job "${jobId}" executes on a \`self-hosted\` runner under untrusted trigger(s), allowing forked PRs to compromise internal runner infrastructure.`,
              file,
              location: getNodeLocation(runsOnEntry.posNode, parsed.lineCounter, parsed.source),
              standards: ['OWASP-CICD-7', 'OWASP-CICD-1'],
              remediation:
                'Use ephemeral GitHub-hosted runners for public/PR workflows, or strictly isolate self-hosted runners behind protected `push`-only branches.',
              fixable: false,
              maskedExcerpt: `runs-on: ${labels.join(', ')}`,
            }),
          );
        }

        if (
          !flaggedMacos &&
          runner.os === 'macos' &&
          !isAppleWorkloadJob(jobId, jobName, stepUsesList, stepRunsList)
        ) {
          flaggedMacos = true;
          findings.push(
            createFinding({
              id: 'PG-GHA-025',
              severity: 'medium',
              category: 'cost',
              title: 'High-Cost macOS Runner Used for Non-Apple Workload',
              message: `Job "${jobId}" runs on "${labels.join(', ')}" ($0.062+/min, ~10-12x Linux) without Apple/Xcode/Swift workload indicators.`,
              file,
              location: getNodeLocation(runsOnEntry.posNode, parsed.lineCounter, parsed.source),
              standards: ['FINOPS-GHA-COST'],
              remediation:
                'Switch non-Apple jobs to `ubuntu-24.04-arm` ($0.005/min) or `ubuntu-latest` ($0.006/min) to cut CI runner spend by up to 92%.',
              fixable: false,
              maskedExcerpt: `runs-on: ${labels.join(', ')}`,
            }),
          );
        }
      }
    }

    // -----------------------------------------------------------------------
    // Per-Step Rules
    // -----------------------------------------------------------------------
    let jobHasActionsCache = false;
    let jobHasPackageInstall = false;
    const uncachedSetupSteps: Array<{
      uses: string;
      posNode: Parameters<typeof getNodeLocation>[0];
    }> = [];

    for (const stepNode of stepNodes) {
      const stepMap = asYamlMap(stepNode, doc);
      if (!stepMap) continue;

      const stepNameEntry = getMapEntry(stepMap, 'name', doc);
      const stepName = stepNameEntry ? (getScalarString(stepNameEntry.valueNode, doc) ?? '') : '';

      const stepUsesEntry = getMapEntry(stepMap, 'uses', doc);
      const stepUses = stepUsesEntry ? (getScalarString(stepUsesEntry.valueNode, doc) ?? '') : '';

      const stepWithEntry = getMapEntry(stepMap, 'with', doc);
      const stepWithMap = stepWithEntry ? asYamlMap(stepWithEntry.valueNode, doc) : null;

      const stepEnvEntry = getMapEntry(stepMap, 'env', doc);
      const stepEnvMap = stepEnvEntry ? asYamlMap(stepEnvEntry.valueNode, doc) : null;

      const stepRunEntry = getMapEntry(stepMap, 'run', doc);
      const stepRunScalar: Scalar | null = stepRunEntry
        ? asYamlScalar(stepRunEntry.valueNode, doc)
        : null;
      const stepRun =
        stepRunScalar && typeof stepRunScalar.value === 'string' ? stepRunScalar.value : undefined;

      // Step env & with secrets (PG-GHA-010)
      if (stepEnvMap) {
        checkEnvOrWithSecrets(stepEnvMap, doc, `jobs.${jobId}.steps.env:`, file, parsed, findings);
      }
      if (stepWithMap) {
        checkEnvOrWithSecrets(stepWithMap, doc, `jobs.${jobId}.steps.with:`, file, parsed, findings);
      }

      // Step continue-on-error: true (PG-GHA-019)
      const stepCoeEntry = getMapEntry(stepMap, 'continue-on-error', doc);
      if (stepCoeEntry && getScalarBool(stepCoeEntry.valueNode, doc) === true) {
        const checkTarget = `${stepName} ${stepUses} ${stepRun ?? ''}`;
        const isSecurityCheck = SECURITY_CHECK_TERMS_RE.test(checkTarget);
        findings.push(
          createFinding({
            id: 'PG-GHA-019',
            severity: isSecurityCheck ? 'high' : 'medium',
            category: 'reliability',
            title: 'continue-on-error: true Silencing Security/Verification Checks',
            message: `Step "${stepName || stepUses || jobId}" sets literal \`continue-on-error: true\`, silently swallowing failures.`,
            file,
            location: getNodeLocation(stepCoeEntry.posNode, parsed.lineCounter, parsed.source),
            standards: ['OWASP-CICD-9', 'OWASP-CICD-10'],
            remediation: 'Remove `continue-on-error: true` from verification and security check steps.',
            fixable: false,
            maskedExcerpt: 'continue-on-error: true',
          }),
        );
      }

      // Action `uses:` checks
      if (stepUsesEntry && stepUses.length > 0) {
        // PG-GHA-004 & PG-GHA-023
        checkActionUsesRef(stepUses, stepUsesEntry.posNode, file, parsed, findings);

        const usesLower = stepUses.toLowerCase();

        // actions/checkout checks: PG-GHA-001, PG-GHA-013, PG-GHA-016
        if (/^actions\/checkout(?:@|$)/.test(usesLower)) {
          const refEntry = stepWithMap ? getMapEntry(stepWithMap, 'ref', doc) : undefined;
          const refVal = refEntry ? (getScalarString(refEntry.valueNode, doc) ?? '') : '';
          const repoEntry = stepWithMap ? getMapEntry(stepWithMap, 'repository', doc) : undefined;
          const repoVal = repoEntry ? (getScalarString(repoEntry.valueNode, doc) ?? '') : '';
          const normRefVal = normalizeGhaExpressionPath(refVal);
          const normRepoVal = normalizeGhaExpressionPath(repoVal);

          // PG-GHA-001: pull_request_target / issue_comment + PR head checkout RCE
          if (
            hasPrTargetOrComment &&
            (PR_HEAD_REF_RE.test(normRefVal) || PR_HEAD_REPO_RE.test(normRepoVal))
          ) {
            findings.push(
              createFinding({
                id: 'PG-GHA-001',
                severity: 'critical',
                category: 'security',
                title: 'pull_request_target with PR Head Checkout RCE',
                message: `Job "${jobId}" runs on \`pull_request_target\`/\`issue_comment\` and checks out untrusted PR head code ("${refVal || repoVal}"), enabling arbitrary code execution with repository secrets.`,
                file,
                location: getNodeLocation(
                  refEntry?.posNode ?? repoEntry?.posNode ?? stepUsesEntry.posNode,
                  parsed.lineCounter,
                  parsed.source,
                ),
                standards: ['OWASP-CICD-4', 'OWASP-CICD-1', 'SOC2-CC6.1'],
                remediation:
                  'Never check out untrusted PR head commits in a `pull_request_target` workflow. Split untrusted builds into a `pull_request` workflow and consume artifacts safely.',
                fixable: false,
                maskedExcerpt: `with.ref: ${refVal || repoVal}`,
              }),
            );
          }

          // PG-GHA-013 tracking: workflow_run checking out triggering head_sha/head_branch
          if (hasWorkflowRun && WORKFLOW_RUN_HEAD_RE.test(`${normRefVal} ${normRepoVal}`)) {
            jobDownloadsWorkflowRunArtifactsOrHead = true;
            workflowRunDownloadNode =
              workflowRunDownloadNode ?? refEntry?.posNode ?? stepUsesEntry.posNode;
          }

          // PG-GHA-016: actions/checkout persisting GITHUB_TOKEN credentials
          const persistEntry = stepWithMap
            ? getMapEntry(stepWithMap, 'persist-credentials', doc)
            : undefined;
          const persistBool = persistEntry ? getScalarBool(persistEntry.valueNode, doc) : undefined;
          const persistStr = persistEntry
            ? getScalarString(persistEntry.valueNode, doc)?.trim().toLowerCase()
            : undefined;
          const isDisabled = persistBool === false || persistStr === 'false';

          if (!isDisabled) {
            findings.push(
              createFinding({
                id: 'PG-GHA-016',
                severity: 'medium',
                category: 'security',
                title: 'actions/checkout Persisting GITHUB_TOKEN Credentials',
                message: `\`actions/checkout\` in job "${jobId}" persists GITHUB_TOKEN in \`.git/config\`, exposing credentials to subsequent untrusted build scripts.`,
                file,
                location: getNodeLocation(
                  persistEntry?.posNode ?? stepUsesEntry.posNode,
                  parsed.lineCounter,
                  parsed.source,
                ),
                standards: ['OWASP-CICD-6', 'OWASP-CICD-2'],
                remediation: 'Add `persist-credentials: false` under `with:` on every `actions/checkout` step.',
                fixable: true,
                maskedExcerpt: `uses: ${stepUses}`,
              }),
            );
          }
        }

        // PG-GHA-003: Untrusted ${{ ... }} injection in actions/github-script
        if (/^actions\/github-script(?:@|$)/.test(usesLower) && stepWithMap) {
          const scriptEntry = getMapEntry(stepWithMap, 'script', doc);
          const scriptScalar = scriptEntry ? asYamlScalar(scriptEntry.valueNode, doc) : null;
          if (scriptScalar && typeof scriptScalar.value === 'string') {
            const untrusted = findUntrustedExpressions(scriptScalar.value, {
              includeInputs: true,
            });
            for (const match of untrusted) {
              findings.push(
                createFinding({
                  id: 'PG-GHA-003',
                  severity: 'critical',
                  category: 'security',
                  title: 'Untrusted ${{ ... }} Injection in actions/github-script',
                  message: `\`actions/github-script\` interpolates untrusted expression \`${match.fullMatch}\` directly into JavaScript source.`,
                  file,
                  location: locateSubstringInScalar(
                    scriptScalar,
                    match.index,
                    match.length,
                    parsed.lineCounter,
                    parsed.source,
                  ),
                  standards: ['OWASP-CICD-4', 'ISO-27001-A.8.25'],
                  remediation:
                    'Access event payloads through the safe `context.payload` JS object or pass values via step `env:` and read `process.env.*`.',
                  fixable: false,
                  maskedExcerpt: match.fullMatch,
                }),
              );
            }
          }
        }

        // PG-GHA-020 & PG-GHA-013: Artifact download / unverified extraction
        if (
          /^actions\/download-artifact(?:@|$)/.test(usesLower) ||
          /^dawidd6\/action-download-artifact(?:@|$)/.test(usesLower)
        ) {
          if (hasWorkflowRun) {
            jobDownloadsWorkflowRunArtifactsOrHead = true;
            workflowRunDownloadNode = workflowRunDownloadNode ?? stepUsesEntry.posNode;
          }

          const hasCrossRunRef =
            stepWithMap !== null &&
            (getMapEntry(stepWithMap, 'run-id', doc) !== undefined ||
              getMapEntry(stepWithMap, 'github-token', doc) !== undefined);
          const pathEntry = stepWithMap ? getMapEntry(stepWithMap, 'path', doc) : undefined;
          const pathVal = pathEntry ? (getScalarString(pathEntry.valueNode, doc) ?? '').trim() : '';
          const extractsToWorkspaceRoot = pathVal === '' || pathVal === '.' || pathVal === './';

          if ((hasCrossRunRef || extractsToWorkspaceRoot) && !jobHasChecksumVerification) {
            const isElevated = hasWorkflowRun || hasPrTarget;
            findings.push(
              createFinding({
                id: 'PG-GHA-020',
                severity: isElevated ? 'high' : 'medium',
                category: 'security',
                title: 'Unverified Artifact Download / Extraction',
                message: hasCrossRunRef
                  ? `Step downloads cross-run artifacts via "${stepUses}" without checksum or attestation verification in job "${jobId}".`
                  : `Step downloads artifacts directly into workspace root via "${stepUses}" without checksum or attestation verification.`,
                file,
                location: getNodeLocation(stepUsesEntry.posNode, parsed.lineCounter, parsed.source),
                standards: ['OWASP-CICD-9', 'OWASP-CICD-4'],
                remediation:
                  'Download artifacts into an isolated subdirectory (`with.path`) and verify SHA-256 checksums (`sha256sum -c`) or `gh attestation verify` before executing contents.',
                fixable: false,
                maskedExcerpt: `uses: ${stepUses}`,
              }),
            );
          }
        }

        // PG-GHA-026: Deprecated legacy v1/v2/v3 first-party Node 16/20 action major tags
        if (
          /^actions\/(?:checkout|setup-node|setup-python|setup-go|setup-java|upload-artifact|download-artifact|cache)@v[123](?:\.|$)/.test(
            usesLower,
          )
        ) {
          findings.push(
            createFinding({
              id: 'PG-GHA-026',
              severity: 'medium',
              category: 'reliability',
              title: 'Deprecated Legacy GitHub Action Major Version (Node 16/20)',
              message: `Step uses legacy action tag "${stepUses}" targeting deprecated Node 16/20 runtimes in job "${jobId}".`,
              file,
              location: getNodeLocation(stepUsesEntry.posNode, parsed.lineCounter, parsed.source),
              standards: ['OWASP-CICD-9'],
              remediation:
                'Upgrade to the latest Node 24-compatible major release and pin to an immutable 40-character commit SHA.',
              fixable: false,
              maskedExcerpt: `uses: ${stepUses}`,
            }),
          );
        }

        // PG-GHA-027 tracking: actions/cache or setup-* with/without dependency caching
        if (/^actions\/cache(?:\/|$|@)/.test(usesLower)) {
          jobHasActionsCache = true;
        } else if (/^actions\/setup-(?:node|python|go|java)(?:@|$)/.test(usesLower)) {
          const cacheEntry = stepWithMap ? getMapEntry(stepWithMap, 'cache', doc) : undefined;
          const cacheVal = cacheEntry ? getScalarString(cacheEntry.valueNode, doc)?.trim() : undefined;
          const cacheBool = cacheEntry ? getScalarBool(cacheEntry.valueNode, doc) : undefined;
          const hasCacheConfigured =
            (cacheVal !== undefined && cacheVal.length > 0 && cacheVal.toLowerCase() !== 'false') ||
            cacheBool === true;
          if (!hasCacheConfigured) {
            uncachedSetupSteps.push({ uses: stepUses, posNode: stepUsesEntry.posNode });
          }
        }
      }

      // ---------------------------------------------------------------------
      // Shell `run:` checks: PG-GHA-002, 009, 010, 014, 015, 022
      // ---------------------------------------------------------------------
      if (stepRunScalar && stepRun !== undefined && stepRun.length > 0) {
        if (
          /\b(?:npm\s+(?:ci|install)|pnpm\s+install|yarn(?:\s+install)?|pip3?\s+install|poetry\s+install|uv\s+sync|go\s+mod\s+download|mvn\s+|gradle\s+|\.\/gradlew\b)/i.test(
            stepRun,
          )
        ) {
          jobHasPackageInstall = true;
        }
        // PG-GHA-002: Untrusted ${{ ... }} expression injection in run:
        const untrustedRunExprs = findUntrustedExpressions(stepRun, { includeInputs: false });
        for (const match of untrustedRunExprs) {
          findings.push(
            createFinding({
              id: 'PG-GHA-002',
              severity: 'critical',
              category: 'security',
              title: 'Untrusted ${{ ... }} Expression Injection in run:',
              message: `Shell \`run:\` interpolates attacker-controlled expression \`${match.fullMatch}\`, enabling command injection.`,
              file,
              location: locateSubstringInScalar(
                stepRunScalar,
                match.index,
                match.length,
                parsed.lineCounter,
                parsed.source,
              ),
              standards: ['OWASP-CICD-4', 'ISO-27001-A.8.25'],
              remediation:
                'Bind the expression to an intermediate step `env:` variable and reference it safely quoted (`"$MY_VAR"`) inside `run:`.',
              fixable: false,
              maskedExcerpt: match.fullMatch,
            }),
          );
        }

        // PG-GHA-022: Untrusted workflow_dispatch input interpolation in run:
        const inputExprs = findWorkflowInputExpressions(stepRun);
        for (const match of inputExprs) {
          const decl = workflowDispatchInputs.get(match.inputName);
          const isSafeBoolean = decl?.type === 'boolean';
          const isSafeChoice =
            decl?.type === 'choice' &&
            decl.options !== undefined &&
            decl.options.length > 0 &&
            decl.options.every((opt) => SAFE_CHOICE_OPTION_RE.test(opt));

          if (isSafeBoolean || isSafeChoice) continue;

          findings.push(
            createFinding({
              id: 'PG-GHA-022',
              severity: 'high',
              category: 'security',
              title: 'Untrusted workflow_dispatch Input Interpolation in run:',
              message: `Shell \`run:\` directly interpolates workflow input \`${match.fullMatch}\` without strict type validation.`,
              file,
              location: locateSubstringInScalar(
                stepRunScalar,
                match.index,
                match.length,
                parsed.lineCounter,
                parsed.source,
              ),
              standards: ['OWASP-CICD-4'],
              remediation:
                'Pass `${{ inputs.<name> }}` through a step `env:` variable and quote `"$VAR"` in shell, or restrict the input to `type: boolean` / safe `choice`.',
              fixable: false,
              maskedExcerpt: match.fullMatch,
            }),
          );
        }

        // PG-GHA-009: Unverified remote script piped to shell (curl|bash)
        for (const pattern of CURL_PIPE_SHELL_PATTERNS) {
          const m = pattern.exec(stepRun);
          if (m && m.index !== undefined) {
            findings.push(
              createFinding({
                id: 'PG-GHA-009',
                severity: 'critical',
                category: 'security',
                title: 'Unverified Remote Script Piped to Shell (curl|bash)',
                message: `Step in job "${jobId}" executes an unverified remote script directly via shell pipeline or eval.`,
                file,
                location: locateSubstringInScalar(
                  stepRunScalar,
                  m.index,
                  m[0].length,
                  parsed.lineCounter,
                  parsed.source,
                ),
                standards: ['OWASP-CICD-8', 'OWASP-CICD-4'],
                remediation:
                  'Download the script or binary to a file, verify its pinned SHA-256 checksum, and then execute it.',
                fixable: false,
                maskedExcerpt: m[0],
              }),
            );
            break;
          }
        }

        // PG-GHA-010: Hardcoded provider secret inside run:
        const runSecret = detectProviderSecretInText(stepRun);
        if (runSecret) {
          findings.push(
            createFinding({
              id: 'PG-GHA-010',
              severity: 'critical',
              category: 'security',
              title: 'Hardcoded Secret or Credential in Workflow',
              message: `Hardcoded ${runSecret.provider} detected inside \`run:\` script in job "${jobId}".`,
              file,
              location: locateSubstringInScalar(
                stepRunScalar,
                runSecret.index,
                runSecret.length,
                parsed.lineCounter,
                parsed.source,
              ),
              standards: ['OWASP-CICD-6', 'SOC2-CC6.1'],
              remediation:
                'Rotate the exposed credential immediately and inject it via GitHub Actions `${{ secrets.<NAME> }}`.',
              fixable: false,
              maskedExcerpt: buildMaskedSecretExcerpt('run:', runSecret.provider),
            }),
          );
        }

        // PG-GHA-014: Unsafe write / injection to GITHUB_ENV or GITHUB_PATH (strictly O(N) linear)
        const runLines = stepRun.split('\n');
        let lineOffset = 0;
        for (const rawLine of runLines) {
          const upperLine = rawLine.toUpperCase();
          const envIdx = upperLine.lastIndexOf('GITHUB_ENV');
          const pathIdx = upperLine.lastIndexOf('GITHUB_PATH');
          const targetIdx = Math.max(envIdx, pathIdx);
          if (targetIdx >= 0) {
            const beforeTarget = rawLine.slice(0, targetIdx);
            const writesGithubEnvOrPath =
              /(?:>>?|tee\s+(?:-a\s+)?|Out-File|Add-Content)/i.test(beforeTarget) &&
              /["']?\$?\{?(?:env:)?GITHUB_(?:ENV|PATH)\b/i.test(rawLine);

            if (writesGithubEnvOrPath) {
              const lineUntrusted = findUntrustedExpressions(rawLine, { includeInputs: true });
              const lineExprs = extractGhaExpressions(rawLine);
              const cmdSubstStart = rawLine.indexOf('$(');
              const hasParenSubst =
                cmdSubstStart >= 0 && rawLine.indexOf(')', cmdSubstStart + 2) > cmdSubstStart + 2;
              const btStart = rawLine.indexOf('`');
              const hasBacktickSubst =
                btStart >= 0 && rawLine.indexOf('`', btStart + 1) > btStart + 1;
              const hasCmdSubst = hasParenSubst || hasBacktickSubst;
              const hasDangerousVar = DANGEROUS_GITHUB_ENV_VARS_RE.test(rawLine);

              if (lineUntrusted.length > 0 || lineExprs.length > 0 || hasCmdSubst || hasDangerousVar) {
                const isCritical = lineUntrusted.length > 0 || hasDangerousVar;
                findings.push(
                  createFinding({
                    id: 'PG-GHA-014',
                    severity: isCritical ? 'critical' : 'high',
                    category: 'security',
                    title: 'Unsafe Write / Injection to GITHUB_ENV or GITHUB_PATH',
                    message: hasDangerousVar
                      ? `Step writes a dangerous runtime loader/interpreter variable into GITHUB_ENV in job "${jobId}".`
                      : `Step writes dynamic or untrusted data into GITHUB_ENV/GITHUB_PATH without multiline delimiter sanitization.`,
                    file,
                    location: locateSubstringInScalar(
                      stepRunScalar,
                      lineOffset,
                      Math.max(1, rawLine.length),
                      parsed.lineCounter,
                      parsed.source,
                    ),
                    standards: ['OWASP-CICD-4'],
                    remediation:
                      'Validate inputs before writing to `$GITHUB_ENV` / `$GITHUB_PATH`, use randomized heredoc delimiters (`EOF_$(openssl rand -hex 8)`), and never export `LD_PRELOAD`/`NODE_OPTIONS`.',
                    fixable: false,
                    maskedExcerpt: rawLine.trim(),
                  }),
                );
              }
            }
          }
          lineOffset += rawLine.length + 1;
        }

        // PG-GHA-015: Deprecated / removed GitHub workflow commands
        const depMatch = DEPRECATED_GHA_COMMAND_RE.exec(stepRun);
        if (depMatch && depMatch.index !== undefined) {
          const cmd = depMatch[1] ?? 'set-output';
          findings.push(
            createFinding({
              id: 'PG-GHA-015',
              severity: 'medium',
              category: 'reliability',
              title: 'Deprecated / Removed GitHub Workflow Commands',
              message: `Step invokes deprecated workflow command \`::${cmd}\`, which is disabled on modern GitHub runners.`,
              file,
              location: locateSubstringInScalar(
                stepRunScalar,
                depMatch.index,
                depMatch[0].length,
                parsed.lineCounter,
                parsed.source,
              ),
              standards: ['OWASP-CICD-4', 'OWASP-CICD-7'],
              remediation:
                'Migrate `::set-output` to `$GITHUB_OUTPUT`, `::save-state` to `$GITHUB_STATE`, `::set-env` to `$GITHUB_ENV`, and `::add-path` to `$GITHUB_PATH`.',
              fixable: false,
              maskedExcerpt: depMatch[0],
            }),
          );
        }

        // PG-GHA-028: Unpinned remote package execution via npx -y / uvx / pipx run
        const unpinnedExecRe =
          /\b(?:npx\s+(?:-[a-zA-Z]*y[a-zA-Z]*|--yes)\s+(?:--package[=\s]+)?|uvx\s+(?:--from\s+)?|pipx\s+run\s+)([@a-zA-Z0-9._/=-]+)/g;
        let execMatch: RegExpExecArray | null;
        while ((execMatch = unpinnedExecRe.exec(stepRun)) !== null) {
          const pkgToken = execMatch[1] ?? '';
          if (!pkgToken || pkgToken.startsWith('-') || pkgToken.startsWith('$')) continue;
          const isVersionPinned =
            /@\d+\.\d+/.test(pkgToken) || /==\d+\.\d+/.test(pkgToken) || /@[0-9a-f]{40}\b/i.test(pkgToken);
          if (isVersionPinned) continue;
          findings.push(
            createFinding({
              id: 'PG-GHA-028',
              severity: 'high',
              category: 'security',
              title: 'Unpinned Ephemeral Package Execution (npx -y / uvx / pipx)',
              message: `Step executes unpinned remote package "${pkgToken}" via \`${execMatch[0].trim()}\` in job "${jobId}", creating a CI supply-chain RCE vector if upstream publishes a malicious version.`,
              file,
              location: locateSubstringInScalar(
                stepRunScalar,
                execMatch.index,
                execMatch[0].length,
                parsed.lineCounter,
                parsed.source,
              ),
              standards: ['OWASP-CICD-8', 'OWASP-CICD-9'],
              remediation:
                'Pin ephemeral CLI tools to an exact immutable version (e.g., `npx -y pkg@1.2.3` or `uvx tool==1.2.3`) or install from your committed lockfile.',
              fixable: false,
              maskedExcerpt: execMatch[0].trim(),
            }),
          );
          break;
        }
      }
    }

    // PG-GHA-013: Privileged workflow_run consuming untrusted artifacts/code alongside shell run:
    if (hasWorkflowRun && jobDownloadsWorkflowRunArtifactsOrHead && jobHasShellRun) {
      findings.push(
        createFinding({
          id: 'PG-GHA-013',
          severity: 'high',
          category: 'security',
          title: 'Privileged workflow_run Consuming Untrusted Artifacts/Code',
          message: `Job "${jobId}" runs under privileged \`workflow_run\` trigger, downloads artifacts or head code from the triggering run, and executes shell commands.`,
          file,
          location: getNodeLocation(
            workflowRunDownloadNode ?? jobEntry.posNode,
            parsed.lineCounter,
            parsed.source,
          ),
          standards: ['OWASP-CICD-4', 'OWASP-CICD-1'],
          remediation:
            'Treat `workflow_run` artifacts as untrusted data: never execute scripts or binaries from them, extract into an isolated directory, and verify checksums/signatures.',
          fixable: false,
          maskedExcerpt: `workflow_run job: ${jobId}`,
        }),
      );
    }

    // PG-GHA-027: Missing dependency cache on setup-node/python/go/java in package-installing jobs
    if (jobHasPackageInstall && !jobHasActionsCache && uncachedSetupSteps.length > 0) {
      for (const setup of uncachedSetupSteps) {
        findings.push(
          createFinding({
            id: 'PG-GHA-027',
            severity: 'low',
            category: 'cost',
            title: 'Missing Dependency Cache on Package-Installing Job',
            message: `Job "${jobId}" installs packages without configuring \`with.cache\` on "${setup.uses}" or \`actions/cache\`, increasing CI duration and whole-minute runner billing.`,
            file,
            location: getNodeLocation(setup.posNode, parsed.lineCounter, parsed.source),
            standards: ['FINOPS-GHA-COST'],
            remediation:
              'Enable built-in dependency caching (e.g., `cache: "npm"`, `cache: "pnpm"`, `cache: "pip"`, or `actions/cache`) to cut repeat install time and reduce whole-minute runner rounding waste.',
            fixable: false,
            maskedExcerpt: `uses: ${setup.uses}`,
          }),
        );
      }
    }
  }

  const hasPrtRce = findings.some((f) => f.id === 'PG-GHA-001');
  const deduplicated = hasPrtRce ? findings.filter((f) => f.id !== 'PG-GHA-021') : findings;
  return sortFindingsDeterministically(deduplicated);
}

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  applyPolicy,
  auditConfig,
  autofixConfig,
  computePostureScore,
  createCombinedPatch,
  createFixedBundleZip,
  createZipArchive,
  exportExecutiveReportHtml,
  exportJunitXml,
  exportSarif,
  filterFindings,
  getSampleById,
  parsePolicy,
  parsePresetHash,
  type ArtifactTypeOption,
  type AuditResult,
  type AutofixResult,
  type BatchAuditResult,
  type BatchFileInput,
  type PipeGuardPolicy,
  type PipeGuardSampleId,
  type Severity,
} from '@suite/pipeguard-core';
import { getRouteMeta, type SuiteRoute } from '@suite/config';
import { downloadBinaryFile, downloadTextFile } from '../lib/download';
import { hasProAccess, type ActiveLicenseState } from '../lib/licenseStore';
import {
  runPgAudit,
  runPgAutofix,
  runPgBatchFiles,
  runPgBatchZip,
} from '../lib/workerClient';

export interface PipeGuardPageProps {
  route: SuiteRoute;
  license: ActiveLicenseState;
  onRequirePro: (reason: string) => void;
}

const SEVERITY_BADGE: Record<string, string> = {
  critical: 'bg-rose-900/80 text-rose-200 border-rose-500/60',
  high: 'bg-orange-900/80 text-orange-200 border-orange-500/60',
  medium: 'bg-amber-900/80 text-amber-200 border-amber-500/60',
  low: 'bg-sky-900/80 text-sky-200 border-sky-500/60',
  info: 'bg-slate-800 text-slate-300 border-slate-600',
};

const GRADE_STYLE: Record<string, string> = {
  A: 'bg-emerald-900/80 text-emerald-200 border-emerald-500/60',
  B: 'bg-cyan-900/80 text-cyan-200 border-cyan-500/60',
  C: 'bg-amber-900/80 text-amber-200 border-amber-500/60',
  D: 'bg-orange-900/80 text-orange-200 border-orange-500/60',
  F: 'bg-rose-900/80 text-rose-200 border-rose-500/60',
};

const ROUTE_HEADERS: Partial<Record<SuiteRoute, { title: string; subtitle: string }>> = {
  '/pipeguard/': {
    title: 'PipeGuard — Local GitHub Actions, Docker & K8s Security + Cost Auditor',
    subtitle: '70+ security rules, Nov 2026 CI runner cost simulator, and deterministic git-apply auto-fix diffs.',
  },
  '/pipeguard/github-actions-audit/': {
    title: 'GitHub Actions Security Linter & 2026 Runner Cost Simulator',
    subtitle: 'Detect pull_request_target RCE, script injection, unpinned actions, and whole-minute runner rounding waste.',
  },
  '/pipeguard/dockerfile-linter/': {
    title: 'Client-Side Dockerfile CIS Security & Layer-Cache Linter',
    subtitle: 'Check non-root USER, pinned base tags, secret ENV/ARG hygiene, apt cleanup, and multi-stage caching.',
  },
  '/pipeguard/k8s-hardening/': {
    title: 'Multi-Document Kubernetes Hardening & RBAC Security Auditor',
    subtitle: 'Audit multi-doc Kubernetes YAML and Docker Compose stacks against NSA/CISA hardening controls.',
  },
};

function parseSafeNonNegative(raw: string, fallback: number): number {
  const trimmed = raw.trim();
  if (!trimmed) return 0;
  const n = Number(trimmed);
  if (!Number.isFinite(n) || n < 0) return fallback;
  return n;
}

const SYNC_AUDIT_CHAR_LIMIT = 25_000;

type PgBatchSource =
  | { kind: 'zip'; bytes: ArrayBuffer }
  | { kind: 'files'; files: BatchFileInput[] };

export function PipeGuardPage({ route, license, onRequirePro }: PipeGuardPageProps) {
  const isPro = hasProAccess(license, 'pipeguard');

  const [inputText, setInputText] = useState('');
  const [fileName, setFileName] = useState('workflow.yml');
  const [typeOption, setTypeOption] = useState<ArtifactTypeOption>('auto');

  const [runsInput, setRunsInput] = useState('500');
  const [durationInput, setDurationInput] = useState('65');

  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all');
  const [standardFilter, setStandardFilter] = useState<string>('all');

  const [auditResult, setAuditResult] = useState<AuditResult | null>(null);
  const [autofixResult, setAutofixResult] = useState<AutofixResult | null>(null);
  const [batchResult, setBatchResult] = useState<BatchAuditResult | null>(null);
  const [batchSource, setBatchSource] = useState<PgBatchSource | null>(null);

  const [policyText, setPolicyText] = useState('');
  const [activePolicy, setActivePolicy] = useState<PipeGuardPolicy | undefined>(undefined);

  const [statusError, setStatusError] = useState('');
  const [statusNotice, setStatusNotice] = useState('');
  const [auditing, setAuditing] = useState(false);

  const reqSeqRef = useRef(0);
  const batchSeqRef = useRef(0);
  const initializedHashRef = useRef(false);

  const runsPerMonth = useMemo(() => parseSafeNonNegative(runsInput, 0), [runsInput]);
  const avgDurationSec = useMemo(() => parseSafeNonNegative(durationInput, 0), [durationInput]);

  // Hydrate safe hash presets (e.g. #sample=gha-rce-cost)
  useEffect(() => {
    if (initializedHashRef.current) return;
    initializedHashRef.current = true;
    try {
      const preset = parsePresetHash(window.location.hash);
      if (preset.runs !== undefined) setRunsInput(String(preset.runs));
      if (preset.duration !== undefined) setDurationInput(String(preset.duration));
      if (preset.severity) setSeverityFilter(preset.severity);
      if (preset.standard) setStandardFilter(preset.standard);
      if (preset.sample) {
        const sample = getSampleById(preset.sample);
        if (sample) {
          setFileName(sample.fileName);
          setTypeOption('auto');
          if (sample.defaultRunsPerMonth !== undefined && preset.runs === undefined) {
            setRunsInput(String(sample.defaultRunsPerMonth));
          }
          if (sample.defaultAvgDurationSec !== undefined && preset.duration === undefined) {
            setDurationInput(String(sample.defaultAvgDurationSec));
          }
          setInputText(sample.content);
        }
      }
    } catch {
      // Ignore invalid hash safely
    }
  }, []);

  // Live single-file audit effect
  useEffect(() => {
    const seq = ++reqSeqRef.current;
    if (inputText.trim().length === 0) {
      setAuditResult(null);
      setAutofixResult(null);
      if (!batchSource) {
        setStatusError('');
      }
      setAuditing(false);
      return;
    }

    if (inputText.length < SYNC_AUDIT_CHAR_LIMIT) {
      try {
        const res = auditConfig(inputText, {
          fileName,
          type: typeOption,
          costOptions: { runsPerMonth, avgDurationSec },
        });
        setAuditResult(res);
        if (res.parseErrors.length > 0) {
          setStatusError(
            `Parse error: ${res.parseErrors.map((e) => `L${e.line}:C${e.column} ${e.message}`).join('; ')}`,
          );
        } else {
          setStatusError('');
        }
      } catch (err) {
        setAuditResult(null);
        setStatusError(err instanceof Error ? err.message : String(err));
      }
      setAuditing(false);
      return;
    }

    let cancelled = false;
    setAuditing(true);

    void runPgAudit(inputText, fileName, typeOption, {
      runsPerMonth,
      avgDurationSec,
    })
      .then((res) => {
        if (cancelled || seq !== reqSeqRef.current) return;
        setAuditResult(res);
        if (res.parseErrors.length > 0) {
          setStatusError(
            `Parse error: ${res.parseErrors.map((e) => `L${e.line}:C${e.column} ${e.message}`).join('; ')}`,
          );
        } else {
          setStatusError('');
        }
        setAuditing(false);
      })
      .catch((err) => {
        if (cancelled || seq !== reqSeqRef.current) return;
        setAuditResult(null);
        setStatusError(err instanceof Error ? err.message : String(err));
        setAuditing(false);
      });

    return () => {
      cancelled = true;
    };
  }, [inputText, fileName, typeOption, runsPerMonth, avgDurationSec, batchSource]);

  // Re-run uploaded ZIP / multi-file batch whenever cost inputs, policy, or Pro state change
  useEffect(() => {
    if (!batchSource || !isPro) return;
    const seq = ++batchSeqRef.current;
    let cancelled = false;
    setAuditing(true);

    const promise =
      batchSource.kind === 'zip'
        ? runPgBatchZip(batchSource.bytes, {
            costOptions: { runsPerMonth, avgDurationSec },
            computeAutofix: true,
            policy: activePolicy,
          })
        : runPgBatchFiles(batchSource.files, {
            costOptions: { runsPerMonth, avgDurationSec },
            computeAutofix: true,
            policy: activePolicy,
          });

    void promise
      .then((res) => {
        if (cancelled || seq !== batchSeqRef.current) return;
        setBatchResult(res);
        setStatusError('');
        setStatusNotice(
          `Batch audit complete: ${res.files.length} config file(s) audited (${res.findings.length} findings, Grade ${res.posture.grade}).`,
        );
        setAuditing(false);
      })
      .catch((err) => {
        if (cancelled || seq !== batchSeqRef.current) return;
        setBatchResult(null);
        const msg = err instanceof Error ? err.message : String(err);
        setStatusError(
          batchSource.kind === 'zip' ? `Invalid or corrupt ZIP archive: ${msg}` : msg,
        );
        setAuditing(false);
      });

    return () => {
      cancelled = true;
    };
  }, [batchSource, runsPerMonth, avgDurationSec, activePolicy, isPro]);

  const effectiveSingleEval = useMemo(() => {
    if (!auditResult) return null;
    if (isPro && activePolicy) {
      return applyPolicy(auditResult, activePolicy);
    }
    return null;
  }, [auditResult, isPro, activePolicy]);

  const effectiveBatchEval = useMemo(() => {
    if (!batchResult) return null;
    if (isPro && activePolicy) {
      return applyPolicy(batchResult, activePolicy);
    }
    return batchResult.policyEvaluation ?? null;
  }, [batchResult, isPro, activePolicy]);

  const isBatchActive = Boolean(batchResult && (!auditResult || inputText.trim().length === 0));

  const overallFindings = useMemo(() => {
    if (isBatchActive && batchResult) {
      return effectiveBatchEval ? effectiveBatchEval.activeFindings : batchResult.findings;
    }
    if (auditResult) {
      if (auditResult.parseErrors.length > 0) return [];
      return effectiveSingleEval ? effectiveSingleEval.activeFindings : auditResult.findings;
    }
    return [];
  }, [isBatchActive, batchResult, effectiveBatchEval, auditResult, effectiveSingleEval]);

  const overallPosture = useMemo(() => {
    if (isBatchActive && batchResult) {
      return effectiveBatchEval ? effectiveBatchEval.posture : batchResult.posture;
    }
    if (auditResult && auditResult.parseErrors.length === 0) {
      return effectiveSingleEval ? effectiveSingleEval.posture : auditResult.posture;
    }
    return computePostureScore([]);
  }, [isBatchActive, batchResult, effectiveBatchEval, auditResult, effectiveSingleEval]);

  const filteredFindings = useMemo(() => {
    return filterFindings(overallFindings, {
      severities: severityFilter === 'all' ? undefined : [severityFilter],
      standards: standardFilter === 'all' ? undefined : [standardFilter],
    });
  }, [overallFindings, severityFilter, standardFilter]);

  const budgetGate = isBatchActive
    ? effectiveBatchEval?.budgetGate
    : effectiveSingleEval?.budgetGate;

  const monthlyCostUsd = isBatchActive
    ? (batchResult?.monthlyCostSummary?.currentUsd ?? 0)
    : (auditResult?.costSimulation?.monthlyBilledCostUsd ?? 0);
  const roundingWasteUsd = isBatchActive
    ? (batchResult?.files.reduce(
        (sum, entry) => sum + (entry.audit.costSimulation?.monthlyRoundingWasteUsd ?? 0),
        0,
      ) ?? 0)
    : (auditResult?.costSimulation?.monthlyRoundingWasteUsd ?? 0);
  const savingsUsd = isBatchActive
    ? (batchResult?.monthlyCostSummary?.savingsUsd ?? 0)
    : (auditResult?.costSimulation?.estimatedMonthlySavingsUsd ?? 0);

  const loadSample = useCallback((sampleId: PipeGuardSampleId) => {
    const sample = getSampleById(sampleId);
    if (!sample) return;
    setBatchSource(null);
    setBatchResult(null);
    setAutofixResult(null);
    setStatusError('');
    setStatusNotice('');
    setSeverityFilter('all');
    setStandardFilter('all');
    setFileName(sample.fileName);
    setTypeOption('auto');
    if (sample.defaultRunsPerMonth !== undefined) {
      setRunsInput(String(sample.defaultRunsPerMonth));
    }
    if (sample.defaultAvgDurationSec !== undefined) {
      setDurationInput(String(sample.defaultAvgDurationSec));
    }
    setInputText(sample.content);
  }, []);

  const handleGenerateAutofix = async () => {
    setStatusError('');
    setStatusNotice('');
    if (inputText.trim().length === 0) {
      setAutofixResult(null);
      return;
    }
    try {
      const fixRes = await runPgAutofix(inputText, fileName, typeOption);
      setAutofixResult(fixRes);
      setStatusNotice(
        fixRes.changed
          ? `Generated ${fixRes.appliedFixes.length} deterministic auto-fix(es).`
          : 'No mechanical auto-fixes needed.',
      );
    } catch (err) {
      setStatusError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleApplyAutofix = async () => {
    setStatusError('');
    setStatusNotice('');
    if (inputText.trim().length === 0) return;
    try {
      const fixRes = autofixResult ?? (await runPgAutofix(inputText, fileName, typeOption));
      if (fixRes.changed) {
        setInputText(fixRes.fixed);
        setAutofixResult(null);
        setStatusNotice(`Applied ${fixRes.appliedFixes.length} deterministic fix(es) to editor.`);
      } else {
        setStatusNotice('Config is already clean of mechanically fixable issues.');
      }
    } catch (err) {
      setStatusError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const fileList = e.target.files;
    if (!fileList || fileList.length === 0) return;
    const files = Array.from(fileList);
    e.target.value = '';

    setStatusError('');
    setStatusNotice('');

    const isSinglePlainFile = files.length === 1 && !files[0]!.name.toLowerCase().endsWith('.zip');
    if (isSinglePlainFile) {
      const f = files[0]!;
      const text = await f.text();
      setBatchSource(null);
      setBatchResult(null);
      setAutofixResult(null);
      setFileName(f.name);
      setTypeOption('auto');
      setInputText(text);
      return;
    }

    if (!isPro) {
      setStatusError('Pro license required for multi-file and repository ZIP batch audits.');
      onRequirePro('Multi-file / Repo ZIP batch audit');
      return;
    }

    try {
      let nextSource: PgBatchSource;
      if (files.length === 1 && files[0]!.name.toLowerCase().endsWith('.zip')) {
        const buf = await files[0]!.arrayBuffer();
        nextSource = { kind: 'zip', bytes: buf };
      } else {
        const inputs: BatchFileInput[] = await Promise.all(
          files.map(async (f) => ({
            path: f.webkitRelativePath || f.name,
            content: await f.text(),
          })),
        );
        nextSource = { kind: 'files', files: inputs };
      }
      setInputText('');
      setAuditResult(null);
      setAutofixResult(null);
      setBatchResult(null);
      setBatchSource(nextSource);
    } catch (err) {
      setBatchSource(null);
      setBatchResult(null);
      const msg = err instanceof Error ? err.message : String(err);
      setStatusError(`Invalid or corrupt ZIP archive: ${msg}`);
    }
  };

  const handleApplyPolicy = () => {
    setStatusError('');
    setStatusNotice('');
    if (!isPro) {
      setStatusError('Pro license required for custom .pipeguard.yml policy packs and budget gates.');
      onRequirePro('Custom .pipeguard.yml policy pack');
      return;
    }
    if (policyText.trim().length === 0) {
      setActivePolicy(undefined);
      setStatusNotice('Cleared PipeGuard policy.');
      return;
    }
    const parsed = parsePolicy(policyText);
    if (!parsed.valid || !parsed.policy) {
      const msg = parsed.errors.map((err) => `${err.path || 'policy'}: ${err.message}`).join('; ');
      setStatusError(`Policy validation failed: ${msg || 'Invalid .pipeguard.yml'}`);
      return;
    }
    setActivePolicy(parsed.policy);
    setStatusNotice(
      `Applied policy: ${parsed.policy.suppressions.length} suppression(s)${
        parsed.policy.maxMonthlyCiCostUsd !== undefined
          ? `, budget cap $${parsed.policy.maxMonthlyCiCostUsd.toFixed(2)}/mo`
          : ''
      }.`,
    );
  };

  const handleExportPatch = () => {
    setStatusError('');
    if (!isPro) {
      setStatusError('Pro license required to download unified .patch files.');
      onRequirePro('Unified .patch download');
      return;
    }
    if (isBatchActive && batchResult) {
      const patch = createCombinedPatch(
        batchResult.files
          .filter((f) => f.autofix && f.autofix.changed)
          .map((f) => ({ file: f.file, original: f.originalContent, fixed: f.autofix!.fixed })),
      );
      downloadTextFile('pipeguard-fixes.patch', patch || '# No mechanical fixes required.\n');
      return;
    }
    const fixRes = autofixResult ?? autofixConfig(inputText, { fileName, type: typeOption });
    downloadTextFile('pipeguard-fixes.patch', fixRes.diff || '# No mechanical fixes required.\n');
  };

  const handleExportZip = () => {
    setStatusError('');
    if (!isPro) {
      setStatusError('Pro license required to download fixed manifest ZIP bundles.');
      onRequirePro('Fixed manifest ZIP download');
      return;
    }
    if (isBatchActive && batchResult) {
      const bytes = createFixedBundleZip(batchResult);
      downloadBinaryFile('pipeguard-fixed-bundle.zip', bytes);
      return;
    }
    const fixRes = autofixResult ?? autofixConfig(inputText, { fileName, type: typeOption });
    const bytes = createZipArchive([{ path: fileName || 'fixed-config.yml', data: fixRes.fixed }]);
    downloadBinaryFile('pipeguard-fixed-bundle.zip', bytes);
  };

  const handleExportReport = async () => {
    setStatusError('');
    if (!isPro) {
      setStatusError('Pro license required to export Executive Security & FinOps HTML reports.');
      onRequirePro('Executive HTML/PDF report');
      return;
    }
    if (isBatchActive && batchResult) {
      const html = await exportExecutiveReportHtml({
        ...batchResult,
        findings: [...overallFindings],
        posture: overallPosture,
      });
      downloadTextFile('pipeguard-executive-report.html', html, 'text/html;charset=utf-8');
      return;
    }
    const targetAudit: AuditResult = auditResult
      ? { ...auditResult, findings: [...overallFindings], posture: overallPosture }
      : {
          file: fileName,
          artifactType: 'unknown',
          detection: { type: 'unknown', confidence: 0, reason: 'Empty input', source: 'none' },
          findings: [],
          posture: overallPosture,
          parseErrors: [],
        };
    const html = await exportExecutiveReportHtml(targetAudit, {
      originalContent: inputText,
      fixedContent: autofixResult?.fixed,
    });
    downloadTextFile('pipeguard-executive-report.html', html, 'text/html;charset=utf-8');
  };

  const handleExportSarif = () => {
    setStatusError('');
    if (!isPro) {
      setStatusError('Pro license required to export SARIF 2.1.0.');
      onRequirePro('SARIF 2.1.0 export');
      return;
    }
    downloadTextFile(
      'pipeguard-results.sarif.json',
      exportSarif(overallFindings),
      'application/sarif+json;charset=utf-8',
    );
  };

  const handleExportJunit = () => {
    setStatusError('');
    if (!isPro) {
      setStatusError('Pro license required to export JUnit XML.');
      onRequirePro('JUnit XML export');
      return;
    }
    downloadTextFile(
      'pipeguard-results.xml',
      exportJunitXml(overallFindings),
      'application/xml;charset=utf-8',
    );
  };

  const header = ROUTE_HEADERS[route] ?? ROUTE_HEADERS['/pipeguard/']!;

  return (
    <div className="space-y-6">
      <section className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl sm:text-3xl font-extrabold text-white">{header.title}</h1>
          <p className="text-xs sm:text-sm text-slate-300">{header.subtitle}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 flex items-center gap-3">
            <div>
              <div className="text-[10px] uppercase text-slate-400">Posture Score</div>
              <div data-testid="pg-posture-score" className="text-lg font-extrabold font-mono text-white">
                {overallPosture.score}/100
              </div>
            </div>
            <div
              data-testid="pg-posture-grade"
              className={`px-3 py-1 rounded-lg border text-sm font-extrabold ${
                GRADE_STYLE[overallPosture.grade] ?? GRADE_STYLE.A
              }`}
            >
              Grade {overallPosture.grade}
            </div>
          </div>
        </div>
      </section>

      {statusError && (
        <div
          role="alert"
          className="rounded-lg border border-rose-700/60 bg-rose-950/60 px-4 py-2.5 text-xs text-rose-200"
        >
          {statusError}
        </div>
      )}
      {statusNotice && !statusError && (
        <div
          role="status"
          aria-live="polite"
          className="rounded-lg border border-cyan-700/50 bg-cyan-950/40 px-4 py-2 text-xs text-cyan-200"
        >
          {statusNotice}
        </div>
      )}

      {/* Samples + Type + File Upload */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-semibold text-slate-400 mr-1">Vulnerable Fixtures:</span>
          <button
            type="button"
            data-testid="pg-sample-gha"
            onClick={() => loadSample('gha-rce-cost')}
            className="px-2.5 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 text-xs text-cyan-200 border border-slate-700 cursor-pointer"
          >
            GHA RCE + Cost Bomb
          </button>
          <button
            type="button"
            data-testid="pg-sample-dockerfile"
            onClick={() => loadSample('dockerfile-root-bloated')}
            className="px-2.5 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 text-xs text-cyan-200 border border-slate-700 cursor-pointer"
          >
            Root Bloated Dockerfile
          </button>
          <button
            type="button"
            data-testid="pg-sample-k8s"
            onClick={() => loadSample('k8s-privileged-rbac')}
            className="px-2.5 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 text-xs text-cyan-200 border border-slate-700 cursor-pointer"
          >
            Privileged K8s + RBAC
          </button>
          <button
            type="button"
            data-testid="pg-sample-compose"
            onClick={() => loadSample('compose-exposed-db')}
            className="px-2.5 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 text-xs text-cyan-200 border border-slate-700 cursor-pointer"
          >
            Exposed Compose DB
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
          <div>
            <label htmlFor="pg-type-select" className="block text-xs text-slate-400 mb-1">
              Artifact Type {auditResult ? `(detected: ${auditResult.artifactType})` : ''}
            </label>
            <select
              id="pg-type-select"
              data-testid="pg-type-select"
              value={typeOption}
              onChange={(e) => setTypeOption(e.target.value as ArtifactTypeOption)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              <option value="auto">Auto-detect</option>
              <option value="github-actions">GitHub Actions YAML</option>
              <option value="dockerfile">Dockerfile</option>
              <option value="kubernetes">Kubernetes YAML</option>
              <option value="compose">Docker Compose</option>
            </select>
          </div>

          <div>
            <label htmlFor="pg-file-input" className="block text-xs text-slate-400 mb-1">
              Upload Config(s) or Repo .zip Batch (Pro)
            </label>
            <input
              id="pg-file-input"
              data-testid="pg-file-input"
              type="file"
              multiple
              onChange={(e) => void handleFileUpload(e)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200 file:mr-2 file:rounded file:border-0 file:bg-cyan-700 file:px-2.5 file:py-1 file:text-xs file:text-white"
            />
          </div>
        </div>
      </section>

      {/* Editor + 2026 Cost Simulator */}
      <section className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <label htmlFor="pg-input" className="font-semibold text-slate-200">
              Configuration Manifest ({fileName})
            </label>
            <span>{auditing ? 'Auditing locally…' : `${inputText.length} chars`}</span>
          </div>
          <textarea
            id="pg-input"
            data-testid="pg-input"
            value={inputText}
            onChange={(e) => {
              setBatchSource(null);
              setBatchResult(null);
              setAutofixResult(null);
              setInputText(e.target.value);
            }}
            rows={14}
            placeholder="Paste a GitHub Actions workflow, Dockerfile, Kubernetes YAML, or docker-compose.yml..."
            className="w-full rounded-xl border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          />
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-4">
          <div>
            <h2 className="text-sm font-bold text-cyan-300">2026 GHA Cost &amp; Rounding Simulator</h2>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Nov 2026 rates: Linux x64 $0.006 · ARM64 $0.005 · Win $0.010 · macOS $0.062/min (whole-minute billed).
            </p>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="pg-runs-input" className="block text-xs text-slate-400 mb-1">
                Runs / Month
              </label>
              <input
                id="pg-runs-input"
                data-testid="pg-runs-input"
                type="number"
                min={0}
                value={runsInput}
                onChange={(e) => setRunsInput(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="pg-duration-input" className="block text-xs text-slate-400 mb-1">
                Avg Seconds / Job
              </label>
              <input
                id="pg-duration-input"
                data-testid="pg-duration-input"
                type="number"
                min={0}
                value={durationInput}
                onChange={(e) => setDurationInput(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-100"
              />
            </div>
          </div>

          <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Est. Monthly Spend</span>
              <span data-testid="pg-monthly-cost" className="font-mono font-bold text-white">
                ${monthlyCostUsd.toFixed(2)}/mo
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Rounding Waste</span>
              <span data-testid="pg-rounding-waste" className="font-mono font-bold text-amber-300">
                ${roundingWasteUsd.toFixed(2)}/mo
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Est. Monthly Savings</span>
              <span data-testid="pg-savings-estimate" className="font-mono font-bold text-emerald-300">
                ${savingsUsd.toFixed(2)}/mo
              </span>
            </div>
            {!isBatchActive && auditResult?.costSimulation && auditResult.costSimulation.estimatedAnnualSavingsUsd > 0 && (
              <div className="flex items-center justify-between text-[11px]">
                <span className="text-slate-400">Projected Annual Savings</span>
                <span className="font-mono font-semibold text-emerald-400">
                  ${auditResult.costSimulation.estimatedAnnualSavingsUsd.toFixed(2)}/yr
                </span>
              </div>
            )}
            <div className="pt-2 border-t border-slate-800 flex items-center justify-between">
              <span className="text-slate-400">CI Budget Gate</span>
              <span
                data-testid="pg-budget-status"
                className={`font-mono font-bold ${
                  !budgetGate
                    ? 'text-slate-400'
                    : budgetGate.passed
                      ? 'text-emerald-300'
                      : 'text-rose-300'
                }`}
              >
                {budgetGate
                  ? `${budgetGate.passed ? 'PASS' : 'FAIL'} ($${budgetGate.actualUsd.toFixed(2)} / $${budgetGate.limitUsd.toFixed(2)})`
                  : 'No budget cap'}
              </span>
            </div>
          </div>
        </div>
      </section>

      {/* Per-Job 2026 Runner Cost & FinOps Recommendations */}
      {!isBatchActive && auditResult?.costSimulation && auditResult.costSimulation.jobs.length > 0 && (
        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-bold text-cyan-300">
                Per-Job 2026 Runner Breakdown ({auditResult.costSimulation.totalExpandedJobs} expanded job
                {auditResult.costSimulation.totalExpandedJobs === 1 ? '' : 's'})
              </h2>
              <p className="text-[11px] text-slate-400">
                Billed {auditResult.costSimulation.monthlyBilledMinutes.toLocaleString()} min/mo ·{' '}
                {auditResult.costSimulation.roundingWastePercent.toFixed(1)}% whole-minute rounding waste
              </p>
            </div>
            {auditResult.costSimulation.estimatedAnnualSavingsUsd > 0 && (
              <span className="px-2.5 py-1 rounded-full border border-emerald-600/50 bg-emerald-950/60 text-xs font-mono font-bold text-emerald-300">
                Save up to ${auditResult.costSimulation.estimatedAnnualSavingsUsd.toFixed(2)}/yr
              </span>
            )}
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-1.5 pr-3">Job</th>
                  <th className="py-1.5 pr-3">Runner</th>
                  <th className="py-1.5 pr-3">Rate</th>
                  <th className="py-1.5 pr-3">Billed / Run</th>
                  <th className="py-1.5 pr-3">Monthly Spend</th>
                  <th className="py-1.5">Rounding Waste</th>
                </tr>
              </thead>
              <tbody className="font-mono text-slate-200">
                {auditResult.costSimulation.jobs.slice(0, 12).map((job, idx) => (
                  <tr key={`${job.jobId}-${idx}`} className="border-b border-slate-800/50">
                    <td className="py-1.5 pr-3">{job.displayName}</td>
                    <td className="py-1.5 pr-3 text-cyan-200">{job.resolvedRunnerLabel}</td>
                    <td className="py-1.5 pr-3">${job.runner.ratePerMinuteUsd.toFixed(3)}/min</td>
                    <td className="py-1.5 pr-3">{job.billedMinutesPerRun} min</td>
                    <td className="py-1.5 pr-3 font-semibold">${job.monthlyBilledCostUsd.toFixed(2)}</td>
                    <td className="py-1.5 text-amber-300">${job.monthlyRoundingWasteUsd.toFixed(2)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {auditResult.costSimulation.recommendations.length > 0 && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
              {auditResult.costSimulation.recommendations.map((rec) => (
                <div
                  key={rec.id}
                  className="rounded-lg border border-emerald-900/60 bg-slate-950/80 p-3 space-y-1 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-bold text-emerald-300">{rec.title}</span>
                    <span className="font-mono text-[11px] text-emerald-200">
                      Save ${rec.estimatedMonthlySavingsUsd.toFixed(2)}/mo
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-300 leading-relaxed">{rec.description}</p>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {/* Batch Posture Dashboard */}
      {batchResult && (
        <section className="rounded-xl border border-cyan-800/60 bg-slate-900/70 p-4 space-y-3">
          <h2 className="text-sm font-bold text-cyan-300">
            Repository Batch Dashboard ({batchResult.files.length} configs · {batchResult.skippedFiles.length} non-config files skipped)
          </h2>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-1.5 pr-3">File</th>
                  <th className="py-1.5 pr-3">Type</th>
                  <th className="py-1.5 pr-3">Score</th>
                  <th className="py-1.5">Findings</th>
                </tr>
              </thead>
              <tbody>
                {batchResult.topOffenderFiles.map((f) => (
                  <tr key={f.file} className="border-b border-slate-800/50 font-mono text-slate-200">
                    <td className="py-1.5 pr-3">{f.file}</td>
                    <td className="py-1.5 pr-3">{f.artifactType}</td>
                    <td className="py-1.5 pr-3">
                      {f.score}/100 ({f.grade})
                    </td>
                    <td className="py-1.5">{f.findingCount}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Findings + Standards Filters & Auto-Fix Diff */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-bold text-white">
              Audit Findings ({filteredFindings.length} / {overallFindings.length})
            </h2>
            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label="Filter by severity"
                data-testid="pg-filter-severity"
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value as Severity | 'all')}
                className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-slate-200"
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>

              <select
                aria-label="Filter by standard"
                data-testid="pg-filter-standard"
                value={standardFilter}
                onChange={(e) => setStandardFilter(e.target.value)}
                className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-slate-200"
              >
                <option value="all">All Standards</option>
                <option value="OWASP">OWASP CI/CD</option>
                <option value="CIS">CIS Docker</option>
                <option value="NSA">NSA/CISA K8s</option>
                <option value="FINOPS">FinOps</option>
              </select>
            </div>
          </div>

          <ul data-testid="pg-findings-list" className="space-y-2 min-h-8 max-h-96 overflow-y-auto pr-1 list-none">
            {filteredFindings.map((f, idx) => (
              <li
                key={`${f.id}-${f.file}-${f.line}-${f.column}-${idx}`}
                className="rounded-lg border border-slate-800 bg-slate-950/90 p-2.5 space-y-1 text-xs"
              >
                <div className="flex flex-wrap items-center gap-1.5">
                  <span
                    className={`px-1.5 py-0.5 rounded border text-[10px] font-bold uppercase ${
                      SEVERITY_BADGE[f.severity] ?? SEVERITY_BADGE.info
                    }`}
                  >
                    {f.severity}
                  </span>
                  {' '}
                  <span className="font-mono font-semibold text-cyan-200">{f.id}</span>
                  {' '}
                  <span className="font-mono text-slate-400">
                    {f.file}:{f.line}:{f.column}
                  </span>
                  {' '}
                  <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px]">
                    {f.category}
                  </span>
                </div>
                {' '}
                <div className="font-semibold text-slate-100">{f.title}</div>
                {' '}
                <div className="text-slate-300">{f.message}</div>
                {' '}
                <div className="text-[11px] text-emerald-300">Fix: {f.remediation}</div>
                {f.standards.length > 0 && (
                  <>
                    {' '}
                    <div className="text-[10px] font-mono text-slate-400">
                      {f.standards.join(' · ')}
                    </div>
                  </>
                )}
              </li>
            ))}
          </ul>
          {filteredFindings.length === 0 && (
            <p className="text-xs text-slate-500 py-4 text-center">
              {auditResult?.parseErrors.length
                ? 'Parse error in configuration — fix syntax to view findings.'
                : 'No findings match the current filter.'}
            </p>
          )}
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-bold text-white">Deterministic Auto-Fix Unified Diff</h2>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                data-testid="pg-autofix-btn"
                onClick={() => void handleGenerateAutofix()}
                className="px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold cursor-pointer"
              >
                Preview Auto-Fix Diff
              </button>
              <button
                type="button"
                data-testid="pg-autofix-apply-btn"
                onClick={() => void handleApplyAutofix()}
                className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold cursor-pointer"
              >
                Apply Fix to Editor
              </button>
              {autofixResult && autofixResult.changed && (
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard?.writeText(autofixResult.diff).catch(() => {});
                    setStatusNotice('Copied unified git-apply auto-fix diff to clipboard.');
                  }}
                  className="px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold cursor-pointer"
                >
                  Copy Diff
                </button>
              )}
            </div>
          </div>

          <pre
            data-testid="pg-autofix-diff"
            className="rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] text-slate-200 max-h-96 overflow-auto whitespace-pre-wrap break-words"
          >
            {autofixResult
              ? autofixResult.changed
                ? autofixResult.diff
                : 'No mechanical auto-fixes required (already clean).'
              : 'Click "Preview Auto-Fix Diff" to generate deterministic remediations.'}
          </pre>
        </div>
      </section>

      {/* Pro Policy Pack + Pro Exports */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
          <h2 className="text-sm font-bold text-white">Org Policy Pack &amp; Budget Gate (.pipeguard.yml) — Pro</h2>
          <textarea
            data-testid="pg-policy-input"
            value={policyText}
            onChange={(e) => setPolicyText(e.target.value)}
            rows={6}
            placeholder={'version: 1\nrequirePinnedSha: true\nmaxMonthlyCiCostUsd: 25\nsuppressions:\n  - ruleId: PG-DF-015\n    reason: Handled externally\n    expires: "2027-12-31"'}
            className="w-full rounded-lg border border-slate-700 bg-slate-950 p-2.5 font-mono text-xs text-slate-100"
          />
          <button
            type="button"
            data-testid="pg-policy-apply-btn"
            onClick={handleApplyPolicy}
            className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold cursor-pointer"
          >
            Validate &amp; Apply Policy (Pro)
          </button>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
          <h2 className="text-sm font-bold text-white">Pro Patch, Bundle &amp; Compliance Exports</h2>
          <p className="text-xs text-slate-400">
            Export git-apply compatible patches, fixed manifest ZIP bundles, executive HTML/Print-PDF audit reports, SARIF 2.1.0, and JUnit XML locally.
          </p>
          <div className="flex flex-wrap gap-2 pt-2">
            <button
              type="button"
              data-testid="pg-export-patch-btn"
              onClick={handleExportPatch}
              className="px-3.5 py-2 rounded-lg bg-cyan-700 hover:bg-cyan-600 text-white text-xs font-semibold cursor-pointer"
            >
              Download .patch
            </button>
            <button
              type="button"
              data-testid="pg-export-zip-btn"
              onClick={handleExportZip}
              className="px-3.5 py-2 rounded-lg bg-cyan-700 hover:bg-cyan-600 text-white text-xs font-semibold cursor-pointer"
            >
              Download Fixed ZIP
            </button>
            <button
              type="button"
              data-testid="pg-export-report-btn"
              onClick={handleExportReport}
              className="px-3.5 py-2 rounded-lg bg-emerald-700 hover:bg-emerald-600 text-white text-xs font-semibold cursor-pointer"
            >
              Executive HTML/PDF
            </button>
            <button
              type="button"
              data-testid="pg-export-sarif-btn"
              onClick={handleExportSarif}
              className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 text-xs font-semibold cursor-pointer"
            >
              Export SARIF 2.1.0
            </button>
            <button
              type="button"
              data-testid="pg-export-junit-btn"
              onClick={handleExportJunit}
              className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 text-xs font-semibold cursor-pointer"
            >
              Export JUnit XML
            </button>
          </div>
        </div>
      </section>

      {getRouteMeta(route).faqItems.length > 0 && (
        <section className="rounded-xl border border-slate-800 bg-slate-900/50 p-5 space-y-3">
          <h2 className="text-sm font-bold text-white">Frequently Asked Questions</h2>
          <div className="space-y-2">
            {getRouteMeta(route).faqItems.map((faq) => (
              <details
                key={faq.question}
                className="rounded-lg border border-slate-800 bg-slate-950/70 px-3.5 py-2.5 text-xs"
              >
                <summary className="font-semibold text-slate-200 cursor-pointer">
                  {faq.question}
                </summary>
                <p className="mt-2 text-slate-400 leading-relaxed">{faq.answer}</p>
              </details>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}

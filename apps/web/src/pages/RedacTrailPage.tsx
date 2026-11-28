import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  buildComplianceReceipt,
  buildSanitizedCurlFromHar,
  createZip,
  decryptVault,
  encryptVault,
  exportJunitXml,
  exportSarif,
  getSampleDataset,
  isEncryptedVaultEnvelope,
  parsePolicy,
  parsePresetHash,
  parseVault,
  rehydrateText,
  scanAndRedact,
  serializeEncryptedVault,
  serializePresetHash,
  type BatchFileInput,
  type BatchResult,
  type CompiledPolicy,
  type FormatOption,
  type RedactionMode,
  type ReversibleVault,
  type SampleId,
  type ScanResult,
} from '@suite/redactrail-core';
import { getRouteMeta, type SuiteRoute } from '@suite/config';
import { downloadBinaryFile, downloadTextFile } from '../lib/download';
import { hasProAccess, type ActiveLicenseState } from '../lib/licenseStore';
import { runRtBatchFiles, runRtBatchZip, runRtScan } from '../lib/workerClient';

function buildSyntheticMcpConfigSample(): string {
  const braveKey = ['BSA', '9xK4mP2v', 'Q7wR8nL3', 'zB6cF5hJ', '1tY0sD4g'].join('');
  const firecrawlKey = ['fc', '-', '9f8e7d6c', '5b4a3928', '1706f5e4', 'd3c2b1a0'].join('');
  const ghPat = ['ghp', '_', '9kR4mN2v', 'X7qW8pL3', 'zJ6cF5hB', '1tY0dS8uA4eG'].join('');
  const pgUri = ['postgresql://', 'mcp_ro', ':', 'P9xM4kR7vQ2nW8zL', '@db.internal.example:5432/prod'].join('');
  return JSON.stringify(
    {
      mcpServers: {
        'brave-search': {
          command: 'npx',
          args: ['-y', '@modelcontextprotocol/server-brave-search@0.6.2'],
          env: { BRAVE_API_KEY: braveKey },
        },
        firecrawl: {
          command: 'npx',
          args: ['-y', 'firecrawl-mcp@1.4.0'],
          env: { FIRECRAWL_API_KEY: firecrawlKey },
        },
        github: {
          command: 'npx',
          args: ['-y', '@modelcontextprotocol/server-github@2026.1.0'],
          env: { GITHUB_PERSONAL_ACCESS_TOKEN: ghPat },
        },
        postgres: {
          command: 'npx',
          args: ['-y', '@modelcontextprotocol/server-postgres@0.6.2', pgUri],
        },
      },
    },
    null,
    2,
  );
}

export interface RedacTrailPageProps {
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

const ROUTE_HEADERS: Partial<Record<SuiteRoute, { title: string; subtitle: string }>> = {
  '/redactrail/': {
    title: 'RedacTrail — Browser-Local PII, Secret & Log Sanitizer',
    subtitle: 'Auto-detects HAR 1.2, JSON, JSONL, CSV, .env, SQL, and logs. Zero bytes leave your browser.',
  },
  '/redactrail/har-sanitizer/': {
    title: 'Client-Side HAR 1.2 Inspector & Selective Secret Sanitizer',
    subtitle: 'Scrub Authorization headers, Cookies, JWTs, query tokens, and body secrets while preserving valid HAR 1.2.',
  },
  '/redactrail/ai-prompt-redactor/': {
    title: 'Reversible AI-Prompt PII Tokenizer & Local Rehydration Vault',
    subtitle: 'Replace sensitive entities with consistent [TYPE_01] tokens before prompting LLMs, then rehydrate replies locally.',
  },
  '/redactrail/log-env-scrubber/': {
    title: 'Zero-Upload Log, JSON, CSV, SQL & .env Secret Scrubber',
    subtitle: '112 secret rules across 104+ providers, Luhn/Mod-97 checksum PII validators, and Shannon entropy heuristics.',
  },
};

const SYNC_SCAN_CHAR_LIMIT = 25_000;
const DIFF_DISPLAY_CHAR_LIMIT = 80_000;

type RtBatchSource =
  | { kind: 'zip'; bytes: ArrayBuffer }
  | { kind: 'files'; files: BatchFileInput[] };

export function RedacTrailPage({ route, license, onRequirePro }: RedacTrailPageProps) {
  const isPro = hasProAccess(license, 'redactrail');

  const [inputText, setInputText] = useState('');
  const [fileName, setFileName] = useState('input.txt');
  const [formatOption, setFormatOption] = useState<FormatOption>('auto');
  const [mode, setMode] = useState<RedactionMode>(() =>
    route === '/redactrail/ai-prompt-redactor/' ? 'tokenize' : 'mask',
  );
  const [harErrorsOnly, setHarErrorsOnly] = useState(false);
  const [disabledFindingIds, setDisabledFindingIds] = useState<string[]>([]);
  const [activeSampleId, setActiveSampleId] = useState<SampleId | undefined>(undefined);

  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [batchResult, setBatchResult] = useState<BatchResult | null>(null);
  const [batchSource, setBatchSource] = useState<RtBatchSource | null>(null);
  const [statusError, setStatusError] = useState('');
  const [statusNotice, setStatusNotice] = useState('');
  const [scanning, setScanning] = useState(false);

  // Reversible AI Rehydration & Encrypted Vault
  const [importedVault, setImportedVault] = useState<ReversibleVault | null>(null);
  const [rehydrateInput, setRehydrateInput] = useState('');
  const [rehydrateOutput, setRehydrateOutput] = useState('');
  const [vaultPassphrase, setVaultPassphrase] = useState('');

  // Custom Policy (Pro)
  const [policyText, setPolicyText] = useState('');
  const [compiledPolicy, setCompiledPolicy] = useState<CompiledPolicy | undefined>(undefined);

  const reqSeqRef = useRef(0);
  const batchSeqRef = useRef(0);
  const initializedHashRef = useRef(false);

  // Hydrate safe hash presets on initial mount
  useEffect(() => {
    if (initializedHashRef.current) return;
    initializedHashRef.current = true;
    try {
      const preset = parsePresetHash(window.location.hash);
      if (preset.mode) setMode(preset.mode);
      if (preset.format) setFormatOption(preset.format);
      if (preset.errorsOnly !== undefined) setHarErrorsOnly(preset.errorsOnly);
      if (preset.sample) {
        const ds = getSampleDataset(preset.sample);
        if (ds) {
          setActiveSampleId(ds.id);
          setFileName(ds.fileName);
          setInputText(ds.content);
          if (!preset.mode) setMode(ds.recommendedMode);
        }
      }
    } catch {
      // Safely ignore malformed hash presets
    }
  }, []);

  // Re-run single-file scan whenever inputs/options change
  useEffect(() => {
    const seq = ++reqSeqRef.current;
    if (inputText.trim().length === 0) {
      setScanResult(null);
      setScanning(false);
      return;
    }

    const options = {
      fileName,
      format: formatOption,
      mode,
      policy: isPro ? compiledPolicy : undefined,
      disabledFindingIds,
      harOptions: { errorsOnly: harErrorsOnly },
      includeDiff: true,
      verifyResidual: true,
    };

    if (inputText.length < SYNC_SCAN_CHAR_LIMIT) {
      try {
        const res = scanAndRedact(inputText, options);
        setScanResult(res);
        setStatusError('');
      } catch (err) {
        setScanResult(null);
        setStatusError(err instanceof Error ? err.message : String(err));
      }
      setScanning(false);
      return;
    }

    let cancelled = false;
    setScanning(true);

    void runRtScan(inputText, options)
      .then((res) => {
        if (cancelled || seq !== reqSeqRef.current) return;
        setScanResult(res);
        setStatusError('');
        setScanning(false);
      })
      .catch((err) => {
        if (cancelled || seq !== reqSeqRef.current) return;
        setScanResult(null);
        setStatusError(err instanceof Error ? err.message : String(err));
        setScanning(false);
      });

    return () => {
      cancelled = true;
    };
  }, [inputText, fileName, formatOption, mode, compiledPolicy, isPro, disabledFindingIds, harErrorsOnly]);

  // Re-run uploaded ZIP/multi-file batch whenever mode, policy, or Pro state changes
  useEffect(() => {
    if (!batchSource || !isPro) return;
    const seq = ++batchSeqRef.current;
    let cancelled = false;
    setScanning(true);

    const promise =
      batchSource.kind === 'zip'
        ? runRtBatchZip(batchSource.bytes, {
            mode,
            policy: compiledPolicy,
            createOutputZip: true,
          })
        : runRtBatchFiles(batchSource.files, {
            mode,
            policy: compiledPolicy,
            createOutputZip: true,
          });

    void promise
      .then((result) => {
        if (cancelled || seq !== batchSeqRef.current) return;
        setBatchResult(result);
        setStatusError('');
        setStatusNotice(
          `Batch complete: scanned ${result.scannedFiles}/${result.totalFiles} files (${result.totalFindings} findings).`,
        );
        const firstTextFile = result.files.find((f) => f.sanitizedText !== undefined);
        if (firstTextFile) {
          setFileName(firstTextFile.path);
        }
        setScanning(false);
      })
      .catch((err) => {
        if (cancelled || seq !== batchSeqRef.current) return;
        setBatchResult(null);
        const msg = err instanceof Error ? err.message : String(err);
        setStatusError(
          batchSource.kind === 'zip' ? `Invalid or corrupt ZIP archive: ${msg}` : msg,
        );
        setScanning(false);
      });

    return () => {
      cancelled = true;
    };
  }, [batchSource, mode, compiledPolicy, isPro]);

  const activeVault: ReversibleVault | null = useMemo(() => {
    if (importedVault && importedVault.entries.length > 0 && (!scanResult || scanResult.vault.entries.length === 0)) {
      return importedVault;
    }
    if (scanResult && scanResult.vault.entries.length > 0) {
      if (importedVault && importedVault.entries.length > 0) {
        const merged = new Map(importedVault.entries.map((e) => [e.token, e]));
        for (const e of scanResult.vault.entries) {
          merged.set(e.token, e);
        }
        return {
          ...scanResult.vault,
          entries: Array.from(merged.values()),
        };
      }
      return scanResult.vault;
    }
    if (batchResult && batchResult.vault.entries.length > 0) {
      return batchResult.vault;
    }
    return importedVault;
  }, [scanResult, batchResult, importedVault]);

  const loadSample = useCallback((sampleId: SampleId) => {
    const ds = getSampleDataset(sampleId);
    if (!ds) return;
    setBatchSource(null);
    setBatchResult(null);
    setDisabledFindingIds([]);
    setStatusError('');
    setStatusNotice('');
    setActiveSampleId(ds.id);
    setFileName(ds.fileName);
    setFormatOption('auto');
    if (sampleId === 'ai-prompt') {
      setMode('tokenize');
    }
    setInputText(ds.content);
  }, []);

  const toggleFinding = (findingId: string) => {
    setDisabledFindingIds((prev) =>
      prev.includes(findingId) ? prev.filter((id) => id !== findingId) : [...prev, findingId],
    );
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
      setActiveSampleId(undefined);
      setDisabledFindingIds([]);
      setFileName(f.name);
      setInputText(text);
      return;
    }

    if (!isPro) {
      setStatusError('Pro license required for multi-file and ZIP batch sanitization.');
      onRequirePro('Multi-file / ZIP batch sanitization');
      return;
    }

    try {
      let nextSource: RtBatchSource;
      if (files.length === 1 && files[0]!.name.toLowerCase().endsWith('.zip')) {
        const buf = await files[0]!.arrayBuffer();
        nextSource = { kind: 'zip', bytes: buf };
      } else {
        const batchInputs: BatchFileInput[] = await Promise.all(
          files.map(async (f) => ({
            path: f.webkitRelativePath || f.name,
            content: new Uint8Array(await f.arrayBuffer()),
          })),
        );
        nextSource = { kind: 'files', files: batchInputs };
      }
      setInputText('');
      setScanResult(null);
      setBatchResult(null);
      setActiveSampleId(undefined);
      setDisabledFindingIds([]);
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
      setStatusError('Pro license required for custom .redactrail.yml policy rules.');
      onRequirePro('Custom .redactrail.yml policy editor');
      return;
    }
    if (policyText.trim().length === 0) {
      setCompiledPolicy(undefined);
      setStatusNotice('Cleared custom policy.');
      return;
    }
    const parsed = parsePolicy(policyText);
    if (!parsed.ok || !parsed.compiled) {
      const msg = parsed.errors.map((err) => `${err.path || 'policy'}: ${err.message}`).join('; ');
      setStatusError(`Policy validation failed: ${msg || 'Invalid syntax or unsafe regex'}`);
      return;
    }
    setCompiledPolicy(parsed.compiled);
    setStatusNotice(
      `Applied policy: ${parsed.compiled.customRules.length} custom rule(s), ${parsed.compiled.allowlistPatterns.length + parsed.compiled.allowlistValues.size} allowlist entry(s).`,
    );
  };

  const handleRehydrate = () => {
    setStatusError('');
    if (!activeVault || activeVault.entries.length === 0) {
      setRehydrateOutput(rehydrateInput);
      setStatusNotice('No active vault tokens available; input left unchanged.');
      return;
    }
    const res = rehydrateText(rehydrateInput, activeVault);
    setRehydrateOutput(res.text);
    setStatusNotice(`Rehydrated ${res.replacedCount} token occurrence(s) locally.`);
  };

  const handleExportEncryptedVault = async () => {
    setStatusError('');
    setStatusNotice('');
    if (!isPro) {
      setStatusError('Pro license required to export AES-256-GCM encrypted vaults.');
      onRequirePro('Encrypted vault export');
      return;
    }
    if (vaultPassphrase.length === 0) {
      setStatusError('Enter a non-empty passphrase before exporting an encrypted vault.');
      return;
    }
    if (!activeVault || activeVault.entries.length === 0) {
      setStatusError('No reversible tokens in vault yet. Switch mode to Tokenize first.');
      return;
    }
    try {
      const envelope = await encryptVault(activeVault, vaultPassphrase);
      downloadTextFile(
        'redactrail-vault.vault.json',
        serializeEncryptedVault(envelope),
        'application/json;charset=utf-8',
      );
      setStatusNotice(`Exported AES-256-GCM encrypted vault (${activeVault.entries.length} entries, PBKDF2 600,000 iterations).`);
    } catch (err) {
      setStatusError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleImportVault = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setStatusError('');
    setStatusNotice('');

    try {
      const raw = await file.text();
      const parsed: unknown = JSON.parse(raw);
      if (isEncryptedVaultEnvelope(parsed)) {
        if (vaultPassphrase.length === 0) {
          setStatusError('Encrypted vault detected. Enter the decryption passphrase first.');
          return;
        }
        const decrypted = await decryptVault(parsed, vaultPassphrase);
        setImportedVault(decrypted);
        setStatusNotice(`Decrypted and restored vault (${decrypted.entries.length} token mappings).`);
      } else {
        const plain = parseVault(raw);
        setImportedVault(plain);
        setStatusNotice(`Restored plaintext vault (${plain.entries.length} token mappings).`);
      }
    } catch (err) {
      setStatusError(`Vault import failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleExportZip = async () => {
    setStatusError('');
    if (!isPro) {
      setStatusError('Pro license required to export sanitized ZIP bundles.');
      onRequirePro('Sanitized ZIP export');
      return;
    }
    if (batchResult?.outputZip) {
      downloadBinaryFile(batchResult.outputZipFileName || 'sanitized-bundle.zip', batchResult.outputZip);
      return;
    }
    const content = scanResult?.sanitized ?? inputText;
    const bytes = await createZip([{ path: fileName || 'sanitized.txt', data: content }]);
    downloadBinaryFile('sanitized-bundle.zip', bytes);
  };

  const activeAuditFindings = useMemo(() => {
    if (batchResult && (!scanResult || inputText.trim().length === 0)) {
      return batchResult.allAuditFindings;
    }
    return scanResult?.auditFindings ?? [];
  }, [batchResult, scanResult, inputText]);

  const handleExportReceipt = () => {
    setStatusError('');
    if (!isPro) {
      setStatusError('Pro license required to export Compliance Sanitization Certificates.');
      onRequirePro('Compliance certificate export');
      return;
    }
    const receiptFiles =
      batchResult && (!scanResult || inputText.trim().length === 0)
        ? batchResult.files.map((f) => ({
            name: f.path,
            inputSha256: f.inputSha256,
            outputSha256: f.outputSha256,
            findings: f.findings,
            auditFindings: f.auditFindings,
          }))
        : [
            {
              name: scanResult?.fileName ?? fileName,
              original: inputText,
              sanitized: scanResult?.sanitized ?? inputText,
              inputSha256: scanResult?.summary.inputSha256,
              outputSha256: scanResult?.summary.outputSha256,
              findings: scanResult?.findings ?? [],
              auditFindings: scanResult?.auditFindings ?? [],
            },
          ];
    const bundle = buildComplianceReceipt(receiptFiles);
    downloadTextFile('redactrail-compliance-receipt.html', bundle.html, 'text/html;charset=utf-8');
  };

  const handleExportSarif = () => {
    setStatusError('');
    if (!isPro) {
      setStatusError('Pro license required to export SARIF 2.1.0.');
      onRequirePro('SARIF 2.1.0 export');
      return;
    }
    const sarif = exportSarif(activeAuditFindings);
    downloadTextFile('redactrail-results.sarif.json', sarif, 'application/sarif+json;charset=utf-8');
  };

  const handleExportJunit = () => {
    setStatusError('');
    if (!isPro) {
      setStatusError('Pro license required to export JUnit XML.');
      onRequirePro('JUnit XML export');
      return;
    }
    const xml = exportJunitXml(activeAuditFindings);
    downloadTextFile('redactrail-results.xml', xml, 'application/xml;charset=utf-8');
  };

  const handleCopyPresetUrl = async () => {
    setStatusError('');
    const hash = serializePresetHash({
      sample: activeSampleId,
      mode,
      format: formatOption !== 'auto' ? formatOption : undefined,
      errorsOnly: harErrorsOnly || undefined,
    });
    const safeUrl = `${window.location.origin}${window.location.pathname}${hash}`;
    try {
      window.history.replaceState(null, '', safeUrl);
    } catch {
      // Ignore history API limits
    }
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(safeUrl);
      }
    } catch {
      // Clipboard may be unavailable in headless contexts
    }
    setStatusNotice(`Safe preset URL ready (zero user input serialized): ${safeUrl}`);
  };

  const header = ROUTE_HEADERS[route] ?? ROUTE_HEADERS['/redactrail/']!;
  const displayedFindings =
    batchResult && (!scanResult || inputText.trim().length === 0)
      ? batchResult.allFindings
      : (scanResult?.findings ?? []);
  const harInspection = scanResult?.harInspection;
  const showHarPanel = Boolean(harInspection) || route === '/redactrail/har-sanitizer/' || formatOption === 'har';

  return (
    <div className="space-y-6">
      <section className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl sm:text-3xl font-extrabold text-white">{header.title}</h1>
          <p className="text-xs sm:text-sm text-slate-300">{header.subtitle}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span
            data-testid="rt-residual-badge"
            className={`px-3 py-1.5 rounded-full text-xs font-bold border ${
              !scanResult || scanResult.residualRisk.passed
                ? 'bg-emerald-950/80 text-emerald-300 border-emerald-600/60'
                : 'bg-amber-950/80 text-amber-200 border-amber-500/60'
            }`}
          >
            {scanResult
              ? `Residual Risk: ${scanResult.residualRisk.enabledResidualCount} enabled (${scanResult.residualRisk.passed ? 'PASS' : 'WARN'})${
                  scanResult.residualRisk.suppressedByToggleCount > 0
                    ? ` · ${scanResult.residualRisk.suppressedByToggleCount} toggled off`
                    : ''
                }`
              : 'Residual Risk: 0 enabled (PASS)'}
          </span>
          <button
            type="button"
            data-testid="rt-copy-preset-btn"
            onClick={() => void handleCopyPresetUrl()}
            className="px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 cursor-pointer"
          >
            Copy Safe Preset URL
          </button>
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
          className="rounded-lg border border-emerald-700/50 bg-emerald-950/40 px-4 py-2 text-xs text-emerald-200 break-all"
        >
          {statusNotice}
        </div>
      )}

      {/* Controls & Samples Bar */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-semibold text-slate-400 mr-1">Samples:</span>
          <button
            type="button"
            data-testid="rt-sample-har"
            onClick={() => loadSample('har-leak')}
            className="px-2.5 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 text-xs text-emerald-200 border border-slate-700 cursor-pointer"
          >
            Leaked HAR 1.2
          </button>
          <button
            type="button"
            data-testid="rt-sample-log"
            onClick={() => loadSample('incident-log')}
            className="px-2.5 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 text-xs text-emerald-200 border border-slate-700 cursor-pointer"
          >
            Incident Log
          </button>
          <button
            type="button"
            data-testid="rt-sample-ai"
            onClick={() => loadSample('ai-prompt')}
            className="px-2.5 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 text-xs text-emerald-200 border border-slate-700 cursor-pointer"
          >
            AI Debug Prompt
          </button>
          <button
            type="button"
            data-testid="rt-sample-csv"
            onClick={() => loadSample('customer-csv')}
            className="px-2.5 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 text-xs text-emerald-200 border border-slate-700 cursor-pointer"
          >
            Customer CSV
          </button>
          <button
            type="button"
            data-testid="rt-sample-env"
            onClick={() => loadSample('prod-env')}
            className="px-2.5 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 text-xs text-emerald-200 border border-slate-700 cursor-pointer"
          >
            Prod .env
          </button>
          <button
            type="button"
            data-testid="rt-sample-mcp"
            onClick={() => {
              setBatchSource(null);
              setBatchResult(null);
              setDisabledFindingIds([]);
              setActiveSampleId(undefined);
              setFormatOption('json');
              setFileName('claude_desktop_config.json');
              setInputText(buildSyntheticMcpConfigSample());
              setStatusNotice('Loaded synthetic MCP server config (claude_desktop_config.json) 100% locally.');
            }}
            className="px-2.5 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 text-xs text-cyan-200 border border-cyan-700/60 cursor-pointer"
          >
            MCP Config (mcp.json)
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-1">
          <div>
            <label htmlFor="rt-format-select" className="block text-xs text-slate-400 mb-1">
              Input Format {scanResult ? `(detected: ${scanResult.detectedFormat})` : ''}
            </label>
            <select
              id="rt-format-select"
              data-testid="rt-format-select"
              value={formatOption}
              onChange={(e) => setFormatOption(e.target.value as FormatOption)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              <option value="auto">Auto-detect</option>
              <option value="har">HAR 1.2 (.har)</option>
              <option value="json">JSON</option>
              <option value="jsonl">JSONL</option>
              <option value="csv">CSV</option>
              <option value="tsv">TSV</option>
              <option value="env">.env</option>
              <option value="sql">SQL</option>
              <option value="log">Log</option>
              <option value="text">Plain Text</option>
            </select>
          </div>

          <div>
            <label htmlFor="rt-mode-select" className="block text-xs text-slate-400 mb-1">
              Redaction Mode
            </label>
            <select
              id="rt-mode-select"
              data-testid="rt-mode-select"
              value={mode}
              onChange={(e) => setMode(e.target.value as RedactionMode)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              <option value="mask">Category Mask ([REDACTED:TYPE])</option>
              <option value="tokenize">Reversible Token ([TYPE_01])</option>
              <option value="partial">Partial Mask (AKIA****MPLE)</option>
              <option value="pseudonym">SHA-256 Pseudonym (sha256:...)</option>
            </select>
          </div>

          <div>
            <label htmlFor="rt-file-input" className="block text-xs text-slate-400 mb-1">
              Upload File(s) or .zip Batch (Pro)
            </label>
            <input
              id="rt-file-input"
              data-testid="rt-file-input"
              type="file"
              multiple
              onChange={(e) => void handleFileUpload(e)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200 file:mr-2 file:rounded file:border-0 file:bg-emerald-700 file:px-2.5 file:py-1 file:text-xs file:text-white"
            />
          </div>
        </div>
      </section>

      {/* Main Input / Output Grid */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <label htmlFor="rt-input" className="font-semibold text-slate-200">
              Original Input ({fileName})
            </label>
            <span>{scanning ? 'Scanning locally…' : `${inputText.length} chars`}</span>
          </div>
          <textarea
            id="rt-input"
            data-testid="rt-input"
            value={inputText}
            onChange={(e) => {
              setActiveSampleId(undefined);
              setBatchSource(null);
              setBatchResult(null);
              setDisabledFindingIds([]);
              setInputText(e.target.value);
            }}
            rows={12}
            placeholder="Paste HAR, JSON, CSV, .env, SQL, logs, or an AI prompt to sanitize 100% locally..."
            className="w-full rounded-xl border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
          />
        </div>

        <div className="space-y-1.5">
          <div className="flex items-center justify-between gap-2 text-xs text-slate-400">
            <label htmlFor="rt-output" className="font-semibold text-emerald-300">
              Sanitized Output
            </label>
            <div className="flex items-center gap-2">
              <span>
                {scanResult
                  ? `${scanResult.summary.enabledFindings}/${scanResult.summary.totalFindings} redacted`
                  : 'Ready'}
              </span>
              {scanResult && scanResult.sanitized.length > 0 && (
                <>
                  <button
                    type="button"
                    data-testid="rt-copy-ai-prompt"
                    onClick={() => {
                      const tokenNote =
                        mode === 'tokenize'
                          ? '\n(Placeholders like [TYPE_01] are reversible local tokens; keep them verbatim in your reply so I can rehydrate locally.)'
                          : '';
                      const promptBlock = `Here is a sanitized ${scanResult.detectedFormat.toUpperCase()} excerpt (scrubbed locally with ZeroEgress RedacTrail — ${scanResult.summary.enabledFindings} sensitive items redacted, ${scanResult.residualRisk.enabledResidualCount} residual):${tokenNote}\n\n\`\`\`${scanResult.detectedFormat === 'text' ? '' : scanResult.detectedFormat}\n${scanResult.sanitized}\n\`\`\``;
                      void navigator.clipboard?.writeText(promptBlock).catch(() => {});
                      setStatusNotice('Copied AI-safe prompt wrapper to clipboard (100% locally).');
                    }}
                    className="px-2 py-0.5 rounded border border-cyan-700/60 bg-cyan-950/60 hover:bg-cyan-900/60 text-[11px] font-semibold text-cyan-200 cursor-pointer"
                  >
                    Copy AI Prompt
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      void navigator.clipboard?.writeText(scanResult.sanitized).catch(() => {});
                      setStatusNotice('Copied sanitized output to clipboard (100% locally).');
                    }}
                    className="px-2 py-0.5 rounded border border-emerald-700/60 bg-emerald-950/60 hover:bg-emerald-900/60 text-[11px] font-semibold text-emerald-200 cursor-pointer"
                  >
                    Copy Output
                  </button>
                </>
              )}
            </div>
          </div>
          <textarea
            id="rt-output"
            data-testid="rt-output"
            readOnly
            value={scanResult ? scanResult.sanitized : ''}
            rows={12}
            placeholder="Sanitized output appears here instantaneously..."
            className="w-full rounded-xl border border-emerald-900/60 bg-slate-950 p-3 font-mono text-xs text-emerald-100"
          />
        </div>
      </section>

      {/* Batch Summary Table */}
      {batchResult && (
        <section className="rounded-xl border border-cyan-800/60 bg-slate-900/70 p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-bold text-cyan-300">
              Batch Results ({batchResult.scannedFiles}/{batchResult.totalFiles} files · {batchResult.totalFindings} findings)
            </h2>
            <span className="text-xs text-slate-400">
              Skipped binary: {batchResult.skippedBinaryFiles} · Allowlisted: {batchResult.skippedAllowlistedFiles}
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-1.5 pr-3">Path</th>
                  <th className="py-1.5 pr-3">Status</th>
                  <th className="py-1.5 pr-3">Format</th>
                  <th className="py-1.5">Findings</th>
                </tr>
              </thead>
              <tbody>
                {batchResult.files.map((f) => (
                  <tr key={f.path} className="border-b border-slate-800/50 text-slate-200 font-mono">
                    <td className="py-1.5 pr-3">{f.path}</td>
                    <td className="py-1.5 pr-3">{f.status}</td>
                    <td className="py-1.5 pr-3">{f.format ?? '—'}</td>
                    <td className="py-1.5">{f.findingCount}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* HAR 1.2 Inspector */}
      {showHarPanel && (
        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-bold text-emerald-300">HAR 1.2 Request Inspector</h2>
              <p className="text-xs text-slate-400">
                {harInspection
                  ? `Showing ${harInspection.entries.length} of ${harInspection.totalEntries} entries (${harInspection.errorEntries} 4xx/5xx errors)`
                  : 'Paste or load a HAR 1.2 file to inspect request methods, statuses, timings, and secret counts.'}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-3">
              {scanResult && scanResult.detectedFormat === 'har' && (
                <button
                  type="button"
                  data-testid="rt-har-copy-curl"
                  onClick={() => {
                    const curlCmd = buildSanitizedCurlFromHar(scanResult.sanitized, {
                      errorsOnly: harErrorsOnly,
                      maxEntries: 10,
                    });
                    if (!curlCmd) {
                      setStatusNotice('No matching HAR requests available to export as cURL.');
                      return;
                    }
                    void navigator.clipboard?.writeText(curlCmd).catch(() => {});
                    setStatusNotice('Copied sanitized cURL command(s) to clipboard (secrets scrubbed).');
                  }}
                  className="px-2.5 py-1 rounded border border-emerald-700/60 bg-emerald-950/60 hover:bg-emerald-900/60 text-[11px] font-semibold text-emerald-200 cursor-pointer"
                >
                  Copy Sanitized cURL
                </button>
              )}
              <label className="inline-flex items-center gap-2 text-xs text-slate-200 cursor-pointer">
                <input
                  type="checkbox"
                  data-testid="rt-har-filter-errors"
                  checked={harErrorsOnly}
                  onChange={(e) => setHarErrorsOnly(e.target.checked)}
                  className="rounded border-slate-600"
                />
                Filter 4xx / 5xx Errors Only
              </label>
            </div>
          </div>

          <div data-testid="rt-har-table" className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-1.5 pr-3">Method</th>
                  <th className="py-1.5 pr-3">URL</th>
                  <th className="py-1.5 pr-3">Status</th>
                  <th className="py-1.5 pr-3">Time</th>
                  <th className="py-1.5">Secrets</th>
                </tr>
              </thead>
              <tbody>
                {harInspection && harInspection.entries.length > 0 ? (
                  harInspection.entries.map((entry) => (
                    <tr key={entry.index} className="border-b border-slate-800/60 font-mono text-slate-200">
                      <td className="py-1.5 pr-3 font-bold">{entry.method}</td>
                      <td className="py-1.5 pr-3 break-all">{entry.url}</td>
                      <td className={`py-1.5 pr-3 ${entry.isError ? 'text-rose-300 font-bold' : 'text-emerald-300'}`}>
                        {entry.status} {entry.statusText}
                      </td>
                      <td className="py-1.5 pr-3">{Math.round(entry.timeMs)}ms</td>
                      <td className="py-1.5">{entry.findingCount}</td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={5} className="py-3 text-center text-slate-500">
                      No matching HAR entries.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Findings & Per-Finding Toggles + Diff View */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-bold text-white">
              Detected Findings ({displayedFindings.length})
            </h2>
            {disabledFindingIds.length > 0 && (
              <button
                type="button"
                onClick={() => setDisabledFindingIds([])}
                className="text-xs text-cyan-300 hover:underline cursor-pointer"
              >
                Re-enable all
              </button>
            )}
          </div>
          <ul data-testid="rt-findings-list" className="space-y-2 min-h-8 max-h-96 overflow-y-auto pr-1 list-none">
            {displayedFindings.map((f) => (
              <li
                key={f.findingId}
                className="rounded-lg border border-slate-800 bg-slate-950/90 p-2.5 flex items-start gap-2.5 text-xs"
              >
                <input
                  type="checkbox"
                  aria-label={`Toggle redaction for ${f.type} at line ${f.line}`}
                  checked={f.enabled}
                  onChange={() => toggleFinding(f.findingId)}
                  className="mt-0.5 cursor-pointer"
                />
                {' '}
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span
                      className={`px-1.5 py-0.5 rounded border text-[10px] font-bold uppercase ${
                        SEVERITY_BADGE[f.severity] ?? SEVERITY_BADGE.info
                      }`}
                    >
                      {f.severity}
                    </span>
                    {' '}
                    <span className="font-mono font-semibold text-slate-100">{f.type}</span>
                    {' '}
                    <span className="font-mono text-slate-400">
                      {f.file}:{f.line}:{f.column}
                    </span>
                    {' '}
                    <span className="text-slate-500">{f.ruleId}</span>
                  </div>
                  {' '}
                  <div className="text-slate-300">{f.title}</div>
                  {' '}
                  <div className="font-mono text-[11px] text-emerald-300 break-all">
                    {f.maskedExcerpt} → {f.replacement}
                  </div>
                  {f.jwtMetadata && (
                    <>
                      {' '}
                      <div className="font-mono text-[11px] text-cyan-300">
                        JWT safe metadata: alg={f.jwtMetadata.alg}
                        {f.jwtMetadata.exp !== undefined ? ` exp=${f.jwtMetadata.exp}` : ''}
                      </div>
                    </>
                  )}
                </div>
              </li>
            ))}
          </ul>
          {displayedFindings.length === 0 && (
            <p className="text-xs text-slate-500 py-4 text-center">No findings detected.</p>
          )}
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
          <h2 className="text-sm font-bold text-white">Synchronized Diff View</h2>
          <pre
            data-testid="rt-diff-view"
            className="rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] text-slate-200 max-h-96 overflow-auto whitespace-pre-wrap break-words"
          >
            {scanResult
              ? (() => {
                  const full = scanResult.diff || scanResult.sanitized || 'No changes detected.';
                  return full.length > DIFF_DISPLAY_CHAR_LIMIT
                    ? `${full.slice(0, DIFF_DISPLAY_CHAR_LIMIT)}\n... [diff truncated for display]`
                    : full;
                })()
              : 'Paste input above to inspect live redaction diffs.'}
          </pre>
        </div>
      </section>

      {/* Reversible AI Rehydration + Encrypted Vault (RT-07 / RT-12) */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-bold text-emerald-300">
              Reversible AI-Prompt Vault &amp; 1-Click Local Rehydration
            </h2>
            <p className="text-xs text-slate-400">
              Active vault mappings: <strong>{activeVault?.entries.length ?? 0}</strong> token(s). Switch mode to <code>tokenize</code> to generate reversible placeholders.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="password"
              data-testid="rt-vault-passphrase"
              value={vaultPassphrase}
              onChange={(e) => setVaultPassphrase(e.target.value)}
              placeholder="Vault AES-256-GCM passphrase"
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100"
            />
            <button
              type="button"
              data-testid="rt-vault-export-btn"
              onClick={() => void handleExportEncryptedVault()}
              className="px-3 py-1.5 rounded-lg bg-cyan-700 hover:bg-cyan-600 text-white text-xs font-semibold cursor-pointer"
            >
              Export Encrypted .vault.json (Pro)
            </button>
            <label className="px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 cursor-pointer">
              Import .vault.json
              <input
                type="file"
                data-testid="rt-vault-import-input"
                accept=".json,.vault.json"
                onChange={(e) => void handleImportVault(e)}
                className="sr-only"
              />
            </label>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="space-y-2">
            <label htmlFor="rt-rehydrate-input" className="block text-xs text-slate-300">
              Paste AI / LLM Reply Containing Tokens (e.g., [EMAIL_01])
            </label>
            <textarea
              id="rt-rehydrate-input"
              data-testid="rt-rehydrate-input"
              value={rehydrateInput}
              onChange={(e) => setRehydrateInput(e.target.value)}
              rows={5}
              placeholder="Paste AI response containing [EMAIL_01], [IPV4_01], etc..."
              className="w-full rounded-lg border border-slate-700 bg-slate-950 p-2.5 font-mono text-xs text-slate-100"
            />
            <button
              type="button"
              data-testid="rt-rehydrate-btn"
              onClick={handleRehydrate}
              className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold cursor-pointer"
            >
              Rehydrate Locally
            </button>
          </div>

          <div className="space-y-2">
            <label htmlFor="rt-rehydrate-output" className="block text-xs text-emerald-300">
              Locally Restored Output
            </label>
            <textarea
              id="rt-rehydrate-output"
              data-testid="rt-rehydrate-output"
              readOnly
              value={rehydrateOutput}
              rows={5}
              placeholder="Rehydrated text appears here..."
              className="w-full rounded-lg border border-emerald-900/60 bg-slate-950 p-2.5 font-mono text-xs text-emerald-100"
            />
          </div>
        </div>
      </section>

      {/* Pro Policy Editor & Exports (RT-10, RT-11, RT-13) */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
          <h2 className="text-sm font-bold text-white">Custom Policy Ruleset (.redactrail.yml / JSON) — Pro</h2>
          <textarea
            data-testid="rt-policy-input"
            value={policyText}
            onChange={(e) => setPolicyText(e.target.value)}
            rows={6}
            placeholder={'version: 1\nallowlist:\n  - "*@example.com"\ncustomRules:\n  - id: custom_id\n    name: Internal ID\n    pattern: "ACME-[0-9]{6}"\n    severity: high'}
            className="w-full rounded-lg border border-slate-700 bg-slate-950 p-2.5 font-mono text-xs text-slate-100"
          />
          <button
            type="button"
            data-testid="rt-policy-apply-btn"
            onClick={handleApplyPolicy}
            className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold cursor-pointer"
          >
            Validate &amp; Apply Policy (Pro)
          </button>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
          <h2 className="text-sm font-bold text-white">Pro Compliance &amp; CI Exports</h2>
          <p className="text-xs text-slate-400">
            Generate zero-secret NIST/SOC 2/GDPR/ISO 27001 sanitization certificates, OASIS SARIF 2.1.0, JUnit XML, or sanitized ZIP archives 100% locally.
          </p>
          <div className="flex flex-wrap gap-2 pt-2">
            <button
              type="button"
              data-testid="rt-export-receipt-btn"
              onClick={handleExportReceipt}
              className="px-3.5 py-2 rounded-lg bg-emerald-700 hover:bg-emerald-600 text-white text-xs font-semibold cursor-pointer"
            >
              Export Compliance HTML/PDF
            </button>
            <button
              type="button"
              data-testid="rt-export-sarif-btn"
              onClick={handleExportSarif}
              className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 text-xs font-semibold cursor-pointer"
            >
              Export SARIF 2.1.0
            </button>
            <button
              type="button"
              data-testid="rt-export-junit-btn"
              onClick={handleExportJunit}
              className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 text-xs font-semibold cursor-pointer"
            >
              Export JUnit XML
            </button>
            <button
              type="button"
              data-testid="rt-export-zip-btn"
              onClick={handleExportZip}
              className="px-3.5 py-2 rounded-lg bg-cyan-700 hover:bg-cyan-600 text-white text-xs font-semibold cursor-pointer"
            >
              Export Sanitized ZIP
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

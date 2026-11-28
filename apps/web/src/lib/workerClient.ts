import {
  auditBatchFiles,
  auditConfig,
  auditZipArchive,
  autofixConfig,
  type ArtifactTypeOption,
  type AuditResult,
  type AutofixResult,
  type BatchAuditOptions,
  type BatchAuditResult,
  type BatchFileInput as PgBatchFileInput,
  type CostSimulationOptions,
} from '@suite/pipeguard-core';
import {
  processBatchFiles,
  processZipArchive,
  scanAndRedact,
  type BatchFileInput as RtBatchFileInput,
  type BatchProcessOptions,
  type BatchResult,
  type ScanOptions,
  type ScanResult,
} from '@suite/redactrail-core';
import type { WorkerRequest, WorkerResponse } from '../workers/scan.worker';

let workerInstance: Worker | null = null;
let workerFailed = false;
let nextId = 1;
const pending = new Map<
  number,
  { resolve: (value: WorkerResponse) => void; reject: (err: Error) => void }
>();

function getWorker(): Worker | null {
  if (workerFailed || typeof Worker === 'undefined') {
    return null;
  }
  if (!workerInstance) {
    try {
      workerInstance = new Worker(new URL('../workers/scan.worker.ts', import.meta.url), {
        type: 'module',
      });
      workerInstance.addEventListener('message', (ev: MessageEvent<WorkerResponse>) => {
        const resp = ev.data;
        const entry = pending.get(resp.id);
        if (!entry) return;
        pending.delete(resp.id);
        entry.resolve(resp);
      });
      workerInstance.addEventListener('error', () => {
        workerFailed = true;
        workerInstance?.terminate();
        workerInstance = null;
        for (const [, entry] of pending) {
          entry.reject(new Error('Web Worker terminated unexpectedly'));
        }
        pending.clear();
      });
    } catch {
      workerFailed = true;
      return null;
    }
  }
  return workerInstance;
}

export function warmWorker(): void {
  if (typeof navigator !== 'undefined' && navigator.onLine === false) return;
  void getWorker();
}

async function sendToWorker(req: WorkerRequest, transfer?: Transferable[]): Promise<WorkerResponse | null> {
  if (!workerInstance && typeof navigator !== 'undefined' && navigator.onLine === false) {
    return null;
  }
  const worker = getWorker();
  if (!worker) return null;
  return new Promise<WorkerResponse | null>((resolve) => {
    pending.set(req.id, {
      resolve: (resp) => resolve(resp),
      reject: () => resolve(null),
    });
    try {
      if (transfer && transfer.length > 0) {
        worker.postMessage(req, transfer);
      } else {
        worker.postMessage(req);
      }
    } catch {
      pending.delete(req.id);
      resolve(null);
    }
  });
}

export async function runRtScan(text: string, options: ScanOptions): Promise<ScanResult> {
  const resp = await sendToWorker({
    id: nextId++,
    kind: 'rt-scan',
    text,
    options,
  });
  if (resp) {
    if (!resp.ok) throw new Error(resp.error);
    if (resp.kind === 'rt-scan') return resp.result;
  }
  return scanAndRedact(text, options);
}

export async function runRtBatchFiles(
  files: RtBatchFileInput[],
  options: BatchProcessOptions,
): Promise<BatchResult> {
  const resp = await sendToWorker({
    id: nextId++,
    kind: 'rt-batch-files',
    files,
    options: { ...options, onProgress: undefined },
  });
  if (resp) {
    if (!resp.ok) throw new Error(resp.error);
    if (resp.kind === 'rt-batch') return resp.result;
  }
  return processBatchFiles(files, options);
}

export async function runRtBatchZip(
  bytes: ArrayBuffer,
  options: BatchProcessOptions,
): Promise<BatchResult> {
  const copy = bytes.slice(0);
  const resp = await sendToWorker(
    {
      id: nextId++,
      kind: 'rt-batch-zip',
      bytes: copy,
      options: { ...options, onProgress: undefined },
    },
    [copy],
  );
  if (resp) {
    if (!resp.ok) throw new Error(resp.error);
    if (resp.kind === 'rt-batch') return resp.result;
  }
  return processZipArchive(new Uint8Array(bytes), options);
}

export async function runPgAudit(
  content: string,
  fileName?: string,
  type?: ArtifactTypeOption,
  costOptions?: CostSimulationOptions,
): Promise<AuditResult> {
  const resp = await sendToWorker({
    id: nextId++,
    kind: 'pg-audit',
    content,
    fileName,
    type,
    costOptions,
  });
  if (resp) {
    if (!resp.ok) throw new Error(resp.error);
    if (resp.kind === 'pg-audit') return resp.result;
  }
  return auditConfig(content, { fileName, type, costOptions });
}

export async function runPgAutofix(
  content: string,
  fileName?: string,
  type?: ArtifactTypeOption,
): Promise<AutofixResult> {
  const resp = await sendToWorker({
    id: nextId++,
    kind: 'pg-autofix',
    content,
    fileName,
    type,
  });
  if (resp) {
    if (!resp.ok) throw new Error(resp.error);
    if (resp.kind === 'pg-autofix') return resp.result;
  }
  return autofixConfig(content, { fileName, type });
}

export async function runPgBatchFiles(
  files: PgBatchFileInput[],
  options: BatchAuditOptions,
): Promise<BatchAuditResult> {
  const resp = await sendToWorker({
    id: nextId++,
    kind: 'pg-batch-files',
    files,
    options: { ...options, onProgress: undefined },
  });
  if (resp) {
    if (!resp.ok) throw new Error(resp.error);
    if (resp.kind === 'pg-batch') return resp.result;
  }
  return auditBatchFiles(files, options);
}

export async function runPgBatchZip(
  bytes: ArrayBuffer,
  options: BatchAuditOptions,
): Promise<BatchAuditResult> {
  const copy = bytes.slice(0);
  const resp = await sendToWorker(
    {
      id: nextId++,
      kind: 'pg-batch-zip',
      bytes: copy,
      options: { ...options, onProgress: undefined },
    },
    [copy],
  );
  if (resp) {
    if (!resp.ok) throw new Error(resp.error);
    if (resp.kind === 'pg-batch') return resp.result;
  }
  return auditZipArchive(new Uint8Array(bytes), options);
}

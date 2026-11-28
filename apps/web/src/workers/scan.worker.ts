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

export type WorkerRequest =
  | { id: number; kind: 'rt-scan'; text: string; options: ScanOptions }
  | { id: number; kind: 'rt-batch-files'; files: RtBatchFileInput[]; options: BatchProcessOptions }
  | { id: number; kind: 'rt-batch-zip'; bytes: ArrayBuffer; options: BatchProcessOptions }
  | {
      id: number;
      kind: 'pg-audit';
      content: string;
      fileName?: string;
      type?: ArtifactTypeOption;
      costOptions?: CostSimulationOptions;
    }
  | {
      id: number;
      kind: 'pg-autofix';
      content: string;
      fileName?: string;
      type?: ArtifactTypeOption;
    }
  | { id: number; kind: 'pg-batch-files'; files: PgBatchFileInput[]; options: BatchAuditOptions }
  | { id: number; kind: 'pg-batch-zip'; bytes: ArrayBuffer; options: BatchAuditOptions };

export type WorkerResponse =
  | { id: number; ok: true; kind: 'rt-scan'; result: ScanResult }
  | { id: number; ok: true; kind: 'rt-batch'; result: BatchResult }
  | { id: number; ok: true; kind: 'pg-audit'; result: AuditResult }
  | { id: number; ok: true; kind: 'pg-autofix'; result: AutofixResult }
  | { id: number; ok: true; kind: 'pg-batch'; result: BatchAuditResult }
  | { id: number; ok: false; error: string };

self.addEventListener('message', async (event: MessageEvent<WorkerRequest>) => {
  const req = event.data;
  try {
    switch (req.kind) {
      case 'rt-scan': {
        const result = scanAndRedact(req.text, req.options);
        const resp: WorkerResponse = { id: req.id, ok: true, kind: 'rt-scan', result };
        self.postMessage(resp);
        return;
      }
      case 'rt-batch-files': {
        const result = await processBatchFiles(req.files, req.options);
        const resp: WorkerResponse = { id: req.id, ok: true, kind: 'rt-batch', result };
        self.postMessage(resp);
        return;
      }
      case 'rt-batch-zip': {
        const result = await processZipArchive(new Uint8Array(req.bytes), req.options);
        const resp: WorkerResponse = { id: req.id, ok: true, kind: 'rt-batch', result };
        self.postMessage(resp);
        return;
      }
      case 'pg-audit': {
        const result = auditConfig(req.content, {
          fileName: req.fileName,
          type: req.type,
          costOptions: req.costOptions,
        });
        const resp: WorkerResponse = { id: req.id, ok: true, kind: 'pg-audit', result };
        self.postMessage(resp);
        return;
      }
      case 'pg-autofix': {
        const result = autofixConfig(req.content, {
          fileName: req.fileName,
          type: req.type,
        });
        const resp: WorkerResponse = { id: req.id, ok: true, kind: 'pg-autofix', result };
        self.postMessage(resp);
        return;
      }
      case 'pg-batch-files': {
        const result = auditBatchFiles(req.files, req.options);
        const resp: WorkerResponse = { id: req.id, ok: true, kind: 'pg-batch', result };
        self.postMessage(resp);
        return;
      }
      case 'pg-batch-zip': {
        const result = await auditZipArchive(new Uint8Array(req.bytes), req.options);
        const resp: WorkerResponse = { id: req.id, ok: true, kind: 'pg-batch', result };
        self.postMessage(resp);
        return;
      }
    }
  } catch (err) {
    const resp: WorkerResponse = {
      id: req.id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
    self.postMessage(resp);
  }
});

#!/usr/bin/env node
/**
 * Reproducible local benchmark suite for ZeroEgress DevSec Suite (RedacTrail + PipeGuard).
 * Measures real single-core local throughput across built ESM packages with zero network egress.
 */
import { performance } from 'node:perf_hooks';
import {
  SECRET_DETECTOR_RULES,
  SECRET_PROVIDER_COUNT,
  getSampleDataset,
  scanAndRedact,
} from '../packages/redactrail-core/dist/index.js';
import {
  auditConfig,
  autofixConfig,
  getSampleById,
} from '../packages/pipeguard-core/dist/index.js';

function bench(name, iterations, fn) {
  // Warmup
  fn();
  const t0 = performance.now();
  let last;
  for (let i = 0; i < iterations; i += 1) {
    last = fn();
  }
  const elapsedMs = performance.now() - t0;
  return {
    name,
    iterations,
    avgMs: Number((elapsedMs / iterations).toFixed(2)),
    totalMs: Number(elapsedMs.toFixed(1)),
    last,
  };
}

const harSample = getSampleDataset('har-leak')?.content ?? '';
const envSample = getSampleDataset('prod-env')?.content ?? '';
const aiSample = getSampleDataset('ai-prompt')?.content ?? '';

const logLines = [];
for (let i = 1; i <= 5000; i += 1) {
  if (i % 500 === 0) {
    logLines.push(
      `2026-11-28T10:00:00Z ERROR line=${i} service=billing key=${['AKIA', 'Q9W4M7R2N6K8P3V5'].join('')} email=ops.alert@acme-demo.invalid`,
    );
  } else {
    logLines.push(
      `2026-11-28T10:00:00Z INFO line=${i} worker=pool-2 status=200 latency_ms=${(i % 45) + 1} path=/api/v1/health`,
    );
  }
}
const largeLog5k = logLines.join('\n');

const ghaSample = getSampleById('gha-rce-cost')?.content ?? '';
const dfSample = getSampleById('dockerfile-root-bloated')?.content ?? '';
const k8sSample = getSampleById('k8s-privileged-rbac')?.content ?? '';
const composeSample = getSampleById('compose-exposed-db')?.content ?? '';

const results = [
  bench('RedacTrail: HAR 1.2 scrub + residual verify', 20, () =>
    scanAndRedact(harSample, { format: 'har', mode: 'mask' }),
  ),
  bench('RedacTrail: AI Prompt reversible tokenize', 50, () =>
    scanAndRedact(aiSample, { format: 'text', mode: 'tokenize' }),
  ),
  bench('RedacTrail: Production .env scrub', 50, () =>
    scanAndRedact(envSample, { format: 'env', mode: 'mask' }),
  ),
  bench('RedacTrail: 5,000-line log scan (diff off)', 3, () =>
    scanAndRedact(largeLog5k, { format: 'log', mode: 'mask', includeDiff: false, verifyResidual: false }),
  ),
  bench('PipeGuard: GHA RCE audit + Nov 2026 cost + autofix', 40, () => {
    const a = auditConfig(ghaSample, {
      fileName: '.github/workflows/ci.yml',
      costOptions: { runsPerMonth: 1000, avgDurationSec: 65 },
    });
    const f = autofixConfig(ghaSample, { fileName: '.github/workflows/ci.yml' });
    return { findings: a.findings.length, fixes: f.appliedFixes.length };
  }),
  bench('PipeGuard: Dockerfile CIS audit + autofix', 40, () => {
    const a = auditConfig(dfSample, { fileName: 'Dockerfile' });
    const f = autofixConfig(dfSample, { fileName: 'Dockerfile' });
    return { findings: a.findings.length, fixes: f.appliedFixes.length };
  }),
  bench('PipeGuard: Multi-doc Kubernetes + RBAC audit + autofix', 40, () => {
    const a = auditConfig(k8sSample, { fileName: 'k8s/deploy.yaml' });
    const f = autofixConfig(k8sSample, { fileName: 'k8s/deploy.yaml' });
    return { findings: a.findings.length, fixes: f.appliedFixes.length };
  }),
  bench('PipeGuard: Docker Compose audit + autofix', 40, () => {
    const a = auditConfig(composeSample, { fileName: 'docker-compose.yml' });
    const f = autofixConfig(composeSample, { fileName: 'docker-compose.yml' });
    return { findings: a.findings.length, fixes: f.appliedFixes.length };
  }),
];

console.log(
  JSON.stringify(
    {
      nodeVersion: process.version,
      secretRules: SECRET_DETECTOR_RULES.length,
      secretProviders: SECRET_PROVIDER_COUNT,
      benchmarks: results.map(({ name, iterations, avgMs }) => ({ name, iterations, avgMs })),
    },
    null,
    2,
  ),
);

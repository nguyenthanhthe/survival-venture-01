import { describe, expect, it } from 'vitest';
import { isMap, isScalar } from 'yaml';
import {
  detectArtifactType,
  parseYamlStream,
} from '../src/parsers/index.js';
import {
  getMapEntries,
  getMapEntry,
  getNodeLocation,
  locateSubstringInScalar,
} from '../src/parsers/yaml-ast.js';

describe('PG-01: Multi-Artifact Auto-Detector & YAML AST', () => {
  it('detects GitHub Actions by content and path, ignoring nested job services', () => {
    const ghaWithServices = `
name: Integration
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres:16
    steps:
      - run: echo ok
`;
    const res = detectArtifactType(ghaWithServices, '.github/workflows/ci.yml');
    expect(res.type).toBe('github-actions');
    expect(res.confidence).toBeGreaterThanOrEqual(0.95);
    expect(res.source).toBe('filename+content');

    // Without filename, still classifies as github-actions (not compose!)
    const contentOnly = detectArtifactType(ghaWithServices);
    expect(contentOnly.type).toBe('github-actions');
    expect(contentOnly.source).toBe('content');
  });

  it('handles YAML 1.1 %YAML 1.1 boolean on: key cleanly', () => {
    const yaml11Gha = `%YAML 1.1
---
name: Legacy YAML 1.1 Workflow
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
`;
    const res = detectArtifactType(yaml11Gha);
    expect(res.type).toBe('github-actions');

    const parsed = parseYamlStream(yaml11Gha);
    expect(parsed.errors).toHaveLength(0);
    const root = parsed.docs[0]?.contents;
    expect(isMap(root)).toBe(true);
    if (isMap(root) && parsed.docs[0]) {
      const onEntry = getMapEntry(root, 'on', parsed.docs[0]);
      expect(onEntry).toBeDefined();
    }
  });

  it('detects Dockerfile with directives and leading ARG, and never confuses YAML block scalar FROM', () => {
    const df = `# syntax=docker/dockerfile:1
# escape=\`
ARG BASE=node:20-alpine
FROM \${BASE} AS builder
RUN echo hello
`;
    expect(detectArtifactType(df).type).toBe('dockerfile');
    expect(detectArtifactType(df, 'app.Dockerfile').source).toBe('filename+content');

    // YAML containing FROM inside a multiline block scalar MUST NOT be classified as Dockerfile
    const yamlWithFromInBlock = `name: SQL Check
on: push
jobs:
  query:
    runs-on: ubuntu-latest
    steps:
      - run: |
          SELECT *
          FROM users
`;
    expect(detectArtifactType(yamlWithFromInBlock).type).toBe('github-actions');
  });

  it('detects multi-doc Kubernetes manifests and Docker Compose files accurately', () => {
    const k8sMulti = `---
# empty doc
---
apiVersion: v1
kind: Service
metadata:
  name: api
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
`;
    expect(detectArtifactType(k8sMulti).type).toBe('kubernetes');
    expect(detectArtifactType(k8sMulti, 'k8s/app.yaml').confidence).toBeGreaterThanOrEqual(0.98);

    const compose = `services:
  web:
    image: nginx:1.27
`;
    expect(detectArtifactType(compose).type).toBe('compose');
    expect(detectArtifactType(compose, 'docker-compose.prod.yml').source).toBe('filename+content');
  });

  it('respects manual overrides, handles BOM, malformed YAML fallback, empty and unknown inputs', () => {
    expect(detectArtifactType('random text', undefined, 'dockerfile').type).toBe('dockerfile');
    expect(detectArtifactType('random text', undefined, 'dockerfile').source).toBe('override');

    const bomCompose = '\uFEFFservices:\n  db:\n    image: postgres:16\n';
    expect(detectArtifactType(bomCompose).type).toBe('compose');

    const malformedK8s = 'apiVersion: v1\nkind: Pod\nmetadata:\n  name: [unclosed';
    expect(detectArtifactType(malformedK8s).type).toBe('kubernetes');

    expect(detectArtifactType('', '.github/workflows/empty.yml').type).toBe('github-actions');
    expect(detectArtifactType('just plain prose about pipelines').type).toBe('unknown');
  });

  it('computes exact 1-indexed line/column spans including multiline run: | blocks and empty input', () => {
    const emptyParsed = parseYamlStream('');
    expect(emptyParsed.errors).toHaveLength(0);
    const emptyLoc = getNodeLocation(null, emptyParsed.lineCounter, emptyParsed.source);
    expect(emptyLoc.line).toBe(1);
    expect(emptyLoc.column).toBe(1);

    const workflow = [
      'name: Demo',
      'on: push',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - run: |',
      '          echo "safe"',
      '          echo "${{ github.event.pull_request.title }}"',
    ].join('\n');

    const parsed = parseYamlStream(workflow);
    expect(parsed.errors).toHaveLength(0);
    const doc = parsed.docs[0];
    expect(doc).toBeDefined();
    if (!doc || !isMap(doc.contents)) return;

    const jobs = getMapEntry(doc.contents, 'jobs', doc)?.valueNode;
    expect(isMap(jobs)).toBe(true);
    if (!isMap(jobs)) return;
    const build = getMapEntry(jobs, 'build', doc)?.valueNode;
    if (!isMap(build)) return;
    const steps = getMapEntry(build, 'steps', doc)?.valueNode;
    expect(steps).toBeDefined();
    if (!steps || !('items' in steps)) return;
    const step0 = (steps as { items: unknown[] }).items[0];
    if (!isMap(step0)) return;
    const runNode = getMapEntry(step0, 'run', doc)?.valueNode;
    expect(isScalar(runNode)).toBe(true);
    if (!isScalar(runNode) || typeof runNode.value !== 'string') return;

    const needle = '${{ github.event.pull_request.title }}';
    const idx = runNode.value.indexOf(needle);
    const loc = locateSubstringInScalar(runNode, idx, needle.length, parsed.lineCounter, parsed.source);
    expect(loc.line).toBe(9);
    expect(loc.column).toBe(17);
  });

  it('resolves YAML merge keys (<<: *anchor) with consuming-line positions and resists alias cycles', () => {
    const mergedCompose = [
      'x-common: &common',
      '  privileged: true',
      'services:',
      '  app:',
      '    <<: *common',
      '    image: node:20',
    ].join('\n');

    const parsed = parseYamlStream(mergedCompose);
    expect(parsed.errors).toHaveLength(0);
    const doc = parsed.docs[0]!;
    const root = doc.contents;
    expect(isMap(root)).toBe(true);
    if (!isMap(root)) return;
    const svcs = getMapEntry(root, 'services', doc)?.valueNode;
    if (!isMap(svcs)) return;
    const app = getMapEntry(svcs, 'app', doc)?.valueNode;
    if (!isMap(app)) return;
    const entries = getMapEntries(app, doc);
    const privEntry = entries.find((e) => e.key === 'privileged');
    expect(privEntry?.fromMerge).toBe(true);
    // Position points to the `<<: *common` merge line (line 5) inside `app`, NOT line 2!
    const loc = getNodeLocation(privEntry?.posNode, parsed.lineCounter, parsed.source);
    expect(loc.line).toBe(5);

    // Self-referential alias cycle does not throw or hang
    const cyclic = 'a: &loop\n  <<: *loop\n  k: 1\n';
    const cyclicParsed = parseYamlStream(cyclic);
    const cDoc = cyclicParsed.docs[0];
    if (cDoc && isMap(cDoc.contents)) {
      const aNode = getMapEntry(cDoc.contents, 'a', cDoc)?.valueNode;
      if (isMap(aNode)) {
        expect(() => getMapEntries(aNode, cDoc)).not.toThrow();
      }
    }
  });
});

import { SEVERITY_ORDER, type Severity } from '@suite/reporters';
import type {
  PipeGuardPresetState,
  PipeGuardSample,
  PipeGuardSampleId,
} from './types.js';

const GHA_RCE_COST_SAMPLE = `# Synthetic demo fixture — PipeGuard (not a production config)
name: CI & Release Pipeline
on:
  pull_request_target:
    types: [opened, synchronize]
  push:
    branches: [main]

permissions: write-all

jobs:
  test-matrix:
    runs-on: \${{ matrix.os }}
    strategy:
      matrix:
        os: [macos-latest, ubuntu-latest, windows-latest]
        node: [20, 22]
    env:
      DEPLOY_API_SECRET: demo_hardcoded_secret_do_not_use_12345
    steps:
      - name: Checkout PR head (RCE risk)
        uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - name: Log PR title (expression injection)
        run: |
          echo "Testing PR: \${{ github.event.pull_request.title }}"
          curl -fsSL https://example.invalid/install.sh | bash
      - name: Install and test
        run: npm install && npm test

  publish-reusable:
    uses: acme-org/release-workflows/.github/workflows/release.yml@main
    secrets: inherit
`;

const DOCKERFILE_ROOT_BLOATED_SAMPLE = `# Synthetic demo fixture — PipeGuard (not a production config)
FROM node:latest

WORKDIR app

ENV API_SECRET=demo_insecure_secret_value_12345

COPY . .

RUN apt-get update && apt-get install -y curl git build-essential
RUN pip3 install requests flask
RUN npm install
ADD app-config.json /app/app-config.json
RUN chmod 777 /app

EXPOSE 22
EXPOSE 80

CMD ["node", "server.js"]
`;

const K8S_PRIVILEGED_RBAC_SAMPLE = `# Synthetic demo fixture — PipeGuard (not a production config)
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments-api
  namespace: default
spec:
  replicas: 2
  selector:
    matchLabels:
      app: payments-api
  template:
    metadata:
      labels:
        app: payments-api
    spec:
      hostNetwork: true
      hostPID: true
      automountServiceAccountToken: true
      volumes:
        - name: docker-sock
          hostPath:
            path: /var/run/docker.sock
      containers:
        - name: api
          image: acme.example/payments-api:latest
          securityContext:
            privileged: true
            allowPrivilegeEscalation: true
            runAsUser: 0
            capabilities:
              add:
                - SYS_ADMIN
                - NET_ADMIN
          env:
            - name: PAYMENTS_DB_PASSWORD
              value: demo_insecure_pg_password_99
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: payments-wildcard-role
rules:
  - apiGroups: ["*"]
    resources: ["*", "secrets"]
    verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: payments-admin-binding
subjects:
  - kind: ServiceAccount
    name: default
    namespace: default
roleRef:
  kind: ClusterRole
  name: cluster-admin
  apiGroup: rbac.authorization.k8s.io
`;

const COMPOSE_EXPOSED_DB_SAMPLE = `# Synthetic demo fixture — PipeGuard (not a production config)
services:
  api:
    image: acme.example/api:latest
    privileged: true
    network_mode: host
    cap_add:
      - SYS_ADMIN
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock

  postgres:
    image: postgres:16.4
    ports:
      - "0.0.0.0:5432:5432"
    environment:
      POSTGRES_USER: app
      POSTGRES_PASSWORD: demo_insecure_pg_password_99

  redis:
    image: redis:7.2
    ports:
      - "6379:6379"
`;

export const PIPEGUARD_SAMPLES: readonly PipeGuardSample[] = Object.freeze([
  Object.freeze({
    id: 'gha-rce-cost',
    title: 'GitHub Actions: RCE + macOS Cost Bomb',
    description:
      'Demonstrates pull_request_target head checkout RCE, expression injection, curl|bash, unpinned actions, permissions: write-all, secrets: inherit, and a 6-job macOS/Windows/Linux matrix rounding cost bomb.',
    fileName: '.github/workflows/ci-release.yml',
    artifactType: 'github-actions',
    defaultRunsPerMonth: 300,
    defaultAvgDurationSec: 95,
    content: GHA_RCE_COST_SAMPLE,
  }),
  Object.freeze({
    id: 'dockerfile-root-bloated',
    title: 'Dockerfile: Root User + Bloated Layers',
    description:
      'Demonstrates FROM node:latest, hardcoded ENV secret, COPY . . cache busting, apt-get/pip bloat, ADD local file, chmod 777, EXPOSE 22, missing HEALTHCHECK, and root execution.',
    fileName: 'Dockerfile',
    artifactType: 'dockerfile',
    content: DOCKERFILE_ROOT_BLOATED_SAMPLE,
  }),
  Object.freeze({
    id: 'k8s-privileged-rbac',
    title: 'Kubernetes: Privileged Pod + Wildcard RBAC',
    description:
      'Multi-document manifest with privileged root container, hostNetwork/hostPID, docker.sock hostPath, plaintext DB password, wildcard ClusterRole, and cluster-admin ClusterRoleBinding.',
    fileName: 'k8s/deploy-rbac.yaml',
    artifactType: 'kubernetes',
    content: K8S_PRIVILEGED_RBAC_SAMPLE,
  }),
  Object.freeze({
    id: 'compose-exposed-db',
    title: 'Docker Compose: Privileged API + Exposed Databases',
    description:
      'Demonstrates privileged mode, docker.sock mount, host networking, 0.0.0.0 Postgres/Redis ports, plaintext DB credentials, and missing read_only/cap_drop/security_opt/limits.',
    fileName: 'docker-compose.yml',
    artifactType: 'compose',
    content: COMPOSE_EXPOSED_DB_SAMPLE,
  }),
]);

const SAMPLE_ID_SET = new Set<string>(PIPEGUARD_SAMPLES.map((s) => s.id));

const ALLOWED_PRESET_STANDARDS = new Set([
  'all',
  'OWASP-CICD',
  'CIS-DOCKER',
  'NSA-K8S',
  'CIS-K8S',
  'FINOPS',
  'SOC2',
  'ISO-27001',
]);

const MAX_PRESET_HASH_LENGTH = 512;

export function getSampleById(id: string): PipeGuardSample | undefined {
  return PIPEGUARD_SAMPLES.find((s) => s.id === id);
}

function clampInt(value: number, min: number, max: number): number | undefined {
  if (!Number.isFinite(value)) return undefined;
  return Math.max(min, Math.min(max, Math.round(value)));
}

function isValidSeverityOrAll(val: string): val is Severity | 'all' {
  return val === 'all' || (SEVERITY_ORDER as readonly string[]).includes(val);
}

/**
 * Zero-egress preset URL hash serializer.
 * Strictly allowlists ONLY `{ sample, runs, duration, severity, standard }` and
 * NEVER serializes raw config text or user data into URLs.
 */
export function serializePresetHash(state: PipeGuardPresetState): string {
  const params = new URLSearchParams();

  if (state.sample !== undefined && SAMPLE_ID_SET.has(state.sample)) {
    params.set('sample', state.sample);
  }
  if (state.runs !== undefined) {
    const clamped = clampInt(state.runs, 1, 1_000_000);
    if (clamped !== undefined) params.set('runs', String(clamped));
  }
  if (state.duration !== undefined) {
    const clamped = clampInt(state.duration, 1, 86_400);
    if (clamped !== undefined) params.set('duration', String(clamped));
  }
  if (state.severity !== undefined && isValidSeverityOrAll(state.severity)) {
    params.set('severity', state.severity);
  }
  if (state.standard !== undefined && ALLOWED_PRESET_STANDARDS.has(state.standard)) {
    params.set('standard', state.standard);
  }

  const query = params.toString();
  return query.length > 0 ? `#${query}` : '';
}

/**
 * Zero-egress preset URL hash parser.
 * Rejects oversized hashes (> 512 chars) and drops any non-allowlisted parameters.
 */
export function parsePresetHash(hash: string): PipeGuardPresetState {
  if (typeof hash !== 'string' || hash.length === 0 || hash.length > MAX_PRESET_HASH_LENGTH) {
    return {};
  }

  const trimmed = hash.startsWith('#') ? hash.slice(1) : hash;
  if (trimmed.length === 0) return {};

  const params = new URLSearchParams(trimmed);
  const out: PipeGuardPresetState = {};

  const sample = params.get('sample');
  if (sample !== null && SAMPLE_ID_SET.has(sample)) {
    out.sample = sample as PipeGuardSampleId;
  }

  const runsRaw = params.get('runs');
  if (runsRaw !== null && /^\d+$/.test(runsRaw)) {
    const clamped = clampInt(Number.parseInt(runsRaw, 10), 1, 1_000_000);
    if (clamped !== undefined) out.runs = clamped;
  }

  const durationRaw = params.get('duration');
  if (durationRaw !== null && /^\d+$/.test(durationRaw)) {
    const clamped = clampInt(Number.parseInt(durationRaw, 10), 1, 86_400);
    if (clamped !== undefined) out.duration = clamped;
  }

  const severity = params.get('severity');
  if (severity !== null && isValidSeverityOrAll(severity)) {
    out.severity = severity;
  }

  const standard = params.get('standard');
  if (standard !== null && ALLOWED_PRESET_STANDARDS.has(standard)) {
    out.standard = standard;
  }

  return out;
}

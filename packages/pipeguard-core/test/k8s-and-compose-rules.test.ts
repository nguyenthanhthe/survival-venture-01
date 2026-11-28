import { describe, expect, it } from 'vitest';
import { auditConfig } from '../src/audit.js';

const DIGEST = `sha256:${'b'.repeat(64)}`;

describe('PG-05: Kubernetes Multi-Doc Hardening & RBAC Analyzer (24 Rules)', () => {
  it('scores 0 findings on a hardened multi-document Kubernetes manifest', () => {
    const clean = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: production
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: app
          image: registry.internal:5000/org/api:1.4.2@${DIGEST}
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
              add: ["NET_BIND_SERVICE"]
          resources:
            requests:
              cpu: "100m"
              memory: "128Mi"
            limits:
              cpu: "500m"
              memory: "256Mi"
          env:
            - name: DB_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: db-creds
                  key: password
      ephemeralContainers:
        - name: debug
          image: busybox:1.36@${DIGEST}
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
---
apiVersion: v1
kind: Service
metadata:
  name: api-svc
  namespace: production
spec:
  type: ClusterIP
  ports:
    - port: 80
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: api-ing
  namespace: production
spec:
  tls:
    - hosts: [api.example.com]
      secretName: api-tls
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: pod-reader
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get", "list"]
`;
    const res = auditConfig(clean, { fileName: 'k8s/prod.yaml' });
    expect(res.parseErrors).toHaveLength(0);
    expect(res.findings).toHaveLength(0);
    expect(res.posture.score).toBe(100);
  });

  it('triggers all 24 PG-K8S rules across multi-doc YAML + kind: List with accurate absolute line numbers and zero secret leakage', () => {
    const secretVal = 'SuperSecretK8sPass99!';
    const manifest = `---
apiVersion: v1
kind: List
items:
  - apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: bad-app
      namespace: default
    spec:
      template:
        spec:
          hostNetwork: true
          hostPID: true
          hostIPC: true
          automountServiceAccountToken: true
          securityContext:
            runAsUser: 0
          volumes:
            - name: dockersock
              hostPath:
                path: /var/run/docker.sock
          containers:
            - name: web
              image: nginx:latest
              ports:
                - containerPort: 80
                  hostPort: 8080
              securityContext:
                privileged: true
                allowPrivilegeEscalation: true
                runAsNonRoot: false
                runAsUser: 0
                readOnlyRootFilesystem: false
                seccompProfile:
                  type: Unconfined
                capabilities:
                  drop: ["NET_RAW"]
                  add: ["SYS_ADMIN", "NET_BIND_SERVICE"]
              env:
                - name: DB_PASSWORD
                  value: ${secretVal}
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: insecure-ing
  namespace: prod
spec:
  rules: []
---
apiVersion: v1
kind: Service
metadata:
  name: exposed-svc
  namespace: prod
spec:
  type: NodePort
  externalIPs:
    - 198.51.100.10
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: god-role
rules:
  - apiGroups: ["*"]
    resources: ["*", "secrets"]
    verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: god-binding
subjects:
  - kind: User
    name: system:anonymous
roleRef:
  kind: ClusterRole
  name: cluster-admin
  apiGroup: rbac.authorization.k8s.io
`;
    const res = auditConfig(manifest, { fileName: 'k8s/all.yaml' });
    expect(res.parseErrors).toHaveLength(0);
    const ids = new Set(res.findings.map((f) => f.id));

    for (let n = 1; n <= 24; n += 1) {
      const ruleId = `PG-K8S-${String(n).padStart(3, '0')}`;
      expect(ids.has(ruleId), `Expected ${ruleId} to trigger`).toBe(true);
    }

    // Verify absolute line numbers for later documents (Ingress/ClusterRoleBinding are past line 40)
    const ingFinding = res.findings.find((f) => f.id === 'PG-K8S-018');
    expect(ingFinding!.line).toBeGreaterThan(40);
    const rbacBindingFinding = res.findings.find((f) => f.id === 'PG-K8S-023');
    expect(rbacBindingFinding!.line).toBeGreaterThan(70);

    // Zero raw secret leakage
    expect(JSON.stringify(res.findings)).not.toContain(secretVal);

    // NET_BIND_SERVICE must NOT trigger PG-K8S-007 (only SYS_ADMIN!)
    const capFindings = res.findings.filter((f) => f.id === 'PG-K8S-007');
    expect(capFindings).toHaveLength(1);
    expect(capFindings[0]?.message).toContain('SYS_ADMIN');
  });
});

describe('PG-06: Docker Compose Hardening Analyzer (14 Rules)', () => {
  it('scores 0 findings on a hardened Docker Compose file (including restart: "no" and loopback DB port)', () => {
    const clean = `services:
  postgres:
    image: postgres:16.4@${DIGEST}
    read_only: true
    user: "1000:0"
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE
    security_opt:
      - no-new-privileges:true
    ports:
      - "127.0.0.1:5432:5432"
      - target: 6379
        published: 6379
        host_ip: 127.0.0.1
    environment:
      POSTGRES_PASSWORD: \${POSTGRES_PASSWORD}
      POSTGRES_PASSWORD_FILE: /run/secrets/pg_pass
    deploy:
      resources:
        limits:
          memory: 512M
    restart: "no"
`;
    const res = auditConfig(clean, { fileName: 'docker-compose.yml' });
    expect(res.parseErrors).toHaveLength(0);
    expect(res.findings).toHaveLength(0);
    expect(res.posture.score).toBe(100);
  });

  it('triggers all 14 PG-DC rules across short/long syntax + YAML merge keys with zero raw secret leakage', () => {
    const rawPass = 'ComposeSecretPass77!';
    const compose = `x-base: &base
  privileged: true

services:
  app:
    <<: *base
    image: acme/app:latest
    network_mode: host
    pid: host
    ipc: host
    user: "0:0"
    cap_add:
      - SYS_ADMIN
    security_opt:
      - no-new-privileges:false
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    ports:
      - "0.0.0.0:5432:5432"
      - target: 2375
        published: 2375
    environment:
      - DB_PASSWORD=${rawPass}
      - HOST_PASSTHROUGH_SECRET
`;
    const res = auditConfig(compose, { fileName: 'docker-compose.yml' });
    expect(res.parseErrors).toHaveLength(0);
    const ids = new Set(res.findings.map((f) => f.id));

    for (let n = 1; n <= 14; n += 1) {
      const ruleId = `PG-DC-${String(n).padStart(3, '0')}`;
      expect(ids.has(ruleId), `Expected ${ruleId} to trigger`).toBe(true);
    }

    // Merged privileged: true reports line 6 (`<<: *base`) inside the consuming service!
    const privFinding = res.findings.find((f) => f.id === 'PG-DC-001');
    expect(privFinding?.line).toBe(6);

    // Docker daemon port 2375 elevates PG-DC-005 to critical
    const portFindings = res.findings.filter((f) => f.id === 'PG-DC-005');
    expect(portFindings.some((f) => f.severity === 'critical')).toBe(true);

    // Zero raw secret leakage
    expect(JSON.stringify(res.findings)).not.toContain(rawPass);
    // HOST_PASSTHROUGH_SECRET (no =val) must NOT trigger PG-DC-006
    expect(res.findings.filter((f) => f.id === 'PG-DC-006')).toHaveLength(1);
  });
});

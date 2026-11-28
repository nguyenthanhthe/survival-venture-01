import type { Locator, Page } from '@playwright/test';
import {
  TEST_IDS,
  expect,
  gotoRoute,
  readFieldText,
  test,
} from '../../helpers/zero-egress';
import {
  parseCliFindingsJson,
  runPipeguard,
  withTempDir,
} from '../../helpers/cli';
import type { AuditFindingContract } from '../../helpers/cli';
import {
  PG_K8S_HARDENED_MULTIDOC,
  PG_K8S_VULNERABLE_MULTIDOC,
} from '../../helpers/data-fixtures';

function findingPrimaryText(f: AuditFindingContract): string {
  return `${f.id} ${f.title} ${f.message}`;
}

function matchingFindings(
  findings: readonly AuditFindingContract[],
  pattern: RegExp,
): AuditFindingContract[] {
  return findings.filter((f) => pattern.test(findingPrimaryText(f)));
}

interface RenderedFinding {
  text: string;
  severity: string | null;
}

async function getRenderedFindings(listLocator: Locator): Promise<RenderedFinding[]> {
  return listLocator.evaluate((root) => {
    const severityRx = /\b(critical|high|medium|low|info)\b/i;
    const emptyStateRx =
      /^\s*(?:no\s+(?:(?:critical|high|medium|low|info|matching|active|security)(?:\s*(?:or|\/|,|&)\s*(?:critical|high|medium|low|info))*\s+)?(?:findings|issues|results|vulnerabilities|problems)\b|0\s+findings\b|all\s+clear\b|clean(?:\s+(?:config|workflow|manifest|file|audit|scan)\b|\s*[—–\-:!.]|\s*$)|nothing\s+found\b|passed(?:\s*[—–\-:!.]|\s+(?:all|with)\b|\s*$))/i;
    const summaryOnlyRx =
      /^\s*(?:\d+\s+(?:critical|high|medium|low|info)\b[\s·,•|/;-]*)+$/i;

    const collect = (els: Element[]): Array<{ text: string; severity: string | null }> => {
      const out: Array<{ text: string; severity: string | null }> = [];
      for (const el of els) {
        const text = (el.textContent ?? '').replace(/\s+/g, ' ').trim();
        if (text.length === 0 || emptyStateRx.test(text) || summaryOnlyRx.test(text)) {
          continue;
        }
        const ownSev = el.getAttribute('data-severity');
        const nestedSevs = ownSev === null ? el.querySelectorAll('[data-severity]') : null;
        const rawSev = (
          ownSev ??
          (nestedSevs && nestedSevs.length === 1
            ? nestedSevs[0]?.getAttribute('data-severity')
            : null) ??
          ''
        )
          .trim()
          .toLowerCase();
        const severity = /^(critical|high|medium|low|info)$/.test(rawSev) ? rawSev : null;
        if (severity !== null || severityRx.test(text)) {
          out.push({ text, severity });
        }
      }
      return out;
    };

    const trs = Array.from(root.querySelectorAll('tbody tr'));
    if (trs.length > 0) return collect(trs);

    const roleItems = Array.from(root.querySelectorAll('[role="listitem"]'));
    if (roleItems.length > 0) return collect(roleItems);

    const articles = Array.from(root.querySelectorAll('article'));
    if (articles.length > 0) return collect(articles);

    const listItems = Array.from(
      root.querySelectorAll(':scope > li, :scope > ul > li, :scope > ol > li'),
    );
    if (listItems.length > 0) return collect(listItems);

    const dataItems = Array.from(root.querySelectorAll('[data-finding-id]'));
    if (dataItems.length > 0) return collect(dataItems);

    const direct = Array.from(root.children);
    const [onlyChild] = direct;
    if (direct.length === 1 && onlyChild && onlyChild.children.length > 1) {
      return collect(Array.from(onlyChild.children));
    }
    return collect(direct);
  });
}

function isSevereRenderedFinding(item: RenderedFinding): boolean {
  if (item.severity !== null) {
    return item.severity === 'critical' || item.severity === 'high';
  }
  return /\b(?:critical|high)\b/i.test(item.text);
}

async function readPostureScore(page: Page): Promise<number> {
  const raw = (await readFieldText(page.getByTestId(TEST_IDS.pgPostureScore))).trim();
  const match = raw.match(/-?\d+(?:\.\d+)?/);
  if (!match) {
    throw new Error(`Unable to parse numeric posture score from "${raw}"`);
  }
  const value = Number(match[0]);
  if (!Number.isFinite(value)) {
    throw new Error(`Posture score is non-finite: "${raw}"`);
  }
  return value;
}

async function readPostureGrade(page: Page): Promise<string> {
  const raw = (await readFieldText(page.getByTestId(TEST_IDS.pgPostureGrade))).trim();
  const match = raw.match(/\b([A-F])\b/);
  if (!match || !match[1]) {
    throw new Error(`Unable to parse posture grade A-F from "${raw}"`);
  }
  return match[1];
}

const K8S_POD_MULTICONTAINER_INIT = [
  'apiVersion: v1',                                                        // L1
  'kind: Pod',                                                             // L2
  'metadata:',                                                             // L3
  '  name: hardened-main-bad-helpers',                                     // L4
  '  namespace: payments-prod',                                            // L5
  'spec:',                                                                 // L6
  '  automountServiceAccountToken: false',                                 // L7
  '  initContainers:',                                                     // L8
  '    - name: unsafe-init',                                               // L9
  '      image: busybox:latest',                                           // L10
  '      securityContext:',                                                // L11
  '        privileged: true',                                              // L12
  '        allowPrivilegeEscalation: true',                                // L13
  '  containers:',                                                         // L14
  '    - name: hardened-app',                                              // L15
  '      image: ghcr.io/acme/app@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944', // L16
  '      securityContext:',                                                // L17
  '        privileged: false',                                             // L18
  '        allowPrivilegeEscalation: false',                               // L19
  '        readOnlyRootFilesystem: true',                                  // L20
  '        runAsNonRoot: true',                                            // L21
  '        runAsUser: 10001',                                              // L22
  '        capabilities:',                                                 // L23
  '          drop:',                                                       // L24
  '            - ALL',                                                     // L25
  '      resources:',                                                      // L26
  '        requests:',                                                     // L27
  '          cpu: "100m"',                                                 // L28
  '          memory: "128Mi"',                                             // L29
  '        limits:',                                                       // L30
  '          cpu: "500m"',                                                 // L31
  '          memory: "256Mi"',                                             // L32
  '    - name: leaky-sidecar',                                             // L33
  '      image: envoyproxy/envoy:latest',                                  // L34
  '      securityContext:',                                                // L35
  '        privileged: true',                                              // L36
  '        allowPrivilegeEscalation: true',                                // L37
].join('\n');

const K8S_EMPTY_SEPARATORS = [
  '---',                                                                   // L1
  '# Leading empty document comment',                                      // L2
  '---',                                                                   // L3
  'apiVersion: apps/v1',                                                   // L4
  'kind: Deployment',                                                      // L5
  'metadata:',                                                             // L6
  '  name: empty-sep-target',                                              // L7
  '  namespace: prod-app',                                                 // L8
  'spec:',                                                                 // L9
  '  replicas: 1',                                                         // L10
  '  selector:',                                                           // L11
  '    matchLabels:',                                                      // L12
  '      app: empty-sep-target',                                           // L13
  '  template:',                                                           // L14
  '    metadata:',                                                         // L15
  '      labels:',                                                         // L16
  '        app: empty-sep-target',                                         // L17
  '    spec:',                                                             // L18
  '      containers:',                                                     // L19
  '        - name: worker',                                                // L20
  '          image: ghcr.io/acme/worker:latest',                           // L21
  '          securityContext:',                                            // L22
  '            privileged: true',                                          // L23
  '---',                                                                   // L24
  '---',                                                                   // L25
  '# Trailing empty document',                                             // L26
  '---',                                                                   // L27
].join('\n');

const K8S_POD_LEVEL_NONROOT_INHERIT = [
  'apiVersion: apps/v1',                                                   // L1
  'kind: Deployment',                                                      // L2
  'metadata:',                                                             // L3
  '  name: inherited-nonroot',                                             // L4
  '  namespace: payments-prod',                                            // L5
  'spec:',                                                                 // L6
  '  replicas: 2',                                                         // L7
  '  selector:',                                                           // L8
  '    matchLabels:',                                                      // L9
  '      app: inherited-nonroot',                                          // L10
  '  template:',                                                           // L11
  '    metadata:',                                                         // L12
  '      labels:',                                                         // L13
  '        app: inherited-nonroot',                                        // L14
  '    spec:',                                                             // L15
  '      automountServiceAccountToken: false',                             // L16
  '      securityContext:',                                                // L17
  '        runAsNonRoot: true',                                            // L18 (inherited by container)
  '        runAsUser: 10001',                                              // L19
  '        seccompProfile:',                                               // L20
  '          type: RuntimeDefault',                                        // L21
  '      containers:',                                                     // L22
  '        - name: api',                                                   // L23
  '          image: ghcr.io/acme/api@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944', // L24
  '          securityContext:',                                            // L25
  '            privileged: false',                                         // L26
  '            allowPrivilegeEscalation: false',                           // L27
  '            readOnlyRootFilesystem: true',                              // L28
  '            capabilities:',                                             // L29
  '              drop:',                                                   // L30
  '                - ALL',                                                 // L31
  '          resources:',                                                  // L32
  '            requests:',                                                 // L33
  '              cpu: "100m"',                                             // L34
  '              memory: "128Mi"',                                         // L35
  '            limits:',                                                   // L36
  '              cpu: "500m"',                                             // L37
  '              memory: "256Mi"',                                         // L38
].join('\n');

const K8S_LEAST_PRIVILEGE_ROLE = [
  'apiVersion: rbac.authorization.k8s.io/v1',                              // L1
  'kind: Role',                                                            // L2
  'metadata:',                                                             // L3
  '  name: pod-reader',                                                    // L4
  '  namespace: observability',                                            // L5
  'rules:',                                                                // L6
  '  - apiGroups: [""]',                                                   // L7
  '    resources: ["pods"]',                                               // L8
  '    verbs: ["get", "list"]',                                            // L9
  '---',                                                                   // L10
  'apiVersion: rbac.authorization.k8s.io/v1',                              // L11
  'kind: RoleBinding',                                                     // L12
  'metadata:',                                                             // L13
  '  name: read-pods-binding',                                             // L14
  '  namespace: observability',                                            // L15
  'subjects:',                                                             // L16
  '  - kind: ServiceAccount',                                              // L17
  '    name: metrics-scraper',                                             // L18
  '    namespace: observability',                                          // L19
  'roleRef:',                                                              // L20
  '  kind: Role',                                                          // L21
  '  name: pod-reader',                                                    // L22
  '  apiGroup: rbac.authorization.k8s.io',                                 // L23
].join('\n');

test.describe('PG-05 Tier 2 — Kubernetes Hardened Baseline, Sidecars, Empty Docs & Inheritance Precision', () => {
  test('[PG-05] T2-1 Hardened Deployment (non-root, readOnlyRootFilesystem, drop ALL, limits/requests, digest image, custom namespace) passes with 0 high/critical findings (CLI exit 0)', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      // Positive contrast: vulnerable K8s manifest MUST fail --fail-on high with exit 1
      const vulnPath = await ws.writeFile('vulnerable.yaml', PG_K8S_VULNERABLE_MULTIDOC);
      const vulnRes = await runPipeguard([
        'audit',
        vulnPath,
        '--type',
        'kubernetes',
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);
      expect(vulnRes.timedOut).toBe(false);
      expect(vulnRes.exitCode, `Vulnerable K8s contrast stderr: ${vulnRes.stderr}`).toBe(1);
      const vulnFindings = parseCliFindingsJson(vulnRes.stdout);
      expect(
        vulnFindings.filter((f) => f.severity === 'critical' || f.severity === 'high').length,
      ).toBeGreaterThan(0);

      const filePath = await ws.writeFile('hardened.yaml', PG_K8S_HARDENED_MULTIDOC);
      const res = await runPipeguard([
        'audit',
        filePath,
        '--type',
        'kubernetes',
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);

      expect(res.exitCode, `Hardened K8s failed --fail-on high: ${res.stdout} ${res.stderr}`).toBe(0);
      const findings = parseCliFindingsJson(res.stdout);
      expect(findings.filter((f) => f.severity === 'critical' || f.severity === 'high')).toHaveLength(
        0,
      );
    });

    await gotoRoute(page, '/pipeguard/k8s-hardening/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    const gradeEl = page.getByTestId(TEST_IDS.pgPostureGrade);
    await expect(pgInput).toBeVisible();

    // Seed vulnerable manifest first so recovery to score >= 80 / Grade A-B proves a genuine worker transition
    await pgInput.fill(PG_K8S_VULNERABLE_MULTIDOC);
    await expect(list).toContainText(/privileged|cluster-admin/i);
    await expect
      .poll(async () => readPostureScore(page), { timeout: 10_000 })
      .toBeLessThan(80);
    await expect(gradeEl).toHaveText(/\b[DEF]\b/);

    await pgInput.fill(PG_K8S_HARDENED_MULTIDOC);
    await expect
      .poll(async () => readPostureScore(page), { timeout: 10_000 })
      .toBeGreaterThanOrEqual(80);
    await expect(gradeEl).toHaveText(/\b[AB]\b/);
    expect(['A', 'B']).toContain(await readPostureGrade(page));
    await expect(list).not.toContainText(/cluster-admin|hostNetwork/i);

    await expect
      .poll(
        async () =>
          (await getRenderedFindings(list)).filter(isSevereRenderedFinding).length,
        { timeout: 10_000 },
      )
      .toBe(0);
  });

  test('[PG-05] T2-2 Multi-container Pod + initContainers catches insecure sidecar/initContainer despite hardened main container', async () => {
    await withTempDir(async (ws) => {
      const filePath = await ws.writeFile('multicontainer.yaml', K8S_POD_MULTICONTAINER_INIT);
      const res = await runPipeguard([
        'audit',
        filePath,
        '--type',
        'kubernetes',
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);

      expect(res.exitCode).toBe(1);
      const findings = parseCliFindingsJson(res.stdout);

      const initHits = findings.filter((f) => f.line >= 8 && f.line <= 13);
      expect(initHits.length).toBeGreaterThanOrEqual(1);
      expect(matchingFindings(initHits, /privileged|escalation|latest/i).length).toBeGreaterThanOrEqual(
        1,
      );

      const sidecarHits = findings.filter((f) => f.line >= 33 && f.line <= 37);
      expect(sidecarHits.length).toBeGreaterThanOrEqual(1);
      expect(
        matchingFindings(sidecarHits, /privileged|escalation|latest/i).length,
      ).toBeGreaterThanOrEqual(1);

      // Falsifiable negative precision: hardened main container (L15-32) must NOT be flagged as privileged
      const mainFalsePositives = matchingFindings(
        findings,
        /\bprivileged\b|allow.?privilege.?escalation/i,
      ).filter((f) => f.line >= 15 && f.line <= 32);
      expect(mainFalsePositives).toHaveLength(0);
    });
  });

  test('[PG-05] T2-3 Empty/leading/trailing YAML documents around --- separators parse cleanly without crash', async ({
    page,
    pageErrors,
  }) => {
    await withTempDir(async (ws) => {
      const filePath = await ws.writeFile('empty-seps.yaml', K8S_EMPTY_SEPARATORS);
      const res = await runPipeguard([
        'audit',
        filePath,
        '--type',
        'kubernetes',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);

      expect(res.exitCode, `Empty --- separators stderr: ${res.stderr}`).toBe(0);
      const findings = parseCliFindingsJson(res.stdout);
      const priv = matchingFindings(findings, /\bprivileged\b/i);
      expect(priv.length).toBeGreaterThanOrEqual(1);
      expect(priv.some((f) => f.line >= 19 && f.line <= 23)).toBe(true);
    });

    await gotoRoute(page, '/pipeguard/k8s-hardening/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(K8S_EMPTY_SEPARATORS);

    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(/privileged/i);
    expect(pageErrors).toEqual([]);
  });

  test('[PG-05] T2-4 Pod-level securityContext.runAsNonRoot: true inherited by container does NOT falsely flag missing runAsNonRoot', async () => {
    await withTempDir(async (ws) => {
      const filePath = await ws.writeFile('inherited-nonroot.yaml', K8S_POD_LEVEL_NONROOT_INHERIT);
      const res = await runPipeguard([
        'audit',
        filePath,
        '--type',
        'kubernetes',
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);

      expect(res.exitCode, `Pod-level runAsNonRoot stderr: ${res.stderr}`).toBe(0);
      const findings = parseCliFindingsJson(res.stdout);
      expect(matchingFindings(findings, /run.?as.?non.?root|non.?root/i)).toHaveLength(0);

      // Positive contrast: removing pod-level runAsNonRoot: true (and runAsUser) MUST trigger runAsNonRoot finding
      const missingNonRoot = K8S_POD_LEVEL_NONROOT_INHERIT.replace(
        '        runAsNonRoot: true\n        runAsUser: 10001\n',
        '',
      );
      const contrastPath = await ws.writeFile('missing-nonroot.yaml', missingNonRoot);
      const contrastRes = await runPipeguard([
        'audit',
        contrastPath,
        '--type',
        'kubernetes',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(contrastRes.exitCode, `Missing runAsNonRoot contrast stderr: ${contrastRes.stderr}`).toBe(
        0,
      );
      const contrastFindings = parseCliFindingsJson(contrastRes.stdout);
      expect(
        matchingFindings(contrastFindings, /run.?as.?non.?root|non.?root/i).length,
        'Expected removing pod-level runAsNonRoot: true to trigger runAsNonRoot finding',
      ).toBeGreaterThanOrEqual(1);
    });
  });

  test('[PG-05] T2-5 Least-privilege Role (get/list on pods only) does NOT falsely trigger wildcard RBAC or cluster-admin findings', async () => {
    await withTempDir(async (ws) => {
      const filePath = await ws.writeFile('least-priv-role.yaml', K8S_LEAST_PRIVILEGE_ROLE);
      const res = await runPipeguard([
        'audit',
        filePath,
        '--type',
        'kubernetes',
        '--format',
        'json',
        '--fail-on',
        'high',
      ]);

      expect(res.exitCode, `Least-privilege Role stderr: ${res.stderr}`).toBe(0);
      const findings = parseCliFindingsJson(res.stdout);
      expect(matchingFindings(findings, /wildcard|\*|over.?permissive/i)).toHaveLength(0);
      expect(matchingFindings(findings, /cluster-admin|cluster\s+admin/i)).toHaveLength(0);
      expect(findings.filter((f) => f.severity === 'critical' || f.severity === 'high')).toHaveLength(
        0,
      );

      // Positive contrast: swapping verbs: ["get", "list"] -> verbs: ["*"] MUST trigger wildcard RBAC finding
      const wildcardRole = K8S_LEAST_PRIVILEGE_ROLE.replace(
        '    verbs: ["get", "list"]',
        '    verbs: ["*"]',
      );
      const contrastPath = await ws.writeFile('wildcard-role.yaml', wildcardRole);
      const contrastRes = await runPipeguard([
        'audit',
        contrastPath,
        '--type',
        'kubernetes',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(contrastRes.exitCode, `Wildcard Role contrast stderr: ${contrastRes.stderr}`).toBe(0);
      const contrastFindings = parseCliFindingsJson(contrastRes.stdout);
      expect(
        matchingFindings(contrastFindings, /wildcard|\*|over.?permissive/i).length,
        'Expected swapping verbs: ["*"] to trigger wildcard RBAC finding',
      ).toBeGreaterThanOrEqual(1);
    });
  });
});

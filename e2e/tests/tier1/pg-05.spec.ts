import type { Locator } from '@playwright/test';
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
import { PG_K8S_VULNERABLE_MULTIDOC } from '../../helpers/data-fixtures';

function findingPrimaryText(f: AuditFindingContract): string {
  return `${f.id} ${f.title} ${f.message}`;
}

function matchingFindings(
  findings: readonly AuditFindingContract[],
  pattern: RegExp,
): AuditFindingContract[] {
  return findings.filter((f) => pattern.test(findingPrimaryText(f)));
}

function pickDistinctRuleMatches(
  candidateGroups: ReadonlyArray<readonly AuditFindingContract[]>,
): AuditFindingContract[] | null {
  const chosen: AuditFindingContract[] = [];
  const usedIds = new Set<string>();

  function dfs(index: number): boolean {
    if (index === candidateGroups.length) {
      return true;
    }
    const group = candidateGroups[index];
    if (!group) {
      return false;
    }
    for (const candidate of group) {
      if (usedIds.has(candidate.id)) {
        continue;
      }
      usedIds.add(candidate.id);
      chosen.push(candidate);
      if (dfs(index + 1)) {
        return true;
      }
      chosen.pop();
      usedIds.delete(candidate.id);
    }
    return false;
  }

  return dfs(0) ? chosen : null;
}

async function getRenderedFindings(listLocator: Locator): Promise<string[]> {
  return listLocator.evaluate((root) => {
    const severityRx = /\b(critical|high|medium|low|info)\b/i;
    const emptyStateRx =
      /^\s*(no\s+(?:matching\s+)?(?:findings|issues|results|vulnerabilities)|0\s+findings|all\s+clear|clean\s+config)/i;
    const summaryOnlyRx =
      /^\s*(?:\d+\s+(?:critical|high|medium|low|info)\b[\s·,•|/;-]*)+$/i;

    const collect = (els: Element[]): string[] =>
      els
        .map((el) => (el.textContent ?? '').replace(/\s+/g, ' ').trim())
        .filter(
          (t) =>
            t.length > 0 &&
            severityRx.test(t) &&
            !emptyStateRx.test(t) &&
            !summaryOnlyRx.test(t),
        );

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

    const direct = Array.from(root.children);
    const [onlyChild] = direct;
    if (direct.length === 1 && onlyChild && onlyChild.children.length > 1) {
      return collect(Array.from(onlyChild.children));
    }
    return collect(direct);
  });
}

const K8S_HOST_ESCAPES = [
  'apiVersion: apps/v1',                                                   // L1
  'kind: Deployment',                                                      // L2
  'metadata:',                                                             // L3
  '  name: node-agent',                                                    // L4
  '  namespace: ops-prod',                                                 // L5
  'spec:',                                                                 // L6
  '  replicas: 1',                                                         // L7
  '  selector:',                                                           // L8
  '    matchLabels:',                                                      // L9
  '      app: node-agent',                                                 // L10
  '  template:',                                                           // L11
  '    metadata:',                                                         // L12
  '      labels:',                                                         // L13
  '        app: node-agent',                                               // L14
  '    spec:',                                                             // L15
  '      hostNetwork: true',                                               // L16 col 7
  '      hostPID: true',                                                   // L17 col 7
  '      hostIPC: true',                                                   // L18 col 7
  '      volumes:',                                                        // L19 col 7
  '        - name: node-var',                                              // L20
  '          hostPath:',                                                   // L21 col 11
  '            path: /var/log',                                            // L22 col 13
  '      containers:',                                                     // L23
  '        - name: agent',                                                 // L24
  '          image: ghcr.io/acme/node-agent@sha256:9bef0ef1e268f60627da9ba7d7605e8831d5b56ad07487d24d1aa386336d1944', // L25
  '          securityContext:',                                            // L26
  '            privileged: false',                                         // L27
  '            allowPrivilegeEscalation: false',                           // L28
  '            readOnlyRootFilesystem: true',                              // L29
  '            runAsNonRoot: true',                                        // L30
  '            runAsUser: 10001',                                          // L31
  '            capabilities:',                                             // L32
  '              drop:',                                                   // L33
  '                - ALL',                                                 // L34
  '          resources:',                                                  // L35
  '            requests:',                                                 // L36
  '              cpu: "100m"',                                             // L37
  '              memory: "128Mi"',                                         // L38
  '            limits:',                                                   // L39
  '              cpu: "250m"',                                             // L40
  '              memory: "256Mi"',                                         // L41
  '          volumeMounts:',                                               // L42
  '            - name: node-var',                                          // L43
  '              mountPath: /host-var',                                    // L44
].join('\n');

const K8S_RESOURCES_LATEST_DEFAULT_NS = [
  'apiVersion: apps/v1',                                                   // L1
  'kind: Deployment',                                                      // L2
  'metadata:',                                                             // L3
  '  name: catalog-web',                                                   // L4
  '  namespace: default',                                                  // L5 col 3
  'spec:',                                                                 // L6
  '  replicas: 2',                                                         // L7
  '  selector:',                                                           // L8
  '    matchLabels:',                                                      // L9
  '      app: catalog-web',                                                // L10
  '  template:',                                                           // L11
  '    metadata:',                                                         // L12
  '      labels:',                                                         // L13
  '        app: catalog-web',                                              // L14
  '    spec:',                                                             // L15
  '      automountServiceAccountToken: false',                             // L16
  '      containers:',                                                     // L17
  '        - name: web',                                                   // L18 col 9
  '          image: nginx:latest',                                         // L19 col 11
  '          securityContext:',                                            // L20
  '            privileged: false',                                         // L21
  '            allowPrivilegeEscalation: false',                           // L22
  '            readOnlyRootFilesystem: true',                              // L23
  '            runAsNonRoot: true',                                        // L24
  '            runAsUser: 10001',                                          // L25
  '            capabilities:',                                             // L26
  '              drop:',                                                   // L27
  '                - ALL',                                                 // L28
].join('\n');

const K8S_MULTIDOC_RBAC_ROLEBINDING = [
  'apiVersion: apps/v1',                                                   // L1
  'kind: Deployment',                                                      // L2
  'metadata:',                                                             // L3
  '  name: ledger-svc',                                                    // L4
  '  namespace: finance',                                                  // L5
  'spec:',                                                                 // L6
  '  replicas: 1',                                                         // L7
  '  selector:',                                                           // L8
  '    matchLabels:',                                                      // L9
  '      app: ledger-svc',                                                 // L10
  '  template:',                                                           // L11
  '    metadata:',                                                         // L12
  '      labels:',                                                         // L13
  '        app: ledger-svc',                                               // L14
  '    spec:',                                                             // L15
  '      containers:',                                                     // L16
  '        - name: ledger',                                                // L17
  '          image: ghcr.io/acme/ledger:latest',                           // L18 col 11
  '---',                                                                   // L19 (Sep 1)
  'apiVersion: rbac.authorization.k8s.io/v1',                              // L20 (Doc 2 start)
  'kind: ClusterRole',                                                     // L21
  'metadata:',                                                             // L22
  '  name: omni-wildcard-role',                                            // L23
  'rules:',                                                                // L24
  '  - apiGroups: ["*"]',                                                  // L25
  '    resources: ["*"]',                                                  // L26
  '    verbs: ["*"]',                                                      // L27
  '---',                                                                   // L28 (Sep 2)
  'apiVersion: rbac.authorization.k8s.io/v1',                              // L29 (Doc 3 start)
  'kind: RoleBinding',                                                     // L30
  'metadata:',                                                             // L31
  '  name: grant-cluster-admin',                                           // L32
  '  namespace: finance',                                                  // L33
  'subjects:',                                                             // L34
  '  - kind: ServiceAccount',                                              // L35
  '    name: ledger-sa',                                                   // L36
  '    namespace: finance',                                                // L37
  'roleRef:',                                                              // L38
  '  kind: ClusterRole',                                                   // L39
  '  name: cluster-admin',                                                 // L40
  '  apiGroup: rbac.authorization.k8s.io',                                 // L41
].join('\n');

const K8S_MULTI_WORKLOAD_KINDS = [
  'apiVersion: apps/v1',                                                   // L1
  'kind: StatefulSet',                                                     // L2
  'metadata:',                                                             // L3
  '  name: db-stateful',                                                   // L4
  '  namespace: data-prod',                                                // L5
  'spec:',                                                                 // L6
  '  serviceName: db-stateful',                                            // L7
  '  replicas: 1',                                                         // L8
  '  selector:',                                                           // L9
  '    matchLabels:',                                                      // L10
  '      app: db-stateful',                                                // L11
  '  template:',                                                           // L12
  '    metadata:',                                                         // L13
  '      labels:',                                                         // L14
  '        app: db-stateful',                                              // L15
  '    spec:',                                                             // L16
  '      containers:',                                                     // L17
  '        - name: db',                                                    // L18
  '          image: postgres:latest',                                      // L19
  '          securityContext:',                                            // L20
  '            privileged: true',                                          // L21
  '---',                                                                   // L22 (Sep 1)
  'apiVersion: apps/v1',                                                   // L23 (Doc 2 start)
  'kind: DaemonSet',                                                       // L24
  'metadata:',                                                             // L25
  '  name: log-collector',                                                 // L26
  '  namespace: ops-prod',                                                 // L27
  'spec:',                                                                 // L28
  '  selector:',                                                           // L29
  '    matchLabels:',                                                      // L30
  '      app: log-collector',                                              // L31
  '  template:',                                                           // L32
  '    metadata:',                                                         // L33
  '      labels:',                                                         // L34
  '        app: log-collector',                                            // L35
  '    spec:',                                                             // L36
  '      hostPID: true',                                                   // L37
  '      containers:',                                                     // L38
  '        - name: collector',                                             // L39
  '          image: fluentd:latest',                                       // L40
  '          securityContext:',                                            // L41
  '            allowPrivilegeEscalation: true',                            // L42
  '---',                                                                   // L43 (Sep 2)
  'apiVersion: batch/v1',                                                  // L44 (Doc 3 start)
  'kind: CronJob',                                                         // L45
  'metadata:',                                                             // L46
  '  name: nightly-backup',                                                // L47
  '  namespace: ops-prod',                                                 // L48
  'spec:',                                                                 // L49
  '  schedule: "0 2 * * *"',                                               // L50
  '  jobTemplate:',                                                        // L51
  '    spec:',                                                             // L52
  '      template:',                                                       // L53
  '        spec:',                                                         // L54
  '          restartPolicy: OnFailure',                                    // L55
  '          hostNetwork: true',                                           // L56
  '          containers:',                                                 // L57
  '            - name: backup',                                            // L58
  '              image: alpine:latest',                                    // L59
  '              securityContext:',                                        // L60
  '                privileged: true',                                      // L61
  '---',                                                                   // L62 (Sep 3)
  'apiVersion: networking.k8s.io/v1',                                      // L63 (Doc 4 start)
  'kind: Ingress',                                                         // L64
  'metadata:',                                                             // L65
  '  name: public-gateway',                                                // L66
  '  namespace: edge-prod',                                                // L67
  'spec:',                                                                 // L68
  '  rules:',                                                              // L69
  '    - host: api.acmecorp.invalid',                                      // L70
  '      http:',                                                           // L71
  '        paths:',                                                        // L72
  '          - path: /',                                                   // L73
  '            pathType: Prefix',                                          // L74
  '            backend:',                                                  // L75
  '              service:',                                                // L76
  '                name: api-svc',                                         // L77
  '                port:',                                                 // L78
  '                  number: 80',                                          // L79
].join('\n');

test.describe('PG-05 Tier 1 — Kubernetes Multi-Doc Hardening & RBAC Analyzer (20+ Rules)', () => {
  test('[PG-05] T1-1 Detects privileged: true, allowPrivilegeEscalation: true, and missing runAsNonRoot/readOnlyRootFilesystem/capabilities.drop: ALL', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const filePath = await ws.writeFile('deploy.yaml', PG_K8S_VULNERABLE_MULTIDOC);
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
      expect(res.exitCode, `CLI stderr: ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      const privCandidates = matchingFindings(findings, /\bprivileged\b/i).filter(
        (f) => f.line >= 22 && f.line <= 30,
      );
      const apeCandidates = matchingFindings(
        findings,
        /allow.?privilege.?escalation|privilege\s+escalation/i,
      ).filter((f) => f.line >= 22 && f.line <= 30);
      const nonRootCandidates = matchingFindings(
        findings,
        /run.?as.?non.?root|non.?root/i,
      ).filter((f) => f.line >= 15 && f.line <= 30);
      const roFsCandidates = matchingFindings(
        findings,
        /read.?only.?root|readonlyrootfilesystem|read.?only\s+.*file\s*system/i,
      ).filter((f) => f.line >= 22 && f.line <= 30);
      const capDropCandidates = matchingFindings(
        findings,
        /capabilit(?:y|ies)|cap.?drop|drop.*all/i,
      ).filter((f) => f.line >= 22 && f.line <= 30);

      expect(privCandidates.length, 'Expected privileged: true finding in L22..30').toBeGreaterThan(0);
      expect(apeCandidates.length, 'Expected allowPrivilegeEscalation: true finding in L22..30').toBeGreaterThan(0);
      expect(nonRootCandidates.length, 'Expected missing runAsNonRoot finding in L15..30').toBeGreaterThan(0);
      expect(roFsCandidates.length, 'Expected missing readOnlyRootFilesystem finding in L22..30').toBeGreaterThan(0);
      expect(capDropCandidates.length, 'Expected missing capabilities.drop: ALL finding in L22..30').toBeGreaterThan(0);

      const distinct = pickDistinctRuleMatches([
        privCandidates,
        apeCandidates,
        nonRootCandidates,
        roFsCandidates,
        capDropCandidates,
      ]);
      expect(
        distinct,
        'Expected 5 distinct securityContext rule IDs across privileged, allowPrivilegeEscalation, runAsNonRoot, readOnlyRootFilesystem, and capabilities.drop',
      ).not.toBeNull();
      if (!distinct) {
        throw new Error('Missing 5 distinct K8s container securityContext findings');
      }

      const [priv, ape, nonRoot, roFs, capDrop] = distinct;
      if (!priv || !ape || !nonRoot || !roFs || !capDrop) {
        throw new Error('Missing 5 distinct K8s container securityContext findings');
      }
      expect(['critical', 'high']).toContain(priv.severity);
      expect(new Set([priv.id, ape.id, nonRoot.id, roFs.id, capDrop.id]).size).toBe(5);
    });

    await gotoRoute(page, '/pipeguard/k8s-hardening/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(PG_K8S_VULNERABLE_MULTIDOC);

    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBeGreaterThanOrEqual(5);

    const listText = await readFieldText(list);
    expect(listText).toMatch(/privileged/i);
    expect(listText).toMatch(/read.?only|non.?root|capabilit/i);
  });

  test('[PG-05] T1-2 Detects hostNetwork, hostPID, hostIPC, and hostPath volume mounts', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const filePath = await ws.writeFile('host-escapes.yaml', K8S_HOST_ESCAPES);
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
      expect(res.exitCode, `CLI stderr: ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      const hostNetHits = matchingFindings(findings, /host.?network/i).filter(
        (f) => f.line >= 15 && f.line <= 18,
      );
      const hostPidHits = matchingFindings(findings, /host.?pid/i).filter(
        (f) => f.line >= 15 && f.line <= 18,
      );
      const hostIpcHits = matchingFindings(findings, /host.?ipc/i).filter(
        (f) => f.line >= 15 && f.line <= 19,
      );
      const hostPathHits = matchingFindings(findings, /host.?path/i).filter(
        (f) => f.line >= 19 && f.line <= 23,
      );

      expect(hostNetHits.length, 'Expected hostNetwork finding in L15..18').toBeGreaterThan(0);
      expect(hostPidHits.length, 'Expected hostPID finding in L15..18').toBeGreaterThan(0);
      expect(hostIpcHits.length, 'Expected hostIPC finding in L15..19').toBeGreaterThan(0);
      expect(hostPathHits.length, 'Expected hostPath finding in L19..23').toBeGreaterThan(0);

      const distinct = pickDistinctRuleMatches([
        hostNetHits,
        hostPidHits,
        hostIpcHits,
        hostPathHits,
      ]);
      expect(
        distinct,
        'Expected 4 distinct host-escape rule IDs across hostNetwork, hostPID, hostIPC, and hostPath',
      ).not.toBeNull();
      if (!distinct) {
        throw new Error('Missing 4 distinct K8s host escape findings');
      }

      for (const group of [hostNetHits, hostPidHits, hostIpcHits, hostPathHits]) {
        expect(
          group.some((f) => f.standards.some((s) => /nsa|cisa/i.test(s))),
          'Expected NSA/CISA standard tag on host escape finding',
        ).toBe(true);
      }

      expect(new Set(distinct.map((f) => f.id)).size).toBe(4);
    });

    await gotoRoute(page, '/pipeguard/k8s-hardening/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(K8S_HOST_ESCAPES);

    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBeGreaterThanOrEqual(4);

    const listText = await readFieldText(list);
    expect(listText).toMatch(/host.?network/i);
    expect(listText).toMatch(/host.?pid/i);
    expect(listText).toMatch(/host.?ipc/i);
    expect(listText).toMatch(/host.?path/i);
  });

  test('[PG-05] T1-3 Detects missing CPU/memory limits & requests, :latest image tag, and default namespace', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      const filePath = await ws.writeFile('hygiene.yaml', K8S_RESOURCES_LATEST_DEFAULT_NS);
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
      expect(res.exitCode, `CLI stderr: ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      const defaultNs = matchingFindings(findings, /default\s+namespace|namespace.*default/i).find(
        (f) => f.line >= 3 && f.line <= 5,
      );
      const latestTag = matchingFindings(
        findings,
        /:latest|\blatest\b|unpinned|image\s+tag|digest/i,
      ).find((f) => f.line >= 18 && f.line <= 20);
      const limits = matchingFindings(findings, /\blimits?\b/i).find(
        (f) => f.line >= 17 && f.line <= 28,
      );
      const requests = matchingFindings(findings, /\brequests?\b/i).find(
        (f) => f.line >= 17 && f.line <= 28,
      );

      expect(defaultNs, 'Expected default namespace finding in L3..5').toBeDefined();
      expect(latestTag, 'Expected :latest image tag finding in L18..20').toBeDefined();
      expect(limits, 'Expected explicit missing resource limits finding in L17..28').toBeDefined();
      expect(requests, 'Expected explicit missing resource requests finding in L17..28').toBeDefined();
      if (!defaultNs || !latestTag || !limits || !requests) {
        throw new Error('Missing K8s hygiene finding');
      }

      expect(defaultNs.line).toBeGreaterThanOrEqual(3);
      expect(defaultNs.line).toBeLessThanOrEqual(5);
      expect(latestTag.line).toBeGreaterThanOrEqual(18);
      expect(latestTag.line).toBeLessThanOrEqual(20);
      expect(limits.line).toBeGreaterThanOrEqual(17);
      expect(limits.line).toBeLessThanOrEqual(28);
      expect(requests.line).toBeGreaterThanOrEqual(17);
      expect(requests.line).toBeLessThanOrEqual(28);

      // Allows either separate limits + requests rules (4 IDs) or a combined rule explicitly naming both (3 IDs)
      expect(new Set([defaultNs.id, latestTag.id, limits.id, requests.id]).size).toBeGreaterThanOrEqual(
        3,
      );
    });

    await gotoRoute(page, '/pipeguard/k8s-hardening/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(K8S_RESOURCES_LATEST_DEFAULT_NS);

    await expect
      .poll(async () => (await getRenderedFindings(list)).length, { timeout: 10_000 })
      .toBeGreaterThanOrEqual(3);

    const listText = await readFieldText(list);
    expect(listText).toMatch(/latest|unpinned|digest/i);
    expect(listText).toMatch(/default/i);
    expect(listText).toMatch(/\blimits?\b/i);
    expect(listText).toMatch(/\brequests?\b/i);
  });

  test('[PG-05] T1-4 Traverses multi-doc YAML detecting ClusterRole wildcard RBAC (*/*) and RoleBinding to cluster-admin', async ({
    page,
  }) => {
    await withTempDir(async (ws) => {
      // Primary: Doc 1 Deployment (L1-18), Sep (L19), Doc 2 ClusterRole (L20-27), Sep (L28), Doc 3 RoleBinding (L29-41)
      const rbacPath = await ws.writeFile('rbac-multidoc.yaml', K8S_MULTIDOC_RBAC_ROLEBINDING);
      const res = await runPipeguard([
        'audit',
        rbacPath,
        '--type',
        'kubernetes',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(res.exitCode, `RBAC multidoc stderr: ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      const doc1 = findings.filter((f) => f.line >= 1 && f.line <= 18);
      const doc2Wildcard = matchingFindings(
        findings,
        /wildcard|\*|over.?permissive/i,
      ).find((f) => f.line >= 20 && f.line <= 27);
      const doc3Admin = matchingFindings(findings, /cluster-admin|cluster\s+admin/i).find(
        (f) => f.line >= 29 && f.line <= 41,
      );

      expect(doc1.length).toBeGreaterThanOrEqual(1);
      expect(doc2Wildcard, 'Expected Doc 2 ClusterRole wildcard finding in lines 20..27').toBeDefined();
      expect(doc3Admin, 'Expected Doc 3 RoleBinding cluster-admin finding in lines 29..41').toBeDefined();
      if (!doc2Wildcard || !doc3Admin) {
        throw new Error('Missing Doc 2 wildcard or Doc 3 cluster-admin RBAC finding');
      }

      expect(['critical', 'high']).toContain(doc2Wildcard.severity);
      expect(['critical', 'high']).toContain(doc3Admin.severity);
      expect(Math.max(...doc1.map((f) => f.line))).toBeLessThan(19);
      expect(doc2Wildcard.line).toBeGreaterThan(19);
      expect(doc2Wildcard.line).toBeLessThan(28);
      expect(doc3Admin.line).toBeGreaterThan(28);
      expect(doc3Admin.line).toBeGreaterThan(doc2Wildcard.line);

      // Secondary: ClusterRoleBinding in PG_K8S_VULNERABLE_MULTIDOC (L32-39 & L41-52)
      const crbPath = await ws.writeFile('crb-multidoc.yaml', PG_K8S_VULNERABLE_MULTIDOC);
      const crbRes = await runPipeguard([
        'audit',
        crbPath,
        '--type',
        'kubernetes',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(crbRes.exitCode, `CRB multidoc stderr: ${crbRes.stderr}`).toBe(0);

      const crbFindings = parseCliFindingsJson(crbRes.stdout);
      expect(
        matchingFindings(crbFindings, /wildcard|\*|over.?permissive/i).some(
          (f) => f.line >= 32 && f.line <= 39,
        ),
      ).toBe(true);
      expect(
        matchingFindings(crbFindings, /cluster-admin|cluster\s+admin/i).some(
          (f) => f.line >= 41 && f.line <= 52,
        ),
      ).toBe(true);
    });

    await gotoRoute(page, '/pipeguard/k8s-hardening/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(K8S_MULTIDOC_RBAC_ROLEBINDING);

    await expect(list).toContainText(/wildcard|\*/i);
    await expect(list).toContainText(/cluster-admin|cluster\s+admin/i);
  });

  test('[PG-05] T1-5 Analyzes StatefulSet, DaemonSet, CronJob, and Ingress in multi-doc manifest (CLI exit 1)', async () => {
    await withTempDir(async (ws) => {
      const filePath = await ws.writeFile('workloads.yaml', K8S_MULTI_WORKLOAD_KINDS);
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

      expect(res.timedOut).toBe(false);
      expect(res.exitCode, `Expected exit 1 on --fail-on high (stderr: ${res.stderr})`).toBe(1);

      const findings = parseCliFindingsJson(res.stdout);

      // Doc 1: StatefulSet (L1-21)
      const doc1 = findings.filter((f) => f.line >= 1 && f.line <= 21);
      expect(doc1.length).toBeGreaterThanOrEqual(1);
      expect(matchingFindings(doc1, /privileged/i).length).toBeGreaterThanOrEqual(1);

      // Doc 2: DaemonSet (L23-42)
      const doc2 = findings.filter((f) => f.line >= 23 && f.line <= 42);
      expect(doc2.length).toBeGreaterThanOrEqual(1);
      expect(
        matchingFindings(doc2, /host.?pid|allow.?privilege.?escalation/i).length,
      ).toBeGreaterThanOrEqual(1);

      // Doc 3: CronJob (L44-61)
      const doc3 = findings.filter((f) => f.line >= 44 && f.line <= 61);
      expect(doc3.length).toBeGreaterThanOrEqual(1);
      expect(matchingFindings(doc3, /host.?network|privileged/i).length).toBeGreaterThanOrEqual(1);

      // Doc 4: Ingress (L63-79)
      const doc4 = findings.filter((f) => f.line >= 63 && f.line <= 79);
      expect(doc4.length).toBeGreaterThanOrEqual(1);
      expect(matchingFindings(doc4, /tls|https|ingress|encrypt/i).length).toBeGreaterThanOrEqual(1);

      expect(new Set(findings.map((f) => f.id)).size).toBeGreaterThanOrEqual(5);
    });
  });
});

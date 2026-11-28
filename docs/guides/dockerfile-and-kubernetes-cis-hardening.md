# Dockerfile CIS & Kubernetes NSA/CISA Hardening with Deterministic Auto-Fix

Most container linters print a wall of warnings and leave engineers to hand-edit `Dockerfile`, `deployment.yaml`, and `docker-compose.yml` line by line. **PipeGuard** combines CIS Docker Benchmark and NSA/CISA Kubernetes Hardening checks with **deterministic `git apply`-verified auto-fix diffs** — running 100% locally with zero cluster credentials or cloud uploads.

- **Dockerfile Linter:** [zeroegress-devsec-suite.pages.dev/pipeguard/dockerfile-linter/](https://zeroegress-devsec-suite.pages.dev/pipeguard/dockerfile-linter/)
- **Kubernetes & Compose Auditor:** [zeroegress-devsec-suite.pages.dev/pipeguard/k8s-hardening/](https://zeroegress-devsec-suite.pages.dev/pipeguard/k8s-hardening/)

---

## 1. Hardening Dockerfiles (CIS Docker Benchmark)

Common high-impact issues PipeGuard flags and auto-fixes deterministically:

- Running containers as root (missing `USER` directive in final runtime stage).
- Mutable `:latest` base images (`FROM node:latest` → pinned digest/tag warning).
- `curl | bash` or `wget | sh` remote execution during build.
- Missing `rm -rf /var/lib/apt/lists/*` or `--no-install-recommends` bloating production layers.
- Secrets leaked into `ENV` or `ARG` instructions (baked permanently into image history).
- Unnecessary `ADD` of remote URLs instead of `COPY` or verified `curl`.

Generate a clean unified diff you can apply directly with `git apply`:

```bash
curl -sSLO https://github.com/nguyenthanhthe/survival-venture-01/releases/latest/download/pipeguard.mjs

node pipeguard.mjs audit Dockerfile --type dockerfile --autofix --out Dockerfile.fixed
```

---

## 2. Auditing Multi-Document Kubernetes Manifests & RBAC (NSA/CISA)

PipeGuard natively parses multi-document Kubernetes YAML (`---` separated Deployments, DaemonSets, StatefulSets, CronJobs, ClusterRoles, RoleBindings) with exact file/line/column spans:

- `privileged: true`, `allowPrivilegeEscalation: true`, and `runAsNonRoot: false`.
- `hostNetwork`, `hostPID`, and `hostIPC` namespace escapes.
- Dangerous Linux capabilities (`SYS_ADMIN`, `NET_ADMIN`, `ALL`) without `drop: ["ALL"]`.
- Writable root filesystems (`readOnlyRootFilesystem: false`) and missing `resources.limits`.
- Overly broad RBAC wildcards (`verbs: ["*"]`, `resources: ["*"]`, `secrets` read access).

---

## 3. Incremental Adoption Without Blocking Legacy Debt (`--baseline`)

When introducing PipeGuard to an existing monorepo, snapshot current findings once and fail CI strictly on **new** regressions:

```bash
# Snapshot existing findings into a committed baseline file
node pipeguard.mjs audit k8s/deployment.yaml --baseline-out .pipeguard-baseline.json

# In CI: exit 0 for existing baseline items, exit 1 ONLY on newly introduced critical/high issues
node pipeguard.mjs audit k8s/deployment.yaml --baseline .pipeguard-baseline.json --fail-on high
```

Need multi-manifest repo ZIP batching, unified multi-file `.patch` exports, SARIF 2.1.0 Code Scanning uploads, or executive HTML/PDF compliance reports? Unlock **PipeGuard Pro (`$39`)** or **ZeroEgress Suite Bundle (`$59` Pro / `$149` Team 10 seats)** with instant offline perpetual key delivery at [zeroegress-devsec-suite.pages.dev/pricing/](https://zeroegress-devsec-suite.pages.dev/pricing/).

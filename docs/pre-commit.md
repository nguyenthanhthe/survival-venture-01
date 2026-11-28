# Using ZeroEgress DevSec Suite with `pre-commit`

Stop leaked API keys, private keys, and insecure/expensive CI configs **before they ever enter git history** — 100% locally with zero third-party cloud uploads.

## Quick Setup

Add the hooks to your repository's `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/nguyenthanhthe/survival-venture-01
    rev: v1.3.0
    hooks:
      - id: redactrail-scan
      - id: pipeguard-audit
```

Then install the hooks locally:

```bash
pre-commit install
```

## Available Hooks

| Hook ID | Engine | Target Files | Default Gate |
| --- | --- | --- | --- |
| `redactrail-scan` | RedacTrail (102 secret rules + PII) | All staged text files (excluding lockfiles) | `--fail-on high` |
| `pipeguard-audit` | PipeGuard (GHA + Dockerfile + Compose + K8s) | `.github/workflows/*.yml`, `Dockerfile*`, `compose*.yml` | `--fail-on high` |

## How Zero-Upload Bootstrapping Works

1. Requires only `node` (Node.js 20+) and `bash`.
2. On first run, `scripts/pre-commit-zeroegress.sh` downloads the standalone `devsec-kit.mjs` ESM bundle and `SHA256SUMS.txt` from GitHub Releases into `${XDG_CACHE_HOME:-$HOME/.cache}/zeroegress-cli/`.
3. Verifies the SHA-256 checksum atomically before executing any code.
4. All subsequent commits run **100% offline** from the local cache with zero network requests.

## Customizing Severity Threshold or Version

```bash
ZEROEGRESS_FAIL_ON=critical git commit -m "chore: skip medium/high warnings"
ZEROEGRESS_CLI_VERSION=v1.3.0 pre-commit run --all-files
```

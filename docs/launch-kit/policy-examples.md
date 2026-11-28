# ZeroEgress Policy Pack Starter Templates

Copy and customize these starter policy packs for your repositories. Both schemas work identically in the ZeroEgress Web Studio, standalone ESM CLI, and reusable GitHub Action.

## RedacTrail (`.redactrail.yml`)

```yaml
version: 1
failClosed: true
allowlist:
  - "*@example.com"
  - "127.0.0.1"
severityOverrides:
  RT-PII-IPV4: low
customRules:
  - id: internal_customer_ref
    name: Internal Customer Reference
    pattern: "CUST-[0-9]{8}"
    severity: high
    category: pii
```

## PipeGuard (`.pipeguard.yml`)

```yaml
version: 1
requirePinnedSha: true
maxMonthlyCiCostUsd: 50
severityOverrides:
  PG-GHA-003: high
suppressions:
  - ruleId: PG-DF-015
    reason: Distroless runtime checked by external ingress probe
    expires: "2027-12-31"
```

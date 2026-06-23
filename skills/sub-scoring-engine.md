---
name: sub-scoring-engine
description: Score a cloud architecture per Well-Architected pillar with resource-anchored findings.
---

## Purpose

Produce pillar scores and an evidence-anchored findings list.

## Inputs

- `architecture`: provider + resource inventory (IaC/diagram/description or JSON)
- `framework`: selected WAF + CIS + FinOps lens

## Dimensions & Weights

| Pillar | Weight | Checks |
|--------|--------|--------|
| Security | 30% | IAM, encryption, exposure, CIS |
| Reliability | 20% | Multi-AZ, backups, failover |
| Performance | 15% | Rightsizing, autoscaling, caching |
| Cost Optimization | 20% | Idle/oversized, commitments |
| Operational Excellence | 15% | IaC, monitoring, runbooks |

## Severity Penalties

Each finding reduces its pillar score:

| Severity | Pillar penalty |
|----------|----------------|
| Critical | -25 |
| High | -15 |
| Medium | -8 |
| Low | -3 |
| Info | 0 |

Overall score = weighted average of pillar scores, floor 0, cap 100.

## Detection Rule Examples

- **Public storage:** ACL `public-read` / `public-read-write`, or `public_access != none`, or bucket policy allows `*`.
- **Single-AZ database:** `multi_az` / `high_availability` is false.
- **No backups:** `backup_retention_days` == 0.
- **Unencrypted disk/DB:** `encrypted` / `encryption_at_rest` is false.
- **Idle compute:** `state == running` and `avg_cpu_utilization` < 5%.
- **Oversized compute:** `avg_cpu_utilization` < 25% on large families (e.g. 8+ vCPU).
- **Missing tags:** required tags absent (`owner`, `environment`, `cost-center`).

## Outputs

Pillar table + findings list. Each finding must include:

```json
{
  "id": "STORAGE-PUBLIC-0",
  "resource_id": "s3-user-data",
  "resource_name": "user-data-bucket",
  "pillar": "Security",
  "control": "CIS AWS 2.1.1",
  "severity": "Critical",
  "title": "Public storage exposes data",
  "description": "...",
  "impact": "...",
  "cost_impact_usd_monthly": null
}
```

## Quality Gate

- [x] Every finding anchored to a resource + pillar.
- [x] Cost findings carry an estimated impact.

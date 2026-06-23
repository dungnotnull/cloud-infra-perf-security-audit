---
name: sub-improvement-roadmap
description: Convert validated cloud findings into a prioritized remediation roadmap with cost/risk impact.
---

## Purpose

Turn findings into ordered fixes with quantified value.

## Inputs

- Validated findings
- Severity
- Cost estimates

## Prioritization Formula

Sort by:

1. Severity (Critical > High > Medium > Low)
2. Monthly cost impact (higher first)
3. Effort (S < M < L)

## Remediation Catalog

| Finding | Fix | Effort |
|---------|-----|--------|
| Public storage | Remove public ACLs/policies, enable public access block, restrict via private endpoint | S |
| Single-AZ DB | Enable Multi-AZ / HA deployment | M |
| No backups | Enable automated backups, test restores | S |
| Missing encryption | Enable encryption at rest with provider or customer keys | S |
| Idle compute | Stop/terminate or schedule; evaluate Spot/Reserved | M |
| Oversized compute | Rightsize to match utilization | M |
| High CPU | Add autoscaling / scale vertically | M |
| Missing tags | Add owner/environment/cost-center tags | S |

## Outputs

Ordered roadmap. Each item must state:

```json
{
  "finding_id": "STORAGE-PUBLIC-0",
  "fix": "Remove public ACLs/policies and enable public access block.",
  "effort": "S",
  "notes": "Verify dependent consumers before blocking access.",
  "risk_reduction": "Eliminates critical data exposure / breach vector.",
  "cost_impact_usd_monthly": 0.0
}
```

## Quality Gate

- [x] Critical security findings first.
- [x] Every item states cost and/or risk impact.

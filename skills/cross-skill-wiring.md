---
name: cross-skill-wiring
description: Reuse contracts for sharing sub-evaluation-framework-selector and sub-scoring-engine with related skills (51, 59, 68, 93, 102, 201).
---

## Purpose

Document the shared input/output contracts so sibling skills can reuse the framework selector and scoring engine without re-implementing provider-specific WAF/CIS logic.

## Shared Sub-skills

- `sub-evaluation-framework-selector` - returns a framework set for any AWS/Azure/GCP scope.
- `sub-scoring-engine` - returns resource-anchored findings and pillar scores for any architecture.

## Reuse Contract

### Input: Architecture

```json
{
  "provider": "aws",
  "name": "production-web",
  "resources": [
    {
      "id": "s3-assets",
      "service": "s3",
      "name": "public-assets",
      "region": "us-east-1",
      "config": {"acl": "private", "encryption_at_rest": true},
      "tags": {"owner": "web-team", "environment": "prod"}
    }
  ]
}
```

### Output: FrameworkSet

```json
{
  "provider": "aws",
  "pillars": [...],
  "cis_benchmark": "CIS Amazon Web Services Foundations Benchmark v3.0.1",
  "cis_controls": [...],
  "finops": true,
  "nist": false,
  "citations": [...]
}
```

### Output: Finding

```json
{
  "id": "STORAGE-PUBLIC-0",
  "resource_id": "s3-assets",
  "resource_name": "public-assets",
  "pillar": "Security",
  "control": "CIS AWS 2.1.1",
  "severity": "Critical",
  "title": "Public storage exposes data",
  "description": "...",
  "impact": "...",
  "cost_impact_usd_monthly": null
}
```

### Output: RoadmapItem

```json
{
  "finding_id": "STORAGE-PUBLIC-0",
  "fix": "Remove public ACLs/policies and enable public access block.",
  "effort": "S",
  "notes": "Verify dependent consumers before blocking access.",
  "risk_reduction": "Eliminates critical data exposure.",
  "cost_impact_usd_monthly": 0.0
}
```

## Wiring Notes for Sibling Skills

| Skill idea | Reuses | Extension point |
|------------|--------|-----------------|
| 51 - Cloud cost optimization | `sub-scoring-engine` cost findings | Adds commitment/Reserved/Spot analysis |
| 59 - Security posture review | `sub-evaluation-framework-selector` + `sub-quality-reviewer` | Deeper threat modeling |
| 68 - Compliance audit | `sub-evaluation-framework-selector` with `nist` lens | Control mapping reports |
| 93 - Reliability review | `sub-scoring-engine` reliability findings | Chaos engineering recommendations |
| 102 - FinOps governance | `sub-improvement-roadmap` | Chargeback/tagging policies |
| 201 - Multi-cloud governance | `sub-evaluation-framework-selector` | Cross-provider score aggregation |

## Versioning

The contract version is `v1`. Breaking changes must update this document and all consuming skills.

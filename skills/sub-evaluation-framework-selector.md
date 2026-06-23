---
name: sub-evaluation-framework-selector
description: Load the correct provider Well-Architected Framework, CIS Benchmark, and FinOps lens for the audit.
---

## Purpose

Ensure scoring uses provider-correct pillars and controls.

## Inputs

- `provider`: `aws` | `azure` | `gcp`
- `services`: list of service short names in scope (e.g. `s3`, `ec2`, `rds`, `storage`, `sql`, `vm`)
- `compliance`: optional lens tags such as `nist` or `zero-trust`

## Process

1. Map `provider` to the exact WAF pillar list:
   - **AWS:** Operational Excellence, Security, Reliability, Performance Efficiency, Cost Optimization, Sustainability.
   - **Azure:** Reliability, Security, Cost Optimization, Operational Excellence, Performance Efficiency.
   - **GCP:** Operational excellence, Security/privacy/compliance, Reliability, Cost optimization, Performance optimization.
2. Attach the relevant CIS Benchmark for the provider/services in scope:
   - AWS: CIS Amazon Web Services Foundations Benchmark v3.0.1
   - Azure: CIS Microsoft Azure Foundations Benchmark v2.1.0
   - GCP: CIS Google Cloud Platform Foundation Benchmark v3.0.0
3. Add FinOps lens for cost; NIST/Zero-Trust if compliance-driven.
4. Cite each source from `SECOND-KNOWLEDGE-BRAIN.md`.

## Outputs

Framework set (pillars + CIS + FinOps + citations). When called programmatically, returns:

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

## Quality Gate

- [x] Provider-correct WAF + applicable CIS Benchmark loaded and cited.

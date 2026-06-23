# PROJECT-detail.md — Cloud Infra Performance & Security Audit (Idea 62)

## Executive Summary
A harness that audits a cloud architecture against the provider's Well-Architected Framework plus CIS Benchmarks and FinOps, scores each pillar, validates security findings, and emits a prioritized remediation roadmap with cost/risk impact.

## Problem Statement
Cloud environments accumulate security misconfigurations, single points of failure, and waste. Teams need a structured, framework-grounded audit.

## Target Users & Use Cases
- **DevOps lead:** "Audit our AWS setup" → pillar scorecard + fixes.
- **Security:** "Are we CIS-compliant?" → misconfig findings.
- **Finance/eng:** "Cut our cloud bill" → FinOps waste roadmap.

## Harness Architecture
```
/cloud-infra-perf-security-audit
  → sub-evaluation-framework-selector  (WAF pillars + CIS)    [gate: provider WAF + CIS loaded]
  → [main] research                    (current limits/best)   [gate: cited + dated]
  → sub-scoring-engine                 (pillar scores)         [gate: each finding → resource + pillar]
  → sub-quality-reviewer               (validate security)     [gate: severity justified]
  → sub-improvement-roadmap            (fixes + cost/risk)     [gate: each item impact]
  → [main] synthesize
```

## Full Sub-Skill Catalog
| Sub-skill | Purpose | Inputs | Outputs | Tools | Gate |
|-----------|---------|--------|---------|-------|------|
| sub-evaluation-framework-selector | Pick WAF+CIS | provider, arch | framework set | Read, WebSearch | WAF + CIS loaded |
| sub-scoring-engine | Score pillars | architecture | pillar scores + findings | Read | Each finding → resource + pillar |
| sub-quality-reviewer | Validate | findings | validated findings | Read | Severity justified |
| sub-improvement-roadmap | Fix plan | findings | roadmap | Write | Each item cost/risk impact |

## Skill File Format Specification
Per Claude skill standard; see skills/main.md.

## E2E Execution Flow
1. Identify provider + architecture (from IaC, diagram, or description). 2. Selector loads the provider WAF pillars (Security, Reliability, Performance Efficiency, Cost Optimization, Operational Excellence, Sustainability) + CIS Benchmark + FinOps. 3. Research confirms current service best practices/limits. 4. Scoring: findings per pillar, each anchored to a resource (e.g., public S3 bucket, single-AZ DB, oversized instance, no autoscaling). 5. Quality reviewer validates security severity (e.g., is the bucket truly public?). 6. Roadmap orders by risk×cost with estimated savings/risk reduction. 7. Render.
Error handling: no architecture detail → request IaC/diagram; offline → use brain + flag.

## SECOND-KNOWLEDGE-BRAIN Integration
Sources: provider WAF docs, CIS, FinOps Foundation, NIST 800-53. Weekly append.

## Supporting Tools Spec
`knowledge_updater.py`: queries on cloud security/cost/WAF updates; weekly cron; dedupe by hash.

## Quality Gates
- Every finding anchored to a resource + WAF pillar (and CIS control where applicable).
- Security findings validated (severity justified).
- Roadmap items state cost and/or risk impact; service facts dated; offline flagged.

## Test Scenarios (summary)
1. Public storage bucket. 2. Single-AZ DB (reliability). 3. Oversized/idle instances (cost). 4. Missing encryption at rest. 5. False-positive "public" that is VPC-restricted. (Full set in tests/.)

## Key Design Decisions
1. Provider-correct WAF pillars used. 2. Findings resource-anchored. 3. CIS for misconfig. 4. FinOps for cost. 5. Security severity validated to avoid false alarms.

## Per-Service Cost Model Tables

These tables provide the default price anchors used by the scoring engine and roadmap builder. They are sample on-demand prices; verify current provider pricing before committing to savings targets.

### AWS compute sample catalog

| Instance type | Hourly USD | Monthly USD (730h) |
|---------------|------------|--------------------|
| t3.micro | $0.0104 | ~$7.59 |
| t3.small | $0.0208 | ~$15.18 |
| t3.medium | $0.0416 | ~$30.37 |
| t3.large | $0.0832 | ~$60.74 |
| m5.large | $0.096 | ~$70.08 |
| m5.xlarge | $0.192 | ~$140.16 |
| m5.2xlarge | $0.384 | ~$280.32 |
| m5.4xlarge | $0.768 | ~$560.64 |

### Azure compute sample catalog

| Size | Hourly USD | Monthly USD (730h) |
|------|------------|--------------------|
| standard_b1s | ~$0.0104 | ~$7.59 |
| standard_b2s | ~$0.0416 | ~$30.37 |
| standard_d2s_v3 | ~$0.096 | ~$70.08 |
| standard_d4s_v3 | ~$0.192 | ~$140.16 |
| standard_d8s_v3 | ~$0.384 | ~$280.32 |

### GCP compute sample catalog

| Machine type | Hourly USD | Monthly USD (730h) |
|--------------|------------|--------------------|
| e2-micro | ~$0.008 | ~$5.84 |
| e2-small | ~$0.016 | ~$11.68 |
| e2-medium | ~$0.0336 | ~$24.53 |
| e2-standard-2 | ~$0.0672 | ~$49.06 |
| e2-standard-4 | ~$0.1344 | ~$98.11 |
| e2-standard-8 | ~$0.2688 | ~$196.22 |

### Storage / database cost heuristics

- **S3 public-bucket remediation** generally has zero direct cost; may increase egress if private endpoint is added.
- **Multi-AZ RDS** roughly doubles the database compute cost; budget accordingly.
- **Encryption at rest** is free for provider-managed keys; customer-managed keys may incur KMS/API charges.
- **Automated backups** cost ~$0.095/GB-month for snapshot storage.

## Production Tooling

The `tools/` directory contains a standard-library-only Python implementation of the harness:

- `tools/schemas.py` - canonical dataclasses.
- `tools/framework_selector.py` - provider WAF/CIS/FinOps selector.
- `tools/scoring_engine.py` - resource-anchored scoring engine.
- `tools/quality_reviewer.py` - false-positive validation.
- `tools/improvement_roadmap.py` - prioritized remediation builder.
- `tools/harness.py` - end-to-end CLI.
- `tools/knowledge_updater.py` - weekly brain updater.

Run `python -m unittest discover -s tests` to validate all scenarios.

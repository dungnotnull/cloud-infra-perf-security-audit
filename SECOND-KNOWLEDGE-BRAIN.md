# SECOND-KNOWLEDGE-BRAIN.md - Cloud Infra Performance & Security Audit (Idea 62)

Grown weekly by `tools/knowledge_updater.py`.

## Core Concepts & Frameworks

- **AWS Well-Architected Framework:** 6 pillars - Operational Excellence, Security, Reliability, Performance Efficiency, Cost Optimization, Sustainability.
- **Azure Well-Architected:** 5 pillars - Reliability, Security, Cost Optimization, Operational Excellence, Performance Efficiency.
- **Google Cloud Architecture Framework:** 5 pillars - Operational excellence, Security/privacy/compliance, Reliability, Cost optimization, Performance optimization.
- **CIS Benchmarks:** Prescriptive misconfiguration controls per provider/service. Current versions tracked below.
- **FinOps principles:** Visibility, optimization (rightsizing, commitments), accountability.
- **NIST 800-53 / Zero Trust:** Control families and least-privilege architecture.

## Scoring Dimensions (pillars)

| Pillar | Weight | Checks |
|--------|--------|--------|
| Security | 30% | IAM least-privilege, encryption, public exposure, CIS controls |
| Reliability | 20% | Multi-AZ/region, backups, failover |
| Performance | 15% | Rightsizing, autoscaling, caching |
| Cost Optimization | 20% | Idle/oversized resources, commitments |
| Operational Excellence | 15% | IaC, monitoring, alerting, runbooks |

## Provider-Specific Framework Details

### AWS Well-Architected Framework

| Pillar | Key themes |
|--------|------------|
| Operational Excellence | Runbooks, operations as code, make frequent small reversible changes |
| Security | Identity, detection, infrastructure protection, data protection, incident response |
| Reliability | Foundations, workload architecture, change management, failure recovery |
| Performance Efficiency | Democratize advanced tech, go global in minutes, use serverless |
| Cost Optimization | Cloud financial management, demand/supply planning, manage demand |
| Sustainability | Region selection, user patterns, software/hardware data patterns |

### Azure Well-Architected Framework

| Pillar | Key themes |
|--------|------------|
| Reliability | Resiliency, availability, recovery, operations |
| Security | Identity, data, applications, networks |
| Cost Optimization | Budgets, right-size, reserved capacity |
| Operational Excellence | DevOps, monitoring, deployment, workflows |
| Performance Efficiency | Scale, caching, partitioning |

### Google Cloud Architecture Framework

| Pillar | Key themes |
|--------|------------|
| Operational excellence | Governance, monitoring, automation |
| Security, privacy and compliance | IAM, data protection, network security |
| Reliability | Disaster recovery, fault tolerance, change management |
| Cost optimization | Billing controls, discounts, FinOps |
| Performance optimization | Latency, throughput, capacity |

## CIS Benchmark Mappings

| Provider | Benchmark | Version |
|----------|-----------|---------|
| AWS | CIS Amazon Web Services Foundations Benchmark | v3.0.1 |
| Azure | CIS Microsoft Azure Foundations Benchmark | v2.1.0 |
| GCP | CIS Google Cloud Platform Foundation Benchmark | v3.0.0 |

## Per-Service Cost Model References

Use these catalogs as the basis for savings estimates. Prices change; verify against provider pricing pages before committing.

### AWS compute (on-demand USD/hour, sample sizes)

| Instance | Hourly | Monthly (730h) |
|----------|--------|----------------|
| t3.micro | $0.0104 | $7.59 |
| t3.medium | $0.0416 | $30.37 |
| m5.large | $0.096 | $70.08 |
| m5.xlarge | $0.192 | $140.16 |
| m5.4xlarge | $0.768 | $560.64 |

### Azure compute (sample sizes)

| Size | Hourly | Monthly |
|------|--------|---------|
| standard_b1s | ~$0.0104 | ~$7.59 |
| standard_d2s_v3 | ~$0.096 | ~$70.08 |
| standard_d8s_v3 | ~$0.384 | ~$280.32 |

### GCP compute (sample sizes)

| Machine type | Hourly | Monthly |
|--------------|--------|---------|
| e2-micro | ~$0.008 | ~$5.84 |
| e2-medium | ~$0.0336 | ~$24.53 |
| e2-standard-4 | ~$0.1344 | ~$98.11 |

## Key Research / Sources

| Title | Source | Year | Link | Relevance |
|-------|--------|------|------|-----------|
| Well-Architected Framework | AWS | - | aws.amazon.com/architecture/well-architected | Pillar rubric |
| Azure Well-Architected | Microsoft | - | learn.microsoft.com/azure/well-architected | Pillar rubric |
| Google Cloud Architecture Framework | Google | - | cloud.google.com/architecture/framework | Pillar rubric |
| CIS Benchmarks | CIS | - | cisecurity.org/cis-benchmarks | Misconfig controls |
| FinOps Framework | FinOps Foundation | - | finops.org/framework | Cost accountability |
| NIST SP 800-53 rev5 | NIST | - | csrc.nist.gov/publications/detail/sp/800-53/final | Control families |

## Authoritative Data Sources

- AWS/Azure/GCP architecture docs
- CIS (cisecurity.org)
- FinOps Foundation (finops.org)
- NIST (csrc.nist.gov)
- Provider security bulletins and pricing pages

## Analytical Frameworks

Provider WAF pillars, CIS Benchmarks, FinOps, NIST 800-53, Zero Trust Architecture.

## Self-Update Protocol

- Queries: "AWS Well-Architected update", "CIS benchmark update", "cloud cost optimization", "cloud security misconfiguration".
- Sources: provider docs, CIS, FinOps.
- Frequency: weekly.
- Append format: `- [DATE] Title - Source - URL <!--h:hash-->`.
- Dedupe by hash.

## Knowledge Update Log

- [2026-06-18] Seed entry - frameworks documented.

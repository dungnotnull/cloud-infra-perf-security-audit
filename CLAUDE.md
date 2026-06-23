# CLAUDE.md - Cloud Infra Performance & Security Audit Skill (Idea 62)

**Skill name:** `cloud-infra-perf-security-audit`
**Tagline:** Well-Architected-grounded audit of AWS/Azure/GCP infra for performance, security & cost.
**Current phase:** Scaffold complete (Phases 0-5).
**Source idea:** 62 - *Analyze & evaluate cloud infra (AWS/Azure/GCP) performance & security, propose cost & architecture optimizations, grounded in Well-Architected Frameworks & world-renowned evaluation methods, with improvement recommendations; continuously crawl papers/docs to stay current.*
**Cluster:** `software-devops`

## Problem This Skill Solves
Cloud setups drift into insecurity, waste, and fragility. This skill audits an architecture against the relevant Well-Architected Framework + CIS Benchmarks + FinOps principles, scores each pillar, and emits a prioritized remediation roadmap.

## Harness Flow Summary
1. **Framework selection** (`sub-evaluation-framework-selector`) - WAF pillars per provider + CIS.
2. **Research** (main) - verify current service limits/best practices vs SECOND-KNOWLEDGE-BRAIN.md.
3. **Scoring** (`sub-scoring-engine`) - pillar scores (security, reliability, performance, cost, ops).
4. **Challenge** (`sub-quality-reviewer`) - validate security/risk findings.
5. **Roadmap** (`sub-improvement-roadmap`) - prioritized fixes with cost/risk impact.

## Sub-skills
- `sub-evaluation-framework-selector.md` * `sub-scoring-engine.md` * `sub-quality-reviewer.md` * `sub-improvement-roadmap.md`

## Tools Required
WebSearch, WebFetch, Read, Write, Bash.

## Knowledge Sources
AWS/Azure/GCP Well-Architected docs, CIS Benchmarks, FinOps Foundation, NIST 800-53, provider security bulletins.

## Supporting Python Tools
`tools/knowledge_updater.py` - crawl -> SECOND-KNOWLEDGE-BRAIN.md.

## Active Development Tasks
- [x] Scaffold deliverables.
- [x] Add per-service cost-model tables.

## Reference Docs
PROJECT-detail.md * PROJECT-DEVELOPMENT-PHASE-TRACKING.md * SECOND-KNOWLEDGE-BRAIN.md

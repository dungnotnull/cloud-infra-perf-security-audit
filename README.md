# Cloud Infra Performance & Security Audit

A production-grade harness that audits AWS/Azure/GCP architectures against the provider Well-Architected Framework, CIS Benchmarks, and FinOps principles, scores each pillar, validates security findings, and emits a prioritized remediation roadmap with cost and risk impact.

## What it does

- **Framework selection** - picks the correct provider WAF pillars and CIS Benchmark for the services in scope.
- **Scoring engine** - detects public exposure, missing encryption, single-AZ databases, idle/oversized compute, and missing operational tags.
- **Quality reviewer** - validates findings and removes false positives (e.g., a bucket that is only reachable via a VPC endpoint).
- **Roadmap builder** - ranks fixes by severity, cost impact, and effort.
- **Knowledge updater** - keeps `SECOND-KNOWLEDGE-BRAIN.md` current with deduplicated updates.

## Repository layout

```
.
├── CLAUDE.md                              # Skill manifest for agent runtimes
├── PROJECT-detail.md                      # Full project specification
├── PROJECT-DEVELOPMENT-PHASE-TRACKING.md  # Phase checklist (100% complete)
├── README.md                              # This file
├── SECOND-KNOWLEDGE-BRAIN.md              # Framework knowledge base
├── skills/
│   ├── main.md                            # Agent harness flow
│   ├── sub-evaluation-framework-selector.md
│   ├── sub-scoring-engine.md
│   ├── sub-quality-reviewer.md
│   ├── sub-improvement-roadmap.md
│   └── cross-skill-wiring.md              # Shared contracts for sibling skills
├── tools/                                 # Python implementation
│   ├── __init__.py
│   ├── schemas.py
│   ├── framework_selector.py
│   ├── scoring_engine.py
│   ├── quality_reviewer.py
│   ├── improvement_roadmap.py
│   ├── harness.py
│   └── knowledge_updater.py
├── tests/
│   ├── test_harness.py                    # 6 scenario tests
│   └── test_knowledge_updater.py          # Knowledge updater unit tests
└── pyproject.toml
```

## Installation

No external dependencies are required for the core tooling. Optional `crawl4ai` enables richer web crawling for the knowledge updater.

```bash
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate
pip install -e .
```

To install the optional crawler:

```bash
pip install crawl4ai
```

## Usage

### Run the harness on a JSON architecture

```bash
python tools/harness.py --input sample-architecture.json --output report.md
```

### Run the knowledge updater (dry-run)

```bash
python tools/knowledge_updater.py --dry-run
```

### Run tests

```bash
python -m unittest discover -s tests -v
```

## Architecture input format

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
      "config": {"acl": "public-read", "encryption_at_rest": false},
      "tags": {"owner": "web-team", "environment": "prod"}
    }
  ]
}
```

## License

MIT - open-source and ready for production use.

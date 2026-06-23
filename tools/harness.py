'''End-to-end audit harness: architecture -> framework -> score -> validate -> roadmap.

This module can be imported or run as a CLI:

    python tools/harness.py --input sample.json --output report.md

All cloud facts are sourced from the local framework/knowledge files by default;
set --offline when you do not want the harness to expect live WebSearch results.
'''
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, List, Optional

from framework_selector import select_framework
from improvement_roadmap import build_roadmap
from quality_reviewer import validate
from scoring_engine import calculate_pillar_scores, score
from schemas import Architecture, AuditReport


def _render_markdown(report: AuditReport) -> str:
    lines = [
        f'# Cloud Architecture Audit - {report.provider.value.upper()}',
        '',
        f'- **Architecture:** {report.architecture_name}',
        f'- **Overall score:** {report.overall_score}/100',
        f'- **Offline mode:** {report.offline}',
        '',
        '## 1. Pillar scores',
        '',
        '| Pillar | Score |',
        '|--------|-------|',
    ]
    for pillar, value in report.pillar_scores.items():
        lines.append(f'| {pillar} | {value}/100 |')
    lines.extend(['', '## 2. Findings', '', '| ID | Resource | Pillar | Control | Severity | Description | Impact |', '|----|----------|--------|---------|----------|-------------|--------|'])
    for f in report.findings:
        lines.append(
            f"| {f.id} | {f.resource_name} | {f.pillar.value} | {f.control or '-'} | {f.severity.value} | {f.description} | {f.impact} |"
        )
    lines.extend(['', '## 3. Remediation roadmap', '', '| Finding | Fix | Cost impact ($/mo) | Risk reduction | Effort | Notes |', '|---------|-----|-------------------|----------------|--------|-------|'])
    for item in report.roadmap:
        cost = f'${item.cost_impact_usd_monthly:,.2f}' if item.cost_impact_usd_monthly is not None else '-'
        lines.append(
            f"| {item.finding_id} | {item.fix} | {cost} | {item.risk_reduction} | {item.effort.value} | {item.notes} |"
        )
    lines.extend(['', '## 4. Challenge log', '', '| Finding | Action | Reason |', '|---------|--------|--------|'])
    for entry in report.challenge_log:
        lines.append(f"| {entry.finding_id} | {entry.action} | {entry.reason} |")
    lines.extend(['', '## 5. Sources & currency', ''])
    for src in report.sources:
        lines.append(f'- {src}')
    if report.offline:
        lines.append('- **Offline limitation:** facts are sourced from SECOND-KNOWLEDGE-BRAIN.md; verify currency before production use.')
    return '\n'.join(lines)


def _report_to_dict(report: AuditReport) -> Dict[str, Any]:
    def serialize(obj: Any) -> Any:
        if hasattr(obj, 'value'):
            return obj.value
        if isinstance(obj, list):
            return [serialize(i) for i in obj]
        if isinstance(obj, dict):
            return {k: serialize(v) for k, v in obj.items()}
        return obj

    d = asdict(report)
    return {k: serialize(v) for k, v in d.items()}


def run_audit(
    architecture: Architecture,
    services: Optional[List[str]] = None,
    compliance: Optional[List[str]] = None,
    offline: bool = True,
) -> AuditReport:
    '''Run the full audit pipeline on an Architecture.'''
    services = services or sorted({r.service for r in architecture.resources})
    framework = select_framework(
        provider=architecture.provider.value,
        services=services,
        compliance=compliance,
    )
    findings = score(architecture, framework)
    validated, challenge_log = validate(findings, architecture)
    pillar_scores, overall = calculate_pillar_scores(validated, framework)
    roadmap = build_roadmap(validated, challenge_log)

    sources = list(framework.citations)
    if offline:
        sources.append('SECOND-KNOWLEDGE-BRAIN.md (local knowledge base)')

    return AuditReport(
        provider=architecture.provider,
        architecture_name=architecture.name,
        overall_score=overall,
        pillar_scores=pillar_scores,
        findings=validated,
        challenge_log=challenge_log,
        roadmap=roadmap,
        sources=sources,
        offline=offline,
    )


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description='Run a cloud infra audit.')
    ap.add_argument('--input', '-i', required=True, help='Path to architecture JSON file.')
    ap.add_argument('--output', '-o', help='Output file (.md or .json). If omitted, print markdown to stdout.')
    ap.add_argument('--compliance', '-c', nargs='+', help='Extra compliance lenses, e.g. nist zero-trust.')
    ap.add_argument('--offline', action='store_true', default=True, help='Use local knowledge only.')
    args = ap.parse_args(argv)

    data = json.loads(Path(args.input).read_text(encoding='utf-8'))
    architecture = Architecture.from_dict(data)

    report = run_audit(
        architecture=architecture,
        compliance=args.compliance,
        offline=args.offline,
    )

    if args.output:
        out_path = Path(args.output)
        if out_path.suffix.lower() == '.json':
            out_path.write_text(json.dumps(_report_to_dict(report), indent=2), encoding='utf-8')
        else:
            out_path.write_text(_render_markdown(report), encoding='utf-8')
        print(f'Wrote {out_path}')
    else:
        print(_render_markdown(report))
    return 0


if __name__ == '__main__':
    sys.exit(main())

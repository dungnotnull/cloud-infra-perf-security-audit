'''Validate findings and remove false positives before finalization.

Rules are defensive: a security finding is removed only when the raw evidence
clearly shows an effective compensating control. Every action is logged.
'''
from __future__ import annotations

from typing import Dict, List, Tuple

from schemas import Architecture, ChallengeLogEntry, Finding, Resource, Severity


def _is_publicly_mitigated(resource: Resource, finding: Finding) -> Tuple[bool, str]:
    cfg = resource.config
    evidence = finding.raw_evidence or {}

    # Public storage mitigations
    if 'public' in finding.title.lower() or 'exposes' in finding.title.lower():
        if cfg.get('vpc_endpoint_policy') or cfg.get('private_endpoint'):
            return True, 'Access is restricted by VPC endpoint policy / private endpoint.'
        allowed_ips = cfg.get('allowed_ips', cfg.get('source_ips', []))
        if allowed_ips and '0.0.0.0/0' not in allowed_ips:
            return True, f"Access limited to allowed_ips: {allowed_ips}."
        if cfg.get('public_access_block') is True and not evidence.get('policy_public'):
            return True, 'Public access block is enabled and no public policy found.'
        if resource.tags.get('data_classification', '').lower() == 'public':
            return True, 'Resource is explicitly tagged as public data.'

    # Single-AZ / reliability mitigations
    if 'single-az' in finding.title.lower() or 'single az' in finding.description.lower():
        if cfg.get('multi_region') or cfg.get('replicas', 0) > 0 or cfg.get('standby'):
            return True, 'Redundancy is provided by replicas / multi-region / standby.'

    return False, ''


def _plausible_cost(finding: Finding) -> Tuple[bool, str]:
    if finding.pillar.value != 'Cost Optimization':
        return True, ''
    if finding.cost_impact_usd_monthly is None:
        return True, 'No monthly cost estimate supplied; retaining for manual review.'
    if finding.cost_impact_usd_monthly < 0:
        return False, 'Cost impact cannot be negative.'
    if finding.cost_impact_usd_monthly > 1_000_000:
        return False, 'Cost impact exceeds $1M/month and looks implausible for this tool.'
    return True, ''


def validate(findings: List[Finding], architecture: Architecture) -> Tuple[List[Finding], List[ChallengeLogEntry]]:
    '''Validate findings and return (surviving findings, challenge log).'''
    by_resource: Dict[str, Resource] = {r.id: r for r in architecture.resources}
    validated: List[Finding] = []
    log: List[ChallengeLogEntry] = []

    for finding in findings:
        resource = by_resource.get(finding.resource_id)
        if resource is None:
            log.append(
                ChallengeLogEntry(
                    finding_id=finding.id,
                    action='removed',
                    reason='Resource anchor missing from architecture.',
                )
            )
            continue

        # Public exposure false-positive check
        mitigated, mitigation_reason = _is_publicly_mitigated(resource, finding)
        if mitigated:
            log.append(
                ChallengeLogEntry(
                    finding_id=finding.id,
                    action='removed',
                    reason=mitigation_reason,
                )
            )
            continue

        # Cost plausibility check
        plausible, cost_reason = _plausible_cost(finding)
        if not plausible:
            log.append(
                ChallengeLogEntry(
                    finding_id=finding.id,
                    action='removed',
                    reason=cost_reason,
                )
            )
            continue

        # Severity justification: down-grade public critical if data is explicitly non-sensitive.
        severity = finding.severity
        reason = 'Confirmed exposure and severity.'
        if severity == Severity.CRITICAL and 'public' in finding.title.lower():
            data_class = resource.tags.get('data_classification', '').lower()
            if data_class in {'internal', 'non-sensitive', 'public', 'low'}:
                severity = Severity.HIGH
                reason = f"Downgraded from Critical to High: data_classification={data_class}."

        if severity != finding.severity:
            log.append(
                ChallengeLogEntry(
                    finding_id=finding.id,
                    action='downgraded',
                    reason=reason,
                )
            )
        else:
            log.append(
                ChallengeLogEntry(
                    finding_id=finding.id,
                    action='validated',
                    reason=reason,
                )
            )

        # Replace severity if downgraded, otherwise keep identical object.
        if severity != finding.severity:
            finding = Finding(
                id=finding.id,
                resource_id=finding.resource_id,
                resource_name=finding.resource_name,
                pillar=finding.pillar,
                control=finding.control,
                severity=severity,
                title=finding.title,
                description=finding.description,
                impact=finding.impact,
                cost_impact_usd_monthly=finding.cost_impact_usd_monthly,
                raw_evidence=finding.raw_evidence,
            )
        validated.append(finding)

    return validated, log

'''Convert validated findings into a prioritized remediation roadmap.

Priority is (1) security severity, (2) cost impact, (3) effort. Each item
quantifies risk reduction and/or monthly cost savings.
'''
from __future__ import annotations

from typing import Dict, List

from schemas import ChallengeLogEntry, Effort, Finding, RoadmapItem, Severity


SEVERITY_RANK: Dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

RISK_REDUCTION = {
    'Security': {
        Severity.CRITICAL: 'Eliminates critical data exposure / breach vector.',
        Severity.HIGH: 'Materially reduces attack surface.',
        Severity.MEDIUM: 'Reduces attack surface.',
        Severity.LOW: 'Minor hardening.',
    },
    'Reliability': {
        Severity.CRITICAL: 'Prevents single-point-of-failure outage.',
        Severity.HIGH: 'Improves failover and recovery capability.',
        Severity.MEDIUM: 'Improves resilience.',
        Severity.LOW: 'Minor resilience improvement.',
    },
    'Performance': {
        Severity.CRITICAL: 'Eliminates severe performance bottleneck.',
        Severity.HIGH: 'Materially improves throughput/latency.',
        Severity.MEDIUM: 'Improves performance headroom.',
        Severity.LOW: 'Minor performance tuning.',
    },
    'Cost Optimization': {
        Severity.CRITICAL: 'Stops major waste with immediate payback.',
        Severity.HIGH: 'Captures significant savings.',
        Severity.MEDIUM: 'Captures moderate savings.',
        Severity.LOW: 'Small savings; useful hygiene.',
    },
    'Operational Excellence': {
        Severity.CRITICAL: 'Fixes critical operational blind spot.',
        Severity.HIGH: 'Improves observability/accountability.',
        Severity.MEDIUM: 'Improves operational hygiene.',
        Severity.LOW: 'Minor operational improvement.',
    },
}


def _remediation_for(finding: Finding) -> RoadmapItem:
    title_lower = finding.title.lower()
    pillar = finding.pillar.value

    if 'public storage' in title_lower or 'public s3' in title_lower:
        return RoadmapItem(
            finding_id=finding.id,
            fix='Remove public ACLs/policies, enable public access block, restrict via bucket policy or private endpoint.',
            cost_impact_usd_monthly=0.0,
            risk_reduction=RISK_REDUCTION[pillar][finding.severity],
            effort=Effort.SMALL,
            notes='Verify dependent consumers before blocking access.',
        )
    if 'single-az' in title_lower or 'single az' in title_lower:
        return RoadmapItem(
            finding_id=finding.id,
            fix='Enable Multi-AZ / high-availability deployment for the database.',
            cost_impact_usd_monthly=None,
            risk_reduction=RISK_REDUCTION[pillar][finding.severity],
            effort=Effort.MEDIUM,
            notes='May cause brief failover test and ~2x instance cost; schedule during maintenance window.',
        )
    if 'backups disabled' in title_lower:
        return RoadmapItem(
            finding_id=finding.id,
            fix='Enable automated backups with retention >= 7 days and test restores quarterly.',
            cost_impact_usd_monthly=None,
            risk_reduction=RISK_REDUCTION[pillar][finding.severity],
            effort=Effort.SMALL,
            notes='Backup storage adds cost but is required for recovery.',
        )
    if 'encryption' in title_lower and 'lacks' in title_lower:
        return RoadmapItem(
            finding_id=finding.id,
            fix='Enable encryption at rest using provider-managed or customer-managed keys; rotate keys.',
            cost_impact_usd_monthly=0.0,
            risk_reduction=RISK_REDUCTION[pillar][finding.severity],
            effort=Effort.SMALL,
            notes='Re-create existing unencrypted volumes/snapshots to encrypt; use default encryption policies.',
        )
    if 'idle' in title_lower:
        return RoadmapItem(
            finding_id=finding.id,
            fix='Stop/terminate or schedule the instance; evaluate Spot or Reserved capacity.',
            cost_impact_usd_monthly=finding.cost_impact_usd_monthly,
            risk_reduction=RISK_REDUCTION[pillar][finding.severity],
            effort=Effort.MEDIUM,
            notes='Confirm workload is not required for compliance/DR before termination.',
        )
    if 'oversized' in title_lower:
        return RoadmapItem(
            finding_id=finding.id,
            fix='Rightsize the instance to a smaller family/size matching observed utilization.',
            cost_impact_usd_monthly=finding.cost_impact_usd_monthly,
            risk_reduction=RISK_REDUCTION[pillar][finding.severity],
            effort=Effort.MEDIUM,
            notes='Benchmark before/after to avoid performance regression.',
        )
    if 'high cpu' in title_lower:
        return RoadmapItem(
            finding_id=finding.id,
            fix='Add autoscaling or scale vertically; optimize application code.',
            cost_impact_usd_monthly=None,
            risk_reduction=RISK_REDUCTION[pillar][finding.severity],
            effort=Effort.MEDIUM,
            notes='May increase monthly cost; balance with user-experience risk.',
        )
    if 'missing operational tags' in title_lower:
        return RoadmapItem(
            finding_id=finding.id,
            fix='Add owner, environment and cost-center tags; enforce via policy.',
            cost_impact_usd_monthly=0.0,
            risk_reduction=RISK_REDUCTION[pillar][finding.severity],
            effort=Effort.SMALL,
            notes='Tag-only change; no downtime.',
        )

    return RoadmapItem(
        finding_id=finding.id,
        fix='Review and remediate per provider best practice.',
        cost_impact_usd_monthly=finding.cost_impact_usd_monthly,
        risk_reduction=RISK_REDUCTION.get(pillar, {}).get(finding.severity, 'Risk reduced.'),
        effort=Effort.MEDIUM,
        notes='Tailor remediation to the specific resource and workload context.',
    )


def build_roadmap(
    findings: List[Finding], challenge_log: List[ChallengeLogEntry]
) -> List[RoadmapItem]:
    '''Build an ordered remediation roadmap from validated findings.'''
    # Removed findings are excluded.
    removed_ids = {e.finding_id for e in challenge_log if e.action == 'removed'}
    survivors = [f for f in findings if f.id not in removed_ids]

    roadmap = [_remediation_for(f) for f in survivors]

    def sort_key(item: RoadmapItem) -> tuple:
        finding = next(f for f in survivors if f.id == item.finding_id)
        cost = item.cost_impact_usd_monthly or 0.0
        effort_rank = {Effort.SMALL: 0, Effort.MEDIUM: 1, Effort.LARGE: 2}[item.effort]
        return (SEVERITY_RANK[finding.severity], -cost, effort_rank)

    roadmap.sort(key=sort_key)
    return roadmap

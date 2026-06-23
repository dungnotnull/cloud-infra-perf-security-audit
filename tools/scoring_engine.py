'''Resource-anchored scoring engine for Well-Architected pillars.

Detects misconfigurations, waste and risk from an Architecture and produces
resource-anchored findings. All numbers are estimates; real cloud APIs should
be used when available.
'''
from __future__ import annotations

import re
from typing import Dict, List, Tuple

from schemas import (
    Architecture,
    Finding,
    FrameworkSet,
    Pillar,
    Provider,
    Resource,
    Severity,
)

# Penalty applied to a 0-100 pillar score per finding.
SEVERITY_PENALTIES: Dict[Severity, float] = {
    Severity.CRITICAL: 25.0,
    Severity.HIGH: 15.0,
    Severity.MEDIUM: 8.0,
    Severity.LOW: 3.0,
    Severity.INFO: 0.0,
}

# Business weights used to roll the overall score.
PILLAR_WEIGHTS: Dict[str, float] = {
    Pillar.SECURITY.value: 0.30,
    Pillar.RELIABILITY.value: 0.20,
    Pillar.PERFORMANCE.value: 0.15,
    Pillar.COST_OPTIMIZATION.value: 0.20,
    Pillar.OPERATIONAL_EXCELLENCE.value: 0.15,
}

# Hourly on-demand cost catalog (USD). Used to estimate savings.
INSTANCE_COSTS: Dict[Provider, Dict[str, float]] = {
    Provider.AWS: {
        't3.micro': 0.0104,
        't3.small': 0.0208,
        't3.medium': 0.0416,
        't3.large': 0.0832,
        'm5.large': 0.096,
        'm5.xlarge': 0.192,
        'm5.2xlarge': 0.384,
        'm5.4xlarge': 0.768,
        'c5.large': 0.085,
        'c5.xlarge': 0.17,
        'r5.large': 0.126,
        'r5.xlarge': 0.252,
    },
    Provider.AZURE: {
        'standard_b1s': 0.0104,
        'standard_b2s': 0.0416,
        'standard_d2s_v3': 0.096,
        'standard_d4s_v3': 0.192,
        'standard_d8s_v3': 0.384,
    },
    Provider.GCP: {
        'e2-micro': 0.008,
        'e2-small': 0.016,
        'e2-medium': 0.0336,
        'e2-standard-2': 0.0672,
        'e2-standard-4': 0.1344,
        'e2-standard-8': 0.2688,
    },
}

# Provider-specific CIS control identifiers used in findings.
CONTROLS = {
    'aws': {
        'storage_public': 'CIS AWS 2.1.1',
        'storage_encryption': 'CIS AWS 2.1.3',
        'database_multi_az': 'CIS AWS 2.3.2',
        'database_backup': 'CIS AWS 2.3.1',
        'database_encryption': 'CIS AWS 2.2.1',
        'compute_encryption': 'CIS AWS 2.2.1',
        'disk_encryption': 'CIS AWS 2.2.1',
    },
    'azure': {
        'storage_public': 'CIS Azure 3.7',
        'storage_encryption': 'CIS Azure 3.1',
        'database_backup': 'CIS Azure 4.3',
        'database_encryption': 'CIS Azure 4.2',
        'compute_encryption': 'CIS Azure 7.5',
        'disk_encryption': 'CIS Azure 7.5',
    },
    'gcp': {
        'storage_public': 'CIS GCP 5.2',
        'storage_encryption': 'CIS GCP 5.4',
        'database_backup': 'CIS GCP 6.2',
        'database_encryption': 'CIS GCP 6.3',
        'compute_encryption': 'CIS GCP 4.8',
        'disk_encryption': 'CIS GCP 4.8',
    },
}


def _monthly_from_hourly(hourly: float, utilization: float = 1.0) -> float:
    return round(hourly * 730 * utilization, 2)


def _hourly_cost(provider: Provider, instance_type: str) -> float:
    '''Return best-effort hourly cost; fall back to a vCPU heuristic if unknown.'''
    catalog = INSTANCE_COSTS.get(provider, {})
    if instance_type in catalog:
        return catalog[instance_type]
    # Fallback heuristic: ~$0.03 per vCPU per hour.
    vcpus = _infer_vcpu(instance_type)
    return round(vcpus * 0.03, 4)


def _infer_vcpu(instance_type: str) -> int:
    m = re.search(r'(\d+)?xlarge', instance_type, re.IGNORECASE)
    if m:
        multiplier = int(m.group(1)) if m.group(1) else 1
        return multiplier * 4
    digits = re.findall(r'\d+', instance_type)
    if digits:
        return max(1, int(digits[-1]))
    return 2


def _classify_service(service: str) -> str:
    s = service.lower()
    if any(k in s for k in ('s3', 'bucket', 'storage', 'blob')):
        return 'storage'
    if any(k in s for k in ('rds', 'sql', 'database', 'db', 'postgres', 'mysql')):
        return 'database'
    if any(k in s for k in ('ec2', 'vm', 'compute', 'instance')):
        return 'compute'
    if any(k in s for k in ('ebs', 'disk', 'volume', 'manageddisk')):
        return 'disk'
    return 'other'


def _control(provider: Provider, key: str) -> str:
    return CONTROLS.get(provider.value, {}).get(key, 'CIS / FinOps best practice')


def _storage_checks(resource: Resource, provider: Provider, idx: int) -> List[Finding]:
    cfg = resource.config
    findings: List[Finding] = []
    acl = str(cfg.get('acl', '')).lower()
    public_block = cfg.get('public_access_block', True)
    policy_public = cfg.get('policy_allows_public', False)
    public_access = cfg.get('public_access', 'none').lower()

    if (
        acl in {'public-read', 'public-read-write'}
        or policy_public
        or public_block is False
        or public_access in {'blob', 'container', 'public', 'true'}
    ):
        findings.append(
            Finding(
                id=f'STORAGE-PUBLIC-{idx}',
                resource_id=resource.id,
                resource_name=resource.name,
                pillar=Pillar.SECURITY,
                control=_control(provider, 'storage_public'),
                severity=Severity.CRITICAL,
                title='Public storage exposes data',
                description=f"{resource.service} resource {resource.name} allows public access.",
                impact='Data breach, compliance violation, unauthorized access.',
                raw_evidence=dict(acl=acl, public_access=public_access, policy_public=policy_public),
            )
        )

    if not cfg.get('encryption_at_rest', cfg.get('encryption', True)):
        findings.append(
            Finding(
                id=f'STORAGE-ENC-{idx}',
                resource_id=resource.id,
                resource_name=resource.name,
                pillar=Pillar.SECURITY,
                control=_control(provider, 'storage_encryption'),
                severity=Severity.HIGH,
                title='Storage lacks encryption at rest',
                description=f"{resource.service} resource {resource.name} is not encrypted at rest.",
                impact='Data confidentiality risk if storage media is accessed.',
                raw_evidence=dict(encryption=cfg.get('encryption_at_rest', cfg.get('encryption'))),
            )
        )
    return findings


def _database_checks(resource: Resource, provider: Provider, idx: int) -> List[Finding]:
    cfg = resource.config
    findings: List[Finding] = []
    if not cfg.get('multi_az', cfg.get('high_availability', False)):
        findings.append(
            Finding(
                id=f'DB-MULTIAZ-{idx}',
                resource_id=resource.id,
                resource_name=resource.name,
                pillar=Pillar.RELIABILITY,
                control=_control(provider, 'database_multi_az') or 'Reliability - Multi-AZ',
                severity=Severity.HIGH,
                title='Database is single-AZ',
                description=f"{resource.name} is deployed in a single Availability Zone.",
                impact='AZ failure causes outage; no automatic failover.',
                raw_evidence=dict(multi_az=cfg.get('multi_az')),
            )
        )
    if cfg.get('backup_retention_days', cfg.get('backup_retention', 1)) == 0:
        findings.append(
            Finding(
                id=f'DB-BACKUP-{idx}',
                resource_id=resource.id,
                resource_name=resource.name,
                pillar=Pillar.RELIABILITY,
                control=_control(provider, 'database_backup'),
                severity=Severity.HIGH,
                title='Database automated backups disabled',
                description=f"{resource.name} has no automated backup retention configured.",
                impact='Data loss on failure or operator error; long recovery time.',
                raw_evidence=dict(backup_retention_days=cfg.get('backup_retention_days')),
            )
        )
    if not cfg.get('encrypted', cfg.get('transparent_data_encryption', True)):
        findings.append(
            Finding(
                id=f'DB-ENC-{idx}',
                resource_id=resource.id,
                resource_name=resource.name,
                pillar=Pillar.SECURITY,
                control=_control(provider, 'database_encryption'),
                severity=Severity.HIGH,
                title='Database storage is not encrypted at rest',
                description=f"{resource.name} lacks encryption at rest.",
                impact='Data exposure if underlying storage is accessed.',
                raw_evidence=dict(encrypted=cfg.get('encrypted')),
            )
        )
    return findings


def _compute_checks(resource: Resource, provider: Provider, idx: int) -> List[Finding]:
    cfg = resource.config
    findings: List[Finding] = []
    instance_type = cfg.get('instance_type', cfg.get('size', ''))
    state = str(cfg.get('state', 'running')).lower()
    avg_cpu = float(cfg.get('avg_cpu_utilization', 0.0) or 0.0)
    hourly = _hourly_cost(provider, instance_type)

    if state == 'running' and hourly:
        if avg_cpu < 5.0:
            savings = _monthly_from_hourly(hourly, 1.0) * 0.95
            findings.append(
                Finding(
                    id=f'COMPUTE-IDLE-{idx}',
                    resource_id=resource.id,
                    resource_name=resource.name,
                    pillar=Pillar.COST_OPTIMIZATION,
                    control='FinOps - Rightsize or stop idle resources',
                    severity=Severity.MEDIUM,
                    title='Idle compute instance',
                    description=f"{resource.name} ({instance_type}) averages {avg_cpu}% CPU and runs 24x7.",
                    impact='Wasted compute spend.',
                    cost_impact_usd_monthly=round(savings, 2),
                    raw_evidence=dict(instance_type=instance_type, avg_cpu=avg_cpu),
                )
            )
        elif avg_cpu > 80.0:
            findings.append(
                Finding(
                    id=f'COMPUTE-HIGHCPU-{idx}',
                    resource_id=resource.id,
                    resource_name=resource.name,
                    pillar=Pillar.PERFORMANCE,
                    control='Performance Efficiency - Scale under load',
                    severity=Severity.MEDIUM,
                    title='Compute instance under sustained high CPU',
                    description=f"{resource.name} ({instance_type}) averages {avg_cpu}% CPU.",
                    impact='Latency, throttling, potential outages.',
                    raw_evidence=dict(instance_type=instance_type, avg_cpu=avg_cpu),
                )
            )
        # Oversized heuristic: large family and low utilization.
        if _infer_vcpu(instance_type) >= 8 and avg_cpu < 25.0:
            savings = _monthly_from_hourly(hourly, 1.0) * 0.50
            findings.append(
                Finding(
                    id=f'COMPUTE-OVERSIZED-{idx}',
                    resource_id=resource.id,
                    resource_name=resource.name,
                    pillar=Pillar.COST_OPTIMIZATION,
                    control='FinOps - Rightsize overprovisioned instances',
                    severity=Severity.MEDIUM,
                    title='Oversized compute instance',
                    description=f"{resource.name} ({instance_type}) has low utilization ({avg_cpu}%).",
                    impact='Paying for capacity that is not used.',
                    cost_impact_usd_monthly=round(savings, 2),
                    raw_evidence=dict(instance_type=instance_type, avg_cpu=avg_cpu),
                )
            )
    return findings


def _disk_checks(resource: Resource, provider: Provider, idx: int) -> List[Finding]:
    cfg = resource.config
    findings: List[Finding] = []
    encrypted = cfg.get('encrypted', cfg.get('disk_encryption', True))
    if not encrypted:
        findings.append(
            Finding(
                id=f'DISK-ENC-{idx}',
                resource_id=resource.id,
                resource_name=resource.name,
                pillar=Pillar.SECURITY,
                control=_control(provider, 'disk_encryption'),
                severity=Severity.HIGH,
                title='Disk/volume is unencrypted at rest',
                description=f"{resource.name} lacks encryption at rest.",
                impact='Data exposure if volume is accessed.',
                raw_evidence=dict(encrypted=encrypted),
            )
        )
    return findings


def _operational_checks(resource: Resource, provider: Provider, idx: int) -> List[Finding]:
    required_tags = {'owner', 'environment', 'cost-center'}
    tags = {k.lower(): v for k, v in (resource.tags or {}).items()}
    missing = required_tags - set(tags.keys())
    findings: List[Finding] = []
    if missing:
        findings.append(
            Finding(
                id=f'OPS-TAGS-{idx}',
                resource_id=resource.id,
                resource_name=resource.name,
                pillar=Pillar.OPERATIONAL_EXCELLENCE,
                control='Operational Excellence - Tag resources for ownership and cost allocation',
                severity=Severity.LOW,
                title='Missing operational tags',
                description=f"{resource.name} is missing tags: {', '.join(sorted(missing))}.",
                impact='Harder to attribute cost, incidents and accountability.',
                raw_evidence=dict(missing_tags=sorted(missing), tags=resource.tags),
            )
        )
    return findings


def _resource_findings(resource: Resource, provider: Provider, idx: int) -> List[Finding]:
    category = _classify_service(resource.service)
    findings: List[Finding] = []
    if category == 'storage':
        findings.extend(_storage_checks(resource, provider, idx))
    elif category == 'database':
        findings.extend(_database_checks(resource, provider, idx))
        findings.extend(_disk_checks(resource, provider, idx))  # DB disks
    elif category == 'compute':
        findings.extend(_compute_checks(resource, provider, idx))
    elif category == 'disk':
        findings.extend(_disk_checks(resource, provider, idx))
    findings.extend(_operational_checks(resource, provider, idx))
    return findings


def score(architecture: Architecture, framework: FrameworkSet) -> List[Finding]:
    '''Score the architecture and return resource-anchored findings.'''
    findings: List[Finding] = []
    for idx, resource in enumerate(architecture.resources):
        findings.extend(_resource_findings(resource, architecture.provider, idx))
    return findings


def calculate_pillar_scores(
    findings: List[Finding], framework: FrameworkSet
) -> Tuple[Dict[str, float], float]:
    '''Compute per-pillar scores and a weighted overall score (0-100).'''
    # Initialise every WAF pillar at 100.
    scores: Dict[str, float] = {pillar: 100.0 for pillar in framework.pillars}
    for finding in findings:
        pillar_name = finding.pillar.value
        if pillar_name not in scores:
            scores[pillar_name] = 100.0
        scores[pillar_name] -= SEVERITY_PENALTIES.get(finding.severity, 0.0)
        scores[pillar_name] = max(0.0, scores[pillar_name])

    # Overall score using the five standard weights; sustainability is not weighted.
    total = 0.0
    weight_sum = 0.0
    for pillar_name in framework.pillars:
        weight = PILLAR_WEIGHTS.get(pillar_name, 0.0)
        if weight:
            total += scores.get(pillar_name, 0.0) * weight
            weight_sum += weight
    overall = round(total / weight_sum, 2) if weight_sum else 0.0
    return scores, overall

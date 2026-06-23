'''Select the provider-correct WAF pillars, CIS benchmark and optional lenses.'''
from __future__ import annotations

from typing import Dict, List, Optional, Set

from schemas import FrameworkSet, Provider

PROVIDER_PILLARS: Dict[Provider, List[str]] = {
    Provider.AWS: [
        'Operational Excellence',
        'Security',
        'Reliability',
        'Performance Efficiency',
        'Cost Optimization',
        'Sustainability',
    ],
    Provider.AZURE: [
        'Reliability',
        'Security',
        'Cost Optimization',
        'Operational Excellence',
        'Performance Efficiency',
    ],
    Provider.GCP: [
        'Operational excellence',
        'Security, privacy and compliance',
        'Reliability',
        'Cost optimization',
        'Performance optimization',
    ],
}

CIS_BENCHMARKS: Dict[Provider, str] = {
    Provider.AWS: 'CIS Amazon Web Services Foundations Benchmark v3.0.1',
    Provider.AZURE: 'CIS Microsoft Azure Foundations Benchmark v2.1.0',
    Provider.GCP: 'CIS Google Cloud Platform Foundation Benchmark v3.0.0',
}

BASELINE_CIS_CONTROLS = [
    'IAM - enforce least-privilege, MFA and regular credential rotation',
    'Storage - block public access and encrypt data at rest',
    'Logging - enable audit logs and retain them centrally',
    'Monitoring - alert on security, reliability and cost anomalies',
    'Networking - use least-privilege security groups / firewall rules',
]


def _provider_service_controls(provider: Provider, services: List[str]) -> List[str]:
    '''Return service-specific CIS controls that apply to the in-scope services.'''
    service_set: Set[str] = {s.lower() for s in services}
    controls: List[str] = []

    def has_any(*keys: str) -> bool:
        return bool(service_set.intersection({k.lower() for k in keys}))

    if provider == Provider.AWS:
        if has_any('s3', 'bucket', 'storage'):
            controls.extend([
                'CIS AWS 2.1.1 - Ensure all S3 buckets have public access disabled',
                'CIS AWS 2.1.3 - Ensure S3 bucket default encryption is enabled',
            ])
        if has_any('ec2', 'ebs', 'rds', 'dynamodb', 'database'):
            controls.append('CIS AWS 2.2.1 - Ensure EBS volumes and RDS are encrypted at rest')
        if has_any('rds', 'database'):
            controls.extend([
                'CIS AWS 2.3.1 - Ensure RDS automated backups are enabled',
                'CIS AWS 2.3.2 - Ensure RDS instances use multiple Availability Zones',
            ])
        if has_any('iam'):
            controls.extend([
                'CIS AWS 1.1 - Maintain current contact details',
                'CIS AWS 1.16 - Ensure IAM policies are attached only to groups or roles',
                'CIS AWS 1.20 - Ensure a support role has been created',
            ])
        if has_any('vpc', 'ec2', 'network'):
            controls.append('CIS AWS 5.2 - Ensure no security groups allow unrestricted ingress')

    elif provider == Provider.AZURE:
        if has_any('storage', 'blob'):
            controls.extend([
                'CIS Azure 3.7 - Ensure storage accounts are not publicly accessible',
                'CIS Azure 3.1 - Ensure encryption in transit is enabled',
            ])
        if has_any('sql', 'database'):
            controls.extend([
                'CIS Azure 4.1 - Ensure SQL server auditing is enabled',
                'CIS Azure 4.2 - Ensure SQL databases have TDE enabled',
            ])
        if has_any('vm', 'compute'):
            controls.append('CIS Azure 7.5 - Ensure AKS cluster nodes have disk encryption')
        if has_any('network', 'nsg'):
            controls.append('CIS Azure 6.1 - Ensure no NSG allows unrestricted inbound access')

    elif provider == Provider.GCP:
        if has_any('storage', 'bucket'):
            controls.extend([
                'CIS GCP 5.2 - Ensure Cloud Storage buckets are not publicly accessible',
                'CIS GCP 5.3 - Ensure Cloud Storage buckets have uniform bucket-level access enabled',
            ])
        if has_any('sql', 'database'):
            controls.extend([
                'CIS GCP 6.1 - Ensure Cloud SQL requires SSL',
                'CIS GCP 6.2 - Ensure Cloud SQL has automated backups enabled',
            ])
        if has_any('compute', 'vm'):
            controls.append('CIS GCP 4.8 - Ensure Compute Engine disks are encrypted with CMEK')
        if has_any('network', 'firewall'):
            controls.append('CIS GCP 3.6 - Ensure no firewall rules allow 0.0.0.0/0 ingress')

    return controls or list(BASELINE_CIS_CONTROLS)


def select_framework(
    provider: str,
    services: Optional[List[str]] = None,
    compliance: Optional[List[str]] = None,
) -> FrameworkSet:
    '''Return the correct WAF, CIS and FinOps lens for an audit.

    Args:
        provider: aws | azure | gcp
        services: list of service short names in scope (e.g. s3, ec2, rds)
        compliance: optional lens tags such as 'nist' or 'zero-trust'
    '''
    prov = Provider(provider.lower())
    svcs = services or []
    lens = {c.lower() for c in (compliance or [])}

    pillars = list(PROVIDER_PILLARS[prov])
    cis_controls = list(BASELINE_CIS_CONTROLS)
    cis_controls.extend(_provider_service_controls(prov, svcs))

    citations = [
        f"{prov.value.upper()} Well-Architected Framework: {', '.join(pillars)}",
        f"CIS Benchmark: {CIS_BENCHMARKS[prov]}",
        'FinOps Foundation - visibility, optimization, accountability',
    ]
    if lens.intersection({'nist', 'zero-trust'}):
        citations.append('NIST SP 800-53 rev5 / Zero Trust Architecture')

    return FrameworkSet(
        provider=prov,
        pillars=pillars,
        cis_benchmark=CIS_BENCHMARKS[prov],
        cis_controls=cis_controls,
        finops=True,
        nist=bool(lens.intersection({'nist', 'zero-trust'})),
        citations=citations,
    )

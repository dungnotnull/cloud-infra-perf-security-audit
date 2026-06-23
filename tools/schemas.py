'''Canonical data models for cloud architecture audits.

All downstream tooling (framework selector, scoring engine, quality reviewer,
roadmap builder and harness) operate on these dataclasses. The models are
standard-library only so the package runs in constrained environments.
'''
from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


class Provider(enum.Enum):
    AWS = 'aws'
    AZURE = 'azure'
    GCP = 'gcp'


class Pillar(enum.Enum):
    SECURITY = 'Security'
    RELIABILITY = 'Reliability'
    PERFORMANCE = 'Performance'
    COST_OPTIMIZATION = 'Cost Optimization'
    OPERATIONAL_EXCELLENCE = 'Operational Excellence'
    SUSTAINABILITY = 'Sustainability'


class Severity(enum.Enum):
    CRITICAL = 'Critical'
    HIGH = 'High'
    MEDIUM = 'Medium'
    LOW = 'Low'
    INFO = 'Info'


class Effort(enum.Enum):
    SMALL = 'S'
    MEDIUM = 'M'
    LARGE = 'L'


@dataclass
class Resource:
    id: str
    service: str
    name: str
    region: Optional[str] = None
    config: Dict[str, Any] = field(default_factory=dict)
    tags: Dict[str, str] = field(default_factory=dict)


@dataclass
class Architecture:
    provider: Provider
    name: str
    resources: List[Resource] = field(default_factory=list)
    global_config: Dict[str, Any] = field(default_factory=dict)
    description: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'Architecture':
        '''Build an Architecture from a plain JSON-compatible dict.'''
        provider = Provider(data.get('provider', 'aws').lower())
        resources = [
            Resource(
                id=r.get('id') or f"{r.get('service', 'unknown')}-{i}",
                service=r.get('service', 'unknown'),
                name=r.get('name', 'unnamed'),
                region=r.get('region'),
                config=r.get('config', {}),
                tags=r.get('tags', {}),
            )
            for i, r in enumerate(data.get('resources', []))
        ]
        return cls(
            provider=provider,
            name=data.get('name', 'untitled'),
            resources=resources,
            global_config=data.get('global_config', {}),
            description=data.get('description'),
        )


@dataclass
class FrameworkSet:
    provider: Provider
    pillars: List[str]
    cis_benchmark: str
    cis_controls: List[str]
    finops: bool
    nist: bool
    citations: List[str] = field(default_factory=list)


@dataclass
class Finding:
    id: str
    resource_id: str
    resource_name: str
    pillar: Pillar
    control: Optional[str]
    severity: Severity
    title: str
    description: str
    impact: str
    cost_impact_usd_monthly: Optional[float] = None
    raw_evidence: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ChallengeLogEntry:
    finding_id: str
    action: str  # validated | downgraded | removed
    reason: str


@dataclass
class RoadmapItem:
    finding_id: str
    fix: str
    effort: Effort
    notes: str
    risk_reduction: str
    cost_impact_usd_monthly: Optional[float] = None


@dataclass
class AuditReport:
    provider: Provider
    architecture_name: str
    overall_score: float
    pillar_scores: Dict[str, float]
    findings: List[Finding]
    challenge_log: List[ChallengeLogEntry]
    roadmap: List[RoadmapItem]
    sources: List[str]
    offline: bool

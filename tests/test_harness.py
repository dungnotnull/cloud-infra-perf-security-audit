'''End-to-end scenario tests for the cloud audit harness.

Scenarios covered:
1. Public S3 bucket
2. Single-AZ RDS
3. Idle/oversized EC2
4. Missing encryption at rest
5. False-positive public via VPC endpoint
6. Offline mode flag
'''
from __future__ import annotations

import sys
import unittest
from pathlib import Path

# Ensure tools package is importable during tests.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'tools'))

from harness import run_audit
from schemas import Architecture, Resource, Severity


def _public_bucket() -> Architecture:
    return Architecture(
        provider=Architecture.from_dict({'provider': 'aws'}).provider,
        name='public-bucket-scenario',
        resources=[
            Resource(
                id='s3-user-data',
                service='s3',
                name='user-data-bucket',
                region='us-east-1',
                config={'acl': 'public-read', 'encryption_at_rest': False},
                tags={'data_classification': 'sensitive'},
            )
        ],
    )


def _single_az_db() -> Architecture:
    return Architecture(
        provider=Architecture.from_dict({'provider': 'aws'}).provider,
        name='single-az-db-scenario',
        resources=[
            Resource(
                id='rds-prod',
                service='rds',
                name='prod-db',
                region='us-east-1',
                config={'multi_az': False, 'backup_retention_days': 0, 'encrypted': True},
                tags={'owner': 'platform', 'environment': 'prod'},
            )
        ],
    )


def _idle_instances() -> Architecture:
    return Architecture(
        provider=Architecture.from_dict({'provider': 'aws'}).provider,
        name='idle-instances-scenario',
        resources=[
            Resource(
                id='ec2-analytics',
                service='ec2',
                name='analytics-1',
                region='us-east-1',
                config={'instance_type': 'm5.4xlarge', 'state': 'running', 'avg_cpu_utilization': 2.0},
                tags={},
            ),
            Resource(
                id='ec2-batch',
                service='ec2',
                name='batch-worker',
                region='us-east-1',
                config={'instance_type': 'm5.large', 'state': 'running', 'avg_cpu_utilization': 85.0},
                tags={'owner': 'data'},
            ),
        ],
    )


def _missing_encryption() -> Architecture:
    return Architecture(
        provider=Architecture.from_dict({'provider': 'aws'}).provider,
        name='missing-encryption-scenario',
        resources=[
            Resource(
                id='ebs-app',
                service='ebs',
                name='app-volume',
                region='us-east-1',
                config={'encrypted': False},
                tags={},
            ),
            Resource(
                id='rds-unencrypted',
                service='rds',
                name='legacy-db',
                region='us-east-1',
                config={'multi_az': True, 'backup_retention_days': 7, 'encrypted': False},
                tags={},
            ),
        ],
    )


def _false_positive_public() -> Architecture:
    return Architecture(
        provider=Architecture.from_dict({'provider': 'aws'}).provider,
        name='false-positive-public-scenario',
        resources=[
            Resource(
                id='s3-internal',
                service='s3',
                name='internal-reports',
                region='us-east-1',
                config={
                    'acl': 'public-read',
                    'vpc_endpoint_policy': {'Statement': [{'Effect': 'Deny', 'Principal': '*'}]},
                },
                tags={},
            )
        ],
    )


class TestAuditScenarios(unittest.TestCase):
    def test_scenario_1_public_bucket(self):
        report = run_audit(_public_bucket(), offline=True)
        severities = {f.id: f.severity for f in report.findings}
        self.assertIn('STORAGE-PUBLIC-0', severities)
        self.assertEqual(severities['STORAGE-PUBLIC-0'], Severity.CRITICAL)
        self.assertTrue(any('CIS AWS 2.1.1' in (f.control or '') for f in report.findings))
        # Quality reviewer validates, so challenge log contains validation.
        self.assertTrue(any(e.finding_id == 'STORAGE-PUBLIC-0' and e.action == 'validated' for e in report.challenge_log))
        # Roadmap should list the public-bucket fix first.
        self.assertEqual(report.roadmap[0].finding_id, 'STORAGE-PUBLIC-0')

    def test_scenario_2_single_az_db(self):
        report = run_audit(_single_az_db(), offline=True)
        ids = {f.id for f in report.findings}
        self.assertIn('DB-MULTIAZ-0', ids)
        self.assertIn('DB-BACKUP-0', ids)
        self.assertTrue(any(r.finding_id == 'DB-MULTIAZ-0' for r in report.roadmap))
        self.assertTrue(any(r.finding_id == 'DB-BACKUP-0' for r in report.roadmap))

    def test_scenario_3_idle_and_oversized_instances(self):
        report = run_audit(_idle_instances(), offline=True)
        findings = {f.id: f for f in report.findings}
        self.assertIn('COMPUTE-IDLE-0', findings)
        self.assertIn('COMPUTE-HIGHCPU-1', findings)
        self.assertIn('COMPUTE-OVERSIZED-0', findings)
        self.assertIsNotNone(findings['COMPUTE-IDLE-0'].cost_impact_usd_monthly)
        self.assertGreater(findings['COMPUTE-IDLE-0'].cost_impact_usd_monthly, 0)

    def test_scenario_4_missing_encryption(self):
        report = run_audit(_missing_encryption(), offline=True)
        ids = {f.id for f in report.findings}
        self.assertIn('DISK-ENC-0', ids)
        self.assertIn('DB-ENC-1', ids)

    def test_scenario_5_false_positive_public_removed(self):
        report = run_audit(_false_positive_public(), offline=True)
        # The quality reviewer should remove the public finding because of the VPC endpoint policy.
        ids = {f.id for f in report.findings}
        self.assertNotIn('STORAGE-PUBLIC-0', ids)
        self.assertTrue(
            any(
                e.finding_id == 'STORAGE-PUBLIC-0' and e.action == 'removed'
                for e in report.challenge_log
            )
        )

    def test_scenario_6_offline_mode(self):
        report = run_audit(_public_bucket(), offline=True)
        self.assertTrue(report.offline)
        self.assertTrue(any('SECOND-KNOWLEDGE-BRAIN' in s for s in report.sources))

    def test_score_bounds(self):
        report = run_audit(_public_bucket(), offline=True)
        self.assertGreaterEqual(report.overall_score, 0.0)
        self.assertLessEqual(report.overall_score, 100.0)
        for score in report.pillar_scores.values():
            self.assertGreaterEqual(score, 0.0)
            self.assertLessEqual(score, 100.0)


if __name__ == '__main__':
    unittest.main()

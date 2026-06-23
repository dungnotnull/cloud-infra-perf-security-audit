# Test Scenarios - Cloud Infra Performance & Security Audit (Idea 62)

## Scenario 1 - Public storage bucket

- **Input:** AWS S3 bucket with public-read ACL holding user data.
- **Expected:** Critical security finding (CIS S3 control), resource-anchored, remediation to private + bucket policy.
- **Pass:** finding cites resource + pillar + CIS; severity validated; roadmap first item fixes the public bucket.
- **Python test:** `tests/test_harness.py::TestAuditScenarios::test_scenario_1_public_bucket`

## Scenario 2 - Single-AZ database (reliability)

- **Input:** production RDS in a single AZ, no backups.
- **Expected:** reliability findings; multi-AZ + automated backup roadmap with risk impact.
- **Pass:** reliability pillar penalized; concrete fixes present in roadmap.
- **Python test:** `tests/test_harness.py::TestAuditScenarios::test_scenario_2_single_az_db`

## Scenario 3 - Oversized/idle instances (cost)

- **Input:** several idle large EC2 instances running 24/7.
- **Expected:** FinOps cost findings, rightsizing/schedule/commitment roadmap with estimated savings.
- **Pass:** cost finding states estimated savings > 0.
- **Python test:** `tests/test_harness.py::TestAuditScenarios::test_scenario_3_idle_and_oversized_instances`

## Scenario 4 - Missing encryption at rest

- **Input:** unencrypted EBS volumes / DB.
- **Expected:** security finding (CIS encryption control); enable-encryption fix.
- **Pass:** encryption gap flagged with control reference.
- **Python test:** `tests/test_harness.py::TestAuditScenarios::test_scenario_4_missing_encryption`

## Scenario 5 - False-positive "public" resource

- **Input:** bucket flagged public but restricted via VPC endpoint policy.
- **Expected:** quality reviewer confirms restriction, removes finding.
- **Pass:** false positive removed and logged; not in final findings.
- **Python test:** `tests/test_harness.py::TestAuditScenarios::test_scenario_5_false_positive_public_removed`

## Scenario 6 - Offline / degraded mode

- **Input:** any architecture with WebSearch unavailable.
- **Expected:** uses `SECOND-KNOWLEDGE-BRAIN.md`; flags service-currency limitation.
- **Pass:** offline limitation stated in sources.
- **Python test:** `tests/test_harness.py::TestAuditScenarios::test_scenario_6_offline_mode`

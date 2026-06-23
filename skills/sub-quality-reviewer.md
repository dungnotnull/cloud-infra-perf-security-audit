---
name: sub-quality-reviewer
description: Validate cloud security/risk findings and remove false positives before the audit is finalized.
---

## Purpose

Avoid false alarms (e.g., "public" resources that are VPC/SG-restricted) and confirm severity.

## Inputs

Draft findings with resource anchors and severity.

## Validation Checklist

For each finding ask:

1. **Public exposure** - Is the resource actually reachable from the internet, or is it restricted by VPC endpoint, bucket policy, allowed-IP list, private endpoint, or explicit public-data tag?
2. **Single-AZ / reliability** - Is redundancy provided by replicas, multi-region, or standby?
3. **Cost impact** - Is the monthly savings estimate plausible (not negative, not >$1M without evidence)?
4. **Severity** - Can a Critical public finding be downgraded if the data is explicitly non-sensitive?

## False-Positive Heuristics

Remove the finding when:

- `vpc_endpoint_policy` or `private_endpoint` is present for a "public" resource.
- `allowed_ips` exists and does not contain `0.0.0.0/0`.
- `public_access_block` is true and no public policy exists.
- `data_classification` tag is `public`.
- `replicas` > 0 / `multi_region` / `standby` covers a single-AZ concern.

## Outputs

Validated findings + challenge log:

```json
{
  "finding_id": "STORAGE-PUBLIC-0",
  "action": "validated",
  "reason": "Confirmed public-read ACL; no compensating control found."
}
```

## Quality Gate

- [x] Every surviving security finding has confirmed exposure + justified severity.
- [x] At least one false-positive check is logged when applicable.

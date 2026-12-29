<!--
Thanks for your contribution. Please make sure to fill the contents of this template with the necessary information to ease and speed up the review process.

!!! PLEASE DO NOT DELETE ANY SECTION, COMMENT OR THE CONTENT OF THE TEMPLATE. !!!
-->

### Summary of the Pull Request

<!--
**Please note that this section is required and must be filled**
A short summary of your pull request.
-->

This rule detects an accepted AWS KMS `ScheduleKeyDeletion` request in a single parsed CloudTrail management event. It requires a response state of `PendingDeletion` or `PendingReplicaDeletion` with no top-level error code or message. A multi-Region primary can wait for replicas without returning a deletion date.

[KMS stops performing cryptographic operations with a pending key](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html). The schedule can still be canceled. Approved key retirement and automated cleanup can trigger this medium-severity alert. The existing [KMS material rule](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/cloud/aws/cloudtrail/aws_kms_import_key_material.yml) covers different API calls.

The rule assumes one decoded event and a structured `responseElements` object. A missing state or a literal `Success` error code will suppress a match. The `attack.impact` tag reflects the availability risk. This event alone cannot establish intent or completed destruction.

I tested the proposed rule with the repository's logsource and rule checks and Sigma CLI configuration. In the [per-event results](https://github.com/SUGER-RDJ/detection-engineering/blob/36ba3d3720b1a16b18f4f618df932976dc800299/tests/aws/kms_key_scheduled_deletion/results.csv), `base` filters only by service and operation, and `C` is the proposed detection. On 24 scored inputs the baseline matched 7 accepted requests and 4 failures. The proposed rule kept all 7 accepted requests and excluded the 4 failures and 13 other operations. The four failures consist of one community fixture and three simulations. No verified live denial was available.

There is a known coverage trade-off. The [2020 AWS example](https://github.com/awsdocs/aws-kms-developer-guide/blob/7881062c808baa454ae02995d99ea5d4532ce1de/doc_source/ct-schedule-key-deletion.md) returns a key ARN and deletion date without a key state. I replayed it separately. The request-only baseline matched and this rule did not. A date alone cannot establish a reliable outcome after inconsistent field extraction. The [backend experiments](https://github.com/SUGER-RDJ/detection-engineering/blob/36ba3d3720b1a16b18f4f618df932976dc800299/tests/aws/kms_key_scheduled_deletion/compatibility/README.md) cover this limitation and a separate review queue. Only the generic rule is proposed here.

I also replayed the KMS scheduling event in the [Stackd public fixture](https://github.com/radkawar/stackd/blob/4b9517a24904c144afe7029d3f82842d043b5694/testdata/aws/cloudtrail/service_management_events.json). It matched. The publisher attributes this historical event to an owned resource without a retained source request ID. The [PathTrace denial](https://github.com/kernelops/PathTrace/blob/96c221e80a60f29333f770d4209eb236818af80e/data/fixtures/detections/PT-D15.negative.json) did not match after extracting the CloudTrail detail. This is a community test case. Two additional mismatches were caught only by a separate Elastic review policy on synthetic inputs. Neither that policy nor those fixtures are part of this rule.

### Changelog

<!--
** Don't remove this comment **
You need to add one line for every changed file of the PR and prefix one of the following tags:
new:	<title>
update:	<title> - <optional comment>
fix:	<title> - <optional comment>
remove:	<title> - <optional comment>
chore: for non-detection related changes (e.g. dates/titles) and changes on workflow

e.g.
new: Brute-Force Attacks on Azure Admin Account
update: Suspicious Microsoft Office Child Process - add MSPUB.EXE
fix: Malware User Agent - remove legitimate Firefox UA
chore: workflow - update checkout version
remove: Suspicious Office Execution - deprecated in favour of 8f922766-a1d3-4b57-9966-b27de37fddd2
-->

new: AWS KMS Key Scheduled For Deletion

### Example Log Event

<!--
Fill this in case of false positive fixes
-->

| Input | Request-only baseline | Proposed rule |
|---|---|---|
| [AWS single-Region request](https://docs.aws.amazon.com/kms/latest/developerguide/ct-schedule-key-deletion.html), `PendingDeletion` | Match | Match |
| [AWS primary waiting for replicas](https://docs.aws.amazon.com/kms/latest/developerguide/ct-schedule-key-deletion.html), `PendingReplicaDeletion` and no deletion date | Match | Match |
| [Simulated role denial](https://github.com/SUGER-RDJ/detection-engineering/blob/36ba3d3720b1a16b18f4f618df932976dc800299/tests/aws/kms_key_scheduled_deletion/synthetic/negative/role_denied.json), `AccessDenied` | Match | No match |
| [Historical AWS example](https://github.com/awsdocs/aws-kms-developer-guide/blob/7881062c808baa454ae02995d99ea5d4532ce1de/doc_source/ct-schedule-key-deletion.md), date without state | Match | No match (known miss) |

Both top-level error fields are absent in all three current AWS examples. The [AWS response guide](https://aws.amazon.com/blogs/security/what-to-do-when-you-suspect-a-security-event-in-your-aws-account/) recommends reviewing these calls when investigating a suspected account compromise.

### Fixed Issues

<!--
Link the fixed issues here, in case your commit fixes issues with rules or code
-->

None.

### SigmaHQ Rule Creation Conventions

- If your PR adds new rules, please consider following and applying these [conventions](https://github.com/SigmaHQ/sigma-specification/blob/main/sigmahq/)

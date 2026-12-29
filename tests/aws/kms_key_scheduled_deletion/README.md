# AWS KMS · ScheduleKeyDeletion

[中文学习笔记](../../../docs/aws-kms/zh-CN.md) · [English notes](../../../docs/aws-kms/en.md) · [Case manifest](test_cases.yml) · [Attribution](NOTICE.md)

**Question.** Did AWS KMS accept a request to schedule key deletion? An approved change still qualifies. A match says nothing about malicious intent or permanent deletion.

**学习目标**：判断密钥删除计划是否生效。先读 [TC01](positive/single_region.json) 和 [TC02](positive/multi_region.json)，比较返回状态及删除日期。再读 [TC04](negative/cancel_key_deletion.json) 和 [TC05](negative/delete_key.json)，区分提交计划、取消与最终删除。每份日志独立解读，不要把示例拼成一次事故。

## Public evidence replay

[第三轮报告与复现](evidence/README.md) · [原始字段逐例结果](evidence/results.csv) · [Elastic 前后对照](evidence/elastic.csv) · [ES|QL](evidence/elastic-triage.esql)

## Elastic and Splunk

[兼容性报告与复现步骤 / Backend study](compatibility/README.md) · [Elastic results](compatibility/elastic.csv) · [Splunk results](compatibility/splunk.csv) · [Replay](compatibility.py)

The study runs the same V1 rule on both engines. It separates direct conversions from field extraction, nested error checks and a platform-specific review queue. The 57 inputs include the original 26 records, 27 controlled mutations and four external fixtures. Only 55 have expected outcomes.

## Coverage

26 single-event files: 16 AWS documentation examples, one community test fixture and nine local simulations. The [manifest](test_cases.yml) records origins, SHA-256 and expected counts. Score 7 matches and 17 non-matches individually. Exclude the two unresolved cases from scoring. [Experiment report](EXPERIMENT.md) · [Replay results](results.csv) · [Candidate rule](../../../rules/cloud/aws/cloudtrail/aws_cloudtrail_kms_key_scheduled_for_deletion.yml)

[采集记录与模拟方案 / Research notes](RESEARCH.md) · 对比 [TC18](synthetic/negative/role_denied.json) 与 [TC21](synthetic/positive/role_minimum.json)。同一角色、同一操作、同样的 7 天等待期，为什么只有一条应该告警？

| Case | Expected matches per file | What the example tests |
|---|---:|---|
| TC01 | 1 | Single-Region key, `PendingDeletion`, 20-day request |
| TC02 | 1 | Multi-Region primary with replicas, `PendingReplicaDeletion`, no deletion date |
| TC03 | 1 | CloudHSM custom key store, key ARN in the request |
| TC04 | 0 | Cancellation of a previously scheduled deletion |
| TC05–06 | 0 | Actual deletion, including a custom key store |
| TC07–09 | 0 | Inspecting, disabling or enabling a key |
| TC10–12 | 0 | Deleting an alias, disabling rotation or deleting a custom key store |
| TC13–14 | 0 | Rotation and expiration of imported key material |
| TC15–16 | 0 | Two regional views of one primary Region change |
| TC17–18 | 0 | Access denied for an IAM user and a role session |
| TC19–20 | 0 | Invalid key state or key not found |
| TC21–24 | 1 | Minimum, implicit default, explicit maximum and multi-Region primary |
| TC25–26 | Review | Missing outcome or date without key state |

## Limits and next samples

- The AWS-only subset has no same-API failures. The four added negatives test that specific gap. None is verified live traffic. Do not estimate production precision, recall or alert volume from this corpus.
- Prioritize an authorized, sanitized capture of a denied request, followed by a role success and a real default-window event. Keep new captures separate and preserve the synthetic cases for regression.
- TC01 mixes the event Region and the resource ARN Region. TC02 has an atypical event ID. TC03's date does not agree with its 30-day request. TC01/TC15 and TC07/TC08 reuse example event IDs. Preserve these artifacts and identify cases by local ID. Avoid using this set to test deduplication, date arithmetic or strict UUID parsing.
- The examples come from an archived guide. Compare current [AWS event examples](https://docs.aws.amazon.com/kms/latest/developerguide/ct-schedule-key-deletion.html) and [API semantics](https://docs.aws.amazon.com/kms/latest/APIReference/API_ScheduleKeyDeletion.html) before changing expectations.

## Source index

For TC01–TC16 links point to the exact AWS revision used. Where a page supplies several events, cases follow Markdown block order.

| Cases | AWS KMS Developer Guide |
|---|---|
| TC01, TC02, TC03 | [ScheduleKeyDeletion](https://github.com/awsdocs/aws-kms-developer-guide/blob/3447fd9221fcc8ee5589b4c1a513883756729eac/doc_source/ct-schedule-key-deletion.md) |
| TC04 | [CancelKeyDeletion](https://github.com/awsdocs/aws-kms-developer-guide/blob/3447fd9221fcc8ee5589b4c1a513883756729eac/doc_source/ct-cancel-key-deletion.md) |
| TC05, TC06 | [DeleteKey](https://github.com/awsdocs/aws-kms-developer-guide/blob/3447fd9221fcc8ee5589b4c1a513883756729eac/doc_source/ct-delete-key.md) |
| TC07 | [DescribeKey](https://github.com/awsdocs/aws-kms-developer-guide/blob/3447fd9221fcc8ee5589b4c1a513883756729eac/doc_source/ct-describekey.md) |
| TC08 | [DisableKey](https://github.com/awsdocs/aws-kms-developer-guide/blob/3447fd9221fcc8ee5589b4c1a513883756729eac/doc_source/ct-disablekey.md) |
| TC09 | [EnableKey](https://github.com/awsdocs/aws-kms-developer-guide/blob/3447fd9221fcc8ee5589b4c1a513883756729eac/doc_source/ct-enablekey.md) |
| TC10 | [DeleteAlias](https://github.com/awsdocs/aws-kms-developer-guide/blob/3447fd9221fcc8ee5589b4c1a513883756729eac/doc_source/ct-deletealias.md) |
| TC11 | [DisableKeyRotation](https://github.com/awsdocs/aws-kms-developer-guide/blob/3447fd9221fcc8ee5589b4c1a513883756729eac/doc_source/ct-disable-key-rotation.md) |
| TC12 | [DeleteCustomKeyStore](https://github.com/awsdocs/aws-kms-developer-guide/blob/3447fd9221fcc8ee5589b4c1a513883756729eac/doc_source/ct-delete-keystore.md) |
| TC13 | [RotateKey](https://github.com/awsdocs/aws-kms-developer-guide/blob/3447fd9221fcc8ee5589b4c1a513883756729eac/doc_source/ct-rotatekey.md) |
| TC14 | [DeleteExpiredKeyMaterial](https://github.com/awsdocs/aws-kms-developer-guide/blob/3447fd9221fcc8ee5589b4c1a513883756729eac/doc_source/ct-deleteexpiredkeymaterial.md) |
| TC15, TC16 | [UpdatePrimaryRegion](https://github.com/awsdocs/aws-kms-developer-guide/blob/3447fd9221fcc8ee5589b4c1a513883756729eac/doc_source/ct-update-primary-region.md) |

Two CloudTrail 1.09 fixtures were replayed separately and are linked only. Elastic's [7-day scheduling sample](https://github.com/elastic/integrations/blob/9d2588c832b85cbfd67430e9d3ba88ec1b8ca385/packages/aws/data_stream/cloudtrail/_dev/test/pipeline/test-schedule-key-deletion-json.log) should match and its [DisableKey sample](https://github.com/elastic/integrations/blob/9d2588c832b85cbfd67430e9d3ba88ec1b8ca385/packages/aws/data_stream/cloudtrail/_dev/test/pipeline/test-disable-key-json.log) should not. See the [parsed scheduling result](https://github.com/elastic/integrations/blob/9d2588c832b85cbfd67430e9d3ba88ec1b8ca385/packages/aws/data_stream/cloudtrail/_dev/test/pipeline/test-schedule-key-deletion-json.log-expected.json). These are vendor pipeline fixtures outside the local cases.

## Growing the collection

1. Verify the publisher, the exact file license and the permission to redistribute. Use a pinned reference only when redistribution is unclear. Never infer permission from public access.
2. Review identifiers, credentials, addresses and business data before importing. Use only authorized, sanitized material. Document edits and provenance separately for each source. Keep synthetic events clearly separated from published evidence.
3. Select a distinct behavior, extract one event and preserve field types. Record the source, block, local digest, expected result and reason. For the AWS snapshot, split each linked Markdown file at fenced code blocks, take the numbered block (starting at 1), strip outer blank lines and trailing whitespace on each line, then save as UTF-8 with LF and one final newline. Verify JSON values against the source before accepting the case.
4. Check exact results per case with [compare.py](compare.py). Use [SigmaHQ's regression format](https://github.com/SigmaHQ/sigma/blob/master/regression_data/README.md) only when preparing an upstream submission. Its `info.yml` links samples to a rule UUID. This local manifest predates the rule. Confirm license compatibility before proposing any third-party fixtures upstream.

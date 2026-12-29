# AWS KMS 计划删除 · SigmaHQ 投稿预审

2026-12-29 UTC · [个人仓库 V1](https://github.com/SUGER-RDJ/detection-engineering/blob/36ba3d3720b1a16b18f4f618df932976dc800299/rules/cloud/aws/cloudtrail/aws_cloudtrail_kms_key_scheduled_for_deletion.yml) · [上游 master 快照](https://github.com/SigmaHQ/sigma/tree/7e5653f48a85fd2e12f79f2ead7451776e49dce0) · [首轮](EXPERIMENT.md) · [跨平台结果](compatibility/README.md)

**建议先投一份只增加通用规则的 experimental PR。** 未发现需要改写 V1 条件的阻断项。两份已合并的 AWS 贡献 [#5193](https://github.com/SigmaHQ/sigma/pull/5193/files) 和 [#6118](https://github.com/SigmaHQ/sigma/pull/6118/files) 都只改了一个规则文件。附带回归样本是另一种方案，需先确认样本质量与再分发条件。以下为本地预审结果，未创建上游 PR。

## 1. 重复性

- 在加入候选前检查 `rules*`、`deprecated` 和 `unsupported` 的 4,068 个 YML 文件，按操作名、两种待删除状态、KMS 服务名、标题与 UUID 检索。没有发现同 API 检测或 ID 冲突。[最接近的 KMS 规则](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/cloud/aws/cloudtrail/aws_kms_import_key_material.yml)关注 `ImportKeyMaterial`、`DeleteImportedKeyMaterial`。删除导入的密钥材料与安排整把密钥删除属于不同操作。
- 另查 GitHub 的 [PR](https://github.com/SigmaHQ/sigma/pulls?q=is%3Apr+ScheduleKeyDeletion+in%3Atitle%2Cbody) 和 [Issue](https://github.com/SigmaHQ/sigma/issues?q=is%3Aissue+ScheduleKeyDeletion+in%3Atitle%2Cbody)，检索 `ScheduleKeyDeletion`、`PendingReplicaDeletion`、`KMS` 和 `key deletion`。检查了当时 25 个标题含 AWS 的开放 PR 和 [#6849](https://github.com/SigmaHQ/sigma/pull/6849) 的可见文件差异。未见同名 API 规则。搜索索引和未公开草案会影响覆盖，提交前应再查一次。
- 把 [24 条计分事件](results.csv) 用 pySigma Go 后端与 json_matcher v0.0.2 对现有 58 条常规 CloudTrail 规则分别回放。56 条可转换。仅 [Root 使用](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/cloud/aws/cloudtrail/aws_root_account_usage.yml) 命中 TC23，[角色使用](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/cloud/aws/cloudtrail/aws_sts_assumerole_misuse.yml) 命中 TC18、TC20、TC21、TC24。两者关注调用身份，后者也会命中被拒请求。其余 54 条零命中。
- 两条因 `fieldref` 未能自动转换，人工核对 [CreateAccessKey](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/cloud/aws/cloudtrail/aws_iam_backdoor_users_keys.yml) 和 [UpdateLoginProfile](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/cloud/aws/cloudtrail/aws_update_login_profile.yml) 均限定 IAM。仅凭这批样本不能排除其他来源或未来新增规则的交叠。

## 2. 字段、标题和 ATT&CK

| 项目 | 判断与依据 |
|---|---|
| 路径与文件名 | 保留 `rules/cloud/aws/cloudtrail/aws_cloudtrail_kms_key_scheduled_for_deletion.yml`。符合 [AWS 前缀规范](https://github.com/SigmaHQ/sigma-specification/blob/ba9251aa834b11a70dbf80836b453dba99c5159e/sigmahq/sigmahq-filename-convention.md)。Sigma 工具另建议 `aws_kms_key_scheduled_for_deletion.yml`，缩短文件名可选。 |
| 元数据 | 保留现有 UUID、`experimental`、`medium` 和两类正常退役场景。[规则约定](https://github.com/SigmaHQ/sigma-specification/blob/ba9251aa834b11a70dbf80836b453dba99c5159e/sigmahq/sigmahq-rule-convention.md)要求新规则从 experimental 开始。[标题约定](https://github.com/SigmaHQ/sigma-specification/blob/ba9251aa834b11a70dbf80836b453dba99c5159e/sigmahq/sigmahq-title-convention.md)中 medium 可以表达潜在威胁。现标题直接描述已观测动作，无须把合法调用写成已确认攻击。 |
| 事件范围 | `product: aws`、`service: cloudtrail`，按单个对象处理。`eventSource` 与 `eventName` 都应精确限定。输入若为 `Records` 包装须先拆分。 |
| 成功证据 | 保留 `responseElements.keyState` 的两种值和顶层 `errorCode: null`、`errorMessage: null`。参照 [AWS 样例](https://docs.aws.amazon.com/kms/latest/developerguide/ct-schedule-key-deletion.html) 与上游[响应点路径](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/cloud/aws/cloudtrail/aws_cloudtrail_console_login_success_without_mfa.yml)。等待副本删除时没有日期，强制日期会丢失 TC02 和 TC24。两条无状态外部正例 X03、X04 是已知漏报。 |
| 空值 | [上游 S3 规则](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/cloud/aws/cloudtrail/aws_cloudtrail_bucket_block_public_access_weakened.yml)允许 `Success` 和 null 两种表达。公开 KMS 样例尚未证实同样的文本编码。[CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)允许服务间的错误字段位置不同，不能据模拟冲突推断 KMS 必定如此。平台解析、空值归一化和标识一致性检查留在平台层。 |
| 校验的边界 | [logsource.json](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/tests/logsource.json#L316-L323)的 cloudtrail 字段列表为空。校验通过只能作为结构检查的一部分。真实字段语义由 AWS 日志及后端回放验证。 |

**ATT&CK 建议保留 `attack.impact`。** [AWS 生命周期](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html)说明等待期间 KMS 不能使用该密钥执行加解密，删除计划仍可取消。该事件支持可用性影响的调查，无法单独确认恶意或永久数据损失。

- [T1485 Data Destruction](https://attack.mitre.org/techniques/T1485/) 可作为潜在破坏路径在 PR 正文讨论。单次计划缺少最终删除或破坏证据。其 [T1485.001](https://attack.mitre.org/techniques/T1485/001/) 重点是对象存储生命周期策略。
- [T1486](https://attack.mitre.org/techniques/T1486/) 需要与攻击性数据加密相关的行为，[T1490](https://attack.mitre.org/techniques/T1490/) 需要阻碍恢复的上下文。本次没有这些证据。参考 [#5193 审查](https://github.com/SigmaHQ/sigma/pull/5193#discussion_r2442592716)，描述应限定在实际可见的 API 动作。
- 上述映射为作者判断。不能把其他 KMS 规则上的技术编号直接移植过来。

## 3. 在上游快照中实际执行的检查

复制原样 V1 到临时快照，按[贡献指南](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/CONTRIBUTING.md)和 [CI 配置](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/.github/workflows/sigma-test.yml)执行。使用 macOS、Python 3.14.10。GitHub Actions 使用 Ubuntu 与 Python 3.11，本次没有运行远端 CI 或全库 EVTX 测试。

| 检查 | 实测结果 |
|---|---|
| 规则严格 yamllint 1.38.0、全库 ID 去重 | 通过 |
| `python tests/test_logsource.py` | 3/3 通过 |
| `python tests/test_rules.py` | 11/11 通过 |
| `sigma check --fail-on-error --fail-on-issues --validation-config tests/sigma_cli_conf.yml rules*` | 规则单独检查和全库检查均为 0 错误、0 条件错误、0 问题。sigma-cli 4.2.0、pySigma 2.5.0、SigmaHQ validators 0.21.0。首次缓存写入受限，切换临时缓存后重跑。 |
| [CI 指定的 v2.1.0 Schema](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/.github/workflows/sigma-validation.yml) | 使用 jsonschema 4.26.0 本地验证，日期序列化为 ISO 文本，保留原生 null。V1 及增加回归路径的临时副本均通过。 |
| 官方 JSON 回归预演 | 独立环境采用 sigma-cli 3.1.0、pySigma 1.5.1、golangexpr 1.0.0、[json_matcher v0.0.2](https://github.com/SigmaHQ/json_matcher/tree/3bb3022bbe093cab0edf81d48ee4559548645d72)。样本映射、文件存在性、严格 lint 和逐条结果均已核对。上游计数的局限见下节。 |

## 4. 如果随 PR 提交回归数据

[官方格式](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/regression_data/README.md)对 test / stable 要求 `regression_tests_path`，experimental 可选。[当前工作流](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/.github/workflows/regression-tests.yml)传入 `--ignore-validation`，仓库文档的要求仍值得遵守。个人项目的 `test_cases.yml`、CSV 和实验脚本不属于上游 `info.yml` 格式。

以下为已在临时目录跑过的格式示例。只使用自建模拟数据验证结构，不主张这些数据符合维护者对真实事件样本的要求。临时规则只在结尾增加一行，V1 的检测条件保持原样。

```yaml
regression_tests_path: regression_data/rules/cloud/aws/cloudtrail/aws_cloudtrail_kms_key_scheduled_for_deletion/info.yml
```

`info.yml` 顶层 ID 独立生成，`rule_metadata[0].id`、规则 ID 及 JSON 文件名主干一致。各用例置于不同子目录，样本均为单个事件。原生 CloudTrail 无需 Windows 字段映射。

```yaml
id: 9139502b-e70a-4b78-8d82-86c70dc58c45
description: Synthetic KMS scheduling cases for two accepted calls and one denied call.
date: 2026-12-29
author: SUGER-RDJ
rule_metadata:
    - id: cba8066f-bade-4feb-ba01-b96cbeab6d1f
      title: AWS KMS Key Scheduled For Deletion
regression_tests_info:
    - name: Accepted single-Region request
      type: json
      match_count: 1
      path: regression_data/rules/cloud/aws/cloudtrail/aws_cloudtrail_kms_key_scheduled_for_deletion/single/cba8066f-bade-4feb-ba01-b96cbeab6d1f.json
    - name: Accepted primary waiting for replicas
      type: json
      match_count: 1
      path: regression_data/rules/cloud/aws/cloudtrail/aws_cloudtrail_kms_key_scheduled_for_deletion/multi/cba8066f-bade-4feb-ba01-b96cbeab6d1f.json
    - name: Denied role request
      type: json
      match_count: 0
      path: regression_data/rules/cloud/aws/cloudtrail/aws_cloudtrail_kms_key_scheduled_for_deletion/denied/cba8066f-bade-4feb-ba01-b96cbeab6d1f.json
```

single、multi、denied 分别来自 [TC21](synthetic/positive/role_minimum.json)、[TC24](synthetic/positive/role_multi_region.json)、[TC18](synthetic/negative/role_denied.json)。构造与规范依据见[数据研究记录](RESEARCH.md)。首次自动导出产生了多余的连字符后空格，以上示例已按仓库风格修正并通过严格 lint。

### 为什么仍需精确断言

使用[官方 runner](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/tests/regression_tests_runner.py#L349-L401)的 `--validate-only` 检查映射，另直接调用其查找、检查及 JSON 测试函数，独立对比匹配器标准输出。这样也能检查仅验证模式没有覆盖的文件存在性及执行结果。下面两项故意改错预期的反向对照只用于验证测试工具，不写入候选清单。

| 输入 | 预期 | 匹配器实际命中 | master 计数及结果 | 单独应用 [#6734](https://github.com/SigmaHQ/sigma/pull/6734/files) 的一行改动 |
|---|---:|---:|---|---|
| TC21 / TC24 各一份 | 各 1 | 各 1 | 各 1，通过 | 各 1，通过 |
| TC18 | 0 | 0 | 1，警告后通过 | 0，通过 |
| TC21、TC24、TC18 混合 NDJSON | 2 | 2 | 3，警告后通过 | 2，通过 |
| TC18 故意要求命中 | 1 | 0 | 1，错误通过 | 0，正确失败 |
| TC21 故意要求不命中 | 0 | 1 | 1，警告后通过 | 1，仍警告后通过 |

- master 使用 `endswith("MATCH")`，也会计入 `NO-MATCH`。预审时 #6734 仍开放，临时对照只应用了精确识别命中行这一处修复。超额命中只警告的行为仍在。保留[逐条严格比较](compare.py)，避免把 CI 绿灯当成反例验证完成。
- [v0.0.2 源码](https://github.com/SigmaHQ/json_matcher/blob/3bb3022bbe093cab0edf81d48ee4559548645d72/main.go#L91-L106)按换行切分 NDJSON，末尾换行会产生空记录。实测带末尾换行报 `unexpected end of JSON input`，移除末尾换行后得到两次 MATCH、一次 NO-MATCH。本次优先选择三份单对象 JSON。

## 5. 提交前清单

1. **准备独立的 SigmaHQ fork 分支。** 以最新上游为基准重新去重，只复制规则。个人仓库的实验代码、平台查询、压力测试 CSV 和审查文档留在个人项目。检查 [SigmaHQ 规则许可](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/LICENSE)和作者署名。
2. **遵守 [PR 模板](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/.github/PULL_REQUEST_TEMPLATE.md)。** 保留各节及注释。单规则时 Changelog 写 `new: AWS KMS Key Scheduled For Deletion`。正文附 AWS 两种状态的来源、[主集结果](https://github.com/SUGER-RDJ/detection-engineering/blob/36ba3d3720b1a16b18f4f618df932976dc800299/tests/aws/kms_key_scheduled_deletion/results.csv)和[兼容性实验](https://github.com/SUGER-RDJ/detection-engineering/blob/36ba3d3720b1a16b18f4f618df932976dc800299/tests/aws/kms_key_scheduled_deletion/compatibility/README.md)。如附测试，按模板为每个变更文件补行。
3. **明确效果边界。** 通用 V1 在 24 条既有计分样本上为 7 TP、17 TN。四条同 API 反例来自一个社区夹具和三份模拟。不能把平台分流、人工复核覆盖或受控异常数据的数字写成 V1 生产表现。明确无状态响应会漏报，授权退役也会命中。
4. **补证据的优先级。** 首选经授权脱敏、能独立确认结果的同 API 拒绝样本，再收集真实角色成功和缺少状态但有日期的成功调用。官方回归说明强调真实样本，若能提供可分发的原始证据，再决定是否随规则附回归文件。避免直接复制 TC01–17 或厂商样本，先对照[来源和复用声明](NOTICE.md)逐项确认。无须为验证调用真实删除 API。

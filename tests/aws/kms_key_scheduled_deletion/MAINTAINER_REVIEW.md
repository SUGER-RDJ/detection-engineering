# 模拟维护者评审 · AWS KMS Key Scheduled For Deletion

2026-12-29 UTC · [候选 V1](../../../rules/cloud/aws/cloudtrail/aws_cloudtrail_kms_key_scheduled_for_deletion.yml) · [提交前检查](UPSTREAM_REVIEW.md) · [英文 PR 正文草稿](review/PR_BODY.md) · [反向测试](review_mutations.py)

**模拟决定为 Approve，限 experimental 单规则 PR，建议补清输入说明。** 这是独立评审意见，未获得 SigmaHQ 维护者背书。评审对象为个人仓库 `36ba3d3` 中的单份 YAML，假定正文附带可复核样例并如实披露局限。若直接把整套个人项目提交到上游，我会要求缩减变更范围。若声称覆盖所有成功调用或把平台分流的指标作为 V1 的效果，我会要求更正。

**补充核验**　后续找到 AWS 2020 年无状态、有日期的官方调度样例。它在 V1 上确实漏报。最终[单规则候选包](review/README.md)补充了这一限制，并在待提交副本中收窄文字描述。原有检测条件保持一致。

## 1. 从维护者的问题出发

| 我会追问的问题 | 判断 |
|---|---|
| 是否已有相同信号？ | [上游 KMS 规则](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/cloud/aws/cloudtrail/aws_kms_import_key_material.yml)处理密钥材料导入与移除。重新检索开放 PR 仍未发现同 API 规则。原有的 Root 和角色规则只能解释身份重叠。 |
| 为什么值得报警？ | 密钥仍处于等待期时，[KMS 已无法用它执行密码操作](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html)。排查应核对审批、密钥 ARN、区域、调用身份与工作负载依赖。保留 medium 和 `attack.impact`，避免断言已造成不可逆破坏。 |
| 成功时字段真的长这样吗？ | [KMS PR #5193](https://github.com/SigmaHQ/sigma/pull/5193#issuecomment-2662806917) 的维护者要求日志例子。[GuardDuty PR #5536](https://github.com/SigmaHQ/sigma/pull/5536#pullrequestreview-3062698813) 明确追问缺失、null 和空字符串。本次重新下载的三个 AWS 成功样例都缺失两个顶层错误字段。显式 null 仅在受控变体中验证。 |
| 同一条规则为何包含两个状态？ | 两个值都证明同一删除调度动作已受理。多区域主密钥等待副本时没有删除日期。[#6123](https://github.com/SigmaHQ/sigma/pull/6123/files) 的更新和删除分开处理。这里同样不混入禁用、取消、最终删除或失败尝试。 |
| 什么会漏掉？ | 没有可查询的 `keyState` 或非空占位错误码时，成功调用也可能不命中。[Panther 的实现](https://github.com/panther-labs/panther-analysis/blob/18dd7fcd821a5f3547f4ac9358e29e9142437f11/rules/aws_cloudtrail_rules/aws_kms_cmk_loss.py) 使用自己的成功判定。两条无状态正例能证明策略分歧，无法确定生产中该格式的发生率。 |
| 日志能否证明异常？ | 合法退役也会触发。冲突或错误拼接可导致误报，见 [D06、H02、H05、H07](compatibility/README.md)。不应将成功受理直接解释为恶意，不应给管理角色做全局白名单。 |
| 正文能否独立复核？ | [#5981 关闭说明](https://github.com/SigmaHQ/sigma/pull/5981#issuecomment-7944503833) 涉及等级、失效引用、模板和长期未回应。草稿保留了[全部模板段落与注释](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/.github/PULL_REQUEST_TEMPLATE.md)，明确列出样例、限制及计分口径。 |

## 2. 先撤掉个人项目的支持文件

将 [SigmaHQ 7e5653f](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/CONTRIBUTING.md) 重新解压，仅放入一份来自 main 的规则。SHA-256 为 `e8df12213efff835327e23a40a843acc765541feb202763c3dbfdea40a205b79`。在临时 Linux 容器中用 Python 3.11.18、PyYAML 6.0.5、yamllint 1.38.0、sigma-cli 4.2.0、pySigma 2.5.0、SigmaHQ validators 0.21.0 按[仓库工作流](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/.github/workflows/sigma-test.yml)执行以下检查。

| 验证 | 结果 |
|---|---|
| `yamllint -s rules/cloud/aws/cloudtrail` | 通过 |
| `python tests/test_logsource.py` | 3/3 通过 |
| `python tests/test_rules.py` | 11/11 通过 |
| `sigma check --fail-on-error --fail-on-issues --validation-config tests/sigma_cli_conf.yml rules*` | 0 错误、0 条件错误、0 问题 |

第一次传输源码时 macOS 归档附加了 `._*` 二进制元数据，YAML 解码失败。剔除附加元数据、确认数量为零后重跑通过。未改动规则。以上为本地 Linux 检查。未运行远端 Actions、Windows EVTX 基线或全库事件回归。

### 当前 AWS 样例与归档差异

从 [ScheduleKeyDeletion](https://docs.aws.amazon.com/kms/latest/developerguide/ct-schedule-key-deletion.html)、[CancelKeyDeletion](https://docs.aws.amazon.com/kms/latest/developerguide/ct-cancel-key-deletion.html)、[DeleteKey](https://docs.aws.amazon.com/kms/latest/developerguide/ct-delete-key.html)、[DescribeKey](https://docs.aws.amazon.com/kms/latest/developerguide/ct-describekey.html)、[DisableKey](https://docs.aws.amazon.com/kms/latest/developerguide/ct-disablekey.html) 五个当前文档页依次提取 JSON。独立回放时，三条调度样例全部匹配，其他五条均未匹配。它们与 TC01–08 同源，不增加主集分母。

按 JSON 内容比较，TC03 的 backingKeys、TC06 的 backingKeys 及相关删除状态细节有变化，TC06、TC08 当前版本在响应中提供了 keyId。无一改变 V1 判断。保留原始归档及哈希，PR 直接链接当前文档。另查阅上游审查中推荐的 [TrailDiscover](https://github.com/adanalvarez/TrailDiscover/tree/dc1e5d948c01870cb5822940e9a11e5b90724760/docs/logExamples) 目录，650 个条目名中未见该操作，不据此推断所有文件内容。

## 3. 故意改坏规则，测试能否发现

在独立 Go 后端环境里，将 V1 每次只改动一项。用 json_matcher v0.0.2 解析逐行完整输出，比较每个样本与原规则的命中差异。表中“能区分”要求至少一条输出发生变化。对于 57 条输入，比较的是与 V1 的差别，这里不把 V1 自身当作全部真值。三条预演用例指 TC21、TC24、TC18，统计采用严格结果，不依赖上游 runner 的计数。

| 变体 | 三条预演及 24 条主集能区分 | 原 57 条中的区分样本举例 | 受控测试 |
|---|---|---|---|
| 删除 eventSource | 否 | D07 | R1 |
| 删除 eventName | 否 | **无** | **R2** |
| 丢弃状态要求 | 否 | P01、P05 | R3、R4 |
| 错把 Enabled 列为成功 | 否 | D04 | R4 |
| 忽略 errorCode | 否 | P03、D10 | R5 |
| 忽略 errorMessage | 否 | P04 | R6 |
| 同时忽略两个错误字段 | 否 | P03、P04 | R5、R6 |
| 只认 PendingDeletion | 是 | TC02、TC24 | 原主集已覆盖 |
| 只认 PendingReplicaDeletion | 是 | TC01、TC21 | 原主集已覆盖 |

**发现一处真正的测试空白。** 原 24 条可区分 2/9 种改动，57 条可区分 8/9 种。删掉 API 名后，即使回放 57 条仍得到相同结果。原先的取消、最终删除记录同时缺少目标状态，删掉 API 名后仍会被状态条件挡住。R2 只把 TC21 的操作改为 `CancelKeyDeletion`，其余成功字段保留，V1 应拒绝这条矛盾输入。该样本用于隔离字段约束，不能称为真实取消日志。

R1–R6 以 [TC21](synthetic/positive/role_minimum.json) 为母本，依次只换来源、换 API、清空响应、改为 Enabled、添加拒绝码、添加拒绝消息。标签 0 表示不应发出高置信成功告警。均为测试约束的本地变体，未纳入历史数据或生产指标。24 条主集加六项控制可发现全部 9 种改动。9/9 衡量这组测试对指定改动的敏感度，不能用作告警准确率。

使用[首轮回放环境](EXPERIMENT.md)并确保 `json_matcher` 在 PATH 内。在本目录运行 `python review_mutations.py` 即可复现 24 条与六项控制检查。脚本不写规则或历史结果。57 条对照另使用 [compatibility.py](compatibility.py) 构造原先输入，在同一 Go 后端比较，需另备四份外部文件。上游对 NO-MATCH 的计数风险详见[上次回归预演](UPSTREAM_REVIEW.md)。

## 4. 需要写明的输入限制

用 TC21 测试，原生嵌套对象命中。顶层两项错误显式为 JSON null 时命中。错误码为空字符串、文本 `Success` 时均未命中。把整条事件放进 `Records` 包装、把子字段改为单个带点的键时均未命中。把 `responseElements` 串行化为 JSON 字符串后，当前 Go 匹配器退出码为 1，报 `invalid operation: int(string)`，混入 NDJSON 还会中断整批。错误必须从零命中中单独统计。该异常是测试后端在错误输入类型下的行为，不代表所有 SIEM 都会报错。

**建议的非阻断审查意见**　可将 `logsource.definition` 写得更便于直接使用规则的人排查缺失数据。以下文字仅作建议，尚未改动 V1。

```yaml
definition: Requires one decoded CloudTrail management event per record, with responseElements.keyState available as a structured field and top-level errorCode and errorMessage preserved when present.
```

**合并边界**　把上述约束、实际 AWS 日志来源、两个待删除状态的必要性和真实失败样本缺口随 PR 传达，我会支持合入 experimental。未核验的模拟负例只支持逻辑检查。后续应优先补充独立脱敏的同 API 拒绝和无状态成功记录。上游只需审查规则文件，本文、审查脚本、平台适配和样本不随本次单文件方案提交。

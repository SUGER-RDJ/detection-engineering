# ScheduleKeyDeletion · 公开日志检索与模拟记录

[测试清单](test_cases.yml) · [来源声明](NOTICE.md) · [Coverage](README.md)

2026-12-28 UTC。目标是识别 AWS KMS 成功受理的删除计划。这里的“成功”只描述 API 结果，无法证明操作者的动机或业务审批情况。

## 公开数据查到了什么

对以下固定版本的 GitHub 归档在内存中解压，对每个文件以忽略大小写的方式检索完整字符串 `ScheduleKeyDeletion`。表中数字是 `eventName` 字符串出现次数，未按事件 ID 去重，不能换算为独立调用量。

| 数据源 | 检查范围 | eventName | 目标字符串 |
|---|---|---:|---:|
| [ArielCyber](https://github.com/ArielCyber/cloud_log_sampling/tree/18d3f248f4def592f4e86152c3fcb54506fbcbf6) | TrainOn/base_a.zip | 16,495 | 0 |
| 同上 | TrainOn/train_labeled_a.zip | 4,216 | 0 |
| 同上 | TestOn/labeled_cloudtrail_a.zip | 24,087 | 0 |
| [Invictus IR](https://github.com/invictus-ir/Sigma-AWS/tree/f0d55993fb575f747cee13069adeaa999c940b14/CloudTrail) | CloudTrail 下 55 个 JSON | 2,900 | 0 |

另外在 GitHub 检索事件名与 `errorCode`、`KMSInvalidStateException`、`pendingWindowInDays`、`AssumedRole` 的组合，并检查 Splunk Attack Data 和 OTRF Security Datasets 的可索引内容。搜索遗漏压缩包、截断字段及未索引文件的可能性依然存在。未发现能核实真实采集背景且适合再发布的同名失败事件。未保存这些无关数据集。

- [ashiato 拒绝样例](https://github.com/donkomura/ashiato/blob/dc34af352d96293c403962b26452cc85757712f0/rules/kms_key_deletion/fixtures/negative/denied_schedule_key_deletion.json) 明确作为反例发布。按 MIT 许可提取一条事件，保留原始字段和上游许可，见 TC17。没有证据证明它来自真实 AWS 账户。
- [Panther KMS 测试](https://github.com/panther-labs/panther-analysis/blob/18dd7fcd821a5f3547f4ac9358e29e9142437f11/rules/aws_cloudtrail_rules/aws_kms_cmk_loss.yml) 提供角色会话、含计划日期但缺少状态的例子。其错误样例针对 DisableKey。只作参考，没有复制数据，也未将它计为计划删除失败。
- [Elastic 1.09 测试样例](https://github.com/elastic/integrations/blob/9d2588c832b85cbfd67430e9d3ba88ec1b8ca385/packages/aws/data_stream/cloudtrail/_dev/test/pipeline/test-schedule-key-deletion-json.log) 展示 7 天请求。已单独回放，未纳入主实验。

## 先定业务结果，再构造日志

目标是判断一次 `ScheduleKeyDeletion` 请求是否被 KMS 接受。已知受理记为 1，已知拒绝记为 0，只有不完整观测且没有独立结果的样本记为 `null`。这三个值来自场景设定，不能倒过来用待评估的检测条件生成标签。[清单](test_cases.yml)逐条保存来源、预期值及 JSON 文件的 SHA-256。TC17 是社区测试数据，TC18–TC26 全部由本项目模拟。

### 共同构造方法

1. **固定事件背景。** 依照 [CloudTrail 记录字段][record]，每个 JSON 文件只放一个管理事件，固定 `eventSource=kms.amazonaws.com`、`eventName=ScheduleKeyDeletion`、`readOnly=false`。保留原始 JSON 的嵌套结构。API 文档中的 `KeyState` 对应[官方日志示例][examples]里的 `responseElements.keyState`。
2. **改变身份和请求。** 根据 [CloudTrail 身份定义][identity]分别模拟 IAM 用户、临时角色会话和根身份。角色使用 STS 会话 ARN 和 `sessionContext.sessionIssuer`，不要求顶层 `userName`。等待期按 [KMS 接口][api]的 7～30 天范围取值或直接省略。身份和天数都不能单独证明请求结果。
3. **显式设置响应。** 在模拟拒绝中写入顶层 `errorCode` 并将 `responseElements` 置为 JSON `null`。在模拟成功中写入待删除状态，省略错误字段。再构造两个结果信息不完整的观测。注意区分缺少字段、显式 `null` 和内容不全的对象。
4. **隔离虚构数据。** 文件放在 `synthetic/`，清单标记 `origin: synthetic`。使用占位账号 `000000000000`、虚构 ARN、[RFC 5737 文档网段](https://www.rfc-editor.org/rfc/rfc5737)中的 `192.0.2.123` 和客户端标记 `synthetic-study/1.0`。所有模拟记录共用时间，事件及密钥标识符随编号变化。禁止用这些特征、目录或样本编号判定成功。没有调用 AWS、使用客户日志或引入任何真实访问凭据。

### 每条样本的依据与假设

| 样本与身份 | 构造的观测 | 依据及需要验证的假设 | 期望 |
|---|---|---|---|
| [TC17](third_party/ashiato/denied.json) IAMUser | 7 天，`AccessDenied`，无响应字段 | [社区用例][ashiato]提取的原始事件。保留 MIT 声明，未证实为实采 | 0 |
| [TC18](synthetic/negative/role_denied.json) AssumedRole | 7 天，角色无权操作，`errorCode=AccessDenied`，响应为 `null` | [KMS 审计说明][logging]支持拒绝场景。错误码拼写参考 TC17。[KMS 通用 API 错误][errors]列出的是 `AccessDeniedException`，不能假设 API 异常名和日志字段一定相同 | 0 |
| [TC19](synthetic/negative/invalid_state.json) IAMUser | 30 天，假定密钥已处于待删除状态，再次请求返回 `KMSInvalidStateException` | [密钥状态表][states]列明这种冲突。此处既有状态属于测试前提，单条错误日志无法证明具体前态 | 0 |
| [TC20](synthetic/negative/not_found.json) AssumedRole | 30 天，假定目标找不到，`NotFoundException` | [接口错误表][api]列明资源未找到。具体的 CloudTrail 编码仍待实采核对 | 0 |
| [TC21](synthetic/positive/role_minimum.json) AssumedRole | 7 天，下限请求成功，`PendingDeletion` | [接口范围][api]与 [Elastic 用例][elastic]支持下限值。本例另设角色身份，假定策略允许该等待期 | 1 |
| [TC22](synthetic/positive/default_wait.json) IAMUser | 从请求移除 `pendingWindowInDays`，响应设为 30 天及 `PendingDeletion` | [接口默认值][api]为 30 天。是否在采集后仍能看出请求省略了参数，需要另验 | 1 |
| [TC23](synthetic/positive/root_maximum.json) Root | 请求显式指定 30 天，返回 `PendingDeletion` | [身份定义][identity]允许 Root。[接口][api]要求相应权限，场景假定调用已获授权，不推断根身份必然成功 | 1 |
| [TC24](synthetic/positive/role_multi_region.json) AssumedRole | 多区域主密钥仍有副本，响应含 `PendingReplicaDeletion`，省略 `deletionDate` | [AWS 多区域样例][examples]支持这组字段。30 天等待期在最后一个副本删除后开始 | 1 |
| [TC25](synthetic/review/missing_outcome.json) AssumedRole | 7 天，仅保留请求，响应与错误字段均缺失 | 模拟采集管道丢字段。[记录规范][record]不能据此确定调用结果。需调取原始事件 | 待判定 |
| [TC26](synthetic/review/date_without_state.json) AssumedRole | 30 天，有响应密钥 ARN 和计划日期，无 `keyState` | 参考 [Panther 测试][panther]的字段组合。日期支持成功假设，但需验证数据管道是否忠实保留原始响应 | 待判定 |

### 实验边界

- TC18 与 TC21 同为角色请求 7 天，适合比较拒绝和受理。TC22 与 TC23 对比省略与显式指定默认天数，同时改变了身份，因此无法单独归因于天数。每个模拟文件都只用于验证字段逻辑，不保证通过完整的 CloudTrail 模式校验。
- TC18–TC20 没有 `errorMessage`，原始 24 条计分记录无法单独验证仅剩错误消息的情况，见[补充实验 P02、P04](EXPERIMENT.md)。[CloudTrail 字段说明][record]指出不同服务的错误字段位置可以不同。[AWS KMS 审计说明][logging]也只保证部分失败调用会被记录。采集链路、错误码、空值及字段位置均需实测。
- TC25 与 TC26 的 `match_count: null` 不参与评分。命中或未命中只能说明策略如何对待信息缺失。已评分的同名失败都有错误码且没有成功状态，已评分的成功则相反。现有标签无法证明增加一个条件能进一步减少实际误报。
- 真实数据补充应优先采用有明确授权的既有脱敏记录，并另核验再发布权、字段映射和独立的结果证据。按[各来源声明](NOTICE.md)分别管理，保留模拟样本身份及原始编号。

[api]: https://docs.aws.amazon.com/kms/latest/APIReference/API_ScheduleKeyDeletion.html
[errors]: https://docs.aws.amazon.com/kms/latest/APIReference/CommonErrors.html
[states]: https://docs.aws.amazon.com/kms/latest/developerguide/key-state.html
[examples]: https://docs.aws.amazon.com/kms/latest/developerguide/ct-schedule-key-deletion.html
[logging]: https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html
[record]: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html
[identity]: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html
[ashiato]: https://github.com/donkomura/ashiato/blob/dc34af352d96293c403962b26452cc85757712f0/rules/kms_key_deletion/fixtures/negative/denied_schedule_key_deletion.json
[panther]: https://github.com/panther-labs/panther-analysis/blob/18dd7fcd821a5f3547f4ac9358e29e9142437f11/rules/aws_cloudtrail_rules/aws_kms_cmk_loss.yml
[elastic]: https://github.com/elastic/integrations/blob/9d2588c832b85cbfd67430e9d3ba88ec1b8ca385/packages/aws/data_stream/cloudtrail/_dev/test/pipeline/test-schedule-key-deletion-json.log

## Evidence summary

No verified, redistributable live failure was identified in the reviewed material. TC17 is a published community fixture. TC18–TC26 are independently written simulations. The full corpus has 24 scored cases (TC01–TC24) and two unscored observations (TC25–TC26). The scored calls to this API always pair an explicit error with no success state or a success state with no explicit error. These cases alone cannot establish whether combining both checks reduces production false positives.

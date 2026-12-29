# AWS KMS ScheduleKeyDeletion · 单规则投稿候选

2026-12-29 UTC · [单文件补丁](aws-kms.patch) · [英文 PR 正文](PR_BODY.md) · [逐条对照](results.csv) · [复现脚本](../review_mutations.py) · [维护者视角评审](../MAINTAINER_REVIEW.md)

**模拟审查意见为支持按 experimental 纳入。** 只解决一个问题，识别 CloudTrail 中有待删除状态证据、且无顶层错误值的 KMS 删除调度。范围不包含取消、永久删除、失败尝试、恶意判定和平台分流。未向上游发送任何内容。

## 1. 证据和边界

- [AWS 调度日志](https://docs.aws.amazon.com/kms/latest/developerguide/ct-schedule-key-deletion.html)提供单区域、多区域及自定义密钥库样例。[KMS 删除机制](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html)说明等待期内密钥就不能在 KMS 中用于加解密，但仍可取消调度。
- [AWS 事件响应指南](https://aws.amazon.com/blogs/security/what-to-do-when-you-suspect-a-security-event-in-your-aws-account/)建议在疑似账户失陷时核查这类调用。[Security Hub KMS.3](https://docs.aws.amazon.com/securityhub/latest/userguide/kms-controls.html#kms-3)检查已排入删除计划的密钥。本规则补充单次 API 的调用者及时间上下文。这些是技术资料和响应指导，不能证明具体攻击归因。
- [上游快照](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/cloud/aws/cloudtrail/aws_kms_import_key_material.yml)中现有相关规则检测密钥材料操作。未找到同 API 的规则，按 **new** 提交。对照基线由本项目从 V1 只保留 `eventSource` 和 `eventName` 得到。它会将同名失败报为成功，不应称为 SigmaHQ 旧规则缺陷。
- 本补丁保留 [V1](../../../../rules/cloud/aws/cloudtrail/aws_cloudtrail_kms_key_scheduled_for_deletion.yml) 的 ID、条件、严重度及 `attack.impact`。为避免过度承诺，明确了 `description` 和 `logsource.definition` 的输入范围。只有 `PendingDeletion`、`PendingReplicaDeletion` 加上顶层 `errorCode`、`errorMessage` 都无值时才告警。实际 null 语义须[按平台核验](../compatibility/README.md)。

## 2. 最适合放在 PR 首页的四个事件

建议先给出 **TC21 与 TC18 的配对结果**，两者同一角色、同一 API、同样七天等待期，密钥和事件标识不同。再展示 TC02 与 E01，分别证明为什么要保留另一个待删除状态，以及当前方案会牺牲什么。英文正文中的普通成功例使用官方 TC01 便于独立核查。

| 案例 | 证据及来源 | 仅服务与 API | 本次规则 | 判断 |
|---|---|---:|---:|---|
| [TC21](../synthetic/positive/role_minimum.json) | 自建角色成功，PendingDeletion | 1 | 1 | 保留成功 |
| [TC18](../synthetic/negative/role_denied.json) | 自建角色拒绝，AccessDenied | 1 | 0 | 消除误报 |
| [TC02](../positive/multi_region.json) | AWS 官方，PendingReplicaDeletion 且无日期 | 1 | 1 | 多区域边界 |
| [E01](https://github.com/awsdocs/aws-kms-developer-guide/blob/7881062c808baa454ae02995d99ea5d4532ce1de/doc_source/ct-schedule-key-deletion.md) | AWS 2020 文档，返回 keyId 与 deletionDate，无状态 | 1 | 0 | 已知漏报 |

E01 按 AWS 文档中的调度响应标为成功示例。它说明过往确有官方样例不含状态，不能推断所有 1.05 事件都如此。没有放宽为仅凭日期自动告警，因为 [H01](../compatibility/README.md) 展示了错误拼接后日期和 ID 也能同时成立的情况。遇到这类旧格式应结合原始响应复核。

### 同一批输入的前后对照

| 固定主集 | TP | FP | TN | FN | 查准率 | 召回率 |
|---|---:|---:|---:|---:|---:|---:|
| 请求基线 | 7 | 4 | 13 | 0 | 63.64% | 7/7 |
| V1 与本补丁 | 7 | 0 | 17 | 0 | 7/7 | 7/7 |

仅限原 24 条。若只看同名调用，7 条成功与 4 条失败，基线 11 条全报，本规则排除了 TC17–20。四条失败为一条社区夹具与三条本地模拟。另做一次**敏感性分析**，只在主集上加 E01，基线为 8 TP、4 FP、13 TN、0 FN，候选为 7 TP、0 FP、17 TN、1 FN，召回从 8/8 降到 7/8。两套分母都保留，均不估计生产误报率。审批通过的退役仍属技术上的成功调用。

## 3. 为什么还需要官方样例之外的证据

AWS 当前三条成功示例足以验证正向字段形态。只用当前成功和邻近 API 示例，漏写错误过滤也可能全绿。官方[回归规范](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/regression_data/README.md)没有规定必须混合若干来源或达到固定样本量。experimental 可先交规则和验证说明，若提交回归文件应关注真实来源、授权和脱敏。

| 补充优先级 | 用途与当前状态 |
|---|---|
| 1. 独立核验过的同 API 失败 | 优先取既有授权审计记录，包含 AccessDenied、KMSInvalidStateException 等，保留错误类型、响应形态和独立调用结果。当前没有可证明实采的拒绝记录。 |
| 2. 现有负例和外部测试夹具 | [TC17](../third_party/ashiato/denied.json) 与 [PathTrace E02](https://github.com/kernelops/PathTrace/blob/96c221e80a60f29333f770d4209eb236818af80e/data/fixtures/detections/PT-D15.negative.json) 分别覆盖 AccessDenied 和 AccessDeniedException。E02 的基线命中、候选排除。[该项目生成器](https://github.com/kernelops/PathTrace/blob/96c221e80a60f29333f770d4209eb236818af80e/tests/unit/detect_cases.py)表明是合成夹具。 |
| 3. 缺状态与成功编码 | [PathTrace E03](https://github.com/kernelops/PathTrace/blob/96c221e80a60f29333f770d4209eb236818af80e/data/fixtures/detections/PT-D15.positive.json) 与 E02 均为响应 null。E03 无顶层错误，符合[该项目谓词](https://github.com/kernelops/PathTrace/blob/96c221e80a60f29333f770d4209eb236818af80e/rules/detections/PT-D15.yml)的正例设定，基线命中、候选排除。本研究没有独立成功证据，保留空标签。另用 E01 和 [Panther、Elastic 对照](../compatibility/README.md)考察历史与映射差异。 |
| 4. 业务误报 | 关联审批记录、资源范围、身份及维护窗口。成功率和恶意识别准确率需要不同的标签。 |

[33 行 CSV](results.csv)分为 24 条 scored、6 条 control、3 条新增外部核查。E01–03 单列，R1–6 是刻意构造的矛盾或缺失记录。[九项反向测试](../MAINTAINER_REVIEW.md)逐项移除条件或替换状态。`request_only` 和 `V1` 是主要对照列，之后各列是故意改错后的输出。`state` 删除整个状态要求，`Enabled` 将该值也加入成功列表，`both_errors` 去掉两项错误检查。条件名列代表删除相应条件。R2 专门防止漏掉 `eventName`。这些记录不作为真实 CloudTrail 样本上传。

## 4. 复现

从 `tests/aws/kms_key_scheduled_deletion` 执行。按[第一轮环境](../EXPERIMENT.md)安装 pySigma 1.5.1、golangexpr 1.0.0 及 json_matcher v0.0.2，确保当前 Python 和 PATH 指向该环境。先运行 `python review_mutations.py` 即可离线核对 24 + 6 条。下列命令追加三个固定版本的外部记录，并对照全部 33 行。脚本先验证文件 SHA-256，E01 取 Markdown 的首个 JSON 代码块，E02–03 取 EventBridge 的 `detail`，不将外部原文写入仓库。

```sh
work=$(mktemp -d)
curl -fsSL 'https://raw.githubusercontent.com/awsdocs/aws-kms-developer-guide/7881062c808baa454ae02995d99ea5d4532ce1de/doc_source/ct-schedule-key-deletion.md' -o "$work/aws-2020.md"
curl -fsSL 'https://raw.githubusercontent.com/kernelops/PathTrace/96c221e80a60f29333f770d4209eb236818af80e/data/fixtures/detections/PT-D15.negative.json' -o "$work/pt-denied.json"
curl -fsSL 'https://raw.githubusercontent.com/kernelops/PathTrace/96c221e80a60f29333f770d4209eb236818af80e/data/fixtures/detections/PT-D15.positive.json' -o "$work/pt-positive.json"
python review_mutations.py "$work" > "$work/replay.csv"
diff -u review/results.csv "$work/replay.csv"
```

脚本用完整匹配行区分 MATCH 和 NO-MATCH。V1 在主集或受控反例出错、故意改坏的版本未被任何控制发现、文件哈希不符均会返回失败。外部差异通过最后的 diff 核对。官方 runner 的计数风险见[预审报告](../UPSTREAM_REVIEW.md)。

## 5. 单文件边界

将 [aws-kms.patch](aws-kms.patch) 应用到独立的 SigmaHQ 工作副本。按[官方模板](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/.github/PULL_REQUEST_TEMPLATE.md)整理的[英文正文](PR_BODY.md)供 PR 描述使用。个人项目的目录、脚本、CSV、模板和补丁文件本身都不进上游 diff。

```sh
git apply --check /path/to/aws-kms.patch
git apply --stat /path/to/aws-kms.patch
git apply /path/to/aws-kms.patch
```

已对 `7e5653f48a85fd2e12f79f2ead7451776e49dce0` 的干净快照执行，新增一个文件、35 行。补丁中规则的 SHA-256 为 `c6a6016c1c15a793a1d4fb37d71dd6e58d2bad55e7533dacf0ad160b2c2f59f2`。与 V1 的 Go 表达式和全部 33 行输出一致。平台优化不包含在内。

最终补丁另在临时 Linux 容器中重新执行[维护者评审第 2 节](../MAINTAINER_REVIEW.md)所列四项检查。Python 3.11.18 下，CloudTrail 目录严格 lint 通过，日志源 3/3，规则结构 11/11，全库 Sigma CLI 为 0 错误、0 条件错误、0 问题。本地另用上游指定的 v2.1.0 JSON Schema 验证通过。尚未执行远端 GitHub Actions。

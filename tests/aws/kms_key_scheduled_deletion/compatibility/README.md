# AWS KMS 计划删除 · Elastic 与 Splunk 兼容性实验

2026-12-29 UTC · [固定的 V1](../../../../rules/cloud/aws/cloudtrail/aws_cloudtrail_kms_key_scheduled_for_deletion.yml) · [首轮实验](../EXPERIMENT.md) · [转换与回放脚本](../compatibility.py) · [Elastic 逐条记录](elastic.csv) · [Splunk 逐条记录](splunk.csv) · [错误原文](elastic-errors.txt)

## 结论

**保留 V1 的成功条件，优先修正字段提取，在平台侧试用分流。** 目标是判断 KMS 是否受理了单次 `ScheduleKeyDeletion`。已批准的退役同样算成功。仅凭本次事件无法判断恶意、工单授权或最终删除。

- 原来的 24 条计分用例中，配置正确的两端都命中 7 条成功、排除 17 条反例。四条同 API 失败均排除。错误的字段路径、保留设置或查询语言能让同一规则漏掉全部 7 条。
- 再加压力用例与厂商样例，共 55 条有期望值。用平台分流后，Elastic 自动告警 15 真、1 假，Splunk 14 真、1 假。加上单独交给人看的线索，两端都能找回 22 条成功中的 20 条，也都会带入 2 条已知反例。另有两条结果未知，始终排除在分母之外。
- 仍会错报 H07。模拟管道丢弃拒绝证据，又拼入同一密钥的成功响应，单条记录的可见结果与成功一致。另有 P06、H04 丢失关键证据。提升这三条的判定可靠性，需要回查可信原始记录。

**English summary.** V1 matched all seven accepted calls and rejected all 17 controls on the original fixtures with compatible mappings. A larger stress test exposed parser differences, missing response states and contradictory evidence. On 55 labeled inputs, the experimental routing queries produced 15 true and one false alert in Elastic, and 14 true and one false alert in Splunk. The separate review queues raised coverage to 20 of 22 expected positives in both systems. Two unlabeled cases stayed outside scoring. Most edge cases are controlled mutations. These numbers do not estimate production precision or recall.

## 1. 哪条查询可以用

| 输入 | 直接转换 | 本次实测可用的路径 |
|---|---|---|
| Elasticsearch 普通对象，叶子为 keyword | [Lucene](elastic.lucene) · [ES\|QL](elastic.esql) | 两者都可查。把生成的 `from *` 限定到目标索引。 |
| Elasticsearch 显式 `nested` 映射 | 直接 Lucene 返回零条，ES\|QL 报错 | 用 [nested Query DSL](elastic-nested.json)，并将顶层错误条件放在父文档。 |
| Elastic AWS 集成 | [映射](elastic-aws.yml) · [Lucene](elastic-aws.lucene) · [原始 ES\|QL，执行报错](elastic-aws.esql) | 保留 `all` 或 `flattened`。可用映射后的 Lucene、[手动提取子字段的 ES\|QL](elastic-aws-extract.esql) 或 [平台分流 ES\|QL](elastic-triage.esql)。 |
| Splunk 已抽取同名字段 | [V1 SPL 条件](splunk.spl) | 在限定来源的基础搜索后加该条件。显式 JSON null 可能会挡住真正成功事件。 |
| Splunk 每条 `_raw` 为独立 JSON 对象 | [显式 spath](splunk-spath.spl) · [json_extract](splunk-json.spl) | 从基础搜索开始，接提取片段，再接 `\| search` 与 V1 条件。也可以直接接 [平台分流 SPL](splunk-triage.spl)，它自行解析原文。 |

[仅增加嵌套错误检查的原生 Lucene](guard-elastic.lucene) · [Elastic AWS Lucene](guard-elastic-aws.lucene) · [SPL](guard-splunk.spl)。前缀 `guard-` 表示实验对照。它们与 `triage` 分流分别计分，后者还改变了错误值处理并核对了密钥标识。

以 Splunk 为例，下列条件由 pySigma 生成。保留整个表达式，避免把 `NOT errorCode=*` 改成只判断错误码不等于某个值。

```spl
eventSource="kms.amazonaws.com" eventName="ScheduleKeyDeletion" (responseElements.keyState IN ("PendingDeletion", "PendingReplicaDeletion")) NOT errorCode=* NOT errorMessage=*
```

Elastic AWS 在保留 flattened 响应时可用下列适配查询。实际运行前应核实数据流名称。

```esql
FROM logs-aws.cloudtrail-*
| WHERE TO_LOWER(event.provider) == "kms.amazonaws.com"
    AND TO_LOWER(event.action) == "schedulekeydeletion"
    AND aws.cloudtrail.error_code IS NULL
    AND aws.cloudtrail.error_message IS NULL
    AND TO_LOWER(FIELD_EXTRACT(aws.cloudtrail.flattened.response_elements, "keyState"))
        IN ("pendingdeletion", "pendingreplicadeletion")
```

两个分流查询输出 `decision`。在下游只将 `alert` 送入自动告警，分别统计 `review` 和 `gap`。若直接把分流查询返回的每一行当告警，实验中的精度结论即失效。部署前为目标来源和时间范围加限定，确认输入已拆开 CloudTrail 的 `Records` 数组。

## 2. 输入与判分

每轮使用 **57 条** 事件。同一输入在每个配置中执行一次，以 `case_id` 关联。重复配置、重复运行和同源变体都不会增加独立样本数。

| 组别 | 数量 | 正 / 负 / 未知 | 用途 |
|---|---:|---:|---|
| TC01–24 · scored | 24 | 7 / 17 / 0 | 固定主集。TC17–20 为同名失败，其余反例为邻近操作。 |
| TC25–26 · review | 2 | 0 / 0 / 2 | 结果缺失、只有日期和标识。只记录去向。 |
| P01–10 · probe | 10 | 6 / 4 / 0 | [首轮字段扰动](../EXPERIMENT.md)，观察遗失、冲突、空值。 |
| D01–10 · diagnostic | 10 | 3 / 7 / 0 | 占位符、错误拼接、长日志。 |
| X01–04 · external | 4 | 3 / 1 / 0 | 厂商测试夹具。仅保留链接、校验值和结论。 |
| H01–07 · challenge | 7 | 3 / 4 / 0 | 在首批 50 条之后增加，专门挑战错误排除与日期回退。 |

[主集清单](../test_cases.yml)及[来源声明](../NOTICE.md)覆盖 16 条 AWS 文档样例、一条社区用例与九条本地模拟。厂商和社区用例没有实采保证。未取得可核验的真实同 API 拒绝日志。P、D、H 为[脚本](../compatibility.py)在内存中修改模拟母本的结果，标签表示**预设的底层调用结果**。H 组参与了改进分流设计，不能充当独立盲测。没有执行真实 KMS 操作。

**计分口径**　主集单独报告。扩展统计包含主集，在 55 条有期望值的样本上计算，共 22 正、33 负。TP 为正确报成功，FP 为把反例报成功，TN 为反例未告警，FN 为正例未告警。查准率为 TP / (TP + FP)，召回率为 TP / (TP + FN)。零告警时查准率无定义。`review` 和 `gap` 都不算自动告警。人工复核覆盖按进入告警或复核的已知正例计算，不假设人工已判断正确。样本具有相关性，且刻意放大异常，无法估计生产告警量、业务误报率或给出可信的总体置信区间。

## 3. 两个引擎的回放结果

### 3.1 主集的兼容性

表中分数为七条正例的命中数。能执行的所有查询均排除了原有 17 条反例。`ERROR` 表示查询规划失败，整组没有预测值。它与正常返回零条的故障有不同的处理方法。

| Elasticsearch 设置 | 状态存在 / 57 | 响应文本存在 / 57 | 原生字段 Lucene | 对应字段 Lucene | 直接 ES\|QL | 适配后 |
|---|---:|---:|---:|---:|---:|---:|
| raw 普通对象 | 26 | — | 7/7 | 7/7 | 7/7 | 7/7 |
| null_value 两个顶层错误占位 | 26 | — | 7/7 | 7/7 | 7/7 | 7/7 |
| nested 子文档 | 26 | — | 0/7 | 0/7 | ERROR | 7/7 |
| all 集成默认值 | 26 | 37 | 0/7 | 7/7 | ERROR | 7/7 |
| flattened | 26 | 0 | 0/7 | 7/7 | ERROR | 7/7 |
| keyword | 0 | 37 | 0/7 | 0/7 | ERROR | 0/7 |
| minimal | 0 | 37 | 0/7 | 0/7 | ERROR | 0/7 |
| none | 0 | 0 | 0/7 | 0/7 | ERROR | 0/7 |
| replay 从保留原文重建 flattened | 26 | 0 | 0/7 | 7/7 | ERROR | 7/7 |

- 普通 JSON 层级默认可通过点路径访问，显式 [nested 映射](https://www.elastic.co/docs/reference/elasticsearch/mapping-reference/nested)会把响应放进独立子文档。表中的 26 来自 [nested 查询](https://www.elastic.co/docs/reference/query-languages/query-dsl/query-dsl-nested-query)内的 exists。在父层直接使用点路径会漏掉全部成功事件。
- [AWS 集成](https://github.com/elastic/integrations/blob/9d2588c832b85cbfd67430e9d3ba88ec1b8ca385/packages/aws/data_stream/cloudtrail/fields/fields.yml)把服务、API、错误与状态写入不同字段。详见 [pySigma 映射表](elastic-aws.yml)。映射后的 Lucene 可在 `flattened` 内按点路径查询。本次版本的 [ES|QL](https://www.elastic.co/docs/reference/query-languages/esql/esql-flattened-fields)需先取根列，再用 `FIELD_EXTRACT` 读取叶子。直接引用带点的子字段触发 [Unknown column](elastic-errors.txt)。raw 与 null_value 的适配列复用 ES|QL，nested 改用 DSL，其他行均使用手写提取式。
- [保留策略](https://github.com/elastic/integrations/blob/9d2588c832b85cbfd67430e9d3ba88ec1b8ca385/packages/aws/data_stream/cloudtrail/manifest.yml)会决定能查到什么。`keyword` 和 `minimal` 有响应文本但没有可用的状态叶子，`none` 两者都没有。该版本按[精简字段清单](https://github.com/elastic/integrations/blob/9d2588c832b85cbfd67430e9d3ba88ec1b8ca385/packages/aws/data_stream/cloudtrail/elasticsearch/ingest_pipeline/default.yml#L2561-L2620)裁剪，`keyState` 不在清单内。管道还对复制到 flattened 的响应长度设限，本次未覆盖超大响应。
- 恢复实验先从上述三个索引的 `_source.event.original` 各取 57 条。三组原文字节内容相同，解析后逐条与输入相符。仅取一份送入全新的 `flattened` 索引，结果与正常采集逐条一致。实际环境必须先确认原文可读，完整 Fleet 流程或保留策略可能已移除原文。没有可回查原文时不能靠改查询恢复已丢失的证据。

| Splunk 模式 | 主集命中 | P07 顶层显式 null | D09 状态靠后 | D10 错误靠后 |
|---|---:|---|---|---|
| 内置 `_json` 索引字段 | 7/7 | 漏报 | 正确 | 正确 |
| `spath` 自动提取 | 7/7 | 漏报 | 漏报 | 误报 |
| `spath` 显式路径 | 7/7 | 漏报 | 正确 | 正确 |
| `json_extract` 原生值 | 7/7 | 正确 | 正确 | 正确 |

D09 和 D10 的索引原文分别为 7,123 和 7,150 个字符。按 1 起算，D09 的 `"keyState"` 始于 7,028，D10 的状态始于 957，错误码始于 7,124。本机 `btool` 确认自动 [spath](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.0/search-commands/spath) 的 `extraction_cutoff=5000`，`_json` 的 `TRUNCATE=10000`。每条原文的 SHA-256 与送入内容一致。显式路径和 JSON 函数均能读取这两条的末尾字段，不能据此推断任意长度都安全。若上游已截断，搜索时换提取命令无法补回数据。

### 3.2 null 实测

在状态满足、其他字段正常时，下表表示 V1 是否告警。`null`、缺失、空串和文本值是不同的输入。[Sigma 规范](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html)把 `null` 定义为独立类型，不能直接把它与字符串放进同一值列表。

| 输入 | Elastic raw | Elastic null_value | AWS all / flattened | Splunk 索引 / 两种 spath | Splunk json_extract |
|---|---:|---:|---:|---:|---:|
| TC21 缺失错误字段 | 1 | 1 | 1 | 1 | 1 |
| P07 两字段为 JSON null | 1 | 0 | 1 | 0 | 1 |
| P08 空错误码 / P10 空错误消息 | 0 | 0 | 1 | 0 | 0 |
| P09 文本 `Success` | 0 | 0 | 0 | 0 | 0 |
| D01 文本 `"null"` | 0 | 0 | 0 | 0 | 0 |
| D02 文本 `"-"` | 0 | 0 | 1 | 0 | 0 |

Elastic 直接转换为 `NOT _exists_` 或 `IS NULL`。[exists](https://www.elastic.co/docs/reference/query-languages/query-dsl/query-dsl-exists-query)以索引值为准，默认显式 null 不建值，空串有值。配置 [null_value](https://www.elastic.co/docs/reference/elasticsearch/mapping-reference/null-value) 为 `__NULL__` 后，显式 null 成为可查询的占位值。AWS [摄取脚本](https://github.com/elastic/integrations/blob/9d2588c832b85cbfd67430e9d3ba88ec1b8ca385/packages/aws/data_stream/cloudtrail/elasticsearch/ingest_pipeline/default.yml#L45-L80)在重命名前清理空串、null、`-` 和 `none`。D02 在该管道上自动告警，Splunk 分流可看到 `-`，故送入复核。

Splunk 中，两种 spath 与原生索引在 P07 上都使 `isnull` 为假，`NOT errorCode=*` 排除了这条成功记录。[json_extract](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.2/evaluation-functions/json-functions)将 JSON null 转成原生空值，同时保留字符串 `"null"`。同一差别也出现在 H03 的响应内错误字段。盲目增加存在性检查会扩大漏报。

## 4. 扩展实验与选择依据

比较相同输入的逐步变化。V1 直接转换，guard 只在原 `selection_no_error` 中再要求 `responseElements.errorCode: null` 和 `responseElements.errorMessage: null`。分流版本执行独立的人工适配查询，核对错误值和密钥标识。以下只统计 `alert`。

| 配置与策略 | TP | FP | TN | FN | 查准率 | 召回率 | 准确率 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Elastic AWS all · V1 映射 Lucene | 15 | 4 | 29 | 7 | 78.95% | 68.18% | 80.00% |
| 同上 · guard | 15 | 2 | 31 | 7 | 88.24% | 68.18% | 83.64% |
| 同上 · 分流 ES\|QL | 15 | 1 | 32 | 7 | **93.75%** | **68.18%** | 85.45% |
| Splunk json_extract · V1 SPL | 12 | 4 | 29 | 10 | 75.00% | 54.55% | 74.55% |
| 同上 · guard | 12 | 2 | 31 | 10 | 85.71% | 54.55% | 78.18% |
| 同上 · 分流 SPL | 14 | 1 | 32 | 8 | **93.33%** | **63.64%** | 83.64% |

其余配置可由 CSV 直接复算。按 TP / FP / TN / FN 排列，普通对象 V1 为 12 / 4 / 29 / 10，`null_value` 为 11 / 4 / 29 / 11。Splunk 索引和显式 spath 的 V1 均为 11 / 4 / 29 / 11，自动 spath 为 10 / 5 / 28 / 12。比较时保持提取方法一致，否则无法区分规则变化和解析变化。

### 哪些变化真的有效

1. **先保证状态可查询。** 两个状态都保留。[AWS 多区域示例](https://docs.aws.amazon.com/kms/latest/developerguide/ct-schedule-key-deletion.html)表明存在副本时主密钥可能返回 `PendingReplicaDeletion` 而没有删除日期。强制要求日期会漏掉 TC02、TC24。[API 参数](https://docs.aws.amazon.com/kms/latest/APIReference/API_ScheduleKeyDeletion.html)也不要求显式填写等待天数。
2. **单独测嵌套错误。** V1 在上表两种输入下均错报 D06、H02、H05、H07。guard 消除前两条，未损失这两种输入下的正确命中。但在 Splunk 索引字段和两种 spath 下，嵌套 JSON null 又挡掉 H03。[CloudTrail 说明](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)允许不同服务在响应内返回错误，并未证实 KMS 会产生这些冲突记录。保留实验对照，暂不把四项 null 条件直接写回通用规则。
3. **区分矛盾与缺失。** 两端分流都用明确的待删除状态、无实质错误值作为自动告警依据。请求和响应密钥标识都存在时，要求响应是 ARN，且请求等于完整 ARN 或其最后一段。H05 标识矛盾进入数据质量队列。H06 缺少请求参数但有成功状态，仍告警。该比较只做一致性检查，不验证整个 ARN 格式或账户归属。
4. **受控处理空值。** Splunk 从 `_raw` 读取 JSON，允许空字符串，恢复 P08、P10。Elastic 已在摄取时清理它们。错误码为文本 `Success`、`null` 或 `-` 且有待删除状态时，若这些值仍可见，只交复核。不可据此对所有 AWS 服务做全局替换。显式拒绝、非空错误消息和可见的响应内错误均阻止自动告警。
5. **无状态日期仅作线索。** 无错误、无状态、请求与响应密钥一致且日期非空并通过占位符过滤时进入复核。它能找回 P05、X03、X04，也会带入 H01。这个条件只排除明显占位符，未验证日期可解析、时间先后或等待期正确性。

### 分流后的逐条去向

| 去向 | Elastic AWS all / flattened | Splunk 原文 JSON |
|---|---|---|
| 自动告警中的真阳性 | TC01–03、TC21–24、P07、P08、P10、D02、D09、X01、H03、H06 | 同左，去掉 D02 |
| 自动误报 | H07 | H07 |
| 复核中的正例 | P05、P09、D01、X03、X04 | 同左，加 D02 |
| 复核中的反例 / 未知 | H01 / TC26 | H01 / TC26 |
| 数据质量缺口 `gap` | P01、P06、D05、D08、H04、H05、TC25 | 相同 |
| 其余 `skip` | 27 条已知反例 | 相同 |

自动漏报是上表复核中的正例再加 P06、H04，共 7 条和 8 条。两端若把复核**全部升级**，计分结果都会变成 TP 20、FP 2、TN 31、FN 2，查准率和召回率均为 90.91%。还会把结果未知的 TC26 推到告警队列。本实验选择保留分层。实际需要人工处理的 `review` 分别为 7 和 8 条，包含 TC26。两端另有 7 条 `gap`，用于排查采集缺失、标识冲突或不完整响应。

P01 是失败丢掉唯一错误，P06 是成功丢掉响应，两者在结果字段上都没有足够信息。H04 的多区域响应连日期也没有。H07 的错误已丢失且拼入的状态、日期和 ID 全部自洽。上述情况应按账户、区域、requestID、密钥 ARN 和时间回查独立原文、调用结果或审计记录。后续取消与当前密钥状态无法单独证明当时的调用结果。

**对 V1 的决定**　保留请求、两种成功状态、两个顶层错误条件和 `experimental` 状态。先验证平台字段与分流，再用经授权、脱敏且有独立结果的失败、老格式成功和正常退役事件复测。只有确认了原始错误位置、空值语义和复核成本，才有依据修改通用条件。业务降噪要核对审批、密钥范围、身份和变更时段，不能全局排除管理员或自动化角色。

## 5. 每个新增输入如何构造

[首轮 P01–10](../EXPERIMENT.md)沿用原母本与标签。[本地模拟声明](../RESEARCH.md)说明身份、资源和时间取值。D、H 中的占位符、填充串和错拼响应是为了测试解析边界，均无 AWS 实采主张。TC18 表示角色被拒，TC21 表示同一角色成功，TC24 表示主密钥等待副本删除。下表的“旧响应”由 TC21 响应删去状态、把 ARN 尾部替换为 TC18 请求的 ID 生成。除注明保留错误码外，模拟错拼时先删除 TC18 唯一的错误码。

| ID | 期望 | 输入变化或出处 | 要检验的问题 |
|---|---:|---|---|
| D01 / D02 | 1 / 1 | TC21 的错误码填文本 `null` / `-` | 占位符是否可见 |
| D03 | 0 | TC18 保留拒绝码，附旧响应 | 日期不应覆盖明确错误 |
| D04 | 0 | 旧响应带 `Enabled` | 其他状态不应走日期回退 |
| D05 | 0 | 直接附 TC21 无状态响应，保留不同 ID | 日期与密钥不一致 |
| D06 | 0 | 旧响应带 `PendingDeletion` 和嵌套 `errorCode=AccessDenied` | 顶层错误检查遗漏冲突 |
| D07 | 0 | TC21 服务改为 `example.invalid` | 同名 API 也必须检查来源 |
| D08 | 0 | 旧响应日期改为 `-` | 占位日期不应进入复核 |
| D09 | 1 | TC21 前置 6,100 个字符的 `additionalEventData.padding` | 状态超出自动提取范围 |
| D10 | 0 | TC18 拼入待删除状态，填充后在末尾恢复拒绝码 | 错误超出自动提取范围 |
| X01 / X02 | 1 / 0 | Elastic [7 天成功](https://github.com/elastic/integrations/blob/9d2588c832b85cbfd67430e9d3ba88ec1b8ca385/packages/aws/data_stream/cloudtrail/_dev/test/pipeline/test-schedule-key-deletion-json.log) / [DisableKey](https://github.com/elastic/integrations/blob/9d2588c832b85cbfd67430e9d3ba88ec1b8ca385/packages/aws/data_stream/cloudtrail/_dev/test/pipeline/test-disable-key-json.log) | 与厂商 1.09 管道样例交叉检查 |
| X03 / X04 | 1 / 1 | [Panther](https://github.com/panther-labs/panther-analysis/blob/18dd7fcd821a5f3547f4ac9358e29e9142437f11/rules/aws_cloudtrail_rules/aws_kms_cmk_loss.yml) 两个同名 `Tests[].Log`，第二条缺 resources | 均为 1.05 格式，日期和密钥存在但无状态。正例依据为厂商 `ExpectedResult`。 |
| H01 | 0 | 只附同密钥旧响应，日期可见 | 反证日期和 ID 足以自动确认成功的假设 |
| H02 | 0 | 旧响应带待删除状态与嵌套错误消息 | 单查嵌套错误码仍不够 |
| H03 | 1 | TC21 响应内两项错误字段显式 null | 新增过滤是否损失成功 |
| H04 | 1 | TC24 删除 keyState | 无日期的多区域调用能否识别 |
| H05 | 0 | 直接附 TC21 完整成功响应，密钥不同 | 有状态也需留意矛盾 |
| H06 | 1 | TC21 请求参数整体置 null | 缺失标识不能一律判失败 |
| H07 | 0 | 同密钥旧响应带待删除状态，无剩余错误 | 自洽的错误拼接能否被发现 |

## 6. 实验过程与复现

### 环境和记录

- 原规则来自 [3058be6](https://github.com/SUGER-RDJ/detection-engineering/commit/3058be6e39934caee7e5b9eab536379c47148995)。先在原环境重跑 [Go 匹配器对照](../compare.py)，确认 [results.csv](../results.csv) 的 SHA-256 未变。两套环境共用 `load_cases()` 校验 26 条原件并生成 P 组，分别加载各自后端。
- 转换使用 Python 3.14.10、PyYAML 6.0.5、pySigma 2.5.0、[Elasticsearch 后端](https://github.com/SigmaHQ/pySigma-backend-elasticsearch) 2.3.0 和 [Splunk 后端](https://github.com/SigmaHQ/pySigma-backend-splunk) 3.3.0。直接调用 Python 后端。Sigma 校验器对 V1、内存 guard 变体及映射均未返回问题。编译成功与查询可执行分别验证。
- Elasticsearch 9.6.0，构建 `652adcbb4f0ec11fa3948fb0a1a1192149dcc5cf`。使用 AWS 集成 8.21.2 的[默认 CloudTrail 摄取管道](https://github.com/elastic/integrations/blob/9d2588c832b85cbfd67430e9d3ba88ec1b8ca385/packages/aws/data_stream/cloudtrail/elasticsearch/ingest_pipeline/default.yml)，136 个顶层处理器。仅为相关字段建立显式映射，`dynamic=false`。未安装完整 Fleet、Kibana 或其他最终处理管道。原生组直接写入对象，AWS 组写入 `message` 与 `_conf.retain`。每轮生成唯一索引前缀，逐索引核对全部 ID。ES|QL 将 `from *` 或数据流模式替换为实验索引，并追加输出列和行数限制。所有组的 `event.kind=pipeline_error` 计数均为零。
- Splunk Enterprise 10.9.0.3，构建 `ea9017c935fa`。将独立 NDJSON 通过 `oneshot` 送入临时实例的 `main`，按本次唯一 source 和 `earliest=0 latest=+1d` 限定。`_json` 设置为 `INDEXED_EXTRACTIONS=json`、`KV_MODE=none`。用 `table case_id _raw` 移除预提取字段，核对原文哈希及七个字段均未残留，再单独提取。自动 spath 前还要移除已有的测试 ID，防止自动抽取产生双值。没有安装 AWS Add-on，无法据此推断生产 `aws:cloudtrail` 的字段别名。
- 中间试跑时，Splunk 不能稳定识别临时查找表，另一次自动提取导致重复 ID。两次均中止并排除。最终改为从相同的已索引原文分别提取。早期摄取出现时间戳超出 128 字符查找范围、沿用上一时间戳或超出允许时间窗的警告。完整性按源和编号核验。未验证真实 `_time`、调度窗口、吞吐或延迟。
- 两个 amd64 容器仅在本机运行，独立网络、无宿主端口映射。两轮完整运行使用不同索引前缀与输入路径，18 个查询、配置及记录文件哈希一致。最后停止并自动回收两台临时容器。未连接生产环境。

### 复现命令

从 [kms_key_scheduled_deletion 目录](../)执行。首次仅转换无需 Docker。外部文件下载到临时目录，按原始字节核对脚本中的 SHA-256，仓库未重新分发原件。若自行下载，请保留末尾换行和原始编码。

```sh
work=$(mktemp -d)
python3 -m venv "$work/venv"
py="$work/venv/bin/python"
"$py" -m pip install PyYAML==6.0.5 pysigma==2.5.0 pysigma-backend-elasticsearch==2.3.0 pysigma-backend-splunk==3.3.0
"$py" compatibility.py

aws=https://raw.githubusercontent.com/elastic/integrations/9d2588c832b85cbfd67430e9d3ba88ec1b8ca385/packages/aws/data_stream/cloudtrail
curl -fsSL "$aws/elasticsearch/ingest_pipeline/default.yml" -o "$work/elastic-cloudtrail.yml"
curl -fsSL "$aws/_dev/test/pipeline/test-schedule-key-deletion-json.log" -o "$work/elastic-schedule.log"
curl -fsSL "$aws/_dev/test/pipeline/test-disable-key-json.log" -o "$work/elastic-disable.log"
curl -fsSL https://raw.githubusercontent.com/panther-labs/panther-analysis/18dd7fcd821a5f3547f4ac9358e29e9142437f11/rules/aws_cloudtrail_rules/aws_kms_cmk_loss.yml -o "$work/panther.yml"
```

容器实验要求 Docker 和足够的内存。只在已阅读并有权同意 [Splunk General Terms](https://www.splunk.com/en_us/legal/splunk-general-terms.html) 及[镜像许可条件](https://github.com/splunk/docker-splunk)后执行 Splunk 启动命令，其中两个参数会明确接受条款。关闭 Elastic 安全功能只适用于本次无网络、无端口暴露的临时实例。不要指向已有实例。

```sh
es=$(docker run -d --rm --network none --platform linux/amd64 -m 2g \
  -e discovery.type=single-node -e xpack.security.enabled=false \
  -e ingest.geoip.downloader.enabled=false -e 'ES_JAVA_OPTS=-Xms768m -Xmx768m' \
  docker.elastic.co/elasticsearch/elasticsearch@sha256:af6b869f3145a0f58406a780a6a212e50f54ab52f7eee94b402790d45858cb17)
spl=$(docker run -d --rm --network none --platform linux/amd64 -m 3g \
  -e "SPLUNK_PASSWORD=$(openssl rand -hex 20)Aa1" \
  -e SPLUNK_START_ARGS=--accept-license \
  -e SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com \
  splunk/splunk@sha256:7a74b769f3c2c740bc2ab9a712612770cf96df3288598cae514e9497420d498c)
```

待下列前两项检查都成功，再执行两个回放命令。脚本会覆盖同名查询、CSV 和错误文件。结束后即使测试失败也应停止本次容器。

```sh
docker exec "$es" curl -fsS http://localhost:9200/_cluster/health
docker exec --user splunk "$spl" sh -c 'curl -kfsS -u "admin:$SPLUNK_PASSWORD" https://127.0.0.1:8089/services/server/info -o /dev/null'

"$py" compatibility.py elastic "$es" "$work"
"$py" compatibility.py splunk "$spl" "$work"
docker stop --timeout 60 "$es" "$spl"
```

### 逐条记录如何复算

[elastic.csv](elastic.csv) 有 9 × 57 = 513 行，[splunk.csv](splunk.csv) 有 4 × 57 = 228 行。每行唯一键为 `mode + id`。`group` 是来源分组，`expected` 留空表示未知，`reference` 仅引用首轮 Go 的 36 项 C 输出。字段存在性列 1 代表 Elastic 的 exists 为真或 Splunk 的 isnull 为假。`response_text` 专指 AWS 集成中的 `aws.cloudtrail.response_elements`。Splunk 的 `state / code / msg / resp_code / resp_msg` 分别为状态、顶层错误码和消息、响应内错误码和消息。

`lucene`、`esql`、`spl` 是对应字段的 V1 查询。`unmapped` 用原生字段名，`adapted` 为第 3 节所列适配，`guard` 为增加两项嵌套错误检查的 Lucene 或 SPL，`triage` 为独立分流。`ERROR` 的原文见[错误文件](elastic-errors.txt)，`n/a` 表示未运行该项。两者都不能当作负例。

在同一目录用 Python 标准库复算各配置。将 `r["expected"] != ""` 改为 `r["group"] == "scored"` 可只看 24 条主集记录。

```python
import csv
from collections import Counter

for engine in ("elastic", "splunk"):
    with open(f"compatibility/{engine}.csv") as f:
        records = list(csv.DictReader(f))
    for mode in dict.fromkeys(r["mode"] for r in records):
        rows = [r for r in records if r["mode"] == mode and r["expected"] != ""]
        assert len(rows) == len({r["id"] for r in rows})
        for field in ("lucene", "unmapped", "esql", "adapted", "spl", "guard", "triage"):
            if field not in rows[0] or any(r[field] in ("ERROR", "n/a") for r in rows):
                continue
            counts = Counter((r["expected"], r[field] in ("1", "alert")) for r in rows)
            print(engine, mode, field, "TP FP TN FN", counts["1", True],
                  counts["0", True], counts["0", False], counts["1", False])
```

| 结果文件 | SHA-256 |
|---|---|
| [首轮 results.csv](../results.csv) | `10c2220411685f7d464940d0f527c559cb1409f5b2e7e63f7122173116b79d07` |
| [elastic.csv](elastic.csv) | `0a1fb674f7778b0a4d796f8ac618e557be2f68e06bd87f277a537a52469881df` |
| [splunk.csv](splunk.csv) | `ce3684394b88a797b642dcf0cb0ca6fabcd6257fe698837daf221460224953b7` |
| [elastic-errors.txt](elastic-errors.txt) | `29408013c1d00e1363e363d299711b942f59e633ba4dd3d4821dd317a895a59c` |

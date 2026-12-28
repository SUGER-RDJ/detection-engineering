# AWS KMS 计划删除 · 三种成功判断策略实验

[规则原文](../../../rules/cloud/aws/cloudtrail/aws_cloudtrail_kms_key_scheduled_for_deletion.yml) · [逐条记录](results.csv) · [重放脚本](compare.py) · [样本构造与依据](RESEARCH.md) · [数据声明](NOTICE.md)

2026-12-28 UTC · CloudTrail 单事件 · 本地实验，未接入生产环境

**结论**　第一版采用 C，面向能够保留原生错误字段并解析嵌套响应的日志管道。每次告警需要同时看到受理证据且没有顶层错误值。24 条已标注样本上 A、B、C 全部正确。选择 C 的依据是优先避免把证据冲突或残缺的请求报为成功，并接受一部分漏报。没有证据证明它在生产中误报率最低。

**English summary.** All three strategies produced 7 true positives and 17 true negatives on the same 24 labeled fixtures. The candidate requires a pending key state and no top-level error values. It rejected conflicting evidence in controlled tests but missed two Panther positives without a state. This study tests acceptance of a scheduling request. Business approval, malicious intent and eventual deletion require separate evidence.

## 1. 一次命中代表什么

检测单次成功安排删除的调用。合法退役也应命中。错误请求、取消计划和实际删除不在本规则范围内。未命中不能直接推导调用失败。计划生效后密钥可能立即无法用于加解密，调查无需等到永久删除。

共同前提是 `eventSource = kms.amazonaws.com` 与 `eventName = ScheduleKeyDeletion`。所有策略都读取同一原始 JSON 对象，不查询标签、文件名、身份、IP 或时间，不跨事件拼接。所有数值为单个事件是否命中。

| 实验 | 在共同前提上增加的条件 | 主要风险 |
|---|---|---|
| 基线 | 无 | 将尝试当成成功 |
| A 错误字段 | 顶层 `errorCode`、`errorMessage` 均缺失或为 JSON null | 错误证据被丢弃时仍会告警 |
| B 响应状态 | `responseElements.keyState` 为 `PendingDeletion` 或 `PendingReplicaDeletion` | 错误与状态冲突时仍会告警，丢状态时漏报 |
| C 组合 | 同时满足 A 和 B | 既依赖状态完整性，也依赖错误字段的表示方式 |

[AWS 的三条样例](https://docs.aws.amazon.com/kms/latest/developerguide/ct-schedule-key-deletion.html)说明多区域主密钥等待副本删除时没有删除日期。不能只检测单一状态，也不要求 `deletionDate`。根据 [KMS API](https://docs.aws.amazon.com/kms/latest/APIReference/API_ScheduleKeyDeletion.html)，等待期可省略并默认取 30 天。根身份、角色、等待期长短、资源名称都不能决定结果。

[CloudTrail 字段说明](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)指出服务之间的错误位置有差异。A 只检查两个顶层字段，不声称覆盖所有嵌套错误。此次 Go 后端将 Sigma 的 `null` 转成 `== nil`，缺失和显式 null 都通过，空字符串及非空文本不通过。字符串比较会转小写。其他后端需要重测。

## 2. 主实验与检测记录

先按 [test_cases.yml](test_cases.yml) 读取固定标签并核对 26 个文件的 SHA-256。把原始 JSON 重序列化为逐行事件，使用 pySigma 将四个条件编译为 Go 表达式，交给 SigmaHQ 的匹配器逐行执行。C 直接编译候选规则，另外三组只去掉对应选择块。结果按清单序号对应，避免 AWS 文档重复使用 eventID 导致样例被合并。仅 `scored` 的 24 行进入下表。

| 策略 | TP 成功命中 | FP 错报成功 | TN 正确排除 | FN 漏掉成功 | 查准率 | 召回率 | 反例误报率 |
|---|---:|---:|---:|---:|---:|---:|---:|
| 基线 | 7 | 4 | 13 | 0 | 7/11 = 63.64% | 7/7 | 4/17 = 23.53% |
| A | 7 | 0 | 17 | 0 | 7/7 | 7/7 | 0/17 |
| B | 7 | 0 | 17 | 0 | 7/7 | 7/7 | 0/17 |
| C | 7 | 0 | 17 | 0 | 7/7 | 7/7 | 0/17 |

- **命中**　TC01–03 为 AWS 文档成功样例，TC21–24 为模拟成功。TC02、TC24 都必须保留。
- **排除**　TC04–16 的 API 不同。真正检验失败识别的只有 TC17–20，来自社区用例和模拟数据，基线在这 4 条上全部误报。若只看同名请求，三种策略均为 7 TP、4 TN。
- **待判定**　TC25 缺少结果，TC26 有日期和密钥标识但无状态。A 均命中，B 和 C 均未命中。没有独立真值，不能算为误报或漏报。
- **样本偏差**　没有经证实的实采失败。现有 7 条正例同时满足 A、B，4 条同名反例同时不满足 A、B。样本设计与规则共享假设，0/17 不能外推到真实告警队列。没有审批标签，无法衡量正常变更造成的业务误报。

## 3. 独立的字段扰动实验

仅复制 TC18（调用被拒）和 TC21（调用成功）到内存，模拟采集、映射或错误拼接造成的观测变化，保留底层请求的假设结果。对照参见 [AWS 字段语义](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html) 与 [SigmaHQ S3 规则](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/cloud/aws/cloudtrail/aws_cloudtrail_bucket_block_public_access_weakened.yml)。后者兼容文本 `Success`，不能据此推断原始 KMS 一定使用该值。下表中的异常组合是设计假设，不代表 AWS 已产生此类事件。

| 记录 | 母本 | 构造变化 | 期望 | A | B | C |
|---|---|---|---:|---:|---:|---:|
| P01 | TC18 | 删除唯一错误码 | 0 | 1 | 0 | 0 |
| P02 | TC18 | 只留下模拟错误消息 | 0 | 0 | 0 | 0 |
| P03 | TC18 | 错误码保留，错误拼入待删除状态 | 0 | 0 | 1 | 0 |
| P04 | TC18 | 只有错误消息，错误拼入待删除状态 | 0 | 0 | 1 | 0 |
| P05 | TC21 | 只移除 keyState，保留日期 | 1 | 1 | 0 | 0 |
| P06 | TC21 | 将完整响应置为 null | 1 | 1 | 0 | 0 |
| P07 | TC21 | 两个错误字段显式置为 null | 1 | 1 | 1 | 1 |
| P08 | TC21 | 用空字符串填充 errorCode | 1 | 0 | 1 | 0 |
| P09 | TC21 | 用文本 Success 填充 errorCode | 1 | 0 | 1 | 0 |
| P10 | TC21 | 用空字符串填充 errorMessage | 1 | 0 | 1 | 0 |

这 10 个场景刻意放大差异，不能算作新增独立采集。A 出现 1 次误报、3 次漏报，B 出现 2 次误报、2 次漏报，C 出现 0 次误报、5 次漏报。C 的命中集合是 A、B 的交集，固定数据上的误报数不会高于任一单项，漏报数也不会更低。此性质不保证查准率必定上升。

P05 与 TC26 的观测很接近，区别在于 P05 知道变换前调用成功，TC26 没有独立结果。因而前者可用于测漏报，后者保持待判定。

## 4. 外部测试用例复核

按下列固定版本读取，Elastic 取单个原始 JSON，Panther 取 YAML 的 `Tests[].Log` 中两个同名调用。以相同的四条编译表达式通过标准输入重放。只记录结果，不再分发外部文件，不计入主实验或 CSV。厂商用例没有实采保证。

| 来源及字段 | 基线 | A | B | C |
|---|---:|---:|---:|---:|
| [Elastic 1.09，7 天成功](https://github.com/elastic/integrations/blob/9d2588c832b85cbfd67430e9d3ba88ec1b8ca385/packages/aws/data_stream/cloudtrail/_dev/test/pipeline/test-schedule-key-deletion-json.log) | 1 | 1 | 1 | 1 |
| [Elastic 1.09，DisableKey](https://github.com/elastic/integrations/blob/9d2588c832b85cbfd67430e9d3ba88ec1b8ca385/packages/aws/data_stream/cloudtrail/_dev/test/pipeline/test-disable-key-json.log) | 0 | 0 | 0 | 0 |
| [Panther 1.05，角色成功](https://github.com/panther-labs/panther-analysis/blob/18dd7fcd821a5f3547f4ac9358e29e9142437f11/rules/aws_cloudtrail_rules/aws_kms_cmk_loss.yml) | 1 | 1 | 0 | 0 |
| [Panther 1.05，角色成功且缺少 resources](https://github.com/panther-labs/panther-analysis/blob/18dd7fcd821a5f3547f4ac9358e29e9142437f11/rules/aws_cloudtrail_rules/aws_kms_cmk_loss.yml) | 1 | 1 | 0 | 0 |

Panther 两条均标注 `ExpectedResult: true`，其响应只有 keyId 和 deletionDate。C 对此形态有明确覆盖缺口，不能将原因归结为角色身份、缺少 resources 或所有 1.05 版本。若目标管道存在此类数据，应先拿原始事件确认日期证据的可靠性，再单独评估兼容条件。

## 5. 使用边界与误报处置

1. **上线前核对字段。** 确认 [Trail 未排除 KMS 管理事件](https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html)。拆开 Records 数组，验证状态为可查询的嵌套字段。若摄取后响应仅存为字符串或改名，先调整解析与映射。用目标平台复测 P07–P10，禁止未经核验把空串或 Success 全局改为 null。
2. **保留未知。** 同名调用缺少状态、错误与状态冲突时，先查原始事件、requestID 和密钥 ARN。规则未命中不等于账户安全。这条规则不会自动生成待复核工单。
3. **区分业务授权。** 命中后按账号、区域、密钥 ARN、调用身份及时间关联工单。只有资源范围、授权身份和维护窗口全部相符时才考虑在下游降低优先级。避免全局排除管理员、自动化角色或合法时间段。后续取消计划不改变当时的受理事实。
4. **验证下一批证据。** 优先从经授权、脱敏的既有审计记录补齐同名拒绝、角色成功和无状态有日期的调用。独立核验 KMS 响应与变更记录，再统计技术误判与业务噪声。当前仅采用 `attack.impact` 战术标签，单次受理无法确认数据已被破坏。

## 6. 复现

本次使用 Python 3.14.10、PyYAML 6.0.5、pySigma 1.5.1、pySigma-backend-golangexpr 1.0.0、Sigma CLI 3.1.0 和 Go 1.26.11。匹配器版本与 [SigmaHQ 回归工作流](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/.github/workflows/regression-tests.yml)一致。未使用生产 SIEM 或全仓 CI。候选规则另经 Sigma 校验器检查，未返回问题。

在此目录运行以下命令。需要 Git、Python 和 Go，依赖仅安装到临时目录。回放会重新生成 [results.csv](results.csv)。

```sh
work=$(mktemp -d)
python3 -m venv "$work/venv"
"$work/venv/bin/python" -m pip install PyYAML==6.0.5 pysigma==1.5.1 pysigma-backend-golangexpr==1.0.0
git clone --depth 1 --branch v0.0.2 https://github.com/SigmaHQ/json_matcher.git "$work/matcher"
(cd "$work/matcher" && git rev-parse HEAD && go build -o "$work/json_matcher" .)
PATH="$work:$PATH" "$work/venv/bin/python" compare.py
```

[匹配器源码](https://github.com/SigmaHQ/json_matcher/tree/3bb3022bbe093cab0edf81d48ee4559548645d72) · [SigmaHQ JSON 测试说明](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/regression_data/README.md)

CSV 每行保留输入编号、来源、预期、字段证据和四个实际输出。1 表示匹配，0 表示未匹配，空白期望只用于 review。probe 的 origin 指向母本。脚本校验清单哈希，按完整匹配行解析输出。正式候选 C 在计分集上有任何不符时脚本返回失败。外部复核需另取上表指定文件。

| 复核文件 | SHA-256 |
|---|---|
| test_cases.yml | `d52cb880355771d069bf48c9eb7924141da7566a48ee533e100b682a9b921fb3` |
| Sigma YAML | `e8df12213efff835327e23a40a843acc765541feb202763c3dbfdea40a205b79` |
| results.csv | `10c2220411685f7d464940d0f527c559cb1409f5b2e7e63f7122173116b79d07` |

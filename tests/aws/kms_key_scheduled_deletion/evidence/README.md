# AWS KMS 删除调度 · 第三轮公开证据与平台回放

2026-12-29 UTC · [逐条检测](results.csv) · [Elastic 实测](elastic.csv) · [新版 ES|QL](elastic-triage.esql) · [输入文件与 SHA-256](sources.txt) · [回放代码](../evidence.py)

**保留通用 V1，更新 Elastic 分流。** 在已解析的单条 CloudTrail 事件上，V1 要求服务、API、两个待删除状态之一和两项顶层错误检查同时成立。对多区域密钥，相关副本共享 key ID。若响应 ARN 指向另一地区，仅比较 ID 会把错配的响应当作成功。新版将这种冲突和接收账户冲突交给人工复核。自动告警精确率从 22/25 提升至 22/23，召回率保持 22/30。两条改善都来自刻意设计的错配测试。

**English summary.** The experimental rule stays unchanged. We replayed 103 inputs, including 33 additional public examples and 10 new synthetic controls. Six unresolved outcomes were excluded. On the same Elastic index, the revised review policy moved two false alerts to review without losing any of the 22 true alerts. One synthetic false alert and eight missed automatic detections remain. No independently verified live failure for this API was found. These results measure this test set only.

## 1. 核查口径与结论

目标是识别 AWS KMS 接受的 `ScheduleKeyDeletion` 请求。经批准的密钥退役同样是检测正例。样本无法测量恶意行为的精确率。五类证据是本项目的优先级划分。[SigmaHQ 回归说明](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/regression_data/README.md)没有以这些分组或特定数量作为 experimental 准入条件。

| 优先级与状态 | 来源、选取方式及证据强度 | 本次结果 |
|---|---|---|
| P0 ① AWS 官方，已复核 | [当前调度日志](https://docs.aws.amazon.com/kms/latest/developerguide/ct-schedule-key-deletion.html)、[2020 版 E01](https://github.com/awsdocs/aws-kms-developer-guide/blob/7881062c808baa454ae02995d99ea5d4532ce1de/doc_source/ct-schedule-key-deletion.md)、三份 2021 年修订、[复制](https://github.com/awsdocs/aws-kms-developer-guide/blob/3447fd9221fcc8ee5589b4c1a513883756729eac/doc_source/ct-replicate-key.md)和[同步](https://github.com/awsdocs/aws-kms-developer-guide/blob/3447fd9221fcc8ee5589b4c1a513883756729eac/doc_source/ct-synchronize-multi-region-key.md) | TC01–03 均命中。2021 年三版共 5 个 JSON 块与原样本完全重复，不加分。E01 无状态，送复核。新增 A01、A02 均排除。 |
| P0 ② 可核验的同名实采失败，**仍缺** | [Stackd](https://github.com/radkawar/stackd/blob/4b9517a24904c144afe7029d3f82842d043b5694/testdata/aws/cloudtrail/service_management_events.json) 的 74 项 `nativeEvents` 中仅取 KMS，按原序编号 S01–23。只读取 event，不使用派生投影。发布者称源自脱敏 LookupEvents。 | 新增 23 条。S03 是 1.11 格式 IAMUser 成功，V1 命中。另 22 条不同 API 均排除，其中 10 条失败。没有一条同名失败。 |
| P1 ① 厂商，已复核 | [Elastic](https://github.com/elastic/integrations/blob/08ed5d13413649b7ea11034e8182cdc30284944c/packages/aws/data_stream/cloudtrail/_dev/test/pipeline/test-schedule-key-deletion-json.log-expected.json) 与 [Panther](https://github.com/panther-labs/panther-analysis/blob/18dd7fcd821a5f3547f4ac9358e29e9142437f11/rules/aws_cloudtrail_rules/aws_kms_cmk_loss.yml) | X01、X02 原件哈希未变。额外检查 X01 的 ECS 原文、服务、操作及状态，未重复计数。X03、X04 沿用厂商预期，缺状态送复核。新增 Panther 第 1、3、5 项均为相邻操作，按本目标记 0。 |
| P1 ② 社区，已扩充 | [PathTrace](https://github.com/kernelops/PathTrace/tree/96c221e80a60f29333f770d4209eb236818af80e/data/fixtures/detections)、[ashiato](https://github.com/donkomura/ashiato/tree/dc34af352d96293c403962b26452cc85757712f0/rules/kms_key_deletion/fixtures)、[EventBridge 示例](https://github.com/nadtakanfuthoem/alerting-scheduled-deletion-kms/blob/7fab2da544ff5dbee312a0b7196ee3a14313c83e/example_event/example-event.json)、[sentinelops](https://github.com/inyunch/sentinelops/blob/b14eef50d18b34b5fa66942f2d8a97c3b5a077ca/tests/replay/splunk/t1486_kms_schedulekeydeletion.json)、[SOC 样例](https://github.com/Amr-Khaled-Ahmed/cloudtrail-soc-triage/blob/724057d86daacdd7e1e3fe3418f92bee89df4435/samples/sample_cloudtrail.json) | TC17、E02 是社区拒绝测试。E03 结果未知。新增 C01–05 中 C01 命中，C05 排除，另外 3 条未知。社区样例没有独立的实采证明。 |
| P1 ③ 自建边界，已完成 | 只在内存中改变[原有模拟样本](../RESEARCH.md)的字段，详见下表 | N01–10 预设 5 正 5 负。原平台查询误报 2 条，新查询自动告警 5 正 0 负，4 条送复核，1 条排除。 |

**来源限制。** S03 的 provenance 是 `historical_owned_resource_correlation`，发布者依据历史资源归属关联，没有保留本次调用可独立比对的源 HTTP 请求 ID。S01、S23 有发布者记录的请求 ID 匹配，分别是 DescribeKey、GenerateDataKey 的 NotFoundException。它们只能支持相邻操作排除。TC17、E02 和 TC18–20 合计 5 条同名失败测试，其中 2 条社区用例、3 条本地模拟，实采同名失败计数始终为 0。优先待补的是有授权、可追溯到同一次调用的拒绝或无效状态原始事件，保留脱敏后的错误位置、响应类型和来源说明。

**检索中的假阳性。** 在 GitHub 用 `ScheduleKeyDeletion` 联合 `eventName`、`eventSource`、`AccessDeniedException`、`KMSInvalidStateException`、`NotFoundException`、`errorCode` 查找 JSON、JSONL、NDJSON、YAML，再核对同一事件。对 [ContextBench 固定快照](https://github.com/yassinelsharkawy/AWS-IAM-ContextBench-Dataset/tree/82fdbfcbd9563c8f70caa5a6e162917c09b3df5a/raw/cloudtrail) 的 534 份 JSON 全量检查，17 份文件含关键词。7,723 个 `events[].raw` 中 IAM 6,754 个、STS 969 个，没有目标事件。未计入样本。公开检索有索引覆盖限制。

**复用边界。** [18 个固定输入](sources.txt)按 SHA-256 校验，文件仅用于临时回放。仓库新增的是来源、方法、分类与统计，没有复制新增第三方原始日志。AWS 归属及原有样本授权见 [NOTICE](../NOTICE.md)。A01 文档末尾多一个逗号，严格解析失败。在摘要校验后仅移除 requestID 前一对象的尾逗号，未改变字段值。E02、E03、C01 校验 [EventBridge 外层](https://docs.aws.amazon.com/eventbridge/latest/ref/events-ref-kms.html)后取 detail。C02 为直接事件，C03 取 Records[13]，C04、C05 取 Records[0]。本实验不测试整份传输封装直接匹配。

## 2. 同一批输入上的对照

以 [review 基线 ed66b01](https://github.com/SUGER-RDJ/detection-engineering/tree/ed66b017692b5809edbd48abfa726cb4c09e20cb) 为起点。57 条原平台输入、3 条已有 E 组、33 条新公开样例、10 条新模拟共 103 条。TC25、TC26、E03、C02、C03、C04 缺独立结果，全部保留空标签。C02、C03 只有日期和 ID，C04 只说明请求。E01 依 AWS 文档场景、X03–04 依厂商预期、C01 和 S03 依公开的完整受理响应判定，这些标签与检测字段相关。模拟样例来自少数共同母本。**97 条可评价测试不能视为 97 次独立实采。**

只将自动告警记作预测正例，复核、缺证和排除均不计命中。精确率为 TP/(TP+FP)，召回率为 TP/(TP+FN)。空标签不进入分母。各列使用相同的 30 条正例与 67 条负例。

| 输入与策略 | TP | FP | TN | FN | 精确率 | 召回率 |
|---|---:|---:|---:|---:|---:|---:|
| Go 仅服务和 API | 30 | 24 | 43 | 0 | 55.56% | 100% |
| Go 服务和 API 加顶层无错误 | 24 | 12 | 55 | 6 | 66.67% | 80% |
| Go 通用 V1 | 18 | 7 | 60 | 12 | 72.00% | 60% |
| 本地参考分流，加日期兜底自动告警 | 25 | 2 | 65 | 5 | 92.59% | 83.33% |
| 本地参考分流，对所有 ARN 强制区域一致 | 20 | 1 | 66 | 10 | 95.24% | 66.67% |
| 本地参考分流，仅对 MRK 检查区域 | 21 | 1 | 66 | 9 | 95.45% | 70% |
| Elastic 映射后 V1 Lucene | 22 | 8 | 59 | 8 | 73.33% | 73.33% |
| Elastic 上轮 ES\|QL | 22 | 3 | 64 | 8 | 88.00% | 73.33% |
| **Elastic 本轮 ES\|QL** | **22** | **1** | **66** | **8** | **95.65%** | **73.33%** |

前三行用 pySigma 编译后由 [SigmaHQ json_matcher](https://github.com/SigmaHQ/json_matcher/tree/3bb3022bbe093cab0edf81d48ee4559548645d72) 执行，逐行核验行号和完整 MATCH 或 NO-MATCH。中间三行是在 Go 选出目标调用后执行的 Python 策略对照。最后三行是真实 Elastic 同一索引实测。**同平台前后改进只比较最后两行。** 该版本的 [Elastic 管道](https://github.com/elastic/integrations/blob/9d2588c832b85cbfd67430e9d3ba88ec1b8ca385/packages/aws/data_stream/cloudtrail/elasticsearch/ingest_pipeline/default.yml)会清理占位值。D02 的文本 `-` 被清除，本地参考送复核，Elastic 告警。其余 102 条的新分流一致。新查询没有在 Splunk 上执行，[上一轮结果](../compatibility/README.md)只适用于原查询。

| 分组 | 可评价 / 未知 | 上轮 Elastic TP / FP / TN / FN | 新版 Elastic TP / FP / TN / FN |
|---|---:|---:|---:|
| 原平台 57 条 | 55 / 2 | 15 / 1 / 32 / 7 | 15 / 1 / 32 / 7 |
| E01–03 | 2 / 1 | 0 / 0 / 1 / 1 | 0 / 0 / 1 / 1 |
| 新公开 33 条 | 30 / 3 | 2 / 0 / 28 / 0 | 2 / 0 / 28 / 0 |
| 新模拟 10 条 | 10 / 0 | 5 / 2 / 3 / 0 | 5 / 0 / 5 / 0 |

原 24 条是 57 条的子集。仅服务与 API 有 4 次失败误报，V1 和前后两版 ES|QL 都得到 7 TP、17 TN。原 57 条的输入与历史留存版本一致，Elastic 映射命中和旧分流也与上轮逐条一致。[六条隔离控制及九项变异](../review/README.md)单独重跑，结果与原文件逐字节一致，没有重复计数。

## 3. 为什么这样调整

1. [多区域密钥共享 key ID](https://docs.aws.amazon.com/kms/latest/developerguide/multi-region-keys-overview.html)。当请求是完整 ARN，仍比对全串。若为裸 ID，除 ID 匹配外，遇到 MRK 响应区域与事件区域冲突，或 ARN 账户与接收账户冲突时转复核。比较接收账户，不拿调用者账户代替。没有完整上下文时保留原有状态判定。生产使用需先确认脱敏后字段仍可关联。
2. [AWS 当前首例](https://docs.aws.amazon.com/kms/latest/developerguide/ct-schedule-key-deletion.html)的事件区域是 us-east-1，响应 ARN 在 us-west-2。无差别硬过滤会额外漏掉 TC01，未减少误报。这可能源于示例编排，不能据此认定生产中跨区错配是正常行为。多区域主密钥有副本时可进入 [PendingReplicaDeletion](https://docs.aws.amazon.com/kms/latest/APIReference/API_ScheduleKeyDeletion.html) 且无日期，不能要求所有成功都有日期。
3. [CloudTrail 字段说明](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)允许服务把错误放在响应内。平台保留嵌套错误检查，顶层和响应内的非空错误会抑制成功告警。占位码单独复核。原始输入假定字段按既定类型解析。D06、H02 是抗错测试，不能据此断言 KMS 实际会同时返回错误与待删除状态。
4. 放宽到缺状态且 ID 一致、有日期、无错误的自动告警，本地可多找回 P05、X03、X04、E01，也把 H01 误报，并对 3 条未知结果发出告警。重视精确率时保留复核通道。如果复核能力不足或漏报成本更高，选择可能不同。未在真实业务分布上优化。
5. 新版共 23 条自动告警、15 条复核、8 条缺证、57 条排除。复核从 11 增到 15，N01、N02 从告警转入，H05、N03 从缺证转入。15 条含 6 正、6 负、3 未知。**剩余 1 次误报 H07** 是同一密钥拼入完整成功响应，且错误码丢失。仅凭这些字段无法可靠消除。**8 次漏报**中 P05、P09、D01、X03、X04、E01 在复核队列，P06、H04 缺少足够响应。人工确认前不能把 28/30 当自动召回。复核应回查同一请求的原始事件和标识，稍后的密钥状态可能已因取消操作改变。

## 4. 模拟对照与构造依据

依据 [KMS 请求及响应](https://docs.aws.amazon.com/kms/latest/APIReference/API_ScheduleKeyDeletion.html)、[多区域语义](https://docs.aws.amazon.com/kms/latest/developerguide/multi-region-keys-overview.html)与 [CloudTrail 字段说明](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)。N 组是人为构造的下游拼接、缺值和类型呈现测试。负例先取 TC18 的已拒绝设定，去掉其错误码后换入 TC24 的请求参数和响应，再作下列改动。正例保持 TC21 或 TC24 的成功设定。未调用 AWS。

| ID | 假设及变换 | 标签 | Elastic 旧 → 新 |
|---|---|---:|---|
| N01 | 裸 MRK ID 相同，响应 ARN 换成另一区域 | 0 | 告警 → 复核 |
| N02 | 裸 MRK ID 相同，响应 ARN 换成另一账户 | 0 | 告警 → 复核 |
| N03 | 请求给完整 ARN，响应 ARN 换区 | 0 | 缺证 → 复核 |
| N04 | TC24 请求改为同一完整 ARN | 1 | 告警 → 告警 |
| N05 | TC24 同时更换事件和响应区域，模拟同 ID 的另一个区域 | 1 | 告警 → 告警 |
| N06 | TC21 响应只留待删除状态 | 1 | 告警 → 告警 |
| N07 | TC24 顶层两个错误字段均为空字符串 | 1 | 告警 → 告警 |
| N08 | 失败拼接后错误码被覆盖为文本 Success | 0 | 复核 → 复核 |
| N09 | 失败拼接后顶层空串，响应内仍有拒绝消息 | 0 | 排除 → 排除 |
| N10 | TC24 响应内两项错误均为 JSON null | 1 | 告警 → 告警 |

## 5. 复现

从 `tests/aws/kms_key_scheduled_deletion` 执行。沿用[第一轮工具链](../EXPERIMENT.md)，Python 3.14.10、PyYAML 6.0.5、pySigma 1.5.1、Go 后端 1.0.0、json_matcher v0.0.2。ES 9.6.0 使用上轮已转换的 Lucene 和同一 AWS 管道，开启 flattened 留存，显式映射 cloud.region 与 aws.cloudtrail.recipient_account_id。两次最终回放各建独立索引，103 个 ID 全部入库，pipeline_error 为 0，输出逐字节一致。未安装完整 Fleet。

```sh
set -eu
work=$(mktemp -d)
python3 -m venv "$work/venv"
py="$work/venv/bin/python"
"$py" -m pip install PyYAML==6.0.5 pysigma==1.5.1 pysigma-backend-golangexpr==1.0.0
git clone --depth 1 --branch v0.0.2 https://github.com/SigmaHQ/json_matcher.git "$work/matcher"
(cd "$work/matcher" && go build -o "$work/json_matcher" .)
export PATH="$work:$PATH"
while read -r digest name url
do
  curl -fsSL --retry 3 "$url" -o "$work/$name"
done < evidence/sources.txt
"$py" evidence.py "$work" > "$work/results.csv"
cmp "$work/results.csv" evidence/results.csv
"$py" review_mutations.py "$work" > "$work/review.csv"
cmp "$work/review.csv" review/results.csv
```

以下仅用于隔离的临时容器，不开放端口。摄取与查询均在容器内完成。脚本会校验管道摘要。

```sh
aws=https://raw.githubusercontent.com/elastic/integrations/9d2588c832b85cbfd67430e9d3ba88ec1b8ca385/packages/aws/data_stream/cloudtrail
curl -fsSL --retry 3 "$aws/elasticsearch/ingest_pipeline/default.yml" -o "$work/elastic-cloudtrail.yml"
es=$(docker run -d --rm --network none --platform linux/amd64 -m 2g -e discovery.type=single-node -e xpack.security.enabled=false -e ingest.geoip.downloader.enabled=false -e 'ES_JAVA_OPTS=-Xms768m -Xmx768m' docker.elastic.co/elasticsearch/elasticsearch@sha256:af6b869f3145a0f58406a780a6a212e50f54ab52f7eee94b402790d45858cb17)
trap 'docker stop "$es" >/dev/null' EXIT
docker exec "$es" curl -fsS --retry 60 --retry-connrefused --retry-delay 3 http://localhost:9200/_cluster/health
"$py" evidence.py "$work" "$es" > "$work/elastic.csv"
cmp "$work/elastic.csv" evidence/elastic.csv
docker stop "$es"
trap - EXIT
```

ContextBench 检索可独立复现。逐个读取归档内 JSON，无需解压到项目。

```sh
curl -fsSL --retry 3 https://codeload.github.com/yassinelsharkawy/AWS-IAM-ContextBench-Dataset/tar.gz/82fdbfcbd9563c8f70caa5a6e162917c09b3df5a -o "$work/context.tgz"
"$py" - "$work/context.tgz" <<'PY'
from collections import Counter
import json, sys, tarfile
files = mentions = targets = 0
services = Counter()
with tarfile.open(sys.argv[1]) as archive:
    for entry in archive:
        if "/raw/cloudtrail/" not in entry.name or not entry.name.endswith(".json"):
            continue
        data = archive.extractfile(entry).read()
        files += 1
        mentions += b"ScheduleKeyDeletion" in data
        for item in json.loads(data)["events"]:
            event = item["raw"]
            services[event["eventSource"]] += 1
            targets += event["eventName"] == "ScheduleKeyDeletion"
print(files, mentions, services, targets)
PY
```

**投稿范围。** 只建议提交[单规则补丁](../review/aws-kms.patch)。可用 TC02 说明无日期成功，S03 说明另一种来源的成功形态，TC17 或 E02 说明社区拒绝对照，E01 说明历史漏报。保留来源分级。平台查询、实验数据和模拟日志留在本项目。

# AWS KMS 密钥删除与 CloudTrail 日志入门

[English](en.md) · [项目首页](../../README.md)

**一把密钥还有 30 天才会删除，今天的业务就可能受影响吗？** 会。理解这点的关键，是分清密钥何时停止工作、何时被永久删除，以及日志能证明哪一步已经发生。

## 1. AWS KMS 怎样保护数据

AWS Key Management Service（KMS）用于创建和管理加密密钥，并控制哪些身份可以使用密钥、执行哪些操作。KMS 密钥是 AWS 中的一项资源。它的 ID 或 ARN（Amazon Resource Name）用来标识这把密钥，知道标识符并不会获得解密权限。

以使用 KMS 加密的 Amazon S3 对象为例。采用信封加密时，数据密钥加密文件内容，KMS 密钥再加密数据密钥。读取文件时，如果服务需要调用 KMS 解密数据密钥，而对应的 KMS 密钥已无法使用，读取就可能失败。文件本身仍然存在。

因此，判断业务影响要先查哪些资源依赖这把密钥。单条密钥管理日志无法证明文件已经丢失或业务已经中断。

## 2. 客户管理密钥的删除生命周期

以下从一把处于 `Enabled`（已启用）状态的客户管理密钥讲起。表中列出不同条件下的结果。

| 操作或条件 | 结果 | 对使用者的影响 |
|---|---|---|
| 成功调用 `ScheduleKeyDeletion`，无需等待副本 | `PendingDeletion` | 删除等待期开始，密钥已不能用于加解密 |
| 为仍有副本的多区域主密钥安排删除 | `PendingReplicaDeletion` | 主密钥已不能用于加解密，等待期尚未开始 |
| 最后一个副本被实际删除 | 主密钥进入 `PendingDeletion` | 此时才开始计算主密钥的等待期 |
| 在永久删除前成功调用 `CancelKeyDeletion` | `Disabled` | 已取消计划，密钥仍不可用 |
| 取消后成功调用 `EnableKey` | `Enabled` | 有权限的调用方可再次使用密钥 |
| 未取消，KMS 完成删除 | CloudTrail 记录 `DeleteKey` | 该 KMS 密钥无法恢复 |

可以指定 **7～30 天**的等待期，省略时默认为 30 天。实际等待期最多可能比指定值长 24 小时。对于仍有副本的多区域主密钥，等待副本删除的时间另计。判断预计删除时间时，优先查看 KMS 返回的 `deletionDate`，不要直接把天数加到请求时间上。

## 3. 如何读 AWS CloudTrail 日志

CloudTrail 记录 AWS 账户中的 API 活动。先确认采集配置，因为跟踪（trail）可以排除 KMS 事件。下例摘自 [AWS 官方第二条样例](https://docs.aws.amazon.com/kms/latest/developerguide/ct-schedule-key-deletion.html)，仅保留与问题有关的字段。

```json
{
  "eventTime": "2021-10-28T17:59:05Z",
  "userIdentity": { "type": "IAMUser", "userName": "Alice" },
  "eventSource": "kms.amazonaws.com",
  "eventName": "ScheduleKeyDeletion",
  "awsRegion": "us-west-2",
  "requestParameters": {
    "keyId": "mrk-1234abcd12ab34cd56ef1234567890ab",
    "pendingWindowInDays": 30
  },
  "responseElements": {
    "keyState": "PendingReplicaDeletion",
    "pendingWindowInDays": 30
  }
}
```

### 按四个问题阅读

1. **谁在何时操作？** `userIdentity` 显示调用身份为 IAM 用户 Alice。时间末尾的 `Z` 表示 UTC。实际调查还要核对账号和身份 ARN，角色会话可能没有 `userName`。
2. **请求了什么？** `eventSource` 和 `eventName` 表明调用了 KMS 的计划删除接口。只读到这里，还不知道请求是否成功。
3. **目标和参数是什么？** `requestParameters.keyId` 标识目标密钥，`pendingWindowInDays` 表示请求的等待天数。完整日志中的 `sourceIPAddress` 和 `userAgent` 可帮助调查调用来源。
4. **服务确认了什么？** `responseElements.keyState` 说明主密钥已在等待副本删除。若看到 `errorCode` 或 `errorMessage`，先核实失败原因。若响应和错误信息都缺失，应保留“结果未知”的判断。

**自测：日志里没有 `deletionDate`，能认定操作失败吗？**

不能。这里的 `PendingReplicaDeletion` 已经证明计划生效，但 30 天的等待期还没有开始。要判断操作是否获得业务授权，需要核对变更记录。要确定后续是否撤销或完成删除，需要按同一密钥追查后续事件。

## AWS 官方资料

- [AWS Key Management Service](https://docs.aws.amazon.com/kms/latest/developerguide/overview.html)
- [Deleting AWS KMS keys](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html)
- [ScheduleKeyDeletion](https://docs.aws.amazon.com/kms/latest/APIReference/API_ScheduleKeyDeletion.html) · [CancelKeyDeletion](https://docs.aws.amazon.com/kms/latest/APIReference/API_CancelKeyDeletion.html)
- [AWS KMS and CloudTrail](https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html) · [ScheduleKeyDeletion examples](https://docs.aws.amazon.com/kms/latest/developerguide/ct-schedule-key-deletion.html) · [DeleteKey](https://docs.aws.amazon.com/kms/latest/developerguide/ct-delete-key.html)

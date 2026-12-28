# AWS KMS key deletion and CloudTrail logs

[简体中文](zh-CN.md) · [Project home](../../README.md)

**Can a key scheduled for deletion in 30 days affect a workload today?** Yes. To understand why, separate three questions. When does the key stop working? When does deletion become permanent? Which step does the log confirm?

## 1. How AWS KMS protects data

AWS Key Management Service (KMS) lets you create and manage cryptographic keys and control who can use them for specific operations. A KMS key is an AWS resource. Its key ID or Amazon Resource Name (ARN) identifies it. Knowing that identifier grants no permission to decrypt data.

Consider an Amazon S3 object protected by KMS. With envelope encryption, a data key encrypts the file contents, and a KMS key encrypts the data key. If S3 needs KMS to decrypt the data key during a read and the KMS key is unavailable, the read may fail even though the file still exists.

To assess impact, identify the resources that depend on the key. A single key management event cannot establish data loss or a service outage.

## 2. Deletion lifecycle of a customer managed key

Start with a customer managed key in the `Enabled` state. Each row describes a possible transition.

| Action or condition | Result | Effect on callers |
|---|---|---|
| `ScheduleKeyDeletion` succeeds with no replicas to wait for | `PendingDeletion` | The waiting period starts. The key is unavailable for cryptographic operations. |
| Deletion is scheduled for a multi-Region primary key with replicas | `PendingReplicaDeletion` | The primary key is unavailable for cryptographic operations. Its waiting period has yet to start. |
| KMS finishes deleting the last replica | The primary key enters `PendingDeletion` | The waiting period for the primary key starts now. |
| `CancelKeyDeletion` succeeds before permanent deletion | `Disabled` | The schedule is canceled. The key remains unavailable. |
| `EnableKey` succeeds after cancellation | `Enabled` | Authorized callers can use the key again. |
| KMS completes deletion without a cancellation | CloudTrail records `DeleteKey` | The KMS key cannot be recovered. |

The requested waiting period is **7 to 30 days**, with a default of 30 days. The actual wait can be up to 24 hours longer. A multi-Region primary key may spend additional time waiting for replicas to be deleted. Use the `deletionDate` returned by KMS when available. Adding the requested number of days to the request time can give a misleading deadline.

## 3. Reading an AWS CloudTrail event

CloudTrail records API activity in an AWS account. Check collection settings first because a trail can exclude KMS events. This excerpt keeps the relevant fields from the [second AWS example](https://docs.aws.amazon.com/kms/latest/developerguide/ct-schedule-key-deletion.html).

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

### Four questions to ask

1. **Who called the API, and when?** The `userIdentity` object identifies the caller as IAM user Alice. The trailing `Z` means UTC. In an investigation, check the account and identity ARN too. Role sessions may lack a `userName`.
2. **What did the caller request?** The `eventSource` and `eventName` fields identify a KMS request to schedule deletion. These fields alone cannot establish success.
3. **Which key and settings did the caller specify?** The target is in `requestParameters.keyId`. The requested wait is in `pendingWindowInDays`. In the full event, `sourceIPAddress` and `userAgent` provide clues about the origin of the call.
4. **What did the service confirm?** The value of `responseElements.keyState` shows that the primary key is waiting for replica deletion. If `errorCode` or `errorMessage` appears, investigate the error. If both the response and error information are missing, leave the outcome unresolved.

**Knowledge check. Does a missing `deletionDate` mean that the request failed?**

No. Here, `PendingReplicaDeletion` confirms that scheduling succeeded, but the 30-day waiting period has yet to begin. Check change records to establish business approval. Follow later events for the same key to determine whether the schedule was canceled or deletion completed.

## AWS references

- [AWS Key Management Service](https://docs.aws.amazon.com/kms/latest/developerguide/overview.html)
- [Deleting AWS KMS keys](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html)
- [ScheduleKeyDeletion](https://docs.aws.amazon.com/kms/latest/APIReference/API_ScheduleKeyDeletion.html) · [CancelKeyDeletion](https://docs.aws.amazon.com/kms/latest/APIReference/API_CancelKeyDeletion.html)
- [AWS KMS and CloudTrail](https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html) · [ScheduleKeyDeletion examples](https://docs.aws.amazon.com/kms/latest/developerguide/ct-schedule-key-deletion.html) · [DeleteKey](https://docs.aws.amazon.com/kms/latest/developerguide/ct-delete-key.html)

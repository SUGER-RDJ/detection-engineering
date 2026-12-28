# Detection Engineering

This project explores how to turn security questions into Sigma rules that other analysts can test and review. Each study will document the log evidence, expected matches, benign activity that may trigger an alert, and limits of the detection.

The first study compares three ways to identify successful AWS KMS key deletion scheduling in CloudTrail. The [experimental rule](rules/cloud/aws/cloudtrail/aws_cloudtrail_kms_key_scheduled_for_deletion.yml) requires a pending state and no top-level error values. It missed two external test cases without a key state. See the [experiment report](tests/aws/kms_key_scheduled_deletion/EXPERIMENT.md) and [per-event results](tests/aws/kms_key_scheduled_deletion/results.csv).

## Study notes

AWS KMS key deletion and CloudTrail logs · [English](docs/aws-kms/en.md) · [简体中文](docs/aws-kms/zh-CN.md)

## Test data

[AWS KMS deletion scheduling](tests/aws/kms_key_scheduled_deletion/README.md) includes 16 AWS examples, one community fixture and nine simulations. [Research notes](tests/aws/kms_key_scheduled_deletion/RESEARCH.md) explain how the samples were selected and which outcomes remain uncertain.

# Detection Engineering

This project explores how to turn security questions into Sigma rules that other analysts can test and review. Each study will document the log evidence, expected matches, benign activity that may trigger an alert, and limits of the detection.

The first study asks how analysts can use AWS CloudTrail to identify when someone successfully schedules an AWS KMS key for deletion. The goal is to give responders time to investigate before the key is permanently deleted. The study will distinguish a successful request from a denied request, a cancellation, and the eventual deletion of the key.

## Study notes

AWS KMS key deletion and CloudTrail logs · [English](docs/aws-kms/en.md) · [简体中文](docs/aws-kms/zh-CN.md)

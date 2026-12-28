# Source and reuse notice

## AWS documentation (TC01–TC16)

This section applies only to the 16 AWS documentation examples in `positive/` and `negative/` listed in [test_cases.yml](test_cases.yml).

Copyright 2017 Amazon.com, Inc. or its affiliates. All Rights Reserved.

Source: Amazon Web Services, *AWS Key Management Service Developer Guide*, [archived snapshot](https://github.com/awsdocs/aws-kms-developer-guide/tree/3447fd9221fcc8ee5589b4c1a513883756729eac/doc_source) at `3447fd9221fcc8ee5589b4c1a513883756729eac`. See the [per-event links](README.md#source-index) and upstream [license summary](https://github.com/awsdocs/aws-kms-developer-guide/blob/3447fd9221fcc8ee5589b4c1a513883756729eac/LICENSE-SUMMARY).

The documentation is licensed under [Creative Commons Attribution-ShareAlike 4.0 International](https://creativecommons.org/licenses/by-sa/4.0/) ([upstream license and warranty disclaimer](https://github.com/awsdocs/aws-kms-developer-guide/blob/3447fd9221fcc8ee5589b4c1a513883756729eac/LICENSE)). We treat the event examples as documentation and share any adaptations of that documentation under the same license. Preserve credit, the license link and change notices when sharing. AWS has not endorsed this project.

Changes: extracted JSON blocks from Markdown, omitted surrounding prose, normalized whitespace and filenames, and added independent labels in a separate manifest. No event field or value was changed. Examples are illustrative and are not evidence of activity in a customer account.

The publisher separately licenses sample code under its [modified MIT terms](https://github.com/awsdocs/aws-kms-developer-guide/blob/3447fd9221fcc8ee5589b4c1a513883756729eac/LICENSE-SAMPLECODE). The original notice is retained below in case a snippet qualifies as sample code. These terms do not grant a choice of licenses for the entire repository. No Elastic data files are included.

```text
Copyright 2017 Amazon.com, Inc. or its affiliates. All Rights Reserved.

Permission is hereby granted, free of charge, to any person obtaining a copy of this
software and associated documentation files (the "Software"), to deal in the Software
without restriction, including without limitation the rights to use, copy, modify,
merge, publish, distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED,
INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT
HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

## Third-party test fixture (TC17)

[`third_party/ashiato/denied.json`](third_party/ashiato/denied.json) comes from [donkomura/ashiato](https://github.com/donkomura/ashiato/blob/dc34af352d96293c403962b26452cc85757712f0/rules/kms_key_deletion/fixtures/negative/denied_schedule_key_deletion.json). We extracted `Records[0]` and reformatted JSON without changing field values. No live capture is claimed. The [upstream license](https://github.com/donkomura/ashiato/blob/dc34af352d96293c403962b26452cc85757712f0/LICENSE) follows.

```text
MIT License

Copyright (c) 2026 Kazuki Obata

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Locally authored simulations (TC18–TC26)

All files under `synthetic/` are fictional test inputs based on documented API semantics. They contain no customer telemetry. See [design and limitations](RESEARCH.md). The upstream notices above apply only to their respective files.

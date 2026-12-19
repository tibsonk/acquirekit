# Third-party licenses

Runtime dependencies of AcquireKit and their licenses. Dev, deploy and docs
extras are not listed. Generated with:

```
pip install boto3 botocore pydantic rich jinja2 networkx pip-licenses
pip-licenses --format=markdown --with-urls --order=name \
  --ignore-packages pip-licenses prettytable wcwidth tomli pip setuptools
```

Regenerate it when `pyproject.toml` dependencies change.

| Name              | Version | License                                     | URL                                                      |
|-------------------|---------|---------------------------------------------|----------------------------------------------------------|
| Jinja2            | 3.1.6   | BSD License                                 | https://github.com/pallets/jinja/                        |
| MarkupSafe        | 3.0.4   | BSD-3-Clause                                | https://github.com/pallets/markupsafe/                   |
| Pygments          | 2.21.0  | BSD-2-Clause                                | https://pygments.org                                     |
| annotated-types   | 0.8.0   | MIT                                         | https://github.com/annotated-types/annotated-types       |
| boto3             | 1.45.5  | Apache-2.0                                  | https://github.com/boto/boto3                            |
| botocore          | 1.45.5  | Apache-2.0                                  | https://github.com/boto/botocore                         |
| jmespath          | 1.1.0   | MIT; MIT License                            | https://github.com/jmespath/jmespath.py                  |
| markdown-it-py    | 4.4.0   | MIT License                                 | https://github.com/executablebooks/markdown-it-py        |
| mdurl             | 0.1.2   | MIT License                                 | https://github.com/executablebooks/mdurl                 |
| networkx          | 3.7     | BSD-3-Clause                                | https://networkx.org/                                    |
| pydantic          | 2.14.4  | MIT                                         | https://github.com/pydantic/pydantic                     |
| pydantic_core     | 2.50.5  | MIT                                         | https://github.com/pydantic                              |
| python-dateutil   | 4.0.0   | BSD-3-Clause                                | https://github.com/dateutil/dateutil                     |
| rich              | 15.0.0  | MIT; MIT License                            | https://github.com/Textualize/rich                       |
| s3transfer        | 0.19.4  | Apache License 2.0; Apache Software License | https://github.com/boto/s3transfer                       |
| typing-inspection | 0.4.5   | MIT                                         | https://github.com/pydantic/typing-inspection            |
| typing_extensions | 4.16.0  | PSF-2.0                                     | https://github.com/python/typing_extensions              |
| tzdata            | 2026.6  | Apache-2.0                                  | https://github.com/python/tzdata                         |
| urllib3           | 2.8.1   | MIT                                         | https://github.com/urllib3/urllib3/blob/main/CHANGES.rst |


# AcquireKit Inventory — Account 123456789012 — 2024-01-15 10:00:00+00:00

_Schema version: `1.0`_

## Summary

- **Total resources:** 10
- **Regions scanned (2):** us-east-1, us-west-2
- **Scan duration:** 1.50s

### Resources by type

| Resource type | Count |
|---|---|
| `AWS::EC2::EIP` | 2 |
| `AWS::EC2::SecurityGroup` | 3 |
| `AWS::Lambda::Function` | 1 |
| `AWS::S3::Bucket` | 4 |


## Per-region resource breakdown

### us-east-1

| Resource type | Count |
|---|---|
| `AWS::EC2::EIP` | 2 |
| `AWS::EC2::SecurityGroup` | 2 |
| `AWS::Lambda::Function` | 1 |
| `AWS::S3::Bucket` | 2 |

### us-west-2

| Resource type | Count |
|---|---|
| `AWS::EC2::SecurityGroup` | 1 |
| `AWS::S3::Bucket` | 2 |



## VPCs and CIDR blocks

### VPC `vpc-acq-east1` (region: us-east-1)

- **Primary CIDR:** `10.0.0.0/16`
- **Default VPC:** No
- **Subnets:** 2
- `subnet-acq-east1a` (us-east-1a, `10.0.1.0/24`, public)
- `subnet-acq-east1b` (us-east-1b, `10.0.2.0/24`, private)


### VPC `vpc-acq-west2` (region: us-west-2)

- **Primary CIDR:** `10.1.0.0/16`
- **Default VPC:** No
- **Subnets:** 2
- `subnet-acq-west2a` (us-west-2a, `10.1.1.0/24`, private)
- `subnet-acq-west2b` (us-west-2b, `10.1.2.0/24`, private)




## IAM roles

### `AcmeAnalyticsRole`

- **ARN:** `arn:aws:iam::123456789012:role/AcmeAnalyticsRole`
- **Last used:** _never_
- **Attached managed policies:** 1
- `arn:aws:iam::aws:policy/AdministratorAccess`

- **Inline policies:** 0

### `AcmeAppRole`

- **ARN:** `arn:aws:iam::123456789012:role/AcmeAppRole`
- **Last used:** _never_
- **Attached managed policies:** 0
- **Inline policies:** 0

### `AcmeEc2Role`

- **ARN:** `arn:aws:iam::123456789012:role/AcmeEc2Role`
- **Last used:** _never_
- **Attached managed policies:** 0
- **Inline policies:** 0

### `AcmeLambdaRole`

- **ARN:** `arn:aws:iam::123456789012:role/AcmeLambdaRole`
- **Last used:** _never_
- **Attached managed policies:** 0
- **Inline policies:** 0

### `AcmePartnerAuditRole`

- **ARN:** `arn:aws:iam::123456789012:role/AcmePartnerAuditRole`
- **Last used:** _never_
- **Attached managed policies:** 0
- **Inline policies:** 0



## Cross-Account References

_No cross-account references found._


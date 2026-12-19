"""Per-collector coverage for Discovery against a richly seeded moto account (C-11).

One seeded account feeds a full-profile scan; each test asserts that a
collector produced the resource types it owns. A second group checks the
defensive contract: a collector never raises, whatever the AWS call does.
"""

from __future__ import annotations

import io
import json
import zipfile
from collections.abc import Iterator
from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools import discovery
from acquirekit.agent.tools.discovery import DiscoveryRequest, DiscoveryScanner

_ACCOUNT_ID = "123456789012"
_ROLE_ARN = f"arn:aws:iam::{_ACCOUNT_ID}:role/AcquireKitReadOnlyRole"
_REGION = "us-east-1"
_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)


def _seed() -> None:
    ec2 = boto3.client("ec2", region_name=_REGION)
    vpc_id = ec2.create_vpc(CidrBlock="10.1.0.0/16")["Vpc"]["VpcId"]
    sn_a = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.1.1.0/24", AvailabilityZone="us-east-1a")
    sn_b = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.1.2.0/24", AvailabilityZone="us-east-1b")
    subnets = [sn_a["Subnet"]["SubnetId"], sn_b["Subnet"]["SubnetId"]]
    sg = ec2.create_security_group(GroupName="web", Description="web", VpcId=vpc_id)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )
    ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1, SubnetId=subnets[0])
    ec2.create_volume(AvailabilityZone="us-east-1a", Size=8, Encrypted=False)
    eip = ec2.allocate_address(Domain="vpc")
    igw = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc_id)
    ec2.create_nat_gateway(SubnetId=subnets[0], AllocationId=eip["AllocationId"])
    peer_vpc = ec2.create_vpc(CidrBlock="10.2.0.0/16")["Vpc"]["VpcId"]
    ec2.create_vpc_peering_connection(VpcId=vpc_id, PeerVpcId=peer_vpc)
    ec2.create_route_table(VpcId=vpc_id)

    iam = boto3.client("iam", region_name=_REGION)
    role_arn = iam.create_role(RoleName="AppRole", AssumeRolePolicyDocument=_TRUST)["Role"]["Arn"]
    policy = iam.create_policy(
        PolicyName="AppPolicy",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}],
            }
        ),
    )["Policy"]["Arn"]
    iam.attach_role_policy(RoleName="AppRole", PolicyArn=policy)
    iam.put_role_policy(
        RoleName="AppRole",
        PolicyName="Inline",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "sqs:*", "Resource": "*"}],
            }
        ),
    )

    s3 = boto3.client("s3", region_name=_REGION)
    s3.create_bucket(Bucket="ak-bucket-one")
    s3.put_bucket_tagging(
        Bucket="ak-bucket-one", Tagging={"TagSet": [{"Key": "env", "Value": "prod"}]}
    )
    s3.put_bucket_encryption(
        Bucket="ak-bucket-one",
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        },
    )
    s3.put_bucket_policy(
        Bucket="ak-bucket-one",
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::ak-bucket-one/*",
                    }
                ],
            }
        ),
    )
    s3.create_bucket(Bucket="ak-bucket-two")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", "def handler(e, c):\n    return 1\n")
    boto3.client("lambda", region_name=_REGION).create_function(
        FunctionName="fn",
        Runtime="python3.12",
        Role=role_arn,
        Handler="index.handler",
        Code={"ZipFile": buf.getvalue()},
    )

    boto3.client("rds", region_name=_REGION).create_db_instance(
        DBInstanceIdentifier="db1",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        MasterUsername="u",
        MasterUserPassword="p" * 12,  # noqa: S106
        AllocatedStorage=20,
    )

    ecs = boto3.client("ecs", region_name=_REGION)
    ecs.create_cluster(clusterName="c1")
    ecs.register_task_definition(
        family="td",
        containerDefinitions=[{"name": "a", "image": "nginx", "memory": 64}],
    )
    ecs.create_service(cluster="c1", serviceName="svc", taskDefinition="td", desiredCount=1)

    boto3.client("eks", region_name=_REGION).create_cluster(
        name="k1", roleArn=role_arn, resourcesVpcConfig={"subnetIds": subnets}
    )
    boto3.client("dynamodb", region_name=_REGION).create_table(
        TableName="t1",
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    boto3.client("elasticache", region_name=_REGION).create_cache_cluster(
        CacheClusterId="cache1", Engine="redis", CacheNodeType="cache.t3.micro", NumCacheNodes=1
    )
    efs = boto3.client("efs", region_name=_REGION)
    efs.create_file_system(CreationToken="fs1", Encrypted=True)
    elb = boto3.client("elbv2", region_name=_REGION)
    elb.create_load_balancer(Name="lb1", Subnets=subnets, SecurityGroups=[sg])
    boto3.client("opensearch", region_name=_REGION).create_domain(DomainName="dom1")
    boto3.client("redshift", region_name=_REGION).create_cluster(
        ClusterIdentifier="rs1",
        NodeType="dc2.large",
        MasterUsername="admin",
        MasterUserPassword="Passw0rd12345",  # noqa: S106
    )
    boto3.client("ecr", region_name=_REGION).create_repository(repositoryName="repo1")
    boto3.client("secretsmanager", region_name=_REGION).create_secret(Name="s1", SecretString="x")
    boto3.client("sns", region_name=_REGION).create_topic(Name="topic1")
    boto3.client("sqs", region_name=_REGION).create_queue(QueueName="queue1")
    r53 = boto3.client("route53", region_name=_REGION)
    zone = r53.create_hosted_zone(Name="example.org", CallerReference="ref1")["HostedZone"]["Id"]
    r53.change_resource_record_sets(
        HostedZoneId=zone,
        ChangeBatch={
            "Changes": [
                {
                    "Action": "CREATE",
                    "ResourceRecordSet": {
                        "Name": "www.example.org",
                        "Type": "A",
                        "TTL": 60,
                        "ResourceRecords": [{"Value": "192.0.2.1"}],
                    },
                }
            ]
        },
    )
    boto3.client("kms", region_name=_REGION).create_key(Description="k")


@pytest.fixture(scope="module")
def scan() -> Iterator[Any]:
    with mock_aws():
        _seed()
        request = DiscoveryRequest(
            target_account_id=_ACCOUNT_ID,
            role_arn=_ROLE_ARN,
            external_id="coverage-external-id-0001",
            regions=[_REGION],
            include_cost_data=True,
            scan_profile="full",
        )
        yield DiscoveryScanner(SessionManager()).run(request)


@pytest.mark.parametrize(
    "resource_type",
    [
        "AWS::EC2::Instance",
        "AWS::EC2::SecurityGroup",
        "AWS::EC2::VPC",
        "AWS::EC2::Volume",
        "AWS::RDS::DBInstance",
        "AWS::Lambda::Function",
        "AWS::ECS::Cluster",
        "AWS::ECS::Service",
        "AWS::EKS::Cluster",
        "AWS::IAM::Role",
        "AWS::IAM::Policy",
        "AWS::S3::Bucket",
        "AWS::DynamoDB::Table",
        "AWS::ElastiCache::CacheCluster",
        "AWS::EFS::FileSystem",
        "AWS::ElasticLoadBalancingV2::LoadBalancer",
        "AWS::OpenSearchService::Domain",
        "AWS::Redshift::Cluster",
        "AWS::ECR::Repository",
        "AWS::SecretsManager::Secret",
        "AWS::SNS::Topic",
        "AWS::SQS::Queue",
        "AWS::Route53::HostedZone",
        "AWS::Route53::RecordSet",
        "AWS::KMS::Key",
    ],
)
def test_collector_emits_resource_type(scan: Any, resource_type: str) -> None:
    types = {r.resource_type for r in scan.inventory.resources}
    assert resource_type in types, f"{resource_type} missing; got {sorted(types)}"


def test_iam_role_enrichment_makes_no_unknown_api_call(scan: Any) -> None:
    """Live bug: a call to the non-existent ``iam.get_role_last_used`` warned once per role."""
    bad = [w for w in scan.inventory.warnings if w.service == "iam"]
    assert bad == []


def test_external_id_in_trust_policy_is_redacted() -> None:
    """Live bug: the scanned role's own trust policy put its ExternalId into inventory.json."""
    from acquirekit.agent.tools.discovery.collectors.iam import _redact_external_ids

    trust = {
        "Statement": [
            {"Condition": {"StringEquals": {"sts:ExternalId": "s3cret-value-0123456789"}}}
        ]
    }
    out = _redact_external_ids(trust)
    assert "s3cret" not in json.dumps(out)
    assert "sts:ExternalId" in out["Statement"][0]["Condition"]["StringEquals"]
    assert "s3cret" in json.dumps(trust)  # the input is not changed


def test_s3_bucket_details_are_collected(scan: Any) -> None:
    bucket = next(r for r in scan.inventory.resources if r.resource_id == "ak-bucket-one")
    assert bucket.region == _REGION
    assert bucket.tags.get("env") == "prod"


def test_scan_reports_cross_account_reference(scan: Any) -> None:
    text = scan.inventory.model_dump_json()
    assert "999988887777" in text


# ---------------------------------------------------------------------------
# Defensive contract: collectors never raise
# ---------------------------------------------------------------------------


class _FailingSession:
    """Session double whose clients fail every call with the configured error."""

    def __init__(self, code: str) -> None:
        self._code = code

    def client(self, service: str, region: str | None = None) -> Any:
        err = ClientError({"Error": {"Code": self._code, "Message": "boom"}}, "Op")

        class _Client:
            meta = type("M", (), {"region_name": region or "us-east-1"})()

            def __getattr__(self, name: str) -> Any:
                def _raise(*_a: Any, **_k: Any) -> Any:
                    raise err

                return _raise

            def get_paginator(self, _name: str) -> Any:
                raise err

        return _Client()


_REGIONAL = [
    "Ec2InstanceCollector",
    "SecurityGroupCollector",
    "VpcCollector",
    "RdsCollector",
    "LambdaCollector",
    "EcsCollector",
    "EksCollector",
    "CloudFormationCollector",
    "ConfigCollector",
    "ResourceExplorerCollector",
    "DynamoDbCollector",
    "ElastiCacheCollector",
    "EfsCollector",
    "ElbCollector",
    "EbsCollector",
    "OpenSearchCollector",
    "RedshiftCollector",
    "EcrCollector",
    "SecretsManagerCollector",
    "SnsCollector",
    "SqsCollector",
    "KmsCollector",
]
_GLOBAL = ["IamCollector", "S3BucketCollector", "Route53Collector", "CloudFrontCollector"]


@pytest.mark.parametrize("code", ["AccessDenied", "Throttling", "InternalError"])
@pytest.mark.parametrize("name", _REGIONAL)
def test_regional_collector_never_raises(name: str, code: str) -> None:
    collector = getattr(discovery, name)(_FailingSession(code))
    resources, warnings = collector.collect(_REGION)
    assert resources == []
    assert warnings, f"{name} swallowed a {code} error without a warning"


@pytest.mark.parametrize("code", ["AccessDenied", "InternalError"])
@pytest.mark.parametrize("name", _GLOBAL)
def test_global_collector_never_raises(name: str, code: str) -> None:
    collector = getattr(discovery, name)(_FailingSession(code))
    resources, warnings = collector.collect()
    assert resources == []
    assert warnings


# ---------------------------------------------------------------------------
# Cost Explorer: crafted responses
# ---------------------------------------------------------------------------


class _CostSession:
    def __init__(self, response: Any) -> None:
        self._response = response

    def client(self, service: str, region: str | None = None) -> Any:
        response = self._response

        class _Ce:
            def get_cost_and_usage(self, **_kw: Any) -> Any:
                if isinstance(response, Exception):
                    raise response
                return response

        return _Ce()


def _cost(response: Any) -> tuple[Any, list[Any]]:
    return discovery.CostExplorerCollector(_CostSession(response), lookback_months=3).collect()


def _row(start: str, groups: list[Any]) -> dict[str, Any]:
    return {"TimePeriod": {"Start": start, "End": start}, "Groups": groups}


def _group(service: str, amount: str) -> dict[str, Any]:
    return {"Keys": [service], "Metrics": {"UnblendedCost": {"Amount": amount, "Unit": "USD"}}}


def test_cost_summary_totals_valid_rows() -> None:
    summary, warnings = _cost(
        {
            "ResultsByTime": [
                _row("2026-01-01", [_group("Amazon EC2", "10.50"), _group("Amazon S3", "4.5")]),
                _row("2026-02-01", [_group("Amazon EC2", "20")]),
            ]
        }
    )
    assert summary is not None
    assert summary.total_usd == pytest.approx(35.0)
    assert warnings == []


def test_cost_summary_empty_results_is_zero_spend() -> None:
    summary, _ = _cost({"ResultsByTime": []})
    assert summary is not None
    assert summary.total_usd == 0.0


@pytest.mark.parametrize(
    "response",
    [
        "not a dict",
        {"ResultsByTime": ["bad row"]},
        {"ResultsByTime": [{"Groups": []}]},
        {"ResultsByTime": [_row("2026-01-01", [{"Keys": [], "Metrics": {}}])]},
        {"ResultsByTime": [_row("2026-01-01", [{"Keys": ["svc"]}])]},
        {"ResultsByTime": [_row("2026-01-01", [{"Keys": ["svc"], "Metrics": {}}])]},
        {"ResultsByTime": [_row("2026-01-01", [_group("svc", "not-a-number")])]},
        {"ResultsByTime": [_row("2026-01-01", [_group("svc", "-5")])]},
    ],
)
def test_cost_malformed_input_never_raises(response: Any) -> None:
    summary, warnings = _cost(response)
    assert summary is None or isinstance(summary.total_usd, float)
    assert warnings or summary is not None


@pytest.mark.parametrize(
    "error",
    [
        ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "GetCostAndUsage"
        ),
        RuntimeError("unexpected"),
    ],
)
def test_cost_errors_become_one_warning(error: Exception) -> None:
    summary, warnings = _cost(error)
    assert summary is None
    assert len(warnings) == 1
    assert warnings[0].service == "ce"


def test_lambda_collector_redacts_environment_values() -> None:
    """Environment variable values never reach the inventory (names do)."""

    class _Client:
        def get_paginator(self, name: str) -> Any:
            assert name == "list_functions"

            class _Pager:
                def paginate(self, **_: Any) -> list[dict[str, Any]]:
                    fn = {
                        "FunctionName": "api",
                        "FunctionArn": f"arn:aws:lambda:{_REGION}:{_ACCOUNT_ID}:function:api",
                        "Environment": {"Variables": {"DB_PASSWORD": "hunter2"}},
                        "VpcConfig": {"SubnetIds": ["subnet-1"], "SecurityGroupIds": ["sg-1"]},
                    }
                    return [{"Functions": [fn]}]

            return _Pager()

        def get_function_configuration(self, **kw: Any) -> dict[str, Any]:
            return {
                "FunctionName": kw["FunctionName"],
                "Environment": {"Variables": {"DB_PASSWORD": "hunter2", "TOKEN": "t"}},
            }

    class _Session:
        def client(self, service: str, region: str) -> _Client:
            return _Client()

    resources, warnings = discovery.LambdaCollector(_Session()).collect(_REGION)  # type: ignore[arg-type]
    assert not warnings
    env = resources[0].properties["Environment"]["Variables"]
    assert env == {"DB_PASSWORD": "[REDACTED]", "TOKEN": "[REDACTED]"}
    assert "hunter2" not in json.dumps([r.model_dump(mode="json") for r in resources])


def test_unreachable_region_endpoint_is_detected() -> None:
    """Live bug: a Region whose endpoint timed out kept the scan running for hours."""
    from acquirekit.agent.tools.discovery.scanner import _endpoint_unreachable
    from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning

    timeout = PartialDataWarning(
        service="ec2",
        region="me-south-1",
        error_code="UnexpectedError",
        message="ec2.describe_instances unexpected page iteration failure (ConnectTimeoutError): x",
    )
    denied = PartialDataWarning(
        service="ec2", region="us-east-1", error_code="UnauthorizedOperation", message="denied"
    )
    assert _endpoint_unreachable([denied, timeout])
    assert not _endpoint_unreachable([denied])

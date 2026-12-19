"""Integration test: full-profile scan with all 14 extended services (task 18.1).

Drives ``DiscoveryScanner.run`` with ``scan_profile="full"`` against a moto
sandbox seeded with at least one resource for each of the 14 extended services
*plus* core resources (EC2, VPC). Validates:

* All 14 extended resource types are present in the inventory.
* Every extended resource entry has ``properties["_source"] == "extended"``.
* ``inventory.scan_profile == "full"``.
* ``total_resources`` counts both core and extended.
* ``resources_by_type`` includes extended type keys.
* The Markdown report contains the "Extended Resources" section.

**Validates: Requirements 1.3, 2.5, 2.6, 17.4, 18.1**
"""

from __future__ import annotations

import json
from pathlib import Path

import boto3
from moto import mock_aws

from src.agent.session import SessionManager
from src.agent.tools.discovery import DiscoveryRequest, DiscoveryScanner
from src.outputs.renderer import InventoryRenderer
from src.outputs.schemas.inventory_schema import EnvironmentInventory

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_ACCOUNT_ID: str = "123456789012"
_ROLE_ARN: str = f"arn:aws:iam::{_ACCOUNT_ID}:role/AcquireKitReadOnlyRole"
_EXTERNAL_ID: str = "integration-test-extended-scan"
_REGION: str = "us-east-1"

# The extended resource types emitted by extended collectors.
# Note: Some collectors emit multiple types (ElastiCache emits CacheCluster
# + ReplicationGroup; Route53 emits HostedZone + RecordSet).
_EXTENDED_RESOURCE_TYPES: set[str] = {
    "AWS::DynamoDB::Table",
    "AWS::ElastiCache::CacheCluster",
    "AWS::ElastiCache::ReplicationGroup",
    "AWS::Redshift::Cluster",
    "AWS::OpenSearchService::Domain",
    "AWS::ElasticLoadBalancingV2::LoadBalancer",
    "AWS::EC2::Volume",
    "AWS::EFS::FileSystem",
    "AWS::SQS::Queue",
    "AWS::SNS::Topic",
    "AWS::SecretsManager::Secret",
    "AWS::KMS::Key",
    "AWS::ECR::Repository",
    "AWS::Route53::HostedZone",
    "AWS::Route53::RecordSet",
    "AWS::CloudFront::Distribution",
}


# ---------------------------------------------------------------------------
# Helpers — seed extended resources in moto
# ---------------------------------------------------------------------------


def _purge_default_vpc(region: str) -> None:
    """Remove moto's auto-created default VPC so counts are deterministic."""
    ec2 = boto3.client("ec2", region_name=region)
    default_vpcs = [
        v for v in ec2.describe_vpcs()["Vpcs"] if v.get("IsDefault")
    ]
    for vpc in default_vpcs:
        vpc_id = vpc["VpcId"]
        for subnet in ec2.describe_subnets(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
        )["Subnets"]:
            ec2.delete_subnet(SubnetId=subnet["SubnetId"])
        for igw in ec2.describe_internet_gateways(
            Filters=[{"Name": "attachment.vpc-id", "Values": [vpc_id]}]
        )["InternetGateways"]:
            ec2.detach_internet_gateway(
                InternetGatewayId=igw["InternetGatewayId"], VpcId=vpc_id
            )
            ec2.delete_internet_gateway(
                InternetGatewayId=igw["InternetGatewayId"]
            )
        ec2.delete_vpc(VpcId=vpc_id)


def _seed_core_resources(region: str) -> None:
    """Seed minimal core resources: 1 VPC with a subnet and 1 EC2 instance."""
    ec2 = boto3.client("ec2", region_name=region)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]
    vpc_id = vpc["VpcId"]
    ec2.create_tags(
        Resources=[vpc_id],
        Tags=[{"Key": "Name", "Value": "integration-test-vpc"}],
    )
    subnet = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.0.1.0/24",
        AvailabilityZone=f"{region}a",
    )["Subnet"]
    ec2.run_instances(
        ImageId="ami-12345678",
        MinCount=1,
        MaxCount=1,
        InstanceType="t3.micro",
        SubnetId=subnet["SubnetId"],
    )


def _seed_dynamodb(region: str) -> None:
    """Create one DynamoDB table."""
    ddb = boto3.client("dynamodb", region_name=region)
    ddb.create_table(
        TableName="integration-test-table",
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )


def _seed_elasticache(region: str) -> None:
    """Create one ElastiCache cluster."""
    ec = boto3.client("elasticache", region_name=region)
    ec.create_cache_cluster(
        CacheClusterId="integration-test-cluster",
        Engine="redis",
        NumCacheNodes=1,
        CacheNodeType="cache.t3.micro",
    )
    ec.create_replication_group(
        ReplicationGroupId="integration-test-rg",
        ReplicationGroupDescription="Test replication group",
    )


def _seed_redshift(region: str) -> None:
    """Create one Redshift cluster."""
    rs = boto3.client("redshift", region_name=region)
    rs.create_cluster(
        ClusterIdentifier="integration-test-cluster",
        NodeType="dc2.large",
        MasterUsername="admin",
        MasterUserPassword="Password123!",  # pragma: allowlist secret
        NumberOfNodes=1,
        ClusterType="single-node",
    )


def _seed_opensearch(region: str) -> None:
    """Create one OpenSearch domain."""
    os_client = boto3.client("opensearch", region_name=region)
    os_client.create_domain(
        DomainName="integration-test-domain",
        EngineVersion="OpenSearch_2.5",
        ClusterConfig={
            "InstanceType": "t3.small.search",
            "InstanceCount": 1,
        },
    )


def _seed_elb(region: str) -> None:
    """Create one ALB load balancer."""
    ec2 = boto3.client("ec2", region_name=region)
    # Get a VPC and subnets for the ALB
    vpcs = ec2.describe_vpcs()["Vpcs"]
    vpc_id = vpcs[0]["VpcId"] if vpcs else None
    if vpc_id is None:
        return
    subnets = ec2.describe_subnets(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    )["Subnets"]
    if len(subnets) < 2:
        # Create a second subnet in a different AZ for the ALB requirement
        ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock="10.0.2.0/24",
            AvailabilityZone=f"{region}b",
        )
        subnets = ec2.describe_subnets(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
        )["Subnets"]
    subnet_ids = [s["SubnetId"] for s in subnets[:2]]

    elbv2 = boto3.client("elbv2", region_name=region)
    elbv2.create_load_balancer(
        Name="integration-test-alb",
        Subnets=subnet_ids,
        Type="application",
        Scheme="internet-facing",
    )


def _seed_ebs(region: str) -> None:
    """Create one standalone (unattached) EBS volume."""
    ec2 = boto3.client("ec2", region_name=region)
    ec2.create_volume(
        AvailabilityZone=f"{region}a",
        Size=10,
        VolumeType="gp3",
    )


def _seed_efs(region: str) -> None:
    """Create one EFS file system."""
    efs = boto3.client("efs", region_name=region)
    efs.create_file_system(
        CreationToken="integration-test-efs",
        PerformanceMode="generalPurpose",
        ThroughputMode="bursting",
        Tags=[{"Key": "Name", "Value": "integration-test-efs"}],
    )


def _seed_sqs(region: str) -> None:
    """Create one SQS queue."""
    sqs = boto3.client("sqs", region_name=region)
    sqs.create_queue(QueueName="integration-test-queue")


def _seed_sns(region: str) -> None:
    """Create one SNS topic."""
    sns = boto3.client("sns", region_name=region)
    sns.create_topic(Name="integration-test-topic")


def _seed_secrets_manager(region: str) -> None:
    """Create one Secrets Manager secret."""
    sm = boto3.client("secretsmanager", region_name=region)
    sm.create_secret(
        Name="integration-test-secret",
        Description="A test secret for integration testing",
        SecretString="super-secret-value",  # pragma: allowlist secret
    )


def _seed_kms(region: str) -> None:
    """Create one customer-managed KMS key."""
    kms = boto3.client("kms", region_name=region)
    kms.create_key(
        Description="Integration test customer-managed key",
        KeyUsage="ENCRYPT_DECRYPT",
    )


def _seed_ecr(region: str) -> None:
    """Create one ECR repository."""
    ecr = boto3.client("ecr", region_name=region)
    ecr.create_repository(
        repositoryName="integration-test-repo",
        imageTagMutability="MUTABLE",
    )


def _seed_route53() -> None:
    """Create one Route 53 hosted zone with a record."""
    r53 = boto3.client("route53", region_name="us-east-1")
    resp = r53.create_hosted_zone(
        Name="integration-test.example.com",
        CallerReference="integration-test-ref-001",
    )
    zone_id = resp["HostedZone"]["Id"].split("/")[-1]
    r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={
            "Changes": [
                {
                    "Action": "CREATE",
                    "ResourceRecordSet": {
                        "Name": "app.integration-test.example.com",
                        "Type": "A",
                        "TTL": 300,
                        "ResourceRecords": [{"Value": "1.2.3.4"}],
                    },
                }
            ]
        },
    )


def _seed_cloudfront() -> None:
    """Create one CloudFront distribution."""
    cf = boto3.client("cloudfront", region_name="us-east-1")
    cf.create_distribution(
        DistributionConfig={
            "CallerReference": "integration-test-cf-001",
            "Origins": {
                "Quantity": 1,
                "Items": [
                    {
                        "Id": "origin1",
                        "DomainName": "example.s3.amazonaws.com",
                        "S3OriginConfig": {
                            "OriginAccessIdentity": "",
                        },
                    }
                ],
            },
            "DefaultCacheBehavior": {
                "TargetOriginId": "origin1",
                "ViewerProtocolPolicy": "allow-all",
                "ForwardedValues": {
                    "QueryString": False,
                    "Cookies": {"Forward": "none"},
                },
                "TrustedSigners": {"Enabled": False, "Quantity": 0},
                "MinTTL": 0,
            },
            "Enabled": True,
            "Comment": "Integration test distribution",
        }
    )


def _seed_iam_role() -> None:
    """Create a minimal IAM role so global collectors find something."""
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_role(
        RoleName="IntegrationTestRole",
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "ec2.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }
            ],
        }),
    )


# ---------------------------------------------------------------------------
# Test
# ---------------------------------------------------------------------------


@mock_aws
def test_full_profile_scan_discovers_all_extended_resource_types(
    tmp_path: Path,
) -> None:
    """Run a full-profile discovery scan and verify all 14 extended services
    are present in the inventory alongside core resources.

    **Validates: Requirements 1.3, 2.5, 2.6, 17.4, 18.1**
    """
    # -- Seed the environment -------------------------------------------
    _purge_default_vpc(_REGION)
    _seed_core_resources(_REGION)
    _seed_iam_role()

    # Seed all 14 extended services
    _seed_dynamodb(_REGION)
    _seed_elasticache(_REGION)
    _seed_redshift(_REGION)
    _seed_opensearch(_REGION)
    _seed_elb(_REGION)
    _seed_ebs(_REGION)
    _seed_efs(_REGION)
    _seed_sqs(_REGION)
    _seed_sns(_REGION)
    _seed_secrets_manager(_REGION)
    _seed_kms(_REGION)
    _seed_ecr(_REGION)
    _seed_route53()
    _seed_cloudfront()

    # -- Run the scanner with scan_profile="full" -----------------------
    request = DiscoveryRequest(
        target_account_id=_ACCOUNT_ID,
        role_arn=_ROLE_ARN,
        external_id=_EXTERNAL_ID,
        regions=[_REGION],
        output_dir=str(tmp_path),
        include_cost_data=False,
        scan_profile="full",
    )

    scanner = DiscoveryScanner(SessionManager())
    result = scanner.run(request)

    inventory = result.inventory

    # -- Assert: scan_profile is recorded correctly ---------------------
    assert inventory.scan_profile == "full", (
        f"Expected scan_profile='full', got {inventory.scan_profile!r}"
    )

    # -- Assert: all extended resource types are present -----------------
    # 14 services emit 16 distinct resource types (ElastiCache and Route53
    # each emit 2 types).
    discovered_types = set(inventory.resources_by_type.keys())
    missing_types = _EXTENDED_RESOURCE_TYPES - discovered_types
    assert not missing_types, (
        f"The following extended resource types were NOT discovered: "
        f"{sorted(missing_types)}\n"
        f"Discovered types: {sorted(discovered_types)}"
    )

    # -- Assert: _source="extended" on every extended resource entry ----
    # Use the _source property itself for classification (Requirement 17.4).
    extended_entries = [
        r
        for r in inventory.resources
        if r.properties.get("_source") == "extended"
    ]
    assert len(extended_entries) > 0, "No extended resource entries found"

    # Verify the resource types of extended entries match expected set
    extended_types_found = {r.resource_type for r in extended_entries}
    missing_ext_types = _EXTENDED_RESOURCE_TYPES - extended_types_found
    assert not missing_ext_types, (
        f"Extended entries missing types: {sorted(missing_ext_types)}"
    )

    for entry in extended_entries:
        assert entry.properties.get("_source") == "extended", (
            f"Extended resource {entry.resource_type} ({entry.resource_id}) "
            f"missing _source='extended', got: {entry.properties.get('_source')!r}"
        )

    # -- Assert: core resources also present with _source="core" --------
    core_entries = [
        r
        for r in inventory.resources
        if r.properties.get("_source") == "core"
    ]
    assert len(core_entries) > 0, "No core resource entries found"
    for entry in core_entries:
        assert entry.properties.get("_source") == "core", (
            f"Core resource {entry.resource_type} ({entry.resource_id}) "
            f"missing _source='core', got: {entry.properties.get('_source')!r}"
        )

    # -- Assert: total_resources counts both core and extended ----------
    # Requirement 2.5
    assert inventory.total_resources == len(inventory.resources)
    assert inventory.total_resources > len(extended_entries), (
        "total_resources should include both core and extended entries"
    )
    assert inventory.total_resources > len(core_entries), (
        "total_resources should include both core and extended entries"
    )
    assert inventory.total_resources == len(core_entries) + len(extended_entries)

    # -- Assert: resources_by_type includes extended types (Req 2.6) ----
    for rtype in _EXTENDED_RESOURCE_TYPES:
        assert rtype in inventory.resources_by_type, (
            f"resources_by_type missing extended type {rtype!r}"
        )
        assert inventory.resources_by_type[rtype] > 0

    # -- Assert: Markdown contains "Extended Resources" section ---------
    # Requirement 18.1
    renderer = InventoryRenderer()
    md_path = renderer.write_markdown(inventory, tmp_path / "inventory.md")
    md_text = md_path.read_text(encoding="utf-8")

    assert "## Extended Resources" in md_text, (
        "Markdown report missing the '## Extended Resources' section "
        "(Requirement 18.1)"
    )
    assert "Extended resources were not compared against the parent baseline" in md_text, (
        "Markdown report missing the extended resources disclaimer note "
        "(Requirement 18.4)"
    )

    # Verify the extended section mentions at least a few resource types
    for rtype in (
        "AWS::DynamoDB::Table",
        "AWS::SQS::Queue",
        "AWS::Route53::HostedZone",
        "AWS::CloudFront::Distribution",
    ):
        assert rtype in md_text, (
            f"Markdown extended section missing resource type {rtype!r}"
        )

    # -- Assert: JSON round-trip still works ---------------------------
    json_path = renderer.write_json(inventory, tmp_path / "inventory.json")
    raw_json = json_path.read_text(encoding="utf-8")
    rebuilt = EnvironmentInventory.model_validate_json(raw_json)
    assert rebuilt.scan_profile == "full"
    assert rebuilt.total_resources == inventory.total_resources
    assert rebuilt.resources_by_type == inventory.resources_by_type

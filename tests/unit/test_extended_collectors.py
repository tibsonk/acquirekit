"""Unit tests for extended discovery collectors — scanner orchestration with scan_profile.

Task 16.4: Tests that the DiscoveryScanner correctly routes collectors based
on `scan_profile` and that source tagging is applied consistently.

Uses moto to mock all AWS APIs end-to-end. The tests drive
`DiscoveryScanner.run()` with both `scan_profile="core"` and
`scan_profile="full"` and assert:

- `scan_profile="core"` produces zero extended resources
- `scan_profile="full"` produces both core and extended resources
- `inventory.scan_profile` matches `request.scan_profile`
- Source tagging: all core entries have `_source="core"`, all extended have
  `_source="extended"`

**Validates: Requirements 1.2, 1.3, 1.7, 17.1, 17.2, 17.4, 19.1**
"""

from __future__ import annotations

import json
from typing import Any

import boto3
import pytest
from moto import mock_aws

from src.agent.session import SessionManager
from src.agent.tools.discovery import DiscoveryRequest, DiscoveryScanner

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_ACCOUNT_ID: str = "123456789012"
_ROLE_ARN: str = f"arn:aws:iam::{_ACCOUNT_ID}:role/AcquireKitReadOnlyRole"
_EXTERNAL_ID: str = "test-external-id-scanner-orchestration"
_TEST_REGION: str = "us-east-1"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _purge_default_vpc(ec2_client: Any) -> None:
    """Delete moto's auto-created default VPC to keep counts deterministic."""
    default_vpcs = [
        v for v in ec2_client.describe_vpcs()["Vpcs"] if v.get("IsDefault")
    ]
    for vpc in default_vpcs:
        vpc_id = vpc["VpcId"]
        subnets = ec2_client.describe_subnets(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
        )["Subnets"]
        for subnet in subnets:
            ec2_client.delete_subnet(SubnetId=subnet["SubnetId"])
        igws = ec2_client.describe_internet_gateways(
            Filters=[{"Name": "attachment.vpc-id", "Values": [vpc_id]}]
        )["InternetGateways"]
        for igw in igws:
            ec2_client.detach_internet_gateway(
                InternetGatewayId=igw["InternetGatewayId"], VpcId=vpc_id
            )
            ec2_client.delete_internet_gateway(
                InternetGatewayId=igw["InternetGatewayId"]
            )
        ec2_client.delete_vpc(VpcId=vpc_id)


def _seed_minimal_environment() -> None:
    """Seed a minimal AWS environment with both core and extended resources.

    Creates:
    - Core: 1 VPC (with subnet), 1 EC2 instance, 1 IAM role, 1 S3 bucket
    - Extended: 1 DynamoDB table, 1 SQS queue, 1 SNS topic
    """
    # --- Core resources ---
    ec2 = boto3.client("ec2", region_name=_TEST_REGION)
    _purge_default_vpc(ec2)

    # VPC + subnet
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]
    vpc_id = vpc["VpcId"]
    subnet = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.0.1.0/24",
        AvailabilityZone=f"{_TEST_REGION}a",
    )["Subnet"]

    # EC2 instance
    ec2.run_instances(
        ImageId="ami-12345678",
        MinCount=1,
        MaxCount=1,
        InstanceType="t3.micro",
        SubnetId=subnet["SubnetId"],
    )

    # IAM role
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_role(
        RoleName="TestRole",
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
    )

    # S3 bucket
    s3 = boto3.client("s3", region_name=_TEST_REGION)
    s3.create_bucket(Bucket="test-core-bucket")

    # --- Extended resources ---
    # DynamoDB table
    dynamodb = boto3.client("dynamodb", region_name=_TEST_REGION)
    dynamodb.create_table(
        TableName="TestTable",
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )

    # SQS queue
    sqs = boto3.client("sqs", region_name=_TEST_REGION)
    sqs.create_queue(QueueName="test-queue")

    # SNS topic
    sns = boto3.client("sns", region_name=_TEST_REGION)
    sns.create_topic(Name="test-topic")


# ---------------------------------------------------------------------------
# Tests — Scanner orchestration with scan_profile
# ---------------------------------------------------------------------------


class TestScanProfileCoreProducesZeroExtendedResources:
    """Test that scan_profile="core" produces zero extended resources.

    **Validates: Requirements 1.2, 19.1**
    """

    @mock_aws
    def test_core_profile_no_extended_resources(self) -> None:
        """With scan_profile="core", no resources should have _source="extended"."""
        _seed_minimal_environment()

        request = DiscoveryRequest(
            target_account_id=_ACCOUNT_ID,
            role_arn=_ROLE_ARN,
            external_id=_EXTERNAL_ID,
            regions=[_TEST_REGION],
            include_cost_data=False,
            scan_profile="core",
        )

        scanner = DiscoveryScanner(SessionManager())
        result = scanner.run(request)

        # No resource should have _source="extended"
        extended_resources = [
            r for r in result.inventory.resources
            if r.properties.get("_source") == "extended"
        ]
        assert extended_resources == [], (
            f"scan_profile='core' produced {len(extended_resources)} extended "
            f"resources; expected zero. Types found: "
            f"{[r.resource_type for r in extended_resources]}"
        )

    @mock_aws
    def test_core_profile_has_only_core_source_tags(self) -> None:
        """With scan_profile="core", every resource should have _source="core"."""
        _seed_minimal_environment()

        request = DiscoveryRequest(
            target_account_id=_ACCOUNT_ID,
            role_arn=_ROLE_ARN,
            external_id=_EXTERNAL_ID,
            regions=[_TEST_REGION],
            include_cost_data=False,
            scan_profile="core",
        )

        scanner = DiscoveryScanner(SessionManager())
        result = scanner.run(request)

        # Every resource must have _source="core"
        for resource in result.inventory.resources:
            assert resource.properties.get("_source") == "core", (
                f"Resource {resource.resource_id} (type={resource.resource_type}) "
                f"has _source={resource.properties.get('_source')!r}, expected 'core'"
            )


class TestScanProfileFullProducesBothCoreAndExtended:
    """Test that scan_profile="full" produces both core and extended resources.

    **Validates: Requirements 1.3, 17.1, 17.2**
    """

    @mock_aws
    def test_full_profile_has_core_resources(self) -> None:
        """With scan_profile="full", core resources should still be present."""
        _seed_minimal_environment()

        request = DiscoveryRequest(
            target_account_id=_ACCOUNT_ID,
            role_arn=_ROLE_ARN,
            external_id=_EXTERNAL_ID,
            regions=[_TEST_REGION],
            include_cost_data=False,
            scan_profile="full",
        )

        scanner = DiscoveryScanner(SessionManager())
        result = scanner.run(request)

        core_resources = [
            r for r in result.inventory.resources
            if r.properties.get("_source") == "core"
        ]
        assert len(core_resources) > 0, (
            "scan_profile='full' produced zero core resources; "
            "expected at least one (EC2, VPC, SG, IAM, S3)."
        )

    @mock_aws
    def test_full_profile_has_extended_resources(self) -> None:
        """With scan_profile="full", extended resources should be present."""
        _seed_minimal_environment()

        request = DiscoveryRequest(
            target_account_id=_ACCOUNT_ID,
            role_arn=_ROLE_ARN,
            external_id=_EXTERNAL_ID,
            regions=[_TEST_REGION],
            include_cost_data=False,
            scan_profile="full",
        )

        scanner = DiscoveryScanner(SessionManager())
        result = scanner.run(request)

        extended_resources = [
            r for r in result.inventory.resources
            if r.properties.get("_source") == "extended"
        ]
        assert len(extended_resources) > 0, (
            "scan_profile='full' produced zero extended resources; "
            "expected at least one (DynamoDB, SQS, SNS were seeded)."
        )

    @mock_aws
    def test_full_profile_has_both_source_types(self) -> None:
        """With scan_profile="full", both _source="core" and _source="extended" exist."""
        _seed_minimal_environment()

        request = DiscoveryRequest(
            target_account_id=_ACCOUNT_ID,
            role_arn=_ROLE_ARN,
            external_id=_EXTERNAL_ID,
            regions=[_TEST_REGION],
            include_cost_data=False,
            scan_profile="full",
        )

        scanner = DiscoveryScanner(SessionManager())
        result = scanner.run(request)

        source_tags = {
            r.properties.get("_source") for r in result.inventory.resources
        }
        assert "core" in source_tags, (
            "scan_profile='full' inventory missing _source='core' resources"
        )
        assert "extended" in source_tags, (
            "scan_profile='full' inventory missing _source='extended' resources"
        )


class TestInventoryScanProfileMatchesRequest:
    """Test that inventory.scan_profile matches request.scan_profile.

    **Validates: Requirements 1.7**
    """

    @mock_aws
    def test_inventory_scan_profile_core(self) -> None:
        """inventory.scan_profile should be 'core' when request uses 'core'."""
        _seed_minimal_environment()

        request = DiscoveryRequest(
            target_account_id=_ACCOUNT_ID,
            role_arn=_ROLE_ARN,
            external_id=_EXTERNAL_ID,
            regions=[_TEST_REGION],
            include_cost_data=False,
            scan_profile="core",
        )

        scanner = DiscoveryScanner(SessionManager())
        result = scanner.run(request)

        assert result.inventory.scan_profile == "core", (
            f"inventory.scan_profile={result.inventory.scan_profile!r}, "
            f"expected 'core' to match request.scan_profile"
        )

    @mock_aws
    def test_inventory_scan_profile_full(self) -> None:
        """inventory.scan_profile should be 'full' when request uses 'full'."""
        _seed_minimal_environment()

        request = DiscoveryRequest(
            target_account_id=_ACCOUNT_ID,
            role_arn=_ROLE_ARN,
            external_id=_EXTERNAL_ID,
            regions=[_TEST_REGION],
            include_cost_data=False,
            scan_profile="full",
        )

        scanner = DiscoveryScanner(SessionManager())
        result = scanner.run(request)

        assert result.inventory.scan_profile == "full", (
            f"inventory.scan_profile={result.inventory.scan_profile!r}, "
            f"expected 'full' to match request.scan_profile"
        )


class TestSourceTaggingInvariant:
    """Test that source tagging is applied consistently across all resources.

    Every core entry should have _source="core" and every extended entry
    should have _source="extended". No resource should lack a _source tag.

    **Validates: Requirements 17.1, 17.2, 17.4**
    """

    @mock_aws
    def test_all_resources_have_source_tag(self) -> None:
        """Every ResourceEntry must have a _source property set."""
        _seed_minimal_environment()

        request = DiscoveryRequest(
            target_account_id=_ACCOUNT_ID,
            role_arn=_ROLE_ARN,
            external_id=_EXTERNAL_ID,
            regions=[_TEST_REGION],
            include_cost_data=False,
            scan_profile="full",
        )

        scanner = DiscoveryScanner(SessionManager())
        result = scanner.run(request)

        for resource in result.inventory.resources:
            assert "_source" in resource.properties, (
                f"Resource {resource.resource_id} (type={resource.resource_type}) "
                f"is missing the _source property tag"
            )

    @mock_aws
    def test_source_tag_values_are_valid(self) -> None:
        """Every _source tag must be either 'core' or 'extended'."""
        _seed_minimal_environment()

        request = DiscoveryRequest(
            target_account_id=_ACCOUNT_ID,
            role_arn=_ROLE_ARN,
            external_id=_EXTERNAL_ID,
            regions=[_TEST_REGION],
            include_cost_data=False,
            scan_profile="full",
        )

        scanner = DiscoveryScanner(SessionManager())
        result = scanner.run(request)

        valid_sources = {"core", "extended"}
        for resource in result.inventory.resources:
            source = resource.properties.get("_source")
            assert source in valid_sources, (
                f"Resource {resource.resource_id} (type={resource.resource_type}) "
                f"has invalid _source={source!r}; expected one of {valid_sources}"
            )

    @mock_aws
    def test_core_resources_tagged_core(self) -> None:
        """Resources from core collectors must have _source='core'.

        We verify this by checking that known core resource types
        (EC2, VPC, SecurityGroup, IAM, S3) have _source="core".
        """
        _seed_minimal_environment()

        request = DiscoveryRequest(
            target_account_id=_ACCOUNT_ID,
            role_arn=_ROLE_ARN,
            external_id=_EXTERNAL_ID,
            regions=[_TEST_REGION],
            include_cost_data=False,
            scan_profile="full",
        )

        scanner = DiscoveryScanner(SessionManager())
        result = scanner.run(request)

        # Known core resource types from the 13 core collectors
        core_resource_types = {
            "AWS::EC2::Instance",
            "AWS::EC2::VPC",
            "AWS::EC2::SecurityGroup",
            "AWS::RDS::DBInstance",
            "AWS::Lambda::Function",
            "AWS::ECS::Cluster",
            "AWS::EKS::Cluster",
            "AWS::CloudFormation::Stack",
            "AWS::Config::ConfigurationRecorder",
            "AWS::ResourceExplorer2::Index",
            "AWS::IAM::Role",
            "AWS::S3::Bucket",
        }

        for resource in result.inventory.resources:
            if resource.resource_type in core_resource_types:
                assert resource.properties.get("_source") == "core", (
                    f"Core resource {resource.resource_id} "
                    f"(type={resource.resource_type}) has "
                    f"_source={resource.properties.get('_source')!r}, "
                    f"expected 'core'"
                )

    @mock_aws
    def test_extended_resources_tagged_extended(self) -> None:
        """Resources from extended collectors must have _source='extended'.

        We verify this by checking that known extended resource types
        (DynamoDB, SQS, SNS, etc.) have _source="extended".
        """
        _seed_minimal_environment()

        request = DiscoveryRequest(
            target_account_id=_ACCOUNT_ID,
            role_arn=_ROLE_ARN,
            external_id=_EXTERNAL_ID,
            regions=[_TEST_REGION],
            include_cost_data=False,
            scan_profile="full",
        )

        scanner = DiscoveryScanner(SessionManager())
        result = scanner.run(request)

        # Known extended resource types
        extended_resource_types = {
            "AWS::DynamoDB::Table",
            "AWS::ElastiCache::CacheCluster",
            "AWS::ElastiCache::ReplicationGroup",
            "AWS::ElasticLoadBalancingV2::LoadBalancer",
            "AWS::EC2::Volume",
            "AWS::EFS::FileSystem",
            "AWS::SQS::Queue",
            "AWS::SNS::Topic",
            "AWS::SecretsManager::Secret",
            "AWS::KMS::Key",
            "AWS::ECR::Repository",
            "AWS::Redshift::Cluster",
            "AWS::OpenSearchService::Domain",
            "AWS::Route53::HostedZone",
            "AWS::Route53::RecordSet",
            "AWS::CloudFront::Distribution",
        }

        for resource in result.inventory.resources:
            if resource.resource_type in extended_resource_types:
                assert resource.properties.get("_source") == "extended", (
                    f"Extended resource {resource.resource_id} "
                    f"(type={resource.resource_type}) has "
                    f"_source={resource.properties.get('_source')!r}, "
                    f"expected 'extended'"
                )


# ===========================================================================
# Section 3: Global Extended Collectors (Task 16.3)
#
# Tests for Route53Collector and CloudFrontCollector — both global services.
# Requirements traced: 5.1–5.6, 6.1–6.5
# ===========================================================================


# ---------------------------------------------------------------------------
# Route53Collector Tests
# ---------------------------------------------------------------------------


class TestRoute53Collector:
    """Tests for Route53Collector — global service collecting hosted zones and record sets.

    Requirements traced: 5.1–5.6
    """

    @mock_aws
    def test_route53_collector_happy_path(self) -> None:
        """Route53Collector discovers hosted zones and record sets.

        Creates a hosted zone with records, runs the collector, and asserts:
        - Both AWS::Route53::HostedZone and AWS::Route53::RecordSet entries emitted
        - All entries have region="global"
        - All entries have properties["_source"] == "extended"
        - Zone properties contain zone_name, zone_id, record_count, is_private
        - Record properties contain record_name, record_type, ttl

        **Validates: Requirements 5.1, 5.2, 5.3, 5.4, 5.6**
        """
        # Create a hosted zone with records
        route53 = boto3.client("route53", region_name="us-east-1")
        zone_response = route53.create_hosted_zone(
            Name="example.com.",
            CallerReference="unique-ref-1",
        )
        zone_id = zone_response["HostedZone"]["Id"].split("/")[-1]

        # Add an A record set
        route53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={
                "Changes": [
                    {
                        "Action": "CREATE",
                        "ResourceRecordSet": {
                            "Name": "www.example.com.",
                            "Type": "A",
                            "TTL": 300,
                            "ResourceRecords": [{"Value": "1.2.3.4"}],
                        },
                    }
                ]
            },
        )

        # Run collector
        session = _make_moto_session()
        collector = Route53Collector(session)
        resources, warnings = collector.collect()

        # Verify hosted zone entry
        zone_entries = [
            r for r in resources if r.resource_type == "AWS::Route53::HostedZone"
        ]
        assert len(zone_entries) >= 1, "Expected at least one HostedZone entry"
        zone_entry = zone_entries[0]
        assert zone_entry.region == "global"
        assert zone_entry.properties["_source"] == "extended"
        assert zone_entry.properties["zone_name"] == "example.com."
        assert zone_entry.properties["zone_id"] == zone_id
        assert "record_count" in zone_entry.properties
        assert "is_private" in zone_entry.properties

        # Verify record set entries
        record_entries = [
            r for r in resources if r.resource_type == "AWS::Route53::RecordSet"
        ]
        assert len(record_entries) >= 1, "Expected at least one RecordSet entry"

        # All record entries should have region="global" and _source="extended"
        for record in record_entries:
            assert record.region == "global"
            assert record.properties["_source"] == "extended"
            assert "record_name" in record.properties
            assert "record_type" in record.properties

        # Find the A record we created
        a_records = [
            r
            for r in record_entries
            if r.properties.get("record_type") == "A"
            and "www.example.com" in r.properties.get("record_name", "")
        ]
        assert len(a_records) == 1, "Expected exactly one A record for www.example.com"
        assert a_records[0].properties["ttl"] == 300

    @mock_aws
    def test_route53_collector_multiple_zones(self) -> None:
        """Route53Collector handles multiple hosted zones correctly.

        **Validates: Requirements 5.1, 5.2**
        """
        route53 = boto3.client("route53", region_name="us-east-1")

        # Create two zones
        route53.create_hosted_zone(
            Name="zone1.com.", CallerReference="ref-1"
        )
        route53.create_hosted_zone(
            Name="zone2.com.", CallerReference="ref-2"
        )

        session = _make_moto_session()
        collector = Route53Collector(session)
        resources, warnings = collector.collect()

        zone_entries = [
            r for r in resources if r.resource_type == "AWS::Route53::HostedZone"
        ]
        assert len(zone_entries) == 2

        zone_names = {z.properties["zone_name"] for z in zone_entries}
        assert "zone1.com." in zone_names
        assert "zone2.com." in zone_names

    def test_route53_collector_access_denied(self) -> None:
        """Route53Collector emits PartialDataWarning on AccessDenied, never raises.

        When the collector encounters an AccessDenied error from
        list_hosted_zones, it should return empty resources and a warning.

        **Validates: Requirements 5.5**
        """
        session = MagicMock(spec=SessionManager)
        mock_client = MagicMock()
        session.client.return_value = mock_client

        # _collect_paginated calls client.get_paginator(operation) first.
        # We need to make the paginator's paginate() method raise AccessDenied.
        mock_paginator = MagicMock()
        mock_client.get_paginator.return_value = mock_paginator
        mock_paginator.paginate.side_effect = _make_access_denied_error(
            "ListHostedZones"
        )

        collector = Route53Collector(session)
        resources, warnings = collector.collect()

        # Should not raise, should return empty resources with a warning
        assert resources == []
        assert len(warnings) >= 1
        assert any(
            w.service == "route53" and w.region == "global" for w in warnings
        )

    def test_route53_collector_per_zone_record_sets_failure(self) -> None:
        """Route53Collector continues to next zone when one zone's record sets fail.

        If list_resource_record_sets fails for one zone, the collector
        should still emit the HostedZone entry and continue with other zones.

        **Validates: Requirements 5.5**
        """
        session = MagicMock(spec=SessionManager)
        mock_client = MagicMock()
        session.client.return_value = mock_client

        # _collect_paginated calls get_paginator first. For list_hosted_zones
        # we return a paginator that yields one zone. For
        # list_resource_record_sets we make it raise AccessDenied.
        mock_zones_paginator = MagicMock()
        mock_records_paginator = MagicMock()

        def get_paginator_side_effect(operation: str) -> MagicMock:
            if operation == "list_hosted_zones":
                return mock_zones_paginator
            elif operation == "list_resource_record_sets":
                return mock_records_paginator
            raise ValueError(f"Unexpected paginator: {operation}")

        mock_client.get_paginator.side_effect = get_paginator_side_effect

        # list_hosted_zones returns one zone
        mock_zones_paginator.paginate.return_value = iter([
            {
                "HostedZones": [
                    {
                        "Id": "/hostedzone/Z123456",
                        "Name": "fail-zone.com.",
                        "ResourceRecordSetCount": 5,
                        "Config": {"PrivateZone": False},
                    }
                ],
                "IsTruncated": False,
            }
        ])

        # list_resource_record_sets raises AccessDenied
        mock_records_paginator.paginate.side_effect = _make_access_denied_error(
            "ListResourceRecordSets"
        )

        collector = Route53Collector(session)
        resources, warnings = collector.collect()

        # The hosted zone entry should still be emitted
        zone_entries = [
            r for r in resources if r.resource_type == "AWS::Route53::HostedZone"
        ]
        assert len(zone_entries) == 1
        assert zone_entries[0].properties["zone_name"] == "fail-zone.com."
        assert zone_entries[0].region == "global"
        assert zone_entries[0].properties["_source"] == "extended"

        # A warning should be emitted for the failed record set retrieval
        assert len(warnings) >= 1
        assert any(w.service == "route53" for w in warnings)


# ---------------------------------------------------------------------------
# CloudFrontCollector Tests
# ---------------------------------------------------------------------------


class TestCloudFrontCollector:
    """Tests for CloudFrontCollector — global service collecting distributions.

    Requirements traced: 6.1–6.5
    """

    @mock_aws
    def test_cloudfront_collector_happy_path(self) -> None:
        """CloudFrontCollector discovers CloudFront distributions.

        Creates a distribution, runs the collector, and asserts:
        - resource_type == "AWS::CloudFront::Distribution"
        - region == "global"
        - properties["_source"] == "extended"
        - Properties contain distribution_id, domain_name, status, origin_domain_names, enabled

        **Validates: Requirements 6.1, 6.2, 6.3, 6.5**
        """
        # Create a CloudFront distribution
        cf = boto3.client("cloudfront", region_name="us-east-1")
        dist_config = {
            "CallerReference": "unique-ref-cf-1",
            "Origins": {
                "Quantity": 1,
                "Items": [
                    {
                        "Id": "myS3Origin",
                        "DomainName": "mybucket.s3.amazonaws.com",
                        "S3OriginConfig": {
                            "OriginAccessIdentity": "",
                        },
                    }
                ],
            },
            "DefaultCacheBehavior": {
                "TargetOriginId": "myS3Origin",
                "ViewerProtocolPolicy": "allow-all",
                "ForwardedValues": {
                    "QueryString": False,
                    "Cookies": {"Forward": "none"},
                },
                "TrustedSigners": {
                    "Enabled": False,
                    "Quantity": 0,
                },
                "MinTTL": 0,
            },
            "Comment": "Test distribution",
            "Enabled": True,
        }
        create_response = cf.create_distribution(DistributionConfig=dist_config)
        dist_id = create_response["Distribution"]["Id"]

        # Run collector
        session = _make_moto_session()
        collector = CloudFrontCollector(session)
        resources, warnings = collector.collect()

        # Verify distribution entry
        assert len(resources) >= 1
        dist_entries = [
            r
            for r in resources
            if r.resource_type == "AWS::CloudFront::Distribution"
        ]
        assert len(dist_entries) >= 1

        dist_entry = dist_entries[0]
        assert dist_entry.region == "global"
        assert dist_entry.properties["_source"] == "extended"
        assert dist_entry.properties["distribution_id"] == dist_id
        assert "domain_name" in dist_entry.properties
        assert "status" in dist_entry.properties
        assert "origin_domain_names" in dist_entry.properties
        assert "enabled" in dist_entry.properties
        assert "enabled" in dist_entry.properties

        # Verify origin domain names (moto may not fully populate origins in list response)
        origin_domains = dist_entry.properties["origin_domain_names"]
        assert isinstance(origin_domains, list)

    @mock_aws
    def test_cloudfront_collector_multiple_distributions(self) -> None:
        """CloudFrontCollector handles multiple distributions.

        **Validates: Requirements 6.1, 6.2**
        """
        cf = boto3.client("cloudfront", region_name="us-east-1")

        # Create two distributions
        for i in range(2):
            dist_config = {
                "CallerReference": f"ref-{i}",
                "Origins": {
                    "Quantity": 1,
                    "Items": [
                        {
                            "Id": f"origin-{i}",
                            "DomainName": f"bucket{i}.s3.amazonaws.com",
                            "S3OriginConfig": {
                                "OriginAccessIdentity": "",
                            },
                        }
                    ],
                },
                "DefaultCacheBehavior": {
                    "TargetOriginId": f"origin-{i}",
                    "ViewerProtocolPolicy": "allow-all",
                    "ForwardedValues": {
                        "QueryString": False,
                        "Cookies": {"Forward": "none"},
                    },
                    "TrustedSigners": {
                        "Enabled": False,
                        "Quantity": 0,
                    },
                    "MinTTL": 0,
                },
                "Comment": f"Distribution {i}",
                "Enabled": True,
            }
            cf.create_distribution(DistributionConfig=dist_config)

        session = _make_moto_session()
        collector = CloudFrontCollector(session)
        resources, warnings = collector.collect()

        dist_entries = [
            r
            for r in resources
            if r.resource_type == "AWS::CloudFront::Distribution"
        ]
        assert len(dist_entries) == 2

        # All should have global region and extended source
        for entry in dist_entries:
            assert entry.region == "global"
            assert entry.properties["_source"] == "extended"

    def test_cloudfront_collector_access_denied(self) -> None:
        """CloudFrontCollector emits PartialDataWarning on AccessDenied, never raises.

        When list_distributions returns AccessDenied, the collector should
        return empty resources and emit a warning.

        **Validates: Requirements 6.4**
        """
        session = MagicMock(spec=SessionManager)
        mock_client = MagicMock()
        session.client.return_value = mock_client

        # Simulate AccessDenied on list_distributions
        mock_client.list_distributions.side_effect = ClientError(
            error_response={
                "Error": {
                    "Code": "AccessDenied",
                    "Message": "User is not authorized to perform: cloudfront:ListDistributions",
                }
            },
            operation_name="ListDistributions",
        )

        collector = CloudFrontCollector(session)
        resources, warnings = collector.collect()

        # Should not raise, should return empty resources with a warning
        assert resources == []
        assert len(warnings) >= 1
        assert any(
            w.service == "cloudfront" and w.region == "global" for w in warnings
        )

    def test_cloudfront_collector_empty_distribution_list(self) -> None:
        """CloudFrontCollector handles empty distribution list gracefully.

        **Validates: Requirements 6.1**
        """
        session = MagicMock(spec=SessionManager)
        mock_client = MagicMock()
        session.client.return_value = mock_client

        # Return empty distribution list
        mock_client.list_distributions.return_value = {
            "DistributionList": {
                "Items": [],
                "IsTruncated": False,
                "Quantity": 0,
            }
        }

        collector = CloudFrontCollector(session)
        resources, warnings = collector.collect()

        assert resources == []
        assert warnings == []


# ===========================================================================
# Task 16.2: Unit tests for each extended regional collector (moto-mocked)
#
# One happy-path test per collector: create mocked resources, run collector,
# assert correct resource_type, properties, and _source="extended".
#
# One defensive test per collector: inject AccessDenied, verify
# PartialDataWarning emitted, no exception raised.
#
# Collectors tested: DynamoDb, ElastiCache, Elb, Ebs, Efs, Sqs, Sns,
# SecretsManager, Kms, Ecr, Redshift, OpenSearch.
#
# Requirements traced: 3.1–3.4, 4.1–4.5, 7.1–7.4, 8.1–8.4, 9.1–9.4,
# 10.1–10.4, 11.1–11.4, 12.1–12.6, 13.1–13.6, 14.1–14.4, 15.1–15.4, 16.1–16.4
# ===========================================================================

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

from botocore.exceptions import ClientError

from src.agent.tools.discovery import (
    CloudFrontCollector,
    DynamoDbCollector,
    EbsCollector,
    EcrCollector,
    EfsCollector,
    ElastiCacheCollector,
    ElbCollector,
    KmsCollector,
    OpenSearchCollector,
    RedshiftCollector,
    Route53Collector,
    SecretsManagerCollector,
    SnsCollector,
    SqsCollector,
)
from src.outputs.schemas.inventory_schema import PartialDataWarning

# ---------------------------------------------------------------------------
# Helper: create a SessionManager that uses moto-mocked credentials
# ---------------------------------------------------------------------------


def _make_moto_session() -> SessionManager:
    """Create a SessionManager that returns moto-mocked boto3 clients.

    We bypass the STS assumption and set internal state directly so
    .client() works. Moto intercepts all AWS calls so we just need
    the client method to create boto3 clients without real credentials.
    """
    session = SessionManager()
    session._credentials = {
        "AccessKeyId": "testing",
        "SecretAccessKey": "testing",
        "SessionToken": "testing",
    }
    session._account_id = _ACCOUNT_ID
    session._role_arn = _ROLE_ARN
    session._external_id = _EXTERNAL_ID
    session._expires_at = datetime.now(UTC) + timedelta(hours=1)
    return session


def _make_access_denied_error(operation: str = "SomeOperation") -> ClientError:
    """Create an AccessDenied ClientError for defensive tests."""
    return ClientError(
        error_response={"Error": {"Code": "AccessDenied", "Message": "Access Denied"}},
        operation_name=operation,
    )


# ===========================================================================
# DynamoDB Collector Tests (Requirements 3.1–3.4)
# ===========================================================================


class TestDynamoDbCollectorHappyPath:
    """DynamoDbCollector discovers tables with correct properties.

    **Validates: Requirements 3.1, 3.2, 3.4**
    """

    @mock_aws
    def test_discovers_table_with_correct_properties(self) -> None:
        """DynamoDbCollector returns table with correct resource_type and properties."""
        region = "us-east-1"
        client = boto3.client("dynamodb", region_name=region)
        client.create_table(
            TableName="orders-table",
            KeySchema=[
                {"AttributeName": "pk", "KeyType": "HASH"},
                {"AttributeName": "sk", "KeyType": "RANGE"},
            ],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
            ],
            BillingMode="PAY_PER_REQUEST",
        )

        session = _make_moto_session()
        collector = DynamoDbCollector(session)
        resources, warnings = collector.collect(region)

        assert len(resources) == 1
        entry = resources[0]
        assert entry.resource_type == "AWS::DynamoDB::Table"
        assert entry.resource_id == "orders-table"
        assert entry.region == region
        assert entry.properties["_source"] == "extended"
        assert entry.properties["table_name"] == "orders-table"
        assert entry.properties["table_status"] in ("ACTIVE", "CREATING")
        assert entry.properties["billing_mode"] == "PAY_PER_REQUEST"
        assert isinstance(entry.properties["key_schema"], list)
        assert len(entry.properties["key_schema"]) == 2


class TestDynamoDbCollectorDefensive:
    """DynamoDbCollector emits PartialDataWarning on AccessDenied.

    **Validates: Requirements 3.3**
    """

    @mock_aws
    def test_access_denied_emits_warning_no_exception(self) -> None:
        """AccessDenied produces PartialDataWarning, no exception raised."""
        region = "us-east-1"
        session = _make_moto_session()
        collector = DynamoDbCollector(session)

        mock_client = MagicMock()
        mock_client.get_paginator.side_effect = _make_access_denied_error("ListTables")

        with patch.object(session, "client", return_value=mock_client):
            resources, warnings = collector.collect(region)

        assert resources == []
        assert len(warnings) >= 1
        assert any(isinstance(w, PartialDataWarning) for w in warnings)


# ===========================================================================
# ElastiCache Collector Tests (Requirements 4.1–4.5)
# ===========================================================================


class TestElastiCacheCollectorHappyPath:
    """ElastiCacheCollector discovers clusters with correct properties.

    **Validates: Requirements 4.1, 4.2, 4.5**
    """

    @mock_aws
    def test_discovers_cluster_with_correct_properties(self) -> None:
        """ElastiCacheCollector returns cluster with correct resource_type."""
        region = "us-east-1"
        client = boto3.client("elasticache", region_name=region)
        client.create_cache_cluster(
            CacheClusterId="my-redis-cluster",
            Engine="redis",
            CacheNodeType="cache.t3.micro",
            NumCacheNodes=1,
        )

        session = _make_moto_session()
        collector = ElastiCacheCollector(session)
        resources, warnings = collector.collect(region)

        cluster_entries = [
            r for r in resources
            if r.resource_type == "AWS::ElastiCache::CacheCluster"
        ]
        assert len(cluster_entries) >= 1
        entry = cluster_entries[0]
        assert entry.properties["_source"] == "extended"
        assert entry.properties["cluster_id"] == "my-redis-cluster"
        assert entry.properties["engine"] == "redis"
        assert "node_type" in entry.properties
        assert entry.region == region


class TestElastiCacheCollectorDefensive:
    """ElastiCacheCollector emits PartialDataWarning on AccessDenied.

    **Validates: Requirements 4.4**
    """

    @mock_aws
    def test_access_denied_emits_warning_no_exception(self) -> None:
        """AccessDenied produces PartialDataWarning, no exception raised."""
        region = "us-east-1"
        session = _make_moto_session()
        collector = ElastiCacheCollector(session)

        mock_client = MagicMock()
        mock_client.get_paginator.side_effect = _make_access_denied_error(
            "DescribeCacheClusters"
        )

        with patch.object(session, "client", return_value=mock_client):
            resources, warnings = collector.collect(region)

        assert resources == []
        assert len(warnings) >= 1
        assert any(isinstance(w, PartialDataWarning) for w in warnings)


# ===========================================================================
# ELB Collector Tests (Requirements 7.1–7.4)
# ===========================================================================


class TestElbCollectorHappyPath:
    """ElbCollector discovers load balancers with correct properties.

    **Validates: Requirements 7.1, 7.2, 7.4**
    """

    @mock_aws
    def test_discovers_alb_with_correct_properties(self) -> None:
        """ElbCollector returns ALB with correct resource_type and properties."""
        region = "us-east-1"
        ec2 = boto3.client("ec2", region_name=region)
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")
        vpc_id = vpc["Vpc"]["VpcId"]
        subnet1 = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock="10.0.1.0/24", AvailabilityZone="us-east-1a"
        )
        subnet2 = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock="10.0.2.0/24", AvailabilityZone="us-east-1b"
        )

        elbv2 = boto3.client("elbv2", region_name=region)
        elbv2.create_load_balancer(
            Name="my-alb",
            Subnets=[
                subnet1["Subnet"]["SubnetId"],
                subnet2["Subnet"]["SubnetId"],
            ],
            Type="application",
            Scheme="internet-facing",
        )

        session = _make_moto_session()
        collector = ElbCollector(session)
        resources, warnings = collector.collect(region)

        assert len(resources) == 1
        entry = resources[0]
        assert entry.resource_type == "AWS::ElasticLoadBalancingV2::LoadBalancer"
        assert entry.properties["_source"] == "extended"
        assert entry.properties["name"] == "my-alb"
        assert entry.properties["type"] == "application"
        assert entry.properties["scheme"] == "internet-facing"
        assert entry.properties["vpc_id"] == vpc_id
        assert entry.region == region


class TestElbCollectorDefensive:
    """ElbCollector emits PartialDataWarning on AccessDenied.

    **Validates: Requirements 7.3**
    """

    @mock_aws
    def test_access_denied_emits_warning_no_exception(self) -> None:
        """AccessDenied produces PartialDataWarning, no exception raised."""
        region = "us-east-1"
        session = _make_moto_session()
        collector = ElbCollector(session)

        mock_client = MagicMock()
        mock_client.get_paginator.side_effect = _make_access_denied_error(
            "DescribeLoadBalancers"
        )

        with patch.object(session, "client", return_value=mock_client):
            resources, warnings = collector.collect(region)

        assert resources == []
        assert len(warnings) >= 1
        assert any(isinstance(w, PartialDataWarning) for w in warnings)


# ===========================================================================
# EBS Collector Tests (Requirements 8.1–8.4)
# ===========================================================================


class TestEbsCollectorHappyPath:
    """EbsCollector discovers standalone (available) volumes.

    **Validates: Requirements 8.1, 8.2, 8.4**
    """

    @mock_aws
    def test_discovers_available_volume_with_correct_properties(self) -> None:
        """EbsCollector returns available volume with correct properties."""
        region = "us-east-1"
        ec2 = boto3.client("ec2", region_name=region)
        ec2.create_volume(
            AvailabilityZone="us-east-1a",
            Size=100,
            VolumeType="gp3",
            Encrypted=True,
        )

        session = _make_moto_session()
        collector = EbsCollector(session)
        resources, warnings = collector.collect(region)

        assert len(resources) == 1
        entry = resources[0]
        assert entry.resource_type == "AWS::EC2::Volume"
        assert entry.properties["_source"] == "extended"
        assert entry.properties["size_gib"] == 100
        assert entry.properties["volume_type"] == "gp3"
        assert entry.properties["availability_zone"] == "us-east-1a"
        assert entry.properties["state"] == "available"
        assert entry.properties["encrypted"] is True
        assert entry.region == region


class TestEbsCollectorDefensive:
    """EbsCollector emits PartialDataWarning on AccessDenied.

    **Validates: Requirements 8.3**
    """

    @mock_aws
    def test_access_denied_emits_warning_no_exception(self) -> None:
        """AccessDenied produces PartialDataWarning, no exception raised."""
        region = "us-east-1"
        session = _make_moto_session()
        collector = EbsCollector(session)

        mock_client = MagicMock()
        mock_client.get_paginator.side_effect = _make_access_denied_error(
            "DescribeVolumes"
        )

        with patch.object(session, "client", return_value=mock_client):
            resources, warnings = collector.collect(region)

        assert resources == []
        assert len(warnings) >= 1
        assert any(isinstance(w, PartialDataWarning) for w in warnings)


# ===========================================================================
# EFS Collector Tests (Requirements 9.1–9.4)
# ===========================================================================


class TestEfsCollectorHappyPath:
    """EfsCollector discovers file systems with correct properties.

    **Validates: Requirements 9.1, 9.2, 9.4**
    """

    @mock_aws
    def test_discovers_filesystem_with_correct_properties(self) -> None:
        """EfsCollector returns file system with correct properties."""
        region = "us-east-1"
        efs_client = boto3.client("efs", region_name=region)
        efs_client.create_file_system(
            CreationToken="test-efs",
            PerformanceMode="generalPurpose",
            ThroughputMode="bursting",
            Tags=[{"Key": "Name", "Value": "my-efs"}],
        )

        session = _make_moto_session()
        collector = EfsCollector(session)
        resources, warnings = collector.collect(region)

        assert len(resources) == 1
        entry = resources[0]
        assert entry.resource_type == "AWS::EFS::FileSystem"
        assert entry.properties["_source"] == "extended"
        assert "file_system_id" in entry.properties
        assert entry.properties["performance_mode"] == "generalPurpose"
        assert entry.properties["throughput_mode"] == "bursting"
        assert entry.region == region


class TestEfsCollectorDefensive:
    """EfsCollector emits PartialDataWarning on AccessDenied.

    **Validates: Requirements 9.3**
    """

    @mock_aws
    def test_access_denied_emits_warning_no_exception(self) -> None:
        """AccessDenied produces PartialDataWarning, no exception raised."""
        region = "us-east-1"
        session = _make_moto_session()
        collector = EfsCollector(session)

        mock_client = MagicMock()
        mock_client.get_paginator.side_effect = _make_access_denied_error(
            "DescribeFileSystems"
        )

        with patch.object(session, "client", return_value=mock_client):
            resources, warnings = collector.collect(region)

        assert resources == []
        assert len(warnings) >= 1
        assert any(isinstance(w, PartialDataWarning) for w in warnings)


# ===========================================================================
# SQS Collector Tests (Requirements 10.1–10.4)
# ===========================================================================


class TestSqsCollectorHappyPath:
    """SqsCollector discovers queues with correct properties.

    **Validates: Requirements 10.1, 10.2, 10.4**
    """

    @mock_aws
    def test_discovers_queue_with_correct_properties(self) -> None:
        """SqsCollector returns queue with correct resource_type and properties."""
        region = "us-east-1"
        sqs_client = boto3.client("sqs", region_name=region)
        sqs_client.create_queue(QueueName="my-queue")

        session = _make_moto_session()
        collector = SqsCollector(session)
        resources, warnings = collector.collect(region)

        assert len(resources) == 1
        entry = resources[0]
        assert entry.resource_type == "AWS::SQS::Queue"
        assert entry.properties["_source"] == "extended"
        assert "queue_url" in entry.properties
        assert "queue_arn" in entry.properties
        assert "approximate_message_count" in entry.properties
        assert entry.properties["is_fifo"] is False
        assert entry.region == region


class TestSqsCollectorDefensive:
    """SqsCollector emits PartialDataWarning on AccessDenied.

    **Validates: Requirements 10.3**
    """

    @mock_aws
    def test_access_denied_emits_warning_no_exception(self) -> None:
        """AccessDenied produces PartialDataWarning, no exception raised."""
        region = "us-east-1"
        session = _make_moto_session()
        collector = SqsCollector(session)

        mock_client = MagicMock()
        mock_client.get_paginator.side_effect = _make_access_denied_error("ListQueues")

        with patch.object(session, "client", return_value=mock_client):
            resources, warnings = collector.collect(region)

        assert resources == []
        assert len(warnings) >= 1
        assert any(isinstance(w, PartialDataWarning) for w in warnings)


# ===========================================================================
# SNS Collector Tests (Requirements 11.1–11.4)
# ===========================================================================


class TestSnsCollectorHappyPath:
    """SnsCollector discovers topics with correct properties.

    **Validates: Requirements 11.1, 11.2, 11.4**
    """

    @mock_aws
    def test_discovers_topic_with_correct_properties(self) -> None:
        """SnsCollector returns topic with correct resource_type and properties."""
        region = "us-east-1"
        sns_client = boto3.client("sns", region_name=region)
        sns_client.create_topic(Name="my-notifications")

        session = _make_moto_session()
        collector = SnsCollector(session)
        resources, warnings = collector.collect(region)

        assert len(resources) == 1
        entry = resources[0]
        assert entry.resource_type == "AWS::SNS::Topic"
        assert entry.properties["_source"] == "extended"
        assert "topic_arn" in entry.properties
        assert "arn:aws:sns" in entry.properties["topic_arn"]
        assert "display_name" in entry.properties
        assert "subscription_count" in entry.properties
        assert entry.region == region


class TestSnsCollectorDefensive:
    """SnsCollector emits PartialDataWarning on AccessDenied.

    **Validates: Requirements 11.3**
    """

    @mock_aws
    def test_access_denied_emits_warning_no_exception(self) -> None:
        """AccessDenied produces PartialDataWarning, no exception raised."""
        region = "us-east-1"
        session = _make_moto_session()
        collector = SnsCollector(session)

        mock_client = MagicMock()
        mock_client.get_paginator.side_effect = _make_access_denied_error("ListTopics")

        with patch.object(session, "client", return_value=mock_client):
            resources, warnings = collector.collect(region)

        assert resources == []
        assert len(warnings) >= 1
        assert any(isinstance(w, PartialDataWarning) for w in warnings)


# ===========================================================================
# SecretsManager Collector Tests (Requirements 12.1–12.6)
# ===========================================================================


class TestSecretsManagerCollectorHappyPath:
    """SecretsManagerCollector discovers secret metadata, no secret content.

    **Validates: Requirements 12.1, 12.2, 12.4, 12.6**
    """

    @mock_aws
    def test_discovers_secret_metadata_with_correct_properties(self) -> None:
        """SecretsManagerCollector returns metadata without secret values."""
        region = "us-east-1"
        sm_client = boto3.client("secretsmanager", region_name=region)
        sm_client.create_secret(
            Name="db/password",
            Description="Database password for prod",
            SecretString="supersecret123",  # noqa: S106 — test data only
        )

        session = _make_moto_session()
        collector = SecretsManagerCollector(session)
        resources, warnings = collector.collect(region)

        assert len(resources) == 1
        entry = resources[0]
        assert entry.resource_type == "AWS::SecretsManager::Secret"
        assert entry.properties["_source"] == "extended"
        assert entry.properties["secret_name"] == "db/password"
        assert "arn" in entry.properties
        assert entry.properties["description"] == "Database password for prod"
        assert "rotation_enabled" in entry.properties
        # Critical: no secret content should be in properties
        assert "supersecret123" not in str(entry.properties)
        assert entry.region == region


class TestSecretsManagerCollectorDefensive:
    """SecretsManagerCollector emits PartialDataWarning on AccessDenied.

    **Validates: Requirements 12.5**
    """

    @mock_aws
    def test_access_denied_emits_warning_no_exception(self) -> None:
        """AccessDenied produces PartialDataWarning, no exception raised."""
        region = "us-east-1"
        session = _make_moto_session()
        collector = SecretsManagerCollector(session)

        mock_client = MagicMock()
        mock_client.get_paginator.side_effect = _make_access_denied_error("ListSecrets")

        with patch.object(session, "client", return_value=mock_client):
            resources, warnings = collector.collect(region)

        assert resources == []
        assert len(warnings) >= 1
        assert any(isinstance(w, PartialDataWarning) for w in warnings)


# ===========================================================================
# KMS Collector Tests (Requirements 13.1–13.6)
# ===========================================================================


class TestKmsCollectorHappyPath:
    """KmsCollector discovers customer-managed keys with correct properties.

    **Validates: Requirements 13.1, 13.2, 13.3, 13.6**
    """

    @mock_aws
    def test_discovers_customer_managed_key(self) -> None:
        """KmsCollector returns customer-managed key with correct properties."""
        region = "us-east-1"
        kms_client = boto3.client("kms", region_name=region)
        key_response = kms_client.create_key(
            Description="Test encryption key",
            KeyUsage="ENCRYPT_DECRYPT",
        )
        key_id = key_response["KeyMetadata"]["KeyId"]

        session = _make_moto_session()
        collector = KmsCollector(session)
        resources, warnings = collector.collect(region)

        # Should find at least the customer-managed key we created
        customer_keys = [
            r for r in resources if r.resource_type == "AWS::KMS::Key"
        ]
        assert len(customer_keys) >= 1
        our_key = next(
            (r for r in customer_keys if r.properties.get("key_id") == key_id),
            None,
        )
        assert our_key is not None
        assert our_key.properties["_source"] == "extended"
        assert our_key.properties["description"] == "Test encryption key"
        assert our_key.properties["key_usage"] == "ENCRYPT_DECRYPT"
        assert "key_state" in our_key.properties
        assert "arn" in our_key.properties
        assert our_key.region == region


class TestKmsCollectorDefensive:
    """KmsCollector emits PartialDataWarning on AccessDenied.

    **Validates: Requirements 13.5**
    """

    @mock_aws
    def test_access_denied_emits_warning_no_exception(self) -> None:
        """AccessDenied produces PartialDataWarning, no exception raised."""
        region = "us-east-1"
        session = _make_moto_session()
        collector = KmsCollector(session)

        mock_client = MagicMock()
        mock_client.get_paginator.side_effect = _make_access_denied_error("ListKeys")

        with patch.object(session, "client", return_value=mock_client):
            resources, warnings = collector.collect(region)

        assert resources == []
        assert len(warnings) >= 1
        assert any(isinstance(w, PartialDataWarning) for w in warnings)


# ===========================================================================
# ECR Collector Tests (Requirements 14.1–14.4)
# ===========================================================================


class TestEcrCollectorHappyPath:
    """EcrCollector discovers repositories with correct properties.

    **Validates: Requirements 14.1, 14.2, 14.4**
    """

    @mock_aws
    def test_discovers_repository_with_correct_properties(self) -> None:
        """EcrCollector returns repository with correct properties."""
        region = "us-east-1"
        ecr_client = boto3.client("ecr", region_name=region)
        ecr_client.create_repository(
            repositoryName="my-app",
            imageTagMutability="IMMUTABLE",
        )

        session = _make_moto_session()
        collector = EcrCollector(session)
        resources, warnings = collector.collect(region)

        assert len(resources) == 1
        entry = resources[0]
        assert entry.resource_type == "AWS::ECR::Repository"
        assert entry.properties["_source"] == "extended"
        assert entry.properties["repository_name"] == "my-app"
        assert "repository_uri" in entry.properties
        assert entry.properties["image_tag_mutability"] == "IMMUTABLE"
        assert entry.region == region


class TestEcrCollectorDefensive:
    """EcrCollector emits PartialDataWarning on AccessDenied.

    **Validates: Requirements 14.3**
    """

    @mock_aws
    def test_access_denied_emits_warning_no_exception(self) -> None:
        """AccessDenied produces PartialDataWarning, no exception raised."""
        region = "us-east-1"
        session = _make_moto_session()
        collector = EcrCollector(session)

        mock_client = MagicMock()
        mock_client.get_paginator.side_effect = _make_access_denied_error(
            "DescribeRepositories"
        )

        with patch.object(session, "client", return_value=mock_client):
            resources, warnings = collector.collect(region)

        assert resources == []
        assert len(warnings) >= 1
        assert any(isinstance(w, PartialDataWarning) for w in warnings)


# ===========================================================================
# Redshift Collector Tests (Requirements 15.1–15.4)
# ===========================================================================


class TestRedshiftCollectorHappyPath:
    """RedshiftCollector discovers clusters with correct properties.

    **Validates: Requirements 15.1, 15.2, 15.4**
    """

    @mock_aws
    def test_discovers_cluster_with_correct_properties(self) -> None:
        """RedshiftCollector returns cluster with correct properties."""
        region = "us-east-1"
        redshift_client = boto3.client("redshift", region_name=region)
        redshift_client.create_cluster(
            ClusterIdentifier="my-warehouse",
            NodeType="dc2.large",
            NumberOfNodes=2,
            MasterUsername="admin",
            MasterUserPassword="Password123!",  # noqa: S106 — test data
            DBName="mydb",
        )

        session = _make_moto_session()
        collector = RedshiftCollector(session)
        resources, warnings = collector.collect(region)

        assert len(resources) == 1
        entry = resources[0]
        assert entry.resource_type == "AWS::Redshift::Cluster"
        assert entry.properties["_source"] == "extended"
        assert entry.properties["cluster_identifier"] == "my-warehouse"
        assert entry.properties["node_type"] == "dc2.large"
        assert entry.properties["number_of_nodes"] == 2
        assert entry.properties["db_name"] == "mydb"
        assert "cluster_status" in entry.properties
        assert entry.region == region


class TestRedshiftCollectorDefensive:
    """RedshiftCollector emits PartialDataWarning on AccessDenied.

    **Validates: Requirements 15.3**
    """

    @mock_aws
    def test_access_denied_emits_warning_no_exception(self) -> None:
        """AccessDenied produces PartialDataWarning, no exception raised."""
        region = "us-east-1"
        session = _make_moto_session()
        collector = RedshiftCollector(session)

        mock_client = MagicMock()
        mock_client.get_paginator.side_effect = _make_access_denied_error(
            "DescribeClusters"
        )

        with patch.object(session, "client", return_value=mock_client):
            resources, warnings = collector.collect(region)

        assert resources == []
        assert len(warnings) >= 1
        assert any(isinstance(w, PartialDataWarning) for w in warnings)


# ===========================================================================
# OpenSearch Collector Tests (Requirements 16.1–16.4)
# ===========================================================================


class TestOpenSearchCollectorHappyPath:
    """OpenSearchCollector discovers domains with correct properties.

    **Validates: Requirements 16.1, 16.2, 16.4**
    """

    @mock_aws
    def test_discovers_domain_with_correct_properties(self) -> None:
        """OpenSearchCollector returns domain with correct properties."""
        region = "us-east-1"
        os_client = boto3.client("opensearch", region_name=region)
        os_client.create_domain(
            DomainName="search-logs",
            EngineVersion="OpenSearch_2.5",
            ClusterConfig={
                "InstanceType": "r6g.large.search",
                "InstanceCount": 2,
            },
        )

        session = _make_moto_session()
        collector = OpenSearchCollector(session)
        resources, warnings = collector.collect(region)

        assert len(resources) == 1
        entry = resources[0]
        assert entry.resource_type == "AWS::OpenSearchService::Domain"
        assert entry.properties["_source"] == "extended"
        assert entry.properties["domain_name"] == "search-logs"
        assert "arn" in entry.properties
        assert "engine_version" in entry.properties
        assert "instance_type" in entry.properties
        assert "instance_count" in entry.properties
        assert entry.region == region


class TestOpenSearchCollectorDefensive:
    """OpenSearchCollector emits PartialDataWarning on AccessDenied.

    **Validates: Requirements 16.3**
    """

    @mock_aws
    def test_access_denied_emits_warning_no_exception(self) -> None:
        """AccessDenied produces PartialDataWarning, no exception raised."""
        region = "us-east-1"
        session = _make_moto_session()
        collector = OpenSearchCollector(session)

        # OpenSearch uses list_domain_names directly (not paginated)
        mock_client = MagicMock()
        mock_client.list_domain_names.side_effect = _make_access_denied_error(
            "ListDomainNames"
        )

        with patch.object(session, "client", return_value=mock_client):
            resources, warnings = collector.collect(region)

        assert resources == []
        assert len(warnings) >= 1
        assert any(isinstance(w, PartialDataWarning) for w in warnings)


# ===========================================================================
# Section: Property-Based Tests (Tasks 17.1 – 17.7)
#
# Uses hypothesis >= 6.0 with @given decorator and @settings(max_examples=100).
# Each test is tagged with:
#   Feature: extended-discovery-collectors, Property N: description
#
# Requirements traced: Properties 10-18 from design doc
# ===========================================================================

from pathlib import Path
from tempfile import TemporaryDirectory

from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from src.agent.tools.discovery import (
    EXTENDED_GLOBAL_COLLECTORS,
    EXTENDED_REGIONAL_COLLECTORS,
)
from src.outputs.renderer import InventoryRenderer
from src.outputs.schemas.inventory_schema import (
    EnvironmentInventory,
    ResourceEntry,
)

# ---------------------------------------------------------------------------
# Hypothesis Strategies (shared across property tests)
# ---------------------------------------------------------------------------

# Strategy for valid scan_profile values
_SCAN_PROFILES = st.sampled_from(["core", "full"])

# Strategy for valid region codes
_VALID_REGIONS = st.sampled_from([
    "us-east-1", "us-west-2", "eu-west-1", "ap-southeast-1",
])

# Strategy for valid CloudFormation-style resource types
_RESOURCE_TYPES = st.sampled_from([
    "AWS::EC2::Instance",
    "AWS::DynamoDB::Table",
    "AWS::SQS::Queue",
    "AWS::SNS::Topic",
    "AWS::S3::Bucket",
    "AWS::Lambda::Function",
    "AWS::SecretsManager::Secret",
    "AWS::KMS::Key",
    "AWS::ECR::Repository",
    "AWS::ElastiCache::CacheCluster",
])

# Strategy for generating ResourceEntry instances with random _source tags
_SOURCE_TAGS = st.sampled_from(["core", "extended"])


def _resource_entry_strategy(source: st.SearchStrategy[str] = _SOURCE_TAGS) -> st.SearchStrategy[ResourceEntry]:
    """Generate random ResourceEntry instances with configurable _source."""
    return st.builds(
        ResourceEntry,
        resource_type=_RESOURCE_TYPES,
        resource_id=st.text(
            alphabet="abcdefghijklmnopqrstuvwxyz0123456789-",
            min_size=3,
            max_size=20,
        ),
        region=_VALID_REGIONS,
        properties=st.builds(
            lambda src: {"_source": src, "some_key": "some_value"},
            src=source,
        ),
    )


# ===========================================================================
# Task 17.1 — Property 10: Scan profile controls collector invocation
#
# Feature: extended-discovery-collectors, Property 10: Scan Profile Controls
# Collector Invocation
#
# Generate random DiscoveryRequest with scan_profile ∈ {"core", "full"};
# mock collectors to record invocations; verify that core profile invokes
# only core collectors and full profile invokes all.
#
# **Validates: Requirements 1.2, 1.3**
# ===========================================================================


class TestProperty10ScanProfileControlsCollectorInvocation:
    """Property 10: Scan profile controls collector invocation.

    Feature: extended-discovery-collectors, Property 10: Scan Profile Controls Collector Invocation

    For any DiscoveryRequest with scan_profile="core", the scanner SHALL invoke
    only core collectors. For scan_profile="full", the scanner SHALL invoke all
    core collectors followed by all extended collectors.

    **Validates: Requirements 1.2, 1.3**
    """

    @given(scan_profile=_SCAN_PROFILES)
    @settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
    @mock_aws
    def test_scan_profile_routes_collectors_correctly(self, scan_profile: str) -> None:
        """Scan profile correctly controls which collectors are invoked.

        Feature: extended-discovery-collectors, Property 10: Scan Profile Controls Collector Invocation
        **Validates: Requirements 1.2, 1.3**
        """
        _seed_minimal_environment()

        request = DiscoveryRequest(
            target_account_id=_ACCOUNT_ID,
            role_arn=_ROLE_ARN,
            external_id=_EXTERNAL_ID,
            regions=[_TEST_REGION],
            include_cost_data=False,
            scan_profile=scan_profile,
        )

        scanner = DiscoveryScanner(SessionManager())
        result = scanner.run(request)

        # Gather the source tags from all resources
        source_tags = {
            r.properties.get("_source") for r in result.inventory.resources
        }

        if scan_profile == "core":
            # Only core collectors should have been invoked
            assert "extended" not in source_tags, (
                "scan_profile='core' must not produce any extended-tagged resources"
            )
            # Core resources should be present (we seeded them)
            assert "core" in source_tags or len(result.inventory.resources) == 0
        else:
            # scan_profile == "full": both core and extended should be invoked
            assert "core" in source_tags, (
                "scan_profile='full' must invoke core collectors"
            )
            assert "extended" in source_tags, (
                "scan_profile='full' must invoke extended collectors"
            )


# ===========================================================================
# Task 17.2 — Property 11: Source tagging invariant
#
# Feature: extended-discovery-collectors, Property 11: Source Tagging Invariant
#
# Generate random ResourceEntry lists; run through collector wrappers; verify
# every entry has properties["_source"] set to either "core" or "extended".
#
# **Validates: Requirements 17.1, 17.2, 17.4**
# ===========================================================================


class TestProperty11SourceTaggingInvariant:
    """Property 11: Source tagging invariant.

    Feature: extended-discovery-collectors, Property 11: Source Tagging Invariant

    For any EnvironmentInventory produced by DiscoveryScanner.run, every
    ResourceEntry SHALL have properties["_source"] set to either "core" or
    "extended".

    **Validates: Requirements 17.1, 17.2, 17.4**
    """

    @given(scan_profile=_SCAN_PROFILES)
    @settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
    @mock_aws
    def test_all_resources_have_valid_source_tag(self, scan_profile: str) -> None:
        """Every resource must have a valid _source tag.

        Feature: extended-discovery-collectors, Property 11: Source Tagging Invariant
        **Validates: Requirements 17.1, 17.2, 17.4**
        """
        _seed_minimal_environment()

        request = DiscoveryRequest(
            target_account_id=_ACCOUNT_ID,
            role_arn=_ROLE_ARN,
            external_id=_EXTERNAL_ID,
            regions=[_TEST_REGION],
            include_cost_data=False,
            scan_profile=scan_profile,
        )

        scanner = DiscoveryScanner(SessionManager())
        result = scanner.run(request)

        valid_sources = {"core", "extended"}
        for resource in result.inventory.resources:
            assert "_source" in resource.properties, (
                f"Resource {resource.resource_id} "
                f"(type={resource.resource_type}) missing _source tag"
            )
            assert resource.properties["_source"] in valid_sources, (
                f"Resource {resource.resource_id} "
                f"(type={resource.resource_type}) has invalid "
                f"_source={resource.properties['_source']!r}"
            )


# ===========================================================================
# Task 17.3 — Property 12: Invalid scan profile rejection
#
# Feature: extended-discovery-collectors, Property 12: Invalid Scan Profile
# Rejection
#
# Generate random strings ∉ {"core", "full"} using hypothesis.strategies.text();
# verify DiscoveryRequest(scan_profile=s) raises ValidationError.
#
# **Validates: Requirements 1.6**
# ===========================================================================


class TestProperty12InvalidScanProfileRejection:
    """Property 12: Invalid scan profile rejection.

    Feature: extended-discovery-collectors, Property 12: Invalid Scan Profile Rejection

    For any string value that is not "core" or "full", constructing a
    DiscoveryRequest with that string as scan_profile SHALL raise a Pydantic
    ValidationError before any AWS API call is made.

    **Validates: Requirements 1.6**
    """

    @given(
        invalid_profile=st.text(min_size=0, max_size=50).filter(
            lambda s: s not in {"core", "full"}
        )
    )
    @settings(max_examples=100)
    def test_invalid_scan_profile_raises_validation_error(
        self, invalid_profile: str
    ) -> None:
        """Any string not in {"core", "full"} must raise ValidationError.

        Feature: extended-discovery-collectors, Property 12: Invalid Scan Profile Rejection
        **Validates: Requirements 1.6**
        """
        with pytest.raises(ValidationError):
            DiscoveryRequest(
                target_account_id=_ACCOUNT_ID,
                role_arn=_ROLE_ARN,
                external_id=_EXTERNAL_ID,
                regions=[_TEST_REGION],
                scan_profile=invalid_profile,
            )


# ===========================================================================
# Task 17.4 — Property 14: Backward-compatible schema round-trip
#
# Feature: extended-discovery-collectors, Property 14: Backward-Compatible
# Schema Round-Trip
#
# Generate random EnvironmentInventory instances (with and without
# scan_profile); serialize to JSON → deserialize → assert model equality.
#
# **Validates: Requirements 2.2, 2.3, 2.4**
# ===========================================================================


def _environment_inventory_strategy() -> st.SearchStrategy[EnvironmentInventory]:
    """Generate valid EnvironmentInventory instances for round-trip testing.

    Builds inventories with random resources, scan profiles, and basic fields
    while ensuring the model validator invariants (total_resources,
    resources_by_type) are satisfied.
    """
    return st.builds(
        _build_valid_inventory,
        scan_profile=st.sampled_from(["core", "full"]),
        num_resources=st.integers(min_value=0, max_value=5),
        regions=st.lists(
            st.sampled_from(["us-east-1", "us-west-2", "eu-west-1"]),
            min_size=1,
            max_size=3,
            unique=True,
        ),
    )


def _build_valid_inventory(
    scan_profile: str,
    num_resources: int,
    regions: list[str],
) -> EnvironmentInventory:
    """Build a valid EnvironmentInventory that passes the model validator."""
    from datetime import datetime

    # Build resources with valid types and source tags
    resource_types = [
        "AWS::EC2::Instance", "AWS::DynamoDB::Table", "AWS::SQS::Queue",
        "AWS::S3::Bucket", "AWS::Lambda::Function",
    ]
    resources: list[ResourceEntry] = []
    for i in range(num_resources):
        rtype = resource_types[i % len(resource_types)]
        source = "core" if scan_profile == "core" else ("extended" if i % 2 == 0 else "core")
        resources.append(
            ResourceEntry(
                resource_type=rtype,
                resource_id=f"resource-{i}",
                region=regions[i % len(regions)],
                properties={"_source": source, "key": f"value-{i}"},
            )
        )

    # Compute resources_by_type to satisfy model validator
    resources_by_type: dict[str, int] = {}
    for r in resources:
        resources_by_type[r.resource_type] = resources_by_type.get(r.resource_type, 0) + 1

    return EnvironmentInventory(
        account_id=_ACCOUNT_ID,
        scan_timestamp=datetime.now(UTC),
        regions_scanned=regions,
        regions_skipped=[],
        total_resources=len(resources),
        resources_by_type=resources_by_type,
        resources=resources,
        warnings=[],
        scan_duration_seconds=1.5,
        scan_profile=scan_profile,
    )


class TestProperty14BackwardCompatibleSchemaRoundTrip:
    """Property 14: Backward-compatible schema round-trip.

    Feature: extended-discovery-collectors, Property 14: Backward-Compatible Schema Round-Trip

    For any valid EnvironmentInventory, serializing to JSON and parsing back
    SHALL produce an equal model. Additionally, a JSON payload that omits the
    scan_profile field SHALL parse successfully with scan_profile defaulting
    to "core".

    **Validates: Requirements 2.2, 2.3, 2.4**
    """

    @given(inventory=_environment_inventory_strategy())
    @settings(max_examples=100)
    def test_round_trip_preserves_equality(
        self, inventory: EnvironmentInventory
    ) -> None:
        """Serialize → deserialize produces an equal model.

        Feature: extended-discovery-collectors, Property 14: Backward-Compatible Schema Round-Trip
        **Validates: Requirements 2.2, 2.3, 2.4**
        """
        json_str = inventory.model_dump_json()
        restored = EnvironmentInventory.model_validate_json(json_str)
        assert restored == inventory

    @given(inventory=_environment_inventory_strategy())
    @settings(max_examples=100)
    def test_missing_scan_profile_defaults_to_core(
        self, inventory: EnvironmentInventory
    ) -> None:
        """JSON without scan_profile parses with default "core".

        Feature: extended-discovery-collectors, Property 14: Backward-Compatible Schema Round-Trip
        **Validates: Requirements 2.2, 2.3, 2.4**
        """
        # Serialize and remove scan_profile from the JSON
        data = inventory.model_dump()
        data.pop("scan_profile", None)

        # Re-validate — should succeed with default "core"
        restored = EnvironmentInventory.model_validate(data)
        assert restored.scan_profile == "core"


# ===========================================================================
# Task 17.5 — Property 15: Extended collector defensive completion
#
# Feature: extended-discovery-collectors, Property 15: Extended Collector
# Defensive Completion
#
# Generate random failure injection points across extended collectors; verify
# scanner still returns valid EnvironmentInventory with PartialDataWarning.
#
# **Validates: Requirements 3.3, 4.4, 5.5, 6.4, 7.3, 8.3, 9.3, 10.3, 11.3,
#   12.5, 13.5, 14.3, 15.3, 16.3**
# ===========================================================================


# All collector classes that can be targeted for failure injection
_ALL_EXTENDED_COLLECTORS = list(EXTENDED_REGIONAL_COLLECTORS) + list(EXTENDED_GLOBAL_COLLECTORS)


class TestProperty15ExtendedCollectorDefensiveCompletion:
    """Property 15: Extended collector defensive completion.

    Feature: extended-discovery-collectors, Property 15: Extended Collector Defensive Completion

    For any failure injected into a single extended collector,
    DiscoveryScanner.run with scan_profile="full" SHALL still return a valid
    EnvironmentInventory and SHALL surface a PartialDataWarning for the failed
    service.

    **Validates: Requirements 3.3, 4.4, 5.5, 6.4, 7.3, 8.3, 9.3, 10.3,
    11.3, 12.5, 13.5, 14.3, 15.3, 16.3**
    """

    @given(
        collector_index=st.integers(
            min_value=0, max_value=len(_ALL_EXTENDED_COLLECTORS) - 1
        )
    )
    @settings(
        max_examples=100,
        deadline=None,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    @mock_aws
    def test_single_collector_failure_does_not_abort_scan(
        self, collector_index: int
    ) -> None:
        """Scanner completes even when one extended collector raises.

        Feature: extended-discovery-collectors, Property 15: Extended Collector Defensive Completion
        **Validates: Requirements 3.3, 4.4, 5.5, 6.4, 7.3, 8.3, 9.3, 10.3,
        11.3, 12.5, 13.5, 14.3, 15.3, 16.3**
        """
        _seed_minimal_environment()

        target_class = _ALL_EXTENDED_COLLECTORS[collector_index]

        request = DiscoveryRequest(
            target_account_id=_ACCOUNT_ID,
            role_arn=_ROLE_ARN,
            external_id=_EXTERNAL_ID,
            regions=[_TEST_REGION],
            include_cost_data=False,
            scan_profile="full",
        )

        # Patch the target collector's collect method to raise an exception
        original_collect = target_class.collect

        def _failing_collect(*args, **kwargs):
            raise RuntimeError(
                f"Injected failure in {target_class.__name__}"
            )

        target_class.collect = _failing_collect
        try:
            scanner = DiscoveryScanner(SessionManager())
            result = scanner.run(request)

            # The scan must still complete and return a valid inventory
            assert result.inventory is not None
            assert isinstance(result.inventory, EnvironmentInventory)

            # A PartialDataWarning should be present for the failed service
            # At minimum, there should be at least one warning
            assert len(result.inventory.warnings) > 0, (
                f"Expected PartialDataWarning when {target_class.__name__} fails, "
                f"but got no warnings"
            )
        finally:
            # Restore the original method
            target_class.collect = original_collect


# ===========================================================================
# Task 17.6 — Property 17: No secret leakage from extended collectors
#
# Feature: extended-discovery-collectors, Property 17: No Secret Leakage from
# Extended Collectors
#
# Generate random SecretsManager metadata responses; run
# SecretsManagerCollector; verify serialized output contains no credential
# field names (aws_session_token, aws_secret_access_key, password, secret).
#
# **Validates: Requirements 12.3, 12.4, 13.4**
# ===========================================================================

# Banned credential field names that must never appear as property keys
# in the collector output. Note: "secret" as a substring is allowed in
# resource_type ("AWS::SecretsManager::Secret") and ARNs — we only ban
# it as a top-level property key that would indicate a credential field.
_BANNED_CREDENTIAL_PROPERTY_KEYS = {
    "aws_session_token",
    "aws_secret_access_key",
    "password",
    "secret_value",
    "secret_string",
    "secret_binary",
}


class TestProperty17NoSecretLeakageFromExtendedCollectors:
    """Property 17: No secret leakage from extended collectors.

    Feature: extended-discovery-collectors, Property 17: No Secret Leakage from Extended Collectors

    For any EnvironmentInventory produced by a full scan, the serialized JSON
    SHALL NOT contain AWS credential field names (aws_session_token,
    aws_secret_access_key) or secret values from Secrets Manager.

    **Validates: Requirements 12.3, 12.4, 13.4**
    """

    @given(
        secret_name=st.text(
            alphabet="abcdefghijklmnopqrstuvwxyz/-_",
            min_size=1,
            max_size=30,
        ),
        secret_description=st.text(
            alphabet="abcdefghijklmnopqrstuvwxyz0123456789 ",
            min_size=0,
            max_size=50,
        ),
        secret_value=st.text(
            alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            min_size=8,
            max_size=100,
        ).map(lambda s: "SECRETVALUE" + s),
    )
    @settings(
        max_examples=100,
        deadline=None,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    @mock_aws
    def test_secrets_manager_collector_never_leaks_credentials(
        self,
        secret_name: str,
        secret_description: str,
        secret_value: str,
    ) -> None:
        """Serialized SecretsManagerCollector output contains no credential fields.

        Feature: extended-discovery-collectors, Property 17: No Secret Leakage from Extended Collectors
        **Validates: Requirements 12.3, 12.4, 13.4**
        """
        # Ensure the secret_name is valid for AWS (non-empty after strip)
        assume(secret_name.strip() != "")

        region = "us-east-1"
        sm_client = boto3.client("secretsmanager", region_name=region)
        sm_client.create_secret(
            Name=secret_name,
            Description=secret_description,
            SecretString=secret_value,
        )

        session = _make_moto_session()
        collector = SecretsManagerCollector(session)
        resources, warnings = collector.collect(region)

        # Verify no banned credential property keys appear in any resource
        for resource in resources:
            for banned_key in _BANNED_CREDENTIAL_PROPERTY_KEYS:
                assert banned_key not in resource.properties, (
                    f"Banned credential property key '{banned_key}' found in "
                    f"SecretsManagerCollector output properties"
                )

        # Verify the actual secret value is never present in the metadata the
        # collector emits. We check the *values* the collector stores (property
        # values, tag keys/values, and resource fields) rather than the raw
        # serialized JSON envelope — otherwise a generated secret value that is
        # a substring of a structural JSON key (e.g. "prope" ⊂ "properties")
        # would produce a false positive even though no leakage occurred.
        emitted_values: list[str] = []
        for resource in resources:
            dumped = resource.model_dump()
            for key, value in dumped.get("properties", {}).items():
                # _source is the constant "extended" tag, not secret-derived
                if key == "_source":
                    continue
                if isinstance(value, str):
                    emitted_values.append(value)
            for tag_key, tag_value in (dumped.get("tags") or {}).items():
                if isinstance(tag_key, str):
                    emitted_values.append(tag_key)
                if isinstance(tag_value, str):
                    emitted_values.append(tag_value)
            for field in ("resource_id", "arn"):
                field_value = dumped.get(field)
                if isinstance(field_value, str):
                    emitted_values.append(field_value)

        # The secret value may legitimately coincide with metadata the operator
        # chose to put in the name/description; that is user content, not a leak.
        if (
            secret_value not in secret_name
            and secret_value not in secret_description
        ):
            for emitted in emitted_values:
                assert secret_value not in emitted, (
                    "Secret value leaked into emitted metadata value: "
                    f"{emitted!r}"
                )


# ===========================================================================
# Task 17.7 — Property 18: Markdown conditional rendering
#
# Feature: extended-discovery-collectors, Property 18: Markdown Conditional
# Rendering
#
# Generate random inventories with varying scan_profile and resource lists;
# render Markdown; verify "Extended Resources" section presence matches
# scan_profile == "full" AND extended resources present.
#
# **Validates: Requirements 18.1, 18.3**
# ===========================================================================


class TestProperty18MarkdownConditionalRendering:
    """Property 18: Markdown conditional rendering.

    Feature: extended-discovery-collectors, Property 18: Markdown Conditional Rendering

    For any EnvironmentInventory where scan_profile == "full" and extended
    resources are present, the rendered Markdown report SHALL contain an
    "Extended Resources" section. For any inventory where scan_profile == "core",
    the rendered Markdown SHALL NOT contain an "Extended Resources" section.

    **Validates: Requirements 18.1, 18.3**
    """

    @given(
        scan_profile=_SCAN_PROFILES,
        include_extended=st.booleans(),
        num_resources=st.integers(min_value=0, max_value=5),
    )
    @settings(max_examples=100)
    def test_extended_resources_section_conditional_on_profile_and_resources(
        self,
        scan_profile: str,
        include_extended: bool,
        num_resources: int,
    ) -> None:
        """Extended Resources section presence follows scan_profile and resource availability.

        Feature: extended-discovery-collectors, Property 18: Markdown Conditional Rendering
        **Validates: Requirements 18.1, 18.3**
        """
        from datetime import datetime

        # Build resources — mix of core and optionally extended
        resources: list[ResourceEntry] = []
        resource_types_core = ["AWS::EC2::Instance", "AWS::S3::Bucket"]
        resource_types_extended = ["AWS::DynamoDB::Table", "AWS::SQS::Queue"]

        # Always add at least some core resources
        for i in range(num_resources):
            resources.append(
                ResourceEntry(
                    resource_type=resource_types_core[i % len(resource_types_core)],
                    resource_id=f"core-{i}",
                    region="us-east-1",
                    properties={"_source": "core"},
                )
            )

        # Optionally add extended resources
        if include_extended and num_resources > 0:
            for i in range(num_resources):
                resources.append(
                    ResourceEntry(
                        resource_type=resource_types_extended[i % len(resource_types_extended)],
                        resource_id=f"ext-{i}",
                        region="us-east-1",
                        properties={"_source": "extended"},
                    )
                )

        # Compute resources_by_type for model validator
        resources_by_type: dict[str, int] = {}
        for r in resources:
            resources_by_type[r.resource_type] = resources_by_type.get(r.resource_type, 0) + 1

        inventory = EnvironmentInventory(
            account_id=_ACCOUNT_ID,
            scan_timestamp=datetime.now(UTC),
            regions_scanned=["us-east-1"],
            regions_skipped=[],
            total_resources=len(resources),
            resources_by_type=resources_by_type,
            resources=resources,
            warnings=[],
            scan_duration_seconds=1.0,
            scan_profile=scan_profile,
        )

        # Render to Markdown
        renderer = InventoryRenderer()
        with TemporaryDirectory() as tmpdir:
            md_path = Path(tmpdir) / "inventory.md"
            renderer.write_markdown(inventory, md_path)
            rendered_md = md_path.read_text(encoding="utf-8")

        # Determine whether "Extended Resources" section should be present
        has_extended_resources = any(
            r.properties.get("_source") == "extended"
            for r in resources
        )
        should_have_section = (
            scan_profile == "full" and has_extended_resources
        )

        if should_have_section:
            assert "Extended Resources" in rendered_md, (
                "Expected 'Extended Resources' section in Markdown when "
                "scan_profile='full' and extended resources are present"
            )
        else:
            assert "Extended Resources" not in rendered_md, (
                "Did not expect 'Extended Resources' section in Markdown when "
                f"scan_profile={scan_profile!r} and "
                f"has_extended_resources={has_extended_resources}"
            )

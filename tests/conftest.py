"""Shared pytest fixtures for AcquireKit tests.

Provides:

* ``aws_credentials`` (autouse) — populates dummy AWS env vars so moto can
  sign mocked requests and so a stray real boto3 client never reaches the
  real AWS APIs.

* ``moto_acquired_account`` — multi-region moto-backed sandbox used by the
  Module 1 Discovery integration tests (task 13.1). Populates two regions
  with VPCs (one with a cross-account VPC peering connection), 15 EC2
  instances, 3 RDS instances, ~5 IAM roles (one with a foreign-account
  trust principal), 4 S3 buckets (one with a bucket policy granting
  read access to a foreign account), and 1 Lambda function. The seed
  data lives in ``tests/fixtures/sample_account_data.json`` so the
  expected-output fixture (``tests/fixtures/expected_inventory.json``)
  can correlate counts.

The fixture pre-seeds a single peer VPC inside the *foreign* account's
moto backend (via ``moto.ec2.ec2_backends``) so that
``CreateVpcPeeringConnection`` can succeed with
``AccepterVpcInfo.OwnerId == foreign_account_id`` — the same shape a real
cross-account peering exposes via ``DescribeVpcPeeringConnections`` in the
scanned account. The foreign VPC is invisible to ``describe_vpcs`` in the
scanned account, so it does not pollute the inventory's VPC count.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import boto3
import pytest
from moto import mock_aws
from moto.ec2 import ec2_backends

_FIXTURES_DIR: Path = Path(__file__).parent / "fixtures"
_SAMPLE_ACCOUNT_DATA_PATH: Path = _FIXTURES_DIR / "sample_account_data.json"


@pytest.fixture(autouse=True)
def aws_credentials() -> None:
    """Mocked AWS credentials for moto. Prevents accidental real API calls."""
    os.environ["AWS_ACCESS_KEY_ID"] = "testing"
    os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
    os.environ["AWS_SECURITY_TOKEN"] = "testing"
    os.environ["AWS_SESSION_TOKEN"] = "testing"
    os.environ["AWS_DEFAULT_REGION"] = "us-east-1"


# ---------------------------------------------------------------------------
# Module 1 Discovery integration fixture
# ---------------------------------------------------------------------------


def _load_sample_account_data() -> dict[str, Any]:
    """Read ``tests/fixtures/sample_account_data.json`` into a dict."""
    return json.loads(_SAMPLE_ACCOUNT_DATA_PATH.read_text())


def _build_iam_trust_policy(
    trust_kind: str, account_id: str, foreign_account_id: str
) -> dict[str, Any]:
    """Construct an IAM AssumeRolePolicyDocument for one of the seeded kinds.

    Four kinds are recognized:

    * ``self`` — same-account principal (the standard intra-account role).
    * ``lambda-service`` — AWS service principal trust (Lambda execution role).
    * ``ec2-service`` — AWS service principal trust (EC2 instance profile).
    * ``foreign`` — references the foreign account's root principal so the
      ``CrossAccountReferenceCollector`` (task 7.4) can detect it.
    """
    if trust_kind == "self":
        principal: dict[str, Any] = {"AWS": f"arn:aws:iam::{account_id}:root"}
    elif trust_kind == "lambda-service":
        principal = {"Service": "lambda.amazonaws.com"}
    elif trust_kind == "ec2-service":
        principal = {"Service": "ec2.amazonaws.com"}
    elif trust_kind == "foreign":
        principal = {"AWS": f"arn:aws:iam::{foreign_account_id}:root"}
    else:
        raise ValueError(f"Unknown IAM trust kind: {trust_kind!r}")

    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": principal,
                "Action": "sts:AssumeRole",
            }
        ],
    }


def _build_foreign_bucket_policy(
    bucket_name: str, foreign_account_id: str
) -> dict[str, Any]:
    """Bucket policy granting ``s3:GetObject`` to the foreign account root.

    This is the canonical shape the ``CrossAccountReferenceCollector``
    looks for when scanning S3 bucket policies (Requirement 4.2).
    """
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowForeignReadOnly",
                "Effect": "Allow",
                "Principal": {
                    "AWS": f"arn:aws:iam::{foreign_account_id}:root"
                },
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [
                    f"arn:aws:s3:::{bucket_name}",
                    f"arn:aws:s3:::{bucket_name}/*",
                ],
            }
        ],
    }


def _purge_default_vpc(ec2_client: Any) -> None:
    """Delete moto's auto-created default VPC for the current region.

    moto stands up a default VPC in every region with one subnet per AZ,
    a default SG, an IGW, and a route table. Leaving them in place would
    inflate the inventory's resource counts non-deterministically (the
    number of default subnets equals the AZ count of the simulated region
    and changes across moto versions). We tear them down so the
    integration test can assert exact counts.
    """
    default_vpcs = [
        v for v in ec2_client.describe_vpcs()["Vpcs"] if v.get("IsDefault")
    ]
    for vpc in default_vpcs:
        vpc_id = vpc["VpcId"]
        # Subnets first.
        subnets = ec2_client.describe_subnets(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
        )["Subnets"]
        for subnet in subnets:
            ec2_client.delete_subnet(SubnetId=subnet["SubnetId"])
        # Detach + delete attached IGWs.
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
        # The VPC delete also clears its default SG and main route table.
        ec2_client.delete_vpc(VpcId=vpc_id)


def _seed_vpc(
    ec2_client: Any, vpc_spec: dict[str, Any]
) -> dict[str, Any]:
    """Create one VPC plus its subnets, an Internet Gateway for public
    subnets, and a route table whose default route targets the IGW.

    Returns a dict with the created ``VpcId`` and a list of subnet specs
    (with ``SubnetId`` filled in) so the caller can wire up additional
    relationships (peering, etc.).
    """
    vpc = ec2_client.create_vpc(CidrBlock=vpc_spec["cidr"])["Vpc"]
    vpc_id = vpc["VpcId"]
    ec2_client.create_tags(
        Resources=[vpc_id],
        Tags=[{"Key": "Name", "Value": vpc_spec["name"]}],
    )

    # Internet Gateway + main public route table so at least one subnet's
    # is_public classification is True (exercises the VpcCollector's
    # route-table walk in task 6.1).
    igw = ec2_client.create_internet_gateway()["InternetGateway"]
    igw_id = igw["InternetGatewayId"]
    ec2_client.attach_internet_gateway(
        InternetGatewayId=igw_id, VpcId=vpc_id
    )

    public_rtb = ec2_client.create_route_table(VpcId=vpc_id)["RouteTable"]
    public_rtb_id = public_rtb["RouteTableId"]
    ec2_client.create_route(
        RouteTableId=public_rtb_id,
        DestinationCidrBlock="0.0.0.0/0",
        GatewayId=igw_id,
    )

    created_subnets: list[dict[str, Any]] = []
    for subnet_spec in vpc_spec.get("subnets", []):
        subnet = ec2_client.create_subnet(
            VpcId=vpc_id,
            CidrBlock=subnet_spec["cidr"],
            AvailabilityZone=subnet_spec["az"],
        )["Subnet"]
        subnet_id = subnet["SubnetId"]
        if subnet_spec.get("is_public"):
            ec2_client.associate_route_table(
                RouteTableId=public_rtb_id, SubnetId=subnet_id
            )
        created_subnets.append(
            {
                "SubnetId": subnet_id,
                "CidrBlock": subnet_spec["cidr"],
                "AvailabilityZone": subnet_spec["az"],
                "is_public": subnet_spec.get("is_public", False),
            }
        )

    return {
        "VpcId": vpc_id,
        "Region": vpc_spec["region"],
        "CidrBlock": vpc_spec["cidr"],
        "Subnets": created_subnets,
    }


def _seed_ec2_instances(
    ec2_client: Any, region: str, count: int, subnet_id: str
) -> list[str]:
    """Launch ``count`` t3.micro instances into ``subnet_id``.

    moto accepts an arbitrary AMI ID. Instances are placed in the explicit
    subnet so they associate with the seeded VPC's default SG, keeping the
    SecurityGroup count deterministic.
    """
    if count <= 0:
        return []
    response = ec2_client.run_instances(
        ImageId="ami-12345678",
        MinCount=count,
        MaxCount=count,
        InstanceType="t3.micro",
        SubnetId=subnet_id,
    )
    return [inst["InstanceId"] for inst in response["Instances"]]


def _seed_rds_instance(
    rds_spec: dict[str, Any], vpc_security_group_ids: list[str]
) -> None:
    """Create one RDS DB instance per spec entry.

    Pass at least one VPC security group ID explicitly: the fixture
    deletes moto's default VPC (and therefore its default SG), so the
    default-SG fallback inside moto's RDS model would otherwise raise.
    """
    rds = boto3.client("rds", region_name=rds_spec["region"])
    rds.create_db_instance(
        DBInstanceIdentifier=rds_spec["identifier"],
        Engine=rds_spec["engine"],
        DBInstanceClass="db.t3.micro",
        MasterUsername="admin",
        MasterUserPassword="ChangeMe123!",  # pragma: allowlist secret
        AllocatedStorage=20,
        VpcSecurityGroupIds=vpc_security_group_ids,
    )


def _seed_iam_roles(
    iam_client: Any,
    role_specs: list[dict[str, Any]],
    account_id: str,
    foreign_account_id: str,
) -> None:
    """Create every IAM role in ``role_specs``."""
    for role_spec in role_specs:
        trust_policy = _build_iam_trust_policy(
            role_spec["trust"], account_id, foreign_account_id
        )
        iam_client.create_role(
            RoleName=role_spec["name"],
            AssumeRolePolicyDocument=json.dumps(trust_policy),
        )


def _seed_s3_bucket(
    bucket_spec: dict[str, Any], foreign_account_id: str
) -> None:
    """Create one S3 bucket; attach the foreign-account policy when flagged."""
    region = bucket_spec["region"]
    bucket_name = bucket_spec["name"]
    s3 = boto3.client("s3", region_name=region)
    if region == "us-east-1":
        # us-east-1 must NOT receive a LocationConstraint per AWS S3 contract.
        s3.create_bucket(Bucket=bucket_name)
    else:
        s3.create_bucket(
            Bucket=bucket_name,
            CreateBucketConfiguration={"LocationConstraint": region},
        )
    if bucket_spec.get("policy_grants_to_foreign"):
        policy = _build_foreign_bucket_policy(bucket_name, foreign_account_id)
        s3.put_bucket_policy(Bucket=bucket_name, Policy=json.dumps(policy))


def _seed_lambda_function(
    function_spec: dict[str, Any], lambda_role_arn: str
) -> None:
    """Create one Lambda function with a minimal in-line ZIP payload.

    moto accepts any non-empty ``ZipFile`` blob — there's no real handler
    invocation in tests.
    """
    lmb = boto3.client("lambda", region_name=function_spec["region"])
    lmb.create_function(
        FunctionName=function_spec["name"],
        Runtime="python3.11",
        Role=lambda_role_arn,
        Handler="index.handler",
        Code={"ZipFile": b"fake-zip-payload"},
        Description="Seeded by moto_acquired_account fixture (task 13.1).",
    )


def _seed_vpc_peering_with_foreign_account(
    region: str,
    requester_vpc_id: str,
    foreign_account_id: str,
) -> str:
    """Create a true cross-account VPC peering against a foreign-owned peer.

    moto 5.x's ``CreateVpcPeeringConnection`` resolves the peer VPC via
    ``ec2_backends[PeerOwnerId][PeerRegion]``. We pre-seed a peer VPC
    directly inside the foreign account's backend so the create call
    succeeds with ``AccepterVpcInfo.OwnerId == foreign_account_id`` — the
    same shape a real cross-account peering exposes via
    ``DescribeVpcPeeringConnections``. The foreign VPC is invisible to
    ``describe_vpcs`` in the scanned account, so it does not inflate the
    VPC count in the resulting inventory.
    """
    foreign_backend = ec2_backends[foreign_account_id][region]
    foreign_peer = foreign_backend.create_vpc(cidr_block="172.30.0.0/16")

    ec2 = boto3.client("ec2", region_name=region)
    pcx = ec2.create_vpc_peering_connection(
        VpcId=requester_vpc_id,
        PeerVpcId=foreign_peer.id,
        PeerOwnerId=foreign_account_id,
    )
    return pcx["VpcPeeringConnection"]["VpcPeeringConnectionId"]


@pytest.fixture
def moto_acquired_account() -> Iterator[dict[str, Any]]:
    """Stand up a multi-region moto sandbox seeded for the Module 1 spec.

    Yields the parsed ``sample_account_data.json`` dict so integration
    tests can correlate expected counts against the seed.

    The ``mock_aws()`` context wraps the entire fixture body so every
    boto3 client constructed inside the ``yield`` (by either the fixture
    or the test) hits the in-memory moto backends. We intentionally do NOT
    construct an STS-assumed session here — the integration test uses its
    own ``SessionManager.assume(...)`` call inside the same ``mock_aws``
    context to exercise the production code path end-to-end.
    """
    data = _load_sample_account_data()
    account_id: str = data["account_id"]
    foreign_account_id: str = data["foreign_account_id"]

    with mock_aws():
        # Track the default SG ID for the first seeded VPC in each region
        # so RDS instances can be launched against an explicit SG (the
        # fixture deletes the moto-default VPC, so RDS's default-SG
        # fallback would otherwise NPE).
        default_sg_by_region: dict[str, str] = {}

        # ---- Per-region scaffolding ------------------------------------
        for region in data["regions"]:
            ec2 = boto3.client("ec2", region_name=region)

            # Tear down moto's auto-created default VPC so the inventory
            # counts in expected_inventory.json stay deterministic across
            # moto versions and AZ counts.
            _purge_default_vpc(ec2)

            # VPCs (and their subnets / IGW / route tables) for this region.
            region_vpcs = [
                v for v in data["vpcs"] if v["region"] == region
            ]
            first_subnet_id_for_region: str | None = None
            first_vpc_id_for_region: str | None = None
            for vpc_spec in region_vpcs:
                created = _seed_vpc(ec2, vpc_spec)
                if first_subnet_id_for_region is None and created["Subnets"]:
                    first_subnet_id_for_region = created["Subnets"][0][
                        "SubnetId"
                    ]
                if first_vpc_id_for_region is None:
                    first_vpc_id_for_region = created["VpcId"]
                if vpc_spec.get("peering_with_foreign_account"):
                    _seed_vpc_peering_with_foreign_account(
                        region=region,
                        requester_vpc_id=created["VpcId"],
                        foreign_account_id=foreign_account_id,
                    )

            # Capture the default SG ID for this region's first seeded VPC.
            if first_vpc_id_for_region is not None:
                sg_response = ec2.describe_security_groups(
                    Filters=[
                        {"Name": "vpc-id", "Values": [first_vpc_id_for_region]},
                        {"Name": "group-name", "Values": ["default"]},
                    ]
                )
                if sg_response["SecurityGroups"]:
                    default_sg_by_region[region] = sg_response[
                        "SecurityGroups"
                    ][0]["GroupId"]

            # EC2 instances per region land in the first seeded subnet so
            # they share that VPC's default SG.
            instance_count = data["ec2_instances_per_region"].get(region, 0)
            if instance_count and first_subnet_id_for_region is not None:
                _seed_ec2_instances(
                    ec2_client=ec2,
                    region=region,
                    count=instance_count,
                    subnet_id=first_subnet_id_for_region,
                )

        # ---- RDS instances (per-region) -------------------------------
        for rds_spec in data["rds_instances"]:
            sg_id = default_sg_by_region.get(rds_spec["region"])
            _seed_rds_instance(
                rds_spec, vpc_security_group_ids=[sg_id] if sg_id else []
            )

        # ---- IAM (global) ----------------------------------------------
        iam = boto3.client("iam", region_name="us-east-1")
        _seed_iam_roles(
            iam_client=iam,
            role_specs=data["iam_roles"],
            account_id=account_id,
            foreign_account_id=foreign_account_id,
        )
        # The Lambda needs an execution role ARN. The seeded
        # ``AcmeLambdaRole`` is a Lambda service-principal trust role,
        # so we look up its ARN here.
        lambda_role_arn = iam.get_role(RoleName="AcmeLambdaRole")["Role"]["Arn"]

        # ---- S3 (global namespace, regional storage) -------------------
        for bucket_spec in data["s3_buckets"]:
            _seed_s3_bucket(bucket_spec, foreign_account_id)

        # ---- Lambda functions ------------------------------------------
        for function_spec in data["lambda_functions"]:
            _seed_lambda_function(function_spec, lambda_role_arn)

        yield data

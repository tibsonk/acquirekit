"""Which collectors run in a default scan (core) and with extended discovery."""

from __future__ import annotations

from acquirekit.agent.tools.discovery.collectors.cloudformation import CloudFormationCollector
from acquirekit.agent.tools.discovery.collectors.cloudfront import CloudFrontCollector
from acquirekit.agent.tools.discovery.collectors.config import ConfigCollector
from acquirekit.agent.tools.discovery.collectors.cost_explorer import CostExplorerCollector
from acquirekit.agent.tools.discovery.collectors.cross_account import CrossAccountReferenceCollector
from acquirekit.agent.tools.discovery.collectors.dynamodb import DynamoDbCollector
from acquirekit.agent.tools.discovery.collectors.ebs import EbsCollector
from acquirekit.agent.tools.discovery.collectors.ec2 import (
    Ec2InstanceCollector,
    SecurityGroupCollector,
    VpcCollector,
)
from acquirekit.agent.tools.discovery.collectors.ecr import EcrCollector
from acquirekit.agent.tools.discovery.collectors.ecs import EcsCollector
from acquirekit.agent.tools.discovery.collectors.efs import EfsCollector
from acquirekit.agent.tools.discovery.collectors.eks import EksCollector
from acquirekit.agent.tools.discovery.collectors.elasticache import ElastiCacheCollector
from acquirekit.agent.tools.discovery.collectors.elb import ElbCollector
from acquirekit.agent.tools.discovery.collectors.iam import IamCollector
from acquirekit.agent.tools.discovery.collectors.kms import KmsCollector
from acquirekit.agent.tools.discovery.collectors.lambda_functions import LambdaCollector
from acquirekit.agent.tools.discovery.collectors.opensearch import OpenSearchCollector
from acquirekit.agent.tools.discovery.collectors.rds import RdsCollector
from acquirekit.agent.tools.discovery.collectors.redshift import RedshiftCollector
from acquirekit.agent.tools.discovery.collectors.resource_explorer import ResourceExplorerCollector
from acquirekit.agent.tools.discovery.collectors.route53 import Route53Collector
from acquirekit.agent.tools.discovery.collectors.s3 import S3BucketCollector
from acquirekit.agent.tools.discovery.collectors.secrets_manager import SecretsManagerCollector
from acquirekit.agent.tools.discovery.collectors.sns import SnsCollector
from acquirekit.agent.tools.discovery.collectors.sqs import SqsCollector

# ---------------------------------------------------------------------------
# Collector registry tuples (task 2.1 — extended-discovery-collectors spec)
# (design.md §"Component 1: Extended Collector Registry";
#  Requirements 20.1, 20.3, 20.4)
# ---------------------------------------------------------------------------

# Core regional collectors (the 10 existing classes iterated per-region).
# Listed here for reference; the scanner currently instantiates them inline.
CORE_REGIONAL_COLLECTORS: tuple[type, ...] = (
    Ec2InstanceCollector,
    VpcCollector,
    SecurityGroupCollector,
    RdsCollector,
    LambdaCollector,
    EcsCollector,
    EksCollector,
    CloudFormationCollector,
    ConfigCollector,
    ResourceExplorerCollector,
)


# Core global collectors (IAM, S3, CostExplorer, CrossAccountReference).
CORE_GLOBAL_COLLECTORS: tuple[type, ...] = (
    IamCollector,
    S3BucketCollector,
    CostExplorerCollector,
    CrossAccountReferenceCollector,
)


# Extended regional collectors — all 12 extended regional collector classes
# wired for scan_profile="full" (Requirements 20.1, 20.3).
EXTENDED_REGIONAL_COLLECTORS: tuple[type, ...] = (
    DynamoDbCollector,
    ElastiCacheCollector,
    ElbCollector,
    EbsCollector,
    EfsCollector,
    SqsCollector,
    SnsCollector,
    SecretsManagerCollector,
    KmsCollector,
    EcrCollector,
    RedshiftCollector,
    OpenSearchCollector,
)


# Extended global collectors — Route53 and CloudFront for scan_profile="full"
# (Requirements 20.1, 20.3).
EXTENDED_GLOBAL_COLLECTORS: tuple[type, ...] = (
    Route53Collector,
    CloudFrontCollector,
)

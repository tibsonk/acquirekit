"""One module per AWS service. Each collector is read-only and never raises out of ``collect``.

To add a collector, see CONTRIBUTING.md (\"Add a collector\").
"""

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
from acquirekit.agent.tools.discovery.collectors.registry import (
    CORE_GLOBAL_COLLECTORS,
    CORE_REGIONAL_COLLECTORS,
    EXTENDED_GLOBAL_COLLECTORS,
    EXTENDED_REGIONAL_COLLECTORS,
)
from acquirekit.agent.tools.discovery.collectors.resource_explorer import ResourceExplorerCollector
from acquirekit.agent.tools.discovery.collectors.route53 import Route53Collector
from acquirekit.agent.tools.discovery.collectors.s3 import S3BucketCollector
from acquirekit.agent.tools.discovery.collectors.secrets_manager import SecretsManagerCollector
from acquirekit.agent.tools.discovery.collectors.sns import SnsCollector
from acquirekit.agent.tools.discovery.collectors.sqs import SqsCollector

__all__ = [
    "CORE_GLOBAL_COLLECTORS",
    "CORE_REGIONAL_COLLECTORS",
    "EXTENDED_GLOBAL_COLLECTORS",
    "EXTENDED_REGIONAL_COLLECTORS",
    "CloudFormationCollector",
    "CloudFrontCollector",
    "ConfigCollector",
    "CostExplorerCollector",
    "CrossAccountReferenceCollector",
    "DynamoDbCollector",
    "EbsCollector",
    "Ec2InstanceCollector",
    "EcrCollector",
    "EcsCollector",
    "EfsCollector",
    "EksCollector",
    "ElastiCacheCollector",
    "ElbCollector",
    "IamCollector",
    "KmsCollector",
    "LambdaCollector",
    "OpenSearchCollector",
    "RdsCollector",
    "RedshiftCollector",
    "ResourceExplorerCollector",
    "Route53Collector",
    "S3BucketCollector",
    "SecretsManagerCollector",
    "SecurityGroupCollector",
    "SnsCollector",
    "SqsCollector",
    "VpcCollector",
]

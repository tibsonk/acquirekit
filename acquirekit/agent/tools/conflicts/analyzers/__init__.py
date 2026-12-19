"""One analyzer per conflict family."""

from acquirekit.agent.tools.conflicts.analyzers.cidr import CIDRAnalyzer
from acquirekit.agent.tools.conflicts.analyzers.iam import IAMAnalyzer
from acquirekit.agent.tools.conflicts.analyzers.naming import NamingAnalyzer
from acquirekit.agent.tools.conflicts.analyzers.quotas import QuotaAnalyzer
from acquirekit.agent.tools.conflicts.analyzers.security_groups import SecurityGroupAnalyzer

__all__ = [
    "CIDRAnalyzer",
    "IAMAnalyzer",
    "NamingAnalyzer",
    "QuotaAnalyzer",
    "SecurityGroupAnalyzer",
]

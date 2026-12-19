"""LiveFindingsCollector: Security Hub and GuardDuty findings (optional)."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from acquirekit.agent.tools.security.gaps import generate_gap_id
from acquirekit.outputs.schemas.inventory_schema import Severity
from acquirekit.outputs.schemas.scorecard_schema import (
    ScorecardWarning,
    SecurityDimension,
    SecurityGap,
)

if TYPE_CHECKING:
    from acquirekit.agent.session import SessionManager

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# LiveFindingsCollector — Security Hub + GuardDuty integration (Requirements
# 5.1, 5.2, 5.3, 5.4, 5.5, 5.6)
# ---------------------------------------------------------------------------


class LiveFindingsCollector:
    """Retrieves active findings from Security Hub and GuardDuty via
    SessionManager. Only active when the ``--live`` flag is set.

    Graceful degradation per service (Req 5.5, 5.6): if either Security Hub
    or GuardDuty is unavailable (not enabled, access denied, or any API
    error), the collector logs a warning, records a ``SecurityGap`` in the
    IncidentResponse dimension noting the service is unavailable, and
    continues collecting from the other service.

    Per-service fault isolation: each service is collected in its own
    try/except so a failure in one does not block the other.
    """

    def __init__(
        self,
        session_manager: SessionManager,
        logger: logging.Logger | None = None,
    ) -> None:
        """Initialize the collector with a SessionManager for AWS access.

        Args:
            session_manager: An already-assumed SessionManager instance
                providing boto3 clients for securityhub and guardduty.
            logger: Optional logger; falls back to module-level logger.
        """
        self._session = session_manager
        self._log = logger or globals().get("logger") or logging.getLogger(__name__)

    def collect(self) -> tuple[list[SecurityGap], list[ScorecardWarning]]:
        """Retrieve and map findings from both Security Hub and GuardDuty.

        Returns:
            A tuple of (gaps, warnings). Each service that fails produces
            a warning and a SecurityGap in the IncidentResponse dimension.
        """
        gaps: list[SecurityGap] = []
        warnings: list[ScorecardWarning] = []

        # --- Security Hub (per-service fault isolation) ---
        try:
            hub_gaps = self._collect_security_hub()
            gaps.extend(hub_gaps)
        except Exception as exc:
            self._log.warning("Security Hub collection failed: %s", exc, exc_info=True)
            warnings.append(
                ScorecardWarning(
                    dimension=SecurityDimension.INCIDENT_RESPONSE,
                    message=(f"Security Hub is unavailable or returned an error: {exc}"),
                    resources_skipped=0,
                )
            )
            # Record a SecurityGap noting that Security Hub is unavailable
            # (Req 5.5).
            gaps.append(
                SecurityGap(
                    gap_id=generate_gap_id(
                        "IncidentResponse", "securityhub", "service_unavailable"
                    ),
                    dimension=SecurityDimension.INCIDENT_RESPONSE,
                    finding="Security Hub is not enabled or not accessible",
                    severity=Severity.HIGH,
                    current_state=(f"Security Hub API call failed: {exc}"),
                    required_state=(
                        "Security Hub should be enabled and accessible for "
                        "continuous security monitoring"
                    ),
                    remediation=(
                        "Enable Security Hub in the acquired account and grant "
                        "securityhub:GetFindings permission to the assessment role"
                    ),
                    estimated_effort_hours=1.0,
                    resource_id="securityhub",
                )
            )

        # --- GuardDuty (per-service fault isolation) ---
        try:
            gd_gaps = self._collect_guardduty()
            gaps.extend(gd_gaps)
        except Exception as exc:
            self._log.warning("GuardDuty collection failed: %s", exc, exc_info=True)
            warnings.append(
                ScorecardWarning(
                    dimension=SecurityDimension.INCIDENT_RESPONSE,
                    message=(f"GuardDuty is unavailable or returned an error: {exc}"),
                    resources_skipped=0,
                )
            )
            # Record a SecurityGap noting that GuardDuty is unavailable
            # (Req 5.6).
            gaps.append(
                SecurityGap(
                    gap_id=generate_gap_id("IncidentResponse", "guardduty", "service_unavailable"),
                    dimension=SecurityDimension.INCIDENT_RESPONSE,
                    finding="GuardDuty is not enabled or not accessible",
                    severity=Severity.HIGH,
                    current_state=(f"GuardDuty API call failed: {exc}"),
                    required_state=(
                        "GuardDuty should be enabled and accessible for threat detection"
                    ),
                    remediation=(
                        "Enable GuardDuty in the acquired account and grant "
                        "guardduty:ListDetectors, guardduty:ListFindings, and "
                        "guardduty:GetFindings permissions to the assessment role"
                    ),
                    estimated_effort_hours=1.0,
                    resource_id="guardduty",
                )
            )

        return gaps, warnings

    def _collect_security_hub(self) -> list[SecurityGap]:
        """Call securityhub:GetFindings with ACTIVE filter and map results.

        Retrieves all active (non-archived) findings from Security Hub
        using pagination, then maps each finding to a SecurityGap entry
        (Req 5.3).

        Returns:
            List of SecurityGap entries derived from Security Hub findings.
        """
        client = self._session.client("securityhub")
        gaps: list[SecurityGap] = []

        # Filter for ACTIVE findings only.
        filters = {
            "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
            "WorkflowStatus": [{"Value": "NEW", "Comparison": "EQUALS"}],
        }

        paginator_token: str | None = None
        while True:
            kwargs: dict[str, Any] = {"Filters": filters, "MaxResults": 100}
            if paginator_token:
                kwargs["NextToken"] = paginator_token

            response = client.get_findings(**kwargs)
            findings = response.get("Findings", [])

            for finding in findings:
                gap = self._map_hub_finding_to_gap(finding)
                if gap is not None:
                    gaps.append(gap)

            paginator_token = response.get("NextToken")
            if not paginator_token:
                break

        self._log.info(
            "Security Hub: collected %d findings mapped to %d gaps",
            len(gaps),
            len(gaps),
        )
        return gaps

    def _map_hub_finding_to_gap(self, finding: dict[str, Any]) -> SecurityGap | None:
        """Map a single Security Hub finding to a SecurityGap entry.

        Args:
            finding: A single finding dict from the GetFindings response.

        Returns:
            A SecurityGap, or None if the finding cannot be mapped.
        """
        try:
            # Extract key fields from the finding.
            title = finding.get("Title", "Unknown finding")
            description = finding.get("Description", "No description available")
            severity_label = finding.get("Severity", {}).get("Label", "INFORMATIONAL")
            finding_type = (
                finding.get("Types", ["Unknown"])[0] if finding.get("Types") else "Unknown"
            )
            product_name = finding.get("ProductName", "SecurityHub")

            # Extract resource ARN from the first resource in the finding.
            resources = finding.get("Resources", [])
            resource_arn = resources[0].get("Id", "unknown") if resources else "unknown"

            # Extract recommendation.
            remediation_data = finding.get("Remediation", {})
            recommendation = remediation_data.get("Recommendation", {})
            remediation_text = recommendation.get("Text", "")
            remediation_url = recommendation.get("Url", "")
            remediation_str = remediation_text or remediation_url or (f"Review finding: {title}")

            # Map severity and dimension.
            severity = self._map_hub_severity(severity_label)
            dimension = self._map_hub_dimension(product_name, finding_type)

            return SecurityGap(
                gap_id=generate_gap_id(dimension.value, resource_arn, finding_type),
                dimension=dimension,
                finding=title,
                severity=severity,
                current_state=description,
                required_state=(
                    recommendation.get("Text", "")
                    or "Resource should comply with security best practices"
                ),
                remediation=remediation_str,
                estimated_effort_hours=1.0,
                resource_id=resource_arn,
                metadata={"source": "SecurityHub", "finding_type": finding_type},
            )
        except Exception as exc:
            self._log.warning("Failed to map Security Hub finding: %s", exc, exc_info=True)
            return None

    def _collect_guardduty(self) -> list[SecurityGap]:
        """Call guardduty:ListDetectors + ListFindings + GetFindings.

        Retrieves all active GuardDuty findings by:
        1. Listing detectors to get the detector ID.
        2. Listing finding IDs for that detector.
        3. Getting full finding details in batches of 50.
        Then maps each finding to a SecurityGap entry (Req 5.4).

        Returns:
            List of SecurityGap entries derived from GuardDuty findings.
        """
        client = self._session.client("guardduty")
        gaps: list[SecurityGap] = []

        # Step 1: List detectors.
        detectors_response = client.list_detectors()
        detector_ids = detectors_response.get("DetectorIds", [])

        if not detector_ids:
            self._log.info("GuardDuty: no detectors found in account")
            return gaps

        # Process each detector (typically just one per region).
        for detector_id in detector_ids:
            # Step 2: List finding IDs with pagination.
            finding_ids: list[str] = []
            paginator_token: str | None = None

            while True:
                kwargs: dict[str, Any] = {
                    "DetectorId": detector_id,
                    "FindingCriteria": {
                        "Criterion": {
                            "service.archived": {
                                "Eq": ["false"],
                            }
                        }
                    },
                    "MaxResults": 50,
                }
                if paginator_token:
                    kwargs["NextToken"] = paginator_token

                list_response = client.list_findings(**kwargs)
                finding_ids.extend(list_response.get("FindingIds", []))

                paginator_token = list_response.get("NextToken")
                if not paginator_token:
                    break

            if not finding_ids:
                continue

            # Step 3: Get full finding details in batches of 50.
            for i in range(0, len(finding_ids), 50):
                batch = finding_ids[i : i + 50]
                get_response = client.get_findings(
                    DetectorId=detector_id,
                    FindingIds=batch,
                )
                findings = get_response.get("Findings", [])

                for finding in findings:
                    gap = self._map_guardduty_finding_to_gap(finding)
                    if gap is not None:
                        gaps.append(gap)

        self._log.info("GuardDuty: collected %d gaps", len(gaps))
        return gaps

    def _map_guardduty_finding_to_gap(self, finding: dict[str, Any]) -> SecurityGap | None:
        """Map a single GuardDuty finding to a SecurityGap entry.

        Args:
            finding: A single finding dict from the GetFindings response.

        Returns:
            A SecurityGap, or None if the finding cannot be mapped.
        """
        try:
            title = finding.get("Title", "Unknown GuardDuty finding")
            description = finding.get("Description", "No description available")
            severity_value = finding.get("Severity", 0.0)
            finding_type = finding.get("Type", "Unknown")

            # Extract resource ARN from the finding's resource.
            resource_data = finding.get("Resource", {})
            resource_type = resource_data.get("ResourceType", "Other")
            # GuardDuty resource identifiers vary by type; try common patterns.
            resource_arn = (
                resource_data.get("InstanceDetails", {}).get("InstanceId", "")
                or resource_data.get("AccessKeyDetails", {}).get("UserName", "")
                or finding.get("Arn", "unknown")
            )

            severity = self._map_guardduty_severity(severity_value)
            dimension = self._map_guardduty_dimension(finding_type)

            return SecurityGap(
                gap_id=generate_gap_id(dimension.value, resource_arn, finding_type),
                dimension=dimension,
                finding=title,
                severity=severity,
                current_state=description,
                required_state="No active GuardDuty threats expected",
                remediation=(f"Investigate and remediate GuardDuty finding: {finding_type}"),
                estimated_effort_hours=1.0,
                resource_id=resource_arn,
                metadata={
                    "source": "GuardDuty",
                    "finding_type": finding_type,
                    "resource_type": resource_type,
                },
            )
        except Exception as exc:
            self._log.warning("Failed to map GuardDuty finding: %s", exc, exc_info=True)
            return None

    @staticmethod
    def _map_hub_severity(label: str) -> Severity:
        """Map Security Hub severity label to shared Severity enum.

        Security Hub labels: CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL.
        Maps INFORMATIONAL → INFO; all others map directly.

        Args:
            label: The severity label from a Security Hub finding.

        Returns:
            The corresponding Severity enum value.
        """
        mapping: dict[str, Severity] = {
            "CRITICAL": Severity.CRITICAL,
            "HIGH": Severity.HIGH,
            "MEDIUM": Severity.MEDIUM,
            "LOW": Severity.LOW,
            "INFORMATIONAL": Severity.INFO,
        }
        return mapping.get(label.upper(), Severity.INFO)

    @staticmethod
    def _map_guardduty_severity(severity: float) -> Severity:
        """Map GuardDuty numeric severity (0–8.9) to shared Severity enum.

        Mapping ranges per design:
        - 7.0–8.9 → CRITICAL
        - 4.0–6.9 → HIGH
        - 2.0–3.9 → MEDIUM
        - 0.1–1.9 → LOW
        - 0        → INFO

        Args:
            severity: Numeric severity value from a GuardDuty finding.

        Returns:
            The corresponding Severity enum value.
        """
        if severity >= 7.0:
            return Severity.CRITICAL
        if severity >= 4.0:
            return Severity.HIGH
        if severity >= 2.0:
            return Severity.MEDIUM
        if severity > 0:
            return Severity.LOW
        return Severity.INFO

    @staticmethod
    def _map_hub_dimension(product_name: str, type_str: str) -> SecurityDimension:
        """Map Security Hub finding type to SecurityDimension.

        Uses prefix matching on the finding type hierarchy. Security Hub
        types follow the format: "namespace/category/classifier" (e.g.,
        "Software and Configuration Checks/AWS Security Best Practices").

        Args:
            product_name: The product name from the finding (e.g.,
                "Security Hub", "GuardDuty", "IAM Access Analyzer").
            type_str: The finding type string.

        Returns:
            The most appropriate SecurityDimension for the finding.
        """
        type_lower = type_str.lower()
        product_lower = product_name.lower()

        # IAM-related findings.
        if any(
            kw in type_lower for kw in ("iam", "access", "permission", "privilege", "credential")
        ):
            return SecurityDimension.IAM

        # Encryption-related findings.
        if any(
            kw in type_lower for kw in ("encrypt", "kms", "crypto", "tls", "ssl", "certificate")
        ):
            return SecurityDimension.ENCRYPTION

        # Network-related findings.
        if any(
            kw in type_lower
            for kw in (
                "network",
                "vpc",
                "security group",
                "firewall",
                "ingress",
                "egress",
                "port",
                "reachability",
            )
        ):
            return SecurityDimension.NETWORK

        # Logging/monitoring-related findings.
        if any(kw in type_lower for kw in ("log", "trail", "monitor", "cloudwatch", "flow")):
            return SecurityDimension.LOGGING

        # Data protection findings.
        if any(kw in type_lower for kw in ("s3", "bucket", "data", "public", "exposure", "leak")):
            return SecurityDimension.DATA_PROTECTION

        # Incident response findings.
        if any(
            kw in type_lower
            for kw in ("guardduty", "security hub", "incident", "threat", "detective")
        ):
            return SecurityDimension.INCIDENT_RESPONSE

        # Compliance findings.
        if any(
            kw in type_lower
            for kw in ("compliance", "config", "rule", "benchmark", "cis", "standard")
        ):
            return SecurityDimension.COMPLIANCE

        # Product-name-based fallback.
        if "iam" in product_lower or "access analyzer" in product_lower:
            return SecurityDimension.IAM
        if "guardduty" in product_lower:
            return SecurityDimension.INCIDENT_RESPONSE
        if "inspector" in product_lower:
            return SecurityDimension.NETWORK

        # Default: Compliance as the catch-all dimension.
        return SecurityDimension.COMPLIANCE

    @staticmethod
    def _map_guardduty_dimension(finding_type: str) -> SecurityDimension:
        """Map a GuardDuty finding type to SecurityDimension.

        GuardDuty types follow the format: "ThreatPurpose:ResourceType/ThreatFamily"
        (e.g., "UnauthorizedAccess:EC2/SSHBruteForce").

        Args:
            finding_type: The GuardDuty finding type string.

        Returns:
            The most appropriate SecurityDimension for the finding.
        """
        type_lower = finding_type.lower()

        # Cryptomining and resource abuse (check before network/EC2 to avoid
        # false matches on "EC2" prefix in crypto finding types).
        if any(kw in type_lower for kw in ("crypto", "mining", "bitcoin")):
            return SecurityDimension.COMPLIANCE

        # IAM-related threats.
        if any(kw in type_lower for kw in ("iam", "credential", "policy", "unauthorized")):
            return SecurityDimension.IAM

        # Data exfiltration / S3 threats (check before network to catch S3
        # findings that may also contain "ec2" in context).
        if any(kw in type_lower for kw in ("s3", "exfiltration", "data")):
            return SecurityDimension.DATA_PROTECTION

        # Network-related threats.
        if any(
            kw in type_lower
            for kw in (
                "ec2",
                "network",
                "port",
                "dns",
                "trojan",
                "backdoor",
                "bruteforce",
                "portscan",
            )
        ):
            return SecurityDimension.NETWORK

        # Default for GuardDuty findings: Incident Response.
        return SecurityDimension.INCIDENT_RESPONSE

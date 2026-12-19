"""ClaudeAnalyzer: Bedrock reasoning over the inventory (degrades without Bedrock)."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from botocore.exceptions import ClientError

from acquirekit.agent.bedrock_config import (
    DEFAULT_BASE_MODEL_ID,
    UNTRUSTED_NOTICE,
    client_config,
    explain_client_error,
    guardrail_kwargs,
    log_usage,
    max_tokens,
    resolve_model_id,
    resolve_region,
    wrap_untrusted,
)
from acquirekit.agent.tools.security.baseline import SecurityBaseline
from acquirekit.agent.tools.security.gaps import generate_gap_id
from acquirekit.outputs.schemas.inventory_schema import (
    EnvironmentInventory,
    IamRoleSummary,
    Severity,
)
from acquirekit.outputs.schemas.scorecard_schema import (
    ScorecardWarning,
    SecurityDimension,
    SecurityGap,
)

if TYPE_CHECKING:
    from acquirekit.agent.session import SessionManager

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# ClaudeAnalyzer — Tier 2: Complex findings via Amazon Bedrock (Claude Sonnet)
# ---------------------------------------------------------------------------


class ClaudeAnalyzer:
    """Invokes Claude Sonnet on Amazon Bedrock for complex security findings
    requiring reasoning beyond deterministic rule matching.

    Focus areas:
    - Trust policy contradictions (conflicting Allow/Deny across roles)
    - Complex IAM permission chains (role chaining, privilege escalation paths)
    - Cross-service risk correlations (e.g., public S3 + overly permissive IAM)

    Gracefully degrades if Bedrock is unavailable — returns empty gaps plus a
    warning so the scorecard is still valid (Req 4.4).

    The system prompt enforces read-only semantics: no mutation recommendations
    for immediate execution against the acquired account (Req 10.3, 4.5).
    """

    MODEL_ID: str = DEFAULT_BASE_MODEL_ID
    MAX_TOKENS: int = 4096

    # System prompt enforcing read-only analysis semantics (Req 10.3, 4.5).
    _SYSTEM_PROMPT: str = (
        "You are a security assessment analyst. Your role is READ-ONLY.\n"
        "You must NEVER recommend actions that require write access to the "
        "acquired account for immediate execution. All remediation "
        "recommendations are advisory for future planning only.\n\n"
        "Analyze the provided IAM trust policies, cross-account references, "
        "and security configurations for:\n"
        "1. Trust policy contradictions (conflicting Allow/Deny across roles)\n"
        "2. Complex IAM permission chains (role chaining, privilege "
        "escalation paths)\n"
        "3. Cross-service risk correlations (e.g., public S3 + overly "
        "permissive IAM)\n\n"
        "Respond with a JSON array of findings. Each finding must include:\n"
        '- dimension: one of ["IAM", "Encryption", "Network", "Logging", '
        '"Tagging", "DataProtection", "IncidentResponse", "Compliance"]\n'
        "- finding: human-readable description of the issue\n"
        '- severity: one of ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]\n'
        "- current_state: what was found\n"
        "- required_state: what the baseline or best practice expects\n"
        "- remediation: specific actionable recommendation (advisory only)\n"
        "- estimated_effort_hours: positive float\n"
        "- resource_id: the ARN or identifier of the affected resource\n"
        "- check_type: a short snake_case label for the finding type\n\n"
        "Return ONLY the JSON array. No markdown, no explanation outside "
        "the array.\n\n" + UNTRUSTED_NOTICE
    )

    def __init__(
        self,
        session_manager: SessionManager | None = None,
        logger_instance: logging.Logger | None = None,
        region: str | None = None,
    ) -> None:
        """Initialize ClaudeAnalyzer with optional dependency injection.

        Args:
            session_manager: Optional SessionManager for obtaining Bedrock
                credentials. If None, a default boto3 client is used
                (suitable for local testing with default credentials).
            logger_instance: Optional logger. Falls back to the module logger.
        """
        self._session_manager = session_manager
        self._logger = logger_instance or logger
        self._region = region

    def analyze(
        self,
        inventory: EnvironmentInventory,
        baseline: SecurityBaseline,
    ) -> tuple[list[SecurityGap], list[ScorecardWarning]]:
        """Invoke Claude on Bedrock to identify complex security findings.

        Extracts the relevant subset of the inventory, builds the prompt,
        calls Bedrock, and parses the response into SecurityGap entries.

        On any Bedrock failure (timeout, throttling, service error), logs the
        error and returns ([], [warning]) so the overall assessment can
        continue with RuleEngine-only findings (Req 4.4).

        Args:
            inventory: The validated EnvironmentInventory from Module 1.
            baseline: The loaded SecurityBaseline.

        Returns:
            A tuple of (gaps, warnings). On success, gaps contains the
            parsed SecurityGap entries. On failure, gaps is empty and
            warnings contains one degradation warning.
        """
        import json as _json

        try:
            system_prompt, user_prompt = self._build_prompt(inventory, baseline)

            # Build the Bedrock request using the Messages API format.
            request_body = _json.dumps(
                {
                    "anthropic_version": "bedrock-2023-05-31",
                    "max_tokens": max_tokens(self.MAX_TOKENS),
                    "system": system_prompt,
                    "messages": [
                        {"role": "user", "content": user_prompt},
                    ],
                }
            )

            # Obtain the bedrock-runtime client.
            client = self._get_bedrock_client()

            # Invoke the model (Req 4.6).

            model_id = resolve_model_id(None, resolve_region(self._region))
            try:
                response = client.invoke_model(
                    modelId=model_id,
                    contentType="application/json",
                    accept="application/json",
                    body=request_body,
                    **guardrail_kwargs(),
                )
            except ClientError as exc:
                friendly = explain_client_error(exc, model_id)
                if friendly is not None:
                    raise friendly from exc
                raise

            # Parse the Bedrock response.
            response_body = _json.loads(response["body"].read())
            log_usage(self._logger, model_id, response_body)
            response_text = response_body.get("content", [{}])[0].get("text", "")

            if not response_text.strip():
                self._logger.warning("ClaudeAnalyzer received empty response from Bedrock")
                return [], [
                    ScorecardWarning(
                        dimension=SecurityDimension.IAM,
                        message="Claude returned an empty response; complex analysis skipped.",
                        resources_skipped=0,
                    )
                ]

            # Parse the JSON response into SecurityGap entries (Req 4.3).
            gaps = self._parse_response(response_text)
            self._logger.info("ClaudeAnalyzer produced %d findings from Bedrock", len(gaps))
            return gaps, []

        except Exception as exc:
            # Graceful degradation: log failure and return warning (Req 4.4).
            self._logger.warning(
                "ClaudeAnalyzer Bedrock invocation failed: %s — complex analysis degraded",
                str(exc),
            )
            return [], [
                ScorecardWarning(
                    dimension=SecurityDimension.IAM,
                    message=(
                        f"Bedrock invocation failed ({type(exc).__name__}): "
                        f"{str(exc)[:200]}. Complex security analysis skipped; "
                        "scorecard contains rule-engine findings only."
                    ),
                    resources_skipped=0,
                )
            ]

    def _build_prompt(
        self,
        inventory: EnvironmentInventory,
        baseline: SecurityBaseline,
    ) -> tuple[str, str]:
        """Build (system_prompt, user_prompt) for the Bedrock invocation.

        The system prompt enforces read-only semantics (Req 10.3).
        The user prompt contains only the relevant subset of inventory data
        to minimize token consumption (Req 4.2).

        Args:
            inventory: The validated EnvironmentInventory.
            baseline: The loaded SecurityBaseline.

        Returns:
            A tuple of (system_prompt, user_prompt).
        """
        import json as _json

        relevant_data = self._extract_relevant_subset(inventory)

        # Build the user prompt with the extracted data.
        user_prompt_parts = [
            "Analyze the following AWS environment data for complex security "
            "findings. Focus on trust policy contradictions, IAM permission "
            "chains, and cross-service risk correlations.\n\n",
            "## IAM Roles with Complex Trust Policies\n\n",
            wrap_untrusted(_json.dumps(relevant_data.get("complex_roles", []), indent=2)),
            "\n\n## Cross-Account References\n\n",
            wrap_untrusted(_json.dumps(relevant_data.get("cross_account_refs", []), indent=2)),
            "\n\n## Security-Relevant Resource Configurations\n\n",
            wrap_untrusted(
                _json.dumps(relevant_data.get("security_relevant_resources", []), indent=2)
            ),
            "\n\n## Baseline Expected State\n\n",
            _json.dumps(relevant_data.get("baseline_context", {}), indent=2),
        ]

        return self._SYSTEM_PROMPT, "".join(user_prompt_parts)

    def _extract_relevant_subset(self, inventory: EnvironmentInventory) -> dict[str, Any]:
        """Extract only security-relevant data to minimize token consumption.

        Selects (Req 4.2):
        - IAM roles with complex trust policies (more than single-service
          principal, or with conditions, or with multiple statements)
        - Cross-account references
        - Security groups with complex rule sets (many rules or wide CIDR)
        - S3 buckets with public access or wildcard principals

        Estimated budget: ~4000 tokens input, leaving room for analysis output.

        Args:
            inventory: The validated EnvironmentInventory.

        Returns:
            A dict with keys: complex_roles, cross_account_refs,
            security_relevant_resources, baseline_context.
        """
        result: dict[str, Any] = {
            "complex_roles": [],
            "cross_account_refs": [],
            "security_relevant_resources": [],
            "baseline_context": {},
        }

        # --- Extract IAM roles with complex trust policies ---
        for role in inventory.iam_roles:
            if self._is_complex_trust_policy(role):
                role_data = {
                    "role_name": role.role_name,
                    "arn": role.arn,
                    "trust_policy": role.trust_policy,
                    "attached_managed_policies": role.attached_managed_policies[:5],
                    "inline_policy_names": role.inline_policy_names[:5],
                }
                result["complex_roles"].append(role_data)

        # Cap to limit token usage.
        result["complex_roles"] = result["complex_roles"][:10]

        # --- Extract cross-account references ---
        for ref in inventory.cross_account_references:
            ref_data = {
                "source_resource": ref.source_resource_arn,
                "foreign_account_id": ref.foreign_account_id,
                "reference_type": ref.relationship,
            }
            result["cross_account_refs"].append(ref_data)

        result["cross_account_refs"] = result["cross_account_refs"][:15]

        # --- Extract security-relevant resources ---
        # Security groups with many rules or wide-open CIDR
        for resource in inventory.resources:
            if resource.resource_type == "AWS::EC2::SecurityGroup":
                ip_perms = resource.properties.get("IpPermissions", [])
                # Include if many rules or has 0.0.0.0/0
                if len(ip_perms) > 5 or self._has_wide_open_cidr(ip_perms):
                    result["security_relevant_resources"].append(
                        {
                            "resource_id": resource.resource_id,
                            "resource_type": resource.resource_type,
                            "properties": {
                                "IpPermissions": ip_perms[:10],
                            },
                        }
                    )

            # S3 buckets with public access
            elif resource.resource_type == "AWS::S3::Bucket" and resource.properties.get(
                "public_access", False
            ):
                result["security_relevant_resources"].append(
                    {
                        "resource_id": resource.resource_id,
                        "resource_type": resource.resource_type,
                        "properties": {
                            "public_access": True,
                            "Policy": resource.properties.get("Policy"),
                        },
                    }
                )

        result["security_relevant_resources"] = result["security_relevant_resources"][:10]

        return result

    def _parse_response(self, response_text: str) -> list[SecurityGap]:
        """Parse Claude's JSON response into SecurityGap entries.

        Expects a JSON array of finding objects. Each finding must include
        all required fields to produce a valid SecurityGap (Req 4.3).

        Malformed entries are logged and skipped — partial results are still
        returned.

        Args:
            response_text: The raw text response from Claude.

        Returns:
            A list of SecurityGap entries parsed from the response.
        """
        import json as _json

        gaps: list[SecurityGap] = []

        # Strip any markdown code fences if present.
        text = response_text.strip()
        if text.startswith("```"):
            # Remove opening fence (possibly ```json)
            first_newline = text.find("\n")
            if first_newline != -1:
                text = text[first_newline + 1 :]
            # Remove closing fence
            if text.endswith("```"):
                text = text[:-3].strip()

        try:
            findings = _json.loads(text)
        except _json.JSONDecodeError as exc:
            self._logger.warning("ClaudeAnalyzer failed to parse JSON response: %s", str(exc))
            return []

        if not isinstance(findings, list):
            self._logger.warning(
                "ClaudeAnalyzer expected JSON array, got %s",
                type(findings).__name__,
            )
            return []

        # Valid dimension and severity values for validation.
        valid_dimensions = {d.value for d in SecurityDimension}
        valid_severities = {s.value for s in Severity}

        for i, finding in enumerate(findings):
            if not isinstance(finding, dict):
                self._logger.warning("ClaudeAnalyzer: finding %d is not a dict, skipping", i)
                continue

            try:
                # Extract and validate required fields.
                dimension_str = str(finding.get("dimension", ""))
                if dimension_str not in valid_dimensions:
                    self._logger.warning(
                        "ClaudeAnalyzer: finding %d has invalid dimension %r, skipping",
                        i,
                        dimension_str,
                    )
                    continue

                severity_str = str(finding.get("severity", ""))
                if severity_str not in valid_severities:
                    self._logger.warning(
                        "ClaudeAnalyzer: finding %d has invalid severity %r, skipping",
                        i,
                        severity_str,
                    )
                    continue

                finding_text = str(finding.get("finding", "")).strip()
                current_state = str(finding.get("current_state", "")).strip()
                required_state = str(finding.get("required_state", "")).strip()
                remediation = str(finding.get("remediation", "")).strip()
                resource_id = str(finding.get("resource_id", "unknown")).strip()
                check_type = str(finding.get("check_type", "claude_analysis")).strip()

                # Validate non-empty required fields.
                if not finding_text:
                    self._logger.warning(
                        "ClaudeAnalyzer: finding %d has empty 'finding', skipping",
                        i,
                    )
                    continue
                if not current_state:
                    current_state = "Identified by AI analysis"
                if not required_state:
                    required_state = "Security best practice"
                if not remediation:
                    remediation = "Review and remediate (advisory only)"

                # Parse estimated_effort_hours with fallback.
                try:
                    effort_hours = float(finding.get("estimated_effort_hours", 2.0))
                    if effort_hours <= 0:
                        effort_hours = 2.0
                except (TypeError, ValueError):
                    effort_hours = 2.0

                # Generate deterministic gap_id.
                gap_id = generate_gap_id(dimension_str, resource_id, check_type)

                gap = SecurityGap(
                    gap_id=gap_id,
                    dimension=SecurityDimension(dimension_str),
                    finding=finding_text,
                    severity=Severity(severity_str),
                    current_state=current_state,
                    required_state=required_state,
                    remediation=remediation,
                    estimated_effort_hours=effort_hours,
                    resource_id=resource_id,
                )
                gaps.append(gap)

            except Exception as exc:
                self._logger.warning(
                    "ClaudeAnalyzer: failed to parse finding %d: %s",
                    i,
                    str(exc),
                )
                continue

        self._logger.info(
            "ClaudeAnalyzer parsed %d/%d findings successfully",
            len(gaps),
            len(findings),
        )
        return gaps

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _get_bedrock_client(self) -> Any:
        """Obtain the bedrock-runtime boto3 client.

        Uses the SessionManager if available (Req 4.6), otherwise falls back
        to a default boto3 client (for local testing).

        Returns:
            A boto3 bedrock-runtime client.
        """
        import boto3 as _boto3

        region = resolve_region(self._region)
        if self._session_manager is not None:
            # Use SessionManager's client method for cross-account access.
            return self._session_manager.client("bedrock-runtime", region=region)
        else:
            # Fallback: use default credentials (local testing).
            return _boto3.client("bedrock-runtime", region_name=region, config=client_config())

    @staticmethod
    def _is_complex_trust_policy(role: IamRoleSummary) -> bool:
        """Determine if a role's trust policy is complex enough to warrant
        AI analysis.

        A trust policy is considered complex if it has:
        - Multiple statements
        - Non-service principals (cross-account, federated)
        - Conditions beyond simple service trust
        - Wildcard principals

        Args:
            role: An IamRoleSummary from the inventory.

        Returns:
            True if the trust policy is complex.
        """
        trust_policy = role.trust_policy
        if not trust_policy:
            return False

        statements = trust_policy.get("Statement", [])
        if not isinstance(statements, list):
            return False

        # Multiple statements → complex.
        if len(statements) > 1:
            return True

        for statement in statements:
            if not isinstance(statement, dict):
                continue

            # Check for conditions (beyond simple service trust).
            if statement.get("Condition"):
                return True

            # Check principal type.
            principal = statement.get("Principal", {})
            if isinstance(principal, str):
                if principal == "*":
                    return True
            elif isinstance(principal, dict):
                # Multiple principal types → complex.
                if len(principal) > 1:
                    return True
                # Non-service principals (AWS account, federated).
                if "AWS" in principal or "Federated" in principal:
                    return True

        return False

    @staticmethod
    def _has_wide_open_cidr(ip_permissions: list[Any]) -> bool:
        """Check if any IP permission has 0.0.0.0/0 or ::/0 CIDR.

        Args:
            ip_permissions: List of IpPermission dicts from a security group.

        Returns:
            True if any permission has a wide-open CIDR range.
        """
        for perm in ip_permissions:
            if not isinstance(perm, dict):
                continue
            for ip_range in perm.get("IpRanges", []):
                if isinstance(ip_range, dict):
                    if ip_range.get("CidrIp") == "0.0.0.0/0":
                        return True
                elif ip_range == "0.0.0.0/0":
                    return True
            for ipv6_range in perm.get("Ipv6Ranges", []):
                if isinstance(ipv6_range, dict):
                    if ipv6_range.get("CidrIpv6") == "::/0":
                        return True
                elif ipv6_range == "::/0":
                    return True
        return False

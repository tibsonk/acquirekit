"""Module 4: Merge Plan Generation.

Synthesizes Modules 1-3 outputs into a phased integration roadmap using
Claude Sonnet on Amazon Bedrock.

Components implemented:
- PromptAssembler: Composes the Claude prompt from inputs and Jinja2 template.
- MergePlanGenerator: Orchestrates invoke-validate-retry loop.
- GraphRenderer: Builds networkx DiGraph and exports Mermaid/DOT.
- MergePlanRenderer: Renders MergePlan to JSON, Markdown, Mermaid, and DOT outputs.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import random
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

import jinja2
import networkx as nx
from botocore.exceptions import ClientError
from pydantic import BaseModel, ConfigDict, Field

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
from acquirekit.outputs.schemas import landing_zone_schema
from acquirekit.outputs.schemas.conflict_schema import ConflictReport
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory
from acquirekit.outputs.schemas.landing_zone_schema import LandingZoneReport
from acquirekit.outputs.schemas.merge_plan_schema import MergePlan, validate_response
from acquirekit.outputs.schemas.scorecard_schema import SecurityScorecard

if TYPE_CHECKING:
    from acquirekit.agent.session import SessionManager

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Error hierarchy (Requirement 3.1, 3.8)
# ---------------------------------------------------------------------------


class MergePlanError(Exception):
    """Base exception for merge plan generation errors."""


class InputValidationError(MergePlanError):
    """Input validation failed before Bedrock invocation."""

    def __init__(self, field_path: str, message: str) -> None:
        self.field_path = field_path
        super().__init__(f"{field_path}: {message}")


class MergePlanGenerationError(MergePlanError):
    """All retry attempts exhausted without valid MergePlan."""

    def __init__(self, errors: list[str], attempts: int, raw_response: str = "") -> None:
        self.errors = errors
        self.attempts = attempts
        self.raw_response = raw_response
        super().__init__(f"Failed after {attempts} attempts: {errors}")


# ---------------------------------------------------------------------------
# PromptAssembler (Requirement 2)
# ---------------------------------------------------------------------------


class PromptAssembler:
    """Assembles the Claude prompt from inputs and a Jinja2 template.

    Produces a deterministic prompt for the same inputs by sorting all
    collections before inclusion (conflicts by id, resources by type).

    Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 5.1, 5.2, 5.3, 5.4,
    5.5, 5.6.
    """

    def __init__(
        self,
        template_path: Path | None = None,
    ) -> None:
        """Load the Jinja2 template for prompt assembly.

        Args:
            template_path: Path to the Jinja2 template file. Defaults to
                ``acquirekit/agent/prompts/merge_plan_prompt.txt``.
        """
        if template_path is None:
            template_path = (
                Path(__file__).resolve().parent.parent / "prompts" / "merge_plan_prompt.txt"
            )
        self._template_path = template_path
        template_text = template_path.read_text(encoding="utf-8")
        self._template = jinja2.Template(template_text)

    def assemble(
        self,
        inventory: EnvironmentInventory,
        conflict_report: ConflictReport,
        scorecard: SecurityScorecard | None = None,
        landing_zone: LandingZoneReport | None = None,
    ) -> str:
        """Produce the base prompt string. Deterministic for same inputs.

        Sorts collections before inclusion so the same inputs always produce
        the same prompt string (Requirement 2.7).

        Args:
            inventory: The Module 1 EnvironmentInventory output.
            conflict_report: The Module 3 ConflictReport output.
            scorecard: Optional Module 2 SecurityScorecard output.

        Returns:
            The fully rendered prompt string ready for Bedrock invocation.
        """
        inventory_summary = self._summarize_inventory(inventory)
        conflict_summary = self._summarize_conflicts(conflict_report)
        scorecard_summary = self._summarize_scorecard(scorecard) if scorecard else ""
        schema_spec = self._get_schema_spec()

        rendered = self._template.render(
            untrusted_notice=UNTRUSTED_NOTICE,
            inventory_summary=wrap_untrusted(inventory_summary),
            conflict_summary=wrap_untrusted(conflict_summary),
            scorecard_summary=wrap_untrusted(scorecard_summary) if scorecard_summary else "",
            landing_zone_summary=(
                wrap_untrusted(self._summarize_landing_zone(landing_zone)) if landing_zone else ""
            ),
            schema_spec=schema_spec,
        )
        return str(rendered)

    def assemble_retry(
        self,
        base_prompt: str,
        errors: list[str],
        attempt_number: int,
    ) -> str:
        """Inject error feedback into the prompt for a retry attempt.

        Attempt 2: Prepend error summary with request to correct.
        Attempt 3: More explicit — include exact field paths, expected
        types/constraints, and full schema.

        Args:
            base_prompt: The original assembled prompt.
            errors: List of error strings from the previous validation.
            attempt_number: Current attempt number (2 or 3).

        Returns:
            The enriched prompt with error feedback injected.
        """
        error_text = "\n".join(f"- {e}" for e in errors)

        if attempt_number == 2:
            feedback = (
                "## Previous Attempt Failed\n\n"
                "Your previous response had these errors:\n"
                f"{error_text}\n\n"
                "Please correct them and respond with valid JSON.\n\n"
            )
        else:
            # Attempt 3: more explicit
            schema_spec = self._get_schema_spec()
            feedback = (
                "## CRITICAL: Previous Attempts Failed\n\n"
                "Your response MUST fix these exact issues:\n"
                f"{error_text}\n\n"
                "Here is the exact schema you must conform to:\n"
                f"{schema_spec}\n\n"
                "Respond ONLY with valid JSON. No markdown, no explanation.\n\n"
            )

        return feedback + base_prompt

    def _summarize_inventory(self, inventory: EnvironmentInventory) -> str:
        """Extract inventory summary stats for prompt inclusion.

        Extracts: total resource count, resource types, regions, VPC count,
        IAM role count.

        Returns a formatted string for the prompt template.
        """
        # Sort resource types alphabetically for determinism
        resource_types = sorted(inventory.resources_by_type.keys())
        regions = sorted(inventory.regions_scanned)
        vpc_count = len(inventory.vpcs)
        iam_role_count = len(inventory.iam_roles)

        lines = [
            f"- Total resources: {inventory.total_resources}",
            f"- Resource types: {', '.join(resource_types)}",
            f"- Regions scanned: {', '.join(regions)}",
            f"- VPC count: {vpc_count}",
            f"- IAM role count: {iam_role_count}",
        ]

        # Add resource count breakdown sorted by type
        if inventory.resources_by_type:
            lines.append("- Resource breakdown:")
            for rtype in resource_types:
                lines.append(f"  - {rtype}: {inventory.resources_by_type[rtype]}")

        return "\n".join(lines)

    def _summarize_conflicts(self, conflict_report: ConflictReport) -> str:
        """Extract conflict summary for prompt inclusion.

        Extracts: total conflicts, conflicts by type, conflicts by severity,
        full descriptions + recommended resolutions.

        Returns a formatted string for the prompt template.
        """
        total = conflict_report.summary.total_conflicts

        # Sort conflicts by conflict_id for determinism
        sorted_conflicts = sorted(conflict_report.conflicts, key=lambda c: c.conflict_id)

        # Conflicts by type (sorted by type name)
        by_type_lines = []
        for ctype in sorted(
            conflict_report.summary.conflicts_by_type.keys(),
            key=lambda x: x.value,
        ):
            count = conflict_report.summary.conflicts_by_type[ctype]
            by_type_lines.append(f"  - {ctype.value}: {count}")

        # Conflicts by severity (sorted by severity name)
        by_sev_lines = []
        for sev in sorted(
            conflict_report.summary.conflicts_by_severity.keys(),
            key=lambda x: x.value,
        ):
            count = conflict_report.summary.conflicts_by_severity[sev]
            by_sev_lines.append(f"  - {sev.value}: {count}")

        lines = [
            f"- Total conflicts: {total}",
            "- Conflicts by type:",
            *by_type_lines,
            "- Conflicts by severity:",
            *by_sev_lines,
            "",
            "### Conflict Details",
            "",
        ]

        # Full descriptions + recommended resolutions for each conflict
        for conflict in sorted_conflicts:
            lines.append(
                f"**{conflict.conflict_id}** [{conflict.conflict_type.value}] "
                f"(Severity: {conflict.severity.value})"
            )
            lines.append(f"  Title: {conflict.title}")
            lines.append(f"  Description: {conflict.description}")
            lines.append(f"  Recommended Resolution: {conflict.recommended_resolution}")
            lines.append("")

        return "\n".join(lines)

    def _summarize_scorecard(self, scorecard: SecurityScorecard) -> str:
        """Extract scorecard summary for prompt inclusion when provided.

        Extracts: security gaps, compliance findings, severity ratings.

        Returns a formatted string for the prompt template.
        """
        total_gaps = scorecard.summary.total_gaps

        # Gaps by severity (sorted)
        by_sev_lines = []
        for sev in sorted(
            scorecard.summary.gaps_by_severity.keys(),
            key=lambda x: x.value,
        ):
            count = scorecard.summary.gaps_by_severity[sev]
            by_sev_lines.append(f"  - {sev.value}: {count}")

        # Gaps by dimension (sorted)
        by_dim_lines = []
        for dim in sorted(
            scorecard.summary.gaps_by_dimension.keys(),
            key=lambda x: x.value,
        ):
            count = scorecard.summary.gaps_by_dimension[dim]
            by_dim_lines.append(f"  - {dim.value}: {count}")

        lines = [
            f"- Total security gaps: {total_gaps}",
            "- Gaps by severity:",
            *by_sev_lines,
            "- Gaps by dimension:",
            *by_dim_lines,
            "",
            "### Security Gap Details",
            "",
        ]

        # Sort gaps by gap_id for determinism
        sorted_gaps = sorted(scorecard.gaps, key=lambda g: g.gap_id)

        for gap in sorted_gaps:
            lines.append(
                f"**{gap.gap_id}** [{gap.dimension.value}] (Severity: {gap.severity.value})"
            )
            lines.append(f"  Finding: {gap.finding}")
            lines.append(f"  Current state: {gap.current_state}")
            lines.append(f"  Required state: {gap.required_state}")
            lines.append(f"  Remediation: {gap.remediation}")
            lines.append(f"  Estimated effort: {gap.estimated_effort_hours} hours")
            lines.append("")

        return "\n".join(lines)

    def _summarize_landing_zone(self, report: LandingZoneReport) -> str:
        """List landing-zone findings (id, severity, title) and the suggested target OU."""
        lines = []
        if report.target_ou:
            lines.append(f"Suggested target OU: {report.target_ou.path}")
        for f in sorted(report.findings, key=lambda x: (x.severity.value, x.finding_id)):
            lines.append(
                f"- [{f.severity.value}] {f.finding_id}: {f.title}. Fix: {f.recommended_resolution}"
            )
        return "\n".join(lines)

    def _get_schema_spec(self) -> str:
        """Return the MergePlan JSON schema specification for prompt inclusion.

        Uses Pydantic's model_json_schema() to generate the authoritative
        JSON Schema that Claude must conform to.

        Returns:
            A JSON string of the MergePlan schema specification.
        """
        schema = MergePlan.model_json_schema()
        # landing_zone is copied in by the generator; the model must not write it.
        schema["properties"].pop("landing_zone", None)
        defs = schema.get("$defs", {})
        for name in landing_zone_schema.__all__:
            defs.pop(name, None)
        return json.dumps(schema, indent=2, sort_keys=True)


# ---------------------------------------------------------------------------
# Request / Result models (Requirement 3.1)
# ---------------------------------------------------------------------------


class MergePlanRequest(BaseModel):
    """Input request for merge plan generation."""

    model_config = ConfigDict(extra="forbid")

    inventory: EnvironmentInventory
    conflict_report: ConflictReport
    scorecard: SecurityScorecard | None = None
    landing_zone: LandingZoneReport | None = None
    parent_account_id: str = Field(..., pattern=r"^\d{12}$")
    output_dir: Path = Field(default=Path("./outputs/"))


class MergePlanResult(BaseModel):
    """Output result from merge plan generation."""

    model_config = ConfigDict(extra="forbid", arbitrary_types_allowed=True)

    plan: MergePlan
    json_path: Path
    markdown_path: Path
    mermaid_path: Path
    dot_path: Path
    attempts_used: int = Field(ge=1, le=3)


# ---------------------------------------------------------------------------
# MergePlanGenerator orchestrator (Requirement 3.1, 3.8)
# ---------------------------------------------------------------------------


class MergePlanGenerator:
    """Orchestrates merge plan generation via Bedrock Claude.

    Implements the invoke-validate-retry loop with:
    - Up to 3 attempts for valid response
    - Exponential backoff on ThrottlingException (not counted as attempt)
    - Error feedback injection on retry
    """

    MODEL_ID: str = DEFAULT_BASE_MODEL_ID
    MAX_TOKENS: int = 16384
    MAX_ATTEMPTS: int = 3

    def __init__(
        self,
        session_manager: SessionManager | None = None,
        model_id: str | None = None,
        region: str | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        """Initialize the MergePlanGenerator.

        Args:
            session_manager: The common session manager for Bedrock
                credentials. If None, Bedrock calls will use the default
                boto3 credential chain.
            model_id: Bedrock model or inference profile ID. Defaults to the
                ACQUIREKIT_MODEL_ID env var, then the cross-region inference
                profile for the region (for example
                ``us.anthropic.claude-sonnet-4-6``).
            region: AWS region for Bedrock calls. Defaults to ACQUIREKIT_REGION,
                then AWS_REGION / AWS_DEFAULT_REGION. Raises
                ``BedrockConfigError`` when none is set.
            logger: Logger instance. Defaults to the module-level logger.
        """
        self._session_manager = session_manager
        self._region = resolve_region(region)
        self._model_id = resolve_model_id(model_id, self._region)
        self._logger = logger or globals()["logger"]
        self._prompt_assembler = PromptAssembler()

    def generate(self, request: MergePlanRequest) -> MergePlanResult:
        """Execute the full generation pipeline.

        1. Validate inputs (Pydantic already validated via MergePlanRequest).
        2. Graceful degradation for invalid scorecard.
        3. Assemble base prompt.
        4. Invoke-validate-retry loop (up to MAX_ATTEMPTS).
        5. Return MergePlanResult on success.

        Raises:
            InputValidationError: If required inputs are invalid.
            MergePlanGenerationError: If all retry attempts are exhausted.
        """
        # --- 1. Input validation ---
        # MergePlanRequest is Pydantic-validated, so inventory and
        # conflict_report already conform to their schemas. The Pydantic
        # validation in MergePlanRequest raises ValidationError on
        # construction; here we add explicit field-path messaging for
        # programmatic callers.

        # --- 2. Graceful degradation for scorecard ---
        scorecard = request.scorecard
        if scorecard is not None:
            try:
                # Access a field to confirm the scorecard object is usable
                _ = scorecard.summary
            except Exception as exc:
                self._logger.warning(
                    "SecurityScorecard provided but invalid, proceeding without it: %s",
                    type(exc).__name__,
                )
                scorecard = None

        # --- 3. Assemble base prompt ---
        assembler = self._prompt_assembler
        base_prompt = assembler.assemble(
            request.inventory, request.conflict_report, scorecard, request.landing_zone
        )

        # --- 4. Invoke-validate-retry loop ---
        last_errors: list[str] = []
        raw_response = ""
        attempt = 0

        while attempt < self.MAX_ATTEMPTS:
            attempt += 1

            # Build prompt (with error feedback on retries)
            if attempt == 1:
                prompt = base_prompt
            else:
                prompt = assembler.assemble_retry(base_prompt, last_errors, attempt)

            # Invoke Bedrock
            try:
                raw_response = self._invoke_bedrock(prompt)
            except ClientError as exc:
                error_code = exc.response.get("Error", {}).get("Code", "")
                if error_code == "ThrottlingException":
                    # Exponential backoff — does NOT consume an attempt
                    # Bandit B311 is a false positive here: backoff jitter, not security
                    delay = (2**attempt) + random.uniform(0, 1)  # nosec B311
                    self._logger.warning(
                        "Bedrock throttled (attempt %d), backing off %.1fs",
                        attempt,
                        delay,
                    )
                    time.sleep(delay)
                    attempt -= 1  # Don't count this attempt
                    continue
                else:
                    # ModelErrorException, ServiceException, or other
                    # ClientError — counts as failed attempt
                    error_msg = f"Bedrock error: {error_code}: {str(exc)[:200]}"
                    last_errors = [error_msg]
                    self._logger.warning(
                        "Bedrock invocation failed (attempt %d/%d): %s",
                        attempt,
                        self.MAX_ATTEMPTS,
                        error_code,
                    )
                    continue
            except (TimeoutError, OSError) as exc:
                # Timeout or connection error — counts as failed attempt
                error_msg = f"Bedrock error: {type(exc).__name__}: {str(exc)[:200]}"
                last_errors = [error_msg]
                self._logger.warning(
                    "Bedrock invocation failed (attempt %d/%d): %s",
                    attempt,
                    self.MAX_ATTEMPTS,
                    type(exc).__name__,
                )
                continue

            # Validate response
            result = validate_response(raw_response)
            if isinstance(result, MergePlan):
                # Success — return result
                self._logger.info(
                    "Merge plan generated successfully on attempt %d/%d",
                    attempt,
                    self.MAX_ATTEMPTS,
                )
                return MergePlanResult(
                    plan=result.model_copy(update={"landing_zone": request.landing_zone}),
                    json_path=request.output_dir / "merge_plan.json",
                    markdown_path=request.output_dir / "merge_plan.md",
                    mermaid_path=request.output_dir / "merge_plan.mmd",
                    dot_path=request.output_dir / "merge_plan.dot",
                    attempts_used=attempt,
                )
            else:
                # Validation failed — result is list of error strings
                last_errors = result
                self._logger.warning(
                    "Response validation failed (attempt %d/%d): %d errors: %s",
                    attempt,
                    self.MAX_ATTEMPTS,
                    len(last_errors),
                    "; ".join(last_errors[:3])[:400],
                )

        # --- All attempts exhausted ---
        raise MergePlanGenerationError(last_errors, self.MAX_ATTEMPTS, raw_response)

    def _invoke_bedrock(self, prompt: str) -> str:
        """Invoke Bedrock with the Messages API and return raw text response.

        Uses the configured model ID and the common session manager (or
        default boto3 credentials). Only calls bedrock:InvokeModel.

        Args:
            prompt: The fully assembled prompt string.

        Returns:
            The text content from Claude's response.

        Raises:
            ClientError: On any Bedrock API error (throttling, service
                error, model error).
            TimeoutError: On request timeout.
        """
        client = self._get_bedrock_client()
        request_body = json.dumps(
            {
                "anthropic_version": "bedrock-2023-05-31",
                "max_tokens": max_tokens(self.MAX_TOKENS),
                "messages": [{"role": "user", "content": prompt}],
            }
        )
        try:
            response = client.invoke_model(
                modelId=self._model_id,
                contentType="application/json",
                accept="application/json",
                body=request_body,
                **guardrail_kwargs(),
            )
        except ClientError as exc:
            friendly = explain_client_error(exc, self._model_id)
            if friendly is not None:
                raise friendly from exc
            raise
        response_body = json.loads(response["body"].read())
        log_usage(self._logger, self._model_id, response_body)
        return str(response_body.get("content", [{}])[0].get("text", ""))

    def _get_bedrock_client(self) -> Any:
        """Return a bedrock-runtime client from session manager or boto3.

        If a session manager is configured, uses its ``client()`` method.
        Otherwise falls back to the default boto3 credential chain.

        Returns:
            A boto3 bedrock-runtime client.
        """
        if self._session_manager:
            return self._session_manager.client("bedrock-runtime", region=self._region)
        import boto3

        return boto3.client("bedrock-runtime", region_name=self._region, config=client_config())


# ---------------------------------------------------------------------------
# GraphRenderer (Requirement 7)
# ---------------------------------------------------------------------------

# Phase color palette for DOT export (maps phase_number to color)
_PHASE_COLORS = [
    "#1f77b4",  # blue
    "#ff7f0e",  # orange
    "#2ca02c",  # green
    "#d62728",  # red
    "#9467bd",  # purple
    "#8c564b",  # brown
    "#e377c2",  # pink
    "#7f7f7f",  # gray
    "#bcbd22",  # olive
    "#17becf",  # cyan
]

# Owner → DOT shape mapping
_OWNER_SHAPES = {
    "acquired_team": "box",
    "parent_team": "ellipse",
    "both": "diamond",
}


class GraphRenderer:
    """Renders MergePlan dependency graph in networkx, Mermaid, and DOT formats.

    Used exclusively for visualization — not for dependency enforcement or
    validation (Requirement 6.4).

    Requirements: 7.1, 7.2, 7.3, 7.4, 7.5, 7.6, 7.7.
    """

    def __init__(self, plan: MergePlan) -> None:
        """Initialize with a validated MergePlan.

        Args:
            plan: A valid MergePlan instance (already validated via Pydantic).
        """
        self._plan = plan
        self._graph: nx.DiGraph[str] | None = None

    def build_graph(self) -> nx.DiGraph[str]:
        """Build networkx DiGraph from the MergePlan.

        One node per PlanTask (identified by task_id) with attributes:
        - owner: str (enum value)
        - effort_hours: float
        - phase_number: int
        - is_quick_win: bool
        - description: str
        - priority: str (enum value)

        One directed edge per dependency: (dep_task_id → dependent_task_id),
        meaning "task dep_task_id must complete before dependent_task_id".

        Handles zero-dependency plans: graph has all nodes and zero edges.

        Returns:
            The constructed networkx DiGraph.
        """
        if self._graph is not None:
            return self._graph

        G: nx.DiGraph[str] = nx.DiGraph()

        for phase in self._plan.phases:
            for task in phase.tasks:
                G.add_node(
                    task.task_id,
                    owner=task.owner.value,
                    effort_hours=task.effort_hours,
                    phase_number=phase.phase_number,
                    is_quick_win=task.is_quick_win,
                    description=task.description,
                    priority=task.priority.value,
                )
                for dep in task.dependencies:
                    G.add_edge(dep, task.task_id)

        self._graph = G
        return G

    def export_mermaid(self) -> str:
        """Export as Mermaid flowchart TD with phase subgraphs.

        Format:
        - ``flowchart TD`` direction
        - Nodes grouped into subgraphs by phase_number
        - Quick-win nodes use stadium shape ``[["label"]]``
        - Regular nodes use standard shape ``["label"]``
        - Edges listed after all subgraphs

        Returns:
            A Mermaid diagram string suitable for Markdown embedding.
        """
        if self._graph is None:
            self.build_graph()

        G = self._graph
        assert G is not None  # noqa: S101 — guaranteed by build_graph

        lines: list[str] = ["flowchart TD"]

        # Group nodes by phase
        phase_nodes: dict[int, list[str]] = {}
        for node_id, attrs in G.nodes(data=True):
            phase_num = attrs["phase_number"]
            phase_nodes.setdefault(phase_num, []).append(node_id)

        # Build phase name lookup from plan
        phase_names: dict[int, str] = {p.phase_number: p.name for p in self._plan.phases}

        # Emit subgraphs per phase (sorted by phase number)
        for phase_num in sorted(phase_nodes.keys()):
            phase_name = phase_names.get(phase_num, f"Phase {phase_num}")
            # Sanitize subgraph ID (no dots or special chars)
            subgraph_id = f"Phase_{phase_num}"
            lines.append(f'    subgraph {subgraph_id}["Phase {phase_num}: {phase_name}"]')

            for node_id in sorted(phase_nodes[phase_num]):
                attrs = G.nodes[node_id]
                description = attrs.get("description", node_id)
                # Sanitize node ID for Mermaid (replace dots with underscores)
                safe_id = node_id.replace(".", "_")
                label = f"{node_id}: {description}"

                if attrs.get("is_quick_win", False):
                    # Stadium shape for quick wins
                    lines.append(f'        {safe_id}[["{label}"]]')
                else:
                    # Standard rectangle shape
                    lines.append(f'        {safe_id}["{label}"]')

            lines.append("    end")

        # Emit edges after subgraphs
        for u, v in sorted(G.edges()):
            safe_u = u.replace(".", "_")
            safe_v = v.replace(".", "_")
            lines.append(f"    {safe_u} --> {safe_v}")

        return "\n".join(lines)

    def export_dot(self) -> str:
        """Export as DOT format with clusters per phase.

        Format:
        - ``digraph MergePlan { ... }`` wrapper
        - Nodes grouped into ``subgraph cluster_phase_N`` clusters
        - Node shapes indicate owner type (box, ellipse, diamond)
        - Colors indicate phase number
        - Quick-win nodes use ``doubleoctagon`` shape

        Returns:
            A DOT format string suitable for Graphviz rendering.
        """
        if self._graph is None:
            self.build_graph()

        G = self._graph
        assert G is not None  # noqa: S101 — guaranteed by build_graph

        lines: list[str] = [
            "digraph MergePlan {",
            "    rankdir=TB;",
            '    node [style=filled, fontname="Helvetica"];',
            "",
        ]

        # Group nodes by phase
        phase_nodes: dict[int, list[str]] = {}
        for node_id, attrs in G.nodes(data=True):
            phase_num = attrs["phase_number"]
            phase_nodes.setdefault(phase_num, []).append(node_id)

        # Build phase name lookup
        phase_names: dict[int, str] = {p.phase_number: p.name for p in self._plan.phases}

        # Emit clusters per phase (sorted by phase number)
        for phase_num in sorted(phase_nodes.keys()):
            phase_name = phase_names.get(phase_num, f"Phase {phase_num}")
            color = _PHASE_COLORS[(phase_num - 1) % len(_PHASE_COLORS)]

            lines.append(f"    subgraph cluster_phase_{phase_num} {{")
            lines.append(f'        label="Phase {phase_num}: {phase_name}";')
            lines.append(f'        color="{color}";')
            lines.append("")

            for node_id in sorted(phase_nodes[phase_num]):
                attrs = G.nodes[node_id]
                description = attrs.get("description", node_id)
                owner = attrs.get("owner", "both")
                is_quick_win = attrs.get("is_quick_win", False)

                # Determine shape: quick wins override owner-based shape
                if is_quick_win:
                    shape = "doubleoctagon"
                else:
                    shape = _OWNER_SHAPES.get(owner, "box")

                # Sanitize node ID for DOT (quote if contains special chars)
                safe_id = f'"{node_id}"'
                label = f"{node_id}: {description}"
                # Escape quotes in label
                label = label.replace('"', '\\"')

                lines.append(
                    f"        {safe_id} ["
                    f'label="{label}" '
                    f"shape={shape} "
                    f'fillcolor="{color}40" '
                    f'color="{color}"'
                    f"];"
                )

            lines.append("    }")
            lines.append("")

        # Emit edges after clusters
        for u, v in sorted(G.edges()):
            safe_u = f'"{u}"'
            safe_v = f'"{v}"'
            lines.append(f"    {safe_u} -> {safe_v};")

        lines.append("}")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# MergePlanRenderer (Requirement 8)
# ---------------------------------------------------------------------------


class MergePlanRenderer:
    """Renders MergePlan to JSON, Markdown, Mermaid, and DOT outputs.

    Writes all four output formats to a configured output directory:
    - JSON: ``merge_plan.json`` via ``model_dump_json(indent=2)``
    - Markdown: ``merge_plan.md`` via Jinja2 template rendering
    - Mermaid: ``merge_plan.mmd`` via GraphRenderer
    - DOT: ``merge_plan.dot`` via GraphRenderer

    Requirements: 8.1, 8.2, 8.3.
    """

    def __init__(self, template_dir: Path | None = None) -> None:
        """Initialize with the directory containing the Jinja2 template.

        Args:
            template_dir: Path to the template directory. Defaults to
                ``acquirekit/outputs/templates/``.
        """
        if template_dir is None:
            template_dir = Path(__file__).parent.parent.parent / "outputs" / "templates"
        self._template_dir = template_dir

    def write_all(self, plan: MergePlan, output_dir: Path) -> dict[str, Path]:
        """Write all output files to the specified directory.

        Produces JSON, Markdown, Mermaid, and DOT files. Creates the output
        directory if it does not exist.

        Args:
            plan: A validated MergePlan instance.
            output_dir: Directory to write output files into.

        Returns:
            Dict mapping format name to output file path.
        """
        output_dir.mkdir(parents=True, exist_ok=True)

        # JSON output (Requirement 8.1)
        json_path = output_dir / "merge_plan.json"
        json_path.write_text(plan.model_dump_json(indent=2), encoding="utf-8")

        # Mermaid + DOT via GraphRenderer (Requirement 7.3, 7.4)
        graph_renderer = GraphRenderer(plan)
        mermaid_str = graph_renderer.export_mermaid()
        dot_str = graph_renderer.export_dot()

        mermaid_path = output_dir / "merge_plan.mmd"
        mermaid_path.write_text(mermaid_str, encoding="utf-8")

        dot_path = output_dir / "merge_plan.dot"
        dot_path.write_text(dot_str, encoding="utf-8")

        # Markdown via Jinja2 (Requirement 8.2)
        md_path = output_dir / "merge_plan.md"
        # Bandit B701 is a false positive here: output is Markdown, not HTML; escaping would corrupt it. HTML output must use autoescape=True
        env = jinja2.Environment(  # nosec B701
            loader=jinja2.FileSystemLoader(str(self._template_dir)),
            autoescape=False,
            undefined=jinja2.StrictUndefined,
        )
        template = env.get_template("merge_plan_template.md")
        rendered = template.render(
            **plan.model_dump(mode="json"),
            mermaid_diagram=mermaid_str,
        )
        md_path.write_text(rendered, encoding="utf-8")

        return {
            "json": json_path,
            "markdown": md_path,
            "mermaid": mermaid_path,
            "dot": dot_path,
        }


# ---------------------------------------------------------------------------
# CLI entry point (Requirement 9)
# ---------------------------------------------------------------------------


def cli_main() -> None:
    """CLI entry point for Module 4 standalone invocation.

    Accepts file paths to previously generated Module 1-3 outputs and
    generates the merge plan. Validates file existence and Pydantic schemas
    before invoking Bedrock.

    Requirements: 9.1, 9.2, 9.3, 9.4, 9.5, 9.6.
    """
    parser = argparse.ArgumentParser(
        prog="merge-plan-generation",
        description="Module 4: Generate a phased integration roadmap from Modules 1-3 outputs.",
    )
    parser.add_argument(
        "--inventory",
        "-i",
        required=True,
        help="Path to EnvironmentInventory JSON (Module 1 output)",
    )
    parser.add_argument(
        "--conflicts",
        "-c",
        required=True,
        help="Path to ConflictReport JSON (Module 3 output)",
    )
    parser.add_argument(
        "--scorecard",
        "-s",
        default=None,
        help="Path to SecurityScorecard JSON (Module 2 output, optional)",
    )
    parser.add_argument(
        "--landing-zone",
        default=None,
        help="Path to LandingZoneReport JSON (landing-zone check output, optional)",
    )
    parser.add_argument(
        "--output-dir",
        "-o",
        default=None,
        help="Output directory (default: ACQUIREKIT_OUTPUT_PATH env var or ./outputs/)",
    )
    parser.add_argument(
        "--parent-account-id",
        required=True,
        help="12-digit parent AWS account ID",
    )

    args = parser.parse_args()

    # Resolve output directory
    if args.output_dir:
        output_dir = Path(args.output_dir)
    else:
        output_dir = Path(os.environ.get("ACQUIREKIT_OUTPUT_PATH", "./outputs/"))

    # Validate file existence (Requirement 9.6)
    for path_arg, name in [
        (args.inventory, "inventory"),
        (args.conflicts, "conflicts"),
    ]:
        if not Path(path_arg).exists():
            print(
                f"Error: {name} file not found: {path_arg}",
                file=sys.stderr,
            )
            sys.exit(1)

    if args.scorecard and not Path(args.scorecard).exists():
        print(
            f"Error: scorecard file not found: {args.scorecard}",
            file=sys.stderr,
        )
        sys.exit(1)

    # Load and validate inputs against Pydantic schemas (Requirement 9.2)
    try:
        inventory = EnvironmentInventory.model_validate_json(
            Path(args.inventory).read_text(encoding="utf-8")
        )
    except Exception as exc:
        print(
            f"Error: invalid inventory file: {exc}",
            file=sys.stderr,
        )
        sys.exit(1)

    try:
        conflict_report = ConflictReport.model_validate_json(
            Path(args.conflicts).read_text(encoding="utf-8")
        )
    except Exception as exc:
        print(
            f"Error: invalid conflicts file: {exc}",
            file=sys.stderr,
        )
        sys.exit(1)

    scorecard: SecurityScorecard | None = None
    if args.scorecard:
        try:
            scorecard = SecurityScorecard.model_validate_json(
                Path(args.scorecard).read_text(encoding="utf-8")
            )
        except Exception as exc:
            print(
                f"Error: invalid scorecard file: {exc}",
                file=sys.stderr,
            )
            sys.exit(1)

    landing_zone: LandingZoneReport | None = None
    if args.landing_zone:
        try:
            landing_zone = LandingZoneReport.model_validate_json(
                Path(args.landing_zone).read_text(encoding="utf-8")
            )
        except Exception as exc:
            print(f"Error: invalid landing-zone file: {exc}", file=sys.stderr)
            sys.exit(1)

    # Create request and generate the merge plan
    request = MergePlanRequest(
        inventory=inventory,
        conflict_report=conflict_report,
        scorecard=scorecard,
        landing_zone=landing_zone,
        parent_account_id=args.parent_account_id,
        output_dir=output_dir,
    )

    generator = MergePlanGenerator()
    try:
        result = generator.generate(request)
    except MergePlanError as exc:
        print(f"Error: merge plan generation failed: {exc}", file=sys.stderr)
        sys.exit(1)

    # Write all outputs via renderer
    renderer = MergePlanRenderer()
    paths = renderer.write_all(result.plan, output_dir)

    # Print summary to stdout (Requirement 9.5)
    plan = result.plan
    total_tasks = sum(len(p.tasks) for p in plan.phases)
    print(
        f"Merge plan generated successfully "
        f"(attempt {result.attempts_used}/{generator.MAX_ATTEMPTS})"
    )
    print(f"  Phases: {len(plan.phases)}")
    print(f"  Tasks: {total_tasks}")
    print(f"  Quick wins: {len(plan.quick_wins)}")
    print(f"  Total duration: {plan.total_estimated_weeks} weeks")
    print("\nOutput files:")
    for fmt, path in paths.items():
        print(f"  {fmt}: {path}")


# ---------------------------------------------------------------------------
# AgentCore Gateway Lambda target entry point
# ---------------------------------------------------------------------------


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """AgentCore Gateway Lambda target for ``MergePlan.generate``.

    Parameters: ``inventory_path``, ``conflicts_path``, ``parent_account_id``
    (required); ``scorecard_path``, ``output_dir`` (default ``/tmp/outputs``).
    """
    from acquirekit.agent.lambda_utils import (
        DEFAULT_OUTPUT_DIR,
        build_response,
        parse_parameters,
        require,
    )

    params = parse_parameters(event, context, tool="generate")
    require(params, "inventory_path", "conflicts_path", "parent_account_id")
    output_dir = Path(params.get("output_dir") or DEFAULT_OUTPUT_DIR)
    scorecard: SecurityScorecard | None = None
    if params.get("scorecard_path"):
        scorecard = SecurityScorecard.model_validate_json(
            Path(params["scorecard_path"]).read_text(encoding="utf-8")
        )
    landing_zone: LandingZoneReport | None = None
    if params.get("landing_zone_path"):
        landing_zone = LandingZoneReport.model_validate_json(
            Path(params["landing_zone_path"]).read_text(encoding="utf-8")
        )
    request = MergePlanRequest(
        landing_zone=landing_zone,
        inventory=EnvironmentInventory.model_validate_json(
            Path(params["inventory_path"]).read_text(encoding="utf-8")
        ),
        conflict_report=ConflictReport.model_validate_json(
            Path(params["conflicts_path"]).read_text(encoding="utf-8")
        ),
        scorecard=scorecard,
        parent_account_id=params["parent_account_id"],
        output_dir=output_dir,
    )
    result = MergePlanGenerator().generate(request)
    paths = MergePlanRenderer().write_all(result.plan, output_dir)
    payload = {
        "phases": len(result.plan.phases),
        "total_estimated_weeks": result.plan.total_estimated_weeks,
        "attempts_used": result.attempts_used,
        "paths": {fmt: str(p) for fmt, p in paths.items()},
    }
    return build_response(params, payload)


if __name__ == "__main__":
    cli_main()

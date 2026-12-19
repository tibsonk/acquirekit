"""Module 5: Integration Tracker.

Monitors remediation progress by mapping MergePlan tasks to AWS Config
compliance evaluations, detecting dependency blockers, and resolving
deterministic task statuses.

Components implemented:
- TaskMapping / TaskMapper — keyword-based task-to-Config-rule mapping
- ComplianceResult / ConfigPoller — AWS Config compliance polling
- BlockerInfo / BlockerDetector — dependency graph analysis
- StatusResolver — deterministic status assignment
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

import networkx as nx
from pydantic import BaseModel, ConfigDict, Field

from acquirekit.outputs.schemas.merge_plan_schema import MergePlan
from acquirekit.outputs.schemas.tracker_schema import (
    BlockerEntry,
    ComplianceStatus,
    TaskProgress,
    TaskStatus,
    TrackerStatus,
    TrackerSummary,
)

if TYPE_CHECKING:
    from acquirekit.agent.session import SessionManager

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Default mapping table — inline fallback when external JSON is unavailable
# ---------------------------------------------------------------------------

DEFAULT_MAPPING_TABLE: dict[str, list[str]] = {
    "security group": [
        "securityhub-restricted-ssh",
        "securityhub-vpc-sg-open-only-to-authorized-ports",
    ],
    "iam": [
        "securityhub-iam-policy-no-statements-with-admin-access",
        "securityhub-iam-no-inline-policy-check",
    ],
    "encryption": [
        "securityhub-ec2-ebs-encryption-by-default",
        "securityhub-s3-bucket-server-side-encryption-enabled",
        "securityhub-rds-storage-encrypted",
    ],
    "vpc": [
        "securityhub-vpc-flow-logs-enabled",
    ],
    "cidr": [
        "securityhub-vpc-default-security-group-closed",
    ],
    "tagging": [
        "required-tags",
    ],
    "logging": [
        "securityhub-cloud-trail-cloud-watch-logs-enabled",
        "securityhub-cloudtrail-enabled",
    ],
    "peering": [
        "securityhub-vpc-peering-dns-resolution-check",
    ],
    "mfa": [
        "securityhub-iam-root-access-key-check",
        "securityhub-mfa-enabled-for-iam-console-access",
    ],
    "public access": [
        "securityhub-s3-bucket-public-read-prohibited",
        "securityhub-s3-bucket-public-write-prohibited",
    ],
}


# ---------------------------------------------------------------------------
# Component 2: TaskMapper
# ---------------------------------------------------------------------------


class TaskMapping(BaseModel):
    """Result of mapping a single PlanTask to Config rules."""

    model_config = ConfigDict(extra="forbid")

    task_id: str
    phase_number: int
    description: str
    owner: str
    priority: str
    dependencies: list[str] = Field(default_factory=list)
    mapped_config_rules: list[str] = Field(default_factory=list)


class TaskMapper:
    """Maps MergePlan tasks to AWS Config rules via keyword matching."""

    def __init__(self, mapping_table_path: Path | None = None) -> None:
        """Initialize with optional external mapping table.

        Args:
            mapping_table_path: Path to JSON mapping table file.
                Falls back to DEFAULT_MAPPING_TABLE if missing/malformed.
        """
        self._mapping_table: dict[str, list[str]] = self.load_mapping_table(mapping_table_path)

    def load_mapping_table(self, path: Path | None = None) -> dict[str, list[str]]:
        """Load mapping table from JSON file with fallback.

        Returns DEFAULT_MAPPING_TABLE and logs warning on any error.
        """
        if path is None:
            return dict(DEFAULT_MAPPING_TABLE)

        try:
            raw = path.read_text(encoding="utf-8")
            data = json.loads(raw)
            mappings = data.get("mappings", {})
            if not isinstance(mappings, dict):
                logger.warning(
                    "Mapping table at %s has invalid 'mappings' field — using built-in defaults",
                    path,
                )
                return dict(DEFAULT_MAPPING_TABLE)
            return mappings
        except (OSError, json.JSONDecodeError, KeyError, TypeError) as exc:
            logger.warning(
                "Mapping table at %s is malformed — using built-in defaults: %s",
                path,
                exc,
            )
            return dict(DEFAULT_MAPPING_TABLE)

    def map_tasks(self, tasks: list[dict[str, Any]]) -> list[TaskMapping]:
        """Map all plan tasks to Config rules.

        For each task, scans the description for keywords in the mapping
        table. A task may match zero or more keywords, accumulating all
        associated Config rule names (deduplicated).

        Args:
            tasks: List of task dicts with keys: task_id, description,
                owner, priority, dependencies, phase_number.

        Returns:
            List of TaskMapping objects, one per input task.
        """
        result: list[TaskMapping] = []
        for task in tasks:
            description = task.get("description", "")
            matched_rules = self._match_keywords(description, self._mapping_table)
            result.append(
                TaskMapping(
                    task_id=task.get("task_id", ""),
                    phase_number=task.get("phase_number", 1),
                    description=description,
                    owner=task.get("owner", ""),
                    priority=task.get("priority", "MEDIUM"),
                    dependencies=task.get("dependencies", []),
                    mapped_config_rules=matched_rules,
                )
            )
        return result

    def _match_keywords(self, description: str, mapping_table: dict[str, list[str]]) -> list[str]:
        """Return deduplicated Config rule names matching description keywords.

        Matching is case-insensitive substring search against the mapping
        table keys.
        """
        desc_lower = description.lower()
        matched: list[str] = []
        seen: set[str] = set()

        for keyword, rules in mapping_table.items():
            if keyword.lower() in desc_lower:
                for rule in rules:
                    if rule not in seen:
                        seen.add(rule)
                        matched.append(rule)

        return matched


# ---------------------------------------------------------------------------
# Component 3: ConfigPoller
# ---------------------------------------------------------------------------


@dataclass
class ComplianceResult:
    """Result of polling a single Config rule."""

    rule_name: str
    status: ComplianceStatus
    non_compliant_resources: list[str] = field(default_factory=list)
    error: str | None = None


class ConfigPoller:
    """Polls AWS Config for rule compliance status.

    Read-Only Enforcement (Requirements 10.1–10.5, 13.1–13.5):
        This class ONLY calls the following AWS Config read APIs:
        - config:GetComplianceDetailsByConfigRule
        - config:DescribeComplianceByConfigRule
        - config:DescribeConfigRules

        No credentials, session tokens, or ExternalId values are ever
        included in output data or log messages. The _ALLOWED_APIS
        constant documents the complete allowlist of boto3 method names
        that this poller may invoke.
    """

    _ALLOWED_APIS = frozenset(
        [
            "get_compliance_details_by_config_rule",
            "describe_compliance_by_config_rule",
            "describe_config_rules",
        ]
    )

    def __init__(self, session_manager: SessionManager, region: str = "us-east-1") -> None:
        """Initialize with a SessionManager for cross-account access.

        Args:
            session_manager: Assumed SessionManager with read-only access.
            region: AWS region for Config API calls.
        """
        self._session_manager = session_manager
        self._region = region

    def poll_compliance(self, rule_names: list[str]) -> dict[str, ComplianceResult]:
        """Poll compliance for all unique Config rules.

        Deduplicates rule names before polling. For each rule:
        - Calls GetComplianceDetailsByConfigRule with pagination
        - Interprets results per the compliance status rules
        - Catches and logs NoSuchConfigRuleException, AccessDeniedException
        - Returns partial results on individual rule failures

        Returns:
            Dict mapping rule_name -> ComplianceResult.
        """
        unique_rules = list(dict.fromkeys(rule_names))
        results: dict[str, ComplianceResult] = {}

        for rule_name in unique_rules:
            results[rule_name] = self._poll_single_rule(rule_name)

        return results

    def _poll_single_rule(self, rule_name: str) -> ComplianceResult:
        """Poll a single Config rule with full pagination.

        Catches NoSuchConfigRuleException, AccessDeniedException, and
        other ClientError — never raises. Returns ComplianceResult with
        error field set on failure.
        """
        from botocore.exceptions import ClientError

        try:
            config_client = self._session_manager.client("config", region=self._region)
            evaluations: list[dict[str, Any]] = []
            next_token: str | None = None

            while True:
                kwargs: dict[str, Any] = {
                    "ConfigRuleName": rule_name,
                    "ComplianceTypes": [
                        "COMPLIANT",
                        "NON_COMPLIANT",
                        "NOT_APPLICABLE",
                        "INSUFFICIENT_DATA",
                    ],
                }
                if next_token:
                    kwargs["NextToken"] = next_token

                response = config_client.get_compliance_details_by_config_rule(**kwargs)
                evaluations.extend(response.get("EvaluationResults", []))
                next_token = response.get("NextToken")
                if not next_token:
                    break

            status, non_compliant = self._interpret_evaluations(evaluations)
            return ComplianceResult(
                rule_name=rule_name,
                status=status,
                non_compliant_resources=non_compliant,
            )

        except ClientError as exc:
            error_code = exc.response.get("Error", {}).get("Code", "Unknown")
            error_msg = exc.response.get("Error", {}).get("Message", "")

            if error_code == "NoSuchConfigRuleException":
                logger.warning(
                    "AWS Config rule '%s' does not exist: %s",
                    rule_name,
                    error_msg,
                )
            elif error_code == "AccessDeniedException":
                logger.warning(
                    "Access denied for Config rule '%s': %s",
                    rule_name,
                    error_msg,
                )
            else:
                logger.warning(
                    "Error polling Config rule '%s' (code=%s): %s",
                    rule_name,
                    error_code,
                    error_msg,
                )

            return ComplianceResult(
                rule_name=rule_name,
                status=ComplianceStatus.NOT_APPLICABLE,
                error=f"{error_code}: {error_msg}",
            )

    def _interpret_evaluations(
        self, evaluations: list[dict[str, Any]]
    ) -> tuple[ComplianceStatus, list[str]]:
        """Interpret a list of evaluation results into a single status.

        Rules:
        - If any NON_COMPLIANT -> NON_COMPLIANT (collect resource IDs)
        - If all COMPLIANT or NOT_APPLICABLE -> COMPLIANT
        - If any INSUFFICIENT_DATA (and none NON_COMPLIANT) -> INSUFFICIENT_DATA
        - If empty list -> NOT_APPLICABLE (no resources to evaluate)
        """
        if not evaluations:
            return ComplianceStatus.NOT_APPLICABLE, []

        non_compliant_resources: list[str] = []
        has_insufficient = False

        for evaluation in evaluations:
            compliance_type = evaluation.get("ComplianceType", "")
            resource_id = (
                evaluation.get("EvaluationResultIdentifier", {})
                .get("EvaluationResultQualifier", {})
                .get("ResourceId", "unknown")
            )

            if compliance_type == "NON_COMPLIANT":
                non_compliant_resources.append(resource_id)
            elif compliance_type == "INSUFFICIENT_DATA":
                has_insufficient = True

        if non_compliant_resources:
            return ComplianceStatus.NON_COMPLIANT, non_compliant_resources

        if has_insufficient:
            return ComplianceStatus.INSUFFICIENT_DATA, []

        # All COMPLIANT or NOT_APPLICABLE
        return ComplianceStatus.COMPLIANT, []


# ---------------------------------------------------------------------------
# Component 4: BlockerDetector
# ---------------------------------------------------------------------------


@dataclass
class BlockerInfo:
    """Blocker information for a single task."""

    blocked_task_id: str
    blocking_task_ids: list[str]
    reason: str


class BlockerDetector:
    """Detects blocked tasks via dependency analysis."""

    def detect_blockers(
        self,
        task_mappings: list[TaskMapping],
        completed_task_ids: set[str],
    ) -> dict[str, BlockerInfo]:
        """Identify all blocked tasks.

        Algorithm:
        1. Build a networkx DiGraph: edge from dependency -> dependent task
        2. Detect cycles via nx.simple_cycles()
        3. For cycle members: mark BLOCKED with "Circular dependency" reason
        4. For non-cycle tasks: check if all dependency task_ids are in
           completed_task_ids; unmet deps -> BLOCKED

        Args:
            task_mappings: All tasks with their dependency lists.
            completed_task_ids: Set of task_ids whose compliance is fully
                satisfied.

        Returns:
            Dict mapping blocked_task_id -> BlockerInfo.
        """
        graph = self._build_dependency_graph(task_mappings)
        cycle_tasks = self._detect_cycles(graph)
        blocker_map: dict[str, BlockerInfo] = {}

        # Mark cycle members as BLOCKED
        for task_id in cycle_tasks:
            # Find other tasks in the same cycles that block this one
            cycle_peers = [t for t in cycle_tasks if t != task_id and graph.has_edge(t, task_id)]
            # If no direct edges found in cycle, list all cycle peers
            if not cycle_peers:
                cycle_peers = [t for t in cycle_tasks if t != task_id]

            blocker_map[task_id] = BlockerInfo(
                blocked_task_id=task_id,
                blocking_task_ids=cycle_peers,
                reason="Circular dependency detected",
            )

        # Check non-cycle tasks for unmet dependencies
        for mapping in task_mappings:
            if mapping.task_id in blocker_map:
                continue  # already marked from cycle

            if not mapping.dependencies:
                continue  # no deps, never blocked

            unmet = [dep_id for dep_id in mapping.dependencies if dep_id not in completed_task_ids]

            if unmet:
                blocker_map[mapping.task_id] = BlockerInfo(
                    blocked_task_id=mapping.task_id,
                    blocking_task_ids=unmet,
                    reason=f"Depends on incomplete tasks: {unmet}",
                )

        return blocker_map

    def _build_dependency_graph(self, task_mappings: list[TaskMapping]) -> nx.DiGraph[str]:
        """Build directed graph from task dependencies.

        Nodes are task_ids. Edge A -> B means "B depends on A" (A must
        complete before B can start).
        """
        graph: nx.DiGraph[str] = nx.DiGraph()

        for mapping in task_mappings:
            graph.add_node(mapping.task_id)
            for dep_id in mapping.dependencies:
                # Edge from dep_id to task_id: dep must finish first
                graph.add_edge(dep_id, mapping.task_id)

        return graph

    def _detect_cycles(self, graph: nx.DiGraph[str]) -> set[str]:
        """Return all task_ids that participate in any cycle."""
        cycle_members: set[str] = set()
        for cycle in nx.simple_cycles(graph):
            for node in cycle:
                cycle_members.add(node)
        return cycle_members


# ---------------------------------------------------------------------------
# Component 5: StatusResolver
# ---------------------------------------------------------------------------


class StatusResolver:
    """Resolves task statuses from compliance results and blockers."""

    def resolve_statuses(
        self,
        task_mappings: list[TaskMapping],
        compliance_results: dict[str, ComplianceResult],
        blocker_map: dict[str, BlockerInfo],
    ) -> tuple[list[TaskProgress], list[str]]:
        """Resolve status for all tasks.

        Returns:
            Tuple of (list of TaskProgress entries, list of warning strings).
        """
        progress_list: list[TaskProgress] = []
        warnings: list[str] = []

        for mapping in task_mappings:
            task_progress, task_warnings = self._resolve_single_task(
                mapping, compliance_results, blocker_map
            )
            progress_list.append(task_progress)
            warnings.extend(task_warnings)

        return progress_list, warnings

    def _resolve_single_task(
        self,
        mapping: TaskMapping,
        compliance_results: dict[str, ComplianceResult],
        blocker_map: dict[str, BlockerInfo],
    ) -> tuple[TaskProgress, list[str]]:
        """Resolve status for a single task.

        Decision tree (first match wins):
        1. task_id in blocker_map -> BLOCKED (set blockers field)
        2. zero mapped rules -> NOT_STARTED
        3. all rules have error -> NOT_STARTED (add warning)
        4. all accessible rules COMPLIANT/NOT_APPLICABLE -> COMPLETED
        5. all accessible rules INSUFFICIENT_DATA -> IN_PROGRESS
        6. otherwise -> IN_PROGRESS
        """
        warnings: list[str] = []
        compliance_map: dict[str, ComplianceStatus] = {}

        # Step 1: Check if blocked
        if mapping.task_id in blocker_map:
            blocker = blocker_map[mapping.task_id]
            return (
                TaskProgress(
                    task_id=mapping.task_id,
                    phase_number=mapping.phase_number,
                    description=mapping.description,
                    status=TaskStatus.BLOCKED,
                    mapped_config_rules=mapping.mapped_config_rules,
                    compliance_results=compliance_map,
                    blockers=blocker.blocking_task_ids,
                ),
                warnings,
            )

        # Step 2: Zero mapped rules -> NOT_STARTED
        if not mapping.mapped_config_rules:
            return (
                TaskProgress(
                    task_id=mapping.task_id,
                    phase_number=mapping.phase_number,
                    description=mapping.description,
                    status=TaskStatus.NOT_STARTED,
                    mapped_config_rules=[],
                    compliance_results={},
                ),
                warnings,
            )

        # Gather compliance for mapped rules
        accessible_results: list[ComplianceResult] = []
        all_error = True

        for rule_name in mapping.mapped_config_rules:
            result = compliance_results.get(rule_name)
            if result is None:
                # Rule wasn't polled (dry-run mode or not in results)
                continue

            compliance_map[rule_name] = result.status

            if result.error is not None:
                # Rule had an error during polling
                continue
            else:
                all_error = False
                accessible_results.append(result)

        # Step 3: All rules have error -> NOT_STARTED with warning
        if all_error and mapping.mapped_config_rules:
            # Check if we actually had results (not just dry-run)
            has_any_results = any(
                rule_name in compliance_results for rule_name in mapping.mapped_config_rules
            )
            if has_any_results:
                warnings.append(
                    f"All Config rules for task '{mapping.task_id}' are "
                    f"inaccessible — defaulting to NOT_STARTED"
                )
            return (
                TaskProgress(
                    task_id=mapping.task_id,
                    phase_number=mapping.phase_number,
                    description=mapping.description,
                    status=TaskStatus.NOT_STARTED,
                    mapped_config_rules=mapping.mapped_config_rules,
                    compliance_results=compliance_map,
                ),
                warnings,
            )

        # If no accessible results at all (dry-run), default to NOT_STARTED
        if not accessible_results:
            return (
                TaskProgress(
                    task_id=mapping.task_id,
                    phase_number=mapping.phase_number,
                    description=mapping.description,
                    status=TaskStatus.NOT_STARTED,
                    mapped_config_rules=mapping.mapped_config_rules,
                    compliance_results=compliance_map,
                ),
                warnings,
            )

        # Step 4: All accessible rules COMPLIANT or NOT_APPLICABLE -> COMPLETED
        all_satisfied = all(
            r.status in (ComplianceStatus.COMPLIANT, ComplianceStatus.NOT_APPLICABLE)
            for r in accessible_results
        )
        if all_satisfied:
            return (
                TaskProgress(
                    task_id=mapping.task_id,
                    phase_number=mapping.phase_number,
                    description=mapping.description,
                    status=TaskStatus.COMPLETED,
                    mapped_config_rules=mapping.mapped_config_rules,
                    compliance_results=compliance_map,
                    actual_completion_date=datetime.now(UTC),
                ),
                warnings,
            )

        # Step 5: All accessible rules INSUFFICIENT_DATA -> IN_PROGRESS
        all_insufficient = all(
            r.status == ComplianceStatus.INSUFFICIENT_DATA for r in accessible_results
        )
        if all_insufficient:
            return (
                TaskProgress(
                    task_id=mapping.task_id,
                    phase_number=mapping.phase_number,
                    description=mapping.description,
                    status=TaskStatus.IN_PROGRESS,
                    mapped_config_rules=mapping.mapped_config_rules,
                    compliance_results=compliance_map,
                ),
                warnings,
            )

        # Step 6: Otherwise (at least one NON_COMPLIANT) -> IN_PROGRESS
        return (
            TaskProgress(
                task_id=mapping.task_id,
                phase_number=mapping.phase_number,
                description=mapping.description,
                status=TaskStatus.IN_PROGRESS,
                mapped_config_rules=mapping.mapped_config_rules,
                compliance_results=compliance_map,
            ),
            warnings,
        )


# ---------------------------------------------------------------------------
# Component 6: DashboardRenderer
# ---------------------------------------------------------------------------


class DashboardRenderer:
    """Renders TrackerStatus to JSON and Markdown dashboard."""

    def __init__(self, template_dir: Path | None = None) -> None:
        if template_dir is None:
            template_dir = Path(__file__).parent.parent.parent / "outputs" / "templates"
        self._template_dir = template_dir

    def render(self, status: TrackerStatus, output_dir: Path) -> tuple[Path, Path]:
        """Write JSON and Markdown. Returns (json_path, md_path)."""
        output_dir.mkdir(parents=True, exist_ok=True)
        json_path = self._render_json(status, output_dir)
        md_path = self._render_markdown(status, output_dir)
        return json_path, md_path

    def _render_json(self, status: TrackerStatus, output_dir: Path) -> Path:
        path = output_dir / "tracker_status.json"
        path.write_text(status.model_dump_json(indent=2), encoding="utf-8")
        return path

    def _render_markdown(self, status: TrackerStatus, output_dir: Path) -> Path:
        import jinja2

        path = output_dir / "tracker_status.md"
        # Bandit B701 is a false positive here: output is Markdown, not HTML; escaping would corrupt it. HTML output must use autoescape=True
        env = jinja2.Environment(  # nosec B701
            loader=jinja2.FileSystemLoader(str(self._template_dir)),
            autoescape=False,
            undefined=jinja2.StrictUndefined,
        )
        template = env.get_template("tracker_template.md")
        rendered = template.render(**status.model_dump(mode="json"))
        path.write_text(rendered, encoding="utf-8")
        return path


# ---------------------------------------------------------------------------
# Component 7: IntegrationTracker Orchestrator
# ---------------------------------------------------------------------------


class TrackerRequest(BaseModel):
    """Input contract for integration tracking."""

    model_config = ConfigDict(extra="forbid")

    plan_path: Path
    output_dir: Path = Field(default=Path("./outputs/"))
    live: bool = False
    role_arn: str | None = None
    external_id: str | None = None
    region: str = "us-east-1"
    mapping_table_path: Path | None = None


class TrackerResult(BaseModel):
    """Output of a successful tracking run."""

    model_config = ConfigDict(extra="forbid", arbitrary_types_allowed=True)

    tracker_status: TrackerStatus
    json_path: Path
    markdown_path: Path


class IntegrationTracker:
    """Top-level orchestrator for Module 5."""

    def __init__(self, session_manager: SessionManager | None = None) -> None:
        self._session_manager = session_manager

    def track(self, request: TrackerRequest) -> TrackerResult:
        """Full pipeline:

        1. Load MergePlan from plan_path
        2. Extract tasks from plan phases
        3. Map tasks via TaskMapper
        4. If live: poll Config via ConfigPoller
        5. Detect blockers via BlockerDetector
        6. Resolve statuses via StatusResolver
        7. Build TrackerStatus
        8. Render via DashboardRenderer
        """
        # Step 1: Load plan
        plan = self._load_plan(request.plan_path)

        # Step 2: Extract tasks
        tasks = self._extract_tasks(plan)

        # Step 3: Map tasks to Config rules
        mapper = TaskMapper(mapping_table_path=request.mapping_table_path)
        task_mappings = mapper.map_tasks(tasks)

        # Step 4: Poll compliance (if live)
        compliance_results: dict[str, ComplianceResult] = {}
        if request.live:
            if self._session_manager is None:
                from acquirekit.agent.session import SessionManager

                self._session_manager = SessionManager()

            if request.role_arn and request.external_id:
                self._session_manager.assume(request.role_arn, request.external_id)

            poller = ConfigPoller(
                session_manager=self._session_manager,
                region=request.region,
            )
            # Collect all unique rule names
            all_rules: list[str] = []
            for mapping in task_mappings:
                all_rules.extend(mapping.mapped_config_rules)
            compliance_results = poller.poll_compliance(all_rules)

        # Step 5: Determine completed tasks for blocker detection
        # In dry-run mode, no tasks are completed (compliance_results empty)
        completed_task_ids: set[str] = set()
        if compliance_results:
            for mapping in task_mappings:
                if not mapping.mapped_config_rules:
                    continue
                all_satisfied = all(
                    compliance_results.get(rule) is not None
                    and compliance_results[rule].error is None
                    and compliance_results[rule].status
                    in (ComplianceStatus.COMPLIANT, ComplianceStatus.NOT_APPLICABLE)
                    for rule in mapping.mapped_config_rules
                )
                if all_satisfied:
                    completed_task_ids.add(mapping.task_id)

        # Step 6: Detect blockers
        blocker_detector = BlockerDetector()
        blocker_map = blocker_detector.detect_blockers(task_mappings, completed_task_ids)

        # Step 7: Resolve statuses
        resolver = StatusResolver()
        task_progress_list, warnings = resolver.resolve_statuses(
            task_mappings, compliance_results, blocker_map
        )

        # Step 8: Build TrackerStatus
        summary = self._build_summary(task_progress_list)
        blocker_entries = [
            BlockerEntry(
                blocked_task_id=info.blocked_task_id,
                blocking_task_ids=info.blocking_task_ids,
                reason=info.reason,
            )
            for info in blocker_map.values()
        ]

        tracker_status = TrackerStatus(
            plan_id=plan.acquired_account_id,
            polled_at=datetime.now(UTC),
            task_progress=task_progress_list,
            summary=summary,
            blockers=blocker_entries,
            analysis_warnings=warnings,
        )

        # Step 9: Render
        renderer = DashboardRenderer()
        json_path, md_path = renderer.render(tracker_status, request.output_dir)

        return TrackerResult(
            tracker_status=tracker_status,
            json_path=json_path,
            markdown_path=md_path,
        )

    def _load_plan(self, plan_path: Path) -> MergePlan:
        """Load and validate MergePlan from JSON file."""
        if not plan_path.exists():
            raise FileNotFoundError(f"MergePlan file not found: {plan_path}")
        raw = plan_path.read_text(encoding="utf-8")
        return MergePlan.model_validate_json(raw)

    def _extract_tasks(self, plan: MergePlan) -> list[dict[str, Any]]:
        """Extract tracking-relevant fields from MergePlan phases/tasks.

        Returns list of dicts with keys: task_id, description, owner,
        priority, dependencies, phase_number.
        """
        tasks: list[dict[str, Any]] = []
        for phase in plan.phases:
            for task in phase.tasks:
                tasks.append(
                    {
                        "task_id": task.task_id,
                        "description": task.description,
                        "owner": task.owner.value
                        if hasattr(task.owner, "value")
                        else str(task.owner),
                        "priority": task.priority.value
                        if hasattr(task.priority, "value")
                        else str(task.priority),
                        "dependencies": list(task.dependencies),
                        "phase_number": phase.phase_number,
                    }
                )
        return tasks

    def _build_summary(self, task_progress: list[TaskProgress]) -> TrackerSummary:
        """Compute summary metrics from task progress list."""
        total = len(task_progress)
        completed = sum(1 for t in task_progress if t.status == TaskStatus.COMPLETED)
        in_progress = sum(1 for t in task_progress if t.status == TaskStatus.IN_PROGRESS)
        not_started = sum(1 for t in task_progress if t.status == TaskStatus.NOT_STARTED)
        blocked = sum(1 for t in task_progress if t.status == TaskStatus.BLOCKED)

        if total > 0:
            completion_percentage = (completed / total) * 100
        else:
            completion_percentage = 0.0

        return TrackerSummary(
            total_tasks=total,
            completed=completed,
            in_progress=in_progress,
            not_started=not_started,
            blocked=blocked,
            completion_percentage=completion_percentage,
        )


# ---------------------------------------------------------------------------
# CLI Entry Point (Task 11.1)
# ---------------------------------------------------------------------------


def cli_main() -> None:
    """CLI entry point for the integration tracker."""
    parser = argparse.ArgumentParser(prog="integration-tracker")
    parser.add_argument("--plan", required=True, help="Path to MergePlan JSON")
    parser.add_argument("--output-dir", default=None)
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--role-arn", default=None)
    parser.add_argument("--external-id", default=None)
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--mapping-table", default=None)

    args = parser.parse_args()
    output_dir = (
        Path(args.output_dir)
        if args.output_dir
        else Path(os.environ.get("ACQUIREKIT_OUTPUT_PATH", "./outputs/"))
    )

    # Validate plan exists
    if not Path(args.plan).exists():
        print(f"Error: plan file not found: {args.plan}", file=sys.stderr)
        sys.exit(1)

    # Build request
    request = TrackerRequest(
        plan_path=Path(args.plan),
        output_dir=output_dir,
        live=args.live,
        role_arn=args.role_arn,
        external_id=args.external_id,
        region=args.region,
        mapping_table_path=Path(args.mapping_table) if args.mapping_table else None,
    )

    # Execute
    tracker = IntegrationTracker()
    try:
        result = tracker.track(request)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        if "STS" in str(exc) or "AssumeRole" in str(exc):
            print(f"STS failure: {exc}", file=sys.stderr)
            sys.exit(2)
        raise

    # Print summary
    s = result.tracker_status.summary
    print(f"Integration tracking complete: {s.completion_percentage:.1f}% done")
    print(
        f"  Completed: {s.completed}, In Progress: {s.in_progress}, "
        f"Not Started: {s.not_started}, Blocked: {s.blocked}"
    )
    print(f"  JSON: {result.json_path}")
    print(f"  Markdown: {result.markdown_path}")
    sys.exit(0)


# ---------------------------------------------------------------------------
# AgentCore Gateway Lambda target entry point
# ---------------------------------------------------------------------------


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """AgentCore Gateway Lambda target for ``IntegrationTracker.track``.

    Parameters: ``plan_path`` (required); ``output_dir`` (default
    ``/tmp/outputs``), ``live``, ``role_arn``, ``account_alias`` (live mode: the ExternalId is read
    from Secrets Manager, never passed in), ``region``,
    ``mapping_table_path``.
    """
    from acquirekit.agent.external_id import resolve_external_id
    from acquirekit.agent.lambda_utils import (
        DEFAULT_OUTPUT_DIR,
        build_response,
        coerce_bool,
        parse_parameters,
        require,
    )

    params = parse_parameters(event, context, tool="track")
    require(params, "plan_path")
    request = TrackerRequest(
        plan_path=Path(params["plan_path"]),
        output_dir=Path(params.get("output_dir") or DEFAULT_OUTPUT_DIR),
        live=coerce_bool(params.get("live", False)),
        role_arn=params.get("role_arn"),
        external_id=(
            resolve_external_id(params.get("account_alias"))
            if coerce_bool(params.get("live", False))
            else None
        ),
        region=params.get("region") or "us-east-1",
        mapping_table_path=(
            Path(params["mapping_table_path"]) if params.get("mapping_table_path") else None
        ),
    )
    result = IntegrationTracker().track(request)
    summary = result.tracker_status.summary
    payload = {
        "completion_percentage": summary.completion_percentage,
        "completed": summary.completed,
        "in_progress": summary.in_progress,
        "not_started": summary.not_started,
        "blocked": summary.blocked,
        "json_path": str(result.json_path),
        "markdown_path": str(result.markdown_path),
    }
    return build_response(params, payload)


if __name__ == "__main__":
    cli_main()

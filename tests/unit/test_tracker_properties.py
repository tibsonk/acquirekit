"""Property-based tests for Module 5 — Integration Tracker.

Uses hypothesis with min 100 iterations per property. Tests the 12
correctness properties defined in the design document.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from src.agent.tools.tracker import (
    BlockerDetector,
    ComplianceResult,
    StatusResolver,
    TaskMapper,
    TaskMapping,
)
from src.outputs.schemas.tracker_schema import (
    BlockerEntry,
    ComplianceStatus,
    TaskProgress,
    TaskStatus,
    TrackerStatus,
    TrackerSummary,
)

# ---------------------------------------------------------------------------
# Hypothesis Strategies
# ---------------------------------------------------------------------------


task_id_strategy = st.text(
    alphabet=st.characters(whitelist_categories=("L", "N", "P")),
    min_size=1,
    max_size=10,
)


def task_progress_strategy(
    task_ids: list[str] | None = None,
    statuses: list[TaskStatus] | None = None,
):
    """Generate a list of TaskProgress entries with valid constraints."""
    if task_ids is not None and statuses is not None:
        entries = []
        for tid, status in zip(task_ids, statuses):
            entries.append(
                TaskProgress(
                    task_id=tid,
                    phase_number=1,
                    description=f"Task {tid}",
                    status=status,
                    mapped_config_rules=[],
                    compliance_results={},
                    blockers=[],
                )
            )
        return st.just(entries)
    return st.just([])



@st.composite
def valid_tracker_status_strategy(draw):
    """Generate a valid TrackerStatus that passes all model validators."""
    num_tasks = draw(st.integers(min_value=0, max_value=10))

    # Generate unique task IDs
    task_ids = [f"T-{i:03d}" for i in range(num_tasks)]

    # Generate statuses for each task
    statuses = draw(
        st.lists(
            st.sampled_from(list(TaskStatus)),
            min_size=num_tasks,
            max_size=num_tasks,
        )
    )

    # Count statuses
    completed = sum(1 for s in statuses if s == TaskStatus.COMPLETED)
    in_progress = sum(1 for s in statuses if s == TaskStatus.IN_PROGRESS)
    not_started = sum(1 for s in statuses if s == TaskStatus.NOT_STARTED)
    blocked = sum(1 for s in statuses if s == TaskStatus.BLOCKED)

    # Build task progress entries
    # First, identify non-completed task IDs for use as blockers
    non_completed_ids = [
        tid for tid, s in zip(task_ids, statuses)
        if s != TaskStatus.COMPLETED
    ]

    task_progress = []
    for tid, status in zip(task_ids, statuses):
        # For COMPLETED tasks, give them compliant rules
        if status == TaskStatus.COMPLETED:
            rules = [f"rule-{tid}"]
            compliance = {f"rule-{tid}": ComplianceStatus.COMPLIANT}
            actual_date = datetime.now(UTC)
        else:
            rules = []
            compliance = {}
            actual_date = None

        blockers = []
        if status == TaskStatus.BLOCKED:
            # Blocker must NOT reference a COMPLETED task (Property 6)
            blocker_candidates = [
                t for t in non_completed_ids if t != tid
            ]
            if blocker_candidates:
                blockers = [blocker_candidates[0]]
            else:
                blockers = ["EXT-001"]

        task_progress.append(
            TaskProgress(
                task_id=tid,
                phase_number=1,
                description=f"Task {tid}",
                status=status,
                mapped_config_rules=rules,
                compliance_results=compliance,
                actual_completion_date=actual_date,
                blockers=blockers,
            )
        )


    # Build summary
    if num_tasks > 0:
        completion_percentage = (completed / num_tasks) * 100
    else:
        completion_percentage = 0.0

    summary = TrackerSummary(
        total_tasks=num_tasks,
        completed=completed,
        in_progress=in_progress,
        not_started=not_started,
        blocked=blocked,
        completion_percentage=completion_percentage,
    )

    # Build blocker entries for BLOCKED tasks
    blocker_entries = []
    for tp in task_progress:
        if tp.status == TaskStatus.BLOCKED and tp.blockers:
            blocker_entries.append(
                BlockerEntry(
                    blocked_task_id=tp.task_id,
                    blocking_task_ids=tp.blockers,
                    reason=f"Depends on: {tp.blockers}",
                )
            )

    return TrackerStatus(
        plan_id="123456789012",
        polled_at=datetime.now(UTC),
        task_progress=task_progress,
        summary=summary,
        blockers=blocker_entries,
        analysis_warnings=[],
    )


# ---------------------------------------------------------------------------
# Property 8: Serialization Round Trip (Req 6.10, 12.8)
# Feature: integration-tracker, Property 8
# ---------------------------------------------------------------------------


class TestProperty8SerializationRoundTrip:
    """Validates: Requirements 6.10, 12.8"""

    @settings(max_examples=100)
    @given(status=valid_tracker_status_strategy())
    def test_round_trip(self, status: TrackerStatus):
        """model_validate_json(status.model_dump_json()) == status."""
        json_str = status.model_dump_json()
        restored = TrackerStatus.model_validate_json(json_str)
        assert restored == status


# ---------------------------------------------------------------------------
# Property 1: Count Consistency (Req 6.6, 12.1)
# Feature: integration-tracker, Property 1
# ---------------------------------------------------------------------------


class TestProperty1CountConsistency:
    """Validates: Requirements 6.6, 12.1"""

    @settings(max_examples=100)
    @given(status=valid_tracker_status_strategy())
    def test_total_equals_len_task_progress(self, status: TrackerStatus):
        """summary.total_tasks == len(task_progress)."""
        assert status.summary.total_tasks == len(status.task_progress)

    @settings(max_examples=100)
    @given(status=valid_tracker_status_strategy())
    def test_tampered_count_raises(self, status: TrackerStatus):
        """Tampered total_tasks raises ValidationError."""
        assume(len(status.task_progress) > 0)
        data = status.model_dump(mode="json")
        data["summary"]["total_tasks"] = len(status.task_progress) + 99
        with pytest.raises(ValidationError):
            TrackerStatus.model_validate(data)


# ---------------------------------------------------------------------------
# Property 2: Partition Completeness (Req 6.7, 12.2)
# Feature: integration-tracker, Property 2
# ---------------------------------------------------------------------------


class TestProperty2PartitionCompleteness:
    """Validates: Requirements 6.7, 12.2"""

    @settings(max_examples=100)
    @given(status=valid_tracker_status_strategy())
    def test_status_counts_sum_to_total(self, status: TrackerStatus):
        """completed + in_progress + not_started + blocked == total_tasks."""
        s = status.summary
        assert s.completed + s.in_progress + s.not_started + s.blocked == s.total_tasks

    @settings(max_examples=100)
    @given(status=valid_tracker_status_strategy())
    def test_tampered_partition_raises(self, status: TrackerStatus):
        """Tampered partition raises ValidationError."""
        assume(status.summary.total_tasks > 0)
        data = status.model_dump(mode="json")
        # Break partition by adding extra to completed
        data["summary"]["completed"] = status.summary.total_tasks + 1
        with pytest.raises(ValidationError):
            TrackerStatus.model_validate(data)


# ---------------------------------------------------------------------------
# Property 3: Percentage Accuracy (Req 6.8, 12.3, 12.10)
# Feature: integration-tracker, Property 3
# ---------------------------------------------------------------------------


class TestProperty3PercentageAccuracy:
    """Validates: Requirements 6.8, 12.3, 12.10"""

    @settings(max_examples=100)
    @given(status=valid_tracker_status_strategy())
    def test_percentage_formula(self, status: TrackerStatus):
        """completion_percentage == (completed / total) * 100 or 0.0."""
        s = status.summary
        if s.total_tasks == 0:
            assert s.completion_percentage == 0.0
        else:
            expected = (s.completed / s.total_tasks) * 100
            assert abs(s.completion_percentage - expected) < 0.01

    @settings(max_examples=100)
    @given(status=valid_tracker_status_strategy())
    def test_tampered_percentage_raises(self, status: TrackerStatus):
        """Tampered percentage raises ValidationError."""
        data = status.model_dump(mode="json")
        data["summary"]["completion_percentage"] = 99.99
        # Only raises if the formula doesn't accidentally equal 99.99
        if status.summary.total_tasks == 0 or (
            abs((status.summary.completed / status.summary.total_tasks) * 100 - 99.99) > 0.01
        ):
            with pytest.raises(ValidationError):
                TrackerStatus.model_validate(data)


# ---------------------------------------------------------------------------
# Property 12: Mapping Determinism (Req 2.1, 2.4)
# Feature: integration-tracker, Property 12
# ---------------------------------------------------------------------------


class TestProperty12MappingDeterminism:
    """Validates: Requirements 2.1, 2.4"""

    @settings(max_examples=100)
    @given(description=st.text(min_size=0, max_size=200))
    def test_same_inputs_same_outputs(self, description: str):
        """Same (description, mapping_table) → same rule sets on repeated calls."""
        mapper = TaskMapper(mapping_table_path=None)
        task = {
            "task_id": "T-001",
            "phase_number": 1,
            "description": description,
            "owner": "acquired_team",
            "priority": "MEDIUM",
            "dependencies": [],
        }
        result1 = mapper.map_tasks([task])
        result2 = mapper.map_tasks([task])
        assert result1[0].mapped_config_rules == result2[0].mapped_config_rules


# ---------------------------------------------------------------------------
# Property 6: Blocker Validity (Req 5.1, 5.5, 12.6)
# Feature: integration-tracker, Property 6
# ---------------------------------------------------------------------------


class TestProperty6BlockerValidity:
    """Validates: Requirements 5.1, 5.5, 12.6"""

    @settings(max_examples=100)
    @given(status=valid_tracker_status_strategy())
    def test_blocked_tasks_have_non_empty_blockers(self, status: TrackerStatus):
        """Every BLOCKED task has non-empty blockers."""
        for tp in status.task_progress:
            if tp.status == TaskStatus.BLOCKED:
                assert len(tp.blockers) > 0

    @settings(max_examples=100)
    @given(status=valid_tracker_status_strategy())
    def test_non_blocked_tasks_have_empty_blockers(self, status: TrackerStatus):
        """Non-BLOCKED tasks have empty blockers."""
        for tp in status.task_progress:
            if tp.status != TaskStatus.BLOCKED:
                assert len(tp.blockers) == 0


    @settings(max_examples=100)
    @given(status=valid_tracker_status_strategy())
    def test_no_blocker_references_completed_task(self, status: TrackerStatus):
        """No blocker references a COMPLETED task."""
        completed_ids = {
            tp.task_id for tp in status.task_progress
            if tp.status == TaskStatus.COMPLETED
        }
        for tp in status.task_progress:
            if tp.status == TaskStatus.BLOCKED:
                for blocker_id in tp.blockers:
                    assert blocker_id not in completed_ids


# ---------------------------------------------------------------------------
# Property 9: Dependency Enforcement (Req 5.5, 12.9)
# Feature: integration-tracker, Property 9
# ---------------------------------------------------------------------------


class TestProperty9DependencyEnforcement:
    """Validates: Requirements 5.5, 12.9"""

    @settings(max_examples=100)
    @given(
        num_tasks=st.integers(min_value=2, max_value=6),
    )
    def test_unmet_deps_cannot_be_completed(self, num_tasks: int):
        """No task with unmet dependencies can have status COMPLETED."""
        # Build a linear chain: T-001 -> T-002 -> ... -> T-N
        # Only T-001 has all its rules compliant
        task_mappings = []
        for i in range(num_tasks):
            deps = [f"T-{i - 1:03d}"] if i > 0 else []
            task_mappings.append(
                TaskMapping(
                    task_id=f"T-{i:03d}",
                    phase_number=1,
                    description=f"Task {i}",
                    owner="acquired_team",
                    priority="MEDIUM",
                    dependencies=deps,
                    mapped_config_rules=[f"rule-{i}"],
                )
            )

        # Only first task completed
        completed_ids = {"T-000"}
        blocker_detector = BlockerDetector()
        blocker_map = blocker_detector.detect_blockers(task_mappings, completed_ids)

        # All rules are compliant
        compliance = {
            f"rule-{i}": ComplianceResult(
                rule_name=f"rule-{i}",
                status=ComplianceStatus.COMPLIANT,
            )
            for i in range(num_tasks)
        }

        resolver = StatusResolver()
        progress, _ = resolver.resolve_statuses(task_mappings, compliance, blocker_map)

        # Check: no task with unmet deps is COMPLETED
        for tp in progress:
            if tp.status == TaskStatus.COMPLETED:
                # Find its dependencies
                mapping = next(m for m in task_mappings if m.task_id == tp.task_id)
                for dep_id in mapping.dependencies:
                    dep_progress = next(p for p in progress if p.task_id == dep_id)
                    assert dep_progress.status == TaskStatus.COMPLETED


# ---------------------------------------------------------------------------
# Property 7: Completion Correctness (Req 4.1, 12.7)
# Feature: integration-tracker, Property 7
# ---------------------------------------------------------------------------


class TestProperty7CompletionCorrectness:
    """Validates: Requirements 4.1, 12.7"""

    @settings(max_examples=100)
    @given(
        num_tasks=st.integers(min_value=1, max_value=8),
        data=st.data(),
    )
    def test_completed_tasks_have_all_rules_satisfied(self, num_tasks, data):
        """Every COMPLETED task has all mapped rules COMPLIANT or NOT_APPLICABLE.
        No task with NON_COMPLIANT is COMPLETED."""
        task_mappings = []
        compliance = {}
        for i in range(num_tasks):
            num_rules = data.draw(st.integers(min_value=0, max_value=3))
            rules = [f"rule-{i}-{j}" for j in range(num_rules)]
            task_mappings.append(
                TaskMapping(
                    task_id=f"T-{i:03d}",
                    phase_number=1,
                    description=f"Task {i}",
                    owner="acquired_team",
                    priority="MEDIUM",
                    dependencies=[],
                    mapped_config_rules=rules,
                )
            )
            for rule in rules:
                status_choice = data.draw(
                    st.sampled_from(list(ComplianceStatus))
                )
                compliance[rule] = ComplianceResult(
                    rule_name=rule, status=status_choice
                )

        resolver = StatusResolver()
        progress, _ = resolver.resolve_statuses(task_mappings, compliance, {})

        for tp in progress:
            if tp.status == TaskStatus.COMPLETED:
                # All mapped rules must be COMPLIANT or NOT_APPLICABLE
                mapping = next(m for m in task_mappings if m.task_id == tp.task_id)
                for rule in mapping.mapped_config_rules:
                    result = compliance.get(rule)
                    if result and result.error is None:
                        assert result.status in (
                            ComplianceStatus.COMPLIANT,
                            ComplianceStatus.NOT_APPLICABLE,
                        )


# ---------------------------------------------------------------------------
# Property 10: Status Determinism (Req 4.6, 11.4)
# Feature: integration-tracker, Property 10
# ---------------------------------------------------------------------------


class TestProperty10StatusDeterminism:
    """Validates: Requirements 4.6, 11.4"""

    @settings(max_examples=100)
    @given(
        num_tasks=st.integers(min_value=1, max_value=6),
        data=st.data(),
    )
    def test_repeated_invocations_same_result(self, num_tasks, data):
        """Repeated invocations with same inputs → identical TaskProgress."""
        task_mappings = []
        compliance = {}
        for i in range(num_tasks):
            num_rules = data.draw(st.integers(min_value=0, max_value=2))
            rules = [f"rule-{i}-{j}" for j in range(num_rules)]
            task_mappings.append(
                TaskMapping(
                    task_id=f"T-{i:03d}",
                    phase_number=1,
                    description=f"Task {i}",
                    owner="acquired_team",
                    priority="MEDIUM",
                    dependencies=[],
                    mapped_config_rules=rules,
                )
            )
            for rule in rules:
                status_choice = data.draw(
                    st.sampled_from(list(ComplianceStatus))
                )
                compliance[rule] = ComplianceResult(
                    rule_name=rule, status=status_choice
                )

        resolver = StatusResolver()
        progress1, warnings1 = resolver.resolve_statuses(task_mappings, compliance, {})
        progress2, warnings2 = resolver.resolve_statuses(task_mappings, compliance, {})

        # Compare statuses (ignore actual_completion_date as it uses datetime.now)
        for p1, p2 in zip(progress1, progress2):
            assert p1.task_id == p2.task_id
            assert p1.status == p2.status
            assert p1.mapped_config_rules == p2.mapped_config_rules
            assert p1.compliance_results == p2.compliance_results


# ---------------------------------------------------------------------------
# Property 11: Fault Tolerance Partial Results (Req 9.1, 9.5, 9.7)
# Feature: integration-tracker, Property 11
# ---------------------------------------------------------------------------


class TestProperty11FaultTolerancePartialResults:
    """Validates: Requirements 9.1, 9.5, 9.7"""

    @settings(max_examples=100)
    @given(
        num_tasks=st.integers(min_value=1, max_value=5),
        data=st.data(),
    )
    def test_errors_produce_valid_status_with_warnings(self, num_tasks, data):
        """Mock errors for some rules → valid TrackerStatus with warnings."""
        task_mappings = []
        compliance = {}
        for i in range(num_tasks):
            rules = [f"rule-{i}-0", f"rule-{i}-1"]
            task_mappings.append(
                TaskMapping(
                    task_id=f"T-{i:03d}",
                    phase_number=1,
                    description=f"Task {i}",
                    owner="acquired_team",
                    priority="MEDIUM",
                    dependencies=[],
                    mapped_config_rules=rules,
                )
            )
            # First rule has error, second may be compliant
            compliance[f"rule-{i}-0"] = ComplianceResult(
                rule_name=f"rule-{i}-0",
                status=ComplianceStatus.NOT_APPLICABLE,
                error="NoSuchConfigRuleException: Rule does not exist",
            )
            has_second_error = data.draw(st.booleans())
            if has_second_error:
                compliance[f"rule-{i}-1"] = ComplianceResult(
                    rule_name=f"rule-{i}-1",
                    status=ComplianceStatus.NOT_APPLICABLE,
                    error="AccessDeniedException: Access denied",
                )
            else:
                compliance[f"rule-{i}-1"] = ComplianceResult(
                    rule_name=f"rule-{i}-1",
                    status=data.draw(st.sampled_from(list(ComplianceStatus))),
                )

        resolver = StatusResolver()
        progress, warnings = resolver.resolve_statuses(
            task_mappings, compliance, {}
        )

        # Should produce a valid TrackerStatus
        total = len(progress)
        completed = sum(1 for p in progress if p.status == TaskStatus.COMPLETED)
        in_prog = sum(1 for p in progress if p.status == TaskStatus.IN_PROGRESS)
        not_started = sum(1 for p in progress if p.status == TaskStatus.NOT_STARTED)
        blocked = sum(1 for p in progress if p.status == TaskStatus.BLOCKED)

        pct = (completed / total) * 100 if total > 0 else 0.0

        # Build TrackerStatus — should not raise
        status = TrackerStatus(
            plan_id="123456789012",
            polled_at=datetime.now(UTC),
            task_progress=progress,
            summary=TrackerSummary(
                total_tasks=total,
                completed=completed,
                in_progress=in_prog,
                not_started=not_started,
                blocked=blocked,
                completion_percentage=pct,
            ),
            analysis_warnings=warnings,
        )
        assert status.summary.total_tasks == len(status.task_progress)


# ---------------------------------------------------------------------------
# Property 4: Referential Integrity (Req 1.4, 12.4)
# Feature: integration-tracker, Property 4
# ---------------------------------------------------------------------------


class TestProperty4ReferentialIntegrity:
    """Validates: Requirements 1.4, 12.4"""

    @settings(max_examples=100)
    @given(num_tasks=st.integers(min_value=1, max_value=8))
    def test_all_task_ids_from_source(self, num_tasks: int):
        """Every task_id in tracker output exists in the source task list."""
        # Create task mappings as the "source" plan
        source_task_ids = {f"T-{i:03d}" for i in range(num_tasks)}
        task_mappings = [
            TaskMapping(
                task_id=f"T-{i:03d}",
                phase_number=1,
                description=f"Task {i}",
                owner="acquired_team",
                priority="MEDIUM",
                dependencies=[],
                mapped_config_rules=[],
            )
            for i in range(num_tasks)
        ]

        resolver = StatusResolver()
        progress, _ = resolver.resolve_statuses(task_mappings, {}, {})

        # Every task_id in progress must be in source
        for tp in progress:
            assert tp.task_id in source_task_ids


# ---------------------------------------------------------------------------
# Property 5: Task ID Uniqueness (Req 12.5)
# Feature: integration-tracker, Property 5
# ---------------------------------------------------------------------------


class TestProperty5TaskIDUniqueness:
    """Validates: Requirements 12.5"""

    @settings(max_examples=100)
    @given(num_tasks=st.integers(min_value=1, max_value=10))
    def test_no_duplicate_task_ids(self, num_tasks: int):
        """No two TaskProgress entries share the same task_id."""
        task_mappings = [
            TaskMapping(
                task_id=f"T-{i:03d}",
                phase_number=1,
                description=f"Task {i}",
                owner="acquired_team",
                priority="MEDIUM",
                dependencies=[],
                mapped_config_rules=[],
            )
            for i in range(num_tasks)
        ]

        resolver = StatusResolver()
        progress, _ = resolver.resolve_statuses(task_mappings, {}, {})

        task_ids = [tp.task_id for tp in progress]
        assert len(task_ids) == len(set(task_ids))

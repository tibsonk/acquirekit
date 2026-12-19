"""Unit tests for GraphRenderer (Tasks 7.1, 7.2, 7.3).

Validates: Requirements 7.1, 7.2, 7.3, 7.4, 7.5, 7.6, 7.7.
"""

from datetime import UTC, datetime

import networkx as nx

from acquirekit.agent.tools.merge_plan import GraphRenderer
from acquirekit.outputs.schemas.merge_plan_schema import (
    MergePlan,
    MergePlanMetadata,
    Owner,
    Phase,
    PlanTask,
    Priority,
)


def _make_plan_with_deps() -> MergePlan:
    """Create a test plan with dependencies across phases."""
    return MergePlan(
        acquired_account_id="123456789012",
        parent_account_id="987654321098",
        generated_at=datetime.now(UTC),
        phases=[
            Phase(
                phase_number=1,
                name="Security Remediation",
                objectives=["Fix IAM issues"],
                estimated_duration_weeks=1.5,
                tasks=[
                    PlanTask(
                        task_id="T1.1",
                        description="Fix IAM wildcards",
                        owner=Owner.ACQUIRED_TEAM,
                        effort_hours=4,
                        priority=Priority.CRITICAL,
                        is_quick_win=True,
                    ),
                    PlanTask(
                        task_id="T1.2",
                        description="Rotate access keys",
                        owner=Owner.PARENT_TEAM,
                        effort_hours=6,
                        priority=Priority.HIGH,
                        is_quick_win=True,
                    ),
                ],
                risk_factors=["Access disruption"],
                success_criteria=["No wildcard policies remain"],
            ),
            Phase(
                phase_number=2,
                name="Network Integration",
                objectives=["Resolve conflicts"],
                estimated_duration_weeks=2.0,
                tasks=[
                    PlanTask(
                        task_id="T2.1",
                        description="Resolve CIDR overlap",
                        owner=Owner.BOTH,
                        effort_hours=16,
                        priority=Priority.HIGH,
                        dependencies=["T1.1", "T1.2"],
                    ),
                ],
                risk_factors=["Network downtime"],
                success_criteria=["No CIDR overlaps"],
            ),
        ],
        quick_wins=["T1.1", "T1.2"],
        total_estimated_weeks=3.5,
        metadata=MergePlanMetadata(
            source_inventory_account_id="123456789012",
            source_conflict_count=5,
            source_scorecard_available=True,
            model_id="anthropic.claude-sonnet-4-20250514",
        ),
    )


def _make_plan_no_deps() -> MergePlan:
    """Create a test plan with zero dependencies (Req 7.5)."""
    return MergePlan(
        acquired_account_id="123456789012",
        parent_account_id="987654321098",
        generated_at=datetime.now(UTC),
        phases=[
            Phase(
                phase_number=1,
                name="Independent Tasks",
                objectives=["Complete standalone work"],
                estimated_duration_weeks=1.0,
                tasks=[
                    PlanTask(
                        task_id="T1.1",
                        description="Task A",
                        owner=Owner.ACQUIRED_TEAM,
                        effort_hours=8,
                        priority=Priority.MEDIUM,
                    ),
                    PlanTask(
                        task_id="T1.2",
                        description="Task B",
                        owner=Owner.PARENT_TEAM,
                        effort_hours=4,
                        priority=Priority.LOW,
                    ),
                    PlanTask(
                        task_id="T1.3",
                        description="Task C",
                        owner=Owner.BOTH,
                        effort_hours=2,
                        priority=Priority.HIGH,
                        is_quick_win=True,
                    ),
                ],
            ),
        ],
        quick_wins=["T1.3"],
        total_estimated_weeks=1.0,
        metadata=MergePlanMetadata(
            source_inventory_account_id="123456789012",
            source_conflict_count=0,
            source_scorecard_available=False,
            model_id="anthropic.claude-sonnet-4-20250514",
        ),
    )


# ---------------------------------------------------------------------------
# Task 7.1: build_graph() tests
# ---------------------------------------------------------------------------


class TestBuildGraph:
    """Tests for GraphRenderer.build_graph() (Req 7.1, 7.2, 7.5, 7.7)."""

    def test_node_count_matches_tasks(self) -> None:
        """Graph has one node per PlanTask."""
        plan = _make_plan_with_deps()
        renderer = GraphRenderer(plan)
        G = renderer.build_graph()
        assert G.number_of_nodes() == 3

    def test_edge_count_matches_dependencies(self) -> None:
        """Graph has one edge per dependency reference."""
        plan = _make_plan_with_deps()
        renderer = GraphRenderer(plan)
        G = renderer.build_graph()
        # T2.1 depends on T1.1 and T1.2 → 2 edges
        assert G.number_of_edges() == 2

    def test_node_attributes(self) -> None:
        """Nodes carry owner, effort_hours, phase_number, is_quick_win."""
        plan = _make_plan_with_deps()
        renderer = GraphRenderer(plan)
        G = renderer.build_graph()

        attrs = G.nodes["T1.1"]
        assert attrs["owner"] == "acquired_team"
        assert attrs["effort_hours"] == 4
        assert attrs["phase_number"] == 1
        assert attrs["is_quick_win"] is True
        assert attrs["description"] == "Fix IAM wildcards"
        assert attrs["priority"] == "critical"

    def test_edge_direction(self) -> None:
        """Edges point from dependency to dependent task."""
        plan = _make_plan_with_deps()
        renderer = GraphRenderer(plan)
        G = renderer.build_graph()

        assert G.has_edge("T1.1", "T2.1")
        assert G.has_edge("T1.2", "T2.1")
        # Not reversed
        assert not G.has_edge("T2.1", "T1.1")

    def test_zero_dependency_plan(self) -> None:
        """Zero-dependency plan → all nodes, zero edges (Req 7.5)."""
        plan = _make_plan_no_deps()
        renderer = GraphRenderer(plan)
        G = renderer.build_graph()

        assert G.number_of_nodes() == 3
        assert G.number_of_edges() == 0

    def test_returns_digraph(self) -> None:
        """build_graph() returns a networkx DiGraph instance."""
        plan = _make_plan_with_deps()
        renderer = GraphRenderer(plan)
        G = renderer.build_graph()
        assert isinstance(G, nx.DiGraph)

    def test_build_graph_caches_result(self) -> None:
        """Subsequent calls return the same graph object."""
        plan = _make_plan_with_deps()
        renderer = GraphRenderer(plan)
        G1 = renderer.build_graph()
        G2 = renderer.build_graph()
        assert G1 is G2


# ---------------------------------------------------------------------------
# Task 7.2: export_mermaid() tests
# ---------------------------------------------------------------------------


class TestExportMermaid:
    """Tests for GraphRenderer.export_mermaid() (Req 7.3, 7.6)."""

    def test_starts_with_flowchart_td(self) -> None:
        """Output starts with 'flowchart TD'."""
        plan = _make_plan_with_deps()
        renderer = GraphRenderer(plan)
        mermaid = renderer.export_mermaid()
        assert mermaid.startswith("flowchart TD")

    def test_contains_phase_subgraphs(self) -> None:
        """Output contains subgraph declarations per phase."""
        plan = _make_plan_with_deps()
        renderer = GraphRenderer(plan)
        mermaid = renderer.export_mermaid()

        assert 'subgraph Phase_1["Phase 1: Security Remediation"]' in mermaid
        assert 'subgraph Phase_2["Phase 2: Network Integration"]' in mermaid

    def test_quick_win_stadium_shape(self) -> None:
        """Quick-win nodes use stadium shape [[\"label\"]]."""
        plan = _make_plan_with_deps()
        renderer = GraphRenderer(plan)
        mermaid = renderer.export_mermaid()

        # T1.1 is a quick win → stadium shape
        assert "[[" in mermaid
        assert "T1_1" in mermaid

    def test_regular_node_rectangle_shape(self) -> None:
        """Non-quick-win nodes use rectangle shape [\"label\"]."""
        plan = _make_plan_with_deps()
        renderer = GraphRenderer(plan)
        mermaid = renderer.export_mermaid()

        # T2.1 is NOT a quick win → standard rectangle
        assert 'T2_1["T2.1: Resolve CIDR overlap"]' in mermaid

    def test_contains_edge_declarations(self) -> None:
        """Output contains edge declarations."""
        plan = _make_plan_with_deps()
        renderer = GraphRenderer(plan)
        mermaid = renderer.export_mermaid()

        assert "T1_1 --> T2_1" in mermaid
        assert "T1_2 --> T2_1" in mermaid

    def test_zero_deps_no_edges(self) -> None:
        """Zero-dependency plan produces no edge lines."""
        plan = _make_plan_no_deps()
        renderer = GraphRenderer(plan)
        mermaid = renderer.export_mermaid()

        assert "-->" not in mermaid

    def test_auto_builds_graph(self) -> None:
        """export_mermaid() auto-calls build_graph() if not yet called."""
        plan = _make_plan_with_deps()
        renderer = GraphRenderer(plan)
        # Don't call build_graph() first
        mermaid = renderer.export_mermaid()
        assert "flowchart TD" in mermaid


# ---------------------------------------------------------------------------
# Task 7.3: export_dot() tests
# ---------------------------------------------------------------------------


class TestExportDot:
    """Tests for GraphRenderer.export_dot() (Req 7.4, 7.6)."""

    def test_starts_with_digraph(self) -> None:
        """Output starts with 'digraph MergePlan {'."""
        plan = _make_plan_with_deps()
        renderer = GraphRenderer(plan)
        dot = renderer.export_dot()
        assert dot.startswith("digraph MergePlan {")

    def test_ends_with_closing_brace(self) -> None:
        """Output ends with '}'."""
        plan = _make_plan_with_deps()
        renderer = GraphRenderer(plan)
        dot = renderer.export_dot()
        assert dot.strip().endswith("}")

    def test_contains_cluster_declarations(self) -> None:
        """Output contains subgraph cluster definitions per phase."""
        plan = _make_plan_with_deps()
        renderer = GraphRenderer(plan)
        dot = renderer.export_dot()

        assert "subgraph cluster_phase_1" in dot
        assert "subgraph cluster_phase_2" in dot

    def test_cluster_labels(self) -> None:
        """Clusters have phase labels."""
        plan = _make_plan_with_deps()
        renderer = GraphRenderer(plan)
        dot = renderer.export_dot()

        assert 'label="Phase 1: Security Remediation"' in dot
        assert 'label="Phase 2: Network Integration"' in dot

    def test_owner_shapes(self) -> None:
        """Node shapes reflect owner type for non-quick-win nodes."""
        # Use the no-deps plan which has non-quick-win nodes with
        # different owners: T1.1=acquired_team, T1.2=parent_team, T1.3=both(quick_win)
        plan = _make_plan_no_deps()
        renderer = GraphRenderer(plan)
        dot = renderer.export_dot()

        # T1.1 is acquired_team (not quick win) → box
        assert "shape=box" in dot
        # T1.2 is parent_team (not quick win) → ellipse
        assert "shape=ellipse" in dot
        # T1.3 is both but quick_win → doubleoctagon (quick win overrides)
        assert "shape=doubleoctagon" in dot

    def test_quick_win_shape(self) -> None:
        """Quick-win nodes use doubleoctagon shape."""
        plan = _make_plan_with_deps()
        renderer = GraphRenderer(plan)
        dot = renderer.export_dot()

        # T1.1 and T1.2 are quick wins → doubleoctagon
        assert "shape=doubleoctagon" in dot

    def test_contains_edge_declarations(self) -> None:
        """Output contains edge declarations."""
        plan = _make_plan_with_deps()
        renderer = GraphRenderer(plan)
        dot = renderer.export_dot()

        assert '"T1.1" -> "T2.1"' in dot
        assert '"T1.2" -> "T2.1"' in dot

    def test_zero_deps_no_edges(self) -> None:
        """Zero-dependency plan produces no edge lines."""
        plan = _make_plan_no_deps()
        renderer = GraphRenderer(plan)
        dot = renderer.export_dot()

        assert "->" not in dot.split("}")[-1]  # No edges outside clusters

    def test_auto_builds_graph(self) -> None:
        """export_dot() auto-calls build_graph() if not yet called."""
        plan = _make_plan_with_deps()
        renderer = GraphRenderer(plan)
        dot = renderer.export_dot()
        assert "digraph MergePlan" in dot

    def test_has_rankdir(self) -> None:
        """DOT output specifies rankdir=TB."""
        plan = _make_plan_with_deps()
        renderer = GraphRenderer(plan)
        dot = renderer.export_dot()
        assert "rankdir=TB" in dot

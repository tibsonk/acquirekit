"""SecurityAssessor: runs the rule engine, the analyzer and the live collector, then builds the scorecard."""

from __future__ import annotations

import json
import logging
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from acquirekit.agent.tools.security.baseline import OutputWriteError, SecurityBaseline
from acquirekit.agent.tools.security.claude_analyzer import ClaudeAnalyzer
from acquirekit.agent.tools.security.gaps import deduplicate_gaps
from acquirekit.agent.tools.security.live_findings import LiveFindingsCollector
from acquirekit.agent.tools.security.renderer import ScorecardRenderer
from acquirekit.agent.tools.security.rules.engine import RuleEngine
from acquirekit.outputs.schemas.inventory_schema import EnvironmentInventory, Severity
from acquirekit.outputs.schemas.scorecard_schema import (
    ScorecardSummary,
    ScorecardWarning,
    SecurityDimension,
    SecurityGap,
    SecurityScorecard,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# SecurityAssessor — Top-level orchestrator (Requirements 1.1–1.5, 5.7, 8.5,
# 9.2, 9.4)
# ---------------------------------------------------------------------------


class SecurityAssessor:
    """Top-level orchestrator for Module 2.

    Coordinates baseline loading, rule engine evaluation, Claude analysis,
    live findings, deduplication, and output rendering. Uses dependency
    injection for testability — defaults construct production instances.

    Exit codes (Req 8.5):
        0 = success (including partial success with warnings)
        2 = input error (missing/malformed inventory or baseline file)
        3 = output write error (cannot write JSON/Markdown to output dir)
    """

    def __init__(
        self,
        rule_engine: RuleEngine | None = None,
        claude_analyzer: ClaudeAnalyzer | None = None,
        live_collector: LiveFindingsCollector | None = None,
        renderer: ScorecardRenderer | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        """Initialize the SecurityAssessor with optional dependency injection.

        If components are not provided, production instances are constructed
        when ``assess()`` is called (RuleEngine requires the baseline loaded
        at assess-time; ClaudeAnalyzer and ScorecardRenderer can be
        constructed with defaults).

        Args:
            rule_engine: Optional pre-configured RuleEngine instance.
            claude_analyzer: Optional pre-configured ClaudeAnalyzer instance.
            live_collector: Optional pre-configured LiveFindingsCollector.
            renderer: Optional ScorecardRenderer instance.
            logger: Optional logger; falls back to the module-level logger.
        """
        self._rule_engine = rule_engine
        self._claude_analyzer = claude_analyzer
        self._live_collector = live_collector
        self._renderer = renderer or ScorecardRenderer()
        self._logger = logger or logging.getLogger(__name__)

    def assess(
        self,
        inventory_path: Path,
        baseline_path: Path,
        output_dir: Path = Path("./outputs/"),
        live: bool = False,
        profile: str | None = None,
    ) -> SecurityScorecard:
        """Full assessment pipeline.

        Steps:
            1. Load + validate inventory JSON → EnvironmentInventory
            2. Load + validate baseline JSON → SecurityBaseline
            3. Create/use RuleEngine with baseline
            4. Run RuleEngine.evaluate(inventory) → (gaps, warnings)
            5. Run ClaudeAnalyzer.analyze(inventory, baseline) → (gaps, warnings)
            6. If live=True: run LiveFindingsCollector.collect() → (gaps, warnings)
            7. Merge all gaps, call deduplicate_gaps()
            8. Build SecurityScorecard with computed summary
            9. Call ScorecardRenderer.write_json() and write_markdown()
            10. Return the scorecard

        Args:
            inventory_path: Path to the EnvironmentInventory JSON file.
            baseline_path: Path to the SecurityBaseline JSON file.
            output_dir: Directory for JSON and Markdown output files.
            live: Whether to enable live findings from Security Hub/GuardDuty.
            profile: Optional AWS profile name for live mode.

        Returns:
            The populated SecurityScorecard.

        Raises:
            SystemExit: With code 2 on input errors, code 3 on output errors.
        """
        # --- Step 1: Load and validate inventory (Req 1.1, 1.3, 1.5) ---
        inventory = self._load_inventory(inventory_path)

        # --- Step 2: Load and validate baseline (Req 1.2, 1.4) ---
        baseline = self._load_baseline(baseline_path)

        # --- Step 3: Create/use RuleEngine ---
        rule_engine = self._rule_engine or RuleEngine(baseline=baseline, logger=self._logger)

        # --- Steps 4–6: Run all analysis components ---
        all_gaps: list[SecurityGap] = []
        all_warnings: list[ScorecardWarning] = []

        # Step 4: RuleEngine (per-dimension fault isolation handled
        # internally by RuleEngine — Req 9.2)
        try:
            re_gaps, re_warnings = rule_engine.evaluate(inventory)
            all_gaps.extend(re_gaps)
            all_warnings.extend(re_warnings)
            self._logger.info(
                "RuleEngine produced %d gaps and %d warnings",
                len(re_gaps),
                len(re_warnings),
            )
        except Exception as exc:
            # Catastrophic RuleEngine failure — record warning and continue
            self._logger.error("RuleEngine raised unexpected error: %s", exc, exc_info=True)
            all_warnings.append(
                ScorecardWarning(
                    dimension=SecurityDimension.IAM,
                    message=(f"RuleEngine failed entirely: {type(exc).__name__}: {str(exc)[:200]}"),
                    resources_skipped=0,
                )
            )

        # Step 5: ClaudeAnalyzer (graceful degradation — Req 4.4)
        claude_analyzer = self._claude_analyzer or ClaudeAnalyzer(logger_instance=self._logger)
        try:
            ca_gaps, ca_warnings = claude_analyzer.analyze(inventory, baseline)
            all_gaps.extend(ca_gaps)
            all_warnings.extend(ca_warnings)
            self._logger.info(
                "ClaudeAnalyzer produced %d gaps and %d warnings",
                len(ca_gaps),
                len(ca_warnings),
            )
        except Exception as exc:
            # Unexpected failure beyond ClaudeAnalyzer's internal handling
            self._logger.warning("ClaudeAnalyzer raised unexpected error: %s", exc, exc_info=True)
            all_warnings.append(
                ScorecardWarning(
                    dimension=SecurityDimension.IAM,
                    message=(
                        f"ClaudeAnalyzer failed: {type(exc).__name__}: "
                        f"{str(exc)[:200]}. Complex analysis skipped."
                    ),
                    resources_skipped=0,
                )
            )

        # Step 6: LiveFindingsCollector (only if live=True)
        if live:
            live_collector = self._live_collector
            if live_collector is None:
                # Construct with SessionManager
                try:
                    from acquirekit.agent.session import SessionManager

                    session = SessionManager()
                    live_collector = LiveFindingsCollector(
                        session_manager=session, logger=self._logger
                    )
                except Exception as exc:
                    self._logger.warning(
                        "Failed to create LiveFindingsCollector: %s",
                        exc,
                        exc_info=True,
                    )
                    all_warnings.append(
                        ScorecardWarning(
                            dimension=SecurityDimension.INCIDENT_RESPONSE,
                            message=(
                                f"LiveFindingsCollector creation failed: "
                                f"{type(exc).__name__}: {str(exc)[:200]}. "
                                "Live findings skipped."
                            ),
                            resources_skipped=0,
                        )
                    )

            if live_collector is not None:
                try:
                    lf_gaps, lf_warnings = live_collector.collect()
                    all_gaps.extend(lf_gaps)
                    all_warnings.extend(lf_warnings)
                    self._logger.info(
                        "LiveFindingsCollector produced %d gaps and %d warnings",
                        len(lf_gaps),
                        len(lf_warnings),
                    )
                except Exception as exc:
                    self._logger.warning(
                        "LiveFindingsCollector raised unexpected error: %s",
                        exc,
                        exc_info=True,
                    )
                    all_warnings.append(
                        ScorecardWarning(
                            dimension=SecurityDimension.INCIDENT_RESPONSE,
                            message=(
                                f"LiveFindingsCollector failed: "
                                f"{type(exc).__name__}: {str(exc)[:200]}. "
                                "Live findings skipped."
                            ),
                            resources_skipped=0,
                        )
                    )

        # --- Step 7: Deduplicate all gaps (Req 5.7) ---
        deduped_gaps = deduplicate_gaps(all_gaps)
        self._logger.info(
            "Deduplication: %d gaps → %d unique gaps",
            len(all_gaps),
            len(deduped_gaps),
        )

        # --- Step 8: Build SecurityScorecard with computed summary ---
        summary = self._build_summary(deduped_gaps)
        scorecard = SecurityScorecard(
            schema_version="1.0",
            account_id=inventory.account_id,
            assessment_timestamp=datetime.now(UTC),
            inventory_path=inventory_path.name,  # file name only: reports must not leak local paths
            baseline_path=baseline_path.name,
            gaps=deduped_gaps,
            summary=summary,
            warnings=all_warnings,
        )

        # --- Step 9: Render JSON + Markdown (Req 7.1, 7.2) ---
        try:
            json_path = self._renderer.write_json(scorecard, output_dir)
            self._logger.info("Scorecard JSON written to %s", json_path)
        except OutputWriteError as exc:
            self._logger.error("Output write error (JSON): %s", exc)
            sys.exit(3)

        try:
            md_path = self._renderer.write_markdown(scorecard, output_dir)
            self._logger.info("Scorecard Markdown written to %s", md_path)
        except OutputWriteError as exc:
            self._logger.error("Output write error (Markdown): %s", exc)
            sys.exit(3)

        # --- Step 10: Return the scorecard (exit 0 implicit) ---
        return scorecard

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _load_inventory(self, inventory_path: Path) -> EnvironmentInventory:
        """Load and validate EnvironmentInventory from JSON (Req 1.1, 1.3, 1.5).

        Args:
            inventory_path: Path to the inventory JSON file.

        Returns:
            A validated EnvironmentInventory instance.

        Raises:
            SystemExit: With code 2 on read or validation failure.
        """
        try:
            raw = inventory_path.read_text(encoding="utf-8")
        except (OSError, FileNotFoundError) as exc:
            self._logger.error("Failed to read inventory file '%s': %s", inventory_path, exc)
            sys.exit(2)

        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            self._logger.error(
                "Inventory file '%s' contains invalid JSON: %s",
                inventory_path,
                exc,
            )
            sys.exit(2)

        try:
            return EnvironmentInventory.model_validate(data)
        except Exception as exc:
            self._logger.error("Inventory validation failed for '%s': %s", inventory_path, exc)
            sys.exit(2)

    def _load_baseline(self, baseline_path: Path) -> SecurityBaseline:
        """Load and validate SecurityBaseline from JSON (Req 1.2, 1.4).

        Args:
            baseline_path: Path to the baseline JSON file.

        Returns:
            A validated SecurityBaseline instance.

        Raises:
            SystemExit: With code 2 on read or validation failure.
        """
        try:
            raw = baseline_path.read_text(encoding="utf-8")
        except (OSError, FileNotFoundError) as exc:
            self._logger.error("Failed to read baseline file '%s': %s", baseline_path, exc)
            sys.exit(2)

        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            self._logger.error(
                "Baseline file '%s' contains invalid JSON: %s",
                baseline_path,
                exc,
            )
            sys.exit(2)

        try:
            return SecurityBaseline.model_validate(data)
        except Exception as exc:
            self._logger.error("Baseline validation failed for '%s': %s", baseline_path, exc)
            sys.exit(2)

    @staticmethod
    def _build_summary(gaps: list[SecurityGap]) -> ScorecardSummary:
        """Compute summary aggregates from the deduplicated gaps list.

        Args:
            gaps: The deduplicated list of SecurityGap entries.

        Returns:
            A ScorecardSummary with total_gaps, gaps_by_dimension,
            and gaps_by_severity.
        """
        total_gaps = len(gaps)

        dim_counter: Counter[SecurityDimension] = Counter()
        sev_counter: Counter[Severity] = Counter()
        for gap in gaps:
            dim_counter[gap.dimension] += 1
            sev_counter[gap.severity] += 1

        return ScorecardSummary(
            total_gaps=total_gaps,
            gaps_by_dimension=dict(dim_counter),
            gaps_by_severity=dict(sev_counter),
        )

"""DiscoveryScanner: assumes the role, runs every collector, builds the inventory."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeVar

from botocore.exceptions import ClientError, EndpointConnectionError, OperationNotPageableError

from acquirekit.agent.errors import RegionEnumerationError
from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import _extract_client_error_code
from acquirekit.agent.tools.discovery.collectors.cloudformation import CloudFormationCollector
from acquirekit.agent.tools.discovery.collectors.config import ConfigCollector
from acquirekit.agent.tools.discovery.collectors.cost_explorer import CostExplorerCollector
from acquirekit.agent.tools.discovery.collectors.cross_account import CrossAccountReferenceCollector
from acquirekit.agent.tools.discovery.collectors.ec2 import (
    Ec2InstanceCollector,
    SecurityGroupCollector,
    VpcCollector,
)
from acquirekit.agent.tools.discovery.collectors.ecs import EcsCollector
from acquirekit.agent.tools.discovery.collectors.eks import EksCollector
from acquirekit.agent.tools.discovery.collectors.iam import IamCollector
from acquirekit.agent.tools.discovery.collectors.lambda_functions import LambdaCollector
from acquirekit.agent.tools.discovery.collectors.rds import RdsCollector
from acquirekit.agent.tools.discovery.collectors.registry import (
    EXTENDED_GLOBAL_COLLECTORS,
    EXTENDED_REGIONAL_COLLECTORS,
)
from acquirekit.agent.tools.discovery.collectors.resource_explorer import ResourceExplorerCollector
from acquirekit.agent.tools.discovery.collectors.s3 import S3BucketCollector
from acquirekit.agent.tools.discovery.models import DiscoveryRequest, DiscoveryResult
from acquirekit.outputs.schemas.inventory_schema import (
    CostSummary,
    CrossAccountReference,
    EnvironmentInventory,
    IamRoleSummary,
    PartialDataWarning,
    ResourceEntry,
    VpcSummary,
)

# ---------------------------------------------------------------------------
# DiscoveryScanner — top-level orchestrator (tasks 8.1+)
# (design.md §"Component 2"; Requirements 2.1, 2.2, 2.3, 2.4)
# ---------------------------------------------------------------------------


def _endpoint_unreachable(region_warnings: list[PartialDataWarning]) -> bool:
    """True when a collector could not reach the Region's endpoint at all."""
    return any(
        w.error_code == "EndpointConnectionError" or "ConnectTimeoutError" in w.message
        for w in region_warnings
    )


class DiscoveryScanner:
    """Top-level orchestrator for a Module 1 discovery scan.

    Owns the scan lifecycle: validate the request, drive the
    :class:`SessionManager` through ``sts:AssumeRole``, enumerate regions,
    fan out per-region and global collectors, aggregate everything into a
    single :class:`EnvironmentInventory`, and hand the inventory off to the
    renderer.

    Task 8.1 (this slice) implements ONLY the constructor and
    :meth:`list_enabled_regions`. The full :meth:`run` orchestration is
    layered on by subsequent tasks (8.2 – 8.5).
    """

    def __init__(self, session: SessionManager) -> None:
        """Bind the scanner to a :class:`SessionManager`.

        The session is *not* assumed at construction time — assumption is
        performed lazily inside :meth:`run` (task 8.2). This keeps the
        constructor side-effect-free, which matters for unit tests that
        only exercise :meth:`list_enabled_regions` (task 8.1) against a
        moto-backed session.
        """
        self._session = session

    # ------------------------------------------------------------------
    # list_enabled_regions — region enumeration with fallback (task 8.1)
    # (design.md §"Main Discovery Algorithm" step 2;
    #  Requirements 2.1, 2.2, 2.3, 2.4; Property 9 — multi-region completeness)
    # ------------------------------------------------------------------
    def list_enabled_regions(self, override: list[str] | None = None) -> list[str]:
        """Return the list of regions to scan.

        Resolution order, per Requirement 2.1 / 2.2 / 2.4:

        1. **Explicit override.** When ``override`` (a.k.a.
           ``DiscoveryRequest.regions``) is a *non-empty* list, it is
           returned verbatim and **no** region-enumeration API is called
           (Requirement 2.4). An empty list (``[]``) falls through to the
           Account API path because it carries no information about which
           regions to scan and Requirement 2.4 requires "non-empty".
        2. **Account API.** ``account.list_regions(RegionOptStatusContains=
           ['ENABLED','ENABLED_BY_DEFAULT'])``. The Account API is global
           and is anchored at ``us-east-1`` per AWS convention.
           ``RegionName`` strings are aggregated across paginator pages.
        3. **EC2 fallback.** On any ``ClientError`` from the Account path,
           ``ec2.describe_regions(AllRegions=False)`` is attempted next
           (Requirement 2.2). EC2's region endpoint lives in every region;
           we anchor at ``us-east-1`` for parity with the Account call.
        4. **Fatal failure.** If both paths raise ``ClientError``, a
           :class:`RegionEnumerationError` is raised (Requirement 2.3).

        ``EndpointConnectionError`` is treated as a ``ClientError``-style
        failure for fallback purposes — without network reachability we
        cannot enumerate regions, but we should still try the EC2 path
        before declaring a fatal error.

        Args
        ----
        override
            Caller-supplied region list (typically ``request.regions``).
            ``None`` or ``[]`` triggers the Account → EC2 fallback chain.

        Returns
        -------
        list[str]
            The resolved region list in the order produced by AWS (or in
            the caller's order when ``override`` is honored).

        Raises
        ------
        RegionEnumerationError
            When neither ``account.list_regions`` nor
            ``ec2.describe_regions`` succeeds (Requirement 2.3).
        """
        # 1. Explicit override short-circuit (Requirement 2.4).
        # Skip enumeration entirely when the caller passed a non-empty list.
        if override is not None and len(override) > 0:
            return list(override)

        # 2. Primary path: Account API.
        # Anchor at us-east-1 — the Account API is a global service with a
        # us-east-1 home endpoint per the AWS docs.
        account_error: Exception | None = None
        try:
            regions = self._list_regions_via_account_api()
            return regions
        except (ClientError, EndpointConnectionError) as exc:
            # Capture and proceed to fallback (Requirement 2.2).
            account_error = exc

        # 3. Fallback path: EC2 describe_regions(AllRegions=False).
        try:
            regions = self._list_regions_via_ec2()
            return regions
        except (ClientError, EndpointConnectionError) as exc:
            # 4. Both failed → fatal RegionEnumerationError (Requirement 2.3).
            raise RegionEnumerationError(
                "Unable to enumerate enabled regions: "
                f"account.list_regions failed ({account_error.__class__.__name__}: "
                f"{account_error}); ec2.describe_regions failed "
                f"({exc.__class__.__name__}: {exc})"
            ) from exc

    # ------------------------------------------------------------------
    # Private helpers — region enumeration paths
    # ------------------------------------------------------------------
    def _list_regions_via_account_api(self) -> list[str]:
        """Enumerate enabled regions via ``account.list_regions``.

        Requirement 2.1: filter on ``RegionOptStatusContains=['ENABLED',
        'ENABLED_BY_DEFAULT']``. Pages are aggregated into a flat list of
        ``RegionName`` strings, preserving AWS's ordering.

        Raises
        ------
        ClientError
            Any AWS-side failure. Caller converts this into the EC2
            fallback path.
        EndpointConnectionError
            Network unreachable. Caller treats this like a ClientError
            for fallback purposes.
        """
        client = self._session.client("account", region="us-east-1")
        regions: list[str] = []

        # Prefer the paginator pattern (Requirement 3.5) — even if the
        # operation paginates lazily, this gives us identical handling for
        # single-page and multi-page responses.
        try:
            paginator = client.get_paginator("list_regions")
            pages: Any = paginator.paginate(
                RegionOptStatusContains=["ENABLED", "ENABLED_BY_DEFAULT"]
            )
        except (OperationNotPageableError, NotImplementedError):
            # Some boto3 stubs / older botocore minor versions don't expose a
            # paginator for list_regions; fall back to a single-page call.
            single = client.list_regions(RegionOptStatusContains=["ENABLED", "ENABLED_BY_DEFAULT"])
            pages = iter([single])

        for page in pages:
            entries = page.get("Regions") if isinstance(page, dict) else None
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                name = entry.get("RegionName")
                if isinstance(name, str) and name != "":
                    regions.append(name)
        return regions

    def _list_regions_via_ec2(self) -> list[str]:
        """Enumerate enabled regions via ``ec2.describe_regions``.

        Requirement 2.2 fallback: ``AllRegions=False`` returns only regions
        the account has opted in to (the same set the Account API returns
        when filtered to ENABLED + ENABLED_BY_DEFAULT). Anchored at
        ``us-east-1`` — EC2's regional endpoints all expose
        ``DescribeRegions``, but us-east-1 keeps parity with the primary
        path and matches the agent's home region.

        Raises
        ------
        ClientError
            Any AWS-side failure. Caller wraps both this and the prior
            account-API error in :class:`RegionEnumerationError`.
        EndpointConnectionError
            Network unreachable. Same handling.
        """
        client = self._session.client("ec2", region="us-east-1")
        response = client.describe_regions(AllRegions=False)

        regions: list[str] = []
        entries = response.get("Regions") if isinstance(response, dict) else None
        if isinstance(entries, list):
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                name = entry.get("RegionName")
                if isinstance(name, str) and name != "":
                    regions.append(name)
        return regions

    # ------------------------------------------------------------------
    # run — top-level scan orchestration (task 8.2)
    # (design.md §"Main Discovery Algorithm";
    #  Requirements 1.5, 2.5, 2.6, 3.1, 3.2, 3.3, 3.4, 5.6, 5.7, 5.8,
    #              7.4, 7.5, 10.4, 12.2;
    #  Properties 1, 2, 3, 4, 9)
    # ------------------------------------------------------------------
    def run(self, request: DiscoveryRequest) -> DiscoveryResult:
        """Execute a full Module 1 discovery scan.

        Implements the algorithm in ``design.md`` §"Main Discovery
        Algorithm":

        1. Trust the Pydantic-validated ``request`` (the cross-field checks
           on ``DiscoveryRequest`` already enforce the ExternalId / ARN /
           account-id consistency invariants — Requirement 1.7, 10.1,
           10.2 / Property 5, 7).
        2. Drive the :class:`SessionManager` through ``sts:AssumeRole``.
           Failures here are fatal — we propagate
           :class:`STSAssumeRoleError` (Requirement 1.8 / 5.7).
        3. Enumerate regions via :meth:`list_enabled_regions`. Failure here
           is fatal too — :class:`RegionEnumerationError` propagates per
           Requirement 2.3 / 5.7.
        4. Per region, run the regional collector pack sequentially
           (Requirement 3.1). Each collector's ``collect(region)`` is
           defensive (Property 4) and returns ``(resources, warnings)`` —
           we extend the running aggregates with both. The
           :class:`VpcCollector`'s ``extra_summaries`` are appended to
           ``inventory.vpcs`` (Requirement 3.9). Any unexpected exception
           that escapes a collector is converted into one
           :class:`PartialDataWarning` with ``service="*"``, the region is
           added to ``regions_skipped``, and the loop continues
           (Requirement 5.6 / Property 4).
        5. Run the global collectors once: IAM, S3, optional Cost Explorer
           (only when ``request.include_cost_data`` is True — Requirement
           3.4), and the pure-derivation
           :class:`CrossAccountReferenceCollector` (Requirement 4).
        6. Compute aggregate fields (``total_resources``,
           ``resources_by_type``, ``scan_duration_seconds``) and construct
           the :class:`EnvironmentInventory` atomically at the end so the
           model_validator's invariants (Requirement 7.4 / 7.5 / 2.6 /
           Properties 2, 3) hold by construction. ``account_id`` is read
           from :attr:`SessionManager.account_id` — the authoritative value
           returned by ``sts:GetCallerIdentity`` (Requirement 10.4 /
           Property 7).
        7. Return a :class:`DiscoveryResult`. The ``json_path`` and
           ``markdown_path`` fields point at the *intended* artefacts under
           ``request.output_dir`` even though task 8.2 does not write them
           — task 11 wires the renderer in. Holding the schema's
           ``min_length=1`` invariant with real intended paths keeps the
           DiscoveryResult valid today and lets the renderer write to the
           same paths later without a contract change.

        Reactive ``ExpiredToken`` recovery (Requirement 1.5 / Property 5)
        ----------------------------------------------------------------
        Every collector call is wrapped in :meth:`_call_with_refresh_retry`,
        which catches a :class:`botocore.exceptions.ClientError` whose
        ``Error.Code`` is ``ExpiredToken`` or ``InvalidClientTokenId``,
        invokes :meth:`SessionManager.refresh`, and retries the call
        **exactly once**. A second expiry surfaces as the original error
        — collectors then convert it into a :class:`PartialDataWarning`
        per Property 4.

        Args:
            request: A Pydantic-validated :class:`DiscoveryRequest`. The
                model's ``model_validator`` has already enforced the
                ExternalId / ARN / account-id invariants by the time this
                method is called.

        Returns:
            A populated :class:`DiscoveryResult`.

        Raises:
            STSAssumeRoleError: If the cross-account ``sts:AssumeRole``
                call fails (Requirement 1.8 / 5.7). This is one of the
                three fatal paths permitted by Requirement 5.7; every
                other error becomes a :class:`PartialDataWarning`.
            RegionEnumerationError: If both the Account API and the EC2
                fallback fail to produce a region list (Requirement 2.3 /
                5.7). The other fatal path.
        """
        start_time = datetime.now(UTC)

        # -- Step 2: assume the cross-account role ------------------------
        # Failures here are fatal (Requirement 1.8 / 5.7). We let
        # STSAssumeRoleError propagate — it is one of the three permitted
        # exceptions out of run().
        self._session.assume(
            role_arn=request.role_arn,
            external_id=request.external_id,
        )

        # ``account_id`` is read AFTER assume() so we use the authoritative
        # ``sts:GetCallerIdentity`` value (Requirement 10.4 / Property 7).
        account_id = self._session.account_id

        # -- Step 3: enumerate regions ------------------------------------
        # RegionEnumerationError propagates per Requirement 2.3 / 5.7.
        regions = self.list_enabled_regions(override=request.regions)

        # -- Aggregates accumulated outside the EnvironmentInventory ------
        # We deliberately accumulate into local lists / dict here and
        # construct the EnvironmentInventory exactly once at the end. The
        # model_validator on EnvironmentInventory enforces
        # ``total_resources == len(resources)``,
        # ``resources_by_type[t] == count(t)``, and
        # ``regions_scanned ∩ regions_skipped == ∅`` (Requirement 7.4 /
        # 7.5 / 2.6 / Properties 2, 3). Pydantic v2 only runs that
        # validator on construction, so building the model atomically at
        # the end is the cleanest way to honour the invariants without
        # re-validating on every mutation.
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []
        vpcs: list[VpcSummary] = []
        iam_roles: list[IamRoleSummary] = []
        cost_summary: CostSummary | None = None
        cross_account_references: list[CrossAccountReference] = []
        regions_scanned: list[str] = []
        regions_skipped: list[str] = []

        # -- Step 4: per-region scan --------------------------------------
        # Each collector's ``collect`` is total (Property 4). We still
        # wrap the per-region body in try/except as a Property 4 belt-and-
        # braces: an unexpected scanner-level error (e.g., session/client
        # construction failure outside any collector's defensive surface)
        # must add one PartialDataWarning(service="*") and skip the region
        # rather than abort the scan (Requirement 5.6).
        for region in regions:
            try:
                ec2_inst = Ec2InstanceCollector(self._session)
                vpc_coll = VpcCollector(self._session)
                sg_coll = SecurityGroupCollector(self._session)
                rds_coll = RdsCollector(self._session)
                lambda_coll = LambdaCollector(self._session)
                ecs_coll = EcsCollector(self._session)
                eks_coll = EksCollector(self._session)
                cfn_coll = CloudFormationCollector(self._session)
                config_coll = ConfigCollector(self._session)
                re_coll = ResourceExplorerCollector(self._session)

                # Requirement 3.1 — exactly one call per regional collector
                # per region. Order is the design.md catalog order so test
                # determinism is preserved.
                regional_collectors = (
                    ec2_inst,
                    vpc_coll,
                    sg_coll,
                    rds_coll,
                    lambda_coll,
                    ecs_coll,
                    eks_coll,
                    cfn_coll,
                    config_coll,
                    re_coll,
                )

                for collector in regional_collectors:
                    region_resources, region_warnings = self._call_with_refresh_retry(
                        lambda c=collector, r=region: c.collect(r)  # type: ignore[misc]
                    )
                    resources.extend(region_resources)
                    warnings.extend(region_warnings)
                    if _endpoint_unreachable(region_warnings):
                        # Live bug: an enabled Region whose endpoint does not answer (for
                        # example a Region with a regional outage) cost one full retry
                        # budget per remaining collector, so a scan ran for hours.
                        # Skip the rest of this Region after the first unreachable call.
                        raise RuntimeError("regional endpoint unreachable; Region skipped")

                # VpcCollector exposes per-region VpcSummary objects via
                # the ``extra_summaries`` attribute (Requirement 3.9).
                vpcs.extend(vpc_coll.extra_summaries)

                # Extended regional collectors (task 2.2) — only when
                # scan_profile == "full". Each collector follows the same
                # defensive pattern as core collectors: wrapped in
                # _call_with_refresh_retry for STS credential refresh, with
                # a Property 4 catch-all producing PartialDataWarning on
                # failure. The EXTENDED_REGIONAL_COLLECTORS tuple is
                # initially empty and populated as collectors are added
                # (Requirement 20.1, 20.2).
                if request.scan_profile == "full":
                    for ExtCollectorClass in EXTENDED_REGIONAL_COLLECTORS:
                        collector = ExtCollectorClass(self._session)
                        try:
                            ext_resources, ext_warnings = self._call_with_refresh_retry(
                                lambda c=collector, r=region: c.collect(r)  # type: ignore[misc]
                            )
                            resources.extend(ext_resources)
                            warnings.extend(ext_warnings)
                        except Exception as exc:  # noqa: BLE001 — Property 4 catch-all
                            warnings.append(
                                PartialDataWarning(
                                    service=collector.service_name,
                                    region=region,
                                    error_code=exc.__class__.__name__,
                                    message=f"Extended collector {collector.service_name} failed: {exc}",
                                )
                            )

                regions_scanned.append(region)
            except Exception as exc:  # noqa: BLE001 — Property 4 catch-all
                # Region-level failure (Requirement 5.6 / 2.5). Append one
                # PartialDataWarning with service="*", record the region
                # in regions_skipped, and proceed. The "*" service marker
                # tells consumers "everything in this region was lost".
                warnings.append(
                    PartialDataWarning(
                        service="*",
                        region=region,
                        error_code=exc.__class__.__name__,
                        message=(
                            f"Region {region!r} scan aborted: {exc.__class__.__name__}: {exc}"
                        ),
                    )
                )
                regions_skipped.append(region)

        # -- Step 5: global collectors ------------------------------------
        # IAM. We still wrap top-level in try/except so an unexpected
        # error never aborts the scan; the IamCollector itself is already
        # defensive but a session/client construction failure outside its
        # paginator helper still needs a Property 4 net here.
        iam_coll = IamCollector(self._session)
        try:
            iam_resources, iam_warnings = self._call_with_refresh_retry(iam_coll.collect)
            resources.extend(iam_resources)
            warnings.extend(iam_warnings)
            iam_roles.extend(iam_coll.last_role_summaries)
        except Exception as exc:  # noqa: BLE001 — Property 4 catch-all
            warnings.append(
                PartialDataWarning(
                    service=iam_coll.service_name,
                    region="global",
                    error_code=exc.__class__.__name__,
                    message=(f"IAM global scan aborted: {exc.__class__.__name__}: {exc}"),
                )
            )

        # S3.
        s3_coll = S3BucketCollector(self._session)
        try:
            s3_resources, s3_warnings = self._call_with_refresh_retry(s3_coll.collect)
            resources.extend(s3_resources)
            warnings.extend(s3_warnings)
        except Exception as exc:  # noqa: BLE001 — Property 4 catch-all
            warnings.append(
                PartialDataWarning(
                    service=s3_coll.service_name,
                    region="global",
                    error_code=exc.__class__.__name__,
                    message=(f"S3 global scan aborted: {exc.__class__.__name__}: {exc}"),
                )
            )

        # Cost Explorer (optional — Requirement 3.4).
        if request.include_cost_data:
            ce_coll = CostExplorerCollector(
                self._session,
                lookback_months=request.cost_lookback_months,
            )
            try:
                cost_summary, ce_warnings = self._call_with_refresh_retry(ce_coll.collect)
                warnings.extend(ce_warnings)
            except Exception as exc:  # noqa: BLE001 — Property 4 catch-all
                warnings.append(
                    PartialDataWarning(
                        service=ce_coll.service_name,
                        region="global",
                        error_code=exc.__class__.__name__,
                        message=(f"Cost Explorer scan aborted: {exc.__class__.__name__}: {exc}"),
                    )
                )
                cost_summary = None
        # else: leave ``cost_summary = None`` — the schema's
        # ``cost_summary: CostSummary | None`` field permits absence and
        # downstream consumers must check for None either way
        # (Requirement 3.4).

        # CrossAccountReferenceCollector — pure derivation, no AWS calls.
        # It operates on data already collected by IamCollector (via
        # ``last_role_summaries``) and S3BucketCollector (via
        # ``last_bucket_policies``) per Requirement 4.
        xacc_coll = CrossAccountReferenceCollector(
            account_id=account_id,
            iam_roles=iam_coll.last_role_summaries,
            bucket_policies=s3_coll.last_bucket_policies,
        )
        try:
            xacc_refs, xacc_warnings = xacc_coll.collect()
            cross_account_references.extend(xacc_refs)
            warnings.extend(xacc_warnings)
        except Exception as exc:  # noqa: BLE001 — Property 4 catch-all
            # Pure derivation should never fail, but keep the Property 4
            # net here too so an unexpected programming error doesn't
            # abort an otherwise-successful scan.
            warnings.append(
                PartialDataWarning(
                    service=xacc_coll.service_name,
                    region="global",
                    error_code=exc.__class__.__name__,
                    message=(
                        f"CrossAccountReference derivation aborted: {exc.__class__.__name__}: {exc}"
                    ),
                )
            )

        # Extended global collectors (task 2.2) — only when
        # scan_profile == "full". Same defensive pattern: wrapped in
        # _call_with_refresh_retry, Property 4 catch-all on failure.
        # The EXTENDED_GLOBAL_COLLECTORS tuple is initially empty and
        # populated once Route53Collector and CloudFrontCollector are
        # added (Requirement 20.1, 20.2).
        if request.scan_profile == "full":
            for ExtGlobalClass in EXTENDED_GLOBAL_COLLECTORS:
                collector = ExtGlobalClass(self._session)
                try:
                    ext_resources, ext_warnings = self._call_with_refresh_retry(collector.collect)
                    resources.extend(ext_resources)
                    warnings.extend(ext_warnings)
                except Exception as exc:  # noqa: BLE001 — Property 4 catch-all
                    warnings.append(
                        PartialDataWarning(
                            service=collector.service_name,
                            region="global",
                            error_code=exc.__class__.__name__,
                            message=f"Extended global collector {collector.service_name} failed: {exc}",
                        )
                    )

        # -- Step 6: finalize aggregates ----------------------------------
        # Compute total_resources and resources_by_type from the
        # accumulated resources list so the EnvironmentInventory's
        # invariant (Requirement 7.4 / Property 2) holds by construction.
        total_resources = len(resources)
        resources_by_type: dict[str, int] = {}
        for entry in resources:
            resources_by_type[entry.resource_type] = (
                resources_by_type.get(entry.resource_type, 0) + 1
            )

        end_time = datetime.now(UTC)
        scan_duration_seconds = (end_time - start_time).total_seconds()

        # Construct EnvironmentInventory atomically — the model_validator
        # runs once here against fully-populated fields and either passes
        # cleanly or surfaces a programming error in this method (which we
        # want to know about loudly via ValidationError, not silently).
        inventory = EnvironmentInventory(
            account_id=account_id,
            scan_timestamp=start_time,
            regions_scanned=regions_scanned,
            regions_skipped=regions_skipped,
            total_resources=total_resources,
            resources_by_type=resources_by_type,
            resources=resources,
            vpcs=vpcs,
            iam_roles=iam_roles,
            cost_summary=cost_summary,
            cross_account_references=cross_account_references,
            warnings=warnings,
            scan_duration_seconds=scan_duration_seconds,
            scan_profile=request.scan_profile,
        )

        # -- Step 7: return DiscoveryResult -------------------------------
        # The renderer (task 10) will write to these paths; task 11 wires
        # the call. Until then, populate the intended paths so the
        # DiscoveryResult ``min_length=1`` invariant holds and the entry
        # points have a stable contract once rendering is wired in.
        output_dir = Path(request.output_dir)
        json_path = str(output_dir / "inventory.json")
        markdown_path = str(output_dir / "inventory.md")

        return DiscoveryResult(
            inventory=inventory,
            json_path=json_path,
            markdown_path=markdown_path,
            duration_seconds=scan_duration_seconds,
            warnings=[w.message for w in warnings],
        )

    # ------------------------------------------------------------------
    # _call_with_refresh_retry — reactive ExpiredToken recovery (task 8.2)
    # (Requirement 1.5; design.md §"Main Discovery Algorithm" — reactive
    #  refresh; Property 5 — ExternalId enforcement / session lifecycle)
    # ------------------------------------------------------------------
    def _call_with_refresh_retry(self, fn: Callable[[], _T]) -> _T:
        """Invoke ``fn``; on ``ExpiredToken``/``InvalidClientTokenId``,
        refresh the session and retry exactly once.

        Per Requirement 1.5 and the design's §"Main Discovery Algorithm"
        reactive-refresh contract:

        * If ``fn()`` raises a :class:`botocore.exceptions.ClientError`
          whose ``Error.Code`` is ``ExpiredToken`` or
          ``InvalidClientTokenId``, the helper calls
          :meth:`SessionManager.refresh` and re-invokes ``fn()`` exactly
          once.
        * Any second expiry, or any other ``ClientError`` code, propagates
          to the caller. Collectors then convert it into a
          :class:`PartialDataWarning` per Property 4.
        * Non-``ClientError`` exceptions (``EndpointConnectionError``,
          ``ValueError`` from a programming bug, etc.) propagate
          unchanged — refresh-retry is for credential-expiry only.

        This helper is intentionally tiny and stateless: every collector
        call goes through it so the recovery surface is uniform across
        regional and global collectors.

        Args:
            fn: Zero-argument callable wrapping the collector call. The
                scanner uses ``lambda`` closures over the collector and
                region so the helper's signature stays generic.

        Returns:
            Whatever ``fn`` returns. The helper does not inspect the
            value.
        """
        try:
            return fn()
        except ClientError as exc:
            code = _extract_client_error_code(exc)
            if code not in {"ExpiredToken", "InvalidClientTokenId"}:
                # Some other ClientError — let it bubble. Collectors are
                # already defensive against AccessDenied / OptInRequired /
                # throttling / etc. via _collect_paginated, so the only
                # things that reach here are unexpected codes which
                # collectors will wrap in their own catch-all.
                raise
            # Refresh once and retry exactly once. A second ExpiredToken
            # after a successful refresh indicates a real misconfig
            # (Requirement 1.5 says retry exactly once) — let it propagate.
            self._session.refresh()
            return fn()


# Helper TypeVar for ``_call_with_refresh_retry``'s generic return type.
# Defined here (after the DiscoveryScanner class) so the class body can
# forward-reference it via ``_T`` in its annotations; Python's deferred
# annotation evaluation (``from __future__ import annotations``) makes
# this safe.
_T = TypeVar("_T")

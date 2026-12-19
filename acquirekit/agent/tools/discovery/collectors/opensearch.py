"""Collector for opensearch resources (Module 1: Discovery)."""

from __future__ import annotations

from botocore.exceptions import ClientError, EndpointConnectionError

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import _extract_client_error_code
from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry

# ---------------------------------------------------------------------------
# OpenSearchCollector — extended regional collector (task 6.4)
# (design.md §"Per-Collector API Call Table";
#  Requirements 16.1, 16.2, 16.3, 16.4)
# ---------------------------------------------------------------------------


class OpenSearchCollector:
    """Regional collector for ``AWS::OpenSearchService::Domain`` resources.

    Walks OpenSearch in two steps per region:

    1. ``opensearch.list_domain_names`` — simple (non-paginated) call that
       returns all domain names in the region.
    2. ``opensearch.describe_domains(DomainNames=[...])`` — batch call that
       accepts up to 5 domain names per invocation, returning full domain
       status payloads.

    Batching respects the API limit of 5 domains per ``describe_domains``
    call. Each batch failure emits a single ``PartialDataWarning`` and the
    collector continues with the next batch (Property 4: defensive scan
    completion, Property 15: extended collector defensive completion).

    Properties captured: ``domain_name``, ``arn``, ``engine_version``,
    ``instance_type``, ``instance_count``, ``vpc_id``, ``domain_status``.

    VPC ID may be ``None`` for public (non-VPC) domains — handled
    defensively.

    Every emitted ``ResourceEntry`` has ``properties["_source"] = "extended"``
    (Requirement 16.4, Property 11: source tagging invariant).
    """

    service_name: str = "opensearch"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every OpenSearch domain in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region``. The function never raises — any unexpected top-level
        error is converted into a single ``PartialDataWarning``.
        """
        try:
            return self._collect_inner(region)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="opensearch",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )

    def _collect_inner(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Implementation core for :meth:`collect`; may raise."""
        client = self._session.client("opensearch", region=region)
        resources: list[ResourceEntry] = []
        warnings: list[PartialDataWarning] = []

        # Step 1: list_domain_names — simple list (no pagination needed).
        try:
            list_response = client.list_domain_names()
        except (ClientError, EndpointConnectionError) as exc:
            code = (
                _extract_client_error_code(exc)
                if isinstance(exc, ClientError)
                else "EndpointConnectionError"
            )
            warnings.append(
                PartialDataWarning(
                    service="opensearch",
                    region=region,
                    error_code=code or "ClientError",
                    message=f"opensearch.list_domain_names failed: {exc}",
                )
            )
            return (resources, warnings)
        except Exception as exc:  # noqa: BLE001 — defensive contract
            warnings.append(
                PartialDataWarning(
                    service="opensearch",
                    region=region,
                    error_code="UnexpectedError",
                    message=(
                        f"opensearch.list_domain_names unexpected failure "
                        f"({exc.__class__.__name__}): {exc}"
                    ),
                )
            )
            return (resources, warnings)

        if not isinstance(list_response, dict):
            return (resources, warnings)

        domain_name_entries = list_response.get("DomainNames", [])
        if not isinstance(domain_name_entries, list):
            return (resources, warnings)

        # Extract bare domain name strings from the list of dicts.
        domain_names: list[str] = []
        for entry in domain_name_entries:
            if isinstance(entry, dict):
                name = entry.get("DomainName")
                if isinstance(name, str) and name:
                    domain_names.append(name)

        if not domain_names:
            return (resources, warnings)

        # Step 2: describe_domains — batched (up to 5 names per call).
        batch_size = 5
        for i in range(0, len(domain_names), batch_size):
            batch = domain_names[i : i + batch_size]
            try:
                desc_response = client.describe_domains(DomainNames=batch)
            except (ClientError, EndpointConnectionError) as exc:
                code = (
                    _extract_client_error_code(exc)
                    if isinstance(exc, ClientError)
                    else "EndpointConnectionError"
                )
                warnings.append(
                    PartialDataWarning(
                        service="opensearch",
                        region=region,
                        error_code=code or "ClientError",
                        message=(f"opensearch.describe_domains failed for batch {batch}: {exc}"),
                    )
                )
                continue
            except Exception as exc:  # noqa: BLE001 — defensive contract
                warnings.append(
                    PartialDataWarning(
                        service="opensearch",
                        region=region,
                        error_code="UnexpectedError",
                        message=(
                            f"opensearch.describe_domains unexpected failure "
                            f"for batch {batch} ({exc.__class__.__name__}): "
                            f"{exc}"
                        ),
                    )
                )
                continue

            if not isinstance(desc_response, dict):
                continue

            domain_status_list = desc_response.get("DomainStatusList", [])
            if not isinstance(domain_status_list, list):
                continue

            for raw_domain in domain_status_list:
                if not isinstance(raw_domain, dict):
                    continue

                domain_name = raw_domain.get("DomainName", "")
                if not domain_name:
                    continue

                # Extract properties per Requirement 16.2.
                domain_arn = raw_domain.get("ARN")
                engine_version = raw_domain.get("EngineVersion", "")

                # Instance type and count live under ClusterConfig.
                cluster_config = raw_domain.get("ClusterConfig", {})
                if not isinstance(cluster_config, dict):
                    cluster_config = {}
                instance_type = cluster_config.get("InstanceType", "")
                instance_count = cluster_config.get("InstanceCount", 0)

                # VPC ID may be None for public domains.
                vpc_options = raw_domain.get("VPCOptions", {})
                if not isinstance(vpc_options, dict):
                    vpc_options = {}
                vpc_id = vpc_options.get("VPCId")  # None for public domains

                # Domain processing status.
                domain_status = "Processing" if raw_domain.get("Processing") else "Active"
                if raw_domain.get("Deleted"):
                    domain_status = "Deleted"

                entry = ResourceEntry(
                    resource_type="AWS::OpenSearchService::Domain",
                    resource_id=domain_name,
                    arn=domain_arn if isinstance(domain_arn, str) else None,
                    region=region,
                    tags={},
                    properties={
                        "domain_name": domain_name,
                        "arn": domain_arn if isinstance(domain_arn, str) else None,
                        "engine_version": engine_version,
                        "instance_type": instance_type,
                        "instance_count": instance_count,
                        "vpc_id": vpc_id,
                        "domain_status": domain_status,
                        "_source": "extended",
                    },
                )
                resources.append(entry)

        return (resources, warnings)

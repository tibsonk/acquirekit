"""Collector for Lambda function resources (Module 1: Discovery)."""

from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError, EndpointConnectionError

from acquirekit.agent.session import SessionManager
from acquirekit.agent.tools.discovery.base import (
    _collect_paginated,
    _extract_client_error_code,
    _normalize_to_resource_entry,
)
from acquirekit.outputs.schemas.inventory_schema import PartialDataWarning, ResourceEntry


class LambdaCollector:
    """Regional collector for ``AWS::Lambda::Function`` resources.

    Issues a paginated ``lambda.list_functions`` call per region. For each
    function whose raw payload carries a ``VpcConfig`` block with a
    non-empty ``SubnetIds`` list, the collector follows up with a
    ``lambda.get_function_configuration`` call so Module 3 (conflict
    detection) can correlate VPC-attached Lambdas to subnets without a
    second pass.

    Selective enrichment keeps the API budget tight: VPC-less Lambdas are
    the common case and ``list_functions`` already returns enough metadata
    for them. The ``get_function_configuration`` call is only useful when
    we need the fully resolved VPC routing details.

    Per ``design.md`` §"Function 4: ``RegionalCollector.collect``" and
    Property 4 (defensive scan completion), every per-call / per-item
    failure is converted into a single ``PartialDataWarning``; this class
    never raises out of ``collect``.
    """

    service_name: str = "lambda"

    def __init__(self, session: SessionManager) -> None:
        self._session = session

    def collect(self, region: str) -> tuple[list[ResourceEntry], list[PartialDataWarning]]:
        """Collect every Lambda function in ``region``.

        Postcondition: every emitted ``ResourceEntry.region`` equals
        ``region`` (Requirement 3.5). Per ``design.md`` §"Defensive
        Collector Algorithm" any unexpected top-level error is converted
        into a single ``PartialDataWarning`` so the surrounding scan never
        aborts.

        Selective enrichment: when the raw ``list_functions`` payload
        carries a ``VpcConfig`` block with a non-empty ``SubnetIds`` list,
        the collector calls ``get_function_configuration`` and merges the
        returned dict into ``ResourceEntry.properties``. Enrichment failures
        emit one ``PartialDataWarning`` per function and leave the base
        entry intact.
        """
        try:
            client = self._session.client("lambda", region=region)

            # Capture (entry, raw) pairs during normalization so the
            # follow-up enrichment loop can decide which functions need a
            # ``get_function_configuration`` call without re-iterating the
            # paginator.
            captured: list[tuple[ResourceEntry, dict[str, Any]]] = []

            def _lambda_normalize(raw: dict[str, Any]) -> ResourceEntry | None:
                entry = _normalize_to_resource_entry(
                    "AWS::Lambda::Function",
                    raw,
                    region,
                    "FunctionName",
                    arn_field="FunctionArn",
                )
                entry.properties["_source"] = "core"
                _redact_lambda_environment(entry.properties)
                captured.append((entry, raw))
                return entry

            resources, warnings = _collect_paginated(
                client=client,
                operation="list_functions",
                items_path=("Functions",),
                service="lambda",
                region=region,
                normalize=_lambda_normalize,
            )

            # Selective enrichment: only Lambdas with a populated VpcConfig
            # warrant the extra ``get_function_configuration`` call. The
            # raw ``list_functions`` payload is sufficient for everything
            # else.
            for entry, raw in captured:
                if not _lambda_has_vpc_config(raw):
                    continue
                function_name = raw.get("FunctionName")
                if not isinstance(function_name, str) or function_name == "":
                    # ``_normalize_to_resource_entry`` would have already
                    # rejected this in the page loop; defensive belt for
                    # downstream paths.
                    continue
                try:
                    config = client.get_function_configuration(FunctionName=function_name)
                except (ClientError, EndpointConnectionError) as exc:
                    code = (
                        _extract_client_error_code(exc)
                        if isinstance(exc, ClientError)
                        else "EndpointConnectionError"
                    )
                    warnings.append(
                        PartialDataWarning(
                            service="lambda",
                            region=region,
                            resource_id=function_name,
                            error_code=code or "ClientError",
                            message=(f"lambda.get_function_configuration failed: {exc}"),
                        )
                    )
                    continue
                except Exception as exc:  # noqa: BLE001 — defensive contract
                    warnings.append(
                        PartialDataWarning(
                            service="lambda",
                            region=region,
                            resource_id=function_name,
                            error_code="UnexpectedError",
                            message=(
                                f"lambda.get_function_configuration "
                                f"unexpected failure "
                                f"({exc.__class__.__name__}): {exc}"
                            ),
                        )
                    )
                    continue

                if isinstance(config, dict):
                    # Merge the full configuration into ``properties`` so
                    # downstream consumers see VpcConfig.SubnetIds /
                    # SecurityGroupIds, environment variables, runtime, etc.
                    # We avoid clobbering the AWS service envelope's
                    # ``ResponseMetadata`` field.
                    config_payload = {k: v for k, v in config.items() if k != "ResponseMetadata"}
                    merged_properties = {
                        **entry.properties,
                        **config_payload,
                    }
                    _redact_lambda_environment(merged_properties)
                    # ``ResourceEntry`` is a Pydantic BaseModel without
                    # ``frozen=True``, so direct field assignment is
                    # permitted; the model_config only forbids extra fields.
                    entry.properties = merged_properties

            return (resources, warnings)
        except Exception as exc:  # noqa: BLE001 — never raise contract
            return (
                [],
                [
                    PartialDataWarning(
                        service="lambda",
                        region=region,
                        message=str(exc) or exc.__class__.__name__,
                    )
                ],
            )


_REDACTED = "[REDACTED]"


def _redact_lambda_environment(properties: dict[str, Any]) -> None:
    """Replace every Lambda environment variable value with a marker, in place.

    Variable names stay (they show what a function is configured with); values
    are often secrets and must not reach the inventory, the report or the model.
    """
    environment = properties.get("Environment")
    if not isinstance(environment, dict):
        return
    variables = environment.get("Variables")
    if isinstance(variables, dict):
        properties["Environment"] = {
            **environment,
            "Variables": {str(name): _REDACTED for name in variables},
        }


def _lambda_has_vpc_config(raw: dict[str, Any]) -> bool:
    """Return True iff the raw Lambda payload carries a populated VpcConfig.

    Lambda's ``list_functions`` response always includes a ``VpcConfig``
    block for VPC-attached functions, but functions without VPC routing
    either omit the block entirely or include it with empty list fields.
    Selective enrichment skips the no-VPC case to stay within API budget.
    """
    vpc_config = raw.get("VpcConfig")
    if not isinstance(vpc_config, dict):
        return False
    subnet_ids = vpc_config.get("SubnetIds")
    if not isinstance(subnet_ids, list):
        return False
    return any(isinstance(sid, str) and sid != "" for sid in subnet_ids)

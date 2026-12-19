"""Synthesis tests for the CDK stacks (skipped when aws-cdk-lib or cdk-nag is absent).

Synth runs the cdk-nag AwsSolutions pack, so a passing synth means no
unacknowledged findings.
"""

from __future__ import annotations

import json
import sys
import zipfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("aws_cdk")
pytest.importorskip("cdk_nag")

ROOT = Path(__file__).parents[2]
sys.path.insert(0, str(ROOT / "deploy" / "cdk"))

ACQUIRED = ["222222222222", "333333333333"]
STACKS = ("AcquireKitStorage", "AcquireKitIam", "AcquireKitAgent", "AcquireKitAgentCore")


ASSEMBLY_DIRS: dict[str, Path] = {}


@pytest.fixture(scope="module", autouse=True)
def stub_agent_zip(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Path]:
    """Use a tiny stand-in for the agent zip, so synth does not run pip."""
    path = tmp_path_factory.mktemp("agentzip") / "agent.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("main.py", "")
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("ACQUIREKIT_AGENT_ZIP", str(path))
        yield path


def synth(tmp: Path, context: dict[str, Any] | None = None) -> dict[str, dict[str, Any]]:
    """Synthesize the app offline and return each stack's template."""
    layer = tmp / "layer"
    (layer / "python").mkdir(parents=True, exist_ok=True)
    (layer / "python" / "placeholder.txt").write_text("x")
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("ACQUIREKIT_LAYER_DIR", str(layer))
        mp.setenv("ACQUIREKIT_PARENT_ACCOUNT_ID", "111111111111")
        mp.setenv("CDK_OUTDIR", str(tmp / "cdk.out"))
        from app import build_app

        ctx = {"acquired_account_ids": ",".join(ACQUIRED), **(context or {})}
        assembly = build_app(ctx).synth()
    ASSEMBLY_DIRS[str(tmp)] = Path(assembly.directory)
    return {name: assembly.get_stack_by_name(name).template for name in STACKS}


@pytest.fixture(scope="module")
def synth_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("synth")


@pytest.fixture(scope="module")
def templates(synth_dir: Path) -> dict[str, dict[str, Any]]:
    return synth(synth_dir)


def _resources(template: dict[str, Any], rtype: str) -> dict[str, dict[str, Any]]:
    return {k: r for k, r in template["Resources"].items() if r["Type"] == rtype}


def _role_logical_id(templates: dict[str, dict[str, Any]], role_name: str) -> str:
    for template in templates.values():
        for key, role in _resources(template, "AWS::IAM::Role").items():
            if role["Properties"].get("RoleName") == role_name:
                return key
    raise KeyError(role_name)


def _role_statements(templates: dict[str, dict[str, Any]], role_name: str) -> list[dict[str, Any]]:
    """Every Allow statement attached to the named role, across stacks."""
    logical = _role_logical_id(templates, role_name)
    out: list[dict[str, Any]] = []
    for stack in templates.values():
        for policy in _resources(stack, "AWS::IAM::Policy").values():
            if logical in json.dumps(policy["Properties"]["Roles"]):
                out += policy["Properties"]["PolicyDocument"]["Statement"]
    return out


def _actions(statements: list[dict[str, Any]]) -> set[str]:
    acts: set[str] = set()
    for s in statements:
        a = s.get("Action", [])
        acts |= {a} if isinstance(a, str) else set(a)
    return acts


def test_bedrock_only_for_security_merge_plan_and_runtime(
    templates: dict[str, dict[str, Any]],
) -> None:
    has_bedrock = {
        name
        for name in (
            "AcquireKitDiscoveryRole",
            "AcquireKitSecurityRole",
            "AcquireKitConflictsRole",
            "AcquireKitLandingZoneRole",
            "AcquireKitMergePlanRole",
            "AcquireKitTrackerRole",
            "AcquireKitGatewayRole",
            "AcquireKitAgentCoreRuntimeRole",
        )
        if "bedrock:InvokeModel" in _actions(_role_statements(templates, name))
    }
    assert has_bedrock == {
        "AcquireKitSecurityRole",
        "AcquireKitMergePlanRole",
        "AcquireKitAgentCoreRuntimeRole",
    }
    stmts = _role_statements(templates, "AcquireKitMergePlanRole")
    invoke = [s for s in stmts if s.get("Sid") == "InvokeSonnetOnly"][0]
    assert all("claude-sonnet-4" in str(r) for r in invoke["Resource"])


def test_assume_role_only_discovery_tracker_landing_zone_scoped_to_accounts(
    templates: dict[str, dict[str, Any]],
) -> None:
    no_assume = (
        "AcquireKitSecurityRole",
        "AcquireKitConflictsRole",
        "AcquireKitMergePlanRole",
        "AcquireKitGatewayRole",
        "AcquireKitAgentCoreRuntimeRole",
    )
    for name in no_assume:
        assert "sts:AssumeRole" not in _actions(_role_statements(templates, name))
    for name in ("AcquireKitDiscoveryRole", "AcquireKitTrackerRole", "AcquireKitLandingZoneRole"):
        stmts = _role_statements(templates, name)
        acquired = [s for s in stmts if s.get("Sid") == "AssumeAcquiredReadOnlyRoles"][0]
        assert acquired["Resource"] == [
            f"arn:aws:iam::{a}:role/AcquireKitReadOnlyRole" for a in ACQUIRED
        ]
        assert "*" not in json.dumps(acquired["Resource"])


def test_conflicts_role_has_no_aws_api_access(templates: dict[str, dict[str, Any]]) -> None:
    acts = _actions(_role_statements(templates, "AcquireKitConflictsRole"))
    allowed_prefixes = {"s3", "kms", "xray", "sqs"}
    assert {a.split(":")[0] for a in acts} <= allowed_prefixes


def test_lambda_hardening(templates: dict[str, dict[str, Any]]) -> None:
    template = templates["AcquireKitAgent"]
    functions = _resources(template, "AWS::Lambda::Function").values()
    assert {f["Properties"]["Handler"].split(".")[-2] for f in functions} == {
        "discovery",
        "security",
        "conflicts",
        "landing_zone",
        "merge_plan",
        "tracker",
    }
    log_groups = _resources(template, "AWS::Logs::LogGroup")
    for f in functions:
        p = f["Properties"]
        assert p["Architectures"] == ["arm64"]
        assert p["Runtime"] == "python3.15"
        assert p["TracingConfig"] == {"Mode": "Active"}
        assert "DeadLetterConfig" in p
        assert "ReservedConcurrentExecutions" not in p
        assert p["LoggingConfig"]["LogGroup"]["Ref"] in log_groups
        assert p["Environment"]["Variables"]["ACQUIREKIT_OUTPUT_BUCKET"]
        # One role per function, never the Gateway or Runtime role.
        assert "GatewayRole" not in json.dumps(p["Role"])
        assert "RuntimeRole" not in json.dumps(p["Role"])
    assert len({json.dumps(f["Properties"]["Role"]) for f in functions}) == 6
    for lg in log_groups.values():
        assert lg["Properties"]["RetentionInDays"] == 90
        assert "KmsKeyId" in lg["Properties"]
        assert lg["DeletionPolicy"] == "Retain"
    queue = next(iter(_resources(template, "AWS::SQS::Queue").values()))
    assert queue["Properties"]["SqsManagedSseEnabled"] is True


def test_alarms_on_errors_and_duration(templates: dict[str, dict[str, Any]]) -> None:
    alarms = _resources(templates["AcquireKitAgent"], "AWS::CloudWatch::Alarm").values()
    metrics = sorted(a["Properties"]["MetricName"] for a in alarms)
    assert metrics == ["Duration"] * 6 + ["Errors"] * 6
    topic = next(iter(_resources(templates["AcquireKitAgent"], "AWS::SNS::Topic").values()))
    assert "KmsMasterKeyId" in topic["Properties"]
    for a in alarms:
        assert len(a["Properties"]["AlarmActions"]) == 1


def test_reserved_concurrency_is_a_context_value(tmp_path: Path) -> None:
    out = synth(tmp_path, {"reserved_concurrency": "3"})
    fns = _resources(out["AcquireKitAgent"], "AWS::Lambda::Function").values()
    assert {f["Properties"]["ReservedConcurrentExecutions"] for f in fns} == {3}


def test_guardrail_has_prompt_attack_filter(templates: dict[str, dict[str, Any]]) -> None:
    template = templates["AcquireKitAgent"]
    guardrail = next(iter(_resources(template, "AWS::Bedrock::Guardrail").values()))
    filters = guardrail["Properties"]["ContentPolicyConfig"]["FiltersConfig"]
    assert {"Type": "PROMPT_ATTACK", "InputStrength": "HIGH", "OutputStrength": "NONE"} in filters
    assert "GuardrailIdOutput" in template["Outputs"]
    for f in _resources(template, "AWS::Lambda::Function").values():
        env = f["Properties"]["Environment"]["Variables"]
        bedrock_tool = f["Properties"]["Handler"].split(".")[-2] in {"security", "merge_plan"}
        assert ("ACQUIREKIT_GUARDRAIL_ID" in env) is bedrock_tool
    stmts = _role_statements(templates, "AcquireKitMergePlanRole")
    assert "bedrock:ApplyGuardrail" in _actions(stmts)


def test_no_bedrock_agents_resources(templates: dict[str, dict[str, Any]]) -> None:
    types = {r["Type"] for t in templates.values() for r in t["Resources"].values()}
    assert "AWS::Bedrock::Agent" not in types
    assert "AcquireKitAgentExecutionRole" not in json.dumps(templates)


def test_gateway_is_iam_only_with_six_lambda_targets(
    templates: dict[str, dict[str, Any]],
) -> None:
    t = templates["AcquireKitAgentCore"]
    gateway = next(iter(_resources(t, "AWS::BedrockAgentCore::Gateway").values()))
    assert gateway["Properties"]["AuthorizerType"] == "AWS_IAM"
    assert gateway["Properties"]["ProtocolType"] == "MCP"
    targets = _resources(t, "AWS::BedrockAgentCore::GatewayTarget").values()
    names = {x["Properties"]["Name"] for x in targets}
    assert names == {"discovery", "security", "conflicts", "landing-zone", "merge-plan", "tracker"}
    for x in targets:
        props = x["Properties"]
        assert props["CredentialProviderConfigurations"] == [
            {"CredentialProviderType": "GATEWAY_IAM_ROLE"}
        ]
        assert "external_id" not in json.dumps(props).lower()
        assert "output_dir" not in json.dumps(props)


def test_gateway_role_invokes_only_the_six_functions(
    templates: dict[str, dict[str, Any]],
) -> None:
    stmts = _role_statements(templates, "AcquireKitGatewayRole")
    assert _actions(stmts) == {"lambda:InvokeFunction"}
    resources = json.dumps([s["Resource"] for s in stmts])
    assert resources.count(":function:acquirekit-") == 6
    assert "*" not in resources
    trust = _resources(templates["AcquireKitIam"], "AWS::IAM::Role")[
        _role_logical_id(templates, "AcquireKitGatewayRole")
    ]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]
    assert trust["Principal"] == {"Service": "bedrock-agentcore.amazonaws.com"}
    assert "aws:SourceAccount" in json.dumps(trust["Condition"])
    assert ":gateway/acquirekit-gateway-*" in json.dumps(trust["Condition"])


def test_lambdas_are_invokable_only_by_the_gateway_role(
    templates: dict[str, dict[str, Any]],
) -> None:
    perms = _resources(templates["AcquireKitAgent"], "AWS::Lambda::Permission").values()
    assert len(list(perms)) == 6
    for p in _resources(templates["AcquireKitAgent"], "AWS::Lambda::Permission").values():
        assert p["Properties"]["Action"] == "lambda:InvokeFunction"
        assert "GatewayRole" in json.dumps(p["Properties"]["Principal"])


def _runtime_props(t: dict[str, Any]) -> dict[str, Any]:
    runtime = next(iter(_resources(t, "AWS::BedrockAgentCore::Runtime").values()))
    props: dict[str, Any] = runtime["Properties"]
    return props


def _check_runtime_common(templates: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Checks that hold in both modes. Returns the runtime role's statements."""
    t = templates["AcquireKitAgentCore"]
    props = _runtime_props(t)
    assert props["AgentRuntimeName"] == "acquirekit_agent"
    assert props["ProtocolConfiguration"] == "HTTP"
    assert props["NetworkConfiguration"] == {"NetworkMode": "PUBLIC"}
    assert "AuthorizerConfiguration" not in props  # IAM SigV4
    env = props["EnvironmentVariables"]
    assert {"ACQUIREKIT_GATEWAY_URL", "ACQUIREKIT_GUARDRAIL_ID", "ACQUIREKIT_REGION"} <= set(env)
    assert "EXTERNAL_ID" not in json.dumps(env).upper()

    stmts = _role_statements(templates, "AcquireKitAgentCoreRuntimeRole")
    acts = _actions(stmts)
    assert "sts:AssumeRole" not in acts
    assert "bedrock-agentcore:InvokeGateway" in acts
    assert {"bedrock:InvokeModel", "bedrock:ApplyGuardrail"} <= acts
    assert not {a for a in acts if a.startswith(("secretsmanager:", "lambda:", "iam:"))}
    invoke_gw = [s for s in stmts if s.get("Sid") == "CallToolGateway"][0]
    assert "Gateway" in json.dumps(invoke_gw["Resource"])
    trust = _resources(t, "AWS::IAM::Role")[
        _role_logical_id(templates, "AcquireKitAgentCoreRuntimeRole")
    ]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]
    assert trust["Principal"] == {"Service": "bedrock-agentcore.amazonaws.com"}
    cond = json.dumps(trust["Condition"])
    assert "aws:SourceAccount" in cond and "aws:SourceArn" in cond
    return stmts


def test_runtime_defaults_to_a_zip_with_a_least_privilege_role(
    templates: dict[str, dict[str, Any]], synth_dir: Path
) -> None:
    stmts = _check_runtime_common(templates)
    artifact = _runtime_props(templates["AcquireKitAgentCore"])["AgentRuntimeArtifact"]
    assert "ContainerConfiguration" not in artifact
    code = artifact["CodeConfiguration"]
    assert code["Runtime"] == "PYTHON_3_13"
    assert code["EntryPoint"] == ["opentelemetry-instrument", "main.py"]
    assert set(code["Code"]["S3"]) == {"Bucket", "Prefix"}
    # No image, no ECR: nothing here needs Docker.
    assets = json.loads(
        (ASSEMBLY_DIRS[str(synth_dir)] / "AcquireKitAgentCore.assets.json").read_text()
    )
    assert not assets.get("dockerImages")
    acts = _actions(stmts)
    assert not {a for a in acts if a.startswith("ecr:")}
    # The only S3 permission is to read the one package object.
    s3_stmts = [s for s in stmts if any(a.startswith("s3:") for a in _actions([s]))]
    assert [s["Action"] for s in s3_stmts] == ["s3:GetObject"]
    assert "*" not in json.dumps(s3_stmts[0]["Resource"])


def test_container_mode_is_an_arm64_image_with_a_least_privilege_role(tmp_path: Path) -> None:
    out = synth(tmp_path, {"agentRuntimeMode": "container"})
    stmts = _check_runtime_common(out)
    artifact = _runtime_props(out["AcquireKitAgentCore"])["AgentRuntimeArtifact"]
    assert "CodeConfiguration" not in artifact
    assert "ContainerConfiguration" in artifact
    image = next(
        iter(
            json.loads(
                (ASSEMBLY_DIRS[str(tmp_path)] / "AcquireKitAgentCore.assets.json").read_text()
            )["dockerImages"].values()
        )
    )["source"]
    assert image["platform"] == "linux/arm64"
    assert image["dockerFile"] == "acquirekit/agent/runtime/Dockerfile"
    assert not {a for a in _actions(stmts) if a.startswith("s3:")}


def test_unknown_runtime_mode_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="agentRuntimeMode"):
        synth(tmp_path, {"agentRuntimeMode": "vm"})


def test_default_synth_needs_no_docker(tmp_path: Path) -> None:
    """With no docker on PATH the default (zip) mode synthesizes; no image is staged."""
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("PATH", str(tmp_path / "empty"))
        out = synth(tmp_path)
    assert "AWS::BedrockAgentCore::Runtime" in json.dumps(out["AcquireKitAgentCore"])
    manifest = (ASSEMBLY_DIRS[str(tmp_path)] / "AcquireKitAgentCore.assets.json").read_text()
    assert "dockerImages" not in json.loads(manifest) or not json.loads(manifest)["dockerImages"]


def test_runtime_jwt_context_switches_inbound_auth(tmp_path: Path) -> None:
    ctx = {
        "runtime_jwt_discovery_url": "https://idp.example.com/.well-known/openid-configuration",
        "runtime_jwt_allowed_clients": "client-a, client-b",
    }
    out = synth(tmp_path, ctx)
    runtime = next(
        iter(_resources(out["AcquireKitAgentCore"], "AWS::BedrockAgentCore::Runtime").values())
    )
    jwt = runtime["Properties"]["AuthorizerConfiguration"]["CustomJWTAuthorizer"]
    assert jwt["AllowedClients"] == ["client-a", "client-b"]
    gateway = next(
        iter(_resources(out["AcquireKitAgentCore"], "AWS::BedrockAgentCore::Gateway").values())
    )
    assert gateway["Properties"]["AuthorizerType"] == "AWS_IAM"


def test_runtime_jwt_needs_both_values(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="both"):
        synth(tmp_path, {"runtime_jwt_discovery_url": "https://idp.example.com/x"})


def test_log_groups_key_policy_allows_cloudwatch(templates: dict[str, dict[str, Any]]) -> None:
    key = next(iter(_resources(templates["AcquireKitStorage"], "AWS::KMS::Key").values()))
    sids = {s.get("Sid") for s in key["Properties"]["KeyPolicy"]["Statement"]}
    assert {"AllowCloudWatchLogs", "AllowCloudWatchAlarmsToPublishEncrypted"} <= sids


def test_missing_account_allow_list_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="acquired_account_ids"):
        synth(tmp_path, {"acquired_account_ids": ""})


def test_bad_account_id_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="invalid account IDs"):
        synth(tmp_path, {"acquired_account_ids": "12345"})


def test_org_id_and_permissions_boundary(tmp_path: Path) -> None:
    boundary = "arn:aws:iam::111111111111:policy/AcquireKitBoundary"
    out = synth(tmp_path, {"acquired_org_id": "o-abcdefghij", "permissions_boundary_arn": boundary})
    stmts = _role_statements(out, "AcquireKitTrackerRole")
    acquired = [s for s in stmts if s.get("Sid") == "AssumeAcquiredReadOnlyRoles"][0]
    assert acquired["Condition"] == {"StringEquals": {"aws:ResourceOrgID": "o-abcdefghij"}}
    roles = _resources(out["AcquireKitIam"], "AWS::IAM::Role").values()
    assert roles and all(r["Properties"]["PermissionsBoundary"] == boundary for r in roles)


def test_cdk_nag_is_active(tmp_path: Path) -> None:
    """A non-compliant bucket must fail synth, proving the nag pack runs."""
    from aws_cdk import Stack
    from aws_cdk import aws_s3 as s3

    layer = tmp_path / "layer" / "python"
    layer.mkdir(parents=True)
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("ACQUIREKIT_LAYER_DIR", str(layer.parent))
        mp.setenv("CDK_OUTDIR", str(tmp_path / "cdk.out"))
        from app import build_app

        app = build_app({"acquired_account_ids": ACQUIRED[0]})
        s3.Bucket(Stack(app, "NagProbe"), "Plain")
        with pytest.raises(Exception, match="ValidationFailed"):
            app.synth()


def test_function_names_match_tool_schemas() -> None:
    from stacks.agent_stack import TOOLS
    from stacks.iam_stack import FUNCTION_NAMES

    from acquirekit.agent import tool_schemas

    for entry in tool_schemas.load():
        fn_name, module, _, _ = TOOLS[entry["target"]]
        assert (fn_name, module) == (entry["function"], entry["module"])
        assert FUNCTION_NAMES[module] == fn_name


_NEVER_SHIPPED = {
    ".git", ".github", ".venv", "tests", "docs", "site", "deploy", "scripts", "examples",
    "build", "dist", "cdk.out", "demo-output", "outputs", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", ".hypothesis",
}  # fmt: skip


def _asset_dirs(assembly: Path) -> tuple[list[Path], list[Path]]:
    """Return (Lambda code directories, Docker build contexts) the assembly staged."""
    code: list[Path] = []
    images: list[Path] = []
    for name in STACKS:
        manifest = json.loads((assembly / f"{name}.assets.json").read_text())
        for entry in manifest.get("files", {}).values():
            if entry["source"]["packaging"] == "zip" and "acquirekit" in (
                p.name for p in (assembly / entry["source"]["path"]).iterdir()
            ):
                code.append(assembly / entry["source"]["path"])
        for entry in manifest.get("dockerImages", {}).values():
            images.append(assembly / entry["source"]["directory"])
    return code, images


def _all_paths(root: Path) -> list[Path]:
    return [p.relative_to(root) for p in root.rglob("*")]


def test_lambda_code_asset_is_only_the_package(
    synth_dir: Path, templates: dict[str, dict[str, Any]]
) -> None:
    code, _ = _asset_dirs(ASSEMBLY_DIRS[str(synth_dir)])
    assert code, "no Lambda code asset found"
    for root in code:
        assert {p.name for p in root.iterdir()} == {"acquirekit"}
        paths = _all_paths(root)
        assert not [p for p in paths if p.parts[0] in _NEVER_SHIPPED or "__pycache__" in p.parts], (
            paths
        )
        assert not [p for p in paths if p.suffix == ".pyc"]
        assert Path("acquirekit/agent/tools/discovery/__init__.py") in paths
        assert Path("acquirekit/baselines/security_baseline.json") in paths


def test_lambda_code_asset_handlers_import(
    synth_dir: Path, templates: dict[str, dict[str, Any]]
) -> None:
    """Every handler string in the template resolves inside the narrowed asset."""
    import subprocess

    code, _ = _asset_dirs(ASSEMBLY_DIRS[str(synth_dir)])
    handlers = {
        r["Properties"]["Handler"]
        for r in _resources(templates["AcquireKitAgent"], "AWS::Lambda::Function").values()
        if r["Properties"].get("Handler")
    }
    assert len(handlers) == 6
    for handler in handlers:
        module, _, func = handler.rpartition(".")
        probe = f"import importlib; assert callable(getattr(importlib.import_module({module!r}), {func!r}))"
        result = subprocess.run(  # noqa: S603
            [sys.executable, "-c", probe],
            cwd=code[0],
            env={"PYTHONPATH": str(code[0]), "PATH": ""},
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, (handler, result.stderr)


def test_docker_context_is_only_what_the_dockerfile_copies(tmp_path: Path) -> None:
    synth(tmp_path, {"agentRuntimeMode": "container"})
    _, images = _asset_dirs(ASSEMBLY_DIRS[str(tmp_path)])
    assert len(images) == 1
    paths = _all_paths(images[0])
    assert not [p for p in paths if p.parts[0] in _NEVER_SHIPPED or "__pycache__" in p.parts], paths
    assert {p.parts[0] for p in paths} <= {"acquirekit", ".dockerignore"}
    assert Path("acquirekit/agent/runtime/Dockerfile") in paths
    assert Path("acquirekit/agent/runtime/app.py") in paths
    assert Path("acquirekit/agent/tools") not in paths


def test_dockerignore_matches_the_cdk_image_context() -> None:
    from stacks.agentcore_stack import IMAGE_CONTEXT

    rules = [
        line
        for line in (ROOT / ".dockerignore").read_text().splitlines()
        if line and not line.startswith("#")
    ]
    assert rules == IMAGE_CONTEXT


LANDING_ZONE_ORG_ACTIONS = {
    "organizations:DescribeOrganization",
    "organizations:ListRoots",
    "organizations:ListOrganizationalUnitsForParent",
    "organizations:ListAccountsForParent",
    "organizations:ListPolicies",
    "organizations:DescribePolicy",
    "organizations:ListTargetsForPolicy",
    "organizations:ListAWSServiceAccessForOrganization",
    "organizations:ListDelegatedAdministrators",
    "organizations:ListDelegatedServicesForAccount",
    "controltower:ListLandingZones",
    "controltower:GetLandingZone",
    "controltower:ListEnabledControls",
    "controltower:ListEnabledBaselines",
}


def test_landing_zone_role_is_read_only_and_least_privilege(
    templates: dict[str, dict[str, Any]],
) -> None:
    stmts = _role_statements(templates, "AcquireKitLandingZoneRole")
    org = [s for s in stmts if s.get("Sid") == "ReadParentOrganization"][0]
    assert set(org["Action"]) == LANDING_ZONE_ORG_ACTIONS
    # Only list/describe/get verbs, so nothing can change the organization.
    assert all(a.split(":")[1].startswith(("List", "Describe", "Get")) for a in org["Action"])
    acts = _actions(stmts)
    assert not {"bedrock:InvokeModel", "s3:DeleteObject"} & acts
    assert "secretsmanager:GetSecretValue" in acts
    prefixes = {a.split(":")[0] for a in acts}
    assert prefixes <= {"organizations", "controltower", "sts", "secretsmanager", "s3", "kms",
                        "xray", "sqs", "logs"}  # fmt: skip


def test_landing_zone_function_config(templates: dict[str, dict[str, Any]]) -> None:
    template = templates["AcquireKitAgent"]
    fn = next(
        f
        for f in _resources(template, "AWS::Lambda::Function").values()
        if f["Properties"]["FunctionName"] == "acquirekit-landing-zone"
    )
    p = fn["Properties"]
    assert p["Handler"] == "acquirekit.agent.tools.landing_zone.lambda_handler"
    assert p["TracingConfig"] == {"Mode": "Active"}
    assert "DeadLetterConfig" in p
    env = p["Environment"]["Variables"]
    assert env["ACQUIREKIT_OUTPUT_PREFIX"] == "landing_zone/"
    assert env["ACQUIREKIT_EXTERNAL_ID_SECRET_PREFIX"] == "acquirekit/external-id/"
    assert "ACQUIREKIT_GUARDRAIL_ID" not in env
    alarms = _resources(template, "AWS::CloudWatch::Alarm").values()
    assert sum("LandingZone" in json.dumps(a["Properties"]["Dimensions"]) for a in alarms) == 2


def test_gateway_target_schema_for_landing_zone(templates: dict[str, dict[str, Any]]) -> None:
    targets = _resources(templates["AcquireKitAgentCore"], "AWS::BedrockAgentCore::GatewayTarget")
    target = next(t for t in targets.values() if t["Properties"]["Name"] == "landing-zone")
    tool = target["Properties"]["TargetConfiguration"]["Mcp"]["Lambda"]["ToolSchema"][
        "InlinePayload"
    ][0]
    assert tool["Name"] == "check"
    assert set(tool["InputSchema"]["Properties"]) == {
        "inventory_path",
        "target_account_id",
        "role_arn",
        "account_alias",
        "target_ou",
    }

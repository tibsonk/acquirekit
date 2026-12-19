"""Load a CloudFormation YAML template and keep its JSON twin in sync.

Usage: ``python -m acquirekit.iam.cfn_yaml`` rewrites ``acquired_role.json`` from
``acquired_role.yaml``. The YAML file is the canonical source.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

IAM_DIR = Path(__file__).parent


class _CfnLoader(yaml.SafeLoader):
    """SafeLoader that understands the short-form intrinsic tags we use."""


def _tag(name: str, fn: str) -> None:
    def construct(loader: _CfnLoader, node: yaml.Node) -> dict[str, Any]:
        if isinstance(node, yaml.ScalarNode):
            value: Any = loader.construct_scalar(node)
        elif isinstance(node, yaml.SequenceNode):
            value = loader.construct_sequence(node, deep=True)
        elif isinstance(node, yaml.MappingNode):
            value = loader.construct_mapping(node, deep=True)
        else:
            raise ValueError(f"unsupported node for {name}")
        if name == "!GetAtt" and isinstance(value, str):
            value = value.split(".", 1)
        return {fn: value}

    _CfnLoader.add_constructor(name, construct)


for _name, _fn in (
    ("!Ref", "Ref"),
    ("!Sub", "Fn::Sub"),
    ("!GetAtt", "Fn::GetAtt"),
    ("!Join", "Fn::Join"),
):
    _tag(_name, _fn)


def load_yaml_template(path: Path) -> dict[str, Any]:
    """Parse a CloudFormation YAML file into the equivalent JSON structure."""
    # Bandit B506 is a false positive here: _CfnLoader subclasses SafeLoader and only adds the !Ref/!Sub/!GetAtt/!Join tags CloudFormation needs
    loaded = yaml.load(  # noqa: S506  # nosec B506
        path.read_text(encoding="utf-8"), Loader=_CfnLoader
    )
    if not isinstance(loaded, dict):
        raise ValueError(f"{path} is not a CloudFormation mapping")
    return loaded


def sync_json(name: str = "acquired_role") -> Path:
    """Write ``<name>.json`` from ``<name>.yaml`` and return its path."""
    template = load_yaml_template(IAM_DIR / f"{name}.yaml")
    out = IAM_DIR / f"{name}.json"
    out.write_text(json.dumps(template, indent=2) + "\n", encoding="utf-8")
    return out


if __name__ == "__main__":
    print(sync_json())

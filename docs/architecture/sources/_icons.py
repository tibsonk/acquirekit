"""Official AWS Architecture Icons, read from the AWS icon package.

The icon files are NOT stored in this repository. ``fetch_package`` downloads the
official package from AWS once, checks its SHA-256 and keeps it in a cache folder.
Rendered diagrams (PNG, SVG) contain the icons unaltered, as the AWS terms allow for
architecture diagrams. See docs/architecture/README.md and the NOTICE file.

Set ``AWS_ICONS_ZIP`` to the path of an already downloaded package to work offline.
"""

from __future__ import annotations

import hashlib
import os
import urllib.request
import zipfile
from pathlib import Path

PACKAGE_URL = (
    "https://d1.awsstatic.com/onedam/marketing-channels/website/public/shared/"
    "architecture-icon-release/"
    "Icon-package_07312026.5846e92413caa21490223536cc97f1269e44fa92.zip"
)
PACKAGE_SHA256 = "d2d166c453526471749d520e0db022c459abef759d2946cf2dd1d1c992dc6526"
CACHE_DIR = Path(os.environ.get("ACQUIREKIT_CACHE", Path.home() / ".cache" / "acquirekit"))

# key used in the diagram sources -> file name (without extension) in the AWS package.
ICONS: dict[str, str] = {
    "agentcore": "Arch_Amazon-Bedrock-AgentCore_64",
    "bedrock": "Arch_Amazon-Bedrock_64",
    "lambda": "Arch_AWS-Lambda_64",
    "s3": "Arch_Amazon-Simple-Storage-Service_64",
    "kms": "Arch_AWS-Key-Management-Service_64",
    "secrets": "Arch_AWS-Secrets-Manager_64",
    "cloudwatch": "Arch_Amazon-CloudWatch_64",
    "xray": "Arch_AWS-X-Ray_64",
    "sns": "Arch_Amazon-Simple-Notification-Service_64",
    "iam": "Arch_AWS-Identity-and-Access-Management_64",
    "organizations": "Arch_AWS-Organizations_64",
    "control-tower": "Arch_AWS-Control-Tower_64",
    "config": "Arch_AWS-Config_64",
    "cloudtrail": "Arch_AWS-CloudTrail_64",
    "cloudformation": "Arch_AWS-CloudFormation_64",
    "ec2": "Arch_Amazon-EC2_64",
    "vpc": "Arch_Amazon-Virtual-Private-Cloud_64",
    "rds": "Arch_Amazon-RDS_64",
    "ecs": "Arch_Amazon-Elastic-Container-Service_64",
    "eks": "Arch_Amazon-Elastic-Kubernetes-Service_64",
    "cost-explorer": "Arch_AWS-Cost-Explorer_64",
    "security-hub": "Arch_AWS-Security-Hub_64",
    "guardduty": "Arch_Amazon-GuardDuty_64",
    "role": "Res_AWS-Identity-Access-Management_Role_48",
    "sts": "Res_AWS-Identity-Access-Management_AWS-STS_48",
    "permissions": "Res_AWS-Identity-Access-Management_Permissions_48",
    "client": "Res_Client_48_Light",
}
GROUP_ICONS: dict[str, str] = {
    "cloud": "AWS-Cloud_32",
    "account": "AWS-Account_32",
    "region": "Region_32",
    "vpc": "Virtual-private-cloud-VPC_32",
}


def fetch_package() -> Path:
    """Return the path of the official icon package, downloading it if needed."""
    override = os.environ.get("AWS_ICONS_ZIP")
    if override:
        return Path(override)
    target = CACHE_DIR / f"aws-icons-{PACKAGE_SHA256[:12]}.zip"
    if not target.exists():
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(".part")
        if not PACKAGE_URL.startswith("https://d1.awsstatic.com/"):
            raise RuntimeError("unexpected icon package URL")
        with urllib.request.urlopen(PACKAGE_URL, timeout=120) as resp:  # noqa: S310  # nosec B310
            tmp.write_bytes(resp.read())
        if hashlib.sha256(tmp.read_bytes()).hexdigest() != PACKAGE_SHA256:
            tmp.unlink()
            raise RuntimeError(
                "AWS icon package checksum differs from the pinned one. "
                "Download it from https://aws.amazon.com/architecture/icons/ and set "
                "AWS_ICONS_ZIP, or update PACKAGE_URL and PACKAGE_SHA256 in _icons.py."
            )
        tmp.replace(target)
    return target


class IconPackage:
    """Lookup of icon files inside the package zip by base name."""

    def __init__(self, path: Path | None = None) -> None:
        self._zip = zipfile.ZipFile(path or fetch_package())
        self._index: dict[str, str] = {}
        for name in self._zip.namelist():
            base = name.rsplit("/", 1)[-1]
            if name.startswith("__MACOSX") or base.startswith("."):
                continue
            self._index.setdefault(base, name)

    def read(self, base_name: str) -> bytes:
        """Return the bytes of a file such as ``Arch_AWS-Lambda_64.svg``."""
        return self._zip.read(self._index[base_name])

    def has(self, base_name: str) -> bool:
        return base_name in self._index

    def svg(self, stem: str) -> bytes:
        return self.read(f"{stem}.svg")

    def png(self, stem: str) -> bytes:
        """Largest PNG for the icon (the ``@5x`` file when the package has one)."""
        big = f"{stem}@5x.png"
        return self.read(big if self.has(big) else f"{stem}.png")

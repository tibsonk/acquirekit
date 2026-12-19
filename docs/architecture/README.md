# Architecture Diagrams

**Rule: architecture diagrams use official AWS Architecture Icons only, with straight or right-angle arrows only (no curved lines), from source, rendered with `make diagrams`.**

## Style

- Current [AWS Architecture Icons](https://aws.amazon.com/architecture/icons/) (package release 07/31/2026): square coloured service icons, with the service name in full under each icon.
- Arrows are straight or at right angles, with plain arrowheads. They start and end on the icon edge, never in empty space, and never cross a label. Dashed arrows are read-only calls and logical links.
- AWS group boxes as in the AWS reference diagrams, with the group icon at the top-left corner: AWS Cloud (dark), account (pink), Region (dashed teal), VPC (purple), logical group (dashed grey).
- Numbered black circles beside the arrows mark the main flow. A numbered legend under the diagram explains each step.
- White background, dark text, readable at 100% zoom.
- Each diagram shows the current architecture: AgentCore Runtime and Gateway, six Lambda tools, the cross-account `AcquireKitReadOnlyRole` with the ExternalId from Secrets Manager, the two-hop organization scan, Organizations and Control Tower reads, the KMS-encrypted output bucket, CloudWatch and X-Ray, and Claude Sonnet 4.6 with a Guardrail. Update the diagrams when the CDK stacks change.

## Render

```bash
pip install -e ".[docs]"     # Pillow only. No Graphviz, no Docker.
make diagrams                # renders docs/architecture/sources/*.py to docs/images/*.png and *.svg
make check-diagrams          # fails on non-AWS icons and on curved or diagonal arrows (part of make check)
```

Each diagram is written twice: PNG for the README (GitHub shows it everywhere) and SVG for the docs site (zoom and text search). Commit the Python source and both renderings together.

## How it works

`_kit.py` is a small renderer. Every element has explicit coordinates, so the source routes each arrow itself. That gives true right-angle routing, which Graphviz `splines=ortho` cannot do together with edge labels. `_icons.py` maps short keys (`lambda`, `s3`, ...) to file names in the official AWS icon package.

## Icon terms

The icon files are **not stored in this repository**. `make diagrams` downloads the official package from AWS once (pinned URL and SHA-256 in `_icons.py`) into `~/.cache/acquirekit`, or reads the file named by `AWS_ICONS_ZIP`. The rendered PNG and SVG files contain the icons unaltered, which is the use AWS allows: showing AWS services in architecture diagrams. Use does not imply endorsement by AWS. Do not recolour, crop or redraw icons. See the NOTICE file and the [AWS Trademark Guidelines](https://aws.amazon.com/trademark-guidelines/). If AWS replaces the package at the pinned URL, download the new one from the icon page and update `PACKAGE_URL` and `PACKAGE_SHA256`.

## Files

| Source (`sources/`) | Output (`../images/`) | Shows |
|---|---|---|
| `high_level_architecture.py` | `high-level-architecture` | Operator, Runtime, Gateway, tools, Bedrock, STS, acquired role |
| `readme_architecture.py` | `readme-architecture` | The five modules, the landing-zone check and the accounts they touch |
| `data_flow.py` | `data-flow` | Typed documents passed between modules |
| `iam_trust_model.py` | `iam-trust-model` | Role trust chain and the read-only role's allow and deny |
| `aws_services_map.py` | `aws-services-map` | AWS services each module calls |
| `acquirekit_overall.py` | `acquirekit-overall` | AgentCore Runtime and Gateway, Lambda tools, cross-account read path |
| `module_1_discovery.py` | `module-1-discovery` | Discovery entry points, two-hop role assumption, collectors |

`_kit.py` and `_icons.py` hold the renderer and the icon map. `render_all.py` renders every source.

## Not matched from the AWS reference style

- The reference uses bold group titles. The renderer has one font weight.
- Group icons in the PNG come from the 32 px PNG in the package (the SVG keeps the vector icon).

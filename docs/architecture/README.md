# Architecture Diagrams

**Rule: architecture diagrams use official AWS Architecture Icons only, from source, rendered with `make diagrams`.**

Icons are the [AWS Architecture Icons](https://aws.amazon.com/architecture/icons/), used under AWS's terms for architecture diagrams. The Python [`diagrams`](https://diagrams.mingrammer.com/) package bundles them as `diagrams.aws.*`. Diagram icons are AWS Architecture Icons (attribution in the NOTICE file). Do not use generic, third-party or hand-drawn icons for AWS services.

## Render

```bash
pip install -e ".[docs]"
# Graphviz must be installed: brew install graphviz  |  apt-get install graphviz
make diagrams          # renders docs/architecture/sources/*.py to docs/images/*.png and *.svg
make check-diagrams    # fails if a source uses non-AWS icons (also part of make check)
```

Each diagram is written twice: PNG for the README (GitHub shows it everywhere) and SVG for the docs site (zoom and text search). Commit the Python source and both renderings together.

## Files

| Source (`acquirekit/`) | Output (`../images/`) | Shows |
|---|---|---|
| `high_level_architecture.py` | `high-level-architecture.png` | Operator, parent account, acquired account, role assumption |
| `readme_architecture.py` | `readme-architecture.png` | The five modules, the landing-zone check and the accounts they touch |
| `data_flow.py` | `data-flow.png` | Typed documents passed between modules |
| `iam_trust_model.py` | `iam-trust-model.png` | Role trust chain and the read-only role's allow and deny |
| `aws_services_map.py` | `aws-services-map.png` | AWS services each module calls |
| `acquirekit_overall.py` | `acquirekit-overall.png` | AgentCore Runtime and Gateway, Lambda tools, cross-account read path |
| `module_1_discovery.py` | `module-1-discovery.png` | Discovery entry points, role assumption, collectors |

`_common.py` holds shared colours and the output path. `render_all.py` renders every source.

## Conventions

- Parent account cluster: pink. Acquired account cluster: blue.
- `sts:AssumeRole` edges: red, bold. Read-only API calls: blue, dashed.
- The `diagrams` package has no AgentCore icon, so the AgentCore Runtime and Gateway use the Bedrock icon with a label.

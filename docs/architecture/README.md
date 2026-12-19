# Architecture Diagrams

Drawio (diagrams.net) source files using the standard AWS Architecture Icon set (AWS4 shape library). Open with:

- Web: https://app.diagrams.net (File → Open → choose .drawio)
- Desktop: [drawio-desktop](https://github.com/jgraph/drawio-desktop/releases)
- VS Code / Kiro: [Draw.io Integration](https://marketplace.visualstudio.com/items?itemName=hediet.vscode-drawio) extension renders .drawio files inline

## Files

| File | What it shows |
|------|---------------|
| `acquirekit-overall.drawio` | The full 5-module system: parent account hosting Bedrock AgentCore + 5 Lambda action groups, the `AcquireKitAgentExecutionRole`, and the cross-account read-only flow into the acquired account's services |
| `module-1-discovery.drawio` | Module 1 detail: Bedrock AgentCore + Lambda + CLI as dual entry points into `DiscoveryScanner`, `SessionManager` ↔ STS ↔ `AcquireKitReadOnlyRole`, all per-region/global collectors fanning out to acquired services, and how the resulting JSON + Markdown flow into Modules 2/3/4 |

## Conventions

- Parent account container: pink (#CD2264)
- Acquired account container: blue (#147EBA)
- Cross-account `sts:AssumeRole` arrows: red, solid, bold
- Read-only API call arrows: blue, dashed
- Internal control flow: orange/teal solid
- Downstream module data flow: gray, dashed

## Exporting

To produce PNG/SVG for slides or documents:
1. Open the `.drawio` file
2. File → Export As → PNG (or SVG)
3. Recommended: 2x scale, transparent background, crop to diagram

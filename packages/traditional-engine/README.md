# @omnivigil/traditional-engine

Enterprise web, API, SCA, and infrastructure analysis for OmniVigil.

Reports weaknesses to the **asset owner only**. Does **not** generate or execute exploits. Does **not** send DAST payloads at live hosts.

## Capabilities

- SAST: TypeScript AST + Python/Go/Java walkers; Semgrep/CodeQL adapters
- SCA: embedded OSV/GHSA-style advisories + license policy
- API: OpenAPI auth/IDOR/mass assignment/rate limit; GraphQL introspection/depth
- IaC: Dockerfile, Kubernetes, Terraform (+ Trivy/Checkov)
- DAST/IAST skeleton: Nuclei/ZAP passive; runtime taint hooks
- Business-logic agents + cross-domain web3 ↔ contract correlation

Rule packs live in `src/rules/` (Semgrep YAML, CodeQL queries, Nuclei coverage templates, Checkov-style policies). See [docs/detectors-traditional.md](../../docs/detectors-traditional.md).

## Usage

```ts
import { TraditionalEngine, scanTraditionalSources } from "@omnivigil/traditional-engine";

const result = await scanTraditionalSources([{ path: "src/app.ts", content }]);
```

A control-plane `Scan` with `engine: "traditional"` on web/API/repo/infra assets runs this package via `ScanRunnerService`.

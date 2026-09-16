# Traditional detectors

Owner-only vulnerability intelligence for web applications, APIs, repositories, and infrastructure. Detectors describe **impact and remediation**. They do **not** generate or execute exploits. Live DAST never sends attack payloads at inventoried URLs.

The engine (`@omnivigil/traditional-engine`) combines:

| Stage | What runs | When |
| --- | --- | --- |
| Custom SAST | TypeScript compiler AST + Python/Go/Java structural call-walkers | Source present |
| Semgrep | Custom OmniVigil rules **plus** `p/owasp-top-ten` | `semgrep` on `PATH` |
| CodeQL | Shipped query pack + SARIF adapter (`OMNIVIGIL_CODEQL_SARIF`) | `codeql` on `PATH` / CI SARIF |
| SCA | Embedded OSV/GHSA/Snyk-style DB + license policy | package.json, requirements.txt, go.mod, pom.xml |
| API | OpenAPI 2/3 walk (auth, IDOR, mass assignment, rate limit) | OpenAPI document |
| GraphQL | Introspection + unbounded depth | Apollo/Yoga/SDL |
| IaC | Dockerfile, Kubernetes, Terraform + Trivy/Checkov adapters | Matching files |
| DAST/IAST | Nuclei/ZAP **passive** adapters; IAST taint hooks | Opt-in; never active exploit |
| AI agents | StaticAnalyst, SemanticReasoner, AttackerSimulator, BusinessLogicChecker | After merge |
| Cross-domain | Web3 client ↔ blockchain-engine findings | Same project |

**Confidence (0–100).** Defaults from the catalog. Each additional independent engine at the same location adds 12 points (capped). `evidence.agreement` records who agreed.

## Catalog (CWE / OWASP)

| Detector ID | CWE | OWASP | Default severity | What it finds |
| --- | --- | --- | --- | --- |
| `xss-dom` | CWE-79 | A03 Injection | high | innerHTML / dangerouslySetInnerHTML / HTML send of request data |
| `csrf-missing` | CWE-352 | A01 BAC | medium | Mutating cookie routes without CSRF |
| `ssrf-url` | CWE-918 | A10 SSRF | high | fetch/axios/requests/http.Get of request URLs |
| `open-redirect` | CWE-601 | A01 BAC | medium | Redirect to user input |
| `jwt-misconfiguration` | CWE-347, CWE-327 | A02 Crypto | high | jwt.decode / alg=none |
| `session-fixation` | CWE-384 | A07 Authn | medium | Login without session rotate |
| `insecure-cookie` | CWE-1004, CWE-614 | A05 Misconfig | medium | Auth cookie missing HttpOnly/Secure |
| `cors-wildcard` | CWE-942 | A05 Misconfig | high | `*` origin with credentials |
| `command-injection` | CWE-78 | A03 Injection | critical | exec/spawn/os.system/Runtime.exec |
| `sql-concat` | CWE-89 | A03 Injection | critical | SQL via templates/concatenation |
| `insecure-deserialization` | CWE-502 | A08 Integrity | critical | pickle, yaml.load, ObjectInputStream |
| `eval-code-injection` | CWE-94 | A03 Injection | high | eval / Function / exec |
| `secrets-hardcoded` | CWE-798 | A07 Authn | high | Keys in source or Docker ENV |
| `api-missing-auth` | CWE-306 | A07 Authn | high | OpenAPI mutating ops with no security |
| `api-idor` | CWE-639 | A01 BAC | high | `/{id}` without authorization signal |
| `api-mass-assignment` | CWE-915 | A01 BAC | medium | additionalProperties / role in body |
| `api-missing-rate-limit` | CWE-770 | A04 Design | medium | Login/reset without 429 |
| `graphql-introspection` | CWE-200 | A05 Misconfig | medium | introspection: true |
| `graphql-unbounded-depth` | CWE-770 | A04 Design | medium | No depth/complexity plugin |
| `sca-known-vulnerable` | CWE-1104 | A06 Components | high | Advisory DB + optional OSV/Trivy |
| `sca-license-risk` | CWE-1104 | A06 Components | medium | AGPL/GPL-3/SSPL |
| `dockerfile-root` | CWE-250 | A05 Misconfig | medium | USER root, `:latest`, secrets |
| `k8s-privileged` | CWE-250, CWE-269 | A05 Misconfig | high | privileged / hostNetwork / UID 0 |
| `terraform-public-exposure` | CWE-284, CWE-668 | A05 Misconfig | high | Public ACL / 0.0.0.0/0 |
| `dast-coverage-gap` | — | A05 Misconfig | info | Live DAST not executed (policy) |
| `business-race-condition` | CWE-362 | A04 Design | high | Checkout/pay without idempotency |
| `business-incomplete-state-machine` | CWE-841 | A04 Design | medium | Status skips terminal guards |
| `business-privilege-escalation` | CWE-269 | A01 BAC | high | Client-supplied role/isAdmin |
| `cross-domain-web3-bridge` | CWE-829 | A04 Design | high | Frontend drives a high-risk contract |

## Orchestrator

`POST /v1/scans` with `engine: "traditional"` runs this package on in-scope **web_app**, **api**, **repository**, and **infrastructure** assets. Findings persist on the scan. Contract assets remain the blockchain engine.

The runner loads blockchain findings in the same project so web3 frontends can be correlated with contract weaknesses.

## References

- [OWASP Top 10:2021](https://owasp.org/Top10/)
- [CWE](https://cwe.mitre.org/)
- [OSV](https://osv.dev/)

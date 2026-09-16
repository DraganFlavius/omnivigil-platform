# ADR 0006: Analyzer sandboxing (gVisor / Firecracker patterns)

- Status: Accepted
- Date: 2026-09-16

## Context

Static analyzers, decompilers, and optional runtime hooks (Slither, Semgrep, Heimdall, Nuclei, …) execute untrusted tenant source. A compromised tool or malicious source file must not read control-plane secrets, reach the metadata service, or pivot to other tenants.

## Decision

1. All analyzer subprocesses go through `@omnivigil/sandbox`.
2. Commands are **allowlisted by basename**. Shells (`bash`, `cmd`) are forbidden. Arguments may not contain shell metacharacters. `spawn` is always `shell: false`.
3. Working directories must sit under the sandbox jail (`OMNIVIGIL_SANDBOX_WORKDIR` or `os.tmpdir()`).
4. The process environment is stripped of JWT, database, AWS, and Vault secrets.
5. Isolation backends:
   - `process` — local hardened spawn (development, CI, air-gap without runsc).
   - `gvisor` — `docker run --runtime=runsc --network=none --read-only --cap-drop=ALL`.
   - `firecracker` — `docker run --runtime=firecracker` with the same flags.
6. Production **must not** fall back to `process` unless `OMNIVIGIL_SANDBOX_ALLOW_PROCESS=true` is explicitly set.

Analyzers never generate or execute exploits. Nuclei/ZAP remain import-only.

## Consequences

- Engine `tool-runner` modules no longer call `child_process.spawn` directly.
- Air-gapped installs set `OMNIVIGIL_SKIP_EXTERNAL_TOOLS=true` and/or ship a preloaded `omnivigil/analyzer` image.
- Kubernetes RuntimeClass `runsc` is optional in the Helm chart.

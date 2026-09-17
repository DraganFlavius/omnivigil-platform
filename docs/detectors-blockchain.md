# Blockchain detectors

Owner-only vulnerability intelligence for smart contracts and DeFi protocols. Detectors describe **impact and remediation**. They do **not** generate or execute exploits.

The engine (`@omnivigil/blockchain-engine`) combines:

| Stage | What runs | When |
| --- | --- | --- |
| Custom static | OmniVigil IR detectors (this catalog) | Solidity source present |
| Slither | JSON adapter | `slither` on `PATH` |
| Aderyn | JSON adapter | `aderyn` on `PATH` |
| Mythril | JSON adapter (symbolic) | `myth` on `PATH` |
| Halmos | Presence hook + generated invariants | `halmos` on `PATH` |
| Bytecode / decompile | EVM disassembly (Heimdall if installed) | Source missing |
| On-chain | Owner, pause, mint, blacklist, tax, LP, holders, anomalous txs | RPC snapshot or `rpcUrl` |
| Protocol | Fork fingerprints, call graphs, attack paths | After static |
| Fuzzing hooks | Foundry / Echidna **invariant** stubs | Always (owner-run) |
| AI agents | StaticAnalyst, SemanticReasoner, AttackerSimulator, BusinessLogicChecker | After merge |
| Solana / Move | Anchor and Move **skeletons** | `vm` is `solana` / `sui` / `aptos` |

**Confidence (0–100).** Each finding starts at the detector default, then is capped at **75** when the match comes from the regex/IR-lite parser (not a solc AST). Independent tools (Slither/Aderyn/Mythril) may raise confidence when they agree. `evidence.agreement` and `evidence.engines` record who agreed.

## Limitations

Solidity parsing is regex/IR-lite, not solc AST. Inheritance, modifiers with arguments, and Yul are best-effort. Confidence is capped at 75 for AST-unverified matches. This catalog does not claim to beat Slither without a published benchmark.

**Chains.** First-class EVM: Ethereum (1), Base (8453), Arbitrum (42161), Optimism (10), Polygon (137), BSC (56), Avalanche (43114). Skeletons: Solana (101), Sui (784), Aptos (637).

## Catalog (SWC / CWE / OWASP)

| Detector ID | SWC | CWE | OWASP SC | Default severity | What it finds | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| `reentrancy-cei` | SWC-107 | CWE-841 | SC01-Reentrancy | critical | External call / ETH transfer before storage effects | ETH + token-callback variants; checks whether a guard actually covers the function |
| `reentrancy-cross-function` | SWC-107 | CWE-841 | SC01-Reentrancy | high | Shared storage reachable from an unguarded sibling | Cross-function correlation, not per-function only |
| `reentrancy-readonly` | SWC-107 | CWE-841 | SC01-Reentrancy | high | Views expose mid-call inconsistent state | Read-only reentrancy on vaults/AMMs is routinely missed |
| `access-control-missing` | SWC-105, SWC-106 | CWE-284, CWE-269 | SC02-Access-Control | critical | Public mint / upgrade / owner / funds sinks without auth | Privileged-name + sink list (tax, blacklist, pause, upgrade) |
| `tx-origin-auth` | SWC-115 | CWE-284 | SC02-Access-Control | high | `tx.origin` used to authorize | Still flagged when mixed with `msg.sender` |
| `oracle-manipulation` | — | CWE-337, CWE-330 | SC08-Oracle-Price | high | Spot `getReserves` / stale `latestAnswer` | Freshness, heartbeat, L2 sequencer — not default Slither |
| `flash-loan-vector` | — | CWE-841 | SC08-Oracle-Price | high | Aave/Uniswap/Balancer callbacks + same-tx price | Callback names + spot price in one pass |
| `donation-attack` | — | CWE-682 | SC03-Logic-Errors | high | `balanceOf(this)` as ERC-4626 / vault NAV | First-depositor inflation is absent from default Slither |
| `precision-loss` | SWC-101 | CWE-682 | SC03-Logic-Errors | medium | Division before multiplication in fee/share math | Targets vault/AMM formulas, not solc0.8 overflow |
| `upgradeability-uninitialized` | SWC-118 | CWE-665 | SC02-Access-Control | critical | Open `initialize` / missing `_disableInitializers` | UUPS + `upgradeTo` authorization together |
| `proxy-storage-collision` | — | CWE-1188, CWE-653 | SC02-Access-Control | high | Implementation in slot 0; missing `__gap` | Layout / ERC-1967 vs custom proxies |
| `centralization-risk` | — | CWE-269 | SC02-Access-Control | medium | Aggregated owner mint/pause/upgrade/tax surface | Privilege surface, not isolated `onlyOwner` info notes |
| `rug-pull-pattern` | — | CWE-284, CWE-269 | SC02-Access-Control | high | Uncapped tax, trading switch, blacklist, max-tx | Honeypot/rug heuristics commercial SAST under-index |
| `delegatecall-untrusted` | SWC-112 | CWE-829 | SC05-Unchecked-External-Calls | critical | User-controlled or unauth `delegatecall` | Correlated with missing access control |
| `selfdestruct-reachable` | SWC-106 | CWE-284 | SC02-Access-Control | high | Reachable `selfdestruct` | Treated as logic-contract upgrade risk |
| `unchecked-call-return` | SWC-104 | CWE-252 | SC05-Unchecked-External-Calls | medium | Ignored `.call` / `.send` | Paired with CEI analysis |
| `timestamp-dependence` | SWC-116 | CWE-330 | SC08-Oracle-Price | low | Timestamp as entropy / exclusive settlement | High-signal subset only |
| `bytecode-dangerous-ops` | SWC-106, SWC-112 | CWE-829 | SC05-Unchecked-External-Calls | medium | CALL/DELEGATECALL/SELFDESTRUCT without CALLER | Works when source cannot be compiled |
| `onchain-privilege-surface` | — | CWE-269 | SC02-Access-Control | medium | Owner EOA, pause, mint, blacklist, tax, unlocked LP, concentration, anomalous txs | Chain state — out of scope for Slither/Aderyn/Mythril |
| `fork-vulnerable-pattern` | — | CWE-1104 | SC03-Logic-Errors | high | Uniswap V2 / naive ERC-4626 / Compound-style forks | Fingerprint library for copied DeFi |
| `solana-missing-signer` | — | CWE-284 | SC02-Access-Control | high | Anchor `Accounts` missing `Signer` / `has_one` | EVM tools have zero Solana coverage |
| `move-unconstrained-entry` | — | CWE-284 | SC02-Access-Control | high | Sui/Aptos `public entry fun` without signer/capability | Move Prover still required; this is a skeleton |

## AI agents

| Agent | Role |
| --- | --- |
| **StaticAnalyst** | Clusters related detectors; small confidence bump on family agreement |
| **SemanticReasoner** | Binds findings to vault / AMM / lending / token semantics |
| **AttackerSimulator** | Owner-facing *narratives* and attack-path graphs — never calldata or payloads |
| **BusinessLogicChecker** | First-depositor vault math, unrestricted AMM `skim`, lending+spot-oracle liquidations |

## Orchestrator

`POST /v1/scans` with `engine: "blockchain"` enqueues a scan; the **worker** (`apps/api/src/worker.ts`) runs this package on each in-scope **contract** asset. Findings are persisted on the scan. Traditional-engine scans remain a separate engine family.

`OMNIVIGIL_SCAN_SYNC` is unused (HTTP does not wait or run engines). Set `OMNIVIGIL_SKIP_EXTERNAL_TOOLS=true` to skip spawning Slither/Aderyn/Mythril/Halmos.

## References

- [SWC Registry](https://swcregistry.io/)
- [CWE](https://cwe.mitre.org/)
- [OWASP Smart Contract Top 10](https://owasp.org/www-project-smart-contract-top-10/)

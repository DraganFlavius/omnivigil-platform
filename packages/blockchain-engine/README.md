# @omnivigil/blockchain-engine

Enterprise blockchain / DeFi analysis for OmniVigil.

Reports weaknesses to the **asset owner only**. Does **not** generate or execute exploits.

## Capabilities

- Custom Solidity detectors (reentrancy variants, access control, oracles, flash loans, donation/inflation, precision, upgradeability, proxy layout, centralization, rug-pull patterns)
- Optional Slither, Aderyn, Mythril, Halmos, Heimdall adapters (skipped if binaries are absent)
- EVM bytecode disassembly when source is missing
- On-chain privilege / token-risk snapshot
- Fork fingerprints, call graphs, descriptive attack paths
- Foundry / Echidna **invariant** stubs (owner-run)
- Multi-agent refinement (`runAiAgents`)
- EVM chains first-class; Solana (Anchor) and Move (Sui/Aptos) skeletons

See [docs/detectors-blockchain.md](../../docs/detectors-blockchain.md).

## Usage

```ts
import { BlockchainEngine, scanSoliditySource } from "@omnivigil/blockchain-engine";

const result = await scanSoliditySource(source, "Vault.sol");
// result.findings, result.attackPaths, result.generatedProperties
```

A control-plane `Scan` with `engine: "blockchain"` on a contract asset runs this package via `ScanRunnerService`.

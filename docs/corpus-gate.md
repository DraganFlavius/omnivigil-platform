# Corpus recall gate

This corpus is the regression bar for OmniVigil detectors already in the catalog. It is **not** a Slither benchmark and does **not** claim to beat Slither or cover mainnet.

Locked fixtures live under `packages/blockchain-engine/fixtures/corpus/` (reentrancy, access, defi, public) and `packages/traditional-engine/fixtures/corpus/` (`js/`, `public/`). `expected.json` next to each tree lists every source file. Positives pin detector id plus the Prompt 9–12 fingerprint (public-shape rows add new fingerprints; they do not edit old ones). Negatives `forbid` those ids at high/critical.

**Current score:** 16 + 10 = **26 positives / 26 expected = 100% of THIS corpus.** It is still this corpus, not a Slither benchmark.

CI runs the gate via existing `pnpm test` (`corpus-gate.test.ts` in each engine). No extra workflow.

## Add a case (same PR)

1. Add the `.sol` or `.ts`/`.tsx` fixture (and checked-in solc Standard JSON when blockchain).
2. Add a corpus unit test if the finding is new.
3. Add one `expected.json` row in the **same PR**: `expect` + fingerprint for a positive, or empty `expect` + `forbid` for a negative.
4. Do not rename detector ids. Do not edit existing fingerprint strings to make a test pass.

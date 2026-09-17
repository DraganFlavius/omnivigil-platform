import { snippet } from "../../solidity/text.js";
import { makeFinding, sourceLoc } from "../../findings.js";
import type { AnalysisContext, EngineFindingDraft } from "../../types.js";
import {
  hasAuth,
  hasProvenFreshness,
  hasProvenInitializerLock,
  isExternallyCallable,
  isViewLike,
  usesRawDonationNav,
  usesSpotPriceSource,
} from "../helpers.js";
import { reachableFunctions } from "../../solidity/inheritance.js";

const FLASH_CALLBACKS = new Set([
  "uniswapV2Call",
  "uniswapV3FlashCallback",
  "pancakeCall",
  "onFlashLoan",
  "executeOperation",
  "receiveFlashLoan",
]);

export function detectDeFi(ctx: AnalysisContext): EngineFindingDraft[] {
  const findings: EngineFindingDraft[] = [];
  for (const contract of ctx.contracts) {
    if (contract.kind !== "contract") continue;
    const sourceMasked = contract.functions.map((fn) => fn.maskedBody).join("\n");

    for (const fn of reachableFunctions(contract)) {
      if (!isExternallyCallable(fn)) continue;
      const mutating = !isViewLike(fn);

      const spot = usesSpotPriceSource(fn, contract);
      const fresh = hasProvenFreshness(fn, contract);
      const skipViewOracle = contract.parser === "solc-ast" && isViewLike(fn);
      if (spot && !fresh && !skipViewOracle) {
        findings.push(
          makeFinding({
            detectorId: "oracle-manipulation",
            location: sourceLoc(contract.filePath, fn.startLine, fn.endLine),
            functionName: fn.name,
            snippet: snippet(contract.source, fn.startLine, fn.endLine),
            evidence: {
              contract: contract.name,
              parser: contract.parser,
              priceSources: ["spot-or-latestAnswer"],
            },
            description: `${contract.name}.${fn.name} reads a spot reserve or Chainlink latestAnswer without a freshness/heartbeat (or sequencer-uptime) check. A same-block manipulator or stale round can skew collateral and liquidations.`,
            impact:
              "Inflated collateral or deflated liabilities can drain a vault, lending pool, or AMM-priced mint.",
            recommendation:
              "Use a TWAP or a Chainlink feed with heartbeat, sequencer uptime on L2s, and circuit breakers. Never treat a single-block getReserves() as a fair price.",
          }),
        );
      }

      if (FLASH_CALLBACKS.has(fn.name) || (mutating && usesSpotPriceSource(fn, contract) && /flash/i.test(fn.maskedBody))) {
        findings.push(
          makeFinding({
            detectorId: "flash-loan-vector",
            location: sourceLoc(contract.filePath, fn.startLine, fn.endLine),
            functionName: fn.name,
            snippet: snippet(contract.source, fn.startLine, fn.endLine),
            evidence: { contract: contract.name, parser: contract.parser, callback: fn.name },
            description: `${contract.name}.${fn.name} is a flash-loan callback or combines flash liquidity with spot pricing. Same-transaction reserve distortion can violate protocol invariants.`,
            impact:
              "Flash liquidity can manipulate oracles, inflate shares, or bypass solvency checks that only hold across separate transactions.",
            recommendation:
              "Price from a manipulation-resistant oracle, snapshot reserves before flash callbacks, and enforce post-callback invariants (solvency, k, share supply). Do not execute attacker-supplied arbitrary calls inside the callback.",
          }),
        );
      }

      const donationNav = usesRawDonationNav(fn, contract);
      const shareMath =
        /\b(totalSupply|convertToShares|previewDeposit|shares)\b/.test(fn.maskedBody) || ctx.protocol === "vault";
      if (donationNav && shareMath) {
        findings.push(
          makeFinding({
            detectorId: "donation-attack",
            location: sourceLoc(contract.filePath, fn.startLine, fn.endLine),
            functionName: fn.name,
            snippet: snippet(contract.source, fn.startLine, fn.endLine),
            evidence: { contract: contract.name, parser: contract.parser },
            description: `${contract.name}.${fn.name} values the vault from token.balanceOf(this) or address(this).balance. An attacker can donate tokens to inflate the exchange rate (classic ERC-4626 inflation / first-depositor attack).`,
            impact:
              "The first depositor or a donor can steal subsequent deposits by skewing shares against raw balances.",
            recommendation:
              "Track assets with internal accounting, not raw balances. Use a virtual offset / dead shares, and reject donations as the source of truth for totalAssets().",
          }),
        );
      }

      if (
        /\/[^\n;]{0,80}\*/.test(fn.maskedBody) ||
        /\b\w+\s*\/\s*\w+\s*\*\s*\w+/.test(fn.maskedBody)
      ) {
        findings.push(
          makeFinding({
            detectorId: "precision-loss",
            location: sourceLoc(contract.filePath, fn.startLine, fn.endLine),
            functionName: fn.name,
            snippet: snippet(contract.source, fn.startLine, fn.endLine),
            evidence: { contract: contract.name },
            description: `${contract.name}.${fn.name} multiplies after dividing. Intermediate truncation can zero-out fees, shares, or exchange rates at low amounts.`,
            impact: "Attackers or integrators can round against the protocol and siphon value over many operations.",
            recommendation:
              "Multiply before dividing, use mulDiv with rounding direction, and add invariants for dust amounts. Prefer OpenZeppelin Math.mulDiv.",
          }),
        );
      }

      const taxSetter = /set(Tax|Fee|LiquidityFee|BurnFee)/i.test(fn.name);
      if (taxSetter && mutating && !/\b(<=|<)\s*(10|15|20|25|30|50)\b/.test(fn.maskedBody)) {
        findings.push(
          makeFinding({
            detectorId: "rug-pull-pattern",
            location: sourceLoc(contract.filePath, fn.startLine, fn.endLine),
            functionName: fn.name,
            snippet: snippet(contract.source, fn.startLine, fn.endLine),
            evidence: { contract: contract.name, pattern: "uncapped-tax" },
            description: `${contract.name}.${fn.name} can change tax/fee without a hard cap. Combined with owner mint, blacklist, or trading switches this is a rug/honeypot pattern.`,
            impact: "The privileged key can set a 100% fee or freeze transfers after attracting liquidity.",
            recommendation:
              "Cap fees in code, lock LP, revoke mint, and transfer ownership to a timelock. Disclose remaining admin powers to holders.",
          }),
        );
      }

      if (
        mutating &&
        (/enableTrading|setTrading|blacklist|addToBlacklist|setMaxTx/i.test(fn.name) ||
          (/_transfer|_update/.test(fn.name) && /tradingOpen|tradingEnabled|inSwap/.test(fn.maskedBody)))
      ) {
        if (/enableTrading|setTrading|blacklist|setMaxTx|_transfer|_update/.test(fn.name)) {
          findings.push(
            makeFinding({
              detectorId: "rug-pull-pattern",
              location: sourceLoc(contract.filePath, fn.startLine, fn.endLine),
              functionName: fn.name,
              snippet: snippet(contract.source, fn.startLine, fn.endLine),
              evidence: { contract: contract.name, pattern: "trading-switch-or-blacklist" },
              title: "Trading switch / blacklist / max-tx admin pattern",
              description: `${contract.name}.${fn.name} implements a trading gate, blacklist, or max-tx control typical of honeypot and rug-pull tokens.`,
            }),
          );
        }
      }
    }

    const initialize = reachableFunctions(contract).find(
      (fn) => fn.name === "initialize" || fn.name === "init",
    );
    if (initialize && isExternallyCallable(initialize) && !hasProvenInitializerLock(initialize, contract)) {
      findings.push(
        makeFinding({
          detectorId: "upgradeability-uninitialized",
          location: sourceLoc(contract.filePath, initialize.startLine, initialize.endLine),
          functionName: initialize.name,
          snippet: snippet(contract.source, initialize.startLine, initialize.endLine),
          evidence: { contract: contract.name, parser: contract.parser },
          description: `${contract.name}.${initialize.name} is externally callable without a proven initializer lock (initialized write or disableInitializers). Anyone may take over implementation or proxy admin storage.`,
          recommendation:
            "Use Initializable, call _disableInitializers() in the implementation constructor, and restrict upgradeTo to a timelocked owner.",
        }),
      );
    } else if (
      contract.usesUups &&
      !/_disableInitializers/.test(sourceMasked + contract.source)
    ) {
      findings.push(
        makeFinding({
          detectorId: "upgradeability-uninitialized",
          location: sourceLoc(contract.filePath, contract.startLine, contract.startLine + 3),
          evidence: { contract: contract.name, parser: contract.parser, pattern: "uups-missing-disable" },
          description: `${contract.name} inherits UUPS but never disables initializers on the implementation. The logic contract can be initialized and selfdestructed.`,
        }),
      );
    }

    const upgrade = reachableFunctions(contract).find((fn) => /upgradeTo/.test(fn.name));
    if (upgrade && isExternallyCallable(upgrade) && !hasAuth(upgrade, contract)) {
      findings.push(
        makeFinding({
          detectorId: "upgradeability-uninitialized",
          location: sourceLoc(contract.filePath, upgrade.startLine, upgrade.endLine),
          functionName: upgrade.name,
          title: "Unauthorized upgradeTo",
          evidence: { contract: contract.name, parser: contract.parser },
          description: `${contract.name}.${upgrade.name} can replace implementation without authorization.`,
        }),
      );
    }

    const looksProxy =
      contract.functions.some((fn) => fn.kind === "fallback" && /delegatecall/.test(fn.maskedBody)) ||
      /EIP1967|ERC1967|_implementation/.test(contract.source);
    const usesSlot0Impl = /sload\s*\(\s*0\s*\)|implementation\s*=/.test(contract.source);
    const hasGap = /__gap/.test(contract.source);
    const upgradeableBase = contract.usesInitializable || contract.usesUups;
    if (looksProxy && usesSlot0Impl) {
      findings.push(
        makeFinding({
          detectorId: "proxy-storage-collision",
          location: sourceLoc(contract.filePath, contract.startLine, contract.startLine + 8),
          evidence: { contract: contract.name, pattern: "slot-0-implementation" },
          description: `${contract.name} appears to store proxy metadata in slot 0, colliding with Ownable/state layout of typical logic contracts.`,
          recommendation:
            "Use canonical ERC-1967 slots for implementation and admin. Never put implementation at storage slot 0.",
        }),
      );
    } else if (upgradeableBase && !hasGap && contract.stateVariables.length > 0) {
      findings.push(
        makeFinding({
          detectorId: "proxy-storage-collision",
          location: sourceLoc(contract.filePath, contract.startLine, contract.startLine + 8),
          evidence: { contract: contract.name, pattern: "missing-gap" },
          severity: "medium",
          description: `${contract.name} is upgradeable and declares storage without a reserved __gap. Future inheritance changes can collide with child storage.`,
          recommendation:
            "Add uint256[50] private __gap on base contracts and follow OpenZeppelin upgradeable storage rules.",
        }),
      );
    }
  }
  return findings;
}

export function detectMisc(ctx: AnalysisContext): EngineFindingDraft[] {
  const findings: EngineFindingDraft[] = [];
  for (const contract of ctx.contracts) {
    for (const fn of contract.functions) {
      if (!isExternallyCallable(fn)) continue;
      const ignoredCall =
        /(?<![A-Za-z0-9_])(?:\(bool\s+\w+\s*,?[^)]*\)\s*)?\w*\.call(?:\{[^}]*\})?\s*\([^;]*\)\s*;/.test(
          fn.body,
        ) && !/\b(require|if)\s*\(\s*(ok|success)/.test(fn.maskedBody);
      const sendIgnored = /\.send\s*\(/.test(fn.maskedBody) && !/\brequire\s*\(/.test(fn.maskedBody);
      if ((ignoredCall || sendIgnored) && !isViewLike(fn)) {
        findings.push(
          makeFinding({
            detectorId: "unchecked-call-return",
            location: sourceLoc(contract.filePath, fn.startLine, fn.endLine),
            functionName: fn.name,
            snippet: snippet(contract.source, fn.startLine, fn.endLine),
            evidence: { contract: contract.name },
          }),
        );
      }
      if (
        /\b(block\.timestamp|now)\b/.test(fn.maskedBody) &&
        /\b(random|lottery|win|keccak256\s*\(\s*abi\.encodePacked\s*\(.*block\.timestamp)/.test(
          fn.maskedBody,
        )
      ) {
        findings.push(
          makeFinding({
            detectorId: "timestamp-dependence",
            location: sourceLoc(contract.filePath, fn.startLine, fn.endLine),
            functionName: fn.name,
            snippet: snippet(contract.source, fn.startLine, fn.endLine),
            evidence: { contract: contract.name },
          }),
        );
      }
    }
  }
  return findings;
}

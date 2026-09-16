# @omnivigil/ai-agents

AI-assisted triage, grouping, and owner-facing narratives.

Agents (StaticAnalyst, SemanticReasoner, AttackerSimulator, BusinessLogicChecker) run inside:

- `@omnivigil/blockchain-engine`
- `@omnivigil/traditional-engine`

Orchestrator refinement agents (ConfidenceAdjuster, FalsePositiveFilter, RemediationDrafter, BusinessImpactContextualizer) run after cross-engine correlation.

Agents must not generate or execute exploits. Patch sketches are defensive only.

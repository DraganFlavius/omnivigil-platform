import { ETHICAL_CONSTRAINTS } from "@omnivigil/core";
import { SpanStatusCode, trace } from "@opentelemetry/api";
import { AttackerSimulator, BusinessLogicChecker, SemanticReasoner, StaticAnalyst, type AgentPayload } from "./agents.js";
import { emitAudit, type AuditSink } from "./audit.js";
import { budgetedContext, chunkSources, estimateTokens } from "./chunk.js";
import { loadAiEngineConfig, type AiEngineConfig } from "./config.js";
import { scrubSources, scrubUnknown } from "./dlp.js";
import { clusterKeyFor, withKeys } from "./keys.js";
import { applyRemediation, applySemantic } from "./mapping.js";
import { createLLMProvider } from "./provider.js";
import type {
  AgentAuditEvent,
  LLMProvider,
  PipelinePhase,
  RawFinding,
  RefinedAttackPath,
  RefinedFinding,
  RefinementResult,
  ScanTask,
} from "./types.js";

const tracer = trace.getTracer("omnivigil-ai-engine", "0.1.0");

const NEXT_PHASE: Record<Exclude<PipelinePhase, "done">, PipelinePhase> = {
  preprocess: "static_analyst",
  static_analyst: "semantic_reasoner",
  semantic_reasoner: "attacker_simulator",
  attacker_simulator: "remediation",
  remediation: "map",
  map: "done",
};

export interface RefinementPipelineOptions {
  provider?: LLMProvider;
  config?: Partial<AiEngineConfig>;
  onAudit?: AuditSink;
  now?: () => Date;
}

export class RefinementPipeline {
  private readonly config: AiEngineConfig;
  private readonly provider: LLMProvider;
  private readonly onAudit?: AuditSink;
  private readonly now: () => Date;

  constructor(options: RefinementPipelineOptions = {}) {
    const loaded = loadAiEngineConfig();
    this.config = { ...loaded, ...options.config };
    this.provider = options.provider ?? createLLMProvider(this.config);
    this.onAudit = options.onAudit;
    this.now = options.now ?? (() => new Date());
  }

  async run(task: ScanTask): Promise<RefinementResult> {
    return tracer.startActiveSpan("omnivigil.ai.pipeline", async (span) => {
      const audit: AgentAuditEvent[] = [];
      const sink: AuditSink = (event) => {
        audit.push(event);
        this.onAudit?.(event);
      };
      const walk = (current: PipelinePhase, visited: PipelinePhase[]): PipelinePhase[] => {
        visited.push(current);
        if (current === "done") return visited;
        return walk(NEXT_PHASE[current], visited);
      };

      try {
        const keyed = withKeys(task.findings);
        const scrubbedFindings = scrubUnknown(keyed) as Array<RawFinding & { key: string }>;
        const sourceScrub = scrubSources(task.sources);
        const doc = typeof task.documentation === "string" ? String(scrubUnknown(task.documentation)) : "";
        const chunks = chunkSources(sourceScrub.sources, { maxTokens: Math.floor(this.config.maxInputTokens / 3) });
        const contextExcerpt = budgetedContext(chunks, this.config.maxInputTokens);

        emitAudit(sink, {
          at: this.now().toISOString(),
          scanId: task.scanId,
          agent: "StaticAnalyst",
          decision: "preprocess",
          reasoning: `DLP redacted ${sourceScrub.redactions} secret/PII span(s); ${chunks.length} source chunk(s); context tokens≈${estimateTokens(contextExcerpt)}. Ethical: owner-only, generateExploits=${ETHICAL_CONSTRAINTS.generateExploits}.`,
          tokensIn: 0,
          tokensOut: 0,
          model: this.provider.name,
          provider: this.provider.name,
        });

        const ctx = { scanId: task.scanId, provider: this.provider, onAudit: sink, now: this.now };
        let working = scrubbedFindings;
        const dropped: Array<{ key: string; reason: string }> = [];
        const clusterByMember = new Map<string, string>();
        let tokensIn = 0;
        let tokensOut = 0;

        const analystPayload: AgentPayload = { findings: working, documentation: doc, contextExcerpt };
        const analyst = await new StaticAnalyst(ctx).run(analystPayload);
        tokensIn += analyst.usage.tokensIn;
        tokensOut += analyst.usage.tokensOut;
        const dropKeys = new Set(analyst.value.drop.map((item) => item.key));
        for (const item of analyst.value.drop) dropped.push({ key: item.key, reason: item.reason });
        for (const cluster of analyst.value.clusters) {
          for (const member of cluster.memberKeys) clusterByMember.set(member, cluster.key);
        }
        working = working.filter((finding) => !dropKeys.has(finding.key));

        const semantic = await new SemanticReasoner(ctx).run({
          findings: working,
          documentation: doc,
          contextExcerpt,
        });
        tokensIn += semantic.usage.tokensIn;
        tokensOut += semantic.usage.tokensOut;
        const semanticByKey = new Map(semantic.value.assessments.map((item) => [item.key, item]));

        const reachable = working.filter((finding) => semanticByKey.get(finding.key)?.falsePositive !== true);
        const simulator = await new AttackerSimulator(ctx).run({
          findings: reachable,
          documentation: doc,
          contextExcerpt,
        });
        tokensIn += simulator.usage.tokensIn;
        tokensOut += simulator.usage.tokensOut;

        const remediation = await new BusinessLogicChecker(ctx).run({
          findings: working,
          documentation: doc,
          contextExcerpt,
        });
        tokensIn += remediation.usage.tokensIn;
        tokensOut += remediation.usage.tokensOut;
        const remByKey = new Map(remediation.value.remediations.map((item) => [item.key, item]));

        const edgesByFinding = new Map<string, RefinedAttackPath["edges"]>();
        const attackPaths: RefinedAttackPath[] = simulator.value.paths.map((path) => {
          for (const key of path.findingKeys) {
            const existing = edgesByFinding.get(key) ?? [];
            edgesByFinding.set(key, [...existing, ...path.edges]);
          }
          return {
            title: path.title,
            description: `${path.description} Owner-only narrative; no exploit is generated.`,
            severity: path.severity,
            findingKeys: path.findingKeys,
            nodes: path.nodes,
            edges: path.edges,
          };
        });

        const findings: RefinedFinding[] = working.map((finding) => {
          const assessment = semanticByKey.get(finding.key);
          const rem = remByKey.get(finding.key);
          const semanticFields = applySemantic(
            finding,
            assessment?.confidenceScore ?? finding.confidence / 100,
            assessment?.falsePositive ?? false,
            assessment?.reasoning ?? "No semantic assessment; retained scanner confidence.",
          );
          const remFields = applyRemediation(rem?.patchSnippet ?? null, rem?.ownerSteps ?? [finding.recommendation]);
          if (semanticFields.disposition === "false_positive") {
            emitAudit(sink, {
              at: this.now().toISOString(),
              scanId: task.scanId,
              agent: "SemanticReasoner",
              decision: "false_positive",
              findingKey: finding.key,
              reasoning: semanticFields.reasoning,
              tokensIn: 0,
              tokensOut: 0,
              model: this.provider.name,
              provider: this.provider.name,
            });
          }
          return {
            ...finding,
            key: finding.key,
            ...semanticFields,
            ...remFields,
            attackPathEdges: edgesByFinding.get(finding.key) ?? [],
            clusterKey: clusterByMember.get(finding.key) ?? clusterKeyFor(finding),
          };
        });

        span.setStatus({ code: SpanStatusCode.OK });
        span.setAttribute("omnivigil.ai.findings", findings.length);
        span.setAttribute("omnivigil.ai.dropped", dropped.length);
        span.setAttribute("omnivigil.ethical.no_exploits", true);

        return {
          scanId: task.scanId,
          findings,
          dropped,
          attackPaths,
          audit,
          tokensIn,
          tokensOut,
          phases: walk("preprocess", []),
        };
      } catch (error: unknown) {
        if (error instanceof Error) span.recordException(error);
        span.setStatus({
          code: SpanStatusCode.ERROR,
          message: error instanceof Error ? error.message : String(error),
        });
        throw error;
      } finally {
        span.end();
      }
    });
  }
}

export function createRefinementPipeline(options?: RefinementPipelineOptions): RefinementPipeline {
  return new RefinementPipeline(options);
}

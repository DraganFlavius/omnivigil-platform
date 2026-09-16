import { refineFinding } from "@omnivigil/ai-agents";
import { ETHICAL_CONSTRAINTS, type WorkflowStage, type WorkflowStageReport } from "@omnivigil/core";
import { correlate, type NormalizedFinding } from "@omnivigil/correlation";
import { mapFinding } from "@omnivigil/compliance";
import { WorkerPool, scanPriority } from "@omnivigil/platform";
import { compileReport } from "@omnivigil/reporting";
import type { DetectorPrior } from "@omnivigil/feedback";
import { ingest } from "./ingest.js";
import { withSpan } from "./tracing.js";
import type { EngineJobResult, WorkflowInput, WorkflowOutput } from "./types.js";

function timed(): { done: (status: WorkflowStageReport["status"], detail?: string) => WorkflowStageReport } {
  const start = Date.now();
  return {
    done: (status, detail) => ({ status, durationMs: Date.now() - start, detail }),
  };
}

function toNormalized(job: EngineJobResult): NormalizedFinding[] {
  const env =
    job.asset.type === "web_app" &&
    job.asset.config &&
    typeof job.asset.config === "object" &&
    "environment" in job.asset.config
      ? (job.asset.config as { environment?: NormalizedFinding["environment"] }).environment
      : undefined;
  return job.findings.map((draft) => ({
    detectorId: draft.detectorId,
    engine: job.engine,
    engines: draft.engines ?? [job.engine],
    title: draft.title,
    description: draft.description,
    severity: draft.severity,
    confidence: draft.confidence,
    cweIds: draft.cweIds,
    swcIds: draft.swcIds,
    owaspCategories: draft.owaspCategories,
    location: draft.location,
    impact: draft.impact,
    recommendation: draft.recommendation,
    references: draft.references,
    evidence: { ...draft.evidence, ethical: ETHICAL_CONSTRAINTS },
    falsePositiveProbability: draft.falsePositiveProbability,
    assetId: job.asset.id,
    assetName: job.asset.name,
    assetType: job.asset.type,
    environment: env,
  }));
}

function priorsMap(
  priors: WorkflowInput["detectorPriors"],
): Map<string, DetectorPrior> | undefined {
  if (!priors) return undefined;
  if (priors instanceof Map) return priors;
  return new Map(priors.map((p) => [p.detectorId, p]));
}

function assetWeight(asset: EngineJobResult["asset"]): number {
  const config = asset.config as { criticality?: number; environment?: string };
  if (typeof config.criticality === "number") return config.criticality;
  if (asset.type === "contract") return 9;
  if (asset.type === "web_app" || asset.type === "api") return 8;
  return 5;
}

export async function runWorkflow(input: WorkflowInput): Promise<WorkflowOutput> {
  return withSpan("omnivigil.workflow", async () => {
    const stages: Partial<Record<WorkflowStage, WorkflowStageReport>> = {};

    const tIngest = timed();
    const targets = await withSpan("omnivigil.workflow.ingest", () => ingest(input.engine, input.assets));
    stages.ingest = tIngest.done(
      "completed",
      `${targets.blockchain.length} contract, ${targets.traditional.length} traditional`,
    );

  const tEngines = timed();
  const jobs: Array<{ id: string; priority: number; run: () => Promise<EngineJobResult> }> = [];
  if (input.engine === "blockchain" || input.engine === "orchestrated") {
    for (const asset of targets.blockchain) {
      jobs.push({
        id: `blockchain:${asset.id}`,
        priority: scanPriority(assetWeight(asset), 8),
        run: () => input.scanBlockchain(asset),
      });
    }
  }
  if (input.engine === "traditional" || input.engine === "orchestrated") {
    for (const asset of targets.traditional) {
      jobs.push({
        id: `traditional:${asset.id}`,
        priority: scanPriority(assetWeight(asset), 5),
        run: () => input.scanTraditional(asset),
      });
    }
  }
  const pool = new WorkerPool(input.workerConcurrency ?? Number(process.env.OMNIVIGIL_WORKER_CONCURRENCY ?? 4));
  const settled = await withSpan("omnivigil.workflow.engines", () => pool.runAll(jobs));
  const results: EngineJobResult[] = [];
  const failures: string[] = [];
  for (const item of settled) {
    if (item.status === "fulfilled" && item.value) results.push(item.value);
    else failures.push(item.reason ?? item.id);
  }
  if (results.length === 0) {
    stages.engines = tEngines.done("failed", failures.join("; ") || "no engine results");
    throw new Error(failures.join("; ") || "all engine jobs failed");
  }
  stages.engines = tEngines.done("completed", `${results.length} job(s)${failures.length ? `; ${failures.length} failed` : ""}`);

  const tDedup = timed();
  const normalized = results.flatMap(toNormalized);
  const enginePaths = results.flatMap((r) => r.attackPaths);
  const priors = priorsMap(input.detectorPriors);
  const agents: WorkflowOutput["observability"]["agents"] = [];
  let aiTokens = 0;
  const tRefine = timed();
  const correlation = await withSpan("omnivigil.workflow.correlate", async () =>
    correlate(normalized, {
      enginePaths,
      refine: (finding) => {
        const started = Date.now();
        const refined = refineFinding(finding, priors);
        const durationSec = (Date.now() - started) / 1000;
        aiTokens += refined.tokensEstimate;
        for (const name of refined.notes) {
          const share = refined.notes.length > 0 ? 1 / refined.notes.length : 1;
          agents.push({
            name,
            tokens: Math.max(1, Math.round(refined.tokensEstimate * share)),
            durationSec: durationSec * share,
          });
        }
        return refined;
      },
    }),
  );
  stages.deduplicate = tDedup.done("completed", `${correlation.findings.length} findings, ${correlation.clusters.length} clusters`);
  stages.ai_refine = tRefine.done("completed", `${aiTokens} estimated tokens; ConfidenceAdjuster+RemediationDrafter+FeedbackPriors`);

  const tGraph = timed();
  stages.attack_graph = tGraph.done("completed", `${correlation.attackPaths.length} narratives`);

  const tCompliance = timed();
  const findings = correlation.findings.map((finding) => ({
    ...finding,
    complianceMappings: mapFinding(finding),
  }));
  correlation.findings = findings;
  stages.compliance = tCompliance.done("completed", `${findings.reduce((n, f) => n + (f.complianceMappings?.length ?? 0), 0)} control links`);

  const tReport = timed();
  const report = compileReport(
    {
      title: `OmniVigil assessment — ${input.projectName}`,
      tenantName: input.tenantName,
      projectName: input.projectName,
      generatedAt: new Date(),
      findings,
      clusters: correlation.clusters,
      attackPaths: correlation.attackPaths,
      timeline: Object.entries(stages).map(([stage, report]) => ({
        stage,
        status: report.status,
        durationMs: report.durationMs,
        detail: report.detail,
      })),
    },
    "markdown",
  );
  stages.report = tReport.done("completed", report.format);

    return {
      stages,
      correlation,
      report,
      findings,
      attackPaths: correlation.attackPaths,
      observability: {
        aiTokens,
        aiDurationMs: stages.ai_refine?.durationMs ?? 0,
        agents,
      },
    };
  });
}

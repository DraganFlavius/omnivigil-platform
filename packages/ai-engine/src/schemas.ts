import { SEVERITIES } from "@omnivigil/core";
import { z } from "zod";
import { AGENT_NAMES, AI_PROVIDERS } from "./types.js";

export const agentNameSchema = z.enum(AGENT_NAMES);
export const aiProviderSchema = z.enum(AI_PROVIDERS);
export const severitySchema = z.enum(SEVERITIES);
export const findingKeySchema = z.string().min(1).max(512);

export const staticAnalystOutputSchema = z.object({
  clusters: z
    .array(
      z.object({
        key: z.string().min(1).max(256),
        memberKeys: z.array(findingKeySchema).min(1).max(80),
        representativeKey: findingKeySchema,
        reason: z.string().min(1).max(2000),
      }),
    )
    .max(80),
  drop: z
    .array(
      z.object({
        key: findingKeySchema,
        reason: z.string().min(1).max(2000),
        category: z.enum(["duplicate", "informational_noise", "out_of_scope"]),
      }),
    )
    .max(80),
});

export const semanticReasonerOutputSchema = z.object({
  assessments: z
    .array(
      z.object({
        key: findingKeySchema,
        reachable: z.boolean(),
        confidenceScore: z.number().min(0).max(1),
        falsePositive: z.boolean(),
        reasoning: z.string().min(1).max(4000),
        protectedBy: z.array(z.string().max(200)).max(20).default([]),
      }),
    )
    .max(200),
});

export const attackPathNodeSchema = z.object({
  id: z.string().min(1).max(128),
  label: z.string().min(1).max(256),
  assetId: z.string().max(128).optional(),
  findingId: z.string().max(128).optional(),
});

export const attackPathEdgeSchema = z.object({
  from: z.string().min(1).max(128),
  to: z.string().min(1).max(128),
  label: z.string().max(256).optional(),
});

export const attackerSimulatorOutputSchema = z.object({
  paths: z
    .array(
      z.object({
        title: z.string().min(1).max(256),
        description: z.string().min(1).max(4000),
        severity: severitySchema,
        findingKeys: z.array(findingKeySchema).min(1).max(24),
        nodes: z.array(attackPathNodeSchema).min(2).max(24),
        edges: z.array(attackPathEdgeSchema).min(1).max(48),
      }),
    )
    .max(24),
});

export const remediationOutputSchema = z.object({
  remediations: z
    .array(
      z.object({
        key: findingKeySchema,
        criticality: z.number().int().min(1).max(10),
        ownerSteps: z.array(z.string().min(1).max(500)).min(1).max(12),
        patchSnippet: z.string().max(20_000).nullable(),
        unifiedDiff: z.boolean(),
        reasoning: z.string().min(1).max(4000),
      }),
    )
    .max(200),
});

export type StaticAnalystOutput = z.infer<typeof staticAnalystOutputSchema>;
export type SemanticReasonerOutput = z.infer<typeof semanticReasonerOutputSchema>;
export type AttackerSimulatorOutput = z.infer<typeof attackerSimulatorOutputSchema>;
export type RemediationOutput = z.infer<typeof remediationOutputSchema>;
export type AttackPathEdge = z.infer<typeof attackPathEdgeSchema>;

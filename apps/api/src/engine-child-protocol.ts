import { z } from "zod";
import { findingLocationSchema, SEVERITIES } from "@omnivigil/core";

export const engineChildDraftSchema = z.object({
  detectorId: z.string().min(1).max(120),
  title: z.string().min(1).max(240),
  description: z.string().min(1).max(20_000),
  severity: z.enum(SEVERITIES),
  confidence: z.number().int().min(0).max(100),
  cweIds: z.array(z.string()).max(32),
  swcIds: z.array(z.string()).max(32),
  owaspCategories: z.array(z.string()).max(32),
  location: findingLocationSchema,
  impact: z.string().min(1).max(10_000),
  recommendation: z.string().min(1).max(10_000),
  references: z.array(z.string()).max(32),
  evidence: z.record(z.unknown()),
  falsePositiveProbability: z.number().int().min(0).max(100),
  engines: z.array(z.string().max(64)).max(16).optional(),
});

export const engineChildPathSchema = z.object({
  title: z.string().min(1).max(240),
  description: z.string().min(1).max(10_000),
  severity: z.enum(SEVERITIES),
  detectorIds: z.array(z.string()).max(32),
  nodes: z.array(z.object({ id: z.string(), label: z.string(), assetId: z.string().optional() })).max(64),
  edges: z.array(z.object({ from: z.string(), to: z.string(), label: z.string().optional() })).max(128),
});

export const engineChildOutputSchema = z.object({
  findings: z.array(engineChildDraftSchema).max(500),
  attackPaths: z.array(engineChildPathSchema).max(100),
});

export const engineChildJobSchema = z.object({
  tenantId: z.string().uuid(),
  scanId: z.string().uuid(),
  engine: z.enum(["blockchain", "traditional"]),
  asset: z.object({
    id: z.string().uuid(),
    tenantId: z.string().uuid(),
    projectId: z.string().uuid(),
    name: z.string().min(1).max(240),
    type: z.enum(["contract", "web_app", "api", "repository", "infrastructure"]),
    config: z.record(z.unknown()),
    chainId: z.number().int().positive().nullable().optional(),
    address: z.string().nullable().optional(),
  }),
  rpcUrl: z.string().max(2048).nullable().optional(),
  /** sha256 of allowlisted eth_getCode result; hash only — never full bytecode in webhooks. */
  bytecodeHash: z.string().regex(/^[a-f0-9]{64}$/).nullable().optional(),
  relatedContracts: z
    .array(
      z.object({
        name: z.string(),
        address: z.string(),
        chainId: z.number().int(),
      }),
    )
    .max(25)
    .optional(),
  relatedBlockchainFindings: z
    .array(
      z.object({
        title: z.string(),
        severity: z.enum(SEVERITIES),
        detectorId: z.string().optional(),
        assetName: z.string(),
      }),
    )
    .max(40)
    .optional(),
  outputPath: z.string().min(1).max(8_000),
});

export type EngineChildJob = z.infer<typeof engineChildJobSchema>;
export type EngineChildOutput = z.infer<typeof engineChildOutputSchema>;

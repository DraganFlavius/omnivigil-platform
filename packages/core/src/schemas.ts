import { z } from "zod";
import { MAX_CONFIDENCE, MIN_CONFIDENCE } from "./constants.js";
import {
  ASSET_TYPES,
  COMPLIANCE_FRAMEWORKS,
  CONTRACT_VMS,
  DESTINATION_TYPES,
  FEEDBACK_DECISIONS,
  FINDING_ENGINES,
  FINDING_STATUSES,
  PROJECT_STATUSES,
  REMEDIATION_STATUSES,
  REPORT_FORMATS,
  REPORT_STATUSES,
  SCAN_ENGINES,
  SCAN_PROFILES,
  SCAN_STATUSES,
  SEVERITIES,
  SSO_PROVIDERS,
  INVITE_ROLES,
  TENANT_STATUSES,
  USER_ROLES,
  WATCH_CADENCES,
  WORKFLOW_TRIGGERS,
} from "./enums.js";
import { checksumAddress, isEvmAddress } from "./evm-address.js";
import { assertOwnerWebhookUrl, assertPublicHttpUrl, assertRepositoryUrl, sanitizeSourceMap } from "./input-guard.js";
import { PERMISSIONS } from "./rbac.js";

export const uuidSchema = z.string().uuid();

export const slugSchema = z
  .string()
  .min(3)
  .max(63)
  .regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/, "slug must be lowercase kebab-case");

export const confidenceSchema = z
  .number()
  .int()
  .min(MIN_CONFIDENCE)
  .max(MAX_CONFIDENCE);

export const evmAddressSchema = z
  .string()
  .regex(/^0x[a-fA-F0-9]{40}$/, "must be a 20-byte 0x-prefixed address");

export const functionSelectorSchema = z
  .string()
  .regex(/^0x[a-fA-F0-9]{8}$/, "must be a 4-byte 0x-prefixed selector");

const httpUrlSchema = z.string().max(2048).superRefine((value, ctx) => {
  try {
    assertPublicHttpUrl(value);
  } catch (error) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      message: error instanceof Error ? error.message : "invalid url",
    });
  }
});

const repositoryUrlSchema = z.string().max(2048).superRefine((value, ctx) => {
  try {
    assertRepositoryUrl(value);
  } catch (error) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      message: error instanceof Error ? error.message : "invalid repository url",
    });
  }
});

export const sourceLocationSchema = z.object({
  kind: z.literal("source"),
  filePath: z.string().min(1).max(1024).refine((p) => !p.includes("..") && !p.startsWith("/")),
  startLine: z.number().int().positive(),
  endLine: z.number().int().positive(),
});

export const contractLocationSchema = z.object({
  kind: z.literal("contract"),
  chainId: z.number().int().positive(),
  address: evmAddressSchema,
  functionSelector: functionSelectorSchema.optional(),
});

export const findingLocationSchema = z
  .discriminatedUnion("kind", [sourceLocationSchema, contractLocationSchema])
  .superRefine((loc, ctx) => {
    if (loc.kind === "source" && loc.endLine < loc.startLine) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "endLine must be greater than or equal to startLine",
        path: ["endLine"],
      });
    }
  });

export const contractVmSchema = z.enum(CONTRACT_VMS);

const hexBytecodeSchema = z
  .string()
  .max(8_000_000)
  .regex(/^(0x)?[a-fA-F0-9]*$/, "bytecode must be hex");

export const contractAssetConfigSchema = z
  .object({
    chainId: z.number().int().positive(),
    address: z.string().trim().min(1).max(128),
    compiler: z.string().max(64).optional(),
    sourceLocator: httpUrlSchema.optional(),
    sources: z
      .record(z.string().max(1_500_000))
      .refine((files) => Object.keys(files).length <= 40, {
        message: "at most 40 source files",
      })
      .transform((files) => sanitizeSourceMap(files))
      .optional(),
    bytecode: hexBytecodeSchema.optional(),
    rpcUrl: z.undefined({
      invalid_type_error: "rpcUrl is not tenant-configurable; RPC comes from the control-plane allowlist",
    }).optional(),
    vm: contractVmSchema.optional(),
    criticality: z.number().int().min(1).max(10).optional(),
  })
  .superRefine((value, ctx) => {
    const vm = value.vm ?? "evm";
    if (vm === "evm" && !isEvmAddress(value.address)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "must be a 20-byte 0x-prefixed address",
        path: ["address"],
      });
    }
  })
  .transform((value) => {
    const vm = value.vm ?? "evm";
    return {
      ...value,
      address: vm === "evm" ? checksumAddress(value.address) : value.address,
    };
  });

export const sourceFilesSchema = z
  .record(z.string().max(1_500_000))
  .refine((files) => Object.keys(files).length <= 80, {
    message: "at most 80 source files",
  })
  .transform((files) => sanitizeSourceMap(files));

export const webAppAssetConfigSchema = z.object({
  baseUrl: httpUrlSchema,
  environment: z.enum(["production", "staging", "development"]),
  sources: sourceFilesSchema.optional(),
  criticality: z.number().int().min(1).max(10).optional(),
});

export const apiAssetConfigSchema = z.object({
  baseUrl: httpUrlSchema,
  openApiUrl: httpUrlSchema.optional(),
  openApiDocument: z.string().max(1_500_000).optional(),
  graphqlSdl: z.string().max(1_500_000).optional(),
  sources: sourceFilesSchema.optional(),
  criticality: z.number().int().min(1).max(10).optional(),
});

export const repositoryAssetConfigSchema = z.object({
  url: repositoryUrlSchema,
  defaultBranch: z
    .string()
    .min(1)
    .max(128)
    .regex(/^[A-Za-z0-9._/-]+$/, "illegal branch name"),
  provider: z.enum(["github", "gitlab", "bitbucket", "other"]),
  sources: sourceFilesSchema.optional(),
  userStories: z.string().max(100_000).optional(),
  documentation: z.string().max(200_000).optional(),
  criticality: z.number().int().min(1).max(10).optional(),
});

export const infrastructureAssetConfigSchema = z.object({
  provider: z.enum(["aws", "gcp", "azure", "kubernetes", "other"]),
  identifier: z.string().min(1).max(256).regex(/^[A-Za-z0-9._:/-]+$/),
  region: z
    .string()
    .max(64)
    .regex(/^[A-Za-z0-9-]*$/)
    .optional(),
  sources: sourceFilesSchema.optional(),
  criticality: z.number().int().min(1).max(10).optional(),
});

export const assetConfigSchemaByType = {
  contract: contractAssetConfigSchema,
  web_app: webAppAssetConfigSchema,
  api: apiAssetConfigSchema,
  repository: repositoryAssetConfigSchema,
  infrastructure: infrastructureAssetConfigSchema,
} as const;

export const createTenantSchema = z.object({
  name: z.string().trim().min(2).max(120),
  slug: slugSchema,
  ownerName: z.string().trim().min(1).max(120),
  ownerEmail: z.string().email().max(320).transform((value) => value.toLowerCase()),
  ownerPassword: z.string().min(12).max(128),
});

export const updateTenantSchema = z
  .object({
    name: z.string().trim().min(2).max(120).optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: "at least one field is required",
  });

/** Owner self-offboard / reactivate. Uses TenantStatus active | suspended. */
export const updateTenantStatusSchema = z
  .object({
    status: z.enum(TENANT_STATUSES),
  })
  .strict();

export const loginSchema = z.object({
  email: z.string().email().max(320).transform((value) => value.toLowerCase()),
  password: z.string().min(1).max(128),
});

export const inviteMemberSchema = z.object({
  email: z.string().email().max(320).transform((value) => value.toLowerCase()),
  role: z.enum(INVITE_ROLES),
});

export const acceptInviteSchema = z.object({
  token: z.string().trim().min(16).max(200),
  name: z.string().trim().min(1).max(120),
  password: z.string().min(12).max(128),
});

export const createApiKeySchema = z.object({
  name: z.string().trim().min(1).max(80),
  expiresAt: z.string().datetime().optional(),
  scopes: z
    .array(z.enum(PERMISSIONS))
    .min(1)
    .max(32)
    .optional(),
});

export const createIngestKeySchema = z.object({
  name: z.string().trim().min(1).max(80).optional().default("default"),
});

export const ingestFindingSchema = z.object({
  detectorId: z.string().trim().min(1).max(120),
  detectorVersion: z.string().trim().min(1).max(32),
  fingerprint: z.string().trim().min(16).max(64),
  severity: z.enum(SEVERITIES),
  confidence: confidenceSchema,
  engine: z.enum(FINDING_ENGINES),
  location: findingLocationSchema,
  title: z.string().trim().min(1).max(240),
  description: z.string().min(1).max(16_000),
  recommendation: z.string().max(8_000).optional(),
  evidence: z.record(z.unknown()).optional(),
});

export const ingestFindingsBodySchema = z.object({
  scanId: uuidSchema,
  tenantId: uuidSchema.optional(),
  findings: z.array(ingestFindingSchema).min(1).max(200),
});

export const switchTenantSchema = z.object({
  tenantId: uuidSchema,
});

export const createProjectSchema = z.object({
  name: z.string().trim().min(1).max(160),
  description: z.string().max(4000).optional(),
});

export const updateProjectSchema = z
  .object({
    name: z.string().trim().min(1).max(160).optional(),
    description: z.string().max(4000).nullable().optional(),
    status: z.enum(PROJECT_STATUSES).optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: "at least one field is required",
  });

export const createAssetSchema = z.discriminatedUnion("type", [
  z.object({
    name: z.string().trim().min(1).max(160),
    description: z.string().max(4000).optional(),
    type: z.literal("contract"),
    config: contractAssetConfigSchema,
  }),
  z.object({
    name: z.string().trim().min(1).max(160),
    description: z.string().max(4000).optional(),
    type: z.literal("web_app"),
    config: webAppAssetConfigSchema,
  }),
  z.object({
    name: z.string().trim().min(1).max(160),
    description: z.string().max(4000).optional(),
    type: z.literal("api"),
    config: apiAssetConfigSchema,
  }),
  z.object({
    name: z.string().trim().min(1).max(160),
    description: z.string().max(4000).optional(),
    type: z.literal("repository"),
    config: repositoryAssetConfigSchema,
  }),
  z.object({
    name: z.string().trim().min(1).max(160),
    description: z.string().max(4000).optional(),
    type: z.literal("infrastructure"),
    config: infrastructureAssetConfigSchema,
  }),
]);

export const updateAssetSchema = z
  .object({
    name: z.string().trim().min(1).max(160).optional(),
    description: z.string().max(4000).nullable().optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: "at least one field is required",
  });

export const ownershipDnsBodySchema = z
  .object({
    action: z.enum(["start", "verify"]).optional(),
  })
  .strict();

export const ownershipSigBodySchema = z
  .object({
    message: z.string().trim().min(1).max(2048),
    signature: z
      .string()
      .trim()
      .regex(/^0x[a-fA-F0-9]{130}$/, "must be a 65-byte 0x-prefixed ECDSA signature"),
  })
  .strict();

const SCAN_SOURCE_EXTS = [".ts", ".tsx", ".js", ".jsx"] as const;
const MAX_SCAN_SOURCE_FILES = 80;
const MAX_SCAN_SOURCE_BYTES = 200_000;
const MAX_SCAN_SOURCE_TOTAL_BYTES = 4_000_000;

export const scanSourceEntrySchema = z.object({
  path: z.string().min(1).max(512),
  content: z.string().max(MAX_SCAN_SOURCE_BYTES),
});

export const scanSourcesSchema = z
  .array(scanSourceEntrySchema)
  .max(MAX_SCAN_SOURCE_FILES)
  .superRefine((files, ctx) => {
    let total = 0;
    for (const [index, file] of files.entries()) {
      const bytes = Buffer.byteLength(file.content, "utf8");
      total += bytes;
      if (bytes > MAX_SCAN_SOURCE_BYTES) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: `source file exceeds 200KB`,
          path: [index, "content"],
        });
      }
      const lower = file.path.toLowerCase();
      if (!SCAN_SOURCE_EXTS.some((ext) => lower.endsWith(ext))) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: "source path must end in .ts .tsx .js or .jsx",
          path: [index, "path"],
        });
      }
    }
    if (total > MAX_SCAN_SOURCE_TOTAL_BYTES) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: "source files exceed 4MB total" });
    }
  })
  .transform((files) => sanitizeSourceMap(Object.fromEntries(files.map((file) => [file.path, file.content]))));

export const importGithubSchema = z
  .object({
    ref: z
      .string()
      .min(1)
      .max(128)
      .regex(/^[A-Za-z0-9._/-]+$/, "illegal ref")
      .optional(),
    url: z.string().trim().max(2048).optional(),
  })
  .strict();

export const createScanSchema = z.object({
  projectId: uuidSchema,
  assetId: uuidSchema.optional(),
  engine: z.enum(SCAN_ENGINES),
  trigger: z.enum(WORKFLOW_TRIGGERS).optional(),
  profile: z.enum(SCAN_PROFILES).optional(),
  /** Queue weight 1–10. Higher values pre-empt routine scans. */
  priorityWeight: z.number().int().min(1).max(10).optional(),
  sources: scanSourcesSchema.optional(),
});

/** Frozen corpus packs for local demo scans (requires OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS). */
export const DEMO_SCAN_PACKS = ["solidity-reentrancy", "js-xss"] as const;
export type DemoScanPack = (typeof DEMO_SCAN_PACKS)[number];

export const demoScanBodySchema = z
  .object({
    pack: z.enum(DEMO_SCAN_PACKS),
  })
  .strict();

export const listScansQuerySchema = z.object({
  projectId: uuidSchema.optional(),
  page: z.coerce.number().int().min(1).default(1),
  pageSize: z.coerce.number().int().min(1).max(100).default(25),
});

export const createReportSchema = z.object({
  projectId: uuidSchema,
  scanId: uuidSchema.optional(),
  title: z.string().trim().min(1).max(240).optional(),
  format: z.enum(REPORT_FORMATS).default("markdown"),
});

export const listReportsQuerySchema = z.object({
  projectId: uuidSchema.optional(),
  scanId: uuidSchema.optional(),
  format: z.enum(REPORT_FORMATS).optional(),
});

export const dashboardQuerySchema = z.object({
  projectId: uuidSchema.optional(),
  scanId: uuidSchema.optional(),
});

export const ssoConfigSchema = z.object({
  provider: z.enum(SSO_PROVIDERS),
  oidcIssuer: z.string().url().optional(),
  oidcClientId: z.string().min(1).max(256).optional(),
  oidcAudience: z.string().min(1).max(256).optional(),
  samlEntityId: z.string().min(1).max(256).optional(),
  samlMetadataUrl: z.string().url().optional(),
  samlAcsPath: z.string().min(1).max(256).optional(),
});

export const updateTenantSettingsSchema = z
  .object({
    retentionDays: z.number().int().min(30).max(3650).optional(),
    ssoConfig: ssoConfigSchema.nullable().optional(),
  })
  .refine((value) => Object.keys(value).length > 0, {
    message: "at least one field is required",
  });

export const oidcLoginSchema = z.object({
  tenantSlug: slugSchema,
  idToken: z.string().min(16).max(16_000),
});

export const createNotificationChannelSchema = z.object({
  name: z.string().trim().min(1).max(80),
  channel: z.enum(["webhook", "slack", "pagerduty"]),
  targetUrl: httpUrlSchema,
});

export const createGitWebhookSchema = z.object({
  projectId: uuidSchema,
  provider: z.enum(["github", "gitlab"]),
  name: z.string().trim().min(1).max(80),
});

export const createOnChainWatchSchema = z.object({
  assetId: uuidSchema,
});

export const createDestinationSchema = z
  .object({
    type: z.enum(DESTINATION_TYPES),
    url: z.string().max(2048).optional(),
    secret: z.string().max(256).optional(),
    address: z.string().max(320).optional(),
  })
  .superRefine((value, ctx) => {
    if (value.type === "email") {
      if (!value.address || !value.address.trim()) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: "address is required",
          path: ["address"],
        });
      }
      // Format checked in DestinationsService → 422 unprocessable.
      return;
    }
    if (!value.url) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "url is required",
        path: ["url"],
      });
    } else {
      try {
        assertOwnerWebhookUrl(value.url);
      } catch (error) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: error instanceof Error ? error.message : "invalid url",
          path: ["url"],
        });
      }
    }
    if (!value.secret || value.secret.length < 16) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "secret must be at least 16 characters",
        path: ["secret"],
      });
    }
  });

export const createWatchSchema = z
  .object({
    projectId: uuidSchema,
    assetId: uuidSchema.optional(),
    cadence: z.enum(WATCH_CADENCES),
  })
  .strict();

export const listAuditQuerySchema = z.object({
  action: z.string().min(1).max(64).optional(),
  entityType: z.string().min(1).max(64).optional(),
  page: z.coerce.number().int().min(1).default(1),
  pageSize: z.coerce.number().int().min(1).max(100).default(25),
});

export const exportAuditQuerySchema = z.object({
  from: z.string().min(1).max(64).optional(),
  to: z.string().min(1).max(64).optional(),
  cursor: z.string().min(1).max(1024).optional(),
});

export const listFindingsQuerySchema = z.object({
  projectId: uuidSchema.optional(),
  assetId: uuidSchema.optional(),
  scanId: uuidSchema.optional(),
  severity: z.enum(SEVERITIES).optional(),
  status: z.enum(FINDING_STATUSES).optional(),
  confidenceMin: z.coerce.number().int().min(0).max(100).optional(),
  /** Inclusive cap on `falsePositiveProbability` (e.g. 80 hides likely false positives). */
  falsePositiveMax: z.coerce.number().int().min(0).max(100).optional(),
  page: z.coerce.number().int().min(1).default(1),
  pageSize: z.coerce.number().int().min(1).max(100).default(25),
});

export const findingFeedbackSchema = z.object({
  decision: z.enum(FEEDBACK_DECISIONS),
  note: z.string().trim().max(4000).optional(),
});

export const patchFindingStatusSchema = z.object({
  status: z.enum(FINDING_STATUSES),
  reason: z.string().trim().min(1).max(500).optional(),
});

export const ackFindingSchema = z.object({
  note: z.string().trim().min(1).max(500).optional(),
});

export const createEvidencePackSchema = z.object({
  projectId: uuidSchema,
  scanId: uuidSchema.optional(),
  title: z.string().trim().min(1).max(240).optional(),
  frameworks: z.array(z.enum(COMPLIANCE_FRAMEWORKS)).min(1).max(4).optional(),
});

export const listEvidencePacksQuerySchema = z.object({
  projectId: uuidSchema.optional(),
  page: z.coerce.number().int().min(1).default(1),
  pageSize: z.coerce.number().int().min(1).max(100).default(25),
});

export const userRoleSchema = z.enum(USER_ROLES);
export const tenantStatusSchema = z.enum(TENANT_STATUSES);
export const projectStatusSchema = z.enum(PROJECT_STATUSES);
export const assetTypeSchema = z.enum(ASSET_TYPES);
export const scanStatusSchema = z.enum(SCAN_STATUSES);
export const scanEngineSchema = z.enum(SCAN_ENGINES);
export const severitySchema = z.enum(SEVERITIES);
export const findingStatusSchema = z.enum(FINDING_STATUSES);
export const remediationStatusSchema = z.enum(REMEDIATION_STATUSES);
export const reportStatusSchema = z.enum(REPORT_STATUSES);
export const reportFormatSchema = z.enum(REPORT_FORMATS);

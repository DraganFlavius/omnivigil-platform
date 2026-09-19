import { z } from "zod";

export const envSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  OMNIVIGIL_HTTP_HOST: z.string().default("0.0.0.0"),
  OMNIVIGIL_HTTP_PORT: z.coerce.number().int().min(1).max(65535).default(8080),
  OMNIVIGIL_LOG_LEVEL: z.enum(["fatal", "error", "warn", "info", "debug", "trace"]).default("info"),
  OMNIVIGIL_CORS_ORIGINS: z.string().default("http://localhost:3000"),
  DATABASE_URL: z.string().min(1),
  OMNIVIGIL_JWT_SECRET: z.string().min(32),
  OMNIVIGIL_JWT_ISSUER: z.string().min(1).default("omnivigil"),
  OMNIVIGIL_JWT_AUDIENCE: z.string().min(1).default("omnivigil-api"),
  /** HttpOnly session + JWT lifetime. Default 8h; absolute cap 24h. Test may set 60. */
  OMNIVIGIL_SESSION_TTL_SEC: z.coerce
    .number()
    .int()
    .positive()
    .max(86_400)
    .default(28_800),
  OMNIVIGIL_API_KEY_PEPPER: z.string().min(32),
  OTEL_EXPORTER_OTLP_ENDPOINT: z.string().optional().default(""),
  OTEL_SERVICE_NAME: z.string().optional().default("omnivigil-api"),
  OMNIVIGIL_METRICS_PORT: z.coerce.number().int().min(1).max(65535).optional().default(9464),
  OMNIVIGIL_SECRETS_PROVIDER: z.enum(["env", "vault", "aws"]).optional().default("env"),
  OMNIVIGIL_JWT_SECRET_REF: z.string().optional().default(""),
  OMNIVIGIL_API_KEY_PEPPER_REF: z.string().optional().default(""),
  OMNIVIGIL_SANDBOX_RUNTIME: z
    .enum(["process", "gvisor", "firecracker", "host", "runsc"])
    .optional()
    .default("process"),
  OMNIVIGIL_WORKER_CONCURRENCY: z.coerce.number().int().min(1).max(32).optional().default(4),
  OMNIVIGIL_RATE_LIMIT_TENANT_PER_MIN: z.coerce.number().int().positive().optional().default(300),
  OMNIVIGIL_RATE_LIMIT_USER_PER_MIN: z.coerce.number().int().positive().optional().default(120),
  OMNIVIGIL_RATE_LIMIT_IP_PER_MIN: z.coerce.number().int().positive().optional().default(60),
  OMNIVIGIL_RATE_LIMIT_SCAN_PER_MIN: z.coerce.number().int().positive().optional().default(20),
  OMNIVIGIL_EVIDENCE_HMAC_KEY: z.string().min(32).optional(),
  OMNIVIGIL_EVIDENCE_HMAC_KEY_REF: z.string().optional().default(""),
  OMNIVIGIL_SCAN_DEFER: z
    .enum(["true", "false"])
    .optional()
    .default("false")
    .transform((value) => value === "true"),
  OMNIVIGIL_WORKER_POLL_MS: z.coerce.number().int().min(50).max(60_000).optional().default(2000),
  OMNIVIGIL_WATCH_TICK_MS: z.coerce.number().int().min(1_000).max(300_000).optional().default(30_000),
  /** Worker TTL GC interval for session_revocations + ingest_replays. Default 60s. */
  OMNIVIGIL_GC_MS: z.coerce.number().int().min(1_000).max(3_600_000).optional().default(60_000),
  OMNIVIGIL_REQUIRE_APP_ROLE: z.enum(["true", "false"]).optional().default("false"),
  OMNIVIGIL_OIDC_ISSUER: z.string().optional().default(""),
  OMNIVIGIL_OIDC_CLIENT_ID: z.string().optional().default(""),
  OMNIVIGIL_OIDC_CLIENT_SECRET: z.string().optional().default(""),
  OMNIVIGIL_OIDC_REDIRECT_URI: z.string().optional().default(""),
  OMNIVIGIL_OIDC_AUDIENCE: z.string().optional().default(""),
  REDIS_URL: z.string().optional().default(""),
  OMNIVIGIL_AI_PROVIDER: z.enum(["openai", "anthropic", "local", "mock"]).optional().default("mock"),
  OMNIVIGIL_AI_API_KEY: z.string().optional().default(""),
  OMNIVIGIL_AI_BASE_URL: z.string().optional().default(""),
  OMNIVIGIL_AI_MODEL: z.string().optional().default(""),
  OMNIVIGIL_RPC_ALLOWLIST: z.string().optional().default(""),
  OMNIVIGIL_SOURCE_REPO_ALLOWLIST: z.string().optional().default(""),
  OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS: z
    .enum(["true", "false"])
    .optional()
    .default("false")
    .transform((value) => value === "true"),
  /** Optional SMTP connection URL (nodemailer). Unset → log sink for email digests. */
  OMNIVIGIL_SMTP_URL: z.string().optional().default(""),
  /** Optional HTTPS mail provider webhook (Resend-style JSON). Preferred over SMTP when set. */
  OMNIVIGIL_MAIL_WEBHOOK: z.string().optional().default(""),
});

export type Env = z.infer<typeof envSchema>;

export function loadEnv(raw: NodeJS.ProcessEnv = process.env): Env {
  const parsed = envSchema.safeParse(raw);
  if (!parsed.success) {
    const issues = parsed.error.issues
      .map((issue) => `${issue.path.join(".")}: ${issue.message}`)
      .join("; ");
    throw new Error(`Invalid environment configuration: ${issues}`);
  }
  return parsed.data;
}

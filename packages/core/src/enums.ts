/**
 * Canonical enumerations for OmniVigil.
 * JSON/HTTP use these camelCase TypeScript names; PostgreSQL stores snake_case via Prisma @map.
 */

export const USER_ROLES = ["owner", "admin", "analyst", "viewer"] as const;
export type UserRole = (typeof USER_ROLES)[number];

export const USER_STATUSES = ["active", "invited"] as const;
export type UserStatus = (typeof USER_STATUSES)[number];

/** Roles an owner|admin may assign via invite (never owner). */
export const INVITE_ROLES = ["admin", "analyst", "viewer"] as const;
export type InviteRole = (typeof INVITE_ROLES)[number];

export const TENANT_STATUSES = ["active", "suspended"] as const;
export type TenantStatus = (typeof TENANT_STATUSES)[number];

export const PROJECT_STATUSES = ["active", "archived"] as const;
export type ProjectStatus = (typeof PROJECT_STATUSES)[number];

export const ASSET_TYPES = [
  "contract",
  "web_app",
  "api",
  "repository",
  "infrastructure",
] as const;
export type AssetType = (typeof ASSET_TYPES)[number];

export const OWNERSHIP_STATUSES = ["unverified", "verified", "failed"] as const;
export type OwnershipStatus = (typeof OWNERSHIP_STATUSES)[number];

export const OWNERSHIP_METHODS = ["github_admin", "dns_txt", "signed_message", "demo_flag"] as const;
export type OwnershipMethod = (typeof OWNERSHIP_METHODS)[number];

export const CONTRACT_VMS = ["evm", "solana", "sui", "aptos"] as const;
export type ContractVm = (typeof CONTRACT_VMS)[number];

export const SCAN_STATUSES = [
  "queued",
  "running",
  "completed",
  "failed",
  "cancelled",
] as const;
export type ScanStatus = (typeof SCAN_STATUSES)[number];

export const SCAN_ENGINES = ["blockchain", "traditional", "orchestrated"] as const;
export type ScanEngine = (typeof SCAN_ENGINES)[number];

/** Producing analyzer for a persisted finding (not the scan's source bucket). */
export const FINDING_ENGINES = ["blockchain", "traditional", "ai", "correlation"] as const;
export type FindingEngine = (typeof FINDING_ENGINES)[number];

export const SCAN_PROFILES = ["quick", "standard", "deep"] as const;
export type ScanProfile = (typeof SCAN_PROFILES)[number];

export const API_KEY_SCOPES = ["scan:create", "scan:read", "finding:read"] as const;
export type ApiKeyScope = (typeof API_KEY_SCOPES)[number];

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const FINDING_STATUSES = [
  "open",
  "confirmed",
  "false_positive",
  "remediated",
  "accepted_risk",
  "suppressed",
] as const;
export type FindingStatus = (typeof FINDING_STATUSES)[number];

export const REMEDIATION_STATUSES = [
  "planned",
  "in_progress",
  "completed",
  "wont_fix",
] as const;
export type RemediationStatus = (typeof REMEDIATION_STATUSES)[number];

export const REPORT_STATUSES = ["draft", "generating", "final", "failed"] as const;
export type ReportStatus = (typeof REPORT_STATUSES)[number];

export const REPORT_FORMATS = ["json", "markdown", "pdf", "sarif", "csv", "evidence_json"] as const;
export type ReportFormat = (typeof REPORT_FORMATS)[number];

export const WORKFLOW_STAGES = [
  "ingest",
  "engines",
  "deduplicate",
  "ai_refine",
  "attack_graph",
  "compliance",
  "report",
] as const;
export type WorkflowStage = (typeof WORKFLOW_STAGES)[number];

export const WORKFLOW_TRIGGERS = ["api", "git_push", "git_pr", "schedule", "onchain", "manual"] as const;
export type WorkflowTrigger = (typeof WORKFLOW_TRIGGERS)[number];

export const WATCH_CADENCES = ["hourly", "daily", "weekly"] as const;
export type WatchCadence = (typeof WATCH_CADENCES)[number];

export const ALERT_CHANNELS = ["webhook", "slack", "pagerduty"] as const;
export type AlertChannel = (typeof ALERT_CHANNELS)[number];

export const DESTINATION_TYPES = ["webhook", "email"] as const;
export type DestinationType = (typeof DESTINATION_TYPES)[number];

export const DESTINATION_EVENTS = ["scan.completed", "finding.regressed"] as const;
export type DestinationEvent = (typeof DESTINATION_EVENTS)[number];

export const SSO_PROVIDERS = ["none", "oidc", "saml"] as const;
export type SsoProvider = (typeof SSO_PROVIDERS)[number];

export const AUDIT_ACTIONS = [
  "scan.create",
  "scan.complete",
  "scan.completed",
  "scan.fail",
  "scan.failed",
  "finding.update",
  "finding.feedback",
  "report.create",
  "report.export",
  "evidence.export",
  "webhook.ingest",
  "alert.emit",
  "settings.update",
  "sso.login",
  "oidc.login",
  "auth.login.password",
  "auth.login.oidc",
  "auth.logout",
  "auth.switch_tenant",
  "tenant.switch",
  "finding.regressed",
  "finding.status_changed",
  "finding.acked",
  "retention.purge",
  "secrets.rotate",
  "destination.create",
  "destination.dispatch",
  "destination.dispatch.success",
  "destination.dispatch.fail",
  "watch.create",
  "watch.disable",
  "ingest_key.create",
  "ingest_key.revoke",
  "ingest.findings",
  "member.invited",
  "member.accepted",
  "member.removed",
] as const;
export type AuditAction = (typeof AUDIT_ACTIONS)[number];

/** Actions Prompt 21 requires a writer for. Historical aliases stay in AUDIT_ACTIONS. */
export const REQUIRED_AUDIT_ACTIONS = [
  "auth.login.password",
  "auth.login.oidc",
  "auth.logout",
  "auth.switch_tenant",
  "destination.create",
  "destination.dispatch.success",
  "destination.dispatch.fail",
  "watch.create",
  "watch.disable",
  "ingest_key.create",
  "ingest_key.revoke",
  "ingest.findings",
  "finding.status_changed",
  "finding.acked",
  "finding.regressed",
  "scan.create",
  "scan.completed",
  "scan.failed",
] as const;
export type RequiredAuditAction = (typeof REQUIRED_AUDIT_ACTIONS)[number];

export const COMPLIANCE_FRAMEWORKS = ["soc2", "iso27001", "asvs", "mica"] as const;
export type ComplianceFramework = (typeof COMPLIANCE_FRAMEWORKS)[number];

export const FEEDBACK_DECISIONS = ["confirm", "false_positive", "mitigated"] as const;
export type FeedbackDecision = (typeof FEEDBACK_DECISIONS)[number];

export const SANDBOX_RUNTIMES = ["process", "gvisor", "firecracker"] as const;
export type SandboxRuntime = (typeof SANDBOX_RUNTIMES)[number];

export const SECRET_PROVIDERS = ["env", "vault", "aws"] as const;
export type SecretProviderName = (typeof SECRET_PROVIDERS)[number];

export const SBOM_FORMATS = ["cyclonedx", "spdx"] as const;
export type SbomFormat = (typeof SBOM_FORMATS)[number];

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

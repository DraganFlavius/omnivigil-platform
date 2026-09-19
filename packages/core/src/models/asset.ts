import type { AssetType, ContractVm, OwnershipMethod, OwnershipStatus } from "../enums.js";
import type { AuditFields, SoftDeletable, TenantScoped } from "./common.js";

export interface ContractAssetConfig {
  chainId: number;
  address: string;
  compiler?: string;
  sourceLocator?: string;
  /** Inline sources keyed by file path. Preferred input for static analysis. */
  sources?: Record<string, string>;
  /** Creation or runtime bytecode (0x-prefixed hex) when source is unavailable. */
  bytecode?: string;
  /** Defaults to evm when omitted. */
  vm?: ContractVm;
  criticality?: number;
}

export interface WebAppAssetConfig {
  baseUrl: string;
  environment: "production" | "staging" | "development";
  sources?: Record<string, string>;
  criticality?: number;
}

export interface ApiAssetConfig {
  baseUrl: string;
  openApiUrl?: string;
  openApiDocument?: string;
  graphqlSdl?: string;
  sources?: Record<string, string>;
  criticality?: number;
}

export interface RepositoryAssetConfig {
  url: string;
  defaultBranch: string;
  provider: "github" | "gitlab" | "bitbucket" | "other";
  sources?: Record<string, string>;
  userStories?: string;
  documentation?: string;
  criticality?: number;
}

export interface InfrastructureAssetConfig {
  provider: "aws" | "gcp" | "azure" | "kubernetes" | "other";
  identifier: string;
  region?: string;
  sources?: Record<string, string>;
  criticality?: number;
}

export type AssetConfig =
  | ContractAssetConfig
  | WebAppAssetConfig
  | ApiAssetConfig
  | RepositoryAssetConfig
  | InfrastructureAssetConfig;

interface AssetBase extends AuditFields, SoftDeletable, TenantScoped {
  id: string;
  projectId: string;
  name: string;
  description: string | null;
  chainId: number | null;
  address: string | null;
  ownershipStatus: OwnershipStatus;
  ownershipMethod: OwnershipMethod | null;
  ownershipVerifiedAt: Date | null;
}

export type Asset =
  | (AssetBase & { type: "contract"; config: ContractAssetConfig })
  | (AssetBase & { type: "web_app"; config: WebAppAssetConfig })
  | (AssetBase & { type: "api"; config: ApiAssetConfig })
  | (AssetBase & { type: "repository"; config: RepositoryAssetConfig })
  | (AssetBase & { type: "infrastructure"; config: InfrastructureAssetConfig });

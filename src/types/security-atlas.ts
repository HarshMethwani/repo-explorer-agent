import type { SecurityFinding, FindingSummary } from "./finding.js";
import type { ContractAnalysis } from "./contract.js";
import type { ScopeAnalysis, OutOfScopeAccess } from "./scope.js";
import type { ContractPlatform } from "./common.js";

export interface SecurityAtlas {
  meta: AtlasMeta;
  architecture: ArchitectureOverview;
  contracts: ContractAnalysis[];
  findings: SecurityFinding[];
  crossReferences: DocCrossReference[];
  summary: FindingSummary;
  recommendations: string[];
}

export interface AtlasMeta {
  repoPath: string;
  analyzedAt: string;
  analysisDurationMs: number;
  modelUsed: string;
  scopeFiles: string[];
  outOfScopeAccessed: OutOfScopeAccess[];
  platformsDetected: ContractPlatform[];
  totalContracts: number;
  totalFilesAnalyzed: number;
}

export interface ArchitectureOverview {
  components: ArchitectureComponent[];
  entryPoints: EntryPointSummary[];
  trustBoundaries: TrustBoundary[];
  dataFlows: DataFlow[];
  externalDependencies: ExternalDependency[];
}

export interface ArchitectureComponent {
  name: string;
  type: "contract" | "interface" | "library" | "account" | "module";
  path: string;
  description: string;
  responsibilities: string[];
  connections: string[];
}

export interface EntryPointSummary {
  name: string;
  contract: string;
  type: string;
  riskLevel: "high" | "medium" | "low";
  description: string;
}

export interface TrustBoundary {
  id: string;
  name: string;
  components: string[];
  assumptions: string[];
  risks: string[];
}

export interface DataFlow {
  id: string;
  from: string;
  to: string;
  dataType: string;
  isExternal: boolean;
  hasValidation: boolean;
}

export interface ExternalDependency {
  name: string;
  type: "oracle" | "token" | "protocol" | "library";
  trusted: boolean;
  riskNotes: string[];
}

export interface DocCrossReference {
  docFile: string;
  codeFile: string;
  relationship: "implements" | "explains" | "contradicts" | "unclear";
  description: string;
  hasDiscrepancy: boolean;
  discrepancyDetails?: string;
}

export interface AtlasConfig {
  repoPath: string;
  scopeFiles: string[];
  excludePatterns?: string[];
  outputFormat: "json" | "markdown" | "both";
  outputPath?: string;
  platform?: ContractPlatform;
  deepAnalysis: boolean;
  includeTests: boolean;
}

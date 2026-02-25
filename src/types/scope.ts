import type { SecurityRelevance } from "./common.js";

export interface ScopeFile {
  path: string;
  isInScope: boolean;
  reason?: string;
  securityRelevance?: SecurityRelevance;
}

export interface ScopeDecision {
  path: string;
  action: "include" | "skip" | "defer";
  reason: string;
  securityRelevance: SecurityRelevance;
  affectsSecurity: boolean;
  purpose: "inheritance" | "interface" | "library" | "constant" | "type" | "other";
}

export interface ScopeAnalysis {
  inScopeFiles: string[];
  outOfScopeAccessed: OutOfScopeAccess[];
  skippedFiles: SkippedFile[];
  totalFiles: number;
  scopePercentage: number;
}

export interface OutOfScopeAccess {
  path: string;
  reason: string;
  securityRelevance: SecurityRelevance;
  accessedFrom: string[];
  purpose: "inheritance" | "interface" | "library" | "constant" | "type" | "other";
}

export interface SkippedFile {
  path: string;
  reason: string;
  category: "test" | "mock" | "script" | "deploy" | "docs" | "config" | "utility";
}

export interface ScopeConfig {
  include: string[];
  exclude?: string[];
  allowOutOfScope?: boolean;
  outOfScopeAllowList?: string[];
}

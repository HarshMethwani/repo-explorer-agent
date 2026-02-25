import type { Severity, Confidence, Location, CodeSnippet, ContractPlatform } from "./common.js";

export interface SecurityFinding {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  confidence: Confidence;
  category: FindingCategory;
  location: Location;
  codeSnippet: CodeSnippet;
  recommendation: string;
  references: string[];
  cwe?: string;
  relatedPatterns: string[];
  impact: string;
  exploitScenario?: string;
}

export type FindingCategory =
  | "reentrancy"
  | "access-control"
  | "arithmetic"
  | "unchecked-call"
  | "front-running"
  | "flash-loan"
  | "oracle-manipulation"
  | "signature-replay"
  | "minting-inflation"
  | "griefing"
  | "denial-of-service"
  | "information-disclosure"
  | "logic-error"
  | "state-manipulation"
  | "privilege-escalation"
  | "cpi-safety"
  | "account-validation"
  | "resource-ability"
  | "other";

export interface FindingSummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  total: number;
  byCategory: Record<FindingCategory, number>;
}

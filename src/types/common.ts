export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";
export type ContractPlatform = "evm" | "solana" | "move" | "unknown";
export type SecurityRelevance = "critical" | "high" | "medium" | "low";

export interface Position {
  line: number;
  column: number;
}

export interface Location {
  file: string;
  start: Position;
  end: Position;
}

export interface CodeSnippet {
  code: string;
  language: string;
  startLine: number;
}

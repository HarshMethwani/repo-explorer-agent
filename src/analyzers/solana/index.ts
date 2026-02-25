import type { ContractAnalysis, ContractFunction, ExternalCall, EntryPoint } from "../../types/index.js";

export interface SolanaAnalysisResult {
  account: {
    name: string;
    path: string;
    platform: "solana";
    language: string;
    isProgram: boolean;
    dependencies: string[];
    linesOfCode: number;
  };
  instructions: SolanaInstruction[];
  accounts: SolanaAccount[];
  cpis: ExternalCall[];
  entryPoints: EntryPoint[];
  securityIndicators: SolanaSecurityIndicator[];
}

export interface SolanaInstruction {
  name: string;
  accounts: string[];
  hasSigner: boolean;
  hasPda: boolean;
  location: { file: string; line: number };
}

export interface SolanaAccount {
  name: string;
  isSigner: boolean;
  isWritable: boolean;
  isPda: boolean;
}

export interface SolanaSecurityIndicator {
  type: string;
  description: string;
  severity: "critical" | "high" | "medium" | "low";
  locations: { line: number; context: string }[];
}

export function analyzeRust(content: string, filePath: string): SolanaAnalysisResult | null {
  const isAnchor = /use\s+anchor_lang/i.test(content) || /#\[program\]/i.test(content);
  const isSolana = isAnchor || /solana_program/i.test(content);

  if (!isSolana) return null;

  const programName = extractProgramName(content);
  const lines = content.split("\n");
  const lineCount = lines.length;

  const instructions = extractInstructions(content, filePath);
  const accounts = extractAccounts(content);
  const cpis = extractCPIs(content, filePath);
  const entryPoints = extractEntryPointsSolana(instructions, filePath);
  const securityIndicators = detectSolanaSecurityIndicators(content);
  const dependencies = extractDependencies(content);

  return {
    account: {
      name: programName,
      path: filePath,
      platform: "solana",
      language: "Rust",
      isProgram: true,
      dependencies,
      linesOfCode: lineCount,
    },
    instructions,
    accounts,
    cpis,
    entryPoints,
    securityIndicators,
  };
}

function extractProgramName(content: string): string {
  const programMatch = content.match(/#\[program\]\s*(?:pub\s+)?mod\s+(\w+)/);
  if (programMatch) return programMatch[1];

  const modMatch = content.match(/(?:pub\s+)?mod\s+(\w+)/);
  return modMatch ? modMatch[1] : "unknown";
}

function extractInstructions(content: string, filePath: string): SolanaInstruction[] {
  const instructions: SolanaInstruction[] = [];

  const anchorFuncRegex = /#\[instruction\([^)]*\)\]\s*(?:pub\s+)?fn\s+(\w+)\s*\([^)]*Context[^)]*\)/gi;
  let match;
  while ((match = anchorFuncRegex.exec(content)) !== null) {
    const name = match[1];
    const lineNumber = getLineNumber(content, match.index || 0);

    const contextBlock = content.slice(match.index || 0, (match.index || 0) + 500);
    const hasSigner = /Signer|is_signer/i.test(contextBlock);
    const hasPda = /PDA|find_program_address|seeds/i.test(contextBlock);

    const accounts = extractAccountNames(contextBlock);

    instructions.push({
      name,
      accounts,
      hasSigner,
      hasPda,
      location: { file: filePath, line: lineNumber },
    });
  }

  const nativeFuncRegex = /(?:pub\s+)?fn\s+(process_\w+)\s*\(/gi;
  while ((match = nativeFuncRegex.exec(content)) !== null) {
    const name = match[1];
    const lineNumber = getLineNumber(content, match.index || 0);

    instructions.push({
      name,
      accounts: [],
      hasSigner: false,
      hasPda: false,
      location: { file: filePath, line: lineNumber },
    });
  }

  return instructions;
}

function extractAccountNames(contextBlock: string): string[] {
  const accounts: string[] = [];
  const accountRegex = /(\w+)\s*:\s*(?:Account|AccountInfo|Signer|Program|SystemAccount|UncheckedAccount)/gi;

  let match;
  while ((match = accountRegex.exec(contextBlock)) !== null) {
    accounts.push(match[1]);
  }

  return accounts;
}

function extractAccounts(content: string): SolanaAccount[] {
  const accounts: SolanaAccount[] = [];

  const accountStructRegex = /#\[account\([^)]*\)\]\s*(?:pub\s+)?struct\s+(\w+)/gi;
  let match;
  while ((match = accountStructRegex.exec(content)) !== null) {
    const name = match[1];
    const structBlock = extractStructBlock(content, match.index || 0);

    accounts.push({
      name,
      isSigner: /Signer/i.test(structBlock),
      isWritable: /mut|Mut/i.test(structBlock),
      isPda: /seeds|bump|PDA/i.test(structBlock),
    });
  }

  return accounts;
}

function extractStructBlock(content: string, startIndex: number): string {
  let braceCount = 0;
  let inStruct = false;
  let block = "";

  for (let i = startIndex; i < content.length; i++) {
    if (content[i] === "{") {
      braceCount++;
      inStruct = true;
    }
    if (inStruct) {
      block += content[i];
    }
    if (content[i] === "}") {
      braceCount--;
      if (braceCount === 0) break;
    }
  }

  return block;
}

function extractCPIs(content: string, filePath: string): ExternalCall[] {
  const cpis: ExternalCall[] = [];

  const invokeRegex = /(invoke|invoke_signed)\s*\(/gi;
  let match;
  while ((match = invokeRegex.exec(content)) !== null) {
    const isDelegateCall = match[1] === "invoke_signed";
    const lineNumber = getLineNumber(content, match.index || 0);

    const context = content.slice(Math.max(0, (match.index || 0) - 200), (match.index || 0) + 200);
    const targetMatch = context.match(/program[:\s]+(\w+)/i);

    cpis.push({
      target: targetMatch ? targetMatch[1] : "unknown",
      functionName: match[1],
      isDelegateCall,
      isStaticCall: false,
      hasValueCheck: false,
      hasReturnCheck: /require|assert|check/i.test(context),
      location: { file: filePath, line: lineNumber },
    });
  }

  return cpis;
}

function extractEntryPointsSolana(instructions: SolanaInstruction[], filePath: string): EntryPoint[] {
  return instructions.map((inst) => ({
    name: inst.name,
    type: "function" as const,
    visibility: "public",
    allowsEther: false,
    location: inst.location,
  }));
}

function detectSolanaSecurityIndicators(content: string): SolanaSecurityIndicator[] {
  const indicators: SolanaSecurityIndicator[] = [];

  if (/invoke_signed/i.test(content) && !/seeds|bump/i.test(content)) {
    indicators.push({
      type: "pda-without-canonical-bump",
      description: "CPI with signed PDA but no canonical bump verification",
      severity: "high",
      locations: findOccurrences(content, /invoke_signed/gi),
    });
  }

  if (/is_signer\s*=\s*false|Signer\s*</i.test(content)) {
    const context = content.slice(0, 1000);
    if (/authority|owner|admin/i.test(context)) {
      indicators.push({
        type: "missing-signer-check",
        description: "Authority account without proper signer check",
        severity: "critical",
        locations: findOccurrences(content, /is_signer\s*=\s*false/gi),
      });
    }
  }

  if (/realloc/i.test(content) && !/require|check|assert/i.test(content.slice(content.indexOf("realloc") - 100, content.indexOf("realloc") + 100))) {
    indicators.push({
      type: "unsafe-realloc",
      description: "Account reallocation without size validation",
      severity: "medium",
      locations: findOccurrences(content, /realloc/gi),
    });
  }

  if (/AccountInfo|UncheckedAccount/i.test(content)) {
    indicators.push({
      type: "unchecked-account",
      description: "Using unchecked account types - validate ownership and type",
      severity: "medium",
      locations: findOccurrences(content, /AccountInfo|UncheckedAccount/gi),
    });
  }

  if (/close/i.test(content) && !/CloseMarker|close_authority/i.test(content)) {
    indicators.push({
      type: "account-closure",
      description: "Account closure - ensure proper cleanup and reinitialization protection",
      severity: "medium",
      locations: findOccurrences(content, /close/gi),
    });
  }

  return indicators;
}

function extractDependencies(content: string): string[] {
  const deps: string[] = [];

  const useRegex = /use\s+([^;]+);/gi;
  let match;
  while ((match = useRegex.exec(content)) !== null) {
    deps.push(match[1].trim());
  }

  return [...new Set(deps)];
}

function findOccurrences(content: string, pattern: RegExp): { line: number; context: string }[] {
  const occurrences: { line: number; context: string }[] = [];
  const lines = content.split("\n");

  let match;
  while ((match = pattern.exec(content)) !== null) {
    const line = getLineNumber(content, match.index);
    const context = lines.slice(Math.max(0, line - 2), line + 2).join("\n");
    occurrences.push({ line, context });
  }

  return occurrences;
}

function getLineNumber(content: string, index: number): number {
  return content.slice(0, index).split("\n").length;
}

export const solanaAnalyzer = {
  analyzeRust,
  detectSolanaSecurityIndicators,
};

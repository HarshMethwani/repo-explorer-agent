import type { ContractAnalysis, ContractFunction, ContractStateVariable, ContractEvent, ContractModifier, ExternalCall, EntryPoint, PrivilegedFunction } from "../../types/index.js";

export interface EVMAnalysisResult {
  contract: {
    name: string;
    path: string;
    platform: "evm";
    language: string;
    isAbstract: boolean;
    isInterface: boolean;
    inherits: string[];
    importedBy: string[];
    dependencies: string[];
    sizeBytes: number;
    linesOfCode: number;
  };
  functions: ContractFunction[];
  stateVariables: ContractStateVariable[];
  events: ContractEvent[];
  modifiers: ContractModifier[];
  externalCalls: ExternalCall[];
  entryPoints: EntryPoint[];
  privilegedFunctions: PrivilegedFunction[];
  securityIndicators: EVMSecurityIndicator[];
}

export interface EVMSecurityIndicator {
  type: string;
  description: string;
  severity: "critical" | "high" | "medium" | "low";
  locations: { line: number; context: string }[];
}

export function analyzeSolidity(content: string, filePath: string): EVMAnalysisResult | null {
  const contractMatch = content.match(/(?:abstract\s+)?contract\s+(\w+)(?:\s+is\s+([^{]+))?\s*\{/);
  if (!contractMatch) return null;

  const contractName = contractMatch[1];
  const inheritance = contractMatch[2]?.split(",").map((s) => s.trim()).filter(Boolean) || [];
  const isAbstract = content.includes("abstract contract");
  const isInterface = content.includes("interface ") && !content.includes("contract ");

  const lines = content.split("\n");
  const lineCount = lines.length;

  const functions = extractFunctions(content, filePath);
  const stateVariables = extractStateVariables(content, filePath);
  const events = extractEvents(content);
  const modifiers = extractModifiers(content, filePath);
  const externalCalls = extractExternalCalls(content, filePath);
  const entryPoints = extractEntryPoints(functions, filePath);
  const privilegedFunctions = extractPrivilegedFunctions(functions, modifiers);
  const securityIndicators = detectSecurityIndicators(content);

  const imports = extractImports(content);
  const dependencies = [...inheritance, ...imports];

  return {
    contract: {
      name: contractName,
      path: filePath,
      platform: "evm",
      language: "Solidity",
      isAbstract,
      isInterface,
      inherits: inheritance,
      importedBy: [],
      dependencies,
      sizeBytes: content.length,
      linesOfCode: lineCount,
    },
    functions,
    stateVariables,
    events,
    modifiers,
    externalCalls,
    entryPoints,
    privilegedFunctions,
    securityIndicators,
  };
}

function extractFunctions(content: string, filePath: string): ContractFunction[] {
  const functions: ContractFunction[] = [];
  const funcRegex = /function\s+(\w+)\s*\(([^)]*)\)\s*(public|external|internal|private)?\s*(pure|view|payable)?\s*(?:returns\s*\(([^)]+)\))?\s*(?:modifiers?\s+([^{]+))?\s*\{/gi;

  let match;
  while ((match = funcRegex.exec(content)) !== null) {
    const name = match[1];
    const params = parseParameters(match[2]);
    const visibility = (match[3] as ContractFunction["visibility"]) || "public";
    const modifier = match[4] || "";
    const returns = match[5]?.split(",").map((s) => s.trim()).filter(Boolean) || [];
    const modifierList = match[6]?.split(/\s+/).filter(Boolean) || [];

    const isPayable = modifier === "payable";
    const isView = modifier === "view" || modifier === "pure";
    const isMutating = !isView;

    const lineNumber = getLineNumber(content, match.index || 0);

    functions.push({
      name,
      visibility,
      isMutating,
      isPayable,
      isView,
      parameters: params,
      returns,
      modifiers: modifierList,
      location: { file: filePath, line: lineNumber },
    });
  }

  return functions;
}

function extractStateVariables(content: string, filePath: string): ContractStateVariable[] {
  const variables: ContractStateVariable[] = [];
  const varRegex = /(?:uint\d*|int\d*|address|bool|bytes\d*|string|mapping\([^)]+\)|[\w]+(?:\[\d*\])*)\s+(?:public|internal|private|external)?\s*(?:constant|immutable)?\s+(\w+)(?:\s*=\s*([^;]+))?;/gi;

  let match;
  while ((match = varRegex.exec(content)) !== null) {
    const fullMatch = match[0];
    const name = match[1];
    const initialValue = match[2]?.trim();

    const isConstant = fullMatch.includes("constant");
    const isImmutable = fullMatch.includes("immutable");
    const visibility = fullMatch.includes("public")
      ? "public"
      : fullMatch.includes("internal")
      ? "internal"
      : "private";

    const typeMatch = fullMatch.match(/^(uint\d*|int\d*|address|bool|bytes\d*|string|mapping\([^)]+\)|[\w]+(?:\[\d*\])*)/);
    const type = typeMatch ? typeMatch[1] : "unknown";

    const lineNumber = getLineNumber(content, match.index || 0);

    variables.push({
      name,
      type,
      visibility,
      isConstant,
      isImmutable,
      initialValue,
      location: { file: filePath, line: lineNumber },
    });
  }

  return variables;
}

function extractEvents(content: string): ContractEvent[] {
  const events: ContractEvent[] = [];
  const eventRegex = /event\s+(\w+)\s*\(([^)]*)\)/gi;

  let match;
  while ((match = eventRegex.exec(content)) !== null) {
    const name = match[1];
    const params = parseParameters(match[2]);

    events.push({ name, parameters: params });
  }

  return events;
}

function extractModifiers(content: string, filePath: string): ContractModifier[] {
  const modifiers: ContractModifier[] = [];
  const modRegex = /modifier\s+(\w+)\s*\(([^)]*)\)\s*\{/gi;

  let match;
  while ((match = modRegex.exec(content)) !== null) {
    const name = match[1];
    const params = parseParameters(match[2]);
    const lineNumber = getLineNumber(content, match.index || 0);

    modifiers.push({
      name,
      parameters: params,
      location: { file: filePath, line: lineNumber },
    });
  }

  return modifiers;
}

function extractExternalCalls(content: string, filePath: string): ExternalCall[] {
  const calls: ExternalCall[] = [];
  const callRegex = /(\w+)\s*\.\s*(call|delegatecall|staticcall)\s*\(\s*(?:value:\s*([^,]+),?\s*)?(?:gas:\s*([^,]+),?\s*)?\{([^}]*)\}/gi;

  let match;
  while ((match = callRegex.exec(content)) !== null) {
    const target = match[1];
    const callType = match[2];
    const value = match[3];
    const gas = match[4];
    const data = match[5];

    const isDelegateCall = callType === "delegatecall";
    const isStaticCall = callType === "staticcall";
    const hasValueCheck = /\brequire\b|\bif\s*\(/i.test(content.slice(match.index || 0, (match.index || 0) + 200));
    const hasReturnCheck = /\brequire\b|\brevert\b|\bif\s*\(/i.test(content.slice(match.index || 0, (match.index || 0) + 300));

    const lineNumber = getLineNumber(content, match.index || 0);

    calls.push({
      target,
      functionName: "call",
      isDelegateCall,
      isStaticCall,
      hasValueCheck: !!value,
      hasReturnCheck,
      location: { file: filePath, line: lineNumber },
    });
  }

  const transferRegex = /(\w+)\s*\.\s*(transfer|send)\s*\(\s*([^)]+)\)/gi;
  while ((match = transferRegex.exec(content)) !== null) {
    const target = match[1];
    const isSend = match[2] === "send";
    const lineNumber = getLineNumber(content, match.index || 0);

    calls.push({
      target,
      functionName: isSend ? "send" : "transfer",
      isDelegateCall: false,
      isStaticCall: false,
      hasValueCheck: true,
      hasReturnCheck: isSend,
      location: { file: filePath, line: lineNumber },
    });
  }

  return calls;
}

function extractEntryPoints(functions: ContractFunction[], filePath: string): EntryPoint[] {
  return functions
    .filter((f) => f.visibility === "public" || f.visibility === "external")
    .map((f) => ({
      name: f.name,
      type: "function" as const,
      visibility: f.visibility,
      allowsEther: f.isPayable,
      location: f.location,
    }));
}

function extractPrivilegedFunctions(functions: ContractFunction[], modifiers: ContractModifier[]): PrivilegedFunction[] {
  const privilegedModifiers = modifiers.filter((m) =>
    /only|owner|admin|role|manager/i.test(m.name)
  );

  const privileged: PrivilegedFunction[] = [];

  for (const func of functions) {
    for (const mod of func.modifiers) {
      const modifierInfo = privilegedModifiers.find((m) => m.name === mod);
      if (modifierInfo) {
        privileged.push({
          name: func.name,
          modifier: mod,
          role: inferRole(mod),
          location: func.location,
        });
      }
    }
  }

  return privileged;
}

function detectSecurityIndicators(content: string): EVMSecurityIndicator[] {
  const indicators: EVMSecurityIndicator[] = [];

  if (/delegatecall/i.test(content)) {
    indicators.push({
      type: "delegatecall",
      description: "Contract uses delegatecall - potential security risk",
      severity: "critical",
      locations: findOccurrences(content, /delegatecall/gi),
    });
  }

  if (/selfdestruct|suicide/i.test(content)) {
    indicators.push({
      type: "selfdestruct",
      description: "Contract contains selfdestruct - can destroy contract",
      severity: "critical",
      locations: findOccurrences(content, /selfdestruct|suicide/gi),
    });
  }

  if (/tx\.origin/i.test(content)) {
    indicators.push({
      type: "tx.origin",
      description: "Uses tx.origin for authentication - phishing vulnerability",
      severity: "high",
      locations: findOccurrences(content, /tx\.origin/gi),
    });
  }

  if (/block\.timestamp|now\b/i.test(content)) {
    indicators.push({
      type: "timestamp",
      description: "Uses block timestamp - can be manipulated by miners",
      severity: "medium",
      locations: findOccurrences(content, /block\.timestamp|now\b/gi),
    });
  }

  if (/block\.number/i.test(content)) {
    indicators.push({
      type: "blocknumber",
      description: "Uses block number - consider block time variability",
      severity: "low",
      locations: findOccurrences(content, /block\.number/gi),
    });
  }

  if (/assembly\s*\{/i.test(content)) {
    indicators.push({
      type: "assembly",
      description: "Contains inline assembly - requires careful review",
      severity: "high",
      locations: findOccurrences(content, /assembly\s*\{/gi),
    });
  }

  if (!/ReentrancyGuard|nonReentrant/i.test(content) && /\.call\{|\.delegatecall\{|\.staticcall\{/i.test(content)) {
    indicators.push({
      type: "missing-reentrancy-guard",
      description: "External calls without ReentrancyGuard",
      severity: "high",
      locations: findOccurrences(content, /\.call\{|\.delegatecall\{|\.staticcall\{/gi),
    });
  }

  return indicators;
}

function findOccurrences(content: string, pattern: RegExp): { line: number; context: string }[] {
  const occurrences: { line: number; context: string }[] = [];
  const lines = content.split("\n");

  let match;
  const contentForRegex = content;
  while ((match = pattern.exec(contentForRegex)) !== null) {
    const line = getLineNumber(content, match.index);
    const context = lines.slice(Math.max(0, line - 2), line + 2).join("\n");
    occurrences.push({ line, context });
  }

  return occurrences;
}

function parseParameters(paramsStr: string): { name: string; type: string; isIndexed?: boolean }[] {
  if (!paramsStr.trim()) return [];

  return paramsStr.split(",").map((param) => {
    const trimmed = param.trim();
    const indexed = trimmed.includes("indexed");
    const parts = trimmed.replace("indexed", "").trim().split(/\s+/);

    if (parts.length >= 2) {
      return { name: parts[parts.length - 1], type: parts.slice(0, -1).join(" "), isIndexed: indexed };
    }
    return { name: "", type: parts[0] || "", isIndexed: indexed };
  });
}

function extractImports(content: string): string[] {
  const imports: string[] = [];
  const importRegex = /import\s+(?:[^;]+)\s+from\s+["']([^"']+)["']/gi;

  let match;
  while ((match = importRegex.exec(content)) !== null) {
    imports.push(match[1]);
  }

  return imports;
}

function getLineNumber(content: string, index: number): number {
  return content.slice(0, index).split("\n").length;
}

function inferRole(modifierName: string): string {
  const lowerName = modifierName.toLowerCase();
  if (lowerName.includes("owner")) return "owner";
  if (lowerName.includes("admin")) return "admin";
  if (lowerName.includes("manager")) return "manager";
  if (lowerName.includes("role")) return "role-based";
  return "privileged";
}

export const evmAnalyzer = {
  analyzeSolidity,
  detectSecurityIndicators,
};

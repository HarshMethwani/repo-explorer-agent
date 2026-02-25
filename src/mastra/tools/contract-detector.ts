import { createTool } from "@mastra/core/tools";
import { z } from "zod";
import * as fs from "fs/promises";
import type { ContractPlatform } from "../../types/index.js";

const contractDetectorInputSchema = z.object({
  filePath: z.string().describe("Path to the file to analyze"),
  content: z.string().optional().describe("File content (optional, will read if not provided)"),
});

const contractInfoSchema = z.object({
  name: z.string(),
  type: z.enum(["contract", "interface", "abstract", "library", "account", "module"]),
  isUpgradeable: z.boolean(),
  inherits: z.array(z.string()),
  imports: z.array(z.string()),
  lineCount: z.number(),
  hasPayableFunctions: z.boolean(),
  hasExternalCalls: z.boolean(),
  hasDelegateCall: z.boolean(),
  usesAccessControl: z.boolean(),
  estimatedRisk: z.enum(["critical", "high", "medium", "low"]),
});

const indicatorSchema = z.object({
  pattern: z.string(),
  description: z.string(),
  risk: z.enum(["critical", "high", "medium", "low"]),
});

const contractDetectorOutputSchema = z.object({
  detected: z.boolean(),
  platform: z.enum(["evm", "solana", "move", "unknown"]),
  language: z.string(),
  contracts: z.array(contractInfoSchema),
  indicators: z.array(indicatorSchema),
});

type ContractInfo = z.infer<typeof contractInfoSchema>;

const EVM_INDICATORS: Array<{ pattern: RegExp; description: string; risk: "critical" | "high" | "medium" | "low" }> = [
  { pattern: /pragma\s+solidity/i, description: "Solidity pragma declaration", risk: "low" },
  { pattern: /@openzeppelin/i, description: "OpenZeppelin imports", risk: "low" },
  { pattern: /contract\s+\w+\s+is/i, description: "Contract inheritance", risk: "medium" },
  { pattern: /function\s+\w+.*payable/i, description: "Payable function", risk: "high" },
  { pattern: /delegatecall/i, description: "Delegatecall usage", risk: "critical" },
  { pattern: /\.call\{|\.staticcall\{|\.send\(|\.transfer\(/i, description: "Low-level calls", risk: "high" },
  { pattern: /onlyOwner|onlyAdmin|onlyRole/i, description: "Access control modifiers", risk: "medium" },
  { pattern: /ReentrancyGuard|nonReentrant/i, description: "Reentrancy protection", risk: "medium" },
  { pattern: /upgradeable|proxy|implementation/i, description: "Upgradeable pattern", risk: "high" },
  { pattern: /ERC20|ERC721|ERC1155/i, description: "Token standard", risk: "high" },
  { pattern: /oracle|priceFeed|getPrice/i, description: "Oracle integration", risk: "high" },
  { pattern: /flashLoan|flash/i, description: "Flash loan functionality", risk: "critical" },
];

const SOLANA_INDICATORS: Array<{ pattern: RegExp; description: string; risk: "critical" | "high" | "medium" | "low" }> = [
  { pattern: /use\s+anchor_lang/i, description: "Anchor framework", risk: "low" },
  { pattern: /#\[program\]/i, description: "Anchor program", risk: "medium" },
  { pattern: /#\[account\]/i, description: "Anchor account", risk: "medium" },
  { pattern: /Context</i, description: "Anchor context", risk: "medium" },
  { pattern: /invoke|invoke_signed/i, description: "CPI calls", risk: "high" },
  { pattern: /is_signer|is_writable/i, description: "Account validation", risk: "medium" },
  { pattern: /PDA|find_program_address/i, description: "PDA derivation", risk: "high" },
  { pattern: /realloc/i, description: "Account reallocation", risk: "high" },
  { pattern: /solana_program::/i, description: "Native Solana program", risk: "medium" },
];

const MOVE_INDICATORS: Array<{ pattern: RegExp; description: string; risk: "critical" | "high" | "medium" | "low" }> = [
  { pattern: /module\s+\w+::\w+/i, description: "Move module", risk: "low" },
  { pattern: /struct\s+\w+\s+has\s+key/i, description: "Resource struct", risk: "high" },
  { pattern: /public\s+entry\s+fun/i, description: "Entry function", risk: "medium" },
  { pattern: /borrow_global|borrow_global_mut/i, description: "Resource access", risk: "high" },
  { pattern: /move_to|move_from/i, description: "Resource transfer", risk: "high" },
  { pattern: /acquires\s+\w+/i, description: "Resource acquisition", risk: "medium" },
  { pattern: /sui::|aptos::/i, description: "Platform-specific", risk: "medium" },
];

function detectPlatform(content: string): { platform: ContractPlatform; language: string } {
  if (content.match(/pragma\s+solidity/i)) {
    return { platform: "evm", language: "Solidity" };
  }
  if (content.match(/@vyper|def\s+\w+\([^)]*\):/)) {
    return { platform: "evm", language: "Vyper" };
  }
  if (content.match(/use\s+(anchor_lang|solana_program)/i)) {
    return { platform: "solana", language: "Rust" };
  }
  if (content.match(/module\s+\w+::\w+/)) {
    return { platform: "move", language: "Move" };
  }
  return { platform: "unknown", language: "Unknown" };
}

function extractContractBody(content: string, startIndex: number): string {
  let braceCount = 0;
  let inContract = false;
  let body = "";

  for (let i = startIndex; i < content.length; i++) {
    if (content[i] === "{") {
      braceCount++;
      inContract = true;
    }
    if (inContract) {
      body += content[i];
    }
    if (content[i] === "}") {
      braceCount--;
      if (braceCount === 0) break;
    }
  }

  return body;
}

function extractImports(content: string): string[] {
  const imports: string[] = [];
  const importMatches = content.matchAll(/import\s+[^;]+;/gi);
  for (const match of importMatches) {
    imports.push(match[0]);
  }
  return imports;
}

function extractContracts(content: string, platform: ContractPlatform): ContractInfo[] {
  const contracts: ContractInfo[] = [];

  if (platform === "evm") {
    const contractMatches = content.matchAll(
      /(?:abstract\s+)?(?:contract|interface|library)\s+(\w+)(?:\s+is\s+([^{]+))?\s*\{/gi
    );

    for (const match of contractMatches) {
      const name = match[1];
      const inheritance = match[2]?.split(",").map((s) => s.trim()).filter(Boolean) || [];
      const type = content.slice(0, match.index).includes("abstract")
        ? "abstract"
        : content.slice(match.index, (match.index || 0) + 20).includes("interface")
        ? "interface"
        : content.slice(match.index, (match.index || 0) + 20).includes("library")
        ? "library"
        : "contract";

      const contractBody = extractContractBody(content, match.index || 0);

      contracts.push({
        name,
        type,
        isUpgradeable: /upgradeable|proxy|initializer/i.test(contractBody),
        inherits: inheritance,
        imports: extractImports(content),
        lineCount: contractBody.split("\n").length,
        hasPayableFunctions: /function\s+\w+.*payable/i.test(contractBody),
        hasExternalCalls: /\.call\{|\.staticcall\{|\.delegatecall\{/i.test(contractBody),
        hasDelegateCall: /delegatecall/i.test(contractBody),
        usesAccessControl: /onlyOwner|onlyAdmin|onlyRole|AccessControl/i.test(contractBody),
        estimatedRisk: estimateRisk(contractBody),
      });
    }
  } else if (platform === "solana") {
    const moduleMatches = content.matchAll(/pub\s+mod\s+(\w+)/gi);
    for (const match of moduleMatches) {
      contracts.push({
        name: match[1],
        type: "module",
        isUpgradeable: false,
        inherits: [],
        imports: [],
        lineCount: content.split("\n").length,
        hasPayableFunctions: false,
        hasExternalCalls: /invoke|invoke_signed/i.test(content),
        hasDelegateCall: false,
        usesAccessControl: /is_signer/i.test(content),
        estimatedRisk: estimateRisk(content),
      });
    }
  } else if (platform === "move") {
    const moduleMatch = content.match(/module\s+(\w+)::(\w+)/);
    if (moduleMatch) {
      contracts.push({
        name: moduleMatch[2],
        type: "module",
        isUpgradeable: false,
        inherits: [],
        imports: extractImports(content),
        lineCount: content.split("\n").length,
        hasPayableFunctions: false,
        hasExternalCalls: false,
        hasDelegateCall: false,
        usesAccessControl: false,
        estimatedRisk: estimateRisk(content),
      });
    }
  }

  return contracts;
}

function findIndicators(
  content: string,
  platform: ContractPlatform
): z.infer<typeof indicatorSchema>[] {
  const indicators: z.infer<typeof indicatorSchema>[] = [];
  let patterns: typeof EVM_INDICATORS = [];

  switch (platform) {
    case "evm":
      patterns = EVM_INDICATORS;
      break;
    case "solana":
      patterns = SOLANA_INDICATORS;
      break;
    case "move":
      patterns = MOVE_INDICATORS;
      break;
    default:
      return indicators;
  }

  for (const { pattern, description, risk } of patterns) {
    if (pattern.test(content)) {
      indicators.push({ pattern: pattern.source, description, risk });
    }
  }

  return indicators;
}

function estimateRisk(content: string): "critical" | "high" | "medium" | "low" {
  if (/delegatecall|selfdestruct|tx\.origin|extcodesize/i.test(content)) return "critical";
  if (/call\{|\.send\(|\.transfer\(|payable|flash/i.test(content)) return "high";
  if (/external|public\s+function|oracle/i.test(content)) return "medium";
  return "low";
}

export const contractDetectorTool = createTool({
  id: "contract-detector",
  description: `Detects and analyzes smart contracts in a file.
Identifies:
- Contract platform (EVM/Solana/Move)
- Contract type (contract/interface/library/abstract)
- Security indicators and risk factors
- Inheritance and dependencies`,
  inputSchema: contractDetectorInputSchema,
  outputSchema: contractDetectorOutputSchema,
  execute: async (inputData) => {
    const { filePath, content: providedContent } = inputData;

    let content: string;
    try {
      content = providedContent || (await fs.readFile(filePath, "utf-8"));
    } catch {
      return {
        detected: false,
        platform: "unknown" as ContractPlatform,
        language: "Unknown",
        contracts: [],
        indicators: [],
      };
    }

    const { platform, language } = detectPlatform(content);

    if (platform === "unknown") {
      return {
        detected: false,
        platform,
        language,
        contracts: [],
        indicators: [],
      };
    }

    const contracts = extractContracts(content, platform);
    const indicators = findIndicators(content, platform);

    return {
      detected: contracts.length > 0,
      platform,
      language,
      contracts,
      indicators,
    };
  },
});

export type ContractDetectorOutput = z.infer<typeof contractDetectorOutputSchema>;

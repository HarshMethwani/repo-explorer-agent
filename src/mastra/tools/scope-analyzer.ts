import { createTool } from "@mastra/core/tools";
import { z } from "zod";
import type { SecurityRelevance } from "../../types/index.js";

const scopeAnalyzerInputSchema = z.object({
  scopeFiles: z.array(z.string()).describe("List of file paths that are in scope"),
  currentFile: z.string().describe("The file currently being analyzed"),
  imports: z.array(z.string()).describe("Import statements found in current file"),
  repoStructure: z.record(z.string(), z.array(z.string())).optional().describe("Files by extension from repo crawl"),
});

const scopeAnalyzerOutputSchema = z.object({
  filesToAccess: z.array(
    z.object({
      path: z.string(),
      reason: z.string(),
      securityRelevance: z.enum(["critical", "high", "medium", "low"]),
      purpose: z.enum(["inheritance", "interface", "library", "constant", "type", "other"]),
    })
  ),
  skippedFiles: z.array(
    z.object({
      path: z.string(),
      reason: z.string(),
      category: z.enum(["test", "mock", "script", "deploy", "docs", "config", "utility"]),
    })
  ),
  scopeAnalysis: z.object({
    inScopeCount: z.number(),
    outOfScopeRequested: z.number(),
    skippedCount: z.number(),
  }),
});

type Purpose = "inheritance" | "interface" | "library" | "constant" | "type" | "other";
type SkipCategory = "test" | "mock" | "script" | "deploy" | "docs" | "config" | "utility";

const SKIP_PATTERNS: Array<{ pattern: RegExp; category: SkipCategory; reason: string }> = [
  { pattern: /test/i, category: "test", reason: "Test file, no production security impact" },
  { pattern: /mock/i, category: "mock", reason: "Mock contract for testing" },
  { pattern: /spec/i, category: "test", reason: "Specification/test file" },
  { pattern: /\.t\./, category: "test", reason: "Test file" },
  { pattern: /script/i, category: "script", reason: "Deployment or utility script" },
  { pattern: /deploy/i, category: "deploy", reason: "Deployment script" },
  { pattern: /migrations?/i, category: "deploy", reason: "Migration script" },
  { pattern: /utils?\/format/i, category: "utility", reason: "Formatting utility, no security logic" },
  { pattern: /helpers?\/test/i, category: "test", reason: "Test helper" },
  { pattern: /\.md$/, category: "docs", reason: "Documentation file" },
  { pattern: /\.json$/, category: "config", reason: "Configuration file" },
];

function detectImportPurpose(importPath: string): Purpose {
  if (importPath.includes("interface") || importPath.match(/I[A-Z][a-zA-Z]+\.sol$/)) {
    return "interface";
  }
  if (importPath.includes("lib") || importPath.includes("Lib")) {
    return "library";
  }
  if (importPath.includes("constant") || importPath.includes("Constant")) {
    return "constant";
  }
  if (importPath.includes("types") || importPath.includes("Types")) {
    return "type";
  }
  return "inheritance";
}

function shouldSkipFile(filePath: string): { skip: boolean; category?: SkipCategory; reason?: string } {
  for (const { pattern, category, reason } of SKIP_PATTERNS) {
    if (pattern.test(filePath)) {
      return { skip: true, category, reason };
    }
  }
  return { skip: false };
}

function assessSecurityRelevance(importPath: string, purpose: Purpose): SecurityRelevance {
  if (purpose === "inheritance") {
    if (importPath.match(/Ownable|AccessControl|Pausable|ReentrancyGuard/i)) {
      return "critical";
    }
    return "high";
  }
  if (purpose === "interface") {
    if (importPath.match(/ERC20|ERC721|ERC1155|Oracle|Vault|Pool/i)) {
      return "critical";
    }
    return "high";
  }
  if (purpose === "library") {
    if (importPath.match(/SafeMath|SafeERC20|Address|Math/i)) {
      return "critical";
    }
    return "medium";
  }
  if (purpose === "constant") {
    return "medium";
  }
  if (purpose === "type") {
    return "low";
  }
  return "medium";
}

function generateAccessReason(importPath: string, purpose: Purpose, relevance: SecurityRelevance): string {
  const reasons: Record<Purpose, Record<string, string>> = {
    inheritance: {
      critical: "Inherited contract defines access control or security modifiers",
      high: "Inherited contract affects state layout and function visibility",
      medium: "Base contract provides shared functionality",
      low: "Minor inheritance for code reuse",
    },
    interface: {
      critical: "Interface defines external protocol interactions (tokens, oracles)",
      high: "Interface defines function signatures for external calls",
      medium: "Interface for type definitions",
      low: "Utility interface",
    },
    library: {
      critical: "Library contains arithmetic or security-critical operations",
      high: "Library provides core business logic",
      medium: "Library provides utility functions",
      low: "Formatting or display library",
    },
    constant: {
      critical: "Constants define security parameters or limits",
      high: "Constants affect core logic conditions",
      medium: "Constants used in calculations",
      low: "Display or metadata constants",
    },
    type: {
      critical: "Type definitions for privileged data structures",
      high: "Core data type definitions",
      medium: "Supporting type definitions",
      low: "Utility type definitions",
    },
    other: {
      critical: "Critical dependency",
      high: "Important dependency",
      medium: "Supporting dependency",
      low: "Minor dependency",
    },
  };

  return reasons[purpose][relevance];
}

export const scopeAnalyzerTool = createTool({
  id: "scope-analyzer",
  description: `Analyzes imports and dependencies to determine which out-of-scope files 
are necessary for security analysis. Makes intelligent decisions about:
- Inherited contracts (critical for understanding state layout)
- Interfaces (define external attack surface)
- Libraries (may contain security-critical logic)
- Constants (affect logic conditions)

Returns justification for each out-of-scope access decision.`,
  inputSchema: scopeAnalyzerInputSchema,
  outputSchema: scopeAnalyzerOutputSchema,
  execute: async (inputData) => {
    const { scopeFiles, imports } = inputData;
    const scopeSet = new Set(scopeFiles);

    const filesToAccess: Array<{
      path: string;
      reason: string;
      securityRelevance: SecurityRelevance;
      purpose: Purpose;
    }> = [];
    const skippedFiles: Array<{ path: string; reason: string; category: SkipCategory }> = [];

    for (const importPath of imports) {
      const normalizedPath = importPath.replace(/^\.\//, "").replace(/\.\/\.\.\//g, "");

      if (scopeSet.has(normalizedPath)) {
        continue;
      }

      const skipResult = shouldSkipFile(normalizedPath);
      if (skipResult.skip && skipResult.category && skipResult.reason) {
        skippedFiles.push({
          path: normalizedPath,
          reason: skipResult.reason,
          category: skipResult.category,
        });
        continue;
      }

      const purpose = detectImportPurpose(normalizedPath);
      const securityRelevance = assessSecurityRelevance(normalizedPath, purpose);
      const reason = generateAccessReason(normalizedPath, purpose, securityRelevance);

      filesToAccess.push({
        path: normalizedPath,
        reason,
        securityRelevance,
        purpose,
      });
    }

    return {
      filesToAccess,
      skippedFiles,
      scopeAnalysis: {
        inScopeCount: scopeFiles.length,
        outOfScopeRequested: filesToAccess.length,
        skippedCount: skippedFiles.length,
      },
    };
  },
});

export type ScopeAnalyzerOutput = z.infer<typeof scopeAnalyzerOutputSchema>;

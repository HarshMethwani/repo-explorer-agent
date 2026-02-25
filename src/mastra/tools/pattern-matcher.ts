import { createTool } from "@mastra/core/tools";
import { z } from "zod";
import type { SecurityPattern, ContractPlatform } from "../../types/index.js";
import { EVM_PATTERNS, SOLANA_PATTERNS, MOVE_PATTERNS } from "../../types/pattern.js";

const patternMatcherInputSchema = z.object({
  content: z.string().describe("Source code content to analyze"),
  filePath: z.string().describe("Path to the file being analyzed"),
  platform: z.enum(["evm", "solana", "move", "unknown"]),
  contractName: z.string().optional(),
});

const matchSchema = z.object({
  patternId: z.string(),
  patternName: z.string(),
  severity: z.enum(["critical", "high", "medium", "low", "info"]),
  confidence: z.enum(["high", "medium", "low"]),
  category: z.string(),
  location: z.object({
    line: z.number(),
    column: z.number(),
    context: z.string(),
  }),
  description: z.string(),
  recommendation: z.string(),
  matchedCode: z.string(),
});

const patternMatcherOutputSchema = z.object({
  matches: z.array(matchSchema),
  summary: z.object({
    critical: z.number(),
    high: z.number(),
    medium: z.number(),
    low: z.number(),
    total: z.number(),
  }),
});

interface PatternMatch {
  patternId: string;
  patternName: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  confidence: "high" | "medium" | "low";
  category: string;
  location: {
    line: number;
    column: number;
    context: string;
  };
  description: string;
  recommendation: string;
  matchedCode: string;
}

interface DetectionResult {
  found: boolean;
  confidence: "high" | "medium" | "low";
  matches: { line: number; code: string }[];
}

const DETECTION_RULES: Record<string, (content: string) => DetectionResult> = {
  "EVM-001": (content): DetectionResult => {
    const matches: { line: number; code: string }[] = [];
    const lines = content.split("\n");
    let hasExternalCall = false;
    let hasStateChange = false;
    let callLine = -1;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/\.(call|delegatecall|staticcall)\s*\{|\.send\(|\.transfer\(/i.test(line)) {
        hasExternalCall = true;
        callLine = i + 1;
      }
      if (hasExternalCall && callLine < i && /\w+\s*=\s*[^;]+;|\w+\[.*\]\s*=/i.test(line)) {
        hasStateChange = true;
        matches.push({ line: callLine, code: lines[callLine - 1].trim() });
        break;
      }
    }

    const hasGuard = /nonReentrant|ReentrancyGuard/i.test(content);
    return {
      found: matches.length > 0 && !hasGuard,
      confidence: hasGuard ? "low" : hasStateChange ? "high" : "medium",
      matches,
    };
  },

  "EVM-002": (content): DetectionResult => {
    const matches: { line: number; code: string }[] = [];
    const lines = content.split("\n");

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/\.(call|delegatecall|staticcall|send)\s*\{/i.test(line)) {
        const nextLines = lines.slice(i + 1, i + 5).join("\n");
        if (!/require|revert|if\s*\(/i.test(nextLines)) {
          matches.push({ line: i + 1, code: line.trim() });
        }
      }
    }

    return { found: matches.length > 0, confidence: "high", matches };
  },

  "EVM-003": (content): DetectionResult => {
    const matches: { line: number; code: string }[] = [];
    const lines = content.split("\n");

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/tx\.origin/.test(line)) {
        const context = lines.slice(Math.max(0, i - 2), i + 3).join("\n");
        if (/require|if|modifier|onlyOwner|only/i.test(context)) {
          matches.push({ line: i + 1, code: line.trim() });
        }
      }
    }

    return { found: matches.length > 0, confidence: "high", matches };
  },

  "EVM-004": (content): DetectionResult => {
    const matches: { line: number; code: string }[] = [];
    const lines = content.split("\n");
    let inUnchecked = false;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/unchecked\s*\{/.test(line)) {
        inUnchecked = true;
      }
      if (inUnchecked && /\+\+|--|\+=|-=|\*=|\/=|\+|-|\*|\//.test(line)) {
        if (!/SafeMath|bound|require|if\s*\(/i.test(line)) {
          matches.push({ line: i + 1, code: line.trim() });
        }
      }
      if (inUnchecked && /\}/.test(line) && !/\{/.test(line)) {
        inUnchecked = false;
      }
    }

    return { found: matches.length > 0, confidence: "medium", matches };
  },

  "EVM-005": (content): DetectionResult => {
    const matches: { line: number; code: string }[] = [];
    const lines = content.split("\n");

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/function\s+(withdraw|claim|collect|sweep)/i.test(line)) {
        const funcBody = lines.slice(i, i + 20).join("\n");
        if (!/onlyOwner|onlyAdmin|onlyRole|require.*==.*owner/i.test(funcBody)) {
          matches.push({ line: i + 1, code: line.trim() });
        }
      }
    }

    return { found: matches.length > 0, confidence: "high", matches };
  },

  "EVM-006": (content): DetectionResult => {
    const matches: { line: number; code: string }[] = [];
    const lines = content.split("\n");

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/delegatecall/i.test(line)) {
        const context = lines.slice(Math.max(0, i - 5), i + 5).join("\n");
        if (/_address|target|implementation|addr/i.test(context) && !/immutable|constant/i.test(context)) {
          matches.push({ line: i + 1, code: line.trim() });
        }
      }
    }

    return { found: matches.length > 0, confidence: "high", matches };
  },

  "EVM-007": (content): DetectionResult => {
    const matches: { line: number; code: string }[] = [];
    const lines = content.split("\n");

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/function\s+set(Price|Rate|Oracle)/i.test(line)) {
        const funcBody = lines.slice(i, i + 15).join("\n");
        if (!/commit|reveal|deadline|timelock/i.test(funcBody)) {
          matches.push({ line: i + 1, code: line.trim() });
        }
      }
    }

    return { found: matches.length > 0, confidence: "medium", matches };
  },

  "EVM-008": (content): DetectionResult => {
    const matches: { line: number; code: string }[] = [];
    const lines = content.split("\n");

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/price|oracle|getPrice|latestRoundData/i.test(line)) {
        const context = lines.slice(Math.max(0, i - 3), i + 10).join("\n");
        if (!/TWAP|timeWeighted|average|multiple|chainlink/i.test(context)) {
          matches.push({ line: i + 1, code: line.trim() });
        }
      }
    }

    return { found: matches.length > 0, confidence: "medium", matches };
  },

  "SOL-001": (content): DetectionResult => {
    const matches: { line: number; code: string }[] = [];
    const lines = content.split("\n");

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/accounts?\s*:|Account\s*</i.test(line)) {
        const context = lines.slice(i, i + 10).join("\n");
        if (/authority|owner|signer/i.test(context) && !/is_signer|\.is_signer/i.test(context)) {
          matches.push({ line: i + 1, code: line.trim() });
        }
      }
    }

    return { found: matches.length > 0, confidence: "high", matches };
  },

  "SOL-002": (content): DetectionResult => {
    const matches: { line: number; code: string }[] = [];
    const lines = content.split("\n");

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/find_program_address|Pubkey::find_program_address/i.test(line)) {
        const context = lines.slice(i, i + 5).join("\n");
        if (!/bump|canonical/i.test(context)) {
          matches.push({ line: i + 1, code: line.trim() });
        }
      }
    }

    return { found: matches.length > 0, confidence: "medium", matches };
  },

  "SOL-003": (content): DetectionResult => {
    const matches: { line: number; code: string }[] = [];
    const lines = content.split("\n");

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/invoke|CpiContext/i.test(line)) {
        const context = lines.slice(Math.max(0, i - 5), i + 5).join("\n");
        if (/authority|signer/i.test(context) && !/is_signer|Signer\s*</i.test(context)) {
          matches.push({ line: i + 1, code: line.trim() });
        }
      }
    }

    return { found: matches.length > 0, confidence: "high", matches };
  },

  "SOL-004": (content): DetectionResult => {
    const matches: { line: number; code: string }[] = [];
    const lines = content.split("\n");

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/realloc/i.test(line)) {
        const context = lines.slice(i, i + 5).join("\n");
        if (!/require|if\s*\(|check/i.test(context)) {
          matches.push({ line: i + 1, code: line.trim() });
        }
      }
    }

    return { found: matches.length > 0, confidence: "medium", matches };
  },

  "MOV-001": (content): DetectionResult => {
    const matches: { line: number; code: string }[] = [];
    const lines = content.split("\n");

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/borrow_global_mut|move_from/i.test(line)) {
        const context = lines.slice(Math.max(0, i - 10), i).join("\n");
        if (!/Capability|acquire|assert!/i.test(context)) {
          matches.push({ line: i + 1, code: line.trim() });
        }
      }
    }

    return { found: matches.length > 0, confidence: "medium", matches };
  },

  "MOV-002": (content): DetectionResult => {
    const matches: { line: number; code: string }[] = [];
    const lines = content.split("\n");

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/borrow_global|exists</i.test(line)) {
        const funcStart = content.lastIndexOf("fun ", i);
        const funcEnd = content.indexOf("{", funcStart);
        if (funcStart > -1 && funcEnd > funcStart) {
          const funcSig = content.slice(funcStart, funcEnd);
          if (!/acquires\s+/.test(funcSig)) {
            matches.push({ line: i + 1, code: line.trim() });
          }
        }
      }
    }

    return { found: matches.length > 0, confidence: "high", matches };
  },
};

function getPatternsForPlatform(platform: ContractPlatform): SecurityPattern[] {
  switch (platform) {
    case "evm":
      return EVM_PATTERNS;
    case "solana":
      return SOLANA_PATTERNS;
    case "move":
      return MOVE_PATTERNS;
    default:
      return [];
  }
}

function getContext(content: string, line: number, contextLines: number = 2): string {
  const lines = content.split("\n");
  const start = Math.max(0, line - contextLines - 1);
  const end = Math.min(lines.length, line + contextLines);
  return lines.slice(start, end).join("\n");
}

function generateRecommendation(pattern: SecurityPattern): string {
  const recommendations: Record<string, string> = {
    "EVM-001": "Use ReentrancyGuard or follow checks-effects-interactions pattern. Move state changes before external calls.",
    "EVM-002": "Always check return values of low-level calls. Use require(success, 'error') or handle failures explicitly.",
    "EVM-003": "Replace tx.origin with msg.sender for authentication to prevent phishing attacks.",
    "EVM-004": "Add bounds checking for arithmetic operations in unchecked blocks, or use SafeMath.",
    "EVM-005": "Add access control modifier (onlyOwner, onlyRole) to privileged withdrawal functions.",
    "EVM-006": "Validate delegatecall targets are trusted and immutable. Use a whitelist pattern.",
    "EVM-007": "Implement commit-reveal scheme or timelock for price-sensitive operations.",
    "EVM-008": "Use TWAP or multiple oracle sources to prevent flash loan manipulation.",
    "SOL-001": "Always validate account.is_signer for accounts that should have authority.",
    "SOL-002": "Use canonical bump seeds stored in accounts, not dynamically derived.",
    "SOL-003": "Verify authority accounts are signers before CPI operations.",
    "SOL-004": "Add size validation and rent exemption checks for realloc operations.",
    "MOV-001": "Require capability tokens for privileged resource operations.",
    "MOV-002": "Add acquires annotation for functions that access resources.",
  };

  return recommendations[pattern.id] || "Review the identified pattern for potential security issues.";
}

export const patternMatcherTool = createTool({
  id: "pattern-matcher",
  description: `Scans code for known security vulnerability patterns.
Detects platform-specific vulnerabilities:
- EVM: Reentrancy, unchecked calls, tx.origin, arithmetic issues
- Solana: Signer validation, PDA collisions, CPI safety
- Move: Resource access, capability checks

Returns matches with severity, confidence, and remediation advice.`,
  inputSchema: patternMatcherInputSchema,
  outputSchema: patternMatcherOutputSchema,
  execute: async (inputData) => {
    const { content, platform } = inputData;
    const matches: PatternMatch[] = [];

    const patterns = getPatternsForPlatform(platform);

    for (const pattern of patterns) {
      const detector = DETECTION_RULES[pattern.id];
      if (!detector) continue;

      const result = detector(content);

      if (result.found) {
        for (const match of result.matches) {
          matches.push({
            patternId: pattern.id,
            patternName: pattern.name,
            severity: pattern.severity,
            confidence: result.confidence,
            category: pattern.category,
            location: {
              line: match.line,
              column: 1,
              context: getContext(content, match.line),
            },
            description: pattern.description,
            recommendation: generateRecommendation(pattern),
            matchedCode: match.code,
          });
        }
      }
    }

    const summary = {
      critical: matches.filter((m) => m.severity === "critical").length,
      high: matches.filter((m) => m.severity === "high").length,
      medium: matches.filter((m) => m.severity === "medium").length,
      low: matches.filter((m) => m.severity === "low").length,
      total: matches.length,
    };

    return { matches, summary };
  },
});

export type PatternMatcherOutput = z.infer<typeof patternMatcherOutputSchema>;

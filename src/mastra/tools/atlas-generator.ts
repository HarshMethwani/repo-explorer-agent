import { createTool } from "@mastra/core/tools";
import { z } from "zod";
import type { SecurityAtlas, AtlasMeta, ArchitectureOverview, FindingSummary } from "../../types/index.js";

const outOfScopeSchema = z.object({
  path: z.string(),
  reason: z.string(),
  securityRelevance: z.enum(["critical", "high", "medium", "low"]),
});

const contractInputSchema = z.object({
  name: z.string(),
  path: z.string(),
  platform: z.enum(["evm", "solana", "move", "unknown"]),
  analysis: z.any(),
});

const findingInputSchema = z.object({
  id: z.string(),
  title: z.string(),
  severity: z.enum(["critical", "high", "medium", "low", "info"]),
  category: z.string(),
  location: z.object({
    file: z.string(),
    start: z.object({ line: z.number(), column: z.number() }),
  }),
  description: z.string(),
  recommendation: z.string(),
});

const crossRefInputSchema = z.object({
  docFile: z.string(),
  codeFile: z.string(),
  relationship: z.string(),
  hasDiscrepancy: z.boolean(),
});

const atlasGeneratorInputSchema = z.object({
  repoPath: z.string(),
  scopeFiles: z.array(z.string()),
  outOfScopeAccessed: z.array(outOfScopeSchema),
  contracts: z.array(contractInputSchema),
  findings: z.array(findingInputSchema),
  crossReferences: z.array(crossRefInputSchema),
  platformsDetected: z.array(z.enum(["evm", "solana", "move", "unknown"])),
  analysisDurationMs: z.number(),
  modelUsed: z.string(),
});

const atlasGeneratorOutputSchema = z.object({
  atlas: z.any(),
  summary: z.object({
    totalFindings: z.number(),
    criticalFindings: z.number(),
    highFindings: z.number(),
    mediumFindings: z.number(),
    lowFindings: z.number(),
    totalContracts: z.number(),
    platformsAnalyzed: z.array(z.string()),
    scopeCoverage: z.number(),
    riskScore: z.number(),
  }),
  recommendations: z.array(z.string()),
});

type InputFinding = z.infer<typeof findingInputSchema>;
type InputContract = z.infer<typeof contractInputSchema>;
type InputOutOfScope = z.infer<typeof outOfScopeSchema>;
type InputCrossRef = z.infer<typeof crossRefInputSchema>;

function calculateRiskScore(findings: InputFinding[]): number {
  const weights = { critical: 10, high: 5, medium: 2, low: 1, info: 0 };
  let score = 0;
  for (const finding of findings) {
    score += weights[finding.severity] || 0;
  }
  return Math.min(100, score);
}

function generateRecommendations(findings: InputFinding[], platforms: string[]): string[] {
  const recommendations: string[] = [];

  const criticalCount = findings.filter((f) => f.severity === "critical").length;
  const highCount = findings.filter((f) => f.severity === "high").length;

  if (criticalCount > 0) {
    recommendations.push(`CRITICAL: Address ${criticalCount} critical finding(s) before deployment. These represent immediate security risks.`);
  }

  if (highCount > 3) {
    recommendations.push(`HIGH PRIORITY: ${highCount} high-severity findings detected. Conduct thorough review of access control and external interactions.`);
  }

  const reentrancyFindings = findings.filter((f) => f.category === "reentrancy");
  if (reentrancyFindings.length > 0) {
    recommendations.push("Implement ReentrancyGuard or follow checks-effects-interactions pattern across all external calls.");
  }

  const accessControlFindings = findings.filter((f) => f.category === "access-control");
  if (accessControlFindings.length > 0) {
    recommendations.push("Review and strengthen access control mechanisms. Consider using OpenZeppelin's AccessControl for role-based permissions.");
  }

  if (platforms.includes("evm")) {
    recommendations.push("Consider comprehensive fuzzing testing with Foundry or Echidna for arithmetic edge cases.");
    recommendations.push("Implement slither static analysis in CI/CD pipeline.");
  }

  if (platforms.includes("solana")) {
    recommendations.push("Run cargo clippy with Solana-specific lints and ensure all accounts are properly validated.");
  }

  if (platforms.includes("move")) {
    recommendations.push("Verify all resource operations have proper capability checks and acquires annotations.");
  }

  recommendations.push("Conduct professional security audit before mainnet deployment.");
  recommendations.push("Implement bug bounty program post-deployment for ongoing security research.");

  return recommendations;
}

function buildArchitectureOverview(
  contracts: InputContract[],
  findings: InputFinding[]
): ArchitectureOverview {
  const components = contracts.map((c) => ({
    name: c.name,
    type: c.analysis?.type || "contract",
    path: c.path,
    description: c.analysis?.description || `Smart contract: ${c.name}`,
    responsibilities: c.analysis?.responsibilities || [],
    connections: c.analysis?.dependencies || [],
  }));

  const entryPoints = contracts.flatMap((c) => {
    const funcs = c.analysis?.functions || [];
    return funcs
      .filter((f: { visibility: string }) => f.visibility === "public" || f.visibility === "external")
      .map((f: { name: string; isPayable: boolean }) => ({
        name: f.name,
        contract: c.name,
        type: f.isPayable ? "payable" : "view",
        riskLevel: f.isPayable ? "high" : "medium",
        description: `Entry point in ${c.name}`,
      }));
  });

  const trustBoundaries = [
    {
      id: "TB-001",
      name: "External Call Boundary",
      components: contracts.filter((c) => c.analysis?.hasExternalCalls).map((c) => c.name),
      assumptions: ["External contracts behave according to their interfaces"],
      risks: ["Reentrancy", "Unexpected reverts", "Gas griefing"],
    },
    {
      id: "TB-002",
      name: "Privileged Operations",
      components: contracts.filter((c) => c.analysis?.usesAccessControl).map((c) => c.name),
      assumptions: ["Only authorized addresses can call privileged functions"],
      risks: ["Compromised admin keys", "Centralization risks"],
    },
  ];

  const dataFlows = contracts.flatMap((c) => {
    const calls = c.analysis?.externalCalls || [];
    return calls.map((call: { target?: string }, idx: number) => ({
      id: `DF-${c.name}-${idx}`,
      from: c.name,
      to: call.target || "External",
      dataType: "value" in call ? "ETH/Token" : "Data",
      isExternal: true,
      hasValidation: false,
    }));
  });

  const externalDependencies = contracts.flatMap((c) => {
    const deps = c.analysis?.dependencies || [];
    return deps.map((dep: string) => ({
      name: dep,
      type: dep.match(/ERC|Token/i) ? "token" : dep.match(/Oracle/i) ? "oracle" : "protocol",
      trusted: !dep.includes("I") && !dep.includes("Interface"),
      riskNotes: [],
    }));
  });

  return {
    components,
    entryPoints,
    trustBoundaries,
    dataFlows,
    externalDependencies,
  };
}

export const atlasGeneratorTool = createTool({
  id: "atlas-generator",
  description: `Generates the final Security Atlas JSON document.
Compiles all analysis results into a structured format including:
- Metadata and scope information
- Architecture overview with trust boundaries
- Contract analyses and findings
- Cross-references and recommendations`,
  inputSchema: atlasGeneratorInputSchema,
  outputSchema: atlasGeneratorOutputSchema,
  execute: async (inputData) => {
    const {
      repoPath,
      scopeFiles,
      outOfScopeAccessed,
      contracts,
      findings,
      crossReferences,
      platformsDetected,
      analysisDurationMs,
      modelUsed,
    } = inputData;

    const meta: AtlasMeta = {
      repoPath,
      analyzedAt: new Date().toISOString(),
      analysisDurationMs,
      modelUsed,
      scopeFiles,
      outOfScopeAccessed: outOfScopeAccessed.map((o: InputOutOfScope) => ({
        path: o.path,
        reason: o.reason,
        securityRelevance: o.securityRelevance,
        accessedFrom: [],
        purpose: "other" as const,
      })),
      platformsDetected,
      totalContracts: contracts.length,
      totalFilesAnalyzed: scopeFiles.length + outOfScopeAccessed.length,
    };

    const architecture = buildArchitectureOverview(contracts, findings);

    const findingSummary: FindingSummary = {
      critical: findings.filter((f) => f.severity === "critical").length,
      high: findings.filter((f) => f.severity === "high").length,
      medium: findings.filter((f) => f.severity === "medium").length,
      low: findings.filter((f) => f.severity === "low").length,
      info: findings.filter((f) => f.severity === "info").length,
      total: findings.length,
      byCategory: findings.reduce(
        (acc, f) => {
          acc[f.category as keyof typeof acc] = (acc[f.category as keyof typeof acc] || 0) + 1;
          return acc;
        },
        {} as FindingSummary["byCategory"]
      ),
    };

    const recs = generateRecommendations(findings, platformsDetected);

    const atlas: SecurityAtlas = {
      meta,
      architecture,
      contracts: contracts.map((c: InputContract) => ({
        contract: {
          name: c.name,
          path: c.path,
          platform: c.platform,
          language: c.platform === "evm" ? "Solidity" : c.platform === "solana" ? "Rust" : "Move",
          isAbstract: false,
          isInterface: false,
          inherits: c.analysis?.inherits || [],
          importedBy: [],
          dependencies: c.analysis?.dependencies || [],
          sizeBytes: 0,
          linesOfCode: c.analysis?.lineCount || 0,
        },
        functions: c.analysis?.functions || [],
        stateVariables: c.analysis?.stateVariables || [],
        events: c.analysis?.events || [],
        modifiers: c.analysis?.modifiers || [],
        externalCalls: c.analysis?.externalCalls || [],
        entryPoints: c.analysis?.entryPoints || [],
        privilegedFunctions: c.analysis?.privilegedFunctions || [],
      })),
      findings: findings.map((f: InputFinding, idx: number) => ({
        ...f,
        id: f.id || `FIND-${idx + 1}`,
        confidence: "medium" as const,
        category: f.category as "reentrancy" | "access-control" | "arithmetic" | "unchecked-call" | "front-running" | "flash-loan" | "oracle-manipulation" | "signature-replay" | "minting-inflation" | "griefing" | "denial-of-service" | "information-disclosure" | "logic-error" | "state-manipulation" | "privilege-escalation" | "cpi-safety" | "account-validation" | "resource-ability" | "other",
        location: {
          file: f.location.file,
          start: f.location.start,
          end: f.location.start,
        },
        codeSnippet: {
          code: "",
          language: "solidity",
          startLine: f.location.start.line,
        },
        references: [],
        relatedPatterns: [],
        impact: "",
      })),
      crossReferences: crossReferences.map((cr: InputCrossRef) => ({
        docFile: cr.docFile,
        codeFile: cr.codeFile,
        relationship: cr.relationship as "implements" | "explains" | "contradicts" | "unclear",
        description: "",
        hasDiscrepancy: cr.hasDiscrepancy,
      })),
      summary: findingSummary,
      recommendations: recs,
    };

    const summary = {
      totalFindings: findings.length,
      criticalFindings: findingSummary.critical,
      highFindings: findingSummary.high,
      mediumFindings: findingSummary.medium,
      lowFindings: findingSummary.low,
      totalContracts: contracts.length,
      platformsAnalyzed: platformsDetected,
      scopeCoverage: (scopeFiles.length / (scopeFiles.length + outOfScopeAccessed.length)) * 100,
      riskScore: calculateRiskScore(findings),
    };

    return { atlas, summary, recommendations: recs };
  },
});

export type AtlasGeneratorOutput = z.infer<typeof atlasGeneratorOutputSchema>;

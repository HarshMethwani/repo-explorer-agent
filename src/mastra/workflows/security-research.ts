import { Workflow, Step, StepFlow } from "@mastra/core/workflows";
import { z } from "zod";
import type { SecurityAtlas, ContractPlatform } from "../../types/index.js";

const researchInputSchema = z.object({
  repoPath: z.string().describe("Path to the repository to analyze"),
  scopeFiles: z.array(z.string()).describe("List of in-scope file paths"),
  excludePatterns: z.array(z.string()).optional().describe("Patterns to exclude"),
  platform: z.enum(["evm", "solana", "move", "unknown"]).optional(),
});

const researchOutputSchema = z.object({
  atlas: z.any().describe("The complete Security Atlas JSON"),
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

const step1Output = z.object({
  repoPath: z.string(),
  fileTree: z.any(),
  filesByExtension: z.record(z.array(z.string())),
  detectedLanguages: z.array(z.any()),
});

const step2Output = z.object({
  scopeFiles: z.array(z.string()),
  outOfScopeAccessed: z.array(z.any()),
  allFilesToAnalyze: z.array(z.string()),
});

const step3Output = z.object({
  contracts: z.array(z.any()),
  platformsDetected: z.array(z.string()),
});

const step4Output = z.object({
  contracts: z.array(z.any()),
  allFindings: z.array(z.any()),
});

const step5Output = z.object({
  crossReferences: z.array(z.any()),
  documentationGaps: z.array(z.string()),
});

const step6Output = z.object({
  atlas: z.any(),
  summary: z.any(),
  recommendations: z.array(z.string()),
});

export const securityResearchWorkflow = new Workflow({
  name: "security-research",
  triggerSchema: researchInputSchema,
});

securityResearchWorkflow
  .step(
    new Step({
      id: "crawl-repository",
      outputSchema: step1Output,
      execute: async ({ context }) => {
        const input = context?.machineContext?.triggerData;
        const repoPath = input?.repoPath;
        const excludePatterns = input?.excludePatterns || [];

        const { repoCrawlerTool } = await import("../tools/repo-crawler.js");

        const result = await repoCrawlerTool.execute({
          repoPath,
          maxDepth: 15,
          excludePatterns,
        });

        return {
          repoPath,
          fileTree: result.root,
          filesByExtension: result.filesByExtension,
          detectedLanguages: result.detectedLanguages,
        };
      },
    })
  )
  .then(
    new Step({
      id: "analyze-scope",
      outputSchema: step2Output,
      execute: async ({ context }) => {
        const prevResult = context?.steps?.["crawl-repository"]?.output as z.infer<typeof step1Output>;
        const triggerData = context?.machineContext?.triggerData;
        const scopeFiles = triggerData?.scopeFiles || [];

        const { scopeAnalyzerTool } = await import("../tools/scope-analyzer.js");

        const allFilesToAnalyze = [...scopeFiles];
        const outOfScopeAccessed: Array<{
          path: string;
          reason: string;
          securityRelevance: "critical" | "high" | "medium" | "low";
        }> = [];

        for (const scopeFile of scopeFiles) {
          const result = await scopeAnalyzerTool.execute({
            scopeFiles,
            currentFile: scopeFile,
            imports: Object.keys(prevResult.filesByExtension)
              .filter((ext) => ext === ".sol" || ext === ".rs" || ext === ".move")
              .flatMap((ext) => prevResult.filesByExtension[ext])
              .slice(0, 20),
          });

          for (const file of result.filesToAccess) {
            if (!allFilesToAnalyze.includes(file.path)) {
              allFilesToAnalyze.push(file.path);
              outOfScopeAccessed.push({
                path: file.path,
                reason: file.reason,
                securityRelevance: file.securityRelevance,
              });
            }
          }
        }

        return {
          scopeFiles,
          outOfScopeAccessed,
          allFilesToAnalyze,
        };
      },
    })
  )
  .then(
    new Step({
      id: "detect-contracts",
      outputSchema: step3Output,
      execute: async ({ context }) => {
        const prevResult = context?.steps?.["analyze-scope"]?.output as z.infer<typeof step2Output>;
        const crawlResult = context?.steps?.["crawl-repository"]?.output as z.infer<typeof step1Output>;

        const { contractDetectorTool } = await import("../tools/contract-detector.js");
        const * as fs from "fs/promises";

        const contracts: Array<{
          name: string;
          path: string;
          platform: ContractPlatform;
          analysis: any;
        }> = [];
        const platformsDetected = new Set<ContractPlatform>();

        const filesToCheck = [
          ...(crawlResult.filesByExtension[".sol"] || []),
          ...(crawlResult.filesByExtension[".vy"] || []),
          ...(crawlResult.filesByExtension[".rs"] || []),
          ...(crawlResult.filesByExtension[".move"] || []),
        ].filter((f) => prevResult.allFilesToAnalyze.some((s) => f.endsWith(s) || s.endsWith(f)));

        for (const filePath of filesToCheck.slice(0, 50)) {
          try {
            const fullPath = `${crawlResult.repoPath}/${filePath}`;
            const content = await fs.readFile(fullPath, "utf-8");

            const result = await contractDetectorTool.execute({
              filePath: fullPath,
              content,
            });

            if (result.detected) {
              platformsDetected.add(result.platform);

              for (const contract of result.contracts) {
                contracts.push({
                  name: contract.name,
                  path: filePath,
                  platform: result.platform,
                  analysis: {
                    type: contract.type,
                    inherits: contract.inherits,
                    lineCount: contract.lineCount,
                    hasPayableFunctions: contract.hasPayableFunctions,
                    hasExternalCalls: contract.hasExternalCalls,
                    hasDelegateCall: contract.hasDelegateCall,
                    usesAccessControl: contract.usesAccessControl,
                    estimatedRisk: contract.estimatedRisk,
                    dependencies: contract.imports,
                  },
                });
              }
            }
          } catch (e) {
            // Skip files that can't be read
          }
        }

        return {
          contracts,
          platformsDetected: Array.from(platformsDetected),
        };
      },
    })
  )
  .then(
    new Step({
      id: "pattern-match",
      outputSchema: step4Output,
      execute: async ({ context }) => {
        const prevResult = context?.steps?.["detect-contracts"]?.output as z.infer<typeof step3Output>;
        const crawlResult = context?.steps?.["crawl-repository"]?.output as z.infer<typeof step1Output>;

        const { patternMatcherTool } = await import("../tools/pattern-matcher.js");
        const * as fs from "fs/promises";

        const allFindings: Array<{
          id: string;
          title: string;
          severity: "critical" | "high" | "medium" | "low" | "info";
          category: string;
          location: { file: string; start: { line: number; column: number } };
          description: string;
          recommendation: string;
        }> = [];

        const contracts = prevResult.contracts;

        for (const contract of contracts) {
          try {
            const fullPath = `${crawlResult.repoPath}/${contract.path}`;
            const content = await fs.readFile(fullPath, "utf-8");

            const result = await patternMatcherTool.execute({
              content,
              filePath: contract.path,
              platform: contract.platform,
              contractName: contract.name,
            });

            for (const match of result.matches) {
              allFindings.push({
                id: match.patternId,
                title: match.patternName,
                severity: match.severity,
                category: match.category,
                location: {
                  file: contract.path,
                  start: { line: match.location.line, column: match.location.column },
                },
                description: match.description,
                recommendation: match.recommendation,
              });
            }

            contract.analysis = {
              ...contract.analysis,
              findings: result.matches,
              findingsSummary: result.summary,
            };
          } catch (e) {
            // Skip on error
          }
        }

        return {
          contracts,
          allFindings,
        };
      },
    })
  )
  .then(
    new Step({
      id: "cross-reference-docs",
      outputSchema: step5Output,
      execute: async ({ context }) => {
        const contractResult = context?.steps?.["detect-contracts"]?.output as z.infer<typeof step3Output>;
        const crawlResult = context?.steps?.["crawl-repository"]?.output as z.infer<typeof step1Output>;

        const { docCrossReferencerTool } = await import("../tools/doc-cross-referencer.js");

        const crossReferences: Array<{
          docFile: string;
          codeFile: string;
          relationship: string;
          hasDiscrepancy: boolean;
        }> = [];
        const documentationGaps: string[] = [];

        const mdFiles = crawlResult.filesByExtension[".md"] || [];
        const codeFiles = contractResult.contracts.map((c) => c.path);

        for (const docFile of mdFiles.slice(0, 10)) {
          try {
            const result = await docCrossReferencerTool.execute({
              docPath: `${crawlResult.repoPath}/${docFile}`,
              codePaths: codeFiles.map((f) => `${crawlResult.repoPath}/${f}`),
            });

            for (const ref of result.references) {
              crossReferences.push({
                docFile,
                codeFile: ref.codeFile,
                relationship: ref.relationship,
                hasDiscrepancy: ref.hasDiscrepancy,
              });
            }

            documentationGaps.push(...result.summary.undocumentedCode);
          } catch (e) {
            // Skip on error
          }
        }

        return {
          crossReferences,
          documentationGaps: [...new Set(documentationGaps)],
        };
      },
    })
  )
  .then(
    new Step({
      id: "generate-atlas",
      outputSchema: step6Output,
      execute: async ({ context }) => {
        const crawlResult = context?.steps?.["crawl-repository"]?.output as z.infer<typeof step1Output>;
        const scopeResult = context?.steps?.["analyze-scope"]?.output as z.infer<typeof step2Output>;
        const contractResult = context?.steps?.["detect-contracts"]?.output as z.infer<typeof step3Output>;
        const patternResult = context?.steps?.["pattern-match"]?.output as z.infer<typeof step4Output>;
        const docResult = context?.steps?.["cross-reference-docs"]?.output as z.infer<typeof step5Output>;
        const triggerData = context?.machineContext?.triggerData;

        const { atlasGeneratorTool } = await import("../tools/atlas-generator.js");

        const result = await atlasGeneratorTool.execute({
          repoPath: crawlResult.repoPath,
          scopeFiles: scopeResult.scopeFiles,
          outOfScopeAccessed: scopeResult.outOfScopeAccessed,
          contracts: contractResult.contracts,
          findings: patternResult.allFindings,
          crossReferences: docResult.crossReferences,
          platformsDetected: contractResult.platformsDetected as ContractPlatform[],
          analysisDurationMs: 0,
          modelUsed: "anthropic/claude-3-5-sonnet-20241022",
        });

        return {
          atlas: result.atlas,
          summary: result.summary,
          recommendations: result.recommendations,
        };
      },
    })
  );

securityResearchWorkflow.commit();

export type SecurityResearchWorkflow = typeof securityResearchWorkflow;

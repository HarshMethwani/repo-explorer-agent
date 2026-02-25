import { createTool } from "@mastra/core/tools";
import { z } from "zod";
import * as fs from "fs/promises";

const referenceSchema = z.object({
  docSection: z.string(),
  docLine: z.number(),
  codeFile: z.string(),
  codeElement: z.string(),
  codeLine: z.number(),
  relationship: z.enum(["implements", "explains", "contradicts", "unclear"]),
  hasDiscrepancy: z.boolean(),
  discrepancyDetails: z.string().optional(),
});

const docCrossReferencerInputSchema = z.object({
  docPath: z.string().describe("Path to documentation file"),
  codePaths: z.array(z.string()).describe("Paths to code files to cross-reference"),
  docContent: z.string().optional(),
  codeContents: z.record(z.string(), z.string()).optional(),
});

const docCrossReferencerOutputSchema = z.object({
  references: z.array(referenceSchema),
  summary: z.object({
    totalReferences: z.number(),
    discrepancies: z.number(),
    undocumentedCode: z.array(z.string()),
    orphanedDocs: z.array(z.string()),
  }),
});

interface DocSection {
  title: string;
  content: string;
  line: number;
  codeRefs: string[];
}

interface CodeElement {
  name: string;
  type: "function" | "contract" | "variable" | "event" | "modifier";
  line: number;
  file: string;
}

function parseNatSpec(content: string): DocSection[] {
  const sections: DocSection[] = [];
  const lines = content.split("\n");
  let currentSection: Partial<DocSection> | null = null;
  let sectionStartLine = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();

    if (line.startsWith("/**") || line.startsWith("///")) {
      currentSection = { content: "", codeRefs: [], line: i + 1 };
      sectionStartLine = i + 1;
    }

    if (currentSection) {
      currentSection.content += line + "\n";

      const titleMatch = line.match(/@title\s+(.+)/);
      if (titleMatch) {
        currentSection.title = titleMatch[1];
      }

      const devMatch = line.match(/@dev\s+(.+)/);
      if (devMatch && !currentSection.title) {
        currentSection.title = devMatch[1].slice(0, 50) + "...";
      }

      const noticeMatch = line.match(/@notice\s+(.+)/);
      if (noticeMatch && !currentSection.title) {
        currentSection.title = noticeMatch[1].slice(0, 50) + "...";
      }

      const paramMatches = line.matchAll(/@param\s+(\w+)/g);
      for (const match of paramMatches) {
        currentSection.codeRefs!.push(match[1]);
      }

      const returnMatch = line.match(/@return\s+(\w+)/);
      if (returnMatch) {
        currentSection.codeRefs!.push(returnMatch[1]);
      }

      if (line.includes("*/")) {
        const nextLine = lines[i + 1]?.trim() || "";
        const funcMatch = nextLine.match(/function\s+(\w+)/);
        const contractMatch = nextLine.match(/contract\s+(\w+)/);
        const eventMatch = nextLine.match(/event\s+(\w+)/);
        const modifierMatch = nextLine.match(/modifier\s+(\w+)/);

        if (funcMatch) currentSection.codeRefs!.push(funcMatch[1]);
        if (contractMatch) currentSection.codeRefs!.push(contractMatch[1]);
        if (eventMatch) currentSection.codeRefs!.push(eventMatch[1]);
        if (modifierMatch) currentSection.codeRefs!.push(modifierMatch[1]);

        if (!currentSection.title) {
          currentSection.title = `Documentation at line ${sectionStartLine}`;
        }

        sections.push(currentSection as DocSection);
        currentSection = null;
      }
    }
  }

  return sections;
}

function parseMarkdown(content: string): DocSection[] {
  const sections: DocSection[] = [];
  const lines = content.split("\n");
  let currentSection: Partial<DocSection> | null = null;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    if (line.startsWith("# ")) {
      if (currentSection && currentSection.content) {
        sections.push(currentSection as DocSection);
      }
      currentSection = {
        title: line.slice(2).trim(),
        content: "",
        line: i + 1,
        codeRefs: [],
      };
    } else if (currentSection) {
      currentSection.content += line + "\n";

      const codeRefs = line.matchAll(/`([^`]+)`/g);
      for (const match of codeRefs) {
        currentSection.codeRefs!.push(match[1]);
      }

      const solidityRefs = line.matchAll(/\b(function|contract|event|modifier)\s+(\w+)/g);
      for (const match of solidityRefs) {
        currentSection.codeRefs!.push(match[2]);
      }
    }
  }

  if (currentSection && currentSection.content) {
    sections.push(currentSection as DocSection);
  }

  return sections;
}

function extractCodeElements(content: string, filePath: string): CodeElement[] {
  const elements: CodeElement[] = [];
  const lines = content.split("\n");

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    const funcMatch = line.match(/function\s+(\w+)/);
    if (funcMatch) {
      elements.push({ name: funcMatch[1], type: "function", line: i + 1, file: filePath });
    }

    const contractMatch = line.match(/(?:abstract\s+)?(?:contract|interface|library)\s+(\w+)/);
    if (contractMatch) {
      elements.push({ name: contractMatch[1], type: "contract", line: i + 1, file: filePath });
    }

    const eventMatch = line.match(/event\s+(\w+)/);
    if (eventMatch) {
      elements.push({ name: eventMatch[1], type: "event", line: i + 1, file: filePath });
    }

    const modifierMatch = line.match(/modifier\s+(\w+)/);
    if (modifierMatch) {
      elements.push({ name: modifierMatch[1], type: "modifier", line: i + 1, file: filePath });
    }

    const varMatch = line.match(/(?:uint|address|bool|bytes|string|mapping)\s+(?:public|internal|private)?\s*(\w+)/);
    if (varMatch) {
      elements.push({ name: varMatch[1], type: "variable", line: i + 1, file: filePath });
    }
  }

  return elements;
}

function compareDocAndCode(
  docSection: DocSection,
  codeElement: CodeElement
): {
  relationship: "implements" | "explains" | "contradicts" | "unclear";
  hasDiscrepancy: boolean;
  discrepancyDetails?: string;
} {
  const docLower = docSection.content.toLowerCase();
  const elementName = codeElement.name.toLowerCase();

  if (docSection.codeRefs.includes(codeElement.name)) {
    return { relationship: "explains", hasDiscrepancy: false };
  }

  if (elementName.includes("withdraw") && docLower.includes("deposit")) {
    return {
      relationship: "contradicts",
      hasDiscrepancy: true,
      discrepancyDetails: `Documentation mentions deposit but code element is ${codeElement.name}`,
    };
  }

  if (elementName.includes("owner") && !docLower.includes("owner")) {
    return {
      relationship: "unclear",
      hasDiscrepancy: true,
      discrepancyDetails: `Privileged function ${codeElement.name} not documented in security section`,
    };
  }

  return { relationship: "implements", hasDiscrepancy: false };
}

export const docCrossReferencerTool = createTool({
  id: "doc-cross-referencer",
  description: `Cross-references documentation with code to identify:
- NatSpec documentation completeness
- Discrepancies between docs and implementation
- Undocumented security-critical functions
- Orphaned documentation

Supports NatSpec (Solidity), Markdown, and inline comments.`,
  inputSchema: docCrossReferencerInputSchema,
  outputSchema: docCrossReferencerOutputSchema,
  execute: async (inputData) => {
    const { docPath, codePaths, docContent: providedDoc, codeContents: providedCode } = inputData;

    let docContent: string;
    try {
      docContent = providedDoc || (await fs.readFile(docPath, "utf-8"));
    } catch {
      return {
        references: [],
        summary: { totalReferences: 0, discrepancies: 0, undocumentedCode: codePaths, orphanedDocs: [] },
      };
    }

    const codeContentsMap: Record<string, string> = {};
    for (const codePath of codePaths) {
      try {
        const existing = providedCode?.[codePath];
        codeContentsMap[codePath] = existing ?? (await fs.readFile(codePath, "utf-8"));
      } catch {
        codeContentsMap[codePath] = "";
      }
    }

    const isMarkdown = docPath.endsWith(".md") || docPath.startsWith("#");
    const docSections = isMarkdown ? parseMarkdown(docContent) : parseNatSpec(docContent);

    const allCodeElements: CodeElement[] = [];
    for (const [filePath, content] of Object.entries(codeContentsMap)) {
      allCodeElements.push(...extractCodeElements(content, filePath));
    }

    const references: z.infer<typeof referenceSchema>[] = [];
    const documentedElements = new Set<string>();

    for (const section of docSections) {
      for (const ref of section.codeRefs) {
        const matchingElements = allCodeElements.filter((el) => el.name === ref);
        for (const element of matchingElements) {
          documentedElements.add(`${element.file}:${element.name}`);
          const comparison = compareDocAndCode(section, element);

          references.push({
            docSection: section.title,
            docLine: section.line,
            codeFile: element.file,
            codeElement: element.name,
            codeLine: element.line,
            relationship: comparison.relationship,
            hasDiscrepancy: comparison.hasDiscrepancy,
            discrepancyDetails: comparison.discrepancyDetails,
          });
        }
      }
    }

    const undocumentedCode = allCodeElements
      .filter((el) => el.type === "function" || el.type === "contract")
      .filter((el) => !documentedElements.has(`${el.file}:${el.name}`))
      .map((el) => `${el.file}:${el.name}`);

    const orphanedDocs = docSections.filter((s) => s.codeRefs.length === 0).map((s) => `${docPath}:${s.line} - ${s.title}`);

    return {
      references,
      summary: {
        totalReferences: references.length,
        discrepancies: references.filter((r) => r.hasDiscrepancy).length,
        undocumentedCode: [...new Set(undocumentedCode)],
        orphanedDocs,
      },
    };
  },
});

export type DocCrossReferencerOutput = z.infer<typeof docCrossReferencerOutputSchema>;

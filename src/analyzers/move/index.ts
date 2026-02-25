import type { EntryPoint } from "../../types/index.js";

export interface MoveAnalysisResult {
  module: {
    name: string;
    path: string;
    platform: "move";
    language: string;
    address: string;
    dependencies: string[];
    linesOfCode: number;
  };
  structs: MoveStruct[];
  functions: MoveFunction[];
  resources: MoveResource[];
  entryPoints: EntryPoint[];
  securityIndicators: MoveSecurityIndicator[];
}

export interface MoveStruct {
  name: string;
  abilities: string[];
  hasKey: boolean;
  hasStore: boolean;
  fields: { name: string; type: string }[];
}

export interface MoveFunction {
  name: string;
  visibility: "public" | "public(script)" | "friend" | "private";
  isEntry: boolean;
  acquires: string[];
  parameters: { name: string; type: string }[];
  location: { file: string; line: number };
}

export interface MoveResource {
  name: string;
  hasKey: boolean;
  hasStore: boolean;
  accessFunctions: string[];
}

export interface MoveSecurityIndicator {
  type: string;
  description: string;
  severity: "critical" | "high" | "medium" | "low";
  locations: { line: number; context: string }[];
}

export function analyzeMove(content: string, filePath: string): MoveAnalysisResult | null {
  const moduleMatch = content.match(/module\s+(\w+)::(\w+)/);
  if (!moduleMatch) return null;

  const address = moduleMatch[1];
  const moduleName = moduleMatch[2];
  const lines = content.split("\n");
  const lineCount = lines.length;

  const structs = extractStructs(content);
  const functions = extractFunctions(content, filePath);
  const resources = identifyResources(structs, functions);
  const entryPoints = extractEntryPointsMove(functions, filePath);
  const securityIndicators = detectMoveSecurityIndicators(content, functions, resources);
  const dependencies = extractDependencies(content);

  return {
    module: {
      name: moduleName,
      path: filePath,
      platform: "move",
      language: "Move",
      address,
      dependencies,
      linesOfCode: lineCount,
    },
    structs,
    functions,
    resources,
    entryPoints,
    securityIndicators,
  };
}

function extractStructs(content: string): MoveStruct[] {
  const structs: MoveStruct[] = [];

  const structRegex = /(?:public\s+)?struct\s+(\w+)(?:\s+has\s+([^{]+))?\s*\{([^}]*)\}/gi;
  let match;
  while ((match = structRegex.exec(content)) !== null) {
    const name = match[1];
    const abilitiesStr = match[2] || "";
    const fieldsStr = match[3];

    const abilities = abilitiesStr.split(",").map((s) => s.trim()).filter(Boolean);
    const hasKey = abilities.includes("key");
    const hasStore = abilities.includes("store");

    const fields = parseFields(fieldsStr);

    structs.push({
      name,
      abilities,
      hasKey,
      hasStore,
      fields,
    });
  }

  return structs;
}

function parseFields(fieldsStr: string): { name: string; type: string }[] {
  const fields: { name: string; type: string }[] = [];

  const fieldLines = fieldsStr.split("\n").map((l) => l.trim()).filter(Boolean);
  for (const line of fieldLines) {
    const fieldMatch = line.match(/(\w+)\s*:\s*([^,]+)/);
    if (fieldMatch) {
      fields.push({
        name: fieldMatch[1],
        type: fieldMatch[2].trim(),
      });
    }
  }

  return fields;
}

function extractFunctions(content: string, filePath: string): MoveFunction[] {
  const functions: MoveFunction[] = [];

  const funcRegex = /((?:public\s+(?:entry\s+)?|entry\s+|friend\s+)?fun\s+(\w+)\s*)(?:<[^>]+>)?\s*\(([^)]*)\)(?:\s*acquires\s+([^{]+))?\s*\{/gi;
  let match;
  while ((match = funcRegex.exec(content)) !== null) {
    const fullDecl = match[1];
    const name = match[2];
    const paramsStr = match[3];
    const acquiresStr = match[4];

    let visibility: MoveFunction["visibility"] = "private";
    if (fullDecl.includes("public entry")) visibility = "public";
    else if (fullDecl.includes("public")) visibility = "public";
    else if (fullDecl.includes("entry")) visibility = "public(script)";
    else if (fullDecl.includes("friend")) visibility = "friend";

    const isEntry = fullDecl.includes("entry");
    const parameters = parseMoveParams(paramsStr);
    const acquires = acquiresStr?.split(",").map((s) => s.trim()).filter(Boolean) || [];

    const lineNumber = getLineNumber(content, match.index || 0);

    functions.push({
      name,
      visibility,
      isEntry,
      acquires,
      parameters,
      location: { file: filePath, line: lineNumber },
    });
  }

  return functions;
}

function parseMoveParams(paramsStr: string): { name: string; type: string }[] {
  if (!paramsStr.trim()) return [];

  const params: { name: string; type: string }[] = [];
  const paramPairs = paramsStr.split(",").map((s) => s.trim()).filter(Boolean);

  for (const pair of paramPairs) {
    const parts = pair.split(":").map((s) => s.trim());
    if (parts.length === 2) {
      params.push({ name: parts[0], type: parts[1] });
    }
  }

  return params;
}

function identifyResources(structs: MoveStruct[], functions: MoveFunction[]): MoveResource[] {
  const resources: MoveResource[] = [];

  for (const struct of structs) {
    if (struct.hasKey) {
      const accessFunctions = functions
        .filter((f) => f.acquires.includes(struct.name))
        .map((f) => f.name);

      resources.push({
        name: struct.name,
        hasKey: struct.hasKey,
        hasStore: struct.hasStore,
        accessFunctions,
      });
    }
  }

  return resources;
}

function extractEntryPointsMove(functions: MoveFunction[], filePath: string): EntryPoint[] {
  return functions
    .filter((f) => f.isEntry || f.visibility === "public(script)")
    .map((f) => ({
      name: f.name,
      type: "function" as const,
      visibility: f.visibility,
      allowsEther: false,
      location: f.location,
    }));
}

function detectMoveSecurityIndicators(
  content: string,
  functions: MoveFunction[],
  resources: MoveResource[]
): MoveSecurityIndicator[] {
  const indicators: MoveSecurityIndicator[] = [];

  for (const resource of resources) {
    const resourceRegex = new RegExp(`borrow_global_mut\\s*<\\s*${resource.name}`, "gi");
    const matches = content.match(resourceRegex);
    if (matches) {
      const accessWithoutCapability = !/Capability|capability/i.test(content.slice(0, content.indexOf(matches[0])));
      if (accessWithoutCapability) {
        indicators.push({
          type: "resource-without-capability",
          description: `Resource ${resource.name} accessed without capability check`,
          severity: "high",
          locations: findOccurrences(content, resourceRegex),
        });
      }
    }
  }

  for (const func of functions) {
    if (func.acquires.length === 0) {
      const funcBodyStart = content.indexOf(`fun ${func.name}`);
      if (funcBodyStart > -1) {
        const funcBody = extractFunctionBody(content, funcBodyStart);
        if (/borrow_global|exists<|move_from|move_to/i.test(funcBody)) {
          indicators.push({
            type: "missing-acquires",
            description: `Function ${func.name} accesses resources without acquires annotation`,
            severity: "medium",
            locations: [{ line: func.location.line, context: funcBody.slice(0, 200) }],
          });
        }
      }
    }
  }

  if (/move_to|move_from|borrow_global_mut/i.test(content)) {
    const hasCapabilityPattern = /Capability|capability|assert!/i.test(content);
    if (!hasCapabilityPattern) {
      indicators.push({
        type: "missing-capability-pattern",
        description: "Resource operations without capability pattern",
        severity: "medium",
        locations: findOccurrences(content, /move_to|move_from|borrow_global_mut/gi),
      });
    }
  }

  if (/public\s+fun\s+\w+\s*\([^)]*\)\s*\{/i.test(content)) {
    const publicFuncs = functions.filter((f) => f.visibility === "public" && !f.isEntry);
    for (const func of publicFuncs) {
      if (!/assert|require|abort/i.test(content)) {
        indicators.push({
          type: "public-without-validation",
          description: `Public function ${func.name} may need input validation`,
          severity: "low",
          locations: [{ line: func.location.line, context: "" }],
        });
      }
    }
  }

  return indicators;
}

function extractFunctionBody(content: string, startIndex: number): string {
  let braceCount = 0;
  let inFunc = false;
  let body = "";

  for (let i = startIndex; i < content.length; i++) {
    if (content[i] === "{") {
      braceCount++;
      inFunc = true;
    }
    if (inFunc) {
      body += content[i];
    }
    if (content[i] === "}") {
      braceCount--;
      if (braceCount === 0) break;
    }
  }

  return body;
}

function extractDependencies(content: string): string[] {
  const deps: string[] = [];

  const useRegex = /use\s+([^;]+);/gi;
  let match;
  while ((match = useRegex.exec(content)) !== null) {
    deps.push(match[1].trim());
  }

  const friendRegex = /friend\s+([^;]+);/gi;
  while ((match = friendRegex.exec(content)) !== null) {
    deps.push(`friend::${match[1].trim()}`);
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

export const moveAnalyzer = {
  analyzeMove,
  detectMoveSecurityIndicators,
};

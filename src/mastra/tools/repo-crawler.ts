import { createTool } from "@mastra/core/tools";
import { z } from "zod";
import * as fs from "fs/promises";
import * as path from "path";

const fileTreeNodeSchema: z.ZodType<{
  name: string;
  path: string;
  type: "file" | "directory";
  extension?: string;
  size?: number;
  children?: z.infer<typeof fileTreeNodeSchema>[];
}> = z.lazy(() =>
  z.object({
    name: z.string(),
    path: z.string(),
    type: z.enum(["file", "directory"]),
    extension: z.string().optional(),
    size: z.number().optional(),
    children: z.array(fileTreeNodeSchema).optional(),
  })
);

const repoCrawlerInputSchema = z.object({
  repoPath: z.string().describe("Root path of the repository to crawl"),
  maxDepth: z.number().optional().describe("Maximum depth to traverse"),
  excludePatterns: z.array(z.string()).optional().describe("Patterns to exclude (glob)"),
});

const repoCrawlerOutputSchema = z.object({
  root: fileTreeNodeSchema,
  filesByExtension: z.record(z.string(), z.array(z.string())),
  totalFiles: z.number(),
  totalDirectories: z.number(),
  detectedLanguages: z.array(
    z.object({
      language: z.string(),
      fileCount: z.number(),
      percentage: z.number(),
    })
  ),
});

type FileTreeNode = {
  name: string;
  path: string;
  type: "file" | "directory";
  extension?: string;
  size?: number;
  children?: FileTreeNode[];
};

const DEFAULT_EXCLUDE = [
  "node_modules",
  ".git",
  "dist",
  "build",
  "cache",
  ".cache",
  "coverage",
  ".next",
  ".nuxt",
  "target",
  "out",
];

const EXTENSION_TO_LANGUAGE: Record<string, string> = {
  ".sol": "Solidity",
  ".vy": "Vyper",
  ".rs": "Rust",
  ".move": "Move",
  ".ts": "TypeScript",
  ".tsx": "TypeScript",
  ".js": "JavaScript",
  ".jsx": "JavaScript",
  ".json": "JSON",
  ".md": "Markdown",
  ".toml": "TOML",
  ".yaml": "YAML",
  ".yml": "YAML",
};

async function crawlDirectory(
  dirPath: string,
  basePath: string,
  excludePatterns: string[],
  maxDepth: number,
  currentDepth: number
): Promise<FileTreeNode> {
  const name = path.basename(dirPath);
  const relativePath = path.relative(basePath, dirPath);

  if (currentDepth > maxDepth) {
    return { name, path: relativePath || ".", type: "directory" };
  }

  const entries = await fs.readdir(dirPath, { withFileTypes: true });
  const children: FileTreeNode[] = [];

  for (const entry of entries) {
    if (excludePatterns.includes(entry.name)) continue;
    if (entry.name.startsWith(".") && entry.name !== ".env.example") continue;

    const fullPath = path.join(dirPath, entry.name);

    if (entry.isDirectory()) {
      const child = await crawlDirectory(
        fullPath,
        basePath,
        excludePatterns,
        maxDepth,
        currentDepth + 1
      );
      children.push(child);
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name);
      const stats = await fs.stat(fullPath).catch(() => null);
      children.push({
        name: entry.name,
        path: path.relative(basePath, fullPath),
        type: "file",
        extension: ext || undefined,
        size: stats?.size,
      });
    }
  }

  return {
    name,
    path: relativePath || ".",
    type: "directory",
    children: children.sort((a, b) => {
      if (a.type !== b.type) return a.type === "directory" ? -1 : 1;
      return a.name.localeCompare(b.name);
    }),
  };
}

function collectFiles(node: FileTreeNode, filesByExt: Map<string, string[]>): number {
  let count = 0;

  if (node.type === "file" && node.extension) {
    const files = filesByExt.get(node.extension) || [];
    files.push(node.path);
    filesByExt.set(node.extension, files);
    count = 1;
  }

  if (node.children) {
    for (const child of node.children) {
      count += collectFiles(child, filesByExt);
    }
  }

  return count;
}

function countDirectories(node: FileTreeNode): number {
  let count = node.type === "directory" ? 1 : 0;
  if (node.children) {
    for (const child of node.children) {
      count += countDirectories(child);
    }
  }
  return count;
}

export const repoCrawlerTool = createTool({
  id: "repo-crawler",
  description: `Crawls a repository directory structure and builds a file tree.
Identifies file types, languages, and project structure.
Use this first to understand the repository layout before analysis.`,
  inputSchema: repoCrawlerInputSchema,
  outputSchema: repoCrawlerOutputSchema,
  execute: async (inputData) => {
    const { repoPath, maxDepth = 10, excludePatterns = [] } = inputData;
    const allExcludes = [...DEFAULT_EXCLUDE, ...excludePatterns];

    const root = await crawlDirectory(repoPath, repoPath, allExcludes, maxDepth, 0);

    const filesByExtMap = new Map<string, string[]>();
    const totalFiles = collectFiles(root, filesByExtMap);
    const totalDirectories = countDirectories(root);

    const filesByExtension: Record<string, string[]> = {};
    filesByExtMap.forEach((files, ext) => {
      filesByExtension[ext] = files;
    });

    const languageCounts: Record<string, number> = {};
    filesByExtMap.forEach((files, ext) => {
      const lang = EXTENSION_TO_LANGUAGE[ext] || "Other";
      languageCounts[lang] = (languageCounts[lang] || 0) + files.length;
    });

    const detectedLanguages = Object.entries(languageCounts)
      .map(([language, fileCount]) => ({
        language,
        fileCount,
        percentage: Math.round((fileCount / totalFiles) * 100 * 100) / 100,
      }))
      .sort((a, b) => b.fileCount - a.fileCount);

    return {
      root,
      filesByExtension,
      totalFiles,
      totalDirectories,
      detectedLanguages,
    };
  },
});

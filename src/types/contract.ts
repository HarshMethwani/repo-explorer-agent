import type { ContractPlatform, SecurityRelevance } from "./common.js";

export interface ContractInfo {
  name: string;
  path: string;
  platform: ContractPlatform;
  language: string;
  isAbstract: boolean;
  isInterface: boolean;
  inherits: string[];
  importedBy: string[];
  dependencies: string[];
  sizeBytes: number;
  linesOfCode: number;
}

export interface ContractFunction {
  name: string;
  visibility: "public" | "external" | "internal" | "private";
  isMutating: boolean;
  isPayable: boolean;
  isView: boolean;
  parameters: FunctionParameter[];
  returns: string[];
  modifiers: string[];
  location: {
    file: string;
    line: number;
  };
}

export interface FunctionParameter {
  name: string;
  type: string;
  isIndexed?: boolean;
}

export interface ContractStateVariable {
  name: string;
  type: string;
  visibility: "public" | "internal" | "private";
  isConstant: boolean;
  isImmutable: boolean;
  initialValue?: string;
  location: {
    file: string;
    line: number;
  };
}

export interface ContractEvent {
  name: string;
  parameters: FunctionParameter[];
}

export interface ContractModifier {
  name: string;
  parameters: FunctionParameter[];
  location: {
    file: string;
    line: number;
  };
}

export interface ContractAnalysis {
  contract: ContractInfo;
  functions: ContractFunction[];
  stateVariables: ContractStateVariable[];
  events: ContractEvent[];
  modifiers: ContractModifier[];
  externalCalls: ExternalCall[];
  entryPoints: EntryPoint[];
  privilegedFunctions: PrivilegedFunction[];
}

export interface ExternalCall {
  target: string;
  targetContract?: string;
  functionName: string;
  isDelegateCall: boolean;
  isStaticCall: boolean;
  hasValueCheck: boolean;
  hasReturnCheck: boolean;
  location: {
    file: string;
    line: number;
  };
}

export interface EntryPoint {
  name: string;
  type: "function" | "fallback" | "receive" | "constructor";
  visibility: string;
  allowsEther: boolean;
  location: {
    file: string;
    line: number;
  };
}

export interface PrivilegedFunction {
  name: string;
  modifier: string;
  role: string;
  location: {
    file: string;
    line: number;
  };
}

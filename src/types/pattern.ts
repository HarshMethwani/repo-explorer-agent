import type { Severity, ContractPlatform } from "./common.js";

export interface SecurityPattern {
  id: string;
  name: string;
  description: string;
  category: string;
  platforms: ContractPlatform[];
  severity: Severity;
  detection: PatternDetection;
  references: string[];
}

export interface PatternDetection {
  type: "ast" | "regex" | "semantic" | "dataflow";
  rules: DetectionRule[];
  falsePositiveIndicators?: string[];
}

export interface DetectionRule {
  pattern: string;
  description: string;
  required?: string[];
  excluded?: string[];
}

export const EVM_PATTERNS: SecurityPattern[] = [
  {
    id: "EVM-001",
    name: "Reentrancy",
    description: "External call before state update allows reentrant execution",
    category: "reentrancy",
    platforms: ["evm"],
    severity: "critical",
    detection: {
      type: "dataflow",
      rules: [
        {
          pattern: "external_call_before_state_update",
          description: "External call followed by state change without reentrancy guard",
        },
      ],
      falsePositiveIndicators: ["nonReentrant", "ReentrancyGuard"],
    },
    references: ["https://swcregistry.io/docs/SWC-107"],
  },
  {
    id: "EVM-002",
    name: "Unchecked Return Value",
    description: "Return value of external call is not checked",
    category: "unchecked-call",
    platforms: ["evm"],
    severity: "medium",
    detection: {
      type: "ast",
      rules: [
        {
          pattern: "call_without_return_check",
          description: "Low-level call without checking return value",
        },
      ],
    },
    references: ["https://swcregistry.io/docs/SWC-104"],
  },
  {
    id: "EVM-003",
    name: "tx.origin Authentication",
    description: "Using tx.origin for authentication is vulnerable to phishing",
    category: "access-control",
    platforms: ["evm"],
    severity: "high",
    detection: {
      type: "ast",
      rules: [
        {
          pattern: "tx.origin_in_auth",
          description: "tx.origin used in authentication or authorization",
        },
      ],
    },
    references: ["https://swcregistry.io/docs/SWC-115"],
  },
  {
    id: "EVM-004",
    name: "Integer Overflow/Underflow",
    description: "Arithmetic operation may overflow or underflow",
    category: "arithmetic",
    platforms: ["evm"],
    severity: "high",
    detection: {
      type: "ast",
      rules: [
        {
          pattern: "unchecked_arithmetic",
          description: "Arithmetic in unchecked block without bounds validation",
          required: ["unchecked"],
        },
      ],
    },
    references: ["https://swcregistry.io/docs/SWC-101"],
  },
  {
    id: "EVM-005",
    name: "Unprotected Ether Withdrawal",
    description: "Function allows ether withdrawal without access control",
    category: "access-control",
    platforms: ["evm"],
    severity: "critical",
    detection: {
      type: "ast",
      rules: [
        {
          pattern: "unprotected_withdraw",
          description: "Withdraw function without onlyOwner or similar modifier",
        },
      ],
    },
    references: ["https://swcregistry.io/docs/SWC-105"],
  },
  {
    id: "EVM-006",
    name: "Delegatecall to Untrusted Contract",
    description: "Delegatecall to user-controlled address",
    category: "state-manipulation",
    platforms: ["evm"],
    severity: "critical",
    detection: {
      type: "ast",
      rules: [
        {
          pattern: "delegatecall_user_controlled",
          description: "delegatecall with target from user input",
        },
      ],
    },
    references: ["https://swcregistry.io/docs/SWC-112"],
  },
  {
    id: "EVM-007",
    name: "Front-Running Vulnerability",
    description: "Transaction ordering dependence allows front-running",
    category: "front-running",
    platforms: ["evm"],
    severity: "medium",
    detection: {
      type: "semantic",
      rules: [
        {
          pattern: "set_price_oracle",
          description: "Price setting without commit-reveal scheme",
        },
      ],
    },
    references: [],
  },
  {
    id: "EVM-008",
    name: "Flash Loan Attack Surface",
    description: "Price-dependent logic without TWAP or manipulation resistance",
    category: "flash-loan",
    platforms: ["evm"],
    severity: "high",
    detection: {
      type: "semantic",
      rules: [
        {
          pattern: "spot_price_usage",
          description: "Using spot price from single DEX for critical operations",
        },
      ],
    },
    references: [],
  },
];

export const SOLANA_PATTERNS: SecurityPattern[] = [
  {
    id: "SOL-001",
    name: "Missing Signer Check",
    description: "Account expected as signer is not validated",
    category: "account-validation",
    platforms: ["solana"],
    severity: "critical",
    detection: {
      type: "ast",
      rules: [
        {
          pattern: "missing_is_signer_check",
          description: "Account used as authority without signer validation",
        },
      ],
    },
    references: ["https://book.anchor-lang.com/anchor_bts/security.html"],
  },
  {
    id: "SOL-002",
    name: "PDA Collision",
    description: "PDA derivation may collide with existing accounts",
    category: "account-validation",
    platforms: ["solana"],
    severity: "high",
    detection: {
      type: "semantic",
      rules: [
        {
          pattern: "pda_without_canonical_bump",
          description: "PDA derived without using canonical bump",
        },
      ],
    },
    references: [],
  },
  {
    id: "SOL-003",
    name: "CPI Without Authority Check",
    description: "Cross-program invocation without proper authority validation",
    category: "cpi-safety",
    platforms: ["solana"],
    severity: "critical",
    detection: {
      type: "ast",
      rules: [
        {
          pattern: "cpi_unchecked_authority",
          description: "CPI using account without authority verification",
        },
      ],
    },
    references: [],
  },
  {
    id: "SOL-004",
    name: "Account Data Reallocation",
    description: "Account reallocation without proper size checks",
    category: "denial-of-service",
    platforms: ["solana"],
    severity: "medium",
    detection: {
      type: "ast",
      rules: [
        {
          pattern: "realloc_without_check",
          description: "Account realloc without bounds checking",
        },
      ],
    },
    references: [],
  },
];

export const MOVE_PATTERNS: SecurityPattern[] = [
  {
    id: "MOV-001",
    name: "Unauthorized Resource Access",
    description: "Resource accessed without proper capability check",
    category: "resource-ability",
    platforms: ["move"],
    severity: "critical",
    detection: {
      type: "ast",
      rules: [
        {
          pattern: "resource_without_capability",
          description: "Resource operation without required capability",
        },
      ],
    },
    references: [],
  },
  {
    id: "MOV-002",
    name: "Missing Acquires Annotation",
    description: "Function accesses resource without acquires annotation",
    category: "resource-ability",
    platforms: ["move"],
    severity: "medium",
    detection: {
      type: "ast",
      rules: [
        {
          pattern: "missing_acquires",
          description: "Resource borrow without acquires declaration",
        },
      ],
    },
    references: [],
  },
];

export const ALL_PATTERNS: SecurityPattern[] = [
  ...EVM_PATTERNS,
  ...SOLANA_PATTERNS,
  ...MOVE_PATTERNS,
];

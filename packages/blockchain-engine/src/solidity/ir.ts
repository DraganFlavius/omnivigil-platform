export type Visibility = "public" | "external" | "internal" | "private" | "default";
export type Mutability = "pure" | "view" | "payable" | "nonpayable";

export interface ParsedParameter {
  name: string;
  type: string;
}

export interface ParsedStateVar {
  name: string;
  type: string;
  visibility: Visibility;
  constant: boolean;
  immutable: boolean;
  line: number;
}

export interface ParsedFunction {
  name: string;
  kind: "function" | "constructor" | "fallback" | "receive" | "modifier";
  visibility: Visibility;
  mutability: Mutability;
  modifiers: string[];
  parameters: ParsedParameter[];
  body: string;
  maskedBody: string;
  startLine: number;
  endLine: number;
  isVirtual: boolean;
  isOverride: boolean;
}

export interface ParsedContract {
  name: string;
  kind: "contract" | "interface" | "library";
  abstract: boolean;
  inheritance: string[];
  filePath: string;
  startLine: number;
  endLine: number;
  source: string;
  stateVariables: ParsedStateVar[];
  functions: ParsedFunction[];
  events: string[];
  usesReentrancyGuard: boolean;
  usesOwnable: boolean;
  usesUups: boolean;
  usesInitializable: boolean;
}

export interface ParsedSource {
  path: string;
  pragma?: string;
  contracts: ParsedContract[];
}

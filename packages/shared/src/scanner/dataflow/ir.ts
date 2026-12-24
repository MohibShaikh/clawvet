import type { SourceFile } from "../../types.js";
import type { Node as SyntaxNode } from "web-tree-sitter";

export type ValueId = number;
export type TaintKind = "credential" | "environment" | "environment_all" | "clipboard" | "walk" | "file" | "network" | "host" | "parameter";
export type TaintFlag = "encoded" | "decoded" | "encrypted" | "host_gap";
export interface Argument { name?: string; value: ValueId }

/** A bounded value graph per function, with phi nodes at control-flow joins. */
export interface IRNode {
  id: ValueId;
  op: "literal" | "symbol" | "parameter" | "merge" | "concat" | "attribute" | "index" | "call" | "xor";
  inputs: ValueId[];
  /** Coarse writes taint every alias of this value. */
  mutations?: ValueId[];
  /** Named attribute writes (`self.sock = s`), kept beside `mutations` by the Python frontend. */
  fields?: Argument[];
  line: number;
  loops: readonly number[];
  text?: string;
  name?: string;
  parameter?: number;
  args?: Argument[];
  receiver?: ValueId;
}
/** Shared `loops` value for nodes outside any loop, so each node need not copy an empty array. */
export const NO_LOOPS: readonly number[] = Object.freeze([]);
export interface IRFunction { name: string; parameters: string[]; defaults?: (ValueId | undefined)[]; nodes: IRNode[]; returns: ValueId[] }
export interface IRProgram { source: SourceFile; functions: IRFunction[]; module: IRFunction; globals?: Record<string, ValueId> }

export type CallEffect = "aggregate" | "host" | "open" | "read" | "network" | "dns" | "walk" | "clipboard" | "environment" | "encode" | "decode" | "encrypt" | "execute" | "command" | "write" | "mutate" | "permit" | "path" | "identity" | "request" | "network_read" | "join" | "format";
/** Which API names a rule covers: a pattern, or `named` for exact ones, with the first name of each. */
export type NameTest = RegExp | { test(name: string): boolean; roots: string[] };
export function named(...names: string[]): NameTest {
  const known = new Set(names);
  return { test: (name) => known.has(name), roots: names.map((name) => name.split(".")[0]) };
}
export interface CallRule {
  names: NameTest;
  effects: CallEffect[];
  /** Constructors expose a canonical receiver API to subsequent method calls. */
  resultApi?: string;
  target?: "receiver" | number;
  pathSeparator?: string;
  pathReceiver?: boolean;
  commandShell?: "always" | "option";
  shellOption?: string;
  truthy?: string[];
  urlPosition?: number;
  clearApi?: boolean;
}
export interface AccessRule { names: RegExp; source: Exclude<TaintKind, "parameter"> }
export interface LanguageSpecs { calls: CallRule[]; accesses: AccessRule[] }

/**
 * Per-scan mutable status flag set by a frontend or the engine when a depth
 * guard or size cap drops part of a file, so the scan reports that the analysis
 * is incomplete instead of presenting a partial answer as a clean one.
 */
export interface DataflowState {
  incomplete: boolean;
  /** Code was dropped unanalysed (depth guard, unexpected tree shape), not just analysed with capped precision. */
  skipped?: boolean;
  /** The name the skill is installed under, whose own data folder holds no credentials. */
  skill?: string;
}

/** Register a language here through index.ts; the engine has no language cases. */
export interface DataflowFrontend {
  grammar: string;
  specs: LanguageSpecs;
  /**
   * False only when the text names nothing a finding needs, so it is not parsed.
   * It must never be stricter than the frontend: when unsure, return true.
   */
  mayFind?(text: string): boolean;
  /** Throw DataflowDeadline once `budget` is spent; lowering is not free. */
  lower(root: SyntaxNode, source: SourceFile, budget?: DataflowBudget, state?: DataflowState): IRProgram;
}

/**
 * The work one skill's dataflow pass may do. It is counted in steps (IR nodes
 * lowered and visited, worklist items solved), so a skill stops at the same
 * point on a fast laptop and a loaded CI runner and gets the same verdict. A
 * wall-clock limit stays as a backstop for a host that stalls; the parser,
 * which has no steps, checks only that one.
 */
export class DataflowBudget {
  private left: number;
  private sinceClock = 0;
  /** Set when the wall-clock backstop, not the step count, ran out. */
  wallHit = false;
  constructor(readonly steps: number, public wallDeadline = Infinity) { this.left = steps; }
  /** Charge one step. True once the budget is spent. */
  spend(): boolean {
    if (--this.left <= 0) return true;
    // performance.now() is not free: look at the clock every 256 steps.
    if (++this.sinceClock >= 256) {
      this.sinceClock = 0;
      if (this.wallExpired()) { this.left = 0; return true; }
    }
    return false;
  }
  get spent(): boolean { return this.left <= 0 || this.wallExpired(); }
  get used(): number { return this.steps - Math.max(0, this.left); }
  wallExpired(): boolean {
    if (performance.now() < this.wallDeadline) return false;
    this.wallHit = true;
    return true;
  }
}

/** Thrown by a frontend or the engine when the per-skill budget runs out mid-file. */
export class DataflowDeadline extends Error {
  constructor() { super("dataflow budget exhausted"); this.name = "DataflowDeadline"; }
}

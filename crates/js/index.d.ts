/** Known text, exactly one unknown word, or any number of unknown words. */
export type Arg = string | { one: string } | { many: string };
export interface Effect {
  kind: "read" | "write" | "delete" | "network" | "runs_code" | "privilege" | "process" | "unknown";
  program: string;
  targets: Arg[];
}
export interface Report {
  verdict: "read_only" | "has_effects" | "ask";
  /** Why the verdict is "ask". */
  reason: string | null;
  effects: Effect[];
  /** Every program that can start. Only complete when the verdict isn't "ask". */
  commands: Arg[][];
}
export function check(command: string): Report;

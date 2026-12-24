// The facts layer: what shell code does, read from its parse tree. See
// shell.ts, startup.ts, rules.ts and normalize.ts.
export { prepareShellFacts, shellFactsReady, ShellFactsUnavailable } from "./parser.js";
export { shellFacts, shellFactsFromTree, wordOf, literal, render, splitAssignment, unwrap, WRAPPERS, DYNAMIC, type Word, type Part, type CommandFact, type ShellFacts, type Stdin, type Unwrapped } from "./shell.js";
export { startupVerdict, type StartupVerdict } from "./startup.js";
export { codeFacts, codeFactsReady, prepareCodeFacts, type CodeFacts, type CodeLanguage, type ProcessKind } from "./process.js";

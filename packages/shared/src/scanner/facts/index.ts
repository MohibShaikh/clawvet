// The facts layer: what code does, read from its parse tree. See shell.ts,
// startup.ts and code.ts.
export { prepareFacts, prepareShellFacts, factsReady, ShellFactsUnavailable, type FactsGrammar } from "./parser.js";
export { shellFacts, shellFactsFromTree, wordOf, literal, render, splitAssignment, unwrap, WRAPPERS, DYNAMIC, type Word, type Part, type CommandFact, type ShellFacts, type Stdin, type Unwrapped } from "./shell.js";
export { startupVerdict, type StartupVerdict } from "./startup.js";
export { codeFacts, type CodeFacts, type CodeLanguage, type ProcessCall } from "./code.js";

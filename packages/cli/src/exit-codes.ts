// `clawvet scan` exit codes, documented in docs/json-schema.md.
// 0: the scan ran and passed. 1: the scan ran and failed (findings at
// --fail-on, incomplete inspection, or a .clawvetban match).
// 2: the scan did not run (bad arguments, unreadable target, no judge key,
// fetch or baseline errors, an internal error). Nothing is written to stdout.
export const EXIT_ERROR = 2;

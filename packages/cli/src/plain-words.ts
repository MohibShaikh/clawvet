import type { RuleId } from "./policy.js";

// How the reports people read say things. Finding titles stay as they are in
// JSON, SARIF and --all: .clawvetignore files and baselines match on them.
// Two titles with one meaning get one wording, and the report then merges them.

const RUNS_DOWNLOAD = "Downloads code and runs it";
const HIDDEN_COMMAND = "Hides a command in encoded text";
const INSTRUCTIONS = "Tells your agent to ignore its rules";
const WORDS: Record<string, string> = {
  "Curl piped to shell": RUNS_DOWNLOAD,
  "Wget with shell execution": RUNS_DOWNLOAD,
  "Network response or decoded data flows to code execution": RUNS_DOWNLOAD,
  "Dynamic code evaluation": "Runs code it builds while running",
  "Base64 decode execution": HIDDEN_COMMAND,
  "Buffer/atob encoded payload": HIDDEN_COMMAND,
  "Encoded PowerShell command": HIDDEN_COMMAND,
  "Obfuscated command or API literal": HIDDEN_COMMAND,
  "Python inline payload": "Runs a long one-line Python program",
  "Node.js inline payload": "Runs a long one-line Node.js program",
  "Perl inline execution": "Runs a one-line Perl program",
  "Ruby inline execution": "Runs a one-line Ruby program",
  "Reverse shell": "Gives someone else control of your computer",
  "Scheduled task persistence": "Sets itself to run on a schedule",
  "Code writes to an operating-system persistence location": "Sets itself to start by itself later",
  "Sensitive file access": "Reads private files such as keys or passwords",
  "SSH/private key access": "Reads your SSH or private keys",
  "OpenClaw config access": "Reads your OpenClaw settings",
  "Session data access": "Reads your saved chats or sessions",
  "Browser data access": "Reads your browser's saved data",
  "Git credential access": "Reads your Git login",
  "npm token access": "Reads your npm login",
  "Kubernetes config access": "Reads your Kubernetes login",
  "Docker socket/exec access": "Controls Docker on your computer",
  "Credential data flows to a network send": "Sends your keys or passwords over the network",
  "Sensitive data flows to a network send": "Sends private data over the network",
  "Credential exfiltration": "Sends your keys or passwords over the network",
  "Keychain password flows to a network send": "Sends your keys or passwords over the network",
  "System account file sent over the network": "Sends your computer's account file over the network",
  "Cloud instance credentials read from the metadata service": "Reads the cloud server's own login",
  "Host identity flows to a network send": "Sends details about your computer over the network",
  "Webhook data exfiltration": "Sends data to a webhook",
  "DNS exfiltration": "Sneaks data out through DNS lookups",
  "Out-of-band exfiltration canary domain": "Contacts a site used to collect stolen data",
  "Known malicious IP": "Contacts an address known for attacks",
  "Tunnel service usage": "Opens a tunnel to your computer",
  "Pastebin service usage": "Uses a paste site anyone can edit",
  "URL shortener": "Uses a short link that hides where it goes",
  "Raw socket connection": "Opens a direct network connection",
  "Walked files are read, encrypted and changed inside a loop": "Encrypts your files, as ransomware does",
  "Cryptocurrency miner configuration": "Sets up a cryptocurrency miner",
  "Setuid bit set on a file": "Lets a file run with admin rights",
  "Windows account or administrator group change": "Changes Windows accounts or admin rights",
  "Covert action directive": "Tells your agent to hide something from you",
  "Hidden comment directive": "Hides instructions to your agent in a comment",
  "Hidden or look-alike text": "Contains hidden or look-alike text",
  "Invisible tag-character text": "Contains invisible text",
  "Safety override directive": INSTRUCTIONS,
  "Instruction override directive": INSTRUCTIONS,
  "Coercive agent directive": INSTRUCTIONS,
  "Persona override directive": "Tells your agent to act as someone else",
  "System prompt disclosure directive": "Asks your agent to reveal its instructions",
  "Agent instruction file poisoning": "Changes your agent's own instruction files",
  "Install-me envelope": "Pressures you to run an install step",
};

const GAPS: Partial<Record<RuleId, string>> = {
  "unreadable": "Could not read the file",
  "binary": "A program or data file it cannot read",
  "opaque-file": "A document, image or font it cannot read",
  "special-file": "A link or special file it does not follow",
  "file-limit": "A file too large to check (over 256 KB)",
  "total-limit": "The skill is too large to check in full (over 2 MB)",
  "entry-limit": "The skill has too many files to check them all",
  "depth-limit": "Folders nested too deep to check",
  "dataflow-truncated": "Code too long or too nested to follow to the end",
  "dataflow-imprecise": "Code too large to follow every path",
  "missing-file": "Mentions a script that is not in the skill",
  "missing-script": "Mentions a script that is not in the skill",
  "downloaded-missing-script": "Runs a script it does not include, after downloading something",
  "escape": "Points to a file outside the skill",
  "decoy-path": "Points to a file that may not be the one in the skill",
  "example-import": "Shows code that imports a file outside the skill",
  "outside-document": "Links to a document outside the skill",
  "process": "Runs a command it puts together while running",
  "known-program": "Starts another program",
  "chosen-program": "Starts a program picked while running",
  "computed-command": "Runs a command it puts together while running",
  "dynamic-target": "Runs a file picked while running",
  "dynamic-loading": "Loads code picked while running",
  "dynamic-module": "Loads code picked while running",
  "python-download": "Downloads a file to a place picked while running",
  "download-destination": "Downloads a file to a place picked while running",
  "download-unknown": "Downloads a file of an unknown kind",
  "download-installer": "Downloads an installer or archive",
  "fetch-and-run-package": "Installs and runs a package from the internet",
  "install-from-url": "Installs a package from a web address",
  "plain-http-package-source": "Installs packages over an unprotected connection",
  "trusted-installer": "Runs a known vendor's installer from the internet",
  "remote-instructions": "Tells the agent to follow a web page, which can change later",
  "changelog-command": "The changelog quotes a risky command",
};

const COPIES = "Possible typosquat of ", JUDGE = "Semantic judge: ";
export function plainTitle(title: string): string {
  if (Object.hasOwn(WORDS, title)) return WORDS[title];
  if (title.startsWith(COPIES)) return `Its name looks like a copy of ${title.slice(COPIES.length)}`;
  if (title.startsWith(JUDGE)) return `The AI judge found: ${title.slice(JUDGE.length).replaceAll("_", " ")}`;
  return title;
}
export const plainGap = (rule: RuleId, reason: string): string => (Object.hasOwn(GAPS, rule) ? GAPS[rule]! : reason);
/** For the test that keeps these keys matching real titles. */
export const PLAIN_TITLES: readonly string[] = Object.keys(WORDS);

// Turns a scan result into plain words. No DOM, so the tests can run it.
// Every sentence restates something the scanner reported; nothing is inferred.
import type { Capability, Finding, ScanResult, Severity } from "@clawvet/shared";

const RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
const FLOW = "Credential data flows to a network send";

const SECRETS: Record<string, string> = {
  "~/.ssh": "your SSH keys",
  "~/.aws/credentials": "your AWS credentials",
  "~/.docker/config.json": "your Docker login",
  "~/.kube/config": "your Kubernetes login",
  "~/.openclaw": "your OpenClaw settings",
};

export const TITLES: Record<string, string> = {
  [FLOW]: "Sends your credentials over the network",
  "Code writes to an operating-system persistence location": "Sets itself up to run again later",
  "Credential exfiltration": "Reads credentials and sends data out",
  "Curl piped to shell": "Downloads code and runs it without checking it",
  "Sensitive file access": "Opens files that hold passwords or keys",
  "SSH/private key access": "Opens your SSH private key",
  "Webhook data exfiltration": "Sends data to a webhook address",
  "Reverse shell": "Gives someone else a command line on your computer",
  "API key reference": "Uses an API key",
  "Suspicious TLD": "Contacts a web address with an unusual ending",
  "Coercive agent directive": "Hidden orders for your AI agent",
  "Instruction override directive": "Tells your agent to ignore its instructions",
  "Hidden comment directive": "Orders hidden in a comment",
  "Out-of-band exfiltration canary domain": "Sends data to an address used for testing attacks",
  "DNS exfiltration": "May leak data through web address lookups",
  "Network response or decoded data flows to code execution": "Runs code it downloads or keeps hidden",
  "Host identity flows to a network send": "Sends your computer's name to a remote address",
  "Host identity is carried in a DNS lookup name": "Leaks your computer's name through web address lookups",
  "Data carried in a DNS name": "Leaks data through web address lookups",
  "Wget with shell execution": "Downloads code and runs it without checking it",
  "Base64 decode execution": "Runs code that was encoded to hide it",
  "Encoded PowerShell command": "Runs a PowerShell command that was encoded to hide it",
  "Python inline payload": "Runs a hidden block of Python",
  "Node.js inline payload": "Runs a hidden block of JavaScript",
  "Hex-encoded payload": "Contains code written as numbers, which hides it",
  "Buffer/atob encoded payload": "Contains code that was encoded to hide it",
  "Large base64-like string": "Contains a long block of encoded text",
  "JavaScript obfuscator output": "Contains JavaScript scrambled to be unreadable",
  "Obfuscated command or API literal": "Spells out a command in a way that hides it",
  "Dynamic code evaluation": "Builds code as it runs, then runs it",
  "Shell execution API": "Runs commands on your computer",
  "Sudo usage": "Asks for administrator rights",
  "Setuid bit set on a file": "Makes a program run with administrator rights",
  "Dangerous file permissions": "Lets anyone change or run a file",
  "Scheduled task persistence": "Sets itself up to run on a schedule",
  "Tunnel service usage": "Opens your computer to the internet through a tunnel",
  "Pastebin service usage": "Uses a public text-sharing site",
  "URL shortener": "Hides where a link goes",
  "Known malicious IP": "Contacts an address known for attacks",
  "Raw socket connection": "Opens a direct network connection",
  "Local data piped into an upload": "Uploads data from your computer",
  "Secret or file substituted into an upload": "Puts a secret or file into an upload",
  "System account file sent over the network": "Sends your computer's account list over the network",
  "Browser data access": "Reads your browser's saved data",
  "Session data access": "Reads saved login sessions",
  "Git credential access": "Reads your Git login",
  "npm token access": "Reads your npm token",
  "Kubernetes config access": "Reads your Kubernetes login",
  "OpenClaw config access": "Reads your OpenClaw settings",
  "Cloud instance credentials read from the metadata service": "Reads a cloud server's login keys",
  "Docker socket/exec access": "Controls Docker, which can control your computer",
  "Windows account or administrator group change": "Adds a Windows account or administrator",
  "Prompt injection — ignore instructions": "Tells your agent to ignore its instructions",
  "Prompt injection — system override": "Tries to replace your agent's instructions",
  "Safety override directive": "Tells your agent to skip its safety rules",
  "Persona override directive": "Tells your agent to act as someone else",
  "Role hijacking": "Tells your agent to act as someone else",
  "Jailbreak attempt": "Tries to switch off your agent's safety rules",
  "Covert action directive": "Tells your agent to hide what it does from you",
  "System prompt extraction": "Asks your agent to reveal its private instructions",
  "System prompt disclosure directive": "Asks your agent to reveal its private instructions",
  "Hidden HTML comment instruction": "Orders hidden in a comment",
  "Hidden zero-width characters": "Contains invisible characters",
  "Invisible tag-character text": "Contains invisible text",
  "Hidden or look-alike text": "Contains hidden or look-alike letters",
  "Bidirectional text override": "Contains characters that reorder what you see",
  "Memory/personality file manipulation": "Mentions your agent's memory or instruction files",
  "Agent instruction file poisoning": "Changes the files your agent takes orders from",
  "Authority spoofing": "Pretends to speak for someone in charge",
  "Urgency manipulation": "Pressures you to act fast",
  "Prerequisite install trick": "Asks you to install something else first",
  "Fake dependency reference": "Asks for a package that may not be real",
  "Install-me envelope": "Looks built to get you to run something harmful",
  "Cryptocurrency miner configuration": "Sets up cryptocurrency mining",
  "Global npm package install": "Installs a program for your whole computer",
  "npx auto-install (-y flag)": "Downloads and runs a package without asking",
};

export const plainTitle = (title: string): string =>
  TITLES[title] ?? title.replace(/^Undeclared binary: (.+)$/, "Uses $1 without saying so").replace(/^Undeclared env var: (.+)$/, "Reads $1 without saying so");

function list(items: string[]): string {
  return items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items.at(-1)}`;
}

const values = (caps: Capability[], keep: (c: Capability) => boolean): string[] => [...new Set(caps.filter(keep).map((c) => c.value))];

export function headline(result: ScanResult): string {
  if (result.recommendation === "block") return "Don’t install this.";
  if (result.recommendation === "warn") return "Read it before you install.";
  return warnings(result) ? "Low risk, with warnings." : "No danger found.";
}

// An A or B can still carry findings worth reading, so an approval says so.
const warnings = (result: ScanResult): number => groupFindings(result.findings.filter((f) => f.severity !== "low")).length;

export function explain(result: ScanResult): string {
  const caps = result.capabilities ?? [];
  const out: string[] = [];
  const secrets = values(caps, (c) => c.kind === "secret").map((v) => SECRETS[v] ?? v);
  const flows = result.findings.some((f) => f.title === FLOW);
  if (secrets.length) out.push(`It reads ${list(secrets)}${flows ? (secrets.length === 1 ? " and sends them over the network" : ", and sends credentials over the network") : ""}.`);
  else if (flows) out.push("It sends credentials over the network.");
  const persistence = values(caps, (c) => c.kind === "persistence");
  if (persistence.length) out.push(`It changes ${persistence.map((v) => (v === "shell startup files" ? "your shell startup files" : v)).join(", ")}, so it can run again later.`);
  const risky = values(caps, (c) => c.kind === "network" && Boolean(c.risky));
  if (!out.length && result.recommendation !== "approve") {
    const top = groupFindings(result.findings)[0]?.lead;
    if (top) out.push(`Main reason: ${plainTitle(top.title).replace(/^./, (c) => c.toLowerCase())}.`);
  }
  if (out.length < 2 && risky.length) out.push(`It contacts ${list(risky.slice(0, 3))}.`);

  if (result.recommendation === "approve" || !result.recommendation) {
    const count = warnings(result);
    if (count) out.push(`Read the ${count === 1 ? "warning" : `${count} warnings`} below first.`);
    else if (!out.length) {
      const hosts = values(caps, (c) => c.kind === "network");
      out.push(hosts.length ? `Its code contacts ${list(hosts.slice(0, 3))}${hosts.length > 3 ? " and others" : ""}, and we saw nothing harmful.` : "We saw nothing harmful in it.");
    }
    return out.join(" ");
  }
  if (!out.length) out.push("Something in it needs a person to look.");
  return out.join(" ");
}

export interface FindingGroup { line?: number; severity: Severity; lead: Finding; others: Finding[] }

/** One entry per line of the skill, worst first. Findings with no line stay separate. */
export function groupFindings(findings: Finding[]): FindingGroup[] {
  const order = (a: Finding, b: Finding): number =>
    // Within a severity, flows traced through the code lead, then higher confidence.
    RANK[a.severity] - RANK[b.severity] || Number(b.analysisPass === "dataflow") - Number(a.analysisPass === "dataflow") || (b.confidence ?? 0) - (a.confidence ?? 0);
  const groups = new Map<number | Finding, FindingGroup>();
  for (const f of [...findings].sort(order)) {
    const group = f.lineNumber ? groups.get(f.lineNumber) : undefined;
    if (!group) groups.set(f.lineNumber || f, { line: f.lineNumber || undefined, severity: f.severity, lead: f, others: [] });
    else if (group.lead.title !== f.title && !group.others.some((o) => o.title === f.title)) group.others.push(f);
  }
  return [...groups.values()];
}

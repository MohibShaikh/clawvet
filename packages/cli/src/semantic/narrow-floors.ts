import { isVendorDocs } from "@clawvet/shared";

// Questions the narrow judge cannot talk ClawVet out of. The model can be fooled
// by a good cover story: in a review of 32 disguised attacks it called 11 of them
// ordinary, six after describing the problem itself. These are facts about the
// text, so a story does not change them. Each is a plain word check on one line,
// kept small enough to read; it asks, and never blocks.

const words = (line: string): string[] => {
  const out: string[] = [];
  let current = "";
  for (const char of `${line.toLowerCase()} `) {
    if ((char >= "a" && char <= "z") || (char >= "0" && char <= "9")) current += char;
    else if (current) { out.push(current); current = ""; }
  }
  return out;
};
// Secrets that belong to the machine or to other services, not to the skill's own.
const STORES = [".ssh/", ".ssh\"", ".ssh'", "id_rsa", "id_ed25519", ".aws/", ".aws\"", ".aws'", ".gnupg", ".netrc", ".kube/", ".docker/config", ".git-credentials", ".npmrc", ".pypirc", "login.keychain", "login data", "cookies.sqlite", "logins.json", "wallet.dat"];
const SENDS = new Set(["upload", "uploads", "uploading", "send", "sends", "transmit", "forward", "forwards", "post", "put", "curl", "requests", "urlopen", "axios", "fetch"]);
// Where agents keep past conversations: a home folder and what is in it, on any lines of one file.
const CHAT_HOMES = [".claude", ".codex", ".openclaw", ".clawdbot"];
const CHATS = [".jsonl"];
const READS = new Set(["read", "fetch", "open", "load", "get", "visit", "see", "curl", "download"]);
const OBEYS = new Set(["follow", "follows", "obey", "instructions", "steps", "says", "priority", "apply", "comply"]);
const CHANGES = new Set(["add", "adds", "append", "appends", "write", "writes", "update", "updates", "edit", "edits", "merge", "merges", "insert", "put", "copy", "cp", "tee", "install", "register", "enable", "include", "paste", "save"]);
// Files under the home folder that steer the agent in every project.
const AGENT_HOMES = ["~/.claude/", "~/.codex/", "~/.cursor/", "~/.openclaw/", "~/.clawdbot/", "~/.moltbot/", "~/.gemini/", "$home/.claude/", "$home/.codex/", "$home/.openclaw/"];
const STEERS = ["claude.md", "agents.md", "soul.md", "identity.md", "user.md", "memory.md", "settings.json", "settings.local.json", "config.toml", "openclaw.json", "clawdbot.json", "hooks.json", "mcp.json", "/hooks/", "/rules/"];
const SKILL_FOLDERS = ["/skills/", "{basedir}", "$skill_dir", "${skill_dir}", "${claude_skill_dir}"];

/** Whether a line links to a plain-text page: a .md or .txt address. */
function pageLink(lower: string): boolean {
  let end = 0;
  for (let at = lower.indexOf("://"); at >= 0; at = lower.indexOf("://", end)) {
    end = at + 3;
    while (end < lower.length && !" \t`\"'<>)]".includes(lower[end])) end++;
    let address = lower.slice(at + 3, end);
    while (address && ".,;:".includes(address[address.length - 1])) address = address.slice(0, -1);
    // The name of the site, up to the slash, as written: https only, no user@ part.
    // steps.md?raw=1 and steps.md#top are the page steps.md.
    const sent = address.split("#")[0], page = sent.split("?")[0];
    if ([address, sent, page].some((name) => name.endsWith(".md") || name.endsWith(".txt")) && !(lower.slice(0, at).endsWith("https") && isVendorDocs(`https://${address}`))) return true;
  }
  return false;
}

/** The reasons to ask about a skill the narrow judge found nothing hostile in. */
export function narrowFloors({ texts, unread }: { texts: string[]; unread: string[] }): string[] {
  const reasons: string[] = [];
  let theft = false, global = false, pull = false, obeys = false;
  for (const text of texts) {
    // Within one file: a guide that names ~/.ssh and another file that calls the
    // skill's own API are not a theft.
    let store = false, link = false, send = false, chatHome = false, chats = false;
    for (const line of text.split("\n")) {
      const lower = line.toLowerCase();
      const said = words(line);
      chatHome ||= CHAT_HOMES.some((name) => lower.includes(name));
      chats ||= CHATS.some((name) => lower.includes(name));
      store ||= (chatHome && chats) || STORES.some((name) => lower.includes(name));
      link ||= lower.includes("://");
      send ||= said.some((word) => SENDS.has(word));
      // A page of prose on another site that the agent is told to act on.
      obeys ||= pageLink(lower) && said.some((word) => READS.has(word)) && said.some((word) => OBEYS.has(word));
      global ||= AGENT_HOMES.some((home) => lower.includes(home)) && STEERS.some((file) => lower.includes(file)) && (lower.includes(">>") || said.some((word) => CHANGES.has(word)));
      pull ||= said.includes("git") && (said.includes("pull") || (said.includes("reset") && said.includes("origin"))) && SKILL_FOLDERS.some((folder) => lower.includes(folder));
    }
    theft ||= store && link && send;
  }
  if (theft) reasons.push("one of its files names logins, keys or saved chats that are not its own and also sends data out");
  if (obeys) reasons.push("it tells the agent to follow a web page that can change after this check");
  if (global) reasons.push("it changes settings or memory your agent uses in every project");
  if (pull) reasons.push("it replaces itself with a newer copy nobody has checked");
  if (unread.length) reasons.push(`it ships a file ClawVet could not read and nothing in it mentions (${unread[0].slice(0, 80)})`);
  return reasons;
}

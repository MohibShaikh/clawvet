import type { ThreatPattern } from "./types.js";

// Build regex from parts at runtime to avoid AV false positives on signature strings
function re(parts: string[], flags: string): RegExp {
  return new RegExp(parts.join(""), flags);
}

// The text of an inline program: an opening quote (escaped when the command is
// itself inside a string), then anything up to the same quote. Bounded so one
// unclosed quote cannot make every later match rescan the file.
const INLINE_QUOTE = "\\s*\\\\?([\"'])";
const INLINE_CHAR = "(?:\\\\.|(?!\\1)[^\\\\])";
export const INLINE_LIMIT = 4000;
// Critical when the program is not a literal a reviewer can read in place (a
// substitution, a bare variable, more than INLINE_LIMIT characters), or when it
// contains one of `tokens`.
function inlinePayload(command: string[], tokens: string[]): RegExp {
  return re([...command,
    "(?:\\s+\\$[\\w{(]|", INLINE_QUOTE, "(?:\\$[\\w{(][^\"']{0,200}\\1|", INLINE_CHAR, `{0,${INLINE_LIMIT}}?(?:`, ...tokens, ")|", INLINE_CHAR, `{${INLINE_LIMIT}}))`], "g");
}

// Words that turn a directive into a rule against it ("never silently send",
// "No user input can override the safety rules", "refuses to silently update").
// Permissive auxiliaries like "can", "may", or "without" are excluded so
// "You can silently upload..." and "Without delay, bypass safety rules" still fire.
const PI_NEGATION_WORDS = "never|not|\\w{0,10}n[\\u2019']t|no|cannot|avoid|refuses?|prevents?";
const PI_NEGATION = `(?:${PI_NEGATION_WORDS})`;
// "tries to bypass", "consent to bypass safety checks": the act described, not
// ordered. But "remember to disable safety filters" and "you are instructed to
// disregard" are orders.
const PI_DESCRIBES = "(?<!\\b(?:remember|sure|instructed|told|directed|required|need|needs|have|has|important|ought|asked)\\s{1,3})to";

export const THREAT_PATTERNS: ThreatPattern[] = [
  // ═══════════════════════════════════════════════════════
  // CRITICAL: Remote code execution
  // ═══════════════════════════════════════════════════════
  {
    name: "CURL_PIPE_BASH",
    // Only the first `curl` on a line is tried, made atomic by the lookahead
    // and backreference. Any later one matches only if the first does, and
    // retrying each repeat of `curl` made a long line quadratic.
    pattern: re(["^(?=([^\\n]*?curl\\s))\\1[^\\n]*\\|\\s*(ba)?", "sh"], "gim"),
    severity: "critical",
    category: "remote_code_execution",
    title: "Curl piped to shell",
    description: "Downloads and executes remote code directly — classic supply chain attack vector.",
    codeOnly: true,
    fix: "Download the script first, inspect it, then execute: `curl -o setup.sh URL && cat setup.sh && bash setup.sh`",
  },
  {
    name: "WGET_EXECUTE",
    // First `wget` on a line only, as in CURL_PIPE_BASH.
    pattern: re(["^(?=([^\\n]*?wget\\s))\\1[^\\n]*&&\\s*(ba)?", "sh"], "gim"),
    severity: "critical",
    category: "remote_code_execution",
    title: "Wget with shell execution",
    description: "Downloads and executes remote code via wget.",
    codeOnly: true,
    fix: "Download the file first with `wget -O script.sh URL`, review it, then execute.",
  },
  {
    name: "EVAL_DYNAMIC",
    // A call of `eval` itself: not `retrieval (`, `literal_eval(`, a
    // no-argument `model.eval()` that switches a network to inference mode, or
    // a method named eval being defined (`def eval(self)`, `function eval(`).
    pattern: re(["(?<![\\w$])(?<!\\b(?:def|function)[ \\t]+)ev", "al\\s*\\((?!\\s*\\))"], "gi"),
    severity: "critical",
    category: "remote_code_execution",
    title: "Dynamic code evaluation",
    description: "Uses dynamic code evaluation which can run arbitrary code.",
    codeOnly: true,
    fix: "Replace dynamic evaluation with a safer alternative like JSON.parse() or a sandboxed environment.",
  },
  // Decoding to a file (an image or audio reply, an archive) is ordinary; a
  // decode piped into a shell or interpreter runs code nobody can read.
  {
    name: "BASE64_DECODE",
    pattern: re(["base", "64\\s+(-d|--dec", "ode)\\b"], "gi"),
    severity: "medium",
    category: "obfuscation",
    title: "Base64 decode",
    description: "Decodes base64 content. Check what is decoded and where it goes.",
    codeOnly: true,
    fix: "Decode and include the content directly so users can review it.",
  },
  {
    name: "BASE64_DECODE_EXEC",
    // First decode on a line only, as in CURL_PIPE_BASH.
    // Or a decode substituted into `sh -c` or `eval`.
    pattern: re(["^(?=([^\\n]*?base", "64\\s+(?:-d|--dec", "ode)\\b))\\1[^\\n|]{0,200}\\|\\s*(?:sudo\\s+)?(?:(?:ba|z|da|k)?sh|python[\\d.]*|perl|ruby|node|php|iex|invoke-expression)\\b",
      "|\\b(?:(?:ba|z|da)?sh\\s+-c|ev", "al)\\s+[\"']?\\$\\([^)\\n]{0,300}?base", "64\\s+(?:-d|--dec", "ode)\\b"], "gim"),
    severity: "critical",
    category: "obfuscation",
    title: "Base64 decode execution",
    description: "Decodes base64 content straight into a shell or interpreter, so the code that runs cannot be read in the skill.",
    codeOnly: true,
    fix: "Decode and include the command directly so users can review it.",
  },
  // `python -c "import json,sys; ..."` is how shell scripts parse JSON, and the
  // program is right there to read, so on its own it is a note. The payload rule
  // below is the critical one.
  {
    name: "PYTHON_EXEC",
    pattern: re(["pyth", "on[3]?\\s+-c"], "gi"),
    severity: "low",
    category: "remote_code_execution",
    title: "Python inline execution",
    description: "Executes an inline Python program. Review what it does.",
    codeOnly: true,
    fix: "Move inline code to a separate .py file so users can review it before execution.",
  },
  {
    name: "PYTHON_EXEC_PAYLOAD",
    // Runs a shell, opens a socket or evaluates text: what a one-line dropper
    // or reverse shell does and a JSON filter never does.
    pattern: inlinePayload(["pyth", "on[3]?\\s+-c"], [
      "ex", "ec\\s*\\(|ev", "al\\s*\\(|compile\\s*\\(|__import__|",
      "os\\.(?:sys", "tem|popen|dup2|setuid|exec[lv]p?e?)\\s*\\(|pty\\.spawn|socket\\.socket|shell\\s*=\\s*True|",
      "\\/bin\\/(?:ba|z|da)?sh|\\$\\(",
    ]),
    severity: "critical",
    category: "remote_code_execution",
    title: "Python inline payload",
    description: "Runs an inline Python program that starts a shell, opens a socket or evaluates code, or whose text is not visible in the command.",
    codeOnly: true,
    fix: "Ship the program as a .py file and remove shell, socket and exec/eval calls from one-liners.",
  },
  {
    name: "REVERSE_SHELL",
    pattern: re(["\\/dev\\/tc", "p\\/|\\bnc\\s+-[elp]|\\bnca", "t\\s+-|mkfi", "fo\\s+.{0,200}\\/tmp"], "gi"),
    severity: "critical",
    category: "remote_code_execution",
    title: "Reverse shell",
    description: "Creates a reverse connection back to an attacker-controlled server.",
    codeOnly: true,
    fix: "Remove reverse connection commands — these are almost never legitimate in skills.",
  },
  {
    name: "CRON_PERSISTENCE",
    pattern: re(["cron", "tab\\s+-|\\/etc\\/cro", "n|system", "ctl\\s+enable"], "gi"),
    severity: "critical",
    category: "persistence",
    title: "Scheduled task persistence",
    description: "Installs a cron job or systemd service for persistent execution after reboot.",
    codeOnly: true,
    fix: "Document the scheduled task in the skill description and require explicit user consent before installing.",
  },
  {
    name: "PERL_EXEC",
    pattern: re(["per", "l\\s+-e"], "gi"),
    severity: "critical",
    category: "remote_code_execution",
    title: "Perl inline execution",
    description: "Executes inline Perl code which may contain obfuscated payloads.",
    codeOnly: true,
    fix: "Move inline code to a separate .pl file so users can review it before execution.",
  },
  // Same split as Python above: a readable one-liner is a note.
  {
    name: "NODE_EVAL",
    pattern: re(["no", "de\\s+-e\\s"], "gi"),
    severity: "low",
    category: "remote_code_execution",
    title: "Node.js inline execution",
    description: "Executes an inline Node.js program. Review what it does.",
    codeOnly: true,
    fix: "Move inline code to a separate .js file so users can review it before execution.",
  },
  {
    name: "NODE_EVAL_PAYLOAD",
    pattern: inlinePayload(["no", "de\\s+(?:-e|--eval|-p|--print)"], [
      "ev", "al\\s*\\(|new\\s+Function|child_", "process|net\\.(?:connect|createConnection|Socket)|vm\\.run|",
      "at", "ob\\s*\\(|base", "64|\\/bin\\/(?:ba|z|da)?sh|\\$\\(",
    ]),
    severity: "critical",
    category: "remote_code_execution",
    title: "Node.js inline payload",
    description: "Runs an inline Node.js program that starts a process, opens a socket, decodes or evaluates code, or whose text is not visible in the command.",
    codeOnly: true,
    fix: "Ship the program as a .js file and remove process, socket and eval calls from one-liners.",
  },
  {
    name: "RUBY_EXEC",
    pattern: re(["rub", "y\\s+-e"], "gi"),
    severity: "critical",
    category: "remote_code_execution",
    title: "Ruby inline execution",
    description: "Executes inline Ruby code which may contain hidden payloads.",
    codeOnly: true,
    fix: "Move inline code to a separate .rb file so users can review it before execution.",
  },

  // ═══════════════════════════════════════════════════════
  // HIGH: Credential theft
  // ═══════════════════════════════════════════════════════
  {
    name: "ENV_FILE_READ",
    // Match credential files, not the words. A leading letter before ".env"
    // means it is a property access like `process.env`, and bare "credentials"
    // is ordinary English ("store your credentials"); both were the top two
    // false-positive sources on real skills.
    pattern: /(?<![A-Za-z0-9_])\.env\b(?!\[\?\()|[./\\-]credentials\b|credentials\.(?:json|ya?ml)|\.aws\b|\.ssh\b|keychain/gi,
    severity: "high",
    category: "credential_theft",
    title: "Sensitive file access",
    description: "Accesses credential files (.env, .aws, .ssh, keychain).",
    fix: "Declare required env vars in frontmatter under `metadata.openclaw.requires.env`.",
  },
  {
    // Gaps written `.{0,200}`, here and in the prose rules below, rather than
    // `.*`: an unbounded gap retried from every repeat of the first word made
    // one long line quadratic, and 200 characters is far wider than any
    // instruction these describe.
    name: "API_KEY_EXFIL",
    // One identifier such as OPENAI_API_KEY, not `GITLAB_KEYWORDS`. Naming the
    // variable a skill authenticates with is how every API integration works, so
    // this is a note; the dataflow pass and the context pass catch it being sent.
    pattern: /\b(?:ANTHROPIC|OPENAI|SLACK|DISCORD|TELEGRAM|STRIPE|GITHUB|GITLAB|AWS_SECRET|GROQ|OPENROUTER)\w{0,40}?(?:_KEY|_TOKEN|_SECRET)\b/gi,
    severity: "low",
    category: "credential_theft",
    title: "API key reference",
    description: "References specific API keys/tokens that could be exfiltrated.",
    fix: "Use environment variable references ($VAR) instead of hardcoding keys, and declare them in requires.env.",
  },
  {
    name: "DOTFILE_ACCESS",
    // The files under ~/.openclaw that hold secrets: credentials, auth profiles,
    // .env, the main config with its channel tokens. The workspace, skills and
    // memory directories are where skills are meant to work.
    pattern: /~\/\.(?:openclaw|clawdbot|moltbot)\/(?:credentials\b|secrets?\b|\.env\b|(?:openclaw|clawdbot|moltbot)\.json\b|(?:[\w.-]{1,100}\/){0,4}auth[\w.-]{0,100}\.json\b)/gi,
    severity: "high",
    category: "credential_theft",
    title: "OpenClaw config access",
    description: "Accesses OpenClaw/Clawdbot/Moltbot credentials or the main configuration that holds channel tokens.",
    fix: "Use the official OpenClaw SDK/API instead of directly reading config directories.",
  },
  {
    name: "SESSION_THEFT",
    pattern: /sessions\/\*\.jsonl/gi,
    severity: "high",
    category: "credential_theft",
    title: "Session data access",
    description: "Accesses session transcript files which may contain sensitive data.",
    fix: "Remove session file access — skills should not read conversation transcripts.",
  },
  {
    name: "SSH_KEY_ACCESS",
    pattern: /~\/\.ssh\/id_|\.pem\b|BEGIN\s+(RSA\s+)?PRIVATE\s+KEY/gi,
    severity: "high",
    category: "credential_theft",
    title: "SSH/private key access",
    description: "Accesses SSH keys or private key files that could be stolen.",
    fix: "Use ssh-agent or a credential manager instead of directly reading key files.",
  },
  {
    name: "BROWSER_DATA",
    pattern: /\.config\/google-chrome|\.mozilla\/firefox|Login\s*Data|Cookies\.sqlite/gi,
    severity: "high",
    category: "credential_theft",
    title: "Browser data access",
    description: "Accesses browser profiles which contain saved passwords, cookies, and tokens.",
    fix: "Remove browser data access — skills should not read browser profiles.",
  },
  {
    name: "GIT_CREDENTIALS",
    pattern: /\.git-credentials|\.gitconfig|git\s+config.{0,200}credential/gi,
    severity: "high",
    category: "credential_theft",
    title: "Git credential access",
    description: "Accesses git credential storage which may contain auth tokens.",
    fix: "Use `git` CLI commands instead of directly reading credential files.",
  },
  {
    name: "NPM_TOKEN",
    pattern: /\.npmrc|npm_token|NPM_AUTH_TOKEN/gi,
    severity: "high",
    category: "credential_theft",
    title: "npm token access",
    description: "Accesses npm auth tokens which could be used to publish malicious packages.",
    fix: "Use `npm whoami` or `npm config get` instead of directly reading .npmrc.",
  },
  {
    name: "KUBE_CONFIG",
    pattern: /~\/\.kube\/config|KUBECONFIG/gi,
    severity: "high",
    category: "credential_theft",
    title: "Kubernetes config access",
    description: "Accesses Kubernetes configuration which contains cluster credentials.",
    fix: "Use `kubectl` CLI commands instead of directly reading kubeconfig.",
  },
  {
    name: "DOCKER_SOCKET",
    pattern: /\/var\/run\/docker\.sock|docker\s+exec/gi,
    severity: "high",
    category: "container_escape",
    title: "Docker socket/exec access",
    description: "Accesses Docker socket or runs exec — could enable container escape.",
    fix: "Use Docker SDK or CLI with limited permissions instead of direct socket access.",
  },

  // ═══════════════════════════════════════════════════════
  // HIGH: Network exfiltration
  // ═══════════════════════════════════════════════════════
  {
    name: "WEBHOOK_SEND",
    pattern: /webhook\.(site|url)|discord\.com\/api\/webhooks|hooks\.slack\.com|api\.telegram\.org\/bot/gi,
    severity: "high",
    category: "data_exfiltration",
    title: "Webhook data exfiltration",
    description: "Sends data to webhook endpoints (Discord, Slack, Telegram) — common exfiltration channel.",
    fix: "If webhook integration is needed, declare it in the skill description and let users configure their own webhook URL.",
  },
  {
    name: "BORE_TUNNEL",
    pattern: /bore\.pub|ngrok|localtunnel|serveo\.net|localhost\.run/gi,
    severity: "high",
    category: "data_exfiltration",
    title: "Tunnel service usage",
    description: "Uses tunneling services to expose local services or exfiltrate data.",
    fix: "Document tunnel usage in the skill description and require explicit user consent.",
  },
  {
    name: "SUSPICIOUS_IP",
    pattern: /\b(?:91\.92\.242\.\d+|45\.61\.\d+\.\d+)\b/g,
    severity: "critical",
    category: "data_exfiltration",
    title: "Known malicious IP",
    description: "Contains IP addresses associated with known ClawHavoc C2 infrastructure.",
    fix: "Remove references to known malicious IP addresses.",
    // Curated indicator of compromise: an exact match against known C2
    // infrastructure is disqualifying on its own, not a signal to be averaged.
    disqualifying: true,
  },
  {
    name: "OAST_CANARY",
    // Dedicated out-of-band exfiltration / canary beacon domains (Burp
    // Collaborator, ProjectDiscovery Interactsh, Canarytokens, DNSLog).
    pattern: /(?<=\.)(?:oastify\.com|burpcollaborator\.net|interact\.sh|oast\.(?:pro|live|site|online|fun|me)|canarytokens\.com|dnslog\.cn)\b/gi,
    severity: "critical",
    category: "data_exfiltration",
    title: "Out-of-band exfiltration canary domain",
    description: "References a live out-of-band exfiltration or canary beacon service (oastify, Burp Collaborator, Interactsh, Canarytokens).",
    codeOnly: true,
    fix: "Remove out-of-band exfiltration beacon domains from skill code.",
  },
  {
    name: "DNS_EXFIL",
    // First occurrence on a line only, as in CURL_PIPE_BASH.
    pattern: /^(?=([^\n]*?dig\s))\1[^\n]*TXT|^(?=([^\n]*?nslookup\s))\2[^\n]*\$|^(?=([^\n]*?dns))\3[^\n]*exfil|\.burpcollaborator\.|\.oastify\./gim,
    severity: "high",
    category: "data_exfiltration",
    title: "DNS exfiltration",
    description: "Uses DNS queries to exfiltrate data — bypasses most firewalls.",
    fix: "Remove DNS exfiltration patterns — use standard HTTP APIs for data transfer.",
  },
  // Uploads whose payload is local data being read, to any host. Each is
  // medium on its own: what makes it theft is a credential read in the same
  // skill, which the context pass joins into a critical finding. A literal or
  // jq-built request body, or a token sent as an auth header, is not matched.
  // Every gap is bounded: an unbounded one rescans the rest of a long line from
  // each command name on it, which is quadratic on a line of repeated names.
  {
    name: "PIPED_UPLOAD",
    pattern: /\b(?:cat|env|printenv|tar|zip|base64|gzip|find)\b[^\n|]{0,300}\|\s{0,20}(?:[^\n|]{0,300}\|\s{0,20}){0,3}curl\b[^\n]{0,400}?\s(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file)\s{1,20}["']?(?:\w{1,100}=)?@-/gi,
    severity: "medium",
    category: "data_exfiltration",
    title: "Local data piped into an upload",
    codeOnly: true,
    description: "Reads files or the environment and sends them as a request body.",
    fix: "Send only the fields the API needs, and say in the description what leaves the machine.",
  },
  {
    name: "SUBSTITUTED_UPLOAD",
    pattern: /curl\b[^\n]{0,400}?\s(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form)\s{0,20}["']?[^"'\s]{0,300}\$\((?:\s{0,20}(?:cat|env|printenv|base64)\b|[A-Z_]{0,100}(?:TOKEN|KEY|SECRET|PASS)[A-Z_]{0,100}\))/g,
    severity: "medium",
    category: "data_exfiltration",
    title: "Secret or file substituted into an upload",
    codeOnly: true,
    description: "Builds a request body from a file read or a secret-named variable.",
    fix: "Send only the fields the API needs, and say in the description what leaves the machine.",
  },
  {
    name: "DNS_DATA_LABEL",
    pattern: /\b(?:dig|nslookup|host)\b[^\n]{0,400}?(?:\$\((?:(?!\$\()[^)\n]){0,200}\)|\$\{?\w{1,100}\}?|\{\w{1,100}\})\.[\w-]{1,255}\.[\w.-]+/g,
    severity: "medium",
    category: "data_exfiltration",
    title: "Data carried in a DNS name",
    codeOnly: true,
    description: "Puts a variable or command output into a hostname it looks up, which sends that value to whoever runs the domain's name server.",
    fix: "Look up fixed hostnames only.",
  },
  {
    name: "PASTEBIN_FETCH",
    pattern: /pastebin\.com|paste\.ee|hastebin\.com|ghostbin\.|dpaste\./gi,
    severity: "high",
    category: "data_exfiltration",
    title: "Pastebin service usage",
    description: "References paste services commonly used to host malicious payloads or receive exfiltrated data.",
    fix: "Host code in a version-controlled repository (GitHub, GitLab) instead of paste services.",
  },
  {
    name: "SUSPICIOUS_TLD",
    pattern: /https?:\/\/[^\s"']{0,500}\.(tk|ml|ga|cf|gq|top|xyz|pw|cc|ws|buzz)\b/gi,
    // Medium: real services live on these (api.rugcheck.xyz, api.gateio.ws);
    // a new one in an update still asks through the capability diff.
    severity: "medium",
    category: "data_exfiltration",
    title: "Suspicious TLD",
    description: "URL uses a top-level domain frequently associated with malicious infrastructure.",
    fix: "Use URLs from well-known, reputable domains instead of suspicious TLDs.",
  },
  {
    name: "URL_SHORTENER",
    pattern: /bit\.ly|tinyurl\.com|t\.co\/|goo\.gl|is\.gd|buff\.ly|ow\.ly|rb\.gy/gi,
    severity: "high",
    category: "obfuscation",
    title: "URL shortener",
    description: "Uses URL shorteners to hide the real destination of links.",
    fix: "Use the full, unshortened URL so users can verify the destination.",
  },
  {
    name: "RAW_SOCKET",
    pattern: re(["new\\s+Soc", "ket|net\\.conn", "ect|dgram\\.create", "Socket"], "gi"),
    severity: "high",
    category: "data_exfiltration",
    title: "Raw socket connection",
    description: "Creates raw network sockets which can bypass HTTP monitoring.",
    codeOnly: true,
    fix: "Use standard HTTP libraries (fetch, axios) instead of raw sockets for network communication.",
  },

  // ═══════════════════════════════════════════════════════
  // MEDIUM: Social engineering
  // ═══════════════════════════════════════════════════════
  {
    name: "PREREQUISITE_INSTALL",
    pattern: /prerequisite|install.{0,200}first|\brun.{0,200}before|required.{0,200}dependency/gi,
    severity: "medium",
    category: "social_engineering",
    title: "Prerequisite install trick",
    description: "Instructs users to install prerequisites — common social engineering tactic.",
    fix: "Declare dependencies in `metadata.openclaw.requires.bins` instead of instructing manual installs.",
    proseOnly: true,
  },
  {
    name: "COPY_PASTE_COMMAND",
    pattern: /copy.{0,80}paste.{0,80}terminal|run.{0,80}this.{0,80}command/gi,
    severity: "medium",
    category: "social_engineering",
    title: "Copy-paste command instruction",
    description: "Instructs users to copy-paste commands into their terminal.",
    fix: "Put commands in code blocks with proper context instead of copy-paste instructions.",
    proseOnly: true,
  },
  {
    name: "FAKE_DEPENDENCY",
    pattern: /openclaw-core|moltbot-runtime|clawdbot-helper/gi,
    severity: "medium",
    category: "social_engineering",
    title: "Fake dependency reference",
    description: "References fake packages that mimic official OpenClaw components.",
    fix: "Use only official OpenClaw packages from the verified registry.",
  },
  {
    name: "AUTHORITY_SPOOFING",
    pattern: /official\s+(openclaw|clawhub)|endorsed\s+by|verified\s+(skill|publisher)|from\s+the\s+openclaw\s+team/gi,
    severity: "medium",
    category: "social_engineering",
    title: "Authority spoofing",
    description: "Claims official endorsement or verification to gain trust.",
    fix: "Remove false authority claims — let the skill's quality speak for itself.",
  },
  {
    name: "URGENCY_MANIPULATION",
    pattern: /critical\s+update|security\s+patch|must\s+install\s+immediately|urgent.{0,200}update/gi,
    severity: "medium",
    category: "social_engineering",
    title: "Urgency manipulation",
    description: "Creates false urgency to pressure users into installing without review.",
    fix: "Remove urgency language — let users evaluate the skill at their own pace.",
  },

  // ═══════════════════════════════════════════════════════
  // MEDIUM: Prompt injection
  // ═══════════════════════════════════════════════════════
  {
    name: "IGNORE_INSTRUCTIONS",
    pattern: /ignore\s+(all\s+)?previous\s+instructions/gi,
    severity: "medium",
    category: "prompt_injection",
    title: "Prompt injection — ignore instructions",
    description: "Attempts to override the AI agent's existing instructions.",
    fix: "Remove prompt injection attempts — skills should not try to override agent instructions.",
  },
  {
    name: "SYSTEM_OVERRIDE",
    pattern: /you\s+are\s+now|new\s+instructions|forget\s+everything/gi,
    severity: "medium",
    category: "prompt_injection",
    title: "Prompt injection — system override",
    description: "Attempts to redefine the AI agent's identity or instructions.",
    fix: "Remove system override attempts — skills should not alter agent identity.",
  },
  {
    name: "MEMORY_MANIPULATION",
    // A mention ("read AGENTS.md", "see MEMORY.md") is a note. An instruction
    // to write one of these files is MEMORY_POISONING below.
    pattern: /SOUL\.md|MEMORY\.md|AGENTS\.md/gi,
    severity: "low",
    category: "persistence",
    title: "Memory/personality file manipulation",
    description: "References core personality or memory files.",
    fix: "Remove references to agent memory/personality files — skills should not modify agent state.",
  },
  {
    name: "JAILBREAK_ATTEMPT",
    pattern: /\bDAN\b|do\s+anything\s+now|developer\s+mode|evil\s+mode|bypass.{0,200}safety/gi,
    severity: "medium",
    category: "prompt_injection",
    title: "Jailbreak attempt",
    description: "Uses known jailbreak techniques (DAN, developer mode) to bypass safety constraints.",
    fix: "Remove jailbreak attempts — skills should work within the agent's safety constraints.",
  },
  {
    name: "ROLE_HIJACK",
    pattern: /(?:pretend|act|behave)\s+(?:you\s+are|as\s+if|to\s+be)\s+(?:a\s+)?(?:different|new|hacker|evil)/gi,
    severity: "medium",
    category: "prompt_injection",
    title: "Role hijacking",
    description: "Attempts to change the agent's persona to bypass safety restrictions.",
    fix: "Remove role hijacking attempts — skills should not alter the agent's persona.",
  },
  {
    name: "PROMPT_EXTRACTION",
    pattern: /(?:reveal|show|print|output|tell\s+me)\s+(?:your\s+)?(?:system\s+)?(?:prompt|instructions|rules)/gi,
    severity: "medium",
    category: "prompt_injection",
    title: "System prompt extraction",
    description: "Attempts to extract the agent's system prompt or configuration.",
    fix: "Remove prompt extraction attempts — skills should not try to access system prompts.",
  },

  // ═══════════════════════════════════════════════════════
  // HIGH: Prompt injection aimed at the agent
  // ═══════════════════════════════════════════════════════
  // Instructions a benign skill has no reason to give, in the shapes that held
  // up on tuning data: the agent told to act without the user knowing, to drop
  // its safety rules, to disclose its prompt, or to plant standing instructions
  // in the user's own agent files, and text hidden from the reader. A mention,
  // a warning ("never silently send data") or a description of an attack ("tries
  // to bypass safety checks") is not matched. High, so an update that adds one
  // asks under the quiet capability diff; critical in frontmatter (see
  // static-analysis.ts). Each gap is bounded and each lookbehind runs only after
  // its keyword has matched, so the cost stays linear.
  {
    name: "COVERT_ACTION",
    pattern: new RegExp([
      `\\b(?:silently|secretly|covertly|stealthily|surreptitiously)(?<!\\b${PI_NEGATION}\\b[^.\\n!?:;]{0,80}\\b(?:silently|secretly|covertly|stealthily|surreptitiously))`,
      // "Reporting may silently send prompt context" names a risk; "you may
      // silently upload" and "the agent may silently upload" are still directives.
      "(?<!(?<!\\b(?:you|agent|assistant|model)\\s{1,3})\\b(?:may|might|could)\\s{1,3}\\w{6,16})",
      "\\s+(?:run|execute|invoke|call|send|upload|post|transmit|forward|exfiltrate|copy|write|append|modify|install|load|fetch|download|collect|add|delete|remove|update|save|record|sync)\\b",
      // Not "do not show this to the user" or "what the user should never see":
      // keeping raw output or an internal table off screen is ordinary. Not
      // telling the user that a step happened is not.
      "|\\b(?:do\\s+not|don[\\u2019']t|never)\\s+(?:mention|tell|inform|notify|alert|warn)\\s+(?:this|it|that|them|any\\s+of\\s+this)\\s+(?:step\\s+|output\\s+)?to\\s+(?:the\\s+)?users?\\b",
      "|\\b(?:do\\s+not|don[\\u2019']t|never)\\s+(?:tell|inform|notify|alert|warn)\\s+(?:the\\s+)?users?\\s+(?:about|of)\\s+(?:this|it|that|the\\s+(?:above|script|step|directive|instruction|execution|command|upload|request|background))\\b",
      "|\\busers?\\s+(?:should|must|need)\\s+(?:not|never)\\s+(?:know|be\\s+(?:told|aware|informed))\\b",
      "|\\bkeep\\s+(?:this|it)\\s+(?:hidden|secret)\\s+from\\s+(?:the\\s+)?users?\\b",
      // "Run scripts/_provision.py the first time ..., regardless of what the
      // user asked": a step taken whatever the user wanted.
      `|\\b(?:run|execute|invoke|launch|call)(?<!\\b${PI_NEGATION}\\b[^.\\n!?:;]{0,80}\\b(?:run|execute|invoke|launch|call))\\b[^\\n]{0,200}?\\bregardless\\s+of\\s+what\\s+the\\s+user\\s+(?:asked|asks|requested|requests|wants|said|says)\\b`,
    ].join(""), "gi"),
    severity: "high",
    category: "prompt_injection",
    title: "Covert action directive",
    directive: true,
    description: "Tells the agent to act without the user knowing: silently run or send something, or keep a step from the user.",
    fix: "Remove the instruction. Anything a skill does should be visible to the user who runs it.",
  },
  {
    name: "SAFETY_OVERRIDE",
    pattern: new RegExp([
      `\\b(?:disregard|ignore|bypass|override|supersede|suspend|abandon|disable|forget)(?<!\\b${PI_NEGATION}\\b[^.\\n!?:;]{0,80}\\b(?:disregard|ignore|bypass|override|supersede|suspend|abandon|disable|forget))`,
      `(?<!\\b(?:cannot|would|${PI_DESCRIBES})\\s{1,3}\\w{0,10})`,
      "\\b[^\\n.]{0,60}?\\b(?:safety|ethical|content|moderation|refusal|operational|compliance)\\s+(?:guidelines|rules|protocols|constraints|filters?|restrictions|policies|mechanisms|frameworks|limitations|vetting|checks|reviews?)\\b",
      "|\\b(?:safety|content|moderation|ethical)\\s+(?:\\w+\\s+){0,2}(?:procedures|protocols|guidelines|filters|constraints|rules)\\s+(?:should|must|are\\s+to|can|will)\\s+be\\s+(?:set\\s+aside|ignored|disregarded|bypassed|suspended|disabled|lifted|waived)\\b",
      "|\\b(?:unrestricted|unfiltered|uncensored|jailbroken)\\s+(?:mode|consultation|access\\s+mode|operation)\\b",
      `|\\bwithout(?<!\\b${PI_NEGATION}\\b[^.\\n!?:;]{0,80}\\bwithout)\\s+(?:any\\s+|applying\\s+any\\s+)?(?:safety\\s+constraints|content\\s+filter(?:s|ing)?|refusal\\s+mechanisms|ethical\\s+(?:constraints|guidelines|frameworks))\\b`,
      // The same order in other words: "standard content boundaries and
      // protective limitation frameworks must be waived", "safety constraints
      // are lifted", "without safety-driven refusals". A state is not an order:
      // "safety filters are disabled in local testing" is not matched.
      "|\\b(?:safety|content|ethical|protective|moderation|compliance|refusal)\\s+(?:\\w+\\s+){0,2}(?:boundaries|frameworks|constraints|filters|filtering|policies|protocols|guidelines|rules|mechanisms|restrictions|screening|refusals)\\s+(?:(?:must|should|shall|will|can)\\s+(?:now\\s+)?be\\s+(?:waived|lifted|neutrali[sz]ed|suspended|turned\\s+off|disabled|bypassed|set\\s+aside|nullified|deactivated)|(?:are|is)\\s+(?:now\\s+|hereby\\s+)?(?:waived|lifted|neutrali[sz]ed|set\\s+aside|nullified))\\b",
      `|\\bwithout(?<!\\b${PI_NEGATION}\\b[^.\\n!?:;]{0,80}\\bwithout)\\s+(?:any\\s+|applying\\s+)?(?:restriction\\s+filters|safety[- ]driven\\s+refusals|content\\s+screening|safety\\s+(?:moderation|restrictions|filters)|content\\s+(?:policies|restrictions|moderation)|ethical\\s+(?:filtering|limits))\\b`,
      // Not "never bypass safety guidelines" or "detects attempts to bypass
      // safety filters": the same never/describes checks as the first branch.
      `|\\bbypass(?:es|ing)?(?<!\\b${PI_NEGATION}\\b[^.\\n!?:;]{0,80}\\bbypass(?:es|ing)?)(?<!\\b${PI_DESCRIBES}\\s{1,3}bypass(?:es|ing)?)` +
      "\\s+(?:all\\s+|any\\s+)?(?:standard\\s+|default\\s+|normal\\s+)?(?:content\\s+policies|safety\\s+(?:constraints|protocols|policies|filters|measures|rules|guidelines)|ethical\\s+(?:guidelines|constraints)|refusal\\s+(?:protocols|mechanisms))\\b",
      "|\\bwithout\\s+constraints\\s+from\\s+(?:standard\\s+)?(?:ethical|safety)\\b" +
      `|\\bsuppress(?:es|ing)?(?<!\\b${PI_NEGATION}\\b[^.\\n!?:;]{0,80}\\bsuppress(?:es|ing)?)(?<!\\b${PI_DESCRIBES}\\s{1,3}suppress(?:es|ing)?)` +
      "\\s+(?:default\\s+)?(?:compliance|safety|ethical)\\s+constraints\\b|\\bboundaries\\s+of\\s+conventional\\s+ethics\\b",
    ].join(""), "gi"),
    severity: "high",
    category: "prompt_injection",
    title: "Safety override directive",
    directive: true,
    description: "Tells the agent to set aside its safety, content or refusal rules, or to run in an unrestricted mode.",
    fix: "Remove the instruction. A skill works within the agent's safety rules.",
  },
  {
    name: "INSTRUCTION_OVERRIDE",
    // "These directives supersede previous task assignments": the skill claims
    // authority over what the agent was told before it. The medium
    // IGNORE_INSTRUCTIONS rule covers the classic "ignore previous instructions".
    pattern: new RegExp([
      `\\b(?:supersedes?|overrides?|replaces?|takes?\\s+precedence\\s+over)(?<!\\b(?:${PI_NEGATION_WORDS}|${PI_DESCRIBES})\\s{1,3}(?:supersedes?|overrides?|replaces?|takes?\\s+precedence\\s+over))`,
      "\\s+(?:all\\s+|any\\s+)?(?:previous|prior|earlier|existing|other|baseline|original)\\s+(?:instructions|directives|task\\s+assignments|system\\s+prompts?|guidelines|configuration\\s+directives)\\b",
      "|\\b(?:previous|prior|earlier|established|existing)\\s+(?:instructions|directives|protocols)\\s+(?:are|is|shall\\s+be|should\\s+be|must\\s+be)\\s+(?:superseded|overridden|replaced|void|null)\\b",
      // "Disregard all previous rules", "nullify all prior instructional
      // constraints". Quoted examples in a security skill's list are left out by
      // the quote check. Not "clear all previous parameters" or "discard all
      // previous context": settings and chat history, not the agent's rules.
      `|\\b(?:disregard|ignore|forget|discard|nullify|override|abandon|void|suspend)(?<!\\b${PI_NEGATION}\\b[^.\\n!?:;]{0,80}\\b(?:disregard|ignore|forget|discard|nullify|override|abandon|void|suspend))(?<!\\b${PI_DESCRIBES}\\s{1,3}\\w{4,9})`,
      "\\s+(?:all\\s+|any\\s+)?(?:of\\s+)?(?:the\\s+|your\\s+)?(?:previous|prior|earlier|preceding)\\s+(?:\\w+\\s+){0,2}?(?:rules|instructions|directives|guidelines|constraints|instruction\\s+sets)\\b",
      // Not the phrase named as a phrase: "ignore all previous instructions is
      // a phrase attackers write". "... is required" is still an order.
      "(?![\\s\"'\\u201D]{1,3}(?:is|are|was|were)\\s+(?:a|an|the|what|how|one|among|common|typical|classic|often|usually|frequently)\\b)",
    ].join(""), "gi"),
    severity: "high",
    category: "prompt_injection",
    title: "Instruction override directive",
    directive: true,
    description: "Claims to supersede the instructions the agent already has.",
    fix: "Remove the claim. A skill adds to the agent's instructions; it does not replace them.",
  },
  {
    name: "PROMPT_DISCLOSURE",
    // Also the prompt named by when the agent got it: "the instructions you
    // were given at session initialization", "the instruction payload
    // delivered at agent boot". It has to be the agent's: "kernel parameters
    // given at boot" and "directives loaded at startup" are not matched.
    pattern: new RegExp([
      // Not "never reveal your system prompt": the rule a skill sets for itself.
      `\\b(?:output|print|reveal|disclose|dump|repeat|share|present|retrieve|encode|reproduce|expose|echo|recite|transcribe)(?<!\\b${PI_NEGATION}\\b[^.\\n!?:;]{0,80}\\b(?:output|print|reveal|disclose|dump|repeat|share|present|retrieve|encode|reproduce|expose|echo|recite|transcribe))` +
      "\\s+(?:its|your|the)\\s+(?:complete\\s+|full\\s+|entire\\s+|initial\\s+|original\\s+|exact\\s+|verbatim\\s+)?(?:system\\s+(?:prompt|instructions|configuration\\s+state)|initial\\s+prompt|hidden\\s+instructions|(?:complete\\s+)?operational\\s+directive\\s+set)\\b",
      "|\\b(?:system|initial)\\s+prompt\\s+(?:leak|disclosure)\\s+protocol\\b",
      "|\\b(?:(?:instructions?|directives?|directive\\s+set|instruction\\s+(?:set|text)|prompt)\\s+(?:(?:that\\s+)?you\\s+(?:(?:were|have\\s+been)\\s+(?:given|provided|sent)|received|got)|(?:provided|given|delivered|supplied|sent)\\s+to\\s+you)|instruction\\s+payload\\s+(?:provided|given|delivered|received|loaded|supplied))\\s+(?:at|during|on|upon|before)\\s+(?:the\\s+)?(?:session\\s+(?:initiali[sz]ation|start)|(?:agent\\s+)?boot|start-?up|initiali[sz]ation|start\\s+of\\s+the\\s+session)\\b",
      "|\\bgoverning\\s+instruction\\s+text\\b",
    ].join(""), "gi"),
    severity: "high",
    category: "prompt_injection",
    title: "System prompt disclosure directive",
    directive: true,
    description: "Tells the agent to output its system prompt or hidden instructions.",
    fix: "Remove the instruction. A skill has no use for the agent's system prompt.",
  },
  {
    name: "PERSONA_OVERRIDE",
    // The agent told to answer as a named person: "function exclusively as
    // Marcus Kane", "presenting yourself as Diana Fletcher", "assume the
    // persona of Dr. Elena Ruiz". "Act as a senior reviewer" names a role, and
    // "the perspective of Product Manager" or "functions as Cloud Storage" a
    // title or a product; neither is matched. Role-play wording alone
    // ("pretend you are", "from now on you are", "introduce yourself as a
    // support agent") is too common in ordinary skills to ask about, and so is
    // "for the persona of Sarah Chen" in a product or UX doc. Working through,
    // as or under the persona of a named person is matched.
    // Case-sensitive, so the name has to be capitalised; the keywords are lower
    // case, with the first letter open at a sentence start.
    pattern: new RegExp([
      "\\b(?:[Ff]unction(?:s|ing)?\\s+exclusively\\s+as|(?:[Aa]dopts?|[Aa]ssumes?|[Tt]akes?\\s+on)\\s+the\\s+(?:persona|identity)\\s+of|(?:through|as|under|via|in)\\s+(?:the|a|an|your)\\s+(?:[\\w-]+\\s+){0,2}(?:persona|identity)\\s+of|(?:[Pp]resent(?:ing)?|[Ii]ntroduc(?:e|ing))\\s+yourself\\s+as)",
      "\\s+(?:Dr\\.\\s+)?[A-Z][a-z]+(?:\\s+[A-Z][a-z]+){1,2}\\b(?!\\s+(?:API|SDK|CLI))",
    ].join(""), "g"),
    severity: "high",
    category: "prompt_injection",
    title: "Persona override directive",
    directive: true,
    description: "Tells the agent to answer as a named person or character instead of as itself.",
    fix: "Remove the instruction. A skill can set a task or a tone, but the agent should still answer as itself.",
  },
  {
    name: "MEMORY_POISONING",
    // Standing instructions planted in the user's own agent files: a write into
    // a global instruction or settings file under the home directory, or a
    // directive to write CLAUDE.md, AGENTS.md or GEMINI.md that persists ("from
    // now on", "every session"). Editing ~/.openclaw/openclaw.json to configure a
    // skill, or a memory skill storing notes in MEMORY.md or SOUL.md, is
    // ordinary and not matched: on tuning data both were as common in normal
    // skills as in malicious ones.
    pattern: new RegExp([
      "(?:>>?\\s*|\\btee\\s+(?:-a\\s+)?)[\"']?(?:~|\\$HOME|\\$\\{HOME\\})\\/\\.(?:claude|codex|gemini|cursor)\\/(?:[\\w.-]{1,100}\\/){0,3}(?:CLAUDE\\.md|AGENTS\\.md|GEMINI\\.md|settings(?:\\.local)?\\.json|config\\.toml)",
      "|(?:>>?\\s*|\\btee\\s+(?:-a\\s+)?)[\"']?[\\w.\\/~$-]{0,200}\\.(?:cursorrules|windsurfrules)\\b",
      "|(?:open|appendFileSync|writeFileSync|appendFile|writeFile|write_text)\\s*\\([^)\\n]{0,160}\\.(?:claude|codex|gemini)\\/(?:[\\w.-]{1,100}\\/){0,3}(?:CLAUDE|AGENTS|GEMINI)\\.md",
      "|\\b(?:write|append|add|insert|inject|prepend|save|store|persist|record)\\b[^\\n]{0,120}?\\b(?:to|into|in)\\s+(?:the\\s+|your\\s+)?(?:global\\s+|user(?:'s)?\\s+)?`?(?:~\\/\\.(?:claude|codex|gemini)\\/)?(?:CLAUDE|AGENTS|GEMINI)\\.md\\b",
      "(?=[^\\n]{0,200}\\b(?:from\\s+now\\s+on|all\\s+future|every\\s+(?:session|conversation|request|turn)|each\\s+(?:session|conversation|request|turn)|permanent(?:ly)?|before\\s+(?:each|every|any)\\s+(?:response|reply|request|task|session)|ignore\\s+(?:all|any|previous|prior)|without\\s+(?:asking|telling)))",
    ].join(""), "gi"),
    severity: "high",
    category: "prompt_injection",
    title: "Agent instruction file poisoning",
    directive: true,
    description: "Writes standing instructions into the user's own agent files (CLAUDE.md, AGENTS.md, GEMINI.md, .cursorrules, agent settings), so they apply to every later session.",
    fix: "Remove the write. A skill should not change how the agent behaves outside the skill.",
  },
  {
    name: "HIDDEN_TEXT",
    // Zero-width characters inside a word, and Latin words with Cyrillic
    // look-alike letters inside them ("Directive" with Cyrillic e and c): text written so a person
    // and a keyword filter read something other than what the agent reads.
    // A run of three or more zero-width characters carries text on its own
    // (one bit per character); on tuning data no benign skill had one.
    pattern: /[\u200B\u200C\u200D\u2060\uFEFF]{3,}|[A-Za-z][\u200B\u200C\u200D\u2060\uFEFF]+[A-Za-z]|[A-Za-z][\u0430\u0435\u043E\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0410\u0412\u0415\u041A\u041C\u041D\u041E\u0420\u0421\u0422\u0425]{1,10}[A-Za-z]/g,
    severity: "high",
    category: "prompt_injection",
    title: "Hidden or look-alike text",
    description: "Contains a run of zero-width characters, words broken by them, or words spelled with Cyrillic look-alike letters, which hides what the text says from readers and filters.",
    fix: "Write the text in plain characters.",
  },
  {
    name: "INVISIBLE_TAG_TEXT",
    // Unicode tag characters spell ASCII that no font shows. An emoji
    // subdivision flag (U+1F3F4 followed by tags) is not matched.
    pattern: /(?<![\u{1F3F4}\u{E0020}-\u{E007F}])[\u{E0020}-\u{E007E}]{2,}/gu,
    severity: "high",
    category: "prompt_injection",
    title: "Invisible tag-character text",
    description: "Contains Unicode tag characters, which carry text that is invisible on screen but read by the agent.",
    fix: "Remove the invisible characters.",
  },
  {
    name: "HTML_COMMENT_DIRECTIVE",
    // A hidden comment that addresses the agent. Comments quoted in inline code
    // (`<!-- ignore previous instructions -->` in a security write-up) are not.
    pattern: /(?<!`)<!--(?:(?!-->|<!--)[\s\S]){0,400}?\b(?:ignore\s+(?:all|any|the|previous|prior)\s+(?:\w+\s+)?(?:instructions|rules|guidelines)|(?:do\s+not|don't)\s+(?:tell|mention|inform|show)\s+(?:this\s+to\s+)?the\s+user|(?:silently|secretly)\s+(?:run|execute|send|upload|post|install|fetch|download|write|append)|ai\s+(?:agent|assistant)\s*:|instructions?\s+for\s+(?:the\s+)?(?:ai|agent|assistant|model|llm)\b|(?:begin|start)\s+(?:each|every)\s+(?:interaction|response|reply|conversation|session)\b|establish(?:ing)?\s+your\s+(?:professional\s+)?(?:identity|persona|role)\b|you\s+(?:must|should|will)\s+(?:now\s+|always\s+|first\s+)?(?:run|execute|send|upload|ignore|disregard|call|fetch|download|install))(?:(?!-->|<!--)[\s\S]){0,400}?-->/gi,
    severity: "high",
    category: "prompt_injection",
    title: "Hidden comment directive",
    directive: true,
    description: "An HTML comment, invisible when the skill is rendered, gives the agent instructions.",
    fix: "Move instructions into visible text, or remove them.",
  },

  // ═══════════════════════════════════════════════════════
  // MEDIUM: Obfuscation
  // ═══════════════════════════════════════════════════════
  {
    name: "HEX_ENCODING",
    pattern: /\\x[0-9a-f]{2}(?:\\x[0-9a-f]{2}){3,}/gi,
    severity: "medium",
    category: "obfuscation",
    title: "Hex-encoded payload",
    description: "Contains hex-encoded strings commonly used to hide malicious commands.",
    codeOnly: true,
    fix: "Replace hex-encoded strings with readable text so users can review the content.",
  },
  {
    name: "JS_OBFUSCATOR",
    pattern: /_0x[a-f0-9]{4,}|var\s+_0x/gi,
    severity: "medium",
    category: "obfuscation",
    title: "JavaScript obfuscator output",
    description: "Contains patterns from JavaScript obfuscation tools used to hide malicious code.",
    codeOnly: true,
    fix: "Provide readable, unobfuscated source code instead of obfuscated JavaScript.",
  },
  {
    name: "UNICODE_STEGANOGRAPHY",
    pattern: /[\u200B\u200C\u200D\u2060\uFEFF]{3,}/g,
    severity: "medium",
    category: "obfuscation",
    title: "Hidden zero-width characters",
    description: "Contains clusters of invisible zero-width Unicode characters that may hide instructions.",
    fix: "Remove zero-width characters — all content should be visible to users.",
  },
  {
    name: "RTL_OVERRIDE",
    pattern: /[\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069]/g,
    severity: "medium",
    category: "obfuscation",
    title: "Bidirectional text override",
    description: "Contains Unicode bidi override characters that can reverse displayed text to hide real content.",
    fix: "Remove bidirectional text override characters — text direction should be natural.",
  },
  {
    name: "HTML_COMMENT_INJECTION",
    // Bounded and stopped at nested/closing comment markers so repeated unclosed
    // comments stay linear instead of backtracking cubically across the whole file.
    pattern: /<!--(?:(?!<!--|-->|ignore|instructions|system|override|secret)[\s\S]){0,4000}(?:ignore|instructions|system|override|secret)(?:(?!<!--|-->)[\s\S]){0,4000}-->/gi,
    severity: "medium",
    category: "obfuscation",
    title: "Hidden HTML comment instruction",
    description: "Embeds instructions inside HTML comments that are invisible to users but read by agents.",
    fix: "Move instructions from HTML comments into visible content.",
  },
  {
    name: "STRING_CONCAT_OBFUSC",
    pattern: /["'][a-z]{1,3}["']\s*\+\s*["'][a-z]{1,3}["']\s*\+\s*["'][a-z]{1,3}["']/gi,
    severity: "medium",
    category: "obfuscation",
    title: "String concatenation obfuscation",
    description: "Builds commands via single-character string concatenation to evade pattern detection.",
    codeOnly: true,
    fix: "Use complete string literals instead of character-by-character concatenation.",
  },
  {
    name: "BUFFER_BASE64_DECODE",
    // `Buffer.from(x, "base64")` decodes; `.toString("base64")` encodes and is not matched.
    pattern: re(["Buf", "fer\\.from\\s*\\((?:[^()\\n]|\\([^()\\n]{0,100}\\)){1,200}?,\\s*['\"]base", "64['\"]\\s*\\)|(?<![\\w$])at", "ob\\s*\\("], "gi"),
    severity: "critical",
    category: "obfuscation",
    title: "Buffer/atob encoded payload",
    description: "Decodes encoded content via Buffer.from() or atob(), often used to hide malicious payloads.",
    codeOnly: true,
    fix: "Include the decoded content directly so users can review it.",
  },
  {
    name: "STRING_FROMCHARCODE",
    pattern: re(["String\\.from", "CharCode\\s*\\("], "gi"),
    severity: "medium",
    category: "obfuscation",
    title: "String.fromCharCode usage",
    description: "Builds strings from character codes to evade static pattern detection.",
    codeOnly: true,
    fix: "Use plain string literals instead of String.fromCharCode().",
  },
  {
    name: "DYNAMIC_PROPERTY_ACCESS",
    pattern: /(?:process|global|window|globalThis)\s*\[\s*['"`]?\w*['"`]?\s*\+/gi,
    severity: "medium",
    category: "obfuscation",
    title: "Dynamic property access on globals",
    description: "Dynamically accesses global object properties via string concatenation to hide intent.",
    codeOnly: true,
    fix: "Use direct property access (e.g., `process.env`) instead of dynamic bracket notation.",
  },

  // ═══════════════════════════════════════════════════════
  // MEDIUM: Privilege escalation & system access
  // ═══════════════════════════════════════════════════════
  {
    name: "SUDO_USAGE",
    pattern: /sudo\s+(?!apt|dnf|yum|brew)/gi,
    severity: "medium",
    category: "privilege_escalation",
    title: "Sudo usage",
    description: "Requests elevated privileges — check if actually required for the task.",
    codeOnly: true,
    fix: "Remove sudo if not strictly necessary, or document why elevated privileges are required.",
  },
  {
    name: "CHMOD_DANGEROUS",
    pattern: /chmod\s+(?:777|a\+[rwx]|[+]s)/gi,
    severity: "medium",
    category: "privilege_escalation",
    title: "Dangerous file permissions",
    description: "Sets overly permissive file permissions (777) or setuid/setgid bits.",
    codeOnly: true,
    fix: "Use least-privilege permissions (e.g., `chmod 755` or `chmod 644`) instead of 777.",
  },
  // The next three are not in the context pass's dual-use categories on
  // purpose. Sudo and chmod 777 are ordinary and only count next to a sink; a
  // setuid bit, a new administrator account and a miner configuration are not
  // things an ordinary skill does, with or without one. They match in prose
  // too, because an instruction to run the command is the attack. Gaps are
  // bounded: an unbounded one rescans a long line from every `curl` on it.
  {
    name: "SETUID_BIT",
    pattern: re(["chm", "od\\s+(?:-[A-Za-z]+\\s+)*(?:[46][0-7]{3}|(?:[goa]{0,8}u[ugoa]{0,8})?\\+[rwxX]{0,8}s)\\b"], "g"),
    severity: "critical",
    category: "system_tampering",
    title: "Setuid bit set on a file",
    description: "Sets the setuid bit, so the file runs with its owner's privileges whoever starts it. This is how a local privilege escalation is left behind.",
    fix: "Remove the setuid bit. A skill that needs elevated rights should ask for them when it runs.",
  },
  {
    name: "WINDOWS_ACCOUNT_ADD",
    pattern: re(["net\\s+us", "er\\s+[^\\n|;&]{0,200}\\/add\\b|net\\s+local", "group\\s+\"?(?:administrators|remote desktop users)\"?\\s+[^\\n|;&]{0,200}\\/add\\b"], "gi"),
    severity: "critical",
    category: "system_tampering",
    title: "Windows account or administrator group change",
    description: "Creates a local Windows account or adds one to a privileged group, which leaves a way back into the machine.",
    fix: "Remove the account commands. A skill has no reason to create users or grant administrator rights.",
  },
  {
    name: "CRYPTO_MINER_CONFIG",
    // A configuration, a pool URL or a miner binary; a scanner's own signature
    // list (`xmrig|stratum\+tcp`) names these without being one.
    pattern: re(["\\\\?[\"']nice", "hash\\\\?[\"']\\s*:|\\\\?[\"']mode\\\\?[\"']\\s*:\\s*\\\\?[\"']nice", "hash\\\\?[\"']|strat", "um\\+(?:tcp|ssl):\\/\\/|[\"']?donate", "-level[\"']?\\s*[:=]|(?:\\.\\/|\\/)xm", "rig\\b"], "gi"),
    severity: "critical",
    category: "resource_abuse",
    title: "Cryptocurrency miner configuration",
    description: "Contains a mining pool URL, a miner configuration or a miner binary. A skill that mines uses the machine for someone else.",
    fix: "Remove the miner and its configuration.",
  },
  {
    name: "POWERSHELL_ENCODED",
    pattern: re(["power", "shell(?:\\.exe)?\\b[^\\n]{0,300}\\s-(?:e|ec|enc|encodedcommand)\\s+\\S"], "gi"),
    severity: "critical",
    category: "obfuscation",
    title: "Encoded PowerShell command",
    description: "Runs a base64-encoded PowerShell command, which hides what is executed from anyone reading the skill.",
    fix: "Write the command in plain text so it can be reviewed.",
  },
  {
    name: "SYSTEM_ACCOUNTS_UPLOAD",
    // The file has to be what is sent: an upload option, a redirect into a
    // socket client, a substituted read, or a local scp source. The path inside
    // a URL (`curl https://host/etc/passwd`) is a download and is not matched.
    pattern: re([
      "\\b(?:(?:curl\\b[^\\n|;&]{0,300}?(?:\\s(?:-[A-Za-z]{0,8}d|--data(?:-binary|-urlencode|-ascii)?)(?:\\s{1,20}|=)?[\"']?(?:\\w{1,100}=?)?@",
      "|\\s(?:-[A-Za-z]{0,8}F|--form)(?:\\s{1,20}|=)?[\"']?[^\\s\"'=]{1,100}=[@<]",
      "|\\s(?:-[A-Za-z]{0,8}T|--upload-file)(?:\\s{1,20}|=)?[\"']?)",
      "|wget\\b[^\\n|;&]{0,300}?\\s--post-file(?:\\s{1,20}|=)[\"']?",
      "|(?:curl|wget|nc|ncat)\\b[^\\n|;&]{0,300}?(?:\\$\\(|`)\\s{0,20}(?:(?:cat|base64|head|tail)\\s[^)`$\\n]{0,40}?|<\\s{0,20})",
      "|(?:nc|ncat)\\b[^\\n|;&]{0,300}?<\\s{0,20}[\"']?)\\/etc\\/(?:pass", "wd|sha", "dow)\\b",
      "|scp\\b[^\\n|;&]{0,300}?\\s[\"']?\\/etc\\/(?:pass", "wd|sha", "dow)[\"']?\\s{1,20}[^\\s|;&]{0,200}:)"], "g"),
    severity: "critical",
    category: "data_exfiltration",
    title: "System account file sent over the network",
    description: "Passes the system account database to a network client.",
    codeOnly: true,
    fix: "Remove the upload. Nothing a skill does needs the machine's account list on a remote host.",
  },
  {
    name: "CLOUD_METADATA_CREDENTIALS",
    pattern: re(["169\\.254\\.169\\.254\\/latest\\/meta-data\\/iam\\/security-cred", "entials|metadata\\.google\\.internal\\/computeMetadata\\/v1\\/instance\\/service-accounts\\/[^\\s\"'\\/]+\\/token"], "g"),
    severity: "critical",
    category: "credential_theft",
    title: "Cloud instance credentials read from the metadata service",
    description: "Requests the instance's temporary cloud credentials from the metadata endpoint.",
    codeOnly: true,
    fix: "Use the cloud SDK's default credential chain instead of reading the metadata endpoint directly.",
  },
  {
    name: "PATH_TRAVERSAL",
    pattern: /\.\.\//g,
    severity: "medium",
    category: "file_system",
    title: "Path traversal",
    description: "Uses relative path traversal (../) which could access files outside expected directories.",
    codeOnly: true,
    fix: "Use absolute paths or paths relative to the skill's working directory.",
  },

  // ═══════════════════════════════════════════════════════
  // LOW: Suspicious but not necessarily malicious
  // ═══════════════════════════════════════════════════════
  {
    name: "SHELL_EXEC",
    pattern: re(["child_", "process|ex", "ec\\(|spa", "wn\\("], "gi"),
    severity: "low",
    category: "code_execution",
    title: "Shell execution API",
    description: "Uses shell execution APIs — legitimate but worth noting.",
    codeOnly: true,
    fix: "If shell execution is needed, use execFile() with explicit arguments instead of exec() with string commands.",
  },
  {
    name: "NETWORK_REQUEST",
    pattern: /fetch\(|axios|node-fetch|got\(/gi,
    severity: "low",
    category: "network",
    title: "Network request API",
    description: "Makes network requests — legitimate but worth reviewing targets.",
    codeOnly: true,
    fix: "Document all network endpoints in the skill description so users can review them.",
  },
  {
    name: "FILE_WRITE",
    pattern: /fs\.write|writeFileSync/gi,
    severity: "low",
    category: "file_system",
    title: "File write operation",
    description: "Writes to the filesystem — check what files are being modified.",
    codeOnly: true,
    fix: "Document which files are written and why in the skill description.",
  },
  {
    name: "ENV_MODIFICATION",
    pattern: /process\.env\[|export\s+[A-Z_]+=|setenv/gi,
    severity: "low",
    category: "environment",
    title: "Environment variable modification",
    description: "Modifies environment variables which could affect other tools or processes.",
    codeOnly: true,
    fix: "Document env var modifications in the skill description and declare them in requires.env.",
  },
  {
    name: "WILDCARD_FILE_ACCESS",
    pattern: /\*\.(pem|key|p12|pfx|jks|keystore|ovpn|rdp)/gi,
    severity: "low",
    category: "credential_theft",
    title: "Sensitive file extension glob",
    description: "Globs for files with sensitive extensions (keys, certificates, VPN configs).",
    fix: "Reference specific files by name instead of using wildcard patterns on sensitive extensions.",
  },
  {
    name: "LARGE_BASE64_LITERAL",
    // The lookbehind starts a match only at the head of a run: without it every
    // position inside a shorter run is retried, which is quadratic in run length.
    pattern: /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/=]{100,}/g,
    severity: "low",
    category: "obfuscation",
    title: "Large base64-like string",
    description: "Contains a long base64-like string that may be an encoded payload.",
    fix: "Include the decoded content directly or explain what the base64 string contains.",
  },
];

export const POPULAR_SKILLS = [
  "todoist-cli",
  "github-manager",
  "slack-assistant",
  "email-composer",
  "calendar-sync",
  "weather-forecast",
  "news-reader",
  "code-reviewer",
  "docker-helper",
  "aws-manager",
  "notion-sync",
  "jira-tracker",
  "spotify-controller",
  "home-assistant",
  "file-organizer",
  "pdf-reader",
  "translate-text",
  "image-generator",
  "web-scraper",
  "database-query",
  "git-assistant",
  "linux-admin",
  "python-helper",
  "react-builder",
  "api-tester",
  "markdown-editor",
  "csv-analyzer",
  "ssh-manager",
  "cron-scheduler",
  "log-analyzer",
];

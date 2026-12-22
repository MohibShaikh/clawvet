import type { Capability, DataflowParserTimings, Finding, RiskGrade, ScanPass, ScanResult, Severity } from "@clawvet/shared";
import { drawOwl } from "./owl.js";
import { explain, groupFindings, headline, plainTitle, type FindingGroup } from "./plain.js";
import { DEMO_SAMPLES } from "./samples.js";
import { resolveClawHubSkill, resolveSkillFetchUrls } from "./github-url.js";
import type { PlaygroundSource } from "./scan.js";
import type { WorkerRequest, WorkerResponse } from "./worker.js";
import { fallbackName as nameFromFile } from "./names.js";
import { onPerfChange, perf, recordParserEvent, recordScan, setPerfMode, startPerfObservers, type WasmResource } from "./perf.js";

const REPO_URL = "https://github.com/MohibShaikh/clawvet";
const CLI_COMMAND = "npm i -g clawvet && clawvet audit --summary";
const MAX_BYTES = 256 * 1024;
const THEME_KEY = "clawvet-theme";

const GRADE_COLORS: Record<RiskGrade, string> = { A: "brightgreen", B: "green", C: "yellow", D: "orange", F: "red" };
const GRADE_LABELS: Record<RiskGrade, string> = { A: "safe", B: "safe", C: "review", D: "risky", F: "dangerous" };
const SEVERITY_WORD: Record<Severity, string> = { critical: "Very serious", high: "Serious", medium: "Worth a look", low: "Minor" };
const REACH: [Capability["kind"], string][] = [
  ["secret", "Files with secrets"],
  ["env", "Keys in your environment"],
  ["persistence", "Things that run later"],
  ["network", "Websites"],
];

// Problems shown before "Show the rest".
const FINDINGS_VISIBLE = 3;
const ACCEPTED_FILE = /(?:^|\/)(?:SKILL\.md|AGENTS\.md|CLAUDE\.md|\.cursorrules|\.windsurfrules)$|\.(?:md|mdc|txt|sh|bash|zsh|py|js|mjs|cjs|ts)$/i;

interface WorkerScanOutcome {
  result: ScanResult;
  parserTimings?: DataflowParserTimings;
  resources?: WasmResource[];
}

// Scanning and Tree-sitter WASM run in a module Web Worker, so the UI never
// waits on WASM compilation or parsing. A worker that dies or hangs is
// terminated and the scan reruns on the main thread; after two such failures
// the page stops spawning workers. A scanner error inside a healthy worker is
// only that scan's error.
const SCAN_TIMEOUT_MS = 15_000;
const MAX_WORKER_FAILURES = 2;
let scanWorker: Worker | null = null;
let workerFailures = 0;
let nextRequestId = 1;
const pendingScans = new Map<number, { resolve: (out: WorkerScanOutcome) => void; reject: (err: Error) => void }>();
const WORKER_LOST = "worker-lost";

interface EarlyWorker {
  worker: Worker;
  events: Event[];
  release(): void;
}

function dropWorker(worker: Worker): void {
  if (worker !== scanWorker) return;
  worker.terminate();
  scanWorker = null;
  workerFailures++;
  for (const [, p] of pendingScans) p.reject(new Error(WORKER_LOST));
  pendingScans.clear();
}

function getScanWorker(): Worker | null {
  if (scanWorker) return scanWorker;
  if (workerFailures >= MAX_WORKER_FAILURES || typeof Worker === "undefined") return null;
  const early = (window as unknown as { __clawvetWorker?: EarlyWorker }).__clawvetWorker;
  delete (window as unknown as { __clawvetWorker?: EarlyWorker }).__clawvetWorker;
  let worker: Worker;
  try {
    worker = early?.worker ?? new Worker(new URL("./worker.js", window.location.href), { type: "module", name: "clawvet-scan" });
  } catch {
    workerFailures = MAX_WORKER_FAILURES;
    return null;
  }
  scanWorker = worker;
  const onMessage = (event: MessageEvent<WorkerResponse>) => {
    const msg = event.data;
    if (!msg) return;
    if (msg.type === "timing") {
      recordParserEvent(msg.event);
      return;
    }
    const pending = pendingScans.get(msg.id);
    if (!pending) return;
    pendingScans.delete(msg.id);
    if (msg.type === "result") pending.resolve({ result: msg.result, parserTimings: msg.parserTimings, resources: msg.resources });
    else pending.reject(new Error(msg.message));
  };
  const onError = (event?: Event) => {
    event?.preventDefault();
    dropWorker(worker);
  };
  worker.addEventListener("message", onMessage);
  worker.addEventListener("error", onError);
  worker.addEventListener("messageerror", () => onError());
  if (early) {
    early.release();
    for (const ev of early.events) {
      if (ev.type === "message") onMessage(ev as MessageEvent<WorkerResponse>);
      else onError(ev);
    }
  }
  if (scanWorker !== worker) return null;
  setPerfMode("worker");
  return worker;
}

// Main-thread fallback, configured once: reconfiguring would drop the loaded grammars.
let mainThreadScanner: Promise<{ scan: typeof import("./scan.js").scanPlayground; timings: typeof import("@clawvet/shared").getDataflowParserTimings }> | undefined;

async function scanOnMainThread(content: string, src: PlaygroundSource): Promise<WorkerScanOutcome> {
  setPerfMode("main-thread");
  mainThreadScanner ??= Promise.all([import("@clawvet/shared"), import("./scan.js")]).then(([shared, { scanPlayground }]) => {
    shared.configureDataflowParser({
      locateWasm: () => new URL("./wasm/web-tree-sitter.wasm", window.location.href).href,
      resolveGrammar: (grammar) => new URL(`./grammars/tree-sitter-${grammar}.wasm`, window.location.href).href,
      onTiming: recordParserEvent,
    });
    return { scan: scanPlayground, timings: shared.getDataflowParserTimings };
  });
  const { scan, timings } = await mainThreadScanner;
  const result = await scan(content, src, { timings: true });
  return { result, parserTimings: timings() };
}

async function scanOffThread(content: string, src: PlaygroundSource): Promise<WorkerScanOutcome> {
  const worker = getScanWorker();
  if (!worker) return scanOnMainThread(content, src);
  const id = nextRequestId++;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await new Promise<WorkerScanOutcome>((resolve, reject) => {
      pendingScans.set(id, { resolve, reject });
      timer = setTimeout(() => dropWorker(worker), SCAN_TIMEOUT_MS);
      worker.postMessage({ type: "scan", id, content, source: src, timings: true } satisfies WorkerRequest);
    });
  } catch (err) {
    if (err instanceof Error && err.message === WORKER_LOST) return scanOnMainThread(content, src);
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

// Spawn the worker as early as possible so it downloads/parses while the DOM finishes loading.
getScanWorker();
startPerfObservers();

/* ───────── DOM helpers (textContent only, never innerHTML) ───────── */

function el<K extends keyof HTMLElementTagNameMap>(tag: K, className?: string, text?: string): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function $<T extends HTMLElement>(id: string): T {
  const found = document.getElementById(id);
  if (!found) throw new Error(`Missing element #${id}`);
  return found as T;
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  return `${(n / 1024).toFixed(n < 10 * 1024 ? 1 : 0)} KB`;
}

/* ───────── State ───────── */

interface SourceState {
  kind: "sample" | "url" | "file" | "pasted";
  fileName: string;
  url?: string;
  sampleId?: string;
}

let source: SourceState = { kind: "pasted", fileName: "SKILL.md" };
// Bumped by every new request, so a slow older one can never replace a newer answer.
let latestRequest = 0;
let lastLineCount = -1;

function setStatus(message: string, tone: "idle" | "busy" | "error" | "ok" = "idle"): void {
  const box = $<HTMLSpanElement>("status-bar");
  box.textContent = message;
  box.dataset.tone = tone;
}

function loadedGrammars(): string[] {
  const names = new Set<string>(Object.keys(perf.wasm.grammars));
  for (const entry of performance.getEntriesByType("resource")) {
    const m = /\/grammars\/tree-sitter-([a-z]+)\.wasm/.exec(entry.name);
    if (m) names.add(m[1]);
  }
  return [...names].sort();
}

// A fetched source is a URL, or a ClawHub name, which is not.
function hostLabel(url: string | undefined): string {
  if (!url) return "url";
  try { return new URL(url).hostname; } catch { return "clawhub.ai"; }
}

function setSource(next: SourceState): void {
  source = next;
  $<HTMLSpanElement>("source-label").textContent =
    next.kind === "url" ? `${next.fileName} from ${hostLabel(next.url)}` : next.fileName;
  for (const btn of document.querySelectorAll<HTMLButtonElement>(".samples button")) {
    btn.setAttribute("aria-pressed", String(next.kind === "sample" && btn.dataset.id === next.sampleId));
  }
  if (next.kind !== "url") forgetUrl();
}

/* ───────── Editor: gutter, counter, line highlight ───────── */

function editor(): HTMLTextAreaElement {
  return $<HTMLTextAreaElement>("skill-input");
}

function lineHeight(): number {
  return parseFloat(getComputedStyle(editor()).lineHeight) || 20;
}

function padTop(): number {
  return parseFloat(getComputedStyle(editor()).paddingTop) || 12;
}

function refreshEditorMeta(): void {
  const value = editor().value;
  const lines = value.length === 0 ? 0 : value.split("\n").length;
  const shown = Math.max(1, lines);
  if (shown !== lastLineCount) {
    lastLineCount = shown;
    const nums = new Array<string>(shown);
    for (let i = 0; i < shown; i++) nums[i] = String(i + 1);
    $<HTMLPreElement>("gutter").textContent = nums.join("\n");
  }
  const bytes = new TextEncoder().encode(value).length;
  $<HTMLSpanElement>("char-count").textContent =
    `${lines} ${lines === 1 ? "line" : "lines"}, ${formatBytes(bytes)}${bytes > MAX_BYTES ? ". Over the 256 KB limit" : ""}`;
  syncScroll();
}

let highlightedLine: number | null = null;

function syncScroll(): void {
  const ta = editor();
  const gutter = $<HTMLPreElement>("gutter");
  gutter.scrollTop = ta.scrollTop;
  const hl = $<HTMLDivElement>("line-hl");
  if (highlightedLine == null) return;
  hl.style.transform = `translate(${-ta.scrollLeft}px, ${padTop() + (highlightedLine - 1) * lineHeight() - ta.scrollTop}px)`;
}

function clearHighlight(): void {
  highlightedLine = null;
  $<HTMLDivElement>("line-hl").hidden = true;
}

function jumpToLine(line: number): void {
  $<HTMLDetailsElement>("code-details").open = true;
  const ta = editor();
  const total = ta.value.split("\n").length;
  if (line < 1 || line > total) return;
  const lh = lineHeight();
  ta.scrollTop = Math.max(0, (line - 1) * lh - ta.clientHeight / 2 + lh);
  highlightedLine = line;
  const hl = $<HTMLDivElement>("line-hl");
  hl.hidden = false;
  hl.style.animation = "none";
  void hl.offsetWidth; // restart the flash animation
  hl.style.animation = "";
  syncScroll();

  // Scroll the page only when the highlighted line itself is off screen.
  const lineY = ta.getBoundingClientRect().top + padTop() + (line - 1) * lh - ta.scrollTop;
  if (lineY < 64 || lineY > window.innerHeight - lh) {
    window.scrollBy({ top: lineY - window.innerHeight / 2, behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  }
}

/* ───────── Rendering ───────── */

function sourceLine(line: number): HTMLButtonElement {
  const btn = el("button", "source-line");
  btn.type = "button";
  btn.title = "Show this line in the code";
  btn.append(el("span", "ln", `Line ${line}`), el("code", undefined, (editor().value.split("\n")[line - 1] ?? "").trim().slice(0, 300)));
  btn.addEventListener("click", () => jumpToLine(line));
  return btn;
}

function renderGroup(group: FindingGroup): HTMLLIElement {
  const { lead, others, line, severity } = group;
  const item = el("li", "finding");
  item.dataset.sev = severity;
  item.append(el("h4", undefined, plainTitle(lead.title)), el("span", "sev", SEVERITY_WORD[severity]));
  if (line) item.append(sourceLine(line));
  const more = el("details", "why");
  more.append(el("summary", undefined, others.length ? `Details, and ${others.length} more ${others.length === 1 ? "warning" : "warnings"} about this line` : "Details"));
  for (const f of [lead, ...others]) more.append(findingDetail(f));
  item.append(more);
  return item;
}

function findingDetail(f: Finding): HTMLElement {
  const box = el("div", "detail");
  box.append(el("strong", undefined, f.title));
  if (f.description && f.description.trim() !== f.title.trim()) box.append(el("p", undefined, f.description));
  if (f.evidence) box.append(el("pre", undefined, f.evidence.trim()));
  if (f.fix) box.append(el("p", undefined, `For the author: ${f.fix}`));
  const notes = [`${f.severity} severity`, f.analysisPass === "dataflow" ? "traced through the code" : f.analysisPass, f.confidence == null ? "" : `${Math.round(f.confidence * 100)}% confidence`];
  box.append(el("p", "hint", notes.filter(Boolean).join(", ")));
  return box;
}

function renderFindings(findings: Finding[]): void {
  const container = $<HTMLOListElement>("findings-list");
  const groups = groupFindings(findings);
  container.replaceChildren(...groups.map(renderGroup));
  if (!groups.length) container.append(el("li", "none", "No problems in the text we checked."));

  // Minor notes never crowd the first view unless there is nothing worse.
  const serious = groups.filter((g) => g.severity !== "low").length;
  const visible = Math.min(FINDINGS_VISIBLE, serious || groups.length);
  const rest = [...container.children].slice(groups.length ? visible : 1) as HTMLElement[];
  for (const node of rest) node.hidden = true;
  const more = $<HTMLButtonElement>("findings-more");
  more.hidden = rest.length === 0;
  more.textContent = `Show ${rest.length} more`;
  more.onclick = () => {
    for (const node of rest) node.hidden = false;
    more.hidden = true;
    const first = rest[0];
    first.tabIndex = -1;
    first.focus({ preventScroll: true });
  };
}

function renderReach(caps: Capability[] = []): void {
  const box = $<HTMLElement>("permissions-grid");
  box.replaceChildren();
  for (const [kind, label] of REACH) {
    const items = caps.filter((c) => c.kind === kind);
    if (!items.length) continue;
    const dd = el("dd");
    for (const c of items) {
      const value = el("span", "reach-item");
      value.append(el("code", undefined, c.value));
      const note = c.kind === "network" && c.risky ? "risky address" : c.kind === "env" && !c.declared ? "not mentioned by the skill" : "";
      if (note) value.append(el("span", "flag", note));
      dd.append(value);
    }
    box.append(el("dt", undefined, label), dd);
  }
  if (!box.children.length) box.append(el("dd", "none", "No websites, secrets or startup files in its code."));
}

function renderShare(result: ScanResult): void {
  const grade = result.riskGrade;
  const badgeUrl = `https://img.shields.io/badge/clawvet-${grade}%20${GRADE_LABELS[grade]}-${GRADE_COLORS[grade]}`;
  const img = $<HTMLImageElement>("badge-preview-img");
  img.hidden = true;
  img.onload = () => { img.hidden = false; };
  img.alt = `ClawVet ${grade} ${GRADE_LABELS[grade]}`;
  // shields.io is contacted only once someone opens "Share this result".
  const share = $<HTMLDetailsElement>("share-details");
  const loadBadge = () => { if (share.open) img.src = badgeUrl; };
  share.ontoggle = loadBadge;
  loadBadge();
  $<HTMLInputElement>("badge-markdown").value = `[![ClawVet ${grade}](${badgeUrl})](${REPO_URL})`;

  const shareable = source.kind === "url" && source.url;
  $<HTMLDivElement>("share-row").hidden = !shareable;
  $<HTMLParagraphElement>("share-hint").hidden = Boolean(shareable);
  if (shareable) {
    const link = new URL(window.location.href);
    link.hash = "";
    link.search = "";
    link.searchParams.set("url", source.url!);
    $<HTMLInputElement>("share-link").value = link.toString();
  }
}

/* ───────── Performance panel ───────── */

const PASS_LABELS: [ScanPass, string][] = [
  ["parseSkill", "parse"], ["staticAnalysis", "static rules"], ["metadata", "metadata"], ["dependencies", "dependencies"],
  ["typosquat", "typosquat"], ["dataflow", "AST dataflow"], ["context", "context"], ["riskScore", "score"], ["capabilities", "permissions"],
];

function ms(value: number): string {
  return value >= 100 ? `${Math.round(value)} ms` : `${value.toFixed(value >= 10 ? 1 : 2)} ms`;
}

function perfRow(list: HTMLElement, label: string, value: string, note?: string): void {
  const row = el("div", "perf-row");
  row.append(el("dt", undefined, label));
  const dd = el("dd", undefined, value);
  if (note) dd.append(el("span", "perf-note", ` ${note}`));
  row.append(dd);
  list.append(row);
}

function perfGroup(body: HTMLElement, title: string): HTMLElement {
  const list = el("dl", "perf-list");
  body.append(el("h5", "perf-title", title), list);
  return list;
}

function renderPerf(): void {
  const details = document.getElementById("perf-details") as HTMLDetailsElement | null;
  if (!details?.open) return;
  const body = $<HTMLDivElement>("perf-body");
  body.replaceChildren();

  const last = perf.lastScan;
  if (last?.timings) {
    const scan = perfGroup(body, "Last scan");
    perfRow(scan, "total", ms(last.timings.totalMs), `(${ms(last.elapsedMs)} with UI)`);
    for (const [pass, label] of PASS_LABELS) {
      const value = last.timings.passes[pass];
      if (value !== undefined) perfRow(scan, label, ms(value));
    }
  }

  const wasm = perfGroup(body, "WebAssembly (first load)");
  const fetched = new Map(perf.wasm.resources.map((r) => [r.name, r]));
  const fetchNote = (name: string) => {
    const r = fetched.get(name);
    if (!r) return undefined;
    return r.source === "network" ? `(${formatBytes(r.transferBytes)} over network)` : r.source === "http-cache" ? "(HTTP cache)" : undefined;
  };
  perfRow(wasm, "tree-sitter runtime", perf.wasm.initMs === undefined ? "not loaded" : ms(perf.wasm.initMs), fetchNote("web-tree-sitter"));
  for (const [name, g] of Object.entries(perf.wasm.grammars).sort()) {
    perfRow(wasm, `${name} grammar`, ms(g.loadMs), [fetchNote(name), g.reuses ? `reused ${g.reuses}×` : ""].filter(Boolean).join(" ") || undefined);
  }

  const main = perfGroup(body, "Main thread");
  perfRow(main, "execution", perf.mode === "worker" ? "Web Worker (off main thread)" : "main thread");
  const lt = perf.longTasks;
  if (lt.supported) {
    perfRow(main, "long tasks", String(lt.count), lt.count ? `(longest ${ms(lt.maxMs)})` : undefined);
    perfRow(main, "total blocking", ms(lt.totalBlockingMs));
  } else perfRow(main, "long tasks", "not supported");
  const ix = perf.interactions;
  if (ix.supported) perfRow(main, "worst interaction", ix.count ? ms(ix.worstMs) : "none yet", ix.worstType ? `(${ix.worstType})` : undefined);
  else perfRow(main, "worst interaction", "not supported");
  body.append(el("p", "perf-hint", "All metrics: window.__clawvetPerf"));
}

function renderResult(result: ScanResult, elapsedMs: number): void {
  $<HTMLDivElement>("results-panel").hidden = false;
  $<HTMLElement>("answer").dataset.verdict = result.recommendation ?? "approve";
  $<HTMLElement>("result-name").textContent = `${source.kind === "sample" ? "Example skill: " : ""}${result.skillName && result.skillName !== "unknown" ? result.skillName : "This skill"}`;
  $<HTMLElement>("result-headline").textContent = headline(result);
  $<HTMLElement>("result-summary").textContent = explain(result);
  $<HTMLElement>("result-grade").textContent = `Grade ${result.riskGrade}, risk ${Math.round(result.riskScore)}/100`;

  const grammars = loadedGrammars();
  $<HTMLElement>("result-timing").textContent =
    `Checked in ${Math.max(1, Math.round(elapsedMs))} ms in your browser.${grammars.length ? ` Code parsers loaded: ${grammars.join(", ")}.` : ""}`;

  // The page cannot see bundled scripts, so a pass here is a pass for one file only.
  $<HTMLElement>("one-file-note").hidden = result.recommendation === "block";

  renderFindings(result.findings);
  renderReach(result.capabilities);
  renderShare(result);
  renderPerf();
}

function showBusy(message = "Reading the skill…"): void {
  $<HTMLElement>("one-file-note").hidden = true;
  setStatus("");
  $<HTMLDivElement>("results-panel").hidden = true;
  $<HTMLElement>("answer").dataset.verdict = "busy";
  $<HTMLElement>("result-headline").textContent = message;
  $<HTMLElement>("result-summary").textContent = "";
  $<HTMLElement>("result-grade").textContent = "";
  $<HTMLElement>("result-name").textContent = "";
}

function showFailure(message: string): void {
  forgetUrl();
  $<HTMLElement>("one-file-note").hidden = true;
  setStatus("");
  for (const btn of document.querySelectorAll(".samples button")) btn.setAttribute("aria-pressed", "false");
  $<HTMLDivElement>("results-panel").hidden = true;
  $<HTMLElement>("answer").dataset.verdict = "error";
  $<HTMLElement>("result-name").textContent = "";
  $<HTMLElement>("result-grade").textContent = "";
  $<HTMLElement>("result-headline").textContent = "Not checked.";
  $<HTMLElement>("result-summary").textContent = message;
}

/* ───────── Scanning & loading ───────── */

function fallbackName(): string | undefined {
  return source.kind === "sample" ? undefined : nameFromFile(source.fileName);
}

async function runScan(content: string, skillName?: string): Promise<void> {
  if (!content.trim()) {
    setStatus("Paste a skill, or type its name or link.", "error");
    return;
  }
  if (new TextEncoder().encode(content).length > MAX_BYTES) {
    showFailure("That is over this page's 256 KB limit. Use the ClawVet command for large skills.");
    return;
  }
  const request = ++latestRequest;
  showBusy();
  const start = performance.now();
  try {
    const { result, parserTimings, resources } = await scanOffThread(content, { fileName: source.fileName, skillName: skillName ?? fallbackName() });
    if (request !== latestRequest) return;
    const elapsed = performance.now() - start;
    recordScan(elapsed, result.timings, parserTimings, resources);
    renderResult(result, elapsed);
  } catch (err) {
    if (request === latestRequest) showFailure(`The check stopped before it finished. ${err instanceof Error ? err.message : String(err)}`);
  }
}

function loadContent(text: string, next: SourceState): void {
  const ta = editor();
  ta.value = text;
  ta.scrollTop = 0;
  ta.scrollLeft = 0;
  clearHighlight();
  setSource(next);
  refreshEditorMeta();
}

// Keeps the address bar from pointing at a skill that is no longer on screen.
function forgetUrl(): void {
  const here = new URL(window.location.href);
  if (!here.searchParams.has("url")) return;
  here.searchParams.delete("url");
  window.history.replaceState(null, "", here.toString());
}

function rememberUrl(value: string): void {
  const here = new URL(window.location.href);
  here.searchParams.set("url", value);
  window.history.replaceState(null, "", here.toString());
}

// ClawHub's catalog API returns the published SKILL.md as `skill.description`.
// Only that file is scanned: the playground does not unpack bundles.
async function fetchFromClawHub(input: string, apiUrl: string, skillName: string): Promise<void> {
  const request = ++latestRequest;
  showBusy(`Getting ${skillName} from ClawHub…`);
  try {
    const res = await fetch(apiUrl, { credentials: "omit", referrerPolicy: "no-referrer" });
    if (request !== latestRequest) return;
    if (res.status === 404) { showFailure(`No ClawHub skill named "${input}".`); return; }
    if (!res.ok) { showFailure(`ClawHub answered ${res.status}. Try again later.`); return; }
    const text = await res.text();
    if (request !== latestRequest) return;
    if (new TextEncoder().encode(text).length > MAX_BYTES * 2) { showFailure("That skill is over this page's size limit. Use the ClawVet command instead."); return; }
    const content = (JSON.parse(text) as { skill?: { description?: unknown } })?.skill?.description;
    if (typeof content !== "string" || !content.trim()) { showFailure("ClawHub returned no SKILL.md for that skill."); return; }
    loadContent(content, { kind: "url", url: input, fileName: "SKILL.md" });
    rememberUrl(input);
    await runScan(content, skillName);
  } catch {
    if (request === latestRequest) showFailure("We couldn't reach ClawHub. Check your connection and try again.");
  }
}

async function fetchFromUrl(rawUrl: string): Promise<void> {
  const clawhub = resolveClawHubSkill(rawUrl);
  if (clawhub) return fetchFromClawHub(rawUrl.trim(), clawhub.apiUrl, clawhub.skillName);
  const resolved = resolveSkillFetchUrls(rawUrl);
  if (resolved.error || resolved.urls.length === 0) {
    showFailure(resolved.error ?? "Invalid URL.");
    return;
  }
  const request = ++latestRequest;
  showBusy(`Getting it from ${new URL(resolved.urls[0]).hostname}…`);
  for (const url of resolved.urls) {
    try {
      const res = await fetch(url, { credentials: "omit", referrerPolicy: "no-referrer" });
      if (request !== latestRequest) return;
      if (!res.ok) continue;
      const text = await res.text();
      if (request !== latestRequest) return;
      if (new TextEncoder().encode(text).length > MAX_BYTES) {
        showFailure("That file is over this page's 256 KB limit. Use the ClawVet command for large skills.");
        return;
      }
      const trimmedUrl = rawUrl.trim();
      const fileName = new URL(url).pathname.split("/").filter(Boolean).pop() || "SKILL.md";
      loadContent(text, { kind: "url", url: trimmedUrl, fileName: fileName === "raw" ? "SKILL.md" : fileName });
      rememberUrl(trimmedUrl);
      await runScan(text, resolved.skillName);
      return;
    } catch {
      // Try the next candidate URL.
    }
  }
  if (request === latestRequest) showFailure("We couldn't open that link. Check it, or paste the text instead.");
}

async function loadFile(file: File): Promise<void> {
  if (!ACCEPTED_FILE.test(file.name)) {
    showFailure(`We can't read "${file.name}". Use SKILL.md, AGENTS.md, .cursorrules, or a .sh, .py or .js file.`);
    return;
  }
  if (file.size > MAX_BYTES) {
    showFailure("That file is over this page's 256 KB limit. Use the ClawVet command for large skills.");
    return;
  }
  const text = await file.text();
  if (text.includes("\u0000")) {
    showFailure("That looks like a binary file. Drop a text skill or script.");
    return;
  }
  loadContent(text, { kind: "file", fileName: file.name });
  await runScan(text);
}

/* ───────── Wiring ───────── */

function wireCopy(buttonId: string, getText: () => string): void {
  const btn = $<HTMLButtonElement>(buttonId);
  const orig = btn.textContent ?? "Copy";
  let timer = 0;
  btn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(getText());
      btn.textContent = "Copied";
    } catch {
      btn.textContent = "Copy failed";
    }
    window.clearTimeout(timer);
    timer = window.setTimeout(() => { btn.textContent = orig; }, 1400);
  });
}

function applyTheme(theme: "light" | "dark", persist: boolean): void {
  document.documentElement.dataset.theme = theme;
  const other = theme === "dark" ? "light" : "dark";
  const toggle = $<HTMLButtonElement>("theme-toggle");
  toggle.textContent = other === "light" ? "Light mode" : "Dark mode";
  if (persist) {
    try { localStorage.setItem(THEME_KEY, theme); } catch { /* storage blocked */ }
  }
}

function wireDragAndDrop(): void {
  const zone = $<HTMLDivElement>("drop-zone");
  let depth = 0;
  const hasFiles = (e: DragEvent) => Array.from(e.dataTransfer?.types ?? []).includes("Files");

  document.addEventListener("dragenter", (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    depth++;
    zone.hidden = false;
  });
  document.addEventListener("dragover", (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = "copy";
  });
  document.addEventListener("dragleave", (e) => {
    if (!hasFiles(e)) return;
    depth = Math.max(0, depth - 1);
    if (depth === 0) zone.hidden = true;
  });
  document.addEventListener("drop", (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    depth = 0;
    zone.hidden = true;
    const file = e.dataTransfer?.files?.[0];
    if (file) void loadFile(file);
  });
}

// One box takes a name, a link or the text itself. Anything with a line break is text.
function submitInput(): void {
  const input = $<HTMLTextAreaElement>("ask-input");
  const value = input.value;
  if (!value.trim()) {
    setStatus("Paste a skill, or type its name or link.", "error");
    input.focus();
  } else if (value.trim().includes("\n")) {
    loadContent(value, { kind: "pasted", fileName: "SKILL.md" });
    void runScan(value);
  } else void fetchFromUrl(value.trim());
}

function init(): void {
  const ta = editor();
  const input = $<HTMLTextAreaElement>("ask-input");

  for (const svg of document.querySelectorAll("[data-owl]")) drawOwl(svg);
  applyTheme(document.documentElement.dataset.theme === "light" ? "light" : "dark", false);

  const sampleBar = $<HTMLElement>("sample-buttons");
  for (const sample of DEMO_SAMPLES) {
    const btn = el("button", "btn", sample.label);
    btn.type = "button";
    btn.dataset.id = sample.id;
    btn.title = sample.description;
    btn.setAttribute("aria-pressed", "false");
    btn.addEventListener("click", () => {
      loadContent(sample.content, { kind: "sample", sampleId: sample.id, fileName: "SKILL.md" });
      input.value = "";
      void runScan(sample.content);
    });
    sampleBar.appendChild(btn);
  }

  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      submitInput();
    }
  });
  input.addEventListener("paste", () => {
    // Pasted text needs no second step; a pasted name or link waits for the button.
    setTimeout(() => { if (input.value.trim().includes("\n")) submitInput(); });
  });
  $<HTMLFormElement>("ask-form").addEventListener("submit", (e) => { e.preventDefault(); submitInput(); });

  ta.addEventListener("input", () => {
    clearHighlight();
    if (source.kind !== "pasted" || source.url) setSource({ kind: "pasted", fileName: source.fileName });
    refreshEditorMeta();
  });
  ta.addEventListener("scroll", syncScroll, { passive: true });
  ta.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
      e.preventDefault();
      void runScan(ta.value);
    }
  });
  $<HTMLButtonElement>("rescan-btn").addEventListener("click", () => {
    void runScan(ta.value);
    $<HTMLElement>("answer").scrollIntoView({ block: "center" });
  });

  const fileInput = $<HTMLInputElement>("file-input");
  fileInput.addEventListener("change", () => {
    const file = fileInput.files?.[0];
    if (file) void loadFile(file);
    fileInput.value = "";
  });
  wireDragAndDrop();

  $<HTMLButtonElement>("theme-toggle").addEventListener("click", () => {
    applyTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light", true);
  });

  wireCopy("copy-badge-btn", () => $<HTMLInputElement>("badge-markdown").value);
  wireCopy("copy-share-btn", () => $<HTMLInputElement>("share-link").value);
  wireCopy("copy-cli-btn", () => CLI_COMMAND);

  // Observers fire in bursts; one render per frame, and only while the panel is open.
  let perfFrame = 0;
  onPerfChange(() => {
    if (perfFrame) return;
    perfFrame = requestAnimationFrame(() => { perfFrame = 0; renderPerf(); });
  });
  $<HTMLDetailsElement>("perf-details").addEventListener("toggle", renderPerf);

  refreshEditorMeta();

  const initialUrl = new URLSearchParams(window.location.search).get("url");
  if (initialUrl) {
    input.value = initialUrl;
    void fetchFromUrl(initialUrl);
  } else {
    // Open on the key thief, so a first visit shows what an answer looks like.
    const sample = DEMO_SAMPLES[1];
    loadContent(sample.content, { kind: "sample", sampleId: sample.id, fileName: "SKILL.md" });
    void runScan(sample.content);
  }
}

document.addEventListener("DOMContentLoaded", init);

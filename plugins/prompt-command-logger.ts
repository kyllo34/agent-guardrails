// prompt-command-logger.ts
//
// Observes the permission gate and appends REDACTED records to a JSONL log:
//   - permission.asked   -> the moment a command reaches the gate (kind:"asked")
//   - permission.replied -> the human verdict for that ask (kind:"replied"),
//     joined back to the ask's redacted command when the ask is still known.
// This makes the JSONL a full machine-side trail of asked+verdict. It is still
// NOT the consent ledger: the log rotates, redacts, and lives in the local data
// dir, so durable authorization context stays in docs/approval-log.md.
//
// Additive and reversible:
//   - Does NOT modify the opencode-auto-permissions plugin, the policy, or any
//     grant. It only reads events and writes its own file.
//   - Auto-loaded from plugins/ (no opencode.json change). Delete this file to
//     remove it. Forward-only: it logs from the next load onward (config-watcher
//   - reloads apply without a restart).
//
// Delivery: the V2 plugin context exposes `context.event.subscribe({types})`,
// an async iterable of events (the same mechanism the auto-permissions plugin
// uses). The V1 `event` hook is kept as a dedup-guarded fallback for builds
// that dispatch through it.
//
// Security: raw command is held in memory only, passed through redact(), and
// ONLY the redacted form is written. Bias is over-redact (a false redaction is
// fine; a leaked secret is the failure). Layer 1 (known secret shapes) is always
// on; Layer 2 (broad value masking) is off by default (MASK_VALUES). The verdict
// message (free text from the human) is treated as untrusted and redacted too.

import { appendFileSync } from "node:fs";
import { appendFile, mkdir, rename, stat } from "node:fs/promises";

// Where the JSONL trail lives. Override with AGENT_GUARDRAILS_STATE_DIR; the
// default is the local data dir of whatever user runs the agent.
const DIR = process.env.AGENT_GUARDRAILS_STATE_DIR ??
  ((process.env.HOME || "/tmp") + "/.local/share/agent-guardrails");
const LOG = DIR + "/prompt-commands.jsonl";
const MAX_BYTES = 1 * 1024 * 1024; // rotate the log at 1 MiB (keeps one .1 backup)

// Layer 2 dial: set true to also mask free-form argument values. Off by default
// because it over-masks; turn on if you regularly put real credentials in shell
// commands that don't match a Layer-1 shape.
const MASK_VALUES = false;

// Layer 1: known secret shapes (always on).
const SECRET_RES: RegExp[] = [
  /\bghp_[A-Za-z0-9]{20,}/g,
  /\bgho_[A-Za-z0-9]{20,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{16,}/g,
  /\bsk-ant-[A-Za-z0-9_-]{20,}/g,
  /\bsk-[A-Za-z0-9_-]{20,}/g,
  /\bAKIA[A-Z0-9]{16}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}/g,
  /Authorization:\s*[A-Za-z0-9._~+\/-]+/gi,
  /Bearer\s+[A-Za-z0-9._~+\/-]+/gi,
  /(api[-_]?key|apikey|access[-_]?token|token|secret|password|passwd)\s*[=:]\s*["']?[A-Za-z0-9._\-]{8,}/gi,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/g,
];

function redact(input: unknown, maskValues: boolean): string {
  let out = String(input ?? "");
  for (const re of SECRET_RES) out = out.replace(re, "[REDACTED]");
  if (maskValues) {
    out = out.replace(/"[^"]{4,}"/g, '"[VALUE]"');
    out = out.replace(/'[^']{4,}'/g, "'[VALUE]'");
    out = out.replace(/(\s--?[A-Za-z][\w-]*\s|=)([^\s"']{6,})/g, "$1[VALUE]");
  }
  return out;
}

function dataOf(e: any): any {
  if (!e || typeof e !== "object") return null;
  if (e.data && typeof e.data === "object") return e.data;
  if (e.properties && typeof e.properties === "object") return e.properties;
  return null;
}

// V2 names the fields `permission`/`patterns`; stable names them `action`/`resources`.
function commandOf(d: any): { action: string; command: string } {
  const action = String(d.permission ?? d.action ?? d.type ?? "");
  const arr = Array.isArray(d.patterns)
    ? d.patterns
    : Array.isArray(d.resources)
      ? d.resources
      : [];
  return { action, command: arr.join(" ") };
}

// Dedup across delivery paths AND across plugin instances: OpenCode loads the
// module once per context (observed 5× at start), so an in-module Set would log
// each event N times. All instances share the server process, so a globalThis
// Set dedups them into one. markSeen is synchronous (check+add before any await),
// so there is no race on the single-threaded event loop.
const gt: any = globalThis;
if (!gt.__promptCommandLoggerSeen) gt.__promptCommandLoggerSeen = new Set();
const globalSeen: Set<string> = gt.__promptCommandLoggerSeen;
const SEEN_MAX = 500;
function markSeen(id: unknown): boolean {
  const k = String(id ?? "");
  if (!k) return true; // no id -> always process (can't dedup)
  if (globalSeen.has(k)) return false;
  globalSeen.add(k);
  if (globalSeen.size > SEEN_MAX) {
    const first = globalSeen.values().next().value;
    if (first !== undefined) globalSeen.delete(first);
  }
  return true;
}

// Pending asks, kept so a verdict can name the command it answered. Bounded
// FIFO like globalSeen; a verdict for an evicted/older-process ask is still
// logged, just without the command.
if (!gt.__promptCommandLoggerAsked) gt.__promptCommandLoggerAsked = new Map();
const askedMap: Map<string, { session: string; action: string; redacted: string }> =
  gt.__promptCommandLoggerAsked;
const ASKED_MAX = 1000;
function noteAsked(id: string, rec: { session: string; action: string; redacted: string }): void {
  askedMap.set(id, rec);
  if (askedMap.size > ASKED_MAX) {
    const first = askedMap.keys().next().value;
    if (first !== undefined) askedMap.delete(first);
  }
}
function takeAsked(id: string) {
  const rec = askedMap.get(id);
  askedMap.delete(id);
  return rec;
}

// Load-time diagnostic: record which entry point OpenCode invokes and whether
// the V2 context exposes event.subscribe. Written once per process start to a
// private scratch file (not the command log); safe to ignore.
function noteLoad(kind: string, detail: Record<string, unknown> = {}): void {
  try {
    appendFileSync(
      "/tmp/opencode/prompt-logger-load.jsonl",
      JSON.stringify({ ts: new Date().toISOString(), kind, ...detail }) + "\n",
    );
  } catch {
    /* diagnostic only */
  }
}
noteLoad("module_loaded", { id: "prompt-command-logger", version: "2-verdicts" });

let dirReady = false;

async function logRecord(rec: Record<string, unknown>): Promise<void> {
  try {
    if (!dirReady) {
      await mkdir(DIR, { recursive: true });
      dirReady = true;
    }
    try {
      const st = await stat(LOG);
      if (st.size > MAX_BYTES) await rename(LOG, LOG + ".1");
    } catch {
      /* log absent yet, or rotate failed - non-fatal */
    }
    await appendFile(LOG, JSON.stringify(rec) + "\n");
  } catch {
    /* never throw or block the request over a logging failure */
  }
}

async function handleEvent(e: any): Promise<void> {
  if (!e || typeof e !== "object") return;
  const type = e.type;
  const d = dataOf(e);
  if (!d) return;

  if (type === "permission.asked" || type === "permission.v2.asked") {
    const id = String(d.id ?? e.id ?? "");
    if (!markSeen(id)) return;
    const { action, command } = commandOf(d);
    if (!command) return;
    const rec = {
      session: String(d.sessionID ?? ""),
      action,
      redacted: redact(command, MASK_VALUES),
    };
    if (id) noteAsked(id, rec);
    await logRecord({ ts: new Date().toISOString(), kind: "asked", ...rec });
    return;
  }

  if (type === "permission.replied" || type === "permission.v2.replied") {
    // Reply payload observed in the 2.3.2 permission host: { requestID, reply, message }.
    // Field names are checked defensively so a rename cannot silently kill the join.
    const request = String(d.requestID ?? d.permissionID ?? d.id ?? e.id ?? "");
    if (!markSeen("replied:" + request)) return;
    const asked = takeAsked(request);
    const decision = String(d.reply ?? d.decision ?? d.behavior ?? "unknown");
    const message =
      d.message === undefined || d.message === null || d.message === ""
        ? undefined
        : redact(String(d.message), MASK_VALUES);
    await logRecord({
      ts: new Date().toISOString(),
      kind: "replied",
      request,
      session: String(d.sessionID ?? asked?.session ?? ""),
      action: asked?.action ?? String(d.permission ?? d.action ?? ""),
      decision,
      ...(message !== undefined ? { message } : {}),
      ...(asked ? { redacted: asked.redacted } : { redacted: "[ask not captured]" }),
    });
    return;
  }
}

// V1 hook surface (fallback for builds that dispatch permission events here).
export const PromptCommandLogger = async () => {
  noteLoad("server_invoked");
  return {
    event: async (input: any) => {
      try {
        await handleEvent(input?.event ?? input);
      } catch {
        /* fail open */
      }
    },
  };
};

// V2 entrypoint: the primary path. Subscribe to permission events via the
// context's event stream (same mechanism the auto-permissions plugin uses).
async function setupV2(ctx: any): Promise<() => void> {
  const hasSubscribe = typeof ctx?.event?.subscribe === "function";
  noteLoad("setup_invoked", { hasEventSubscribe: hasSubscribe, ctxKeys: ctx ? Object.keys(ctx).join(",") : "(null)" });
  const cleanup: (() => void)[] = [];
  try {
    const subscribe = ctx?.event?.subscribe;
    if (typeof subscribe === "function") {
      const controller = new AbortController();
      cleanup.push(() => controller.abort());
      const stream = (subscribe.call(ctx.event, {
        types: ["permission.asked", "permission.replied"],
        signal: controller.signal,
      }) as AsyncIterable<any>) ?? null;
      if (stream) {
        void (async () => {
          try {
            for await (const event of stream) {
              if (controller.signal.aborted) break;
              await handleEvent(event);
            }
          } catch {
            /* subscription closed/aborted on disposal */
          }
        })();
      }
    }
  } catch {
    /* fail open: a subscription failure must not break the session */
  }
  return () => {
    for (const fn of cleanup) {
      try {
        fn();
      } catch {
        /* ignore */
      }
    }
  };
}

export default {
  id: "prompt-command-logger",
  server: PromptCommandLogger,
  setup: setupV2,
};

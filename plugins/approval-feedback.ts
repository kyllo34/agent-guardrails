// approval-feedback.ts
//
// Closes the model-side feedback loop for approval prompts. Today the model is
// blind by construction: when a command reaches the human approval gate, the
// model only learns that at wrap-up time via scripts/prompt-commands-view.py.
// This plugin appends ONE factual footer line to the tool result of a command
// that triggered a prompt, stating the human's verdict and the session's
// running prompt count — at the exact teachable moment.
//
// Design rules (operator-agreed 2026-12-07):
//   - Read-only feedback only. This plugin NEVER changes a permission outcome:
//     it observes events/hooks and mutates tool RESULT TEXT. The gate itself
//     (opencode.json rules, the human verdict) is untouched.
//   - The footer is factual plus a pointer to the APPROVED channel. It must
//     never read as "avoid prompts": gated-but-necessary work stays available,
//     and a denial is a stop signal (report it), not a puzzle to reroute.
//   - Correlation uses the permission system's own `source` linkage
//     ({type:"tool", messageID, id}) captured from the evaluate hook; command-
//     text matching is a fallback. If a join is ambiguous the plugin stays
//     silent (fail-silent), like the prompt-command-logger.
//   - Event/hook payload shapes on the installed build are pinned by the diag
//     file (/tmp/opencode/approval-feedback-diag.jsonl): unknown shapes are
//     logged once, never guessed at.
//
// Additive and reversible: auto-loaded from plugins/ (delete this file to
// remove). Forward-only. Every path fails open — a logging/hook error must
// never block a tool call or a permission decision.

import { appendFileSync, mkdirSync } from "node:fs";
import { appendFile } from "node:fs/promises";

const DIR = "/tmp/opencode";
const DIAG = "/tmp/opencode/approval-feedback-diag.jsonl";
const ENTRIES_MAX = 200;
const VERDICT_WAIT_MS = 3000; // verdict events usually land before execute.after
const VERDICT_POLL_MS = 250;

type Entry = {
  session: string;
  request?: string;
  messageID?: string;
  callID?: string;
  command: string;
  action: string;
  decision?: string;
  ts: number;
  consumed: boolean;
};

type State = {
  entries: Entry[];
  counts: Map<string, number>; // prompts per session (incremented on asked)
  diagOnce: Set<string>;
  diagLines: number;
};

const gt: any = globalThis;
if (!gt.__approvalFeedback) {
  gt.__approvalFeedback = {
    entries: [] as Entry[],
    counts: new Map<string, number>(),
    diagOnce: new Set<string>(),
    diagLines: 0,
  } satisfies State;
}
const st: State = gt.__approvalFeedback;

// The module may load once per plugin context (observed 5x for the logger);
// one shared diag flag keeps the load note to a single line per process.
// Load-time note is SYNCHRONOUS and fully guarded (the logger's noteLoad
// pattern): an async diag path at module scope races TDZ and produced an
// unhandled rejection on the 2026-12-07 load. Never throw at import time.
if (!gt.__approvalFeedbackLoadedNote) {
  gt.__approvalFeedbackLoadedNote = true;
  try {
    mkdirSync(DIR, { recursive: true });
    appendFileSync(DIAG, JSON.stringify({ ts: new Date().toISOString(), kind: "load", version: "2" }) + "\n");
  } catch {
    /* scratch dir absent on this host/process — diagnostics are best-effort */
  }
}

async function appendDiag(kind: string, detail: Record<string, unknown>): Promise<void> {
  if (st.diagLines > 400) return; // bounded scratch file
  try {
    st.diagLines++;
    await appendFile(DIAG, JSON.stringify({ ts: new Date().toISOString(), kind, ...detail }) + "\n");
  } catch {
    /* diagnostics are best-effort; never surface an error from logging */
  }
}
function diagOnce(key: string, kind: string, detail: Record<string, unknown>): void {
  if (st.diagOnce.has(key)) return;
  st.diagOnce.add(key);
  void appendDiag(kind, detail);
}

function pushEntry(e: Entry): void {
  st.entries.push(e);
  if (st.entries.length > ENTRIES_MAX) {
    // Prefer evicting consumed/ancient entries; else the oldest.
    const idx = st.entries.findIndex((x) => x.consumed);
    st.entries.splice(idx >= 0 ? idx : 0, 1);
  }
}

function normalize(cmd: string): string {
  return (cmd || "").replace(/\s+/g, " ").trim();
}

// ---------------------------------------------------------------- event side

function dataOf(e: any): any {
  if (!e || typeof e !== "object") return null;
  if (e.data && typeof e.data === "object") return e.data;
  if (e.properties && typeof e.properties === "object") return e.properties;
  return null;
}

function commandFromPatterns(d: any): string {
  const arr = Array.isArray(d.patterns) ? d.patterns : Array.isArray(d.resources) ? d.resources : [];
  return arr.join(" ");
}

async function handleEvent(e: any): Promise<void> {
  if (!e || typeof e !== "object") return;
  const type = e.type;
  const d = dataOf(e);
  if (!d) return;

  if (type === "permission.asked" || type === "permission.v2.asked") {
    const request = String(d.id ?? e.id ?? "");
    const session = String(d.sessionID ?? "");
    if (!request) return;
    if (st.entries.some((x) => x.request === request)) return; // dedup across instances
    const command = normalize(commandFromPatterns(d));
    const action = String(d.permission ?? d.action ?? d.type ?? "");
    // Claim the matching evaluate-hook entry (same session, same command,
    // not yet claimed). FIFO among identical commands.
    let entry = st.entries.find(
      (x) => !x.request && x.session === session && normalize(x.command) === command,
    );
    if (!entry) {
      entry = { session, command, action, ts: Date.now(), consumed: false };
      pushEntry(entry);
    }
    entry.request = request;
    entry.action = entry.action || action;
    const n = (st.counts.get(session) ?? 0) + 1;
    st.counts.set(session, n);
    return;
  }

  if (type === "permission.replied" || type === "permission.v2.replied") {
    const request = String(d.requestID ?? d.permissionID ?? d.id ?? e.id ?? "");
    if (!request) return;
    const entry = st.entries.find((x) => x.request === request);
    if (!entry) return; // ask came from before this plugin loaded — stay silent
    if (entry.decision) return; // dedup
    entry.decision = String(d.reply ?? d.decision ?? d.behavior ?? "unknown");
    return;
  }
}

// ----------------------------------------------------------------- footers

function verdictLabel(d: string | undefined): { label: string; kind: "once" | "always" | "deny" | "other" } {
  const v = (d || "").toLowerCase();
  if (v.includes("alway")) return { label: "approved with an always-allow grant (saved; this shape should not prompt again)", kind: "always" };
  if (v.includes("reject") || v.includes("deny")) return { label: "DENIED by the operator. This is a stop signal: report the denial and do not retry the action via another route", kind: "deny" };
  if (v.includes("once") || v.includes("allow")) return { label: "approved once", kind: "once" };
  return { label: "answered (" + (d || "unknown") + ")", kind: "other" };
}

function channelHint(command: string): string {
  const c = command;
  const head = c.split(" ")[0]?.split("/").pop() ?? "";
  if ((head === "python3" || head === "python") && /\s-c\s/.test(c))
    return " For a repeatable one-off, commit it as a script under scripts/ (then its exact path can be allowed).";
  if (head === "docker" && /\bexec\b/.test(c))
    return " Read-only container inspection has a prompt-free form: readonly-docker-exec <container> <cmd>.";
  if (head === "docker")
    return " Read-only docker output has a prompt-free form: readonly-sh \"docker ...\".";
  if (head === "curl" || head === "wget")
    return " LAN GET probes have a prompt-free form: readonly-http-get <url>.";
  if (head === "ssh")
    return " Remote reads/writes have reviewed wrappers: readonly-ssh / reversible-ssh / approval-ssh.";
  if (c.includes("|"))
    return " Read-only pipelines have a prompt-free form: readonly-sh \"a | b\".";
  return "";
}

function buildFooter(entry: Entry, count: number): string {
  const v = verdictLabel(entry.decision);
  const head = "[approval] This command triggered a human approval prompt -> " + v.label +
    " (prompt #" + count + " in this session).";
  if (v.kind === "once") return "\n\n" + head + channelHint(entry.command);
  if (v.kind === "always") return "\n\n" + head;
  if (v.kind === "deny") return "\n\n" + head;
  return "\n\n" + head;
}

type AppendOutcome = "string" | "output" | "content-text" | "content-push" | "text" | "metadata-only" | "rejected";
async function appendFooter(result: any, footer: string): Promise<AppendOutcome> {
  if (typeof result === "string") return (result + footer, "string") as AppendOutcome;
  if (result && typeof result === "object") {
    if (typeof result.output === "string") {
      result.output = result.output + footer;
      return "output";
    }
    if (Array.isArray(result.content)) {
      for (let i = result.content.length - 1; i >= 0; i--) {
        const el = result.content[i];
        if (el && typeof el === "object" && typeof el.text === "string") {
          el.text = el.text + footer;
          return "content-text";
        }
      }
      result.content.push({ type: "text", text: footer.trim() });
      return "content-push";
    }
    if (typeof result.text === "string") {
      result.text = result.text + footer;
      return "text";
    }
    try {
      result.metadata = { ...(result.metadata ?? {}), approval: footer.trim() };
      return "metadata-only";
    } catch {
      return "rejected";
    }
  }
  return "rejected";
}

// ---------------------------------------------------------------- V2 setup

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

async function setupV2(ctx: any): Promise<() => void> {
  const cleanup: (() => void)[] = [];
  const registrations: { dispose: () => Promise<void> }[] = [];

  // 1) Evaluate hook: capture the tool-call source of every ask BEFORE the
  //    prompt is published. source = {type:"tool", messageID, id} per V2 docs.
  try {
    const reg = await ctx.permission.hook("evaluate", (event: any) => {
      try {
        diagOnce("evaluate-keys", "diag_evaluate_keys", { keys: Object.keys(event ?? {}) });
        diagOnce("evaluate-source", "diag_evaluate_source", { source: event?.source ?? null });
        if (event?.effect !== "ask") return; // only prompts, never plain allows
        const command = normalize((Array.isArray(event.resources) ? event.resources : []).join(" "));
        if (!command) return;
        pushEntry({
          session: String(event.sessionID ?? ""),
          messageID: event.source?.messageID ? String(event.source.messageID) : undefined,
          callID: event.source?.id ? String(event.source.id) : undefined,
          command,
          action: String(event.action ?? ""),
          ts: Date.now(),
          consumed: false,
        });
      } catch {
        /* fail open: never affect the decision */
      }
    });
    registrations.push(reg);
    cleanup.push(() => void reg.dispose().catch(() => {}));
  } catch (err) {
    void appendDiag("hook_evaluate_failed", { message: String(err) });
  }

  // 2) Event stream: asked (count + claim) and replied (verdict).
  try {
    const subscribe = ctx?.event?.subscribe;
    if (typeof subscribe === "function") {
      const controller = new AbortController();
      cleanup.push(() => controller.abort());
      const stream = subscribe.call(ctx.event, {
        types: ["permission.asked", "permission.replied"],
        signal: controller.signal,
      }) as AsyncIterable<any>;
      if (stream) {
        void (async () => {
          try {
            for await (const event of stream) {
              if (controller.signal.aborted) break;
              await handleEvent(event);
            }
          } catch {
            /* subscription closed on disposal */
          }
        })();
      }
    }
  } catch (err) {
    void appendDiag("event_subscribe_failed", { message: String(err) });
  }

  // 3) execute.after: append the footer to the prompting call's result.
  try {
    const reg = await ctx.tool.hook("execute.after", async (event: any) => {
      try {
        diagOnce("after-keys-completed", "diag_after_keys", {
          status: event?.status,
          keys: Object.keys(event ?? {}),
        });
        if (event?.status !== "completed") return; // denials surface as errors; reason already reaches the model
        const session = String(event.sessionID ?? "");
        const messageID = event.messageID ? String(event.messageID) : undefined;
        const callID = event.callID ?? event.id ?? event.toolCallID ?? event.toolCallId;
        const cid = callID ? String(callID) : undefined;

        const matchVerdict = (): Entry | undefined => {
          // Exact join on the permission source tool-call id (primary).
          if (cid) {
            const e = st.entries.find(
              (x) => !x.consumed && x.decision && x.session === session && x.callID === cid,
            );
            if (e) return e;
          }
          // Fallback join: same session, same command text, unambiguous.
          const cmd = commandFromEvent(event);
          if (cmd) {
            const cands = st.entries.filter(
              (x) =>
                !x.consumed &&
                x.decision &&
                x.session === session &&
                normalize(x.command) === cmd &&
                Date.now() - x.ts < 10 * 60 * 1000,
            );
            if (cands.length === 1) return cands[0];
          }
          return undefined;
        };

        let entry = matchVerdict();
        // The replied event usually lands before execution resumes; if an ask
        // for this exact call is still awaiting its verdict, wait briefly.
        if (!entry && cid) {
          const awaiting = st.entries.some((x) => !x.consumed && !x.decision && x.session === session && x.callID === cid);
          if (awaiting) {
            const deadline = Date.now() + VERDICT_WAIT_MS;
            while (!entry && Date.now() < deadline) {
              await sleep(VERDICT_POLL_MS);
              entry = matchVerdict();
            }
          }
        }
        if (!entry || !entry.decision) return; // silent when unjoinable (fail-silent)

        entry.consumed = true;
        const count = st.counts.get(session) ?? 1;
        const footer = buildFooter(entry, count);
        const outcome = await appendFooter(event.result, footer);
        diagOnce("append-outcome-" + outcome, "diag_append", {
          outcome,
          resultKeys: event.result && typeof event.result === "object" ? Object.keys(event.result) : typeof event.result,
        });
      } catch {
        /* fail open: never affect the tool result */
      }
    });
    registrations.push(reg);
    cleanup.push(() => void reg.dispose().catch(() => {}));
  } catch (err) {
    void appendDiag("hook_after_failed", { message: String(err) });
  }

  void appendDiag("setup_done", {});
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

function commandFromEvent(event: any): string {
  const input = event?.input;
  if (typeof input === "string") return normalize(input);
  if (input && typeof input === "object") {
    const c = input.command ?? input.cmd;
    if (typeof c === "string") return normalize(c);
  }
  return "";
}

// V1 surface: kept only so a V1 build loads the module without error; the
// footer feature requires V2 hooks and stays inert on V1.
export const ApprovalFeedback = async () => ({
  event: async (input: any) => {
    try {
      await handleEvent(input?.event ?? input);
    } catch {
      /* fail open */
    }
  },
});

export default {
  id: "approval-feedback",
  server: ApprovalFeedback,
  setup: setupV2,
};

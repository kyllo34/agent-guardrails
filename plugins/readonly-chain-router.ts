// readonly-chain-router.ts
//
// Compliance router for the read-only shell channel.
//
// Rewrites raw shell pipelines/chains that are verifiably read-only into the
// reviewed `readonly-sh` wrapper so they take the prompt-free channel already
// allowed in the agent's permission config (`readonly-sh *`). The wrapper
// (see bin/readonly-sh) REMAINS the security
// gate: this plugin only routes; every routed command is re-validated
// per-head inside the wrapper. Drift between the plugin's head set and the
// wrapper's allowlist fails safe: worst case is a clear DENY from the
// wrapper, and the model retries the original through the normal gate.
//
// Additive and reversible:
//   - Auto-loaded from plugins/ (no opencode.json change). Delete this file
//     to remove it. The log file is plain JSONL and safe to delete.
//   - Never touches a command that fails any routing condition below.
//   - Fail-open: any internal error leaves the command untouched.
//
// Routing conditions (ALL must hold):
//   1. command contains a shell operator:  |  ;  &&  ||
//   2. whole-string gates (mirrors readonly-sh, minus its >/dev/null and
//      2>&1 allowance — deliberately stricter): no $(, no backtick, no
//      newline, no <, no >
//   3. every segment head is on the read-only set below (strict subset of
//      readonly-sh's allowlist); git limited to status/diff/log/show/branch;
//      env-assignment prefixes never route
//   4. no segment head is a reviewed wrapper path (bin/…) or an interpreter
//      (python*, node, bash, sh, zsh, sudo, curl, wget)
//
// Audit: one JSONL line per decision in the state directory:
//   $AGENT_GUARDRAILS_STATE_DIR/readonly-routes.jsonl
//   { ts, routed, reason, csha, nseg } — csha is sha256[:16] of the original
//   command; the raw command text is never stored.

import { appendFileSync, renameSync, statSync } from "node:fs";
import { createHash } from "node:crypto";

// Where the wrapper lives and where the audit log is written. Set
// READONLY_SH_WRAPPER to the absolute path of bin/readonly-sh (this plugin
// rewrites commands to invoke it, so without it routing is disabled); the
// state dir defaults to the local data dir.
const WRAPPER = process.env.READONLY_SH_WRAPPER ?? "";
const BIN = WRAPPER ? WRAPPER.slice(0, WRAPPER.lastIndexOf("/") + 1) : "\x00disabled/";
const STATE_DIR = process.env.AGENT_GUARDRAILS_STATE_DIR ??
  ((process.env.HOME || "/tmp") + "/.local/share/agent-guardrails");
const LOG = STATE_DIR + "/readonly-routes.jsonl";
const MAX_BYTES = 2 * 1024 * 1024;

// Strict subset of readonly-sh's allowlist (bin/readonly-sh, check_segment).
// If the wrapper's allowlist changes, this set only needs to shrink to stay
// safe; extra routing is impossible (the wrapper re-checks every head).
const HEADS = new Set([
  "ls", "cat", "head", "tail", "grep", "du", "df", "wc", "sort", "uniq",
  "cut", "tr", "rev", "nl", "seq", "basename", "dirname", "readlink",
  "realpath", "stat", "file", "sha256sum", "md5sum", "which", "diff", "cmp",
  "strings", "tree", "pwd", "date", "hostname", "whoami", "id", "uptime",
  "free", "ps", "pgrep", "ss", "netstat", "lsblk", "lscpu", "lsof", "echo",
  "rg", "jq",
]);
const GIT_RO = new Set(["status", "diff", "log", "show", "branch"]);
const SKIP = new Set([
  "python", "python3", "node", "deno", "bash", "sh", "zsh", "sudo",
  "curl", "wget",
]);

function sha(s: string): string {
  return createHash("sha256").update(s).digest("hex").slice(0, 16);
}

function segHead(seg: string): string {
  const t = seg.trim();
  const i = t.search(/\s/);
  return i === -1 ? t : t.slice(0, i);
}

function splitSegments(cmd: string): string[] {
  const out: string[] = [];
  let cur = "";
  let inS = false;
  let inD = false;
  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i];
    if (inS) { cur += c; if (c === "'") inS = false; continue; }
    if (inD) { cur += c; if (c === '"') inD = false; continue; }
    if (c === "'") { cur += c; inS = true; continue; }
    if (c === '"') { cur += c; inD = true; continue; }
    if (c === ";" || c === "|") { out.push(cur); cur = ""; continue; }
    if (c === "&" && cmd[i + 1] === "&") { out.push(cur); cur = ""; i++; continue; }
    cur += c;
  }
  out.push(cur);
  return out;
}

function gitSubcommand(seg: string, head: string): string {
  const rest = seg.slice(head.length).trim().split(/\s+/);
  for (let i = 0; i < rest.length; i++) {
    const t = rest[i];
    if (t === "-C") { i++; continue; } // -C <path>: drop flag AND value (mirrors readonly-sh)
    if (t.startsWith("-")) continue;
    return t;
  }
  return "";
}

function decide(cmd: string): { route: boolean; reason: string; nseg: number } {
  if (!WRAPPER) return { route: false, reason: "unconfigured", nseg: 0 };
  if (!cmd.includes("|") && !cmd.includes(";") && !cmd.includes("&&") && !cmd.includes("||"))
    return { route: false, reason: "no-operator", nseg: 0 };
  if (cmd.includes("$(") || cmd.includes("\u0060") || cmd.includes("\n") ||
      cmd.includes("<") || cmd.includes(">"))
    return { route: false, reason: "gate", nseg: 0 };
  const segs = splitSegments(cmd).map((s) => s.trim()).filter(Boolean);
  for (const seg of segs) {
    const head = segHead(seg);
    if (head.startsWith(BIN))
      return { route: false, reason: "wrapper", nseg: segs.length };
    const base = head.split("/").pop() ?? head;
    if (base.includes("="))
      return { route: false, reason: "env-assign", nseg: segs.length };
    if (SKIP.has(base))
      return { route: false, reason: "skip:" + base, nseg: segs.length };
    if (HEADS.has(base)) continue;
    if (base === "git") {
      const sub = gitSubcommand(seg, head);
      if (GIT_RO.has(sub)) continue;
      return { route: false, reason: "git:" + (sub || "?"), nseg: segs.length };
    }
    return { route: false, reason: "head:" + base, nseg: segs.length };
  }
  return { route: true, reason: "ok", nseg: segs.length };
}

function logDecision(d: { route: boolean; reason: string; nseg: number }, csha: string) {
  try {
    appendFileSync(LOG, JSON.stringify({ ts: new Date().toISOString(), ...d, csha }) + "\n");
    if (statSync(LOG).size > MAX_BYTES) renameSync(LOG, LOG + ".1");
  } catch {
    /* fail-open */
  }
}

async function setupV2(ctx: any) {
  await ctx.shell.hook("create.before", (event: any) => {
    try {
      const cmd: string = event.command;
      const d = decide(cmd);
      if (d.route) {
        // Escape single quotes for the wrapper's single-quoted argument.
        const escaped = cmd.replace(/'/g, "'\\''");
        event.command = WRAPPER + " '" + escaped + "'";
      }
      logDecision(d, sha(cmd));
    } catch {
      /* fail-open: leave the command untouched */
    }
  });
}

export default {
  id: "readonly-chain-router",
  setup: setupV2,
};

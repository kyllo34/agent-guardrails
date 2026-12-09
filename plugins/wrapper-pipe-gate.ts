// wrapper-pipe-gate.ts
//
// Gate for piped parsers on allowlisted wrapper commands.
//
// Problem: the permission config allows a specific read-only command like
// `python3 scripts/my-api-wrapper.py ...`; appending `| python3 -c ...`
// makes the scanner evaluate the interpreter segment, which can never be
// allowlisted (arbitrary inline code). That shape dominated one session's
// approval prompts.
//
// This plugin routes only EXACTLY-UNDERSTOOD cases; everything else is
// untouched and still reaches the human gate:
//   1. REWRITE — the right-hand side is provably a pure JSON parser
//      (classified by scripts/wrapper-pipe-gate.py via a strict Python-AST
//      whitelist) whose semantics map onto four output-shaping flags the
//      wrapper is expected to support: a raw-JSON flag, a field-projection
//      flag, a term-filter flag, and a max-output-size flag. Their names are
//      configured via PIPE_GATE_FLAGS (space-separated, in that order;
//      default "--json --fields --terms --max-chars"). The rewritten command
//      is the same allowlisted call with the same data, less output.
//   2. BLOCK — the parser is pure but the mapping is ambiguous: fail fast
//      with a hint instead of burning an approval prompt.
//   3. PASS — anything else (impure parser, unknown shapes, quoting we
//      cannot resolve, multiple pipes, non-wrapper left sides): command
//      untouched, normal permission flow. Impure code is NEVER rewritten
//      and NEVER silently dropped — a human sees it.
//
// Transparency: every rewritten command carries a trailing `# wrapper-pipe-gate:`
// comment (the shell strips it; the model and permission matcher see it), and
// every decision logs one JSONL line: { ts, action, shape, csha } — csha is
// sha256[:16] of the original command; raw text is never stored.
//
// Additive and reversible: auto-loaded from plugins/; delete this file (and
// optionally scripts/wrapper-pipe-gate.py) to remove it. Fail-open: any
// internal error leaves the command untouched.

import { appendFileSync, renameSync, statSync } from "node:fs";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";

const STATE_DIR = process.env.AGENT_GUARDRAILS_STATE_DIR ??
  ((process.env.HOME || "/tmp") + "/.local/share/agent-guardrails");
const LOG = STATE_DIR + "/wrapper-pipe-gate.jsonl";
const MAX_BYTES = 2 * 1024 * 1024;
// The allowlisted wrapper command this gate may rewrite, and the purity
// checker. Until BOTH are configured the gate is fully inert: nothing can
// match an empty prefix, so every command passes through untouched.
const CHECKER = process.env.PIPE_GATE_CHECKER ?? "";
const WRAPPER_PREFIX = process.env.PIPE_GATE_WRAPPER_PREFIX ?? "";
// Output-shaping flags the wrapper supports: [raw JSON, field projection,
// term filter, max size] — see the header comment.
const FLAGS = (process.env.PIPE_GATE_FLAGS ?? "--json --fields --terms --max-chars")
  .trim()
  .split(/\s+/);
const [F_JSON, F_FIELDS, F_TERMS, F_MAX] = FLAGS.length === 4 ? FLAGS : ["--json", "--fields", "--terms", "--max-chars"];
const SAFE_VALUE = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,40}$/;

function sha(s: string): string {
  return createHash("sha256").update(s).digest("hex").slice(0, 16);
}

function logDecision(action: string, shape: string, csha: string) {
  try {
    appendFileSync(LOG, JSON.stringify({ ts: new Date().toISOString(), action, shape, csha }) + "\n");
    if (statSync(LOG).size > MAX_BYTES) renameSync(LOG, LOG + ".1");
  } catch { /* fail-open */ }
}

// Split on top-level pipes only (quote-aware); returns null if quoting is
// unbalanced or there is not exactly one pipe.
function splitOnce(cmd: string): [string, string] | null {
  let cur = "", inS = false, inD = false, pipes = 0;
  const parts: string[] = [];
  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i];
    if (inS) { if (c === "\\") { cur += c + (cmd[i + 1] ?? ""); i++; continue; } cur += c; if (c === "'") inS = false; continue; }
    if (inD) { if (c === "\\") { cur += c + (cmd[i + 1] ?? ""); i++; continue; } cur += c; if (c === '"') inD = false; continue; }
    if (c === "'") { cur += c; inS = true; continue; }
    if (c === '"') { cur += c; inD = true; continue; }
    if (c === "|") {
      if (cmd[i + 1] === "|" || cmd[i - 1] === "|") return null; // || 
      pipes++;
      if (pipes > 1) return null;
      parts.push(cur); cur = ""; continue;
    }
    cur += c;
  }
  if (inS || inD || pipes !== 1) return null;
  parts.push(cur);
  return [parts[0].trim(), parts[1].trim()];
}

// Shell-word split with quote stripping; null if the token count/quotes are
// not cleanly resolvable.
function words(seg: string): string[] | null {
  const out: string[] = [];
  let cur = "", inS = false, inD = false, has = false;
  for (let i = 0; i < seg.length; i++) {
    const c = seg[i];
    if (inS) { if (c === "'") { inS = false; continue; } cur += c; continue; }
    if (inD) { if (c === '"') { inD = false; continue; } if (c === "\\") { cur += seg[++i] ?? ""; continue; } cur += c; continue; }
    if (c === "'") { inS = true; has = true; continue; }
    if (c === '"') { inD = true; has = true; continue; }
    if (c === " " || c === "\t") { if (cur || has) { out.push(cur); cur = ""; has = false; } continue; }
    cur += c;
  }
  if (inS || inD) return null;
  if (cur || has) out.push(cur);
  return out;
}

type Verdict =
  | { action: "pass" }
  | { action: "rewrite"; cmd: string; shape: string }
  | { action: "block"; shape: string };

const BLOCK_HINT =
  "wrapper-pipe-gate: this pipes an allowlisted wrapper into a pure-but-unmapped parser; " +
  "as written it hits the approval gate. Re-issue prompt-free using the wrapper's own " +
  "output flags (see PIPE_GATE_FLAGS) to shape the output instead of piping through an " +
  "interpreter. The gate never rewrites commands it cannot fully understand.";

function classifyLeft(left: string): string | null {
  if (!WRAPPER_PREFIX) return null;
  if (left !== WRAPPER_PREFIX && !left.startsWith(WRAPPER_PREFIX + " ")) return null;
  if (left.includes(F_FIELDS) || left.includes(F_TERMS)) return null; // don't touch
  return left;
}

// Flags MUST go between the wrapper path and its path arguments: the wrapper
// parses leading --flags only. `rest` is whatever followed the prefix.
function mk(leftOk: string, flags: string, note: string): string {
  const rest = leftOk.slice(WRAPPER_PREFIX.length).trim();
  return WRAPPER_PREFIX + flags + (rest ? " " + rest : "") + ` # wrapper-pipe-gate: ${note}`;
}

function classifyRight(right: string): { kind: string; code?: string; bytes?: number; term?: string } | null {
  const w = words(right);
  if (!w || w.length === 0) return null;
  if (w.join(" ") === "python3 -m json.tool") return { kind: "json-tool" };
  if (w[0] === "python3" && w[1] === "-c" && w.length === 3 && w[2]) return { kind: "py-c", code: w[2] };
  if (w[0] === "head" && w.length === 2 && /^-\d+$/.test(w[1])) return { kind: "head-lines" };
  if (w[0] === "head" && w.length === 3 && w[1] === "-c" && /^\d+$/.test(w[2])) return { kind: "head-bytes", bytes: Number(w[2]) };
  if (w[0] === "grep" && w.length === 2 && !w[1].startsWith("-")) return { kind: "grep", term: w[1] };
  if (w[0] === "grep" && w.length === 3 && w[1] === "-i" && !w[2].startsWith("-")) return { kind: "grep", term: w[2] };
  return null;
}

function classifyCode(code: string): { pure: boolean; shape?: string; fields?: string[]; terms?: string[] } | null {
  if (!CHECKER) return null; // no checker configured => unknown => pass
  try {
    const r = spawnSync("python3", [CHECKER], { input: JSON.stringify({ code }), timeout: 5000 });
    if (r.status !== 0 || !r.stdout) return null;
    return JSON.parse(r.stdout.toString());
  } catch {
    return null; // checker unavailable => treat as unknown => pass
  }
}

function decide(cmd: string): Verdict {
  if (!cmd.includes("|")) return { action: "pass" };
  if (cmd.includes("$(") || cmd.includes("\u0060") || cmd.includes("\n") ||
      cmd.includes(";") || cmd.includes("&&")) return { action: "pass" };
  const pair = splitOnce(cmd);
  if (!pair) return { action: "pass" };
  const [left, right] = pair;
  const leftOk = classifyLeft(left);
  if (leftOk === null) return { action: "pass" };
  const rightC = classifyRight(right);
  if (!rightC) return { action: "pass" };

  if (rightC.kind === "json-tool")
    return { action: "rewrite", cmd: mk(leftOk, " " + F_JSON, "json-tool => raw JSON flag"), shape: "json-tool" };
  if (rightC.kind === "head-bytes")
    return { action: "rewrite", cmd: mk(leftOk, ` ${F_MAX} ${rightC.bytes}`, "head -c => max size flag"), shape: "head-bytes" };
  if (rightC.kind === "grep") {
    if (!SAFE_VALUE.test(rightC.term!)) return { action: "pass" };
    return { action: "rewrite", cmd: mk(leftOk, ` ${F_JSON} ${F_TERMS} "${rightC.term}"`, "grep => term filter flag"), shape: "grep" };
  }
  if (rightC.kind === "head-lines") return { action: "block", shape: "head-lines" };

  // python3 -c: ask the AST checker.
  const v = rightC.code ? classifyCode(rightC.code) : null;
  if (!v || !v.pure) return { action: "pass" }; // impure or unknown => human gate, untouched
  if (v.shape === "parse-only")
    return { action: "rewrite", cmd: mk(leftOk, " " + F_JSON, "json parse => raw JSON flag"), shape: "parse-only" };
  if (v.shape === "projection" || v.shape === "filter") {
    const okAll = (v.fields ?? []).concat(v.terms ?? []).every((x) => SAFE_VALUE.test(x));
    if (!okAll) return { action: "pass" };
    let flags = " " + F_JSON;
    if (v.terms?.length) flags += ` ${F_TERMS} "${v.terms.join(",")}"`;
    if (v.fields?.length) flags += ` ${F_FIELDS} "${v.fields.join(",")}"`;
    return { action: "rewrite", cmd: mk(leftOk, flags, "pure parser => wrapper flags"), shape: v.shape };
  }
  return { action: "block", shape: "pure-other" };
}

async function setup(ctx: any) {
  await ctx.shell.hook("create.before", (event: any) => {
    try {
      const cmd: string = event.command;
      const v = decide(cmd);
      if (v.action === "rewrite") {
        event.command = v.cmd;
        logDecision("rewrite", v.shape, sha(cmd));
      } else if (v.action === "block") {
        logDecision("block", v.shape, sha(cmd));
        throw new Error(BLOCK_HINT);
      } else {
        // Log only piped wrapper calls (cheap predicate) to keep the log focused.
        if (cmd.startsWith(WRAPPER_PREFIX)) logDecision("pass", "unmapped", sha(cmd));
      }
    } catch (e: any) {
      if (e && typeof e.message === "string" && e.message.startsWith("wrapper-pipe-gate:")) throw e;
      /* fail-open: internal error leaves the command untouched */
    }
  });
}

export default { id: "wrapper-pipe-gate", setup };

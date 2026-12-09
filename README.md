# agent-guardrails

Least-privilege tool channels for LLM coding agents operating on real hosts.

A set of wrapper binaries, OpenCode plugins, and negative tests that let an AI
agent do useful work on a production host **without** holding raw `ssh`,
`docker`, `sudo`, or database credentials — and without every command becoming
a human approval prompt.

## The problem

Coding agents are useful only if they can touch real systems: read logs, query
databases, inspect containers, SSH to other machines. The two default answers
both fail:

- **Full access** — the agent becomes root by another name. One prompt
  injection or hallucinated `rm` and the blast radius is the whole host.
- **Full lockdown** — every command is an approval prompt. The human becomes
  the bottleneck, approvals rubber-stamp, and the agent is useless.

## What this does

Three layers, fail-closed:

1. **Read-only channels** (`bin/readonly-*`) — allowlisted, single-command
   wrappers for SSH, shell pipelines, Docker exec, SQLite, and LAN HTTP GETs.
   Every argument is validated against a per-command allowlist *before* it
   reaches the network or the daemon. Write-capable flags (`git push`,
   `sed -i`, `find -fls`, output redirects) are rejected — see `tests/`.
2. **Reversible-write and approval channels** — `reversible-ssh` accepts only
   git operations recoverable via reflog/reset/stash; `approval-ssh` routes
   everything else through the harness approval gate (human-in-the-loop is the
   load-bearing control, never bypassed).
3. **Observability plugins** (`plugins/`) — every command that reached the
   approval gate is logged (sanitized), the verdict is shown back to the model
   ("DENIED — prompt #N"), and raw read-only pipelines are auto-routed into the
   reviewed wrapper instead of dying at a prompt. The denial rate and the
   repeated-approval shapes are how you *measure* where humans are the
   bottleneck — and then engineer that friction away.

Plus `bin/secret-minter`: service credentials are generated inside a
disposable `--network=none` container and written straight to a `0700` vault.
The value never transits the agent's context, the logs, or the chat.

## The trade-off

Throughput vs. blast radius. Wrappers add latency and refusal friction on
purpose; the fast path has to be *good enough* that agents don't want the
unsafe path, which is why ~70% of the design is about making the correct
channel the easy one (auto-routing, feedback footers, allowlists tuned from
real approval telemetry) rather than about adding more walls.

## Layout

```
bin/         wrapper binaries (POSIX shell / perl / bash, no deps)
plugins/     OpenCode observability + routing plugins (TypeScript)
scripts/     helper used by the pipe-gate plugin (Python-AST purity checker)
tests/       negative tests: every refusal is a test case
docs/        design notes and the security model
config/      example config (host aliases, path prefixes, env vars)
```

## Config

Wrappers read environment variables (see `config/agent-guardrails.env.example`)
for managed host aliases, allowed path prefixes, and allowed network ranges.
Defaults are deny-everything: an unset list refuses everything, never allows
everything.

## Tests

```
bash tests/test-guards.sh
```

~40 assertions: one per refusal class (mutating `find`/`sed`/`journalctl`/
`docker` options, `git push`, `tail -f`, sudo without config, shell
metacharacters, secret-shaped paths, SQL writes, off-list hosts), plus
positive controls proving allowlisted reads still pass, a `readonly-sh`
selftest, and a parse check for every plugin.

The rule: every refusal implemented is a refusal tested.

## Not included

The approval *gate* itself lives in the harness (OpenCode's permission layer).
These tools assume a harness that can prompt a human and deny by default.

## License

MIT (to be confirmed)

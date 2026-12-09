# Security model

## Threat model

The untrusted party is **the agent**: a language model that can be
prompt-injected through anything it reads (logs, web pages, issue text) and
that hallucinates plausible-looking commands. The operator's own commands are
not the threat surface; the agent's are.

Assumed adversary capabilities: arbitrary text in the agent's context, and the
agent choosing shell commands. Assumed honest: the host OS, the approval
human, and this repository's code (which is reviewable and tested).

## Invariants

1. **Default deny.** Every wrapper's allowlist is empty-equivalent when
   unconfigured: unset `AGENT_SSH_HOSTS`, `READONLY_SQLITE_ROOTS`,
   `READONLY_HTTP_GET_ALLOWED`, `SECRET_MINTER_VAULT`, or the pipe-gate
   prefixes means *refuse everything*. No unset variable ever widens access.

2. **Argument-aware validation, before the network.** "Read-only" is not a
   command name, it is a property of the whole argument vector. The wrappers
   individually refuse the write/execute escape of every tool they allow:
   `find -exec/-fls`, `sed -i` and sed's `e`/`w` commands, `git
   --ext-diff/--output/-c`, `journalctl --vacuum`, `tail -f`, `mount` with
   arguments, `schtasks /Create`, `docker compose up`, SQL writes and
   `ATTACH`, `git push`/`reset`/`clean`.

3. **The human prompt is the load-bearing control for state change.**
   `approval-ssh` and `secret-minter` are deliberately shims: the real gate is
   the harness's permission layer prompting a human. A wrapper that never
   prompts for something state-changing is a bug, not a feature — hence the
   rule in the minter's docs: *if a mint does not prompt, stop and report*.

4. **Denials are stop signals.** The feedback plugin labels a human denial as
   such in the tool result and instructs the model to report it — never to
   reroute. Routing plugins never touch commands they cannot fully understand.

5. **Secrets never transit the agent.** `secret-minter` generates the value
   inside a disposable `--network=none --pull=never` container and writes it
   into a vault directory the agent cannot read (mode `0700`, owned by a
   different user). Stdout carries a name, a sha256 and a size. The agent
   context, logs and chat never see the value, and the key *shapes* that
   appear in commands are redacted in the prompt log.

6. **Review is provable, not claimed.** `remote-file apply` refuses any
   working state whose exact hash `remote-file diff` did not print, so "I
   showed the operator the diff" is enforced by checksum rather than by
   intent. The apply re-verifies the base hash twice and keeps a host-side
   backup.

7. **Rewrites fail safe.** The routing plugins change *transport*, never
   outcome: a routed pipeline is re-validated per-head inside the wrapper
   (worst case a clear DENY), and the pipe-gate rewrites only parsers a
   Python-AST whitelist proves pure and whose meaning maps exactly onto the
   wrapper's own flags. Anything ambiguous reaches the human untouched.

## Why not just sandbox the agent?

A container isolates the agent from *your* hosts — but then it cannot do the
job (read the real logs, query the real database) or the sandbox becomes the
new production with its own credentials. These tools take the opposite side of
that trade: the agent runs where the work is, holding only the exact narrow
channels defined above. Blast radius is bounded per-command instead of per-
container.

## Residual risks

- A wrapper bug is a privilege bug. Mitigation: negative tests for every
  refusal, allowlists reviewed line-by-line, fail-closed parsing (unknown
  option = denied, not ignored).
- Metacharacter filtering is not a shell parser. The wrappers therefore refuse
  metacharacters outright instead of interpreting them; the narrow `sh -c`
  lane allows only bare words from a short head list.
- An always-allow grant applied to a state-changing shape defeats the model.
  That is an operator policy error the telemetry (prompt logs + verdicts) is
  designed to surface before it bites.

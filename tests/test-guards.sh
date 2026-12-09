#!/usr/bin/env bash
# Negative tests for the guardrail wrappers: every refusal is a test case.
# A command is only "accepted" if the WRAPPER did not refuse it (exit 2 with
# the wrapper's name); downstream failures (ssh cannot resolve the test host)
# prove the gate let it through and are not failures here.
set -uo pipefail

bin="$(cd "$(dirname -- "$0")/../bin" && pwd)"
export AGENT_SSH_HOSTS="testhost"

fail=0

expect_rejected() {
  local label="$1"; shift
  local rc=0 out
  out="$("$@" 2>&1)" || rc=$?
  if [ "$rc" -ne 2 ]; then
    printf 'FAIL: %s was accepted (rc=%s)\n' "$label" "$rc" >&2
    fail=1
  fi
}

expect_not_rejected_by_wrapper() {
  # the wrapper must not refuse (exit 2 naming the wrapper); anything else
  # (typically 255 from ssh failing to reach the fake test host) is fine
  local label="$1"; shift
  local rc=0 out
  out="$("$@" 2>&1)" || rc=$?
  if [ "$rc" -eq 2 ] && printf '%s' "$out" | grep -q 'readonly-ssh\|reversible-ssh\|approval-ssh'; then
    printf 'FAIL: %s was wrongly refused: %s\n' "$label" "$out" >&2
    fail=1
  fi
}

# ----------------------------------------------------------------- readonly-ssh
R="$bin/readonly-ssh"
expect_rejected "ssh: host not allowlisted"              "$R" otherhost uptime
expect_rejected "ssh: git push"                          "$R" testhost git push origin main
expect_rejected "ssh: git output file"                   "$R" testhost git show --output=/tmp/leak HEAD
expect_rejected "ssh: git branch create"                 "$R" testhost git branch unexpected-write
expect_rejected "ssh: git remote mutation"               "$R" testhost git remote add unexpected /tmp/repo
expect_rejected "ssh: git fetch with refspec"            "$R" testhost git fetch origin/branch-that-does-not-exist
expect_rejected "ssh: git fsmonitor config"              "$R" testhost git -c core.fsmonitor=/tmp/x status
expect_rejected "ssh: find -fls file output"             "$R" testhost find /tmp -fls /tmp/listing
expect_rejected "ssh: find -exec"                        "$R" testhost find /tmp -name x -exec rm {} ';'
expect_rejected "ssh: tail -f"                           "$R" testhost tail -f /var/log/messages
expect_rejected "ssh: journalctl vacuum"                 "$R" testhost journalctl --vacuum-size=1G
expect_rejected "ssh: docker rm"                         "$R" testhost docker rm container1
expect_rejected "ssh: docker compose up"                 "$R" testhost docker compose up
expect_rejected "ssh: sudo without config"               "$R" testhost sudo -n /usr/local/bin/whatever
expect_rejected "ssh: metacharacters"                    "$R" testhost 'ls; rm -rf /'
expect_rejected "ssh: secret-looking path"               "$R" testhost cat /home/user/.ssh/id_ed25519
expect_rejected "ssh: sh -c with mutating head"          "$R" testhost sh -c 'rm -rf /'
expect_rejected "ssh: sh -c broadened heads"             "$R" testhost sh -c 'docker ps | wc -l'
expect_not_rejected_by_wrapper "ssh: git status allowed"  "$R" testhost git status
expect_not_rejected_by_wrapper "ssh: ps allowed"          "$R" testhost ps aux
expect_not_rejected_by_wrapper "ssh: docker ps allowed"   "$R" testhost docker ps

# ---------------------------------------------------------------- reversible-ssh
V="$bin/reversible-ssh"
expect_rejected "reversible: git push"                   "$V" testhost git push origin main
expect_rejected "reversible: git reset"                  "$V" testhost git reset --hard
expect_rejected "reversible: git stash drop"             "$V" testhost git stash drop
expect_rejected "reversible: git branch -D"              "$V" testhost git branch -D dangerous
expect_rejected "reversible: non-git command"            "$V" testhost rm -rf /tmp/x
expect_rejected "reversible: checkout of a path"         "$V" testhost checkout -- somefile
expect_not_rejected_by_wrapper "reversible: git commit"   "$V" testhost git commit -m test

# ------------------------------------------------------------------ approval-ssh
A="$bin/approval-ssh"
expect_rejected "approval: host not allowlisted"         "$A" otherhost uptime

# -------------------------------------------------------------- readonly-http-get
G="$bin/readonly-http-get"
expect_rejected "http-get: https scheme"                 "$G" https://example.com
expect_rejected "http-get: off-list host"                "$G" http://8.8.8.8/
expect_rejected "http-get: non-numeric timeout"          "$G" http://127.0.0.1/ abc
expect_rejected "http-get: flags smuggled in url"        "$G" 'http://127.0.0.1/ -X POST'

# -------------------------------------------------------------- readonly-sqlite
S="$bin/readonly-sqlite"
expect_rejected "sqlite: no roots configured"            "$S" /srv/appdata/x.db "SELECT 1"
expect_rejected "sqlite: path outside configured root"   env READONLY_SQLITE_ROOTS=/srv/appdata "$S" /etc/passwd "SELECT 1"
expect_rejected "sqlite: blocked service substring"      env READONLY_SQLITE_ROOTS=/srv/appdata READONLY_SQLITE_BLOCKED=billing "$S" /srv/appdata/billing/db.sqlite "SELECT 1"
expect_rejected "sqlite: traversal"                      env READONLY_SQLITE_ROOTS=/srv/appdata "$S" "/srv/appdata/../etc/x.db" "SELECT 1"
expect_rejected "sqlite: write statement"                env READONLY_SQLITE_ROOTS=/srv "$S" /srv/x.db "UPDATE t SET a=1"
expect_rejected "sqlite: ATTACH"                         env READONLY_SQLITE_ROOTS=/srv "$S" /srv/x.db "SELECT 1 ATTACH"

# ------------------------------------------------------------- readonly-docker-exec
D="$bin/readonly-docker-exec"
expect_rejected "docker-exec: sed command execution"     "$D" testcontainer sed -n '1e id' /etc/passwd
expect_rejected "docker-exec: sed in-place"              "$D" testcontainer sed -ibak s/a/b/ /tmp/file
expect_rejected "docker-exec: mount mutation"            "$D" testcontainer mount -t tmpfs tmpfs /tmp/mount
expect_rejected "docker-exec: find file output"          "$D" testcontainer find /tmp -fls /tmp/listing
expect_rejected "docker-exec: sed write program"         "$D" testcontainer sed -n 'w /tmp/x' /etc/hostname
expect_rejected "docker-exec: metacharacters"            "$D" testcontainer 'ls; id'
expect_rejected "docker-exec: off-list command"          "$D" testcontainer rm -rf /tmp/x

# ------------------------------------------------------------------- remote-file
F="$bin/remote-file"
expect_rejected "remote-file: no hosts configured"       env -u AGENT_SSH_HOSTS perl "$F" open testhost /tmp/x
expect_rejected "remote-file: invalid edit id"           perl "$F" diff not-an-edit-id
expect_rejected "remote-file: unknown subcommand"        perl "$F" frobnicate

# ------------------------------------------------------ plugins: TS syntax gate
# Node's type-stripping parser is the syntax gate for the .ts plugins; every
# plugin uses only erasable type syntax, so --check proves parseability.
if command -v node >/dev/null 2>&1; then
  for ts in "$bin"/../plugins/*.ts; do
    if ! node --experimental-strip-types --check "$ts" >/dev/null 2>&1; then
      printf 'FAIL: node syntax check for %s\n' "$ts" >&2
      fail=1
    fi
  done
fi

# ------------------------------------------------------------------- readonly-shbash "$bin/readonly-sh" --selftest >/dev/null || { printf 'FAIL: readonly-sh selftest\n' >&2; fail=1; }

if [ "$fail" = 0 ]; then
  printf 'guard checks: PASS\n'
else
  printf 'guard checks: FAIL\n'
  exit 1
fi

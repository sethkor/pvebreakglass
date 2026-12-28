---
name: pvebreakglass
description: Root on a Proxmox VE node through pvebreakglass's bg.sh, which turns a 6-digit code from the user's authenticator into a short-lived root SSH certificate. Use before any bg.sh command, any ssh as root to a node, or asking the user for a code. Covers when root is the right tool, staging the work before the code is asked for, one code per job, one connection per node, never polling as root, never keeping a code or a key, and always ending with bg.sh stop.
---

# Break-glass root with pvebreakglass

[pvebreakglass](https://github.com/sethkor/pvebreakglass) gives root on Proxmox VE nodes for a short time: the user
types a 6-digit code from their authenticator app, a node signs a root SSH certificate, and `bg.sh`, the client, runs
commands as root through one connection per node until the certificate expires.

Root through pvebreakglass is loud on purpose: every certificate, every wrong code and every new root login is
announced. A loop of root logins floods the channel the user watches for real alerts, so the rules below keep root
work to one code, one login per node and as few commands as possible.

1. **The installed `bg.sh` wins over this page**, which may be newer or older than the release you have. `bg.sh`
   with no command prints the commands it takes. Not installed, or it says `no nodes`? Say so; don't install it or
   write its config unasked.
2. **The user holds the authenticator.** Only they can give a code, and each code is their agreement to one job.
3. **This page is what's true at any site.** Which nodes there are, which read-only tools to use instead of root and
   where changes are recorded are the site's own, in your project's instructions. Where those are stricter, they win.

## Before

1. **Can something else do it?** Use the Proxmox VE API or other read-only tools for anything they cover. Root is
   for what they can't do.
2. **The user agrees to the change**, then gives you a 6-digit code. Never guess, reuse or retry a code: a used or
   wrong code is refused and announced, and too many wrong codes lock out every use of a code for a while.
3. **Stage everything before asking for the code.** A node accepts a code only in its own 30-second step and the
   one either side, so it's good for at most about a minute after the user's app shows it. Write and check scripts,
   payloads and config first, and have the exact `bg.sh run` commands ready; then ask, and run `bg.sh sign` as the
   very next step.
4. **One code, one certificate.** It lasts the nodes' `CERT_MINUTES`, an hour by default; `bg.sh sign` prints its
   validity and `bg.sh status` the minutes left. Plan the root work to finish inside it, and say up front if a long
   job may need a second code.

## Use it through bg.sh

```sh
printf '%s\n' 123456 | bg.sh sign    # throwaway key + short-lived root certificate; the code on stdin
bg.sh run node1 pveversion            # first run per node opens its master: one login, one announcement
bg.sh run node1 'zfs list -H -o name' # later runs reuse it: no new login
bg.sh run node1 bash -s < script.sh   # a longer script: on stdin, as one command
bg.sh status                          # minutes left, each node's master, logins per node
bg.sh stop                            # always at the end: closes the masters, deletes the key and certificate
```

- **Only through `bg.sh`:** never `ssh root@<node>` yourself, with its key or any other. A login of your own is
  another announcement, and nothing closes it when the certificate expires.
- **Commands, not shells:** `run` needs a command. Quote it as one string when it has pipes or `;`.
- **Touch only the nodes the job needs:** each node's first `run` is a login, and an announcement. A node must be one
  of the client's `BG_NODES`; `run` refuses any other and names them.
- **A master that keeps dying** is refused after `BG_MAX_LOGINS` (default 3) new logins to the same node per
  certificate. Find out why, and tell the user, before `BG_FORCE=1`. A node that reboots drops its master; the next
  `run` opens a new one (an announcement, expected).
- **Root ends with the certificate:** at expiry the masters close, even mid-command. An expired certificate needs
  a new code from the user.
- **Your session has its own state directory** (`bg.sh dir`), from `CLAUDE_CODE_SESSION_ID` (another agent: set
  `BG_SESSION` to a per-session ID), so a parallel session's `stop` can't close your masters. Your subagents share
  it, and the certificate.

## Codes and keys

- **A code is used once, at once.** Don't write it to a file, a note, memory or a log, and don't hand it to anything
  but `bg.sh sign`.
- **A code is on a command line, whoever signs.** `bg.sh` hands it to `ssh` as an argument, so other local users can
  see it in `ps` while that request runs. One you sign with is there for longer, on stdin or as an argument: your
  shell tool runs the whole line as one command. On a shared computer, or when the user would rather not show you
  the code at all, they sign themselves: in a terminal, `bg.sh sign` with `BG_DIR` set to what your `bg.sh dir`
  prints asks them for the code, and the certificate is then your session's. That keeps the code from you and
  shortens the time it shows; it doesn't hide it from `ps`.
- **Never ask for anything but a code:** not the authenticator's secret or its QR code, not a key's passphrase.
- **The key in the state directory is root until the certificate expires.** Don't read, copy or move it, the
  certificate or the sockets beside it, and don't point another tool at them. `bg.sh stop` deletes them.
- **Keep secrets out of a command's output:** root can read every secret on a node, and what a command prints
  stays in your session's transcript.

## Never poll, loop or wait as root

Wait for things (a migration, a replication, a service, a node rejoining) with the Proxmox VE API or other
read-only tools, not as root. Use root for the action itself, then read the result the same way. A `while` or
`until` loop around `bg.sh run` keeps root busy for no reason, and if the master dies mid-loop each pass is another
login. If only root can see what you're waiting for, wait inside **one** `run`:

```sh
bg.sh run node1 'for i in $(seq 30); do <check> && break; sleep 5; done'
```

## After

- **`bg.sh stop`**, even when the work failed, and before the session ends: a new session can't see this one's
  state directory, so its key and masters would stay until the certificate expires.
- `status` or `stop` naming another state directory: it may be a session that's still running. Stop it only once
  you know that session has ended.
- Record any change made as root wherever your site keeps its change log, and tell the user what was run.

The whole reference is the project's
[README](https://github.com/sethkor/pvebreakglass/blob/main/README.md#using-the-client): the client's settings, what
is announced and its [limits](https://github.com/sethkor/pvebreakglass/blob/main/README.md#limits).

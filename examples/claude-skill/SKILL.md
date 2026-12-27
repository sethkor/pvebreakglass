---
name: pvebreakglass
description: Root on a Proxmox VE node through pvebreakglass's bg.sh (a short-lived root SSH certificate from a 6-digit code). Use before any `bg.sh sign`, `bg.sh run`, any `ssh root@<node>`, or asking the user for a code. One code per job, one master connection per node, never poll or loop as root, always `bg.sh stop`; every certificate and root login is announced to the user's alert channel.
---

# Break-glass root with pvebreakglass

An example skill for a coding agent (written for Claude Code; the rules fit any agent). Copy this directory to
`.claude/skills/pvebreakglass/` in your project, or `~/.claude/skills/pvebreakglass/` for every project, and add your
own site's details below the rules: which nodes, the certificate's lifetime if not an hour, which read-only tools to
use instead of root, where the change log is kept.

Root through pvebreakglass is loud on purpose: every certificate, every wrong code and every new root login is
announced. A loop of root logins floods the channel the user watches for real alerts, so the rules below keep root
work to one code, one login per node and as few commands as possible.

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
bg.sh sign 123456                    # throwaway key + short-lived root certificate (or the code on stdin)
bg.sh run node1 pveversion           # first run per node opens its master: one login, one announcement
bg.sh run node1 'zfs list -H -o name' # later runs reuse it: no new login
bg.sh run node1 bash -s < script.sh  # a longer script: on stdin, as one command
bg.sh status                         # minutes left, each node's master, logins per node
bg.sh stop                           # always at the end: closes the masters, deletes the key and certificate
```

- **Commands, not shells:** `run` needs a command. Quote it as one string when it has pipes or `;`.
- **Touch only the nodes the job needs:** each node's first `run` is a login, and an announcement.
- **A master that keeps dying** is refused after `BG_MAX_LOGINS` (default 3) new logins to the same node per
  certificate. Find out why before `BG_FORCE=1`. A node that reboots drops its master; the next `run` opens a new
  one (an announcement, expected).
- **Root ends with the certificate:** at expiry the masters close, even mid-command. An expired certificate needs
  a new code from the user.
- **Your session has its own state directory** (`bg.sh dir`), from `CLAUDE_CODE_SESSION_ID` (another agent: set
  `BG_SESSION` to a per-session ID), so a parallel session's `stop` can't close your masters. Your subagents share
  it, and the certificate.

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
- Record any change made as root wherever your site keeps its change log.

# Security policy

pvebreakglass hands out root on Proxmox VE nodes, so security reports are welcome and taken seriously.

## Reporting a vulnerability

**Report privately**, through GitHub's private vulnerability reporting:
[Report a vulnerability](https://github.com/sethkor/pvebreakglass/security/advisories/new) (the repo's **Security**
tab, **Report a vulnerability**). Please don't open a public issue, discussion or pull request for one.

Include what you can: the version, the Proxmox VE and OpenSSH versions, the steps to reproduce, and what an attacker
gains (for example: a certificate without a valid code, a code accepted twice on one node, a lockout that doesn't
hold, a certificate usable from another address or with forwarding, a certificate for a key of a type or size the
README's [Key types](README.md#key-types) doesn't list, a `by=` trusted from a key without `--relay`, a login with a
certificate that isn't announced, or anything that reads the CA key or the authenticator secret without root).
Leave out real addresses, keys and tokens; a documentation address (`192.0.2.x`) is fine.

## What to expect

- **Supported:** the latest release only. Fixes go into a new release; older ones aren't patched.
- **Best effort, no SLA.** pvebreakglass is maintained in spare time. You'll get an acknowledgement when the report
  is read, and the advisory is published with the fixed release, crediting you unless you'd rather not be named.

## Scope

In scope: `bin/pvebreakglass`, `client/bg.sh`, the examples and the documented setup. The README's
[threat model](README.md#threat-model) says what pvebreakglass defends against; a way around one of its claims is a
vulnerability.

Known and documented, so not a new report: the per-node lock and the per-node state without quorum, no revocation
short of rotating the CA, a CA with no expiry whose type (RSA, P-384 or Ed25519) isn't post-quantum, an
old CA that stays trusted until a rotation with an overlap drops it, announcements that can fail open, and that root on
any node can read the CA and the secret ([Limits](README.md#limits)).

Out of scope: Proxmox VE, OpenSSH and Debian themselves (report those upstream), and anyone who already has root on
a node.

# pvebreakglass

[![CI](https://github.com/sethkor/pvebreakglass/actions/workflows/ci.yml/badge.svg)](https://github.com/sethkor/pvebreakglass/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/sethkor/pvebreakglass/badge)](https://scorecard.dev/viewer/?uri=github.com/sethkor/pvebreakglass)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18152/badge)](https://www.bestpractices.dev/projects/18152)
[![Release](https://img.shields.io/github/v/release/sethkor/pvebreakglass)](https://github.com/sethkor/pvebreakglass/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

Break-glass root for Proxmox VE nodes. Nobody keeps a standing way in to root over SSH: no password login, no root key
sitting on a laptop. When you really need root, you type a 6-digit code from your authenticator app and get a root
SSH certificate that works for one hour, only from the address you asked from. Every certificate, every wrong code
and every login made with one is logged and announced to a chat channel or a command of your choice, so a root
session never goes unnoticed.

If you know AWS: it's STS `AssumeRole` with an MFA condition, for SSH.

Tested on Proxmox VE 9 ([Tested with](#tested-with)). Releases are signed and attested: [Install](#install) says how
to check one.

**Contents:** [Terms](#terms-used-here) · [How it works](#how-it-works) · [Install](#install) ·
[Quick start](#quick-start) · [Manual setup](#manual-setup) ·
[Using the client](#using-the-client) · [Configuration](#configuration) · [Key types](#key-types) ·
[What install changes](#what-install-changes-on-a-node) · [Removing it](#removing-it) ·
[Notifications and audit](#notifications-and-audit) · [Operations](#operations) · [Security model](#security-model) ·
[Troubleshooting](#troubleshooting) · [Upgrading](#upgrading) · [Tested with](#tested-with) ·
[Related projects](#related-projects) ·
[Contributing](#contributing-and-licence)

## Terms used here

- **TOTP** (time-based one-time password, RFC 6238): the 6-digit code an authenticator app (or a password manager's
  one-time-code field) shows, which changes every 30 seconds. The app and the node share a secret; both compute the
  code from it and the current time.
- **SSH certificate:** an SSH public key signed by a **certificate authority (CA)**, with limits written into the
  signature: who it's for (here `root`), when it's valid, and from which address. sshd accepts any key carrying a
  certificate from a CA it trusts (`TrustedUserCAKeys`), so no per-key setup is needed on the node.
- **pmxcfs:** the Proxmox cluster file system, mounted at `/etc/pve` on every node and kept the same on all of them.
  `/etc/pve/priv` is its root-only part. When the cluster loses quorum (too few nodes can see each other),
  `/etc/pve` turns read-only on the nodes without it.
- **Forced command:** an `authorized_keys` option, `command="..."`, that makes sshd run that one command whatever the
  client asks for. The client's request reaches it as text (`SSH_ORIGINAL_COMMAND`), so a key with a forced command
  can ask for a certificate and do nothing else.

## How it works

```mermaid
sequenceDiagram
  actor U as You
  participant C as bg.sh (your computer)
  participant S as node1 (signer)
  participant A as Announcements
  participant N as node2
  U->>C: bg.sh sign (and the code)
  C->>S: ping (signing key, forced command)
  C->>C: new throwaway key pair
  C->>S: sign 123456 + throwaway public key
  S->>S: address allowed? locked out? code right and unused?
  S->>A: root certificate issued, valid until 14:05, from 192.0.2.10 only
  S-->>C: certificate
  U->>C: bg.sh run node2 pveversion
  C->>N: ssh root@node2 with the key and certificate (one connection, reused)
  N->>A: login as root with break-glass certificate
```

1. Each **client** (your laptop) has a dedicated SSH key whose line in root's `authorized_keys` on the nodes runs
   `pvebreakglass sign` as a forced command. That key can ask for a certificate and nothing else.
2. `bg.sh sign` finds a node that answers, makes a throwaway key pair and sends the node the code and the
   throwaway public key.
3. The node checks the request came from an allowed network (`CLIENT_NETS`), that you aren't locked out, and that the
   code is right and hasn't been used. It then signs the throwaway key with the cluster's CA: principal `root`, valid
   from 5 minutes ago to 60 minutes ahead, usable only from the address that asked, with no port, agent or X11
   forwarding.
4. The CA key and the authenticator secret live in `/etc/pve/priv/pvebreakglass`, so every node has them and can
   sign; they never leave the cluster.
5. Every node trusts that CA for root logins, so the certificate works on all of them. `bg.sh run` logs in once per
   node and reuses that connection for every later command, so you get one login announcement per node, not one per
   command.
6. A watcher service on each node reads sshd's journal and announces every login made with one of these
   certificates. When the hour is up, the certificate stops working and `bg.sh` closes its connections.

## Install

Get a pinned release on the machine you set the nodes up from: the version and the tarball's sha256 from the
[releases page](https://github.com/sethkor/pvebreakglass/releases) (each release's notes and its `SHA256SUMS`).

```sh
v=X.Y.Z sha=SHA256_FROM_THE_RELEASE
curl -fLO https://github.com/sethkor/pvebreakglass/releases/download/v$v/pvebreakglass-v$v.tar.gz
echo "$sha  pvebreakglass-v$v.tar.gz" | sha256sum -c   # macOS: shasum -a 256 -c
tar -xzf pvebreakglass-v$v.tar.gz && cd pvebreakglass-v$v
```

It holds `setup.sh`, `bin/pvebreakglass`, `client/bg.sh`, `examples/config` and the agent skill, `skills/pvebreakglass/`
(up to 0.5.0, `examples/claude-skill/`); [Quick start](#quick-start) takes it from there.

**Checking a release's provenance** (optional, anywhere with the [GitHub CLI](https://cli.github.com/)): each release
has a build provenance attestation of its tarball, attached as `pvebreakglass-vX.Y.Z.tar.gz.sigstore.json`. Check it
pinned to the release workflow on `main`: without `--signer-workflow` and `--source-ref`, `gh` accepts provenance any
workflow in the repository made, a branch's too.

```sh
curl -fLO https://github.com/sethkor/pvebreakglass/releases/download/v$v/pvebreakglass-v$v.tar.gz.sigstore.json
gh attestation verify pvebreakglass-v$v.tar.gz --bundle pvebreakglass-v$v.tar.gz.sigstore.json \
  -R sethkor/pvebreakglass --signer-workflow sethkor/pvebreakglass/.github/workflows/release.yml \
  --source-ref refs/heads/main
```

**Checking the signed tag** (optional, in a clone): each release's tag is signed with the maintainer's SSH key. Check
it against a copy of the key you keep yourself, saved once from a release you trust, not one fetched from this
repository at the same time (whoever can change the repository can change its copy):

```sh
git fetch origin tag v$v
git -c gpg.program=false -c gpg.openpgp.program=false -c gpg.x509.program=false \
  -c gpg.ssh.allowedSignersFile=YOUR_SIGNERS_FILE verify-tag v$v   # your copy of that release's key, alone in its file
```

A good check prints `Good "git" signature for pvebreakglass-release` and exits 0. If it prints `Good "git" signature
with` and then `No principal matched.`, the tag was signed with a key that isn't in your file: it isn't genuine, or you
used the other key's file.

(The three `false` settings make git refuse a PGP or X.509 signature, which it would otherwise check against your own
keyring instead of that file.)

**The release key changed after 0.7.0.** 0.7.0 is the last release signed with the old key, and it publishes the new
one, so anyone who already trusts the old key can trust the new one. Every later release is signed with the new key only
(0.7.0's own README and release page say "from 0.8.0", but a 0.7.1 would be too):

| Releases | Key | Fingerprint |
|---|---|---|
| Up to 0.7.0 | Ed25519 | `SHA256:zdE5XRme7gitRrHpOjN0FIMpEO0sx/I4Afmh9N2mu7A` |
| After 0.7.0 | RSA, 4096 bits | `SHA256:bLRFPUL0H8MxO2QwnlF9mXlTz9fejxnq8qyJJPyc+jE` |

**Releases up to 0.7.0** are still checked with the old key. It signs nothing new, so also check that the tag is the one
listed here: `git rev-parse refs/tags/v$v` prints its object ID. A tag with another ID isn't the one released, even if
its signature verifies. Whoever can change this repository can change this list too, so take it from the README in a
signed tag after 0.7.0, checked with the new key, and keep it with your copy of the keys.

| Tag | Object ID |
|---|---|
| `v0.1.0` | `64e328184a26d3fd9236948750dfa291ddc63310` |
| `v0.1.1` | `ff23405b46210e0af823b44b2848babc0971a66b` |
| `v0.2.0` | `25a2e07bfefcdba31ed2c0595b3a3b64c5f4ccf3` |
| `v0.3.0` | `592d4b1932d531c872f1b0120b4a2191aeb84b71` |
| `v0.4.0` | `4745bf73d5ce9b1fb0608334fdc677154924b446` |
| `v0.5.0` | `300317ff99e3310052c78b001f6f64f0c0f6a780` |
| `v0.6.0` | `9bc4e3c720795e0fefc5d4c5f58e7002e5650cba` |
| `v0.7.0` | `59192da53c8dcc774ffa1e33779cb80f8f27b8d1` |

**To get the new key**, take it from 0.7.0's signed tag, not from this page: check that tag against your copy of the old
key, as above with `v=0.7.0`, then copy the `ssh-rsa` line that `git show v0.7.0:README.md` prints here into a signers
file of its own. **Keep each key in its own file:** with both in one, git would accept a later release signed with the
old key too. (The README in 0.7.0 and 0.8.0 says to put both in one file.) Use the old key's file only for releases up
to 0.7.0. The two lines, the old key's first:

```text
pvebreakglass-release namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEZ+BNY/+JQNz4PGmbeZTzIo0xAiqzFr8cOtK3j6mN6e
pvebreakglass-release namespaces="git" ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDKNpzzrY6gdaNnZAToQVrjaUiYntlFM0t4NuDke+aVd7xAt3ItNFm008iaH4Qf3B+0LocQMiafXgsMH7nwU5wg84EXFySikDjHihA3at9R/AyLpEUSC3KW+EnNHIC+vXzSjkze8TcbrQ+pUyhUmyW/NT4KfzuKskLIozCcEfz2SGQaa3U0WjOzyhQjWFtsnk7F1HzHU2J5mo3lG1antrtCfdXXma9WdxwvXONp0Pq99XonOmLlqxxBYmDPw3UmsyjYBYE6wNLg0lpY6kVw6KHm8yERuqD1HQXkf6THOtHlYvPo+Xd0D0sKOut2ibrK/L8D55PbsLwUuaJOp9HXb1aMIRBxKNyrD0HCYYKZPcWOd2PHtqPpuzKVpOFVc/5xT6JZWkg2Z8lfirmNTw8MHQp8xELTfqzUq0BqLc5sVwXdj71yBfv6WdKKeHW7AReLisL6MNGlg3aLH1qphf5f7bomTvTaCzeQyqO5T8KpBG/AhgY6hZcWMJ4azKPR1Kqy+e+JDH83R5tAbXBfiL8MYxqyTtk4usCkRQPZLzNqdtyQrg8vgT2by4UG38cHuxiJw4t3WoYtmbavOv/pcSRy94RAYa/X4rH91INvxZGJIt9/aOvdIXBCTB56VOa91e5lIg+L3evJckdKlfCc3w0CatabLGkEkUGbbi68CEUg2kfpTQ==
```

## Quick start

You need:

- **On every node:** Proxmox VE 8 or 9 (Python 3.11 or later, OpenSSH and systemd come with it), and `curl` if you
  announce through a webhook. `qrencode` is optional (`apt install qrencode`): it shows the enrolment QR code.
- **On each client:** macOS or Linux with bash (macOS's 3.2 is fine), OpenSSH (`ssh`, `ssh-keygen`) and `pgrep`.
- **An authenticator:** any TOTP app, or a password manager's one-time-code field (one copy to update when you
  re-enrol).
- **No one logs in to the nodes with an SSH password.** By default `install` turns SSH password logins off for every
  account on the node, not only root ([why, and how to opt out](#what-install-changes-on-a-node)).
- **For `setup.sh`:** a machine that reaches every node as root over SSH, with a key or root's password, one last
  time. The client you'll use is the obvious choice.

Node names below are `node1`, `node2` and `node3` in `example.org`. An IPv4 address works instead of a name if you
leave out the domain (and `--domain`, `BG_DOMAIN`).

There are two ways to set the nodes up, and they end in the same place. **`setup.sh`** (below) does it from one
machine, checks every node and changes nothing until every node passes. **[Manual setup](#manual-setup)** is the
same steps by hand, one command at a time, for when you'd rather run each one yourself or can't reach every node
from one machine. It also shows exactly what the script does.

### 1. Write the config

From the unpacked release ([Install](#install)), or a clone of this repo, copy `examples/config` and set
`CLIENT_NETS` to the networks your clients connect from, and choose how to be notified (see
[Configuration](#configuration)). For example:

```sh
cp examples/config my-config
```

```sh
CLIENT_NETS=192.0.2.0/24, 2001:db8::/48
NOTIFY_WEBHOOK_FILE=/etc/pvebreakglass/webhook
```

For a webhook, put its URL in a file of its own, readable by you only (`setup.sh` installs it on the nodes readable
by root only):

```sh
(umask 077; echo 'https://chat.example.org/hooks/...' > my-webhook)
```

### 2. Make a client key

On the client, make a key used **only** for asking for certificates, never the one you log in with:

```sh
ssh-keygen -t ecdsa -b 384 -f ~/.ssh/pvebreakglass -C alice-break-glass
```

(`-t rsa -b 4096` if your key manager holds no ECDSA keys; [Key types](#key-types) says why not Ed25519.)

If it has a passphrase, load it into `ssh-agent` (`ssh-add ~/.ssh/pvebreakglass`): `bg.sh` runs ssh in batch mode,
which can't prompt.

### 3. Run setup.sh

```sh
./setup.sh --domain example.org --config my-config --webhook my-webhook --create-ca \
  --key ~/.ssh/pvebreakglass.pub --as alice --from 192.0.2.10 node1 node2 node3
```

- It logs in to each node as root once (it may ask for root's password) and keeps that connection open to the end, so it
  finishes even after `install` has turned SSH passwords off. Answer its prompt within a few minutes: each connection
  closes after 5 idle minutes, counted from its last check, and the run then stops with nothing changed. If ssh asks
  you to accept a node's host key, compare it first with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` in that
  node's Shell in the web UI.
- It checks every node (Proxmox VE, Python, `/etc/pve` mounted, all in the same cluster, and with `--key` no other line
  for that key in `authorized_keys`) and that this release's `pvebreakglass` accepts your config, shows its plan and
  asks before changing anything (`--yes` doesn't ask). One cluster per run; a standalone node gets a run of its own.
- `--create-ca` creates the cluster's CA on the first node, as in [Manual setup, step 3](#3-set-up-the-nodes). It's
  refused if the cluster has a CA already, and a cluster without one is refused unless you give it, so a second CA
  can't appear by accident. The CA is an RSA key unless you add `--ca-type` ([Key types](#key-types)); a type that
  any node's sshd wouldn't take is refused before anything is changed.
- It installs the script, the config and the webhook file on every node, runs `pvebreakglass install` on every node,
  and checks they all have the same CA and config, sshd trusting it and the login watcher running.
- With `--key`: it adds the key's forced-command line to root's `authorized_keys` (what it says is in
  [Manual setup, step 4](#4-give-a-client-its-key)) and writes `~/.config/pvebreakglass/client` if you don't have
  one, then pings every node with the key, all before `install` runs anywhere: if a ping fails (a wrong `--from`,
  or a `CLIENT_NETS` without this computer's address), it stops there, with SSH logins as they were. A key held only
  in `ssh-agent` (a password manager's, say) works too: with no private key file beside the `.pub`, the client config
  names the `.pub`, and ssh picks the key from the agent.
  - **A key for another machine:** the ping can't work from here, so the run stops after adding the key. Ping from
    that machine ([Manual setup, step 5](#5-set-up-the-client)), then run `setup.sh` again without `--key` (not
    needed if the nodes were already set up).
  - `--as alice` names the person in the logs, the announcements and the certificate (default `client`).
  - `--from` is the address (or addresses, comma separated; CIDR and wildcards work) the key may be used from. Keep
    it as tight as `CLIENT_NETS` or tighter: it's what stops a stolen client key working from elsewhere.

Running it again is safe: it installs the same files and runs `install` again, which leaves sshd alone when nothing
changed and restarts the login watcher, and a key line already there is left alone. If you gave root a key of your own
just for this, remove it from root's `authorized_keys` once it's done: from then on, root is reached by break-glass.
Once it's done, root has no SSH password login, so a later run logs in with break-glass ([Upgrading](#upgrading)
shows how). Root's password itself isn't changed: it still logs in to the web UI (with a
second factor too, after [step 6](#6-protect-the-web-ui-login-too-recommended)).
If a run stops once `install` has begun, the nodes that ran it may already refuse SSH passwords (unless
`ROOT_KEY_ONLY=0`, or `install` refused before changing sshd), and it says how to finish: enrol in a node's Shell in
the web UI, then `bg.sh sign` and run it again with `--identity`. Without `--key`, there's no client key yet, so give
one in that Shell first, or finish by hand there.

### 4. Enrol your authenticator

In the Proxmox VE web UI, select a node and open **Shell** (you're already logged in to Proxmox VE, so it
asks for no pvebreakglass code), then run:

```sh
pvebreakglass enrol
```

Scan the QR code (or type the key shown) into your authenticator, then type the code it shows. The secret is saved
only once a code matches (3 tries). Enrolment needs a quorate cluster, since it writes to `/etc/pve/priv`.

### 5. First sign-in

Put [`client/bg.sh`](client/bg.sh) somewhere on your `PATH`, then:

```sh
bg.sh sign                     # asks for the code from your authenticator
bg.sh run node1 pveversion
bg.sh status
bg.sh stop
```

Expect two announcements: "root certificate issued" and "login as root ... with break-glass certificate". The
node's sshd journal has the login with the certificate's key ID:

```sh
journalctl _UID=0 _COMM=sshd-session _COMM=sshd -o cat | grep '^Accepted publickey for root from .* ID pvebreakglass:'
```

### 6. Protect the web UI login too (recommended)

pvebreakglass covers root over SSH, not the web UI. Whoever logs in there as `root@pam` gets a root Shell on a node
with no pvebreakglass code and no login announcement, and can enrol a new authenticator from it (that is announced).
Until you add a second factor, root's password alone is enough for that. Proxmox VE has its own, set per user.

**Before you start,** check that `bg.sh sign` works (step 5) and that you can reach a node's console. A login with a
second factor writes to `/etc/pve`, so expect it to fail while the cluster has no quorum, recovery keys included:
`bg.sh` and the console are then your ways in ([Without quorum](#without-quorum)).

1. In the web UI, logged in as `root@pam`, go to **Datacenter → Permissions → Two Factor**.
2. **Add → TOTP** for `root@pam`. Scan the QR code into your authenticator as a **new entry**, then type the code it
   shows. Don't reuse the secret from step 4: separate secrets can each be replaced on their own.
3. **Add → Recovery Keys** for `root@pam`, and keep them somewhere other than your authenticator. If you lose the
   authenticator you lose both codes, and a recovery key is then your way back to the web Shell to
   [re-enrol](#re-enrol-a-lost-phone-a-leaked-secret-someone-leaving). Each key works once.
4. Stay logged in, and check in a private browser window that the login now asks for a code and accepts it. If it
   doesn't, remove the entry in the window that's still logged in, and start again.

Do the same for any other user with administrator rights. Proxmox VE turns a user's TOTP off after 8 wrong codes, until
they log in with a recovery key. If you can still sign in with `bg.sh`, that also gets you out (with quorum):

```sh
bg.sh run node1 pveum user tfa unlock root@pam   # after too many wrong codes
bg.sh run node1 pveum user tfa delete root@pam   # removes every second factor: add them again
```

See Proxmox VE's [two-factor documentation](https://pve.proxmox.com/pve-docs/chapter-pveum.html#pveum_tfa_auth).

## Manual setup

The same setup as `setup.sh`, by hand. Each step says which part of `setup.sh` does it. Then enrol and sign in as in
Quick start, [step 4](#4-enrol-your-authenticator) to [step 6](#6-protect-the-web-ui-login-too-recommended).

### 1. Copy the script and config to every node

`setup.sh`: its step 2, through the one root connection to each node it opened in its step 1 (which also
checks each node first).

From the unpacked release ([Install](#install)), or a clone of this repo:

```sh
for n in node1 node2 node3; do scp bin/pvebreakglass examples/config root@$n.example.org:/root/; done
```

Then on each node, as root:

```sh
install -m 755 /root/pvebreakglass /usr/local/sbin/pvebreakglass
install -d -m 755 /etc/pvebreakglass
install -m 644 /root/config /etc/pvebreakglass/config
```

### 2. Edit the config

`setup.sh`: you edit one copy before you run it (`--config`, `--webhook`), and it installs that copy on every node,
so they can't differ.

In `/etc/pvebreakglass/config`, set `CLIENT_NETS` to the networks your clients connect from, and choose how to be
notified (see [Configuration](#configuration)). For example:

```sh
CLIENT_NETS=192.0.2.0/24, 2001:db8::/48
NOTIFY_WEBHOOK_FILE=/etc/pvebreakglass/webhook
```

and put the webhook's URL in that file, readable by root only:

```sh
install -m 600 /dev/null /etc/pvebreakglass/webhook
echo 'https://chat.example.org/hooks/...' > /etc/pvebreakglass/webhook
```

Every node reads its own copy: keep them the same.

### 3. Set up the nodes

`setup.sh`: its steps 4 and 5, with `--create-ca` given to it (refused if the cluster has a CA already, and needed
if it has none), and it compares every node's `status` and config for you.

**First do [step 4](#4-give-a-client-its-key) and [step 5](#5-set-up-the-client), up to its `ping`**, as `setup.sh`
does: they work already, and `install` turns SSH passwords off, so a wrong key or `from=` found after it leaves only the
web UI's Shell to fix it from.

On **one** node, once per cluster:

```sh
pvebreakglass install --create-ca
```

This creates the CA in `/etc/pve/priv/pvebreakglass`, then sets the node up. The CA is an RSA key of 4096 bits; add
`--ca-type <type>` for another ([Key types](#key-types)), which every node's sshd must take: `pvebreakglass status`
on each lists those it does. On **every other** node:

```sh
pvebreakglass install
```

(Without `--create-ca` it refuses to run until a CA exists, so a second CA can't appear by accident.) Then
`pvebreakglass status` on each node should show the same CA fingerprint, `sshd trust: this CA` and
`watcher: active`.

### 4. Give a client its key

`setup.sh`: its step 2, with `--key`, `--as` and `--from`, before `install`. It writes the line below, checks whether
the file is shared, and leaves a line already there alone (a different line for the same key is refused, never
replaced).

On the client, make a key used **only** for asking for certificates, never the one you log in with:

```sh
ssh-keygen -t ecdsa -b 384 -f ~/.ssh/pvebreakglass -C alice-break-glass
```

(`-t rsa -b 4096` if your key manager holds no ECDSA keys; [Key types](#key-types) says why not Ed25519.)

On one node, add a line for it to root's `authorized_keys`:

```
restrict,from="192.0.2.10",command="/usr/local/sbin/pvebreakglass sign --as alice" ecdsa-sha2-nistp384 AAAA... alice-break-glass
```

- `restrict` turns off forwarding and terminals for this key; `command=` is the forced command.
- `from=` is the address (or addresses, comma separated; CIDR and wildcards work) the key may be used from. Keep it
  as tight as `CLIENT_NETS` or tighter: it's what stops a stolen client key working from elsewhere.
- `--as alice` names the person in the logs, the announcements and the certificate (default `client`; up to 32
  characters, a lower case letter first, then lower case letters, digits, `-` and `_`).

On a Proxmox VE cluster root's `authorized_keys` is normally shared: `/root/.ssh/authorized_keys` is a link to
`/etc/pve/priv/authorized_keys`, so one line reaches every node. Check with `ls -l /root/.ssh/authorized_keys`; if
yours isn't a link, add the line on every node.

If the key has a passphrase, load it into `ssh-agent` first: `bg.sh` runs ssh in batch mode, which can't prompt.

### 5. Set up the client

`setup.sh`: its step 2 writes this file only if you don't have one yet, and its step 3 runs the `ping` below on
every node, before `install` (its step 4) turns SSH passwords off.

Put [`client/bg.sh`](client/bg.sh) somewhere on your `PATH` and write `~/.config/pvebreakglass/client`:

```sh
BG_NODES="node1 node2 node3"
BG_DOMAIN=example.org
BG_SIGN_IDENTITY=/Users/alice/.ssh/pvebreakglass
```

(Full paths in this file: `~` isn't expanded.) Then check each node answers. This also records its host key in
`~/.ssh/known_hosts`, which `bg.sh` needs, since in batch mode ssh can't ask you to accept one:

```sh
ssh -o IdentitiesOnly=yes -i ~/.ssh/pvebreakglass root@node1.example.org ping    # node1 ok, pvebreakglass 0.8.0
```

## Using the client

```sh
bg.sh sign [<code>]           # a throwaway key and a certificate for it (without <code>, asks for it)
bg.sh run <node> <cmd ...>    # run a command as root on a node in BG_NODES
bg.sh status                  # minutes left, which node connections are open, logins per node
bg.sh stop                    # close every connection, delete the key and the certificate
bg.sh dir                     # the state directory in use (BG_DIR); the key is $(bg.sh dir)/k
```

- **`sign`** pings the nodes in `BG_NODES` order and asks the first that answers. If none answers, your code isn't
  spent, and it shows what each one said. A refusal is final: it doesn't try the code on another node. It also refuses
  to spend a second code while the certificate in hand is still valid.
  - **Where the code comes from:** in a terminal, `bg.sh sign` asks for it, once a node has answered (at once with
    `BG_SIGN_VIA`); with a pipe or a file on stdin, it reads it from there; `bg.sh sign 123456` works too, but every
    local user can see an argument in `ps` until the code is used ([Limits](#limits)).
- **`run`** needs a command: there are no interactive shells through `bg.sh`. The first `run` to a node opens a
  **master connection** (SSH multiplexing, `ControlMaster`) whose own session just sleeps until the certificate
  expires; every later `run` to that node goes through it without logging in again.
- **Why one connection per node:** every new SSH login with a certificate is announced. A script that runs
  `ssh root@node ...` in a loop would post one announcement per pass and bury the ones that matter. So:
  - **Never poll as root.** Do the root work, then `bg.sh stop`. Wait for things (a service, a migration) with
    the normal Proxmox VE tools or API, not a root loop.
  - If a node's master keeps dying, `run` refuses after `BG_MAX_LOGINS` (3) new logins to it per certificate.
    `BG_FORCE=1` opens another anyway.
- **At expiry** a watcher started with each master closes it, even with a command still running through it: plan
  root work to finish before the hour is up. If your computer was asleep at expiry, it closes within 15 seconds of
  waking. The next `run` after expiry closes every master and asks you to sign again; `sign` closes them too, before
  it makes a new certificate.
- **`stop` as soon as you're done.** Until expiry, the key and the control sockets in `BG_DIR` are root on the nodes
  for anything running as your user.
- `bg.sh` uses your own ssh config (`~/.ssh/config`) only to reach the signer. The root connections ignore it
  (`-F /dev/null`): each node must be reachable as `<node>` or `<node>.<BG_DOMAIN>` on port 22, with its host key
  already in `~/.ssh/known_hosts`.

### By hand

`bg.sh` needs no agent and nothing set beyond the client config: in a terminal, with neither `BG_SESSION` nor
`CLAUDE_CODE_SESSION_ID` in the environment, it keeps its key, certificate and sockets in
`$TMPDIR/pvebreakglass-<uid>`. Several terminals at once? Give each its own `BG_DIR`, so one's `stop` doesn't close
the other's connections.

### From a coding agent (Claude Code or another)

An agent runs the same commands; you stay the one with the authenticator.

- **Its own directory per session.** With `BG_SESSION` set, or Claude Code's `CLAUDE_CODE_SESSION_ID`, which
  `bg.sh` reads by itself, and no `BG_DIR`, the default is `$TMPDIR/pbg-<uid>-<first 8 characters of the session>`,
  so parallel sessions, and you in a terminal, can't stop each other's connections. Another agent: set
  `BG_SESSION` to a per-session ID in its shell environment. Subagents share their session's ID, and so its
  certificate.
- **Commands you run inside the session** (Claude Code's `!` prefix, say) carry its ID too, so they use the
  session's directory; `BG_SESSION=` (set, empty) in front of one uses your per-user directory instead.
- **`stop` before the session ends:** a new session can't see an old one's directory. When `status` or `stop` find
  nothing in their own directory, they name your other default directories under the same `$TMPDIR`, each with the
  command to stop it. One may be another session's, still in use: stop it only once that session has ended.
- **Rules worth giving the agent** ([the agent skill](#the-agent-skill) has them all, or put them in its
  instructions):
  - Stage scripts and commands before asking you for a code: a node accepts a code only in its own
    30-second step and the one either side, so at most a minute after your app shows it.
  - Ask you for the code; never retry a used one.
  - Touch only the nodes the job needs: each node's first `run` is announced.
  - Never loop around `run`. Wait with the Proxmox VE API or other read-only tools, or inside one `run`.
  - `bg.sh stop` at the end, even when the work failed.

### The agent skill

[skills/pvebreakglass](skills/pvebreakglass/SKILL.md) is those rules as one page in the
[Agent Skills](https://agentskills.io) format: when root is the right tool, staging the work before a code is asked
for, one code and one connection per node, never polling as root, never keeping a code or a key, and always
`bg.sh stop`. A test (`tests/test_skill.py`) holds it to the code: the commands, settings and defaults it names must
be `bg.sh`'s and the signer's. It runs nothing itself, and `bg.sh` works the same without it.

In Claude Code, install it from this repository:

```
/plugin marketplace add sethkor/pvebreakglass
/plugin install pvebreakglass@pvebreakglass
```

To update it, run `/plugin marketplace update pvebreakglass`, then `claude plugin update pvebreakglass@pvebreakglass`
in a shell. For another tool that reads Agent Skills, copy the `skills/pvebreakglass` folder to where that tool looks
for them.

Installed that way it follows `main`, and an update brings whatever `main` has then: unlike a release, it has no
checksum, signed tag or attestation for you to check. It's a page of guidance with no hooks or scripts, but an agent
with root acts on it, and it may describe something your release doesn't have yet (your own `bg.sh` decides). From
0.6.0 on there are two ways to keep it at one release. For a page you've checked, copy
`skills/pvebreakglass` from a tarball you verified ([Install](#install)) into `.claude/skills/` in your project.
Adding the marketplace at the tag, `/plugin marketplace add sethkor/pvebreakglass#vX.Y.Z`
([Claude Code's form for a branch or tag](https://code.claude.com/docs/en/discover-plugins)), only keeps it at that
version: Claude Code fetches the tag from GitHub and checks no checksum, signature or attestation.

The page holds only what's true at any site. Your own details (which nodes, which read-only tools to use instead of
root, where changes are recorded) go in your project's instructions for the agent (`CLAUDE.md`, `AGENTS.md`), not in
the page. Up to 0.5.0 it was `examples/claude-skill/SKILL.md`, copied by hand into `.claude/skills/pvebreakglass/`: if
you made such a copy, move the details you added into those instructions and delete it once the plugin is installed,
or the agent has two pages that drift apart.

### Client settings

In the environment, or `KEY=VALUE` lines in `~/.config/pvebreakglass/client` (or the file `BG_CONFIG` names). The
file is read, never sourced; a setting already in the environment wins.

| Setting | Default | Meaning |
|---|---|---|
| `BG_NODES` | **required** | The nodes, space separated, as names or IPv4 addresses |
| `BG_DOMAIN` | none | Appended to each node's name: `node1` becomes `root@node1.example.org` |
| `BG_SIGN_IDENTITY` | your ssh config's choice | The key in the forced-command line |
| `BG_SIGN_VIA` | none | A relay host to ask instead of a node ([below](#a-relay-optional)) |
| `BG_KEY_TYPE` | `ecdsa-p384` | The throwaway key's type: `ecdsa-p384`, `rsa` (4096 bits), `ed25519`, `mldsa44-ed25519` or `mldsa87-p384` ([Key types](#key-types) says what each needs) |
| `BG_DIR` | `$TMPDIR/pvebreakglass-<uid>`; with a session `$TMPDIR/pbg-<uid>-<session>` | Where the key, certificate and sockets live; mode 700, yours; at most 80 bytes, and short enough for `<BG_DIR>/<node>` plus 17 to fit a socket path (103 bytes on macOS, 107 on Linux), which `run` checks |
| `BG_SESSION` | `CLAUDE_CODE_SESSION_ID` if set, else none | An agent session's ID; not needed by hand; its first 8 characters (letters, digits, `-`, `_`) give the session its own default `BG_DIR`; set and empty, no session (environment only) |
| `BG_MAX_LOGINS` | `3` | New root logins per node per certificate before `run` refuses |
| `BG_FORCE` | unset | `1` lets `run` go past `BG_MAX_LOGINS` (environment only) |

### A relay (optional)

Instead of a key per client in root's `authorized_keys`, a host you already trust can ask on the clients' behalf.
Its key's line uses `--relay` instead of `--as`:

```
restrict,from="198.51.100.5",command="/usr/local/sbin/pvebreakglass sign --relay" ecdsa-sha2-nistp384 AAAA... relay
```

The relay runs `ssh root@<node> "by=<name>@<client address> sign <code> <key type> <key>"` and passes the
certificate back; on the client, `BG_SIGN_VIA=<relay>` makes `bg.sh` run `ssh <relay> sign <code> <key type> <key>`
instead of asking a node. The key type is the one in the client's public key: `ecdsa-sha2-nistp384`, unless the client
sets `BG_KEY_TYPE`, and `ssh-ed25519` from a client older than 0.8.0. A relay that only passes on `ssh-ed25519` needs
changing before its clients move to 0.8.0; or set `BG_KEY_TYPE=ed25519` on a 0.8.0 client until the relay is changed.

The node trusts `by=` as given (the relay saw the client's real address), so a relay key must be pinned to the relay
with `from=`, and `by=` is refused from any key without `--relay`. The certificate is still tied to the client's
address, and the client still logs in to the nodes directly. This repo doesn't ship a relay: it's a few lines of forced
command on the relay host. What a taken-over relay could do is in the [threat model](#threat-model).

## Configuration

`/etc/pvebreakglass/config` on each node ([`examples/config`](examples/config) is a commented one): `KEY=VALUE`
lines, `#` comments, optional quotes. It must be owned by root and writable by root only, and an unknown key is
refused, so a typo can't silently leave a default in place.
`PVEBREAKGLASS_CONFIG=<file>` points `enrol`, `install`, `status` and `watch-root` at another file; `sign` always
reads `/etc/pvebreakglass/config`, so nothing a client sends can change it.

| Setting | Default | Meaning |
|---|---|---|
| `CLIENT_NETS` | **required** | Networks clients may ask from, comma or space separated (`192.0.2.0/24, 2001:db8::/48`). There is no default, and `0.0.0.0/0` or `::/0` is refused: which networks may ask for root is your decision |
| `CERT_MINUTES` | `60` | How long a certificate works, 1 to 1440 minutes. It also starts 5 minutes back, for clock differences |
| `MAX_FAILS` | `5` | Wrong codes within `FAIL_WINDOW` that lock everyone out (1 to 100) |
| `FAIL_WINDOW` | `900` | That window, in seconds (60 to 86400) |
| `NOTIFY_WEBHOOK_FILE` | none | A file (absolute path) holding a webhook URL. Keep it root-only: such URLs are usually secrets. Each event is POSTed as `{"text": "..."}`, which Slack, Mattermost and Rocket.Chat incoming webhooks accept. Needs `curl` |
| `NOTIFY_COMMAND` | none | A command run as root with the message on stdin: mail, ntfy, Matrix, anything. It starts with an absolute path and is split into words like a shell would, but no shell runs it |
| `ROOT_KEY_ONLY` | `1` | `1`: `install` makes root SSH key-or-certificate only and turns SSH passwords off for **every account** ([details](#what-install-changes-on-a-node)). `0`: `install` removes that drop-in and leaves it to you |
| `KEY_ID_PREFIX` | `pvebreakglass` | The start of each certificate's key ID; the login watcher matches it. Letters, digits, `.`, `_`, `-` |
| `TOTP_ISSUER` | `pvebreakglass` | The name your authenticator app shows for the entry |
| `PRIV_DIR` | `/etc/pve/priv/pvebreakglass` | The CA, the authenticator secret and the shared code state. Keep it under `/etc/pve/priv`: root-only and shared by every node |
| `STATE_DIR` | `/var/lib/pvebreakglass` | This node's own copy of the code state (what counts when there's no quorum), and the login watcher's place in the journal. If it can't be written, this node refuses every code |
| `LOCK_FILE` | `/run/pvebreakglass/sign.lock` | Serialises code checks on this node. Its directory must be root's own, mode 700 (made if missing), so no other user can open it. A `sign` or `check-code` waits at most 20 s for it, then refuses without using the code |
| `SSHD_DIR` | `/etc/ssh` | **Tests only:** where `install` writes sshd's files. Leave it on a real node |
| `UNIT_DIR` | `/etc/systemd/system` | **Tests only:** where `install` writes the watcher's unit. Leave it on a real node |

With neither notification set, events are only logged.

### Key types

There are three keys: the cluster's **CA**, the **throwaway key** `bg.sh` makes for each certificate, and the
**client key** in root's `authorized_keys`, which only asks. The last is an ordinary SSH key of any type your sshd
accepts. For the other two, pvebreakglass takes these types and no others. The names in the first column are the ones
`ssh-keygen -t` uses for the ML-DSA types; in a key, OpenSSH puts `ssh-` before them:

| Type (`--ca-type`, `BG_KEY_TYPE`) | Key | OpenSSH's name in a public key, then in a certificate | OpenSSH needed |
|---|---|---|---|
| `rsa` | RSA; made with 4096 bits, taken from 3072 up | `ssh-rsa`, `ssh-rsa-cert-v01@openssh.com` | Any that Proxmox VE 8 or 9 ships |
| `ecdsa-p384` | ECDSA on P-384 | `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp384-cert-v01@openssh.com` | Any that Proxmox VE 8 or 9 ships |
| `ed25519` | Ed25519 | `ssh-ed25519`, `ssh-ed25519-cert-v01@openssh.com` | Any that Proxmox VE 8 or 9 ships |
| `mldsa44-ed25519` | ML-DSA-44 and Ed25519 together | `ssh-mldsa44-ed25519`, `ssh-mldsa44-ed25519-cert` | 10.6; as a CA 10.6p2 |
| `mldsa87-p384` | ML-DSA-87 and ECDSA P-384 together | `ssh-mldsa87-p384`, `ssh-mldsa87-p384-cert` | 10.7 |

Proxmox VE 9 is built on Debian 13, whose OpenSSH is 10.0: it takes the first three. Some OpenSSH releases before 10.6
make an experimental form of `mldsa44-ed25519`, named `ssh-mldsa44-ed25519@openssh.com`. It isn't the same type:
`install`, `sign` and `bg.sh` refuse it.

pvebreakglass checks a key's layout itself, and CI checks that against real ML-DSA keys from OpenSSH 10.7 ([Tested
with](#tested-with)). If a later release changed the layout, its keys would be refused safely: `install` removes the CA
it just made and changes nothing else, and `sign` refuses before the code is spent.

**Which to choose.** NIST's [Cryptographic Transitions page](https://csrc.nist.gov/projects/crypto-transitions), read on
31 December 2026, says:

> **Now:** elliptic-curve cryptography on curves smaller than 384 bits, including P-256 and Ed25519, is deprecated. NIST
> recommends migrating off these curves now. [...]
>
> **After December 31, 2027:** those elliptic curves are disallowed. [...]
>
> **After December 31, 2028:** other quantum-vulnerable public-key algorithms, such as RSA and elliptic-curve
> cryptography on P-384 and larger curves, are deprecated.
>
> **After December 31, 2032:** quantum-vulnerable public-key algorithms are planned to be generally disallowed.

That page dates from December 2026 and is newer than the draft of NIST IR 8547 (November 2024), whose later dates
(2030 and 2035) it brings forward. NIST can change the page after that reading: check it before you plan by these
dates. So RSA and P-384 are stopgaps, and Ed25519 is the first to go.

The two ML-DSA types are hybrids: a signature holds only if both halves do, so they stand as long as either half
does. The CA matters most, since it has no expiry and signs root's certificates; a throwaway key is worth an attacker's
time only while its certificate lasts.

- **CA:** `install --create-ca` makes `rsa`, or the `--ca-type` you give. `mldsa87-p384` or `mldsa44-ed25519` is
  better once every node's sshd takes it. An upgrade never changes a cluster's CA, so **one made before 0.7.0 is still
  Ed25519 until you replace it: do that by the end of 2027** ([Rotate the CA](#rotate-the-ca)). `CA type` in
  `pvebreakglass status` shows which type yours is.
- **Throwaway key:** `bg.sh` makes `ecdsa-p384`, or the `BG_KEY_TYPE` you set (up to 0.7.0 it made `ed25519`). Every
  type but `ed25519` needs 0.7.0 or later on every node, and a relay that passes it on.

**What refuses a type that won't work.** `install` asks this node's sshd which CA signatures it accepts for root
(`CASignatureAlgorithms`, from each address it checks) before it makes a CA or trusts one, and changes nothing if the
CA's type isn't among them. sshd wouldn't only refuse that CA's certificates: a line of a type it doesn't know can
stop it reading the lines after it. `sign` asks the signing node's sshd the same about a throwaway key that isn't
Ed25519 (`PubkeyAcceptedAlgorithms`) before it spends the code. That question names the client's address, never its
key. It can't ask the other nodes, so keep them on one OpenSSH release.

### Node commands

```sh
pvebreakglass install [--create-ca [--ca-type TYPE]]
                                         # set this node up (the CA only with --create-ca, on one node, once)
pvebreakglass install --new-ca [--ca-type TYPE]
                                         # rotate the CA: make a second one, trusted beside the first
pvebreakglass install --sign-with new|old    # which of the two signs
pvebreakglass install --drop-ca          # keep only the one that signs
pvebreakglass enrol                      # a new authenticator secret, as root in a terminal ("enroll" works too)
pvebreakglass status                     # what's set up here, and the code state: last use, wrong codes, lockout
pvebreakglass watch-root                 # the login watcher (its systemd unit runs it)
pvebreakglass sign [--as NAME|--relay]   # only as a forced command
pvebreakglass check-code WHAT            # spend a code on another action of yours (below)
pvebreakglass --help
```

All but `sign` and `--help` must run as root.

### Other actions that need the code

Your own tooling can make another root action need the break-glass code (say, accepting a change your deploy
refused) without a second copy of the code check:

```sh
printf '%s\n' "$code" | pvebreakglass check-code "deploy override" && do_the_override
```

`check-code` reads the code from stdin (never the command line, which every local user can see) and checks it exactly
as `sign` does, with the same secret, state and lock: a code works once across `sign` and every `check-code`, and one
lockout covers them all. It exits 0 and prints nothing when the code is accepted; 2 when the code itself is refused
(wrong, already used, or during a lockout); and 1 for anything else (bad input, no secret, the lock held too long, a
node that can't save its code state, whatever the code, a broken config), each with the reason on stderr. It refuses
to read the code from a terminal. A wrong code and a lockout are announced as for `sign`, with `WHAT` in the text and
`root` as `<who>`; an accepted one is only logged (`event=accepted`), since your tool announces what it does. `WHAT`
is up to 64 letters, digits, spaces and `_()-` (no `.`, `:` or `/`, so it can't be a link), starting with a letter and
never with 3 digits in a row, so a code passed by mistake as `WHAT` is refused and never logged. `check-code` always
reads `/etc/pvebreakglass/config`, like `sign`: `PVEBREAKGLASS_CONFIG` is ignored, so a caller's environment can't
point the check at another secret.

## What install changes on a node

`pvebreakglass install` writes, on that node:

| File | What |
|---|---|
| `/etc/pve/priv/pvebreakglass/ca`, `ca.pub` | The SSH CA (RSA of 4096 bits unless `--ca-type` says otherwise, no passphrase, no expiry). Only with `--create-ca`, on one node: pmxcfs shares it with the rest |
| `/etc/pve/priv/pvebreakglass/ca-new`, `ca-new.pub`, `ca-signs-with` | Only while the CA is [rotated with an overlap](#with-an-overlap): the second CA, and which one signs |
| `/etc/ssh/pvebreakglass-ca.pub` | A copy of the CA's public key; of both CAs' during a rotation with an overlap |
| `/etc/ssh/sshd_config.d/pvebreakglass-ca.conf` | `TrustedUserCAKeys /etc/ssh/pvebreakglass-ca.pub`: sshd accepts this CA's certificates |
| `/etc/ssh/sshd_config.d/00-pvebreakglass-key-only.conf` | With `ROOT_KEY_ONLY=1` only: `PermitRootLogin prohibit-password`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no` |
| `/etc/systemd/system/pvebreakglass-watch-root.service` | The login watcher, enabled and (re)started |
| `/var/lib/pvebreakglass/` | This node's code state and the login watcher's place in the journal (mode 700) |

`enrol` later adds `/etc/pve/priv/pvebreakglass/totp` (the secret) and `totp-state`, and each node writes its own
`/var/lib/pvebreakglass/totp-state` as codes are checked there.

**The key-only drop-in affects every account, not just root.** sshd keeps the first value it reads for these
settings, and Debian reads `sshd_config.d/` before the rest of `sshd_config`, so this file wins over whatever is set
further down. After `install`, no one can log in to the node over SSH with a password. Logging in to the Proxmox VE
web UI isn't SSH and is unaffected. Check no one relies on SSH passwords before you install, or set
`ROOT_KEY_ONLY=0`.

**It won't widen root access.** If root login is stricter than `prohibit-password` now for any address it checks
(`PermitRootLogin no` or `forced-commands-only`, say with `prohibit-password` only in a `Match Address` block),
`install` refuses and changes nothing. Then set `ROOT_KEY_ONLY=0` and allow root key logins where break-glass needs
them yourself. With `0`, `install` still checks that root may log in by key from every checked address, since a
certificate carries no forced command and would otherwise be refused.

**It checks before and after, and rolls back.** It refuses a CA of a type this node's sshd wouldn't take
([Key types](#key-types)) before it changes anything. sshd's files are rewritten only if one differs. `install` then
runs `sshd -t`, reads sshd's effective settings for root (`sshd -T`) from loopback, one address in each `CLIENT_NETS`
network and each of the node's IPv4 addresses (so `Match Address` blocks for those count), reloads sshd and checks it
still answers. On any failure it puts the previous files back and reloads again. The login watcher's place in the
journal, which a first `install` saves before any of this, stays even then: a login made while sshd trusted the CA for
a moment is announced once the watcher runs. (On an upgrade from before 0.5.0 that fails and is run again later, logins
the old watcher announced in between are announced a second time.) A reload keeps existing sessions, and root's
`authorized_keys` is never touched, so normal key logins keep working whatever happens. Running `install` again is safe;
it changes only what differs.

## Removing it

On every node, as root:

```sh
systemctl disable --now pvebreakglass-watch-root.service
rm /etc/systemd/system/pvebreakglass-watch-root.service
systemctl daemon-reload
rm /etc/ssh/sshd_config.d/pvebreakglass-ca.conf /etc/ssh/pvebreakglass-ca.pub
sshd -t && systemctl reload ssh
rm -r /usr/local/sbin/pvebreakglass /etc/pvebreakglass /var/lib/pvebreakglass
```

The key-only drop-in, `/etc/ssh/sshd_config.d/00-pvebreakglass-key-only.conf`, stays: removing it hands SSH
passwords (root's included, with Proxmox VE's stock `PermitRootLogin yes`) back to whatever `sshd_config` says.
Delete it, then `sshd -t && systemctl reload ssh`, only if that's what you want.

Then, once for the cluster: delete the `pvebreakglass sign` lines from root's `authorized_keys`, and
`rm -r /etc/pve/priv/pvebreakglass` (needs quorum). Delete the entry from your authenticator.

## Notifications and audit

Each announcement reads `<icon> pvebreakglass (<node>): <who>: <what>`, where `<who>` is `<name>@<address>` for a
request, `root` for `check-code`, `sshd` for a login and `enrol` for an enrolment. Announced:

- a root certificate issued: valid until, the address it's tied to, its serial, and a reminder while the CA is being
  [rotated with an overlap](#with-an-overlap)
- a wrong or reused code, with the count (`2/5`), and the lockout when the count reaches `MAX_FAILS`, for `sign`
  and `check-code` alike
- every login made with a certificate (by the watcher), one made while the watcher was stopped or restarting included:
  it's announced when the watcher is back, with its time
- an authenticator enrolled or replaced
- a signing failure, and a correct code refused because the node can't save its code state
- the login watcher losing its place in the journal, so that it may have missed logins

Not announced, only logged: refusals before a code is checked (bad input, an address outside `CLIENT_NETS`, for `ping`
too, no CA or secret) and every request refused during a lockout (those don't count as wrong codes either).

Announcements are **detective, not a gate**: if the webhook or command fails, in any way, that's logged and the
certificate is still issued. The certificate is handed over only after the announcement was tried, so a client can't
take one and hang up before it. A failed announcement isn't sent again. In webhook posts, `<`, `>`, `&` and backticks
are escaped, so text a caller chose can't add mentions or formatting.

Where to look on a node:

- `journalctl -t pvebreakglass`: one line per event (`event=run`, `refused`, `notify`, `accepted`, with `from=` and
  `by=`). In what a client sent, every run of digits is masked but in a key type and a well-formed public key, so a
  code never reaches the journal, even mistyped, quoted or typed with a space.
- sshd's own line for each login with a certificate, with its key ID `pvebreakglass:<name>@<address>:<serial>`
  (the serial is the Unix time it was issued). Logged by root, anchored and for `root` only, so a crafted user
  name doesn't match; the line ends with the signing CA's fingerprint, which should be the one
  `pvebreakglass status` shows (one of the two, during a rotation):

  ```sh
  journalctl _UID=0 _COMM=sshd-session _COMM=sshd -o cat | grep '^Accepted publickey for root from .* ID pvebreakglass:'
  ```

- `pvebreakglass status`: last code used, wrong codes in the window, lockout.

**Why a polling loop floods:** the watcher announces every new SSH authentication with a certificate. A connection
reused through `bg.sh run` authenticates once, so it's one announcement; a loop of plain `ssh root@node` is one per
pass.

## Operations

### Rotate the CA

There's no revocation list: rotating the CA is the only way to kill a certificate before it expires. There are two ways,
and both need quorum:

- **[With an overlap](#with-an-overlap)**, to move to another [key type](#key-types), as every Ed25519 CA (the only
  type before 0.7.0) should by the end of 2027, or as routine: every node trusts the old and the new CA until you've
  seen the new one work, so break-glass is never without a way in.
- **[At once](#at-once)**, when the old CA key may be in someone else's hands: a node that held `/etc/pve/priv` has left
  the cluster or been reinstalled, a compromise is suspected, or the CA file is lost. An overlap would keep the
  old key good for root.

#### With an overlap

Every node needs 0.7.0 or later ([Upgrading](#upgrading)): an older release trusts and signs with the old CA only.

1. **Have another way in on each node** until you're done, and try it: its console with root's password, or the web UI's
   Shell.
2. **Check the type.** `pvebreakglass status` on **every** node must list the new CA's type in `CA types sshd takes`.
3. **Make the new CA**, on one node: `pvebreakglass install --new-ca` (`--ca-type TYPE` for another type than `rsa`).
   The old one still signs.
4. **Trust both on every node:** `pvebreakglass install` on every other node. Then `pvebreakglass status` on each must
   say `sshd trust: this CA and the second`, with the same two fingerprints everywhere. Don't go on while a node is
   missing: once the new CA signs, that node takes no new certificate.
5. **Sign with the new one**, on one node: `pvebreakglass install --sign-with new`. It counts for every node at once,
   but it asks only its own node's sshd whether it trusts the new CA: no node can read another's sshd files, so step 4's
   check is yours to make, and the command says so. `--sign-with old` goes back.
6. **Prove it on every node:** `bg.sh stop`, `bg.sh sign`, then `bg.sh run <node> true` for each node. sshd's line for
   the login ends with the new CA's fingerprint.
7. **Drop the old one:** `pvebreakglass install --drop-ca` on one node, which deletes the CA that doesn't sign, then
   `pvebreakglass install` on every other node, straight away: each trusts the old CA until its own `install`.
   `pvebreakglass status` on each must say `sshd trust: this CA`, with no second CA.

To give up before step 5 (or after `--sign-with old`), run step 7: it's then the new CA that is deleted. If a step
fails or is cut off, run it again. If `--new-ca` then says the CA is there already, plain `pvebreakglass install`
finishes that step.

#### At once

1. If the new CA is to be of another type than `rsa`, check first that `pvebreakglass status` on **every** node lists
   that type in `CA types sshd takes`: `install` asks only its own node's sshd, and a node that refuses the new CA is
   left trusting only the old one, which no longer signs.
2. On one node:

   ```sh
   cd /etc/pve/priv/pvebreakglass && rm -f ca-new ca-new.pub ca-signs-with && mv ca ca.old && mv ca.pub ca.pub.old
   pvebreakglass install --create-ca    # --ca-type TYPE for another type than rsa
   ```

   (The `rm` is for a rotation with an overlap that was under way: its new CA key was in the same place.) If it refuses
   the type, nothing was made: give one the node takes, or move the two files back.

3. On every other node: `pvebreakglass install`. A node that's down keeps trusting the old CA until you do this on
   it.
4. Check `pvebreakglass status` shows the same CA fingerprint on every node, then delete `ca.old` and `ca.pub.old`.

### Re-enrol (a lost phone, a leaked secret, someone leaving)

Run `pvebreakglass enrol` again in a node's web Shell and type `replace`. The old secret stops working at once on
every node, and enrolling clears the wrong-code count everywhere. Re-enrol whenever the secret may have leaked,
someone who could generate codes shouldn't any more, or a node that held `/etc/pve/priv` leaves the cluster.

This doesn't touch the web UI's own second factor ([Quick start, step 6](#6-protect-the-web-ui-login-too-recommended)).
If that was on the same phone, log in with a recovery key, then under **Datacenter → Permissions → Two Factor** remove
the old TOTP entry and add a new one. Replace the recovery keys too if they may have leaked or are running out.

### Add or remove a node

- **Add:** once it has joined the cluster it already sees the CA, the secret and the shared `authorized_keys`. Run
  `./setup.sh --domain example.org --config my-config --webhook my-webhook node4` with only the new node, which still
  takes root's password: it uses the cluster's CA (and refuses if the node hasn't joined yet, since it would find
  none). Give `--webhook` whenever the config sets `NOTIFY_WEBHOOK_FILE`: each node has its own copy of that file, and
  without it the new node only logs its certificates and logins, never announces them. Or by hand: copy the script,
  the config and the webhook file to it and run `pvebreakglass install`. Then add it to `BG_NODES` on the clients.
- **Remove:** take it out of `BG_NODES`. Its disks hold a copy of `/etc/pve/priv`, so rotate the CA [at once](#at-once),
  re-enrol, and wipe them.

### Add or remove a client

- **Add:** a new key and its `authorized_keys` line (`setup.sh --key`, or by hand as in
  [Manual setup, step 4](#4-give-a-client-its-key)); widen `CLIENT_NETS` on every node if it connects from a new
  network.
- **Remove:** delete its line from root's `authorized_keys`. A certificate it already holds keeps working until it
  expires (at most `CERT_MINUTES`); [rotate the CA](#rotate-the-ca) to cut that short.

### Without quorum

Break-glass is for bad days, so signing doesn't need quorum. Without it `/etc/pve` is read-only, but the CA and the
secret can still be read, and the code state is kept per node: every check merges the shared copy with the node's
own (the later last-used code, the union of wrong codes). The cost is in [Limits](#limits). Enrolling, creating or
rotating the CA, and removing `/etc/pve/priv/pvebreakglass` all write to `/etc/pve`, so they need quorum.

So does a web UI login with a second factor, by code or recovery key, and `pveum user tfa unlock` or `delete`. Without
quorum, use `bg.sh`, or a node's own console with root's password.

## Security model

### What is checked, in order

1. **Shape:** a 6-digit code and a public key of one of the [types it takes](#key-types), nothing else. The key is
   decoded: the type inside must be the one named, every field the length that type has, with nothing after them. An
   RSA key must have at least 3072 bits, and a P-384 point must be on the curve. The signer checks all this itself:
   OpenSSH doesn't read the key until the code is accepted. For a type other than Ed25519, this node's sshd must accept
   its certificates (checked after step 2).
2. **Address:** the client's address (the SSH connection's, or a relay's `by=`) must be inside `CLIENT_NETS`. `ping`
   checks this too, so a client finds out before it spends a code.
3. **Lockout:** with `MAX_FAILS` wrong codes in the last `FAIL_WINDOW` seconds, everything is refused, a correct
   code too, without being counted or announced. The lockout ends when the oldest of those wrong codes leaves the
   window; one more wrong code after that locks it again.
4. **Code**, under a lock: it must match the current 30-second step or the one either side, **and** be later than
   the last code used. So a code works once, and an older one never works after it. A wrong code is recorded and
   announced; a right one clears the wrong-code list on every node (without quorum, only on the node that took it, and
   not a newer wrong code that only another node knew of). Both are recorded under the lock and before any announcement,
   which is sent once the lock is released. A node that can't record them refuses a right code too.
5. **Certificate:** `ssh-keygen -s` with principal `root`, valid from 5 minutes ago to `CERT_MINUTES` ahead, options
   cleared then `permit-pty` only (no port, agent or X11 forwarding, no `~/.ssh/rc`), `source-address=<client>/32`
   (`/128` for IPv6), key ID `pvebreakglass:<name>@<address>:<serial>`.

`check-code` runs step 1 for the code alone (6 digits, on stdin), then steps 3 and 4; it has no address of its
own to check, so whatever calls it decides who may ask.

### Threat model

| Who has | Can | Can't, because |
|---|---|---|
| A code only | Nothing alone, unless a tool of yours gates an action with `check-code` and takes codes from them: then that action, once. Whoever can reach such a tool can also send wrong codes to it and lock out `sign` (break-glass itself) for the whole `FAIL_WINDOW`, renewably, each announced, or spend a code first so yours is refused as reused: expose a `check-code` caller only to those you'd give a client key | Needs a client key in root's `authorized_keys` (with `from=`) and an address in `CLIENT_NETS`; a code works once, within about 90 seconds |
| A client key, no code | Lock everyone out by sending wrong codes (`MAX_FAILS` in `FAIL_WINDOW`, renewable: one more wrong code each time the oldest leaves the window); every counted wrong code is announced | Get a certificate without a code |
| A certificate and its key | Root on **every** node that trusts the CA until it expires: full root (it limits when and from where, not what); each login announced | Use it from any other address (`source-address`), forward ports or an agent, extend or re-sign it. No revocation short of rotating the CA |
| A relay, if you use one | Ask for a certificate with a code it intercepts, for its own key, from any `CLIENT_NETS` address it names (the node trusts its `by=`); use the per-node gap in [Limits](#limits); lock everyone out | Mint anything without a code: it holds no CA key and no secret, and every certificate is still announced |
| Your authenticator | Generate codes. If it also holds the web UI's entry, then with root's password as well: log in to the web UI, the next row | Use pvebreakglass's codes without a client key and a `CLIENT_NETS` address. Recovery: re-enrol from a node's web Shell (Proxmox VE login, with a recovery key if its second factor is lost too; no pvebreakglass code), which kills the old secret at once |
| The Proxmox VE `root@pam` login | A root shell from a node's web Shell, with no code and no announcement: this is the recovery path (enrolment) | Nothing pvebreakglass controls: protect the web UI with its own second factor ([Quick start, step 6](#6-protect-the-web-ui-login-too-recommended)) and keep it off untrusted networks |
| Root on any node, or a departed node's disk | Sign root certificates (the CA key) and generate codes (the secret): `/etc/pve/priv` is on every node | Nothing once the CA is rotated [at once](#at-once) **and** the authenticator re-enrolled; wipe a departed node's disks |
| An old CA's key, while the CA is [rotated with an overlap](#with-an-overlap) | Sign root certificates that every node still trusts, without a code, as before the rotation; each login is announced, and with no note, since sshd trusts that CA | Nothing on a node once `--drop-ca` and then `install` there have dropped it. So drop it as soon as the new one is proven, and don't overlap at all if the key may be out |
| A way to break the CA's algorithm (a large enough quantum computer, for RSA, P-384 or Ed25519) | Work out the CA key from its public half, which isn't secret, and sign root certificates without a code, until the CA is rotated. The same way in for a client key asks for a certificate, but still needs a code | Break a hybrid CA (`mldsa44-ed25519`, `mldsa87-p384`) by breaking one of its halves. Choose the CA's type with that in mind: [Key types](#key-types) |
| A local, non-root user on a node | Use the node's resources like any local user | Read the CA, the secret or the state, or open the code lock (all root-only); post a false "login" announcement (the watcher reads only root's sshd lines); hide a real login |
| Anyone who can reach a node's SSH port | Try logins, which sshd logs | Post a false "login" announcement with a crafted user name (the watcher matches whole lines from their start); log in, or hide a real login |

### Limits

How the code on main behaves today:

- **The lock is per node.** Two simultaneous requests to different nodes (`sign` or `check-code`) can both accept one
  code, and without quorum a code works once **per node** and the lockout counts per node. `bg.sh` asks one node only,
  so this matters only to someone who holds a client key (or a relay) and intercepts a code. A cluster-wide lock would
  cost availability exactly when break-glass is needed.
- **Full root.** A certificate limits when and from where, not what.
- **No revocation** (`RevokedKeys`) and no scheduled CA rotation: see [Rotate the CA](#rotate-the-ca).
- **Two CAs during an overlap are two keys to root.** Both are trusted on every node, so sshd is only as strong as the
  weaker: moving to a hybrid CA gains nothing until the old one is dropped on every node. Nothing ends an overlap by
  itself, but until `--drop-ca` every announcement of a certificate says that two CAs are trusted. That reminder ends
  for the whole cluster with `--drop-ca` on the first node, while every other node trusts the old CA until its own
  `install`: its key is deleted by then, so only a copy taken earlier could still sign. On a node that was missed,
  `status` says `sshd trust: a DIFFERENT key (run install)`, so check each one ([step 7](#with-an-overlap)).
  `pvebreakglass status` shows a second CA for as long as there is one, and says so if it was left over with no first
  one (`install --create-ca` and `setup.sh --create-ca` then refuse, before anything is changed). That exposure
  is the price of never being without a way in while the CA changes; rotating [at once](#at-once) has no overlap.
- **Not post-quantum unless you choose it.** A new CA is RSA and a throwaway key P-384 by default, and a CA made by
  release 0.6.0 or earlier is Ed25519: all classical, as are the client keys and the nodes' own SSH host keys unless
  you make those of a newer type. The CA is the one that lasts and that signs for root. The hybrids need OpenSSH 10.6
  or later on every node ([Key types](#key-types)).
- **Announcements can fail** without blocking anything; if one is missing, check the journal.
- **Login announcements come from sshd's journal.** The watcher reads only the lines root's sshd logs (`_UID=0`,
  `_COMM` `sshd` or `sshd-session`), and announces one only when the whole line is a certificate login for root
  (`Accepted publickey for root from ...`, matched from its start, so a crafted user name that sshd logs as
  "Invalid user ..." doesn't count). Every such login is announced; if its CA (the fingerprint at the line's end)
  isn't one this node's sshd trusts, or that can't be read, the announcement says so. The watcher keeps its place
  in the journal, so after a stop, a crash or a reboot it announces the logins it missed, late and with their time.
  It can't announce a login that has gone from the journal by then (rotated out, or a journal kept only in memory and a
  reboot), and if it's killed while announcing one it announces that one twice. If its saved place can't be used, it
  starts from now and announces that.
- **A stuck code lock refuses, it doesn't hang.** The lock file (`LOCK_FILE`) sits in a directory only root can use
  (`/run/pvebreakglass`, mode 700), so no other user can open it, and it is never replaced, so every request locks the
  same file. A `sign` or `check-code` waits at most 20 seconds for it, then refuses without using the code: try
  another node (`BG_NODES="node2 node3" bg.sh sign <code>`) and find the holder with `fuser -v
  /run/pvebreakglass/sign.lock`.
- **A code is briefly on your computer's command line.** `bg.sh` hands it to `ssh` as an argument, so other local users
  can see it in `ps` while that one request runs, and for longer if you gave it to `bg.sh sign` as an argument rather
  than when asked. Using it takes a client key as well, from an address in its `from=`, and it works once.
- **The client trusts the user it runs as.** Anything running as you can use a live certificate's key or socket. On
  a shared machine, another user can also create the default `BG_DIR` under a shared `/tmp` first, and `sign` then
  refuses it; set `BG_DIR` to a directory of your own.
- **Clocks matter:** codes allow one step either side (±30 seconds). Keep the nodes and your phone on NTP.
- **The agent skill's plugin follows `main`**, by the maintainer's choice
  ([issue 48](https://github.com/sethkor/pvebreakglass/issues/48)): a fix to the page then reaches an installed copy
  without waiting for a release. The cost is that such a copy has no checksum, signed tag or attestation, and an agent
  that holds root acts on it. It carries no hooks or scripts, the installed `bg.sh` wins over it, and every change to
  `main` is reviewed. For a copy from a release you've checked, or one kept at a tag: [The agent skill](#the-agent-skill) says how.

## Troubleshooting

**"wrong or already used code".** The code was wrong, or a code from the same or a later 30-second step was already
used: wait for the next code. If every code fails, check the node's clock (`timedatectl`) and your phone's. Each wrong
code counts towards the lockout.

**"5 wrong codes in 15 min: no codes accepted until 14:20".** Locked out. Wait until the time shown (attempts during a
lockout aren't counted, but one wrong code just after it ends starts it again), or re-enrol from a node's web
Shell, which clears the count. `pvebreakglass status` shows the state.

**"no node answered ... the code isn't spent".** `bg.sh sign` couldn't run `ping` on any node with the signing key.
The lines after it give each node's reason. If one isn't clear, try `ssh -o IdentitiesOnly=yes -i <key>
root@node1.example.org ping` yourself: an unknown host key, a wrong key, a `from=` or `CLIENT_NETS` that doesn't match
your address, or a node that's down all show up there.

**"203.0.113.7 is outside 192.0.2.0/24".** The node saw your connection come from an address not in `CLIENT_NETS`
(NAT or a VPN can change it). Fix `CLIENT_NETS` on every node, or connect from an allowed network. `ping` is refused
with this too, so `bg.sh sign` stops before it spends a code.

**"this node can't save its code state in ...".** `STATE_DIR` is full, read-only or not a directory. The node refuses
every code until it's fixed, since it couldn't tell a used one, and gives a right and a wrong one the same answer, so
nobody can use it to find the right one (the announcement says which it was); sign on another node with a new code
(`BG_NODES="node2 node3" bg.sh sign <code>`).

**"this node's sshd doesn't take certificates from a CA of type ...".** Its OpenSSH is too old for the cluster's CA, or
a `CASignatureAlgorithms` line in its config leaves the type out. Nothing was changed. The message, and
`pvebreakglass status`, list the types it takes: create the CA with one of those, or upgrade that node's OpenSSH
([Key types](#key-types)).

**"this node's sshd doesn't accept a certificate for a ... key".** The same for the throwaway key: the code isn't
spent; set `BG_KEY_TYPE` to another type.

**"usage: sign <6-digit code> ssh-ed25519 <base64 key>".** The node runs a release older than 0.7.0, which takes only
Ed25519 keys, and `bg.sh` from 0.8.0 on makes P-384 ones. The code isn't spent: sign with `BG_KEY_TYPE=ed25519`, then
upgrade the nodes ([Upgrading](#upgrading)).

**The certificate is refused at login** (`Permission denied (publickey)`):

- The login comes from a different address than the request did, for example IPv6 for one and IPv4 for the other,
  or a different route. The certificate works only from the address that asked.
- The certificate has expired (`bg.sh status`), or the CA was rotated since.
- The node isn't set up, or trusts another CA, or not yet the new one of a rotation: `pvebreakglass status` on it.
- That node's sshd doesn't accept the throwaway key's type (`BG_KEY_TYPE`): `sign` asks only the node that signs. Use
  another type.
- An RSA CA or throwaway key is smaller than that node's `RequiredRSASize`, if its sshd config raises that above the
  4096 bits made here. Neither `install` nor `sign` checks it.
- Root may not log in by key on that node (`PermitRootLogin`): run `pvebreakglass install` again, which checks.

**"couldn't log in to node1 as root" with a host-key error.** The root connections don't use your ssh config, so
the host key must be in `~/.ssh/known_hosts` under the name `bg.sh` uses (`node1.example.org`). Connect once with
the signing key ([Manual setup, step 5](#5-set-up-the-client)).

**"3 root logins to node1 already this certificate".** Its master connection keeps dying. Find out why before
`BG_FORCE=1`: each new login is announced.

**`install` says "sshd not answering after the reload".** sshd didn't answer on loopback or the node's addresses;
`install` has already put the previous files back and reloaded. Check `systemctl status ssh` and `sshd -t`.

**`install` says "PermitRootLogin is no for ...".** See [What install changes](#what-install-changes-on-a-node): it
won't widen root access. Set `ROOT_KEY_ONLY=0` and allow root key logins where you need them.

**"no authenticator enrolled" or "no CA key".** Run `pvebreakglass enrol`, or `pvebreakglass install --create-ca` on
one node.

**No announcements.** Check `journalctl -t pvebreakglass` for `webhook post` (`failed`, or `none` when the file holds no
usable URL) or `notify command failed`, and that the watcher is active (`pvebreakglass status`).

## Upgrading

From the new release, sign in with break-glass first, since root has no SSH password login or standing key left, then
run `setup.sh` with every node, bg.sh's key and no `--config`, which leaves each node's config as it is:

```sh
bg.sh sign
./setup.sh --identity "$(bg.sh dir)/k" --domain example.org node1 node2 node3
```

`bg.sh dir` needs the client from 0.3.0 on: put the new release's `client/bg.sh` in place of yours first. With an
older client, the key is `"${BG_DIR:-${TMPDIR:-/tmp}/pvebreakglass-$(id -u)}/k"`, or `k` in the `BG_DIR` your
client config sets, if it sets one. While the nodes run a release older than 0.7.0, the client from 0.8.0 on must sign
with `BG_KEY_TYPE=ed25519 bg.sh sign`.

Each of its logins is a root login with the certificate, announced like any other. By hand: copy the new release's
`bin/pvebreakglass` to every node and install it as in [Manual setup, step
1](#1-copy-the-script-and-config-to-every-node), leaving each node's `/etc/pvebreakglass/config` as it is, then run
`pvebreakglass install` (without `--create-ca`) on each node again. Either way `install` rewrites what it manages and
restarts the login watcher, which otherwise keeps running the old code until the node reboots. `pvebreakglass status`
shows the new version. Keep the nodes on the same release. Anything else a release needs is in its entry here, newest
first.

- **0.8.0:** `bg.sh` makes a P-384 throwaway key by default, not an Ed25519 one ([Key types](#key-types) says why).
  That was tested on a real cluster, the `install` fix below in CI only ([Tested with](#tested-with)). Nodes on 0.7.0
  work with it as they are; upgrading them brings that one fix. What's different, and what to do:
  - **`install` starts the login watcher however often it's run.** A sixth `install` on a node within 10 seconds used to
    fail and leave the watcher stopped, so logins there weren't announced until the next `install`.
  - **Upgrade every node to 0.7.0 or later before the client.** An older node refuses a P-384 key, though without
    spending the code. To upgrade such nodes with the new client, sign with `BG_KEY_TYPE=ed25519`.
  - **Change a relay that only passes on `ssh-ed25519` before the client too** ([A relay](#a-relay-optional)): the key
    type it's given is now `ecdsa-sha2-nistp384`.
  - **To go back,** set `BG_KEY_TYPE=ed25519`, in the client's config file or the environment. For a client that
    already sets `BG_KEY_TYPE`, nothing changes.
  - **Your CA is still the one you had:** if it's Ed25519, replace it by the end of 2027, as 0.7.0's entry says.
  - **If you check release tags,** this is the first release signed with the RSA-4096 key ([Install](#install)).
- **0.7.0:** other key types than Ed25519, for the CA and for the throwaway key ([Key types](#key-types)), a CA
  rotation [with an overlap](#with-an-overlap), and the key that signs releases after 0.7.0. Upgrading changes nothing
  for a cluster already set up: its CA is kept, sshd isn't reloaded, and `bg.sh` still makes Ed25519 keys. The upgrade
  from 0.5.0 was tested on a real cluster, and the RSA and P-384 types and the CA rotation on one Proxmox VE node. No
  cluster of several nodes has changed its CA with the new steps ([Tested with](#tested-with)).
  What's different, and what to do:
  - **Replace a CA made before 0.7.0 by the end of 2027.** It's Ed25519, which NIST disallows after that ([Key
    types](#key-types)), and no upgrade replaces it for you. `CA type` in `pvebreakglass status` shows what yours is.
    Once every node runs 0.7.0 or later, follow [With an overlap](#with-an-overlap).
  - **If you check release tags, put the new release key in a signers file of its own** once you've checked this
    release's tag: releases after 0.7.0 are signed with it, not with the key that signs this one ([Install](#install)).
  - **A new CA is RSA of 4096 bits**, not Ed25519, unless `--ca-type` says otherwise. An older release's `install`
    refuses a CA that isn't Ed25519, so going back to one after rotating means rotating again.
  - **Upgrade every node (and change a relay that only passes on `ssh-ed25519`) and the client's `bg.sh` before setting
    `BG_KEY_TYPE`**: an older node refuses the key, though without spending the code. An older `bg.sh` stops at the
    setting in its config file, and ignores it in the environment.
  - **`install` works with OpenSSH 10.4 and later**, whose `sshd -T` prints setting names in mixed case. Older releases
    fail their check there and put sshd's files back.
  - **A login during a node's first `install`, or just after it, is announced.** Before, one made until about a second
    after it could be missed.
  - **`status` has two more lines**, `CA type` and `CA types sshd takes`, and during a rotation the second CA's.
  - **Don't go back to an older release during a rotation**: its `install` trusts, and its `sign` uses, only the CA in
    `ca`, which is the old one until `--drop-ca`.
- **0.6.0:** the agent skill moved and became a Claude Code plugin ([The agent skill](#the-agent-skill)).
  `bin/pvebreakglass` and `bg.sh` behave as in 0.5.0, so upgrading the nodes changes only the version `status` and
  `ping` report; no config changes. What's different:
  - **The tarball's `examples/claude-skill/` is now `skills/pvebreakglass/`.** Anything that copies the page from the
    old path needs the new one.
  - **A copy you made by hand** into `.claude/skills/pvebreakglass/` keeps working, but gets no later fix. Replace it
    with the plugin, or with `skills/pvebreakglass` from this tarball, and move any details you added to it into
    your project's instructions for the agent.
  - **The plugin follows `main`** unless you add the marketplace at a tag
    (`/plugin marketplace add sethkor/pvebreakglass#v0.6.0`), which checks nothing: [Limits](#limits) says what
    that means.
- **0.5.0:** fixes from a full review of 0.4.0. Upgrade every node (`bin/pvebreakglass`, then `install`, as above) and
  the client (`bg.sh`); no config changes. What behaves differently:
  - **`ping` refuses an address outside `CLIENT_NETS`**, as `sign` does. A monitor that pings from another address
    now fails, and a 0.4.0 `bg.sh` there says "no node answered".
  - **A node that can't save its state refuses every code**, right or wrong, with the same message.
  - **The login watcher picks up where it stopped**, so a login during a restart or reboot is announced late, with
    its time. The first start after this upgrade has no saved position: a login made during that one restart is still
    missed, unless you upgrade straight to 0.7.0 or later. After going back to 0.4.0, delete
    `/var/lib/pvebreakglass/watch-cursor` on each node, or a later upgrade announces every login since.
  - **A right code clears the wrong codes on every node**, not only on the one that took it.
  - **`bg.sh sign` without a code asks for it**, or reads it from stdin, which keeps it out of the client's process
    list until it's sent. `bg.sh sign 123456` still works. A session that outlives a suspend is closed within 15 s of
    waking.
  - **`setup.sh` pings with the client key before `install`** turns SSH passwords off. With `--key` for another machine
    it now stops there: ping from that machine, then run it again without `--key`.
  - **Checking a release tag:** the command in [Install](#install) now refuses a PGP signature. If you installed the
    pre-push hook, install it again: it's a copy, and it now refuses a denylist with no pattern in it.
- **0.4.0:** a new node verb, `pvebreakglass check-code WHAT` ([Other actions that need the
  code](#other-actions-that-need-the-code)), so your own tooling can make another root action need the break-glass
  code, spent under `sign`'s state, lock and lockout. Upgrade every node to use it (`bin/pvebreakglass`, then
  `install`, as above); the client is unchanged. Three messages changed wording, in case anything matches them: the
  lockout refusal now reads "no codes accepted until HH:MM" (was "no certificates until") and its announcement
  "every code refused for N min" (was "all certificates refused"); a lock wait refusal names "the code lock" (was
  "the signing lock").
- **0.3.0:** for running `bg.sh` from a coding agent ([From a coding
  agent](#from-a-coding-agent-claude-code-or-another)). `client/bg.sh` gives each agent session its own state
  directory (`BG_SESSION`, or Claude Code's `CLAUDE_CODE_SESSION_ID`), adds `bg.sh dir` and names leftover state
  directories in `status` and `stop`. Run by hand it behaves as before, with two checks made exact: `BG_DIR`'s limit
  of 80 is now in bytes rather than characters (it differs only for a non-ASCII path), and `run` refuses a node whose
  control-socket path is too long instead of failing inside ssh. `examples/claude-skill/` is an example Claude Code
  skill. `bin/pvebreakglass` is unchanged apart from the version, so the nodes need nothing: upgrade the client
  (replace `bg.sh`), and the nodes only if you like.
- **0.2.0:** adds `setup.sh`, which sets up every node and a client key from one machine ([Quick start](#quick-start);
  the steps by hand are now [Manual setup](#manual-setup)). `bin/pvebreakglass` and `client/bg.sh` are unchanged
  apart from the version, so the nodes need nothing: upgrading them is optional.
- **0.1.1:** documentation only (README, CONTRIBUTING); the script is unchanged, so upgrading is optional.
- **0.1.0:** the first release.

## Tested with

Proxmox VE 9. Version 8 meets the requirements above but hasn't been tested. The tests run on Python 3.11 and 3.13
(Debian 12's and 13's). They sign with real RSA, P-384 and Ed25519 keys.

`mldsa87-p384` and `mldsa44-ed25519` are tested in CI with OpenSSH 10.7p2, built from its source on an Ubuntu 24.04
machine (`.github/workflows/openssh.yml`). For each type, `install` makes a real CA, `bg.sh` gets a certificate for a
real throwaway key of the same type and logs in to that machine's sshd as root with it, and the login is announced.
Neither type has been tested on a Proxmox VE node. `mldsa44-ed25519` was also tried by hand with OpenSSH 10.6p1's
`ssh-keygen` and sshd, where a CA of that type has to be allowed in `CASignatureAlgorithms`.

**0.8.0 on Proxmox VE 9.3,** a cluster of four nodes with an Ed25519 CA, on 1 January 2027: upgraded from 0.7.0, then
`bg.sh` with no key type set got a certificate for a P-384 key through a relay and logged in as root on every node, each
login announced. The watcher fix was tested in CI only, with the real systemd.

**0.7.0 on Proxmox VE 9.3** (OpenSSH 10.0p2), on 31 December 2026 and 1 January 2027:

- **The upgrade from 0.5.0,** with an Ed25519 CA: on one test node, to 0.7.0 and back, then on a real cluster. `install`
  left the CA as it was, and a certificate made afterwards logged in as root on every node, each login announced.
- **On the test node,** a first `install` (a login made before the watcher first started was announced), an RSA and a
  P-384 CA, and P-384, RSA and Ed25519 client keys, asked for by a script rather than `bg.sh`.
- **On the test node,** the steps in [With an overlap](#with-an-overlap), from an Ed25519 CA to an RSA one, with a login
  at each step, going back to the old CA, and giving up a rotation. The old CA's certificate stopped working after
  `--drop-ca`.

**Not tested:** changing the CA of a cluster of several nodes, and the ML-DSA types on a Proxmox VE node (this OpenSSH
doesn't take them, and `install --new-ca` refused to make such a CA).

If you run it on another setup, an issue saying whether it worked helps others.

## Related projects

- [labgate](https://github.com/sethkor/labgate): a gateway that lets an AI agent use your homelab's device APIs
  (UniFi, Home Assistant, Proxmox VE and Backup Server) without holding their credentials. pvebreakglass is the
  short-lived root part of its planned ops gateway, published on its own.
- [pvebakery](https://github.com/sethkor/pvebakery): an image pipeline for Proxmox VE, modelled on EC2 Image Builder.

## AI assistance

AI tools have helped write this repository, the code and its tests included. Every change is reviewed and tested
before it's merged.

## Sponsoring

If pvebreakglass is useful to you, you can [sponsor its development](https://github.com/sponsors/sethkor). It's a
thank-you: sponsorship buys no priority or support.

## Contributing and licence

Bugs and ideas: [CONTRIBUTING.md](CONTRIBUTING.md). Vulnerabilities, privately: [SECURITY.md](SECURITY.md).
Apache License 2.0: see [LICENSE](LICENSE).

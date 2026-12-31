#!/usr/bin/env bash
# pvebreakglass client: break-glass root on Proxmox VE nodes through one multiplexed SSH login per node.
#
#   bg.sh sign [<code>]           a throwaway key and a short-lived root certificate for it (your 6-digit code).
#                                 Without <code> it asks for it in a terminal, else reads it from stdin: an argument
#                                 is in `ps` for every local user until the code is used
#   bg.sh run <node> <cmd ...>    run a command as root on a node, through that node's master connection
#   bg.sh status                  how long the certificate has left, which masters are open, logins per node
#   bg.sh stop                    close every master, delete the key and the certificate
#   bg.sh dir                     print the state directory (BG_DIR, below), where `sign` puts the key: $(bg.sh dir)/k
#
# Settings (environment, or KEY=VALUE lines in $BG_CONFIG, default ~/.config/pvebreakglass/client; the environment
# wins):
#   BG_NODES          required: the nodes, space-separated, as ssh reaches them (node1 node2 node3)
#   BG_DOMAIN         appended to a node's name for ssh (example.org: root@node1.example.org); default none
#   BG_SIGN_IDENTITY  the key whose authorized_keys line on the nodes runs `pvebreakglass sign` (default: ssh's own
#                     choice, from your ssh config)
#   BG_SIGN_VIA       a relay host instead: `ssh <relay> sign <code> <key type> <key>` must print the certificate
#   BG_KEY_TYPE       the throwaway key's type: ecdsa-p384 (default), rsa (4096 bits), ed25519, mldsa44-ed25519 or
#                     mldsa87-p384. For any but ed25519 every node needs pvebreakglass 0.7.0 or later, and a relay must
#                     pass the type on; this computer's OpenSSH and every node's must know it
#   BG_DIR            where the key, certificate and control sockets live (default $TMPDIR/pvebreakglass-<uid>,
#                     or $TMPDIR/pbg-<uid>-<first 8 characters of the session> with a session, below): mode 700,
#                     yours; at most 80 bytes, leaving room for <BG_DIR>/<node> and ssh's 17-character
#                     suffix in a socket path (103 bytes on macOS, 107 on Linux; `run` checks)
#   BG_SESSION        environment only: an agent session's ID (default CLAUDE_CODE_SESSION_ID), whose first 8
#                     characters give the session its own default BG_DIR, so one session's `stop` can't close
#                     another's masters; a BG_DIR set anywhere wins
#   BG_MAX_LOGINS     new root logins per node per certificate before `run` refuses (default 3; BG_FORCE=1 overrides)
#
# Every certificate and every new root login is announced, so the first `run` per node opens a master and later ones
# reuse it: no new login, no new announcement. A node whose master keeps dying is refused after BG_MAX_LOGINS new
# logins, so a loop can't flood the announcements.
# Root never outlives the certificate: the master's own session is `sleep <seconds the certificate has left>` with
# no ControlPersist, so it closes at expiry once its sessions end; a watcher started with it closes it at expiry even
# with a session still running (by the wall clock, so if this computer slept through it, within 15 s of waking), and
# every `run` checks the certificate first and, once it has expired, closes every
# master (either cuts off a command still running through one: plan root work to end before expiry). Only the master
# gets the key: a `run` whose master has gone can't fall back to a login of its own; it fails instead. Until expiry
# the socket, like the key next to it, is root for anything running as you: `bg.sh stop` when done.
# Works on macOS bash 3.2 and Linux.
set -uo pipefail

die() { echo "bg: $*" >&2; exit 2; }

conf=${BG_CONFIG:-${XDG_CONFIG_HOME:-$HOME/.config}/pvebreakglass/client}
if [[ -f $conf ]]; then   # KEY=VALUE only, never sourced: a setting already in the environment wins
  while IFS= read -r line || [[ -n $line ]]; do
    [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
    [[ $line =~ ^(BG_[A-Z_]+)=(.*)$ ]] || die "$conf: not KEY=VALUE: $line"
    k=${BASH_REMATCH[1]} v=${BASH_REMATCH[2]}
    case $k in BG_NODES|BG_DOMAIN|BG_SIGN_IDENTITY|BG_SIGN_VIA|BG_KEY_TYPE|BG_DIR|BG_MAX_LOGINS) ;; *) die "$conf: unknown $k";; esac
    if [[ $v =~ ^\"(.*)\"$ || $v =~ ^\'(.*)\'$ ]]; then v=${BASH_REMATCH[1]}; fi
    declare -p "$k" >/dev/null 2>&1 || printf -v "$k" "%s" "$v"
  done < "$conf"
fi
nodes=${BG_NODES:-} node_list=()
domain=${BG_DOMAIN:-}
max_logins=${BG_MAX_LOGINS:-3}
[[ $max_logins =~ ^[1-9][0-9]*$ ]] || die "BG_MAX_LOGINS must be 1 or more"
[[ -z $domain || $domain =~ ^[A-Za-z0-9.-]+$ ]] || die "BG_DOMAIN '$domain' isn't a domain name"
tmp=${TMPDIR:-/tmp}; uid=$(id -u); base=${tmp%/}/pvebreakglass-$uid
# a set but empty BG_SESSION means no session: the per-user default even inside an agent session
if [[ -n ${BG_SESSION+set} ]]; then session=$BG_SESSION sname=BG_SESSION
else session=${CLAUDE_CODE_SESSION_ID:-} sname=CLAUDE_CODE_SESSION_ID; fi
if [[ -n ${BG_DIR:-} ]]; then dir=$BG_DIR
elif [[ -n $session ]]; then
  [[ $session =~ ^[A-Za-z0-9_-]{8} ]] || die "$sname '$session' must start with 8 letters, digits, - or _ (or set BG_DIR)"
  dir=${tmp%/}/pbg-$uid-${session:0:8}   # short: a node's socket path must fit too (node_fits)
else dir=$base; fi
bytes() { local LC_ALL=C; echo "${#1}"; }   # a socket path's limit is in bytes, not characters
(( $(bytes "$dir") <= 80 )) || die "BG_DIR '$dir' is too long for a control socket (at most 80 bytes)"

# status and stop see only their own dir: name the user's other default dirs under this TMPDIR. One may be a
# session's left behind, or another session's still running, so it's named, never touched.
others() {
  local d
  for d in "$base" "${tmp%/}/pbg-$uid"-*; do
    [[ -d $d && ! -L $d && -O $d && $d != "$dir" ]] || continue
    printf 'bg: another state dir of yours: %s; it may be a session still running: %s BG_DIR=%q %q %s\n' \
      "$d" "only once that session has ended," "$d" "$0" "$1" >&2
  done
  return 0
}

host() { if [[ -n $domain ]]; then echo "$1.$domain"; else echo "$1"; fi; }

# BG_NODES into node_list, every name checked (split without globbing). For sign, run and status: stop and dir work
# whatever it holds
read_nodes() {
  local n
  IFS=$' \t\n' read -r -d '' -a node_list <<< "$nodes" || true   # it always "fails", at the end of the input
  for n in ${node_list[@]+"${node_list[@]}"}; do
    [[ $n =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || die "BG_NODES: '$n' isn't a node name or IPv4 address"
  done
}
need_nodes() { (( ${#node_list[@]} )) || die "no nodes: set BG_NODES (in $conf or the environment)"; }
node_ok() {
  local n
  need_nodes
  for n in "${node_list[@]}"; do [[ $n == "$1" ]] && return 0; done
  die "unknown node '$1' (BG_NODES has: $nodes)"
}
# ssh first binds its control socket as <ControlPath>.<16 random characters>, and a socket path is at most 103 bytes
# on macOS (107 on Linux): refuse here rather than have the master fail with ssh's own error
node_fits() {
  local max=107
  [[ $(uname -s) == Darwin ]] && max=103
  (( $(bytes "$dir") + 1 + $(bytes "$1") + 17 <= max )) ||
    die "node name '$1' is too long for a control socket under '$dir' (set a shorter BG_DIR)"
}

# The state directory: made private here, or, if it's already there, ours, not a link, and private. A shared /tmp
# would otherwise let another user plant it.
own_dir() {
  if mkdir -m 700 "$dir" 2>/dev/null; then return 0; fi
  check_dir
  chmod 700 "$dir" || die "can't chmod $dir"
}
# run and status use what's in it: only if it's ours, not a link, and no one else can read or write it
check_dir() {
  [[ -d $dir && ! -L $dir && -O $dir ]] || die "$dir isn't a directory of your own: set BG_DIR"
  local mode
  mode=$(stat -c %a "$dir" 2>/dev/null || stat -f %Lp "$dir" 2>/dev/null) || die "can't stat $dir"   # GNU, then BSD
  [[ $mode =~ [0-7]00$ ]] || die "$dir is open to others (mode $mode): chmod 700 it if it's yours alone, or set BG_DIR"
}

cert_end() {   # prints when k-cert.pub expires (Unix time); 1 if missing, unreadable, open-ended or expired
  # (only the end is checked: the signer starts it a few minutes back, so it's never not-yet-valid)
  local line to end
  [[ -s $dir/k-cert.pub ]] || return 1
  line=$(ssh-keygen -L -f "$dir/k-cert.pub" 2>/dev/null | sed -n '/Valid:/p') || return 1
  to=${line##* to }   # local time, e.g. 2030-01-02T12:11:01 ("forever" fails to parse: the signer never issues one)
  end=$(date -j -f %Y-%m-%dT%H:%M:%S "$to" +%s 2>/dev/null || date -d "$to" +%s 2>/dev/null) || return 1
  (( end > $(date +%s) )) || return 1
  echo "$end"
}
cert_left() { local end; end=$(cert_end) && echo $((end - $(date +%s))); }   # the seconds until then
cert_valid() { cert_left >/dev/null; }

opts() {   # ssh options for node $1's root master, without the key; -F /dev/null keeps your ssh config out
  printf '%s\n' -F /dev/null -o IdentityFile=none -o IdentitiesOnly=yes -o BatchMode=yes \
    -o "ControlPath=$dir/$1" -o ServerAliveInterval=30 -o ConnectTimeout=15
}

sign_ssh() {   # ssh to the signer: your own ssh config, plus the signing key if one is named
  local o=(-n -o BatchMode=yes -o ConnectTimeout=10)
  [[ -z ${BG_SIGN_IDENTITY:-} ]] || o+=(-o IdentitiesOnly=yes -i "$BG_SIGN_IDENTITY")
  # shellcheck disable=SC2029  # expanded here on purpose: the signer gets the code and the public key
  ssh "${o[@]}" "$@"
}

close_masters() {   # closes every open master (each socket in $dir is named after its node); harmless when none is
  local f node o l
  for f in "$dir"/*; do
    [[ -S $f ]] || continue
    node=${f##*/}
    o=(); while IFS= read -r l; do o+=("$l"); done < <(opts "$node")
    ssh "${o[@]}" -O exit "root@$(host "$node")" 2>/dev/null
  done
}

# Closes the master of node $1 at the Unix time $2 even if a session through it still runs, by the wall clock: sleep's
# own clock stops while the computer is asleep, so one long sleep would end late by the time slept
watch() {
  local t
  while t=$(($2 - $(date +%s))); (( t > 0 )); do sleep $((t < 15 ? t : 15)); done
  ssh "${o[@]}" -O exit "root@$(host "$1")"
}
stop_watchers() {   # node $1's, or all; only while it's still a watcher: a pid can be reused after a reboot
  local f p me=${0##*/}
  for f in "$dir"/watch-${1:-*}; do
    [[ -s $f ]] || continue
    p=$(cat "$f")
    [[ $(ps -p "$p" -o command= 2>/dev/null) == *"$me run"* ]] && kill "$p" 2>/dev/null
  done
}

cmd=${1:-}; shift || true
case $cmd in sign|run|status) read_nodes;; esac
case $cmd in
  sign)
    code=${1:-}
    if (( ! $# )) && [[ ! -t 0 ]]; then IFS= read -r -t 60 code || true; fi   # not for ever, on a silent pipe
    if (( $# )) || [[ ! -t 0 ]]; then
      [[ $code =~ ^[0-9]{6}$ ]] || die "usage: bg.sh sign [<6-digit code>] (without it: asked for, or read from stdin)"
    fi
    need_nodes
    type=${BG_KEY_TYPE:-ecdsa-p384}
    case $type in
      rsa) make=(-t rsa -b 4096) word=ssh-rsa;;
      ecdsa-p384) make=(-t ecdsa -b 384) word=ecdsa-sha2-nistp384;;
      ed25519|mldsa44-ed25519|mldsa87-p384) make=(-t "$type") word=ssh-$type;;
      *) die "BG_KEY_TYPE '$type': ecdsa-p384, rsa, ed25519, mldsa44-ed25519 or mldsa87-p384";;
    esac
    [[ ${BG_SIGN_VIA:-} != -* ]] || die "BG_SIGN_VIA '$BG_SIGN_VIA' isn't a host"
    own_dir   # first: a directory someone else planted in a shared /tmp says so, rather than look like a valid cert
    if cert_valid; then die "a valid certificate is already in $dir (bg.sh status); don't spend another code"; fi
    # an expired certificate's masters and watchers go first: left open, one would be reused by the next run, uncounted
    stop_watchers
    close_masters
    rm -f "$dir/k" "$dir/k.pub" "$dir/k-cert.pub" "$dir"/logins-* "$dir"/master-*.err "$dir"/watch-*
    signer="" why=""
    if [[ -z ${BG_SIGN_VIA:-} ]]; then
      # a node that answers first: if none does, no code is spent. Its refusal is final (not tried on another)
      for n in "${node_list[@]}"; do
        if out=$(sign_ssh "root@$(host "$n")" ping 2>&1); then signer=$n; break; fi
        why+=$'\n'"  $n: $(tail -n 1 <<< "$out")"
      done
      [[ -n $signer ]] || die "no node answered a ping with the signing key; the code isn't spent$why"
    fi
    ssh-keygen -q "${make[@]}" -N '' -C break-glass -f "$dir/k" \
      || die "ssh-keygen can't make a $type key here; no code was sent"
    read -r ktype kb64 _ < "$dir/k.pub"
    # OpenSSH before 10.6 may make an experimental mldsa44-ed25519, ssh-mldsa44-ed25519@openssh.com: nodes refuse it
    [[ $ktype == "$word" ]] || die "ssh-keygen can't make a $word key here (it made $ktype); no code was sent"
    if [[ -z $code ]]; then   # a terminal: asked for only now, so it's as fresh as it can be
      read -rs -p "6-digit code: " code; echo >&2
      [[ $code =~ ^[0-9]{6}$ ]] || die "the code is 6 digits; nothing was sent"
    fi
    if [[ -n ${BG_SIGN_VIA:-} ]]; then
      sign_ssh "$BG_SIGN_VIA" sign "$code" "$ktype" "$kb64" > "$dir/k-cert.pub"
    else
      sign_ssh "root@$(host "$signer")" sign "$code" "$ktype" "$kb64" > "$dir/k-cert.pub"
    fi
    cert_valid || { rm -f "$dir/k-cert.pub"; die "no valid certificate came back: the signer's reason is above. \
A wrong or used code: wait for the next one. A refused key type ($word): set BG_KEY_TYPE"; }
    ssh-keygen -L -f "$dir/k-cert.pub" | sed -n '/Valid:/s/^ */bg: certificate /p'
    ;;
  run)
    node=${1:-}; [[ -n $node ]] || die "usage: bg.sh run <node> <command ...>"; node_ok "$node"; node_fits "$node"; shift
    (( $# )) || die "usage: bg.sh run <node> <command ...> (no interactive shells: give the command)"
    [[ -e $dir ]] || die "no key in $dir: bg.sh sign <code> first"
    check_dir
    [[ -s $dir/k ]] || die "no key in $dir: bg.sh sign <code> first"
    # an expired certificate closes every master: one with a session still running would otherwise outlive it
    cert_valid || { close_masters; die "certificate expired or missing, masters closed: sign with a new code"; }
    o=(); while IFS= read -r l; do o+=("$l"); done < <(opts "$node")
    # parallel first runs to one node: the lock makes the second wait and reuse the first one's master, not log in too
    # (60 s: longer than a login can take, ConnectTimeout plus the master's own checks)
    for i in $(seq 120); do mkdir "$dir/lock-$node" 2>/dev/null && break; (( i < 120 )) || die "lock-$node held for 60 s: \
another run is opening $node's master (stale? rmdir $dir/lock-$node)"; sleep 0.5; done
    trap 'rmdir "$dir/lock-$node" 2>/dev/null' EXIT
    # the wait may have taken some of it: the master's sleep must end with the certificate, not after it
    end=$(cert_end) || { close_masters; die "certificate expired while waiting for lock-$node, masters closed"; }
    h=$(host "$node")
    if ! ssh "${o[@]}" -O check "root@$h" 2>/dev/null; then
      n=$(cat "$dir/logins-$node" 2>/dev/null || echo 0)
      if (( n >= max_logins )) && [[ ${BG_FORCE:-} != 1 ]]; then
        die "$n root logins to $node already this certificate (each one is announced): is something looping? BG_FORCE=1 to open another"
      fi
      echo $((n + 1)) > "$dir/logins-$node"
      (( n == 0 )) || echo "bg: master to $node was gone; opening login $((n + 1)) (announced)" >&2
      # a socket left by a master that died uncleanly would make ssh skip multiplexing; we hold the lock, so remove it,
      # but only if no master process is alive (a check that failed for another reason mustn't orphan a live master)
      path=$(printf '%s' "$dir/$node" | sed 's/[][\.*^$+?(){}|]/\\&/g')   # pgrep takes a regex
      if pgrep -f "ControlPath=$path .*ControlMaster=yes" >/dev/null; then
        die "$node's master is running but didn't answer -O check: bg.sh stop, or wait for it"
      fi
      rm -f "${dir:?}/$node"
      # -f backgrounds it once logged in; its session ends with the certificate and takes the master with it. Its
      # stdio goes to a file: inherited, it would hold this run's stdout open (a pipe or $(...) waits) until expiry
      left=$((end - $(date +%s))); (( left > 0 )) || left=1
      ssh "${o[@]}" -i "$dir/k" -o ControlMaster=yes -o ControlPersist=no -f "root@$h" "sleep $left" \
        </dev/null >/dev/null 2>"$dir/master-$node.err" \
        || { cat "$dir/master-$node.err" >&2; die "couldn't log in to $node as root"; }
      ssh "${o[@]}" -O check "root@$h" 2>/dev/null \
        || { cat "$dir/master-$node.err" >&2; die "logged in to $node, but no master came up (see above)"; }
      stop_watchers "$node"   # a dead master's: its file is about to be replaced
      ( watch "$node" "$end" ) </dev/null >/dev/null 2>&1 &   # stop kills it first
      echo $! > "$dir/watch-$node"
    fi
    rmdir "$dir/lock-$node"; trap - EXIT
    ssh "${o[@]}" -o ControlMaster=no "root@$h" -- "$@"
    ;;
  status)
    [[ -e $dir ]] || { echo "certificate: none ($dir doesn't exist)"; others status; exit 0; }
    check_dir
    if left=$(cert_left); then echo "certificate: $((left / 60)) min left"
    else echo "certificate: none valid in $dir"; fi
    for node in ${node_list[@]+"${node_list[@]}"}; do
      [[ -S $dir/$node || -s $dir/logins-$node ]] || continue
      o=(); while IFS= read -r l; do o+=("$l"); done < <(opts "$node")
      if ssh "${o[@]}" -O check "root@$(host "$node")" 2>/dev/null; then s=open; else s=closed; fi
      echo "$node: master $s, $(cat "$dir/logins-$node" 2>/dev/null || echo 0) login(s)"
    done
    ;;
  stop)
    [[ -e $dir || -L $dir ]] || { echo "bg: nothing to stop in $dir"; others stop; exit 0; }
    [[ -d $dir && ! -L $dir && -O $dir ]] || die "$dir isn't your own directory (another user may have made it): set BG_DIR"
    stop_watchers
    close_masters
    rm -f "$dir/k" "$dir/k.pub" "$dir/k-cert.pub" "$dir"/logins-* "$dir"/master-*.err "$dir"/watch-*
    for f in "$dir"/*; do [[ -S $f ]] && rm -f "$f"; done   # sockets only: a file named like a node isn't ours
    for f in "$dir"/lock-*; do [[ -d $f ]] && rmdir "$f" 2>/dev/null; done
    # only bg.sh's own files: a BG_DIR that holds anything else is left in place
    rmdir "$dir" 2>/dev/null || echo "bg: $dir holds other files; left it in place" >&2
    echo "bg: masters closed, key and certificate deleted"
    ;;
  dir) echo "$dir" ;;
  *) die "usage: bg.sh sign [<code>] | run <node> <cmd ...> | status | stop | dir" ;;
esac

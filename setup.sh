#!/usr/bin/env bash
# pvebreakglass setup: set up every node, and optionally a client's key, from the machine you run it on.
#
#   ./setup.sh [options] NODE...        from the unpacked release (or a clone); NODE as ssh reaches it (node1)
#
#   --domain DOMAIN   appended to each node's name for ssh (example.org: root@node1.example.org)
#   --config FILE     install FILE (your edited copy of examples/config) as /etc/pvebreakglass/config on every node.
#                     Without it each node keeps the config it has, and a node without one is refused
#   --webhook FILE    install FILE (one line: the webhook's URL) as /etc/pvebreakglass/webhook, root only
#   --key FILE        a client's break-glass public key (~/.ssh/pvebreakglass.pub): add its forced-command line to
#                     root's authorized_keys, write the client config if there isn't one, and ping every node with it
#   --as NAME         the name for that key in logs, announcements and certificates (default: client)
#   --from ADDRS      the addresses that key may be used from (authorized_keys' from=; required with --key)
#   --create-ca       create the cluster's CA on the first node: only for a cluster without one, and refused
#                     otherwise (so a second CA can't appear by accident). Without it, a cluster with no CA is refused
#   --ca-type TYPE    with --create-ca, the CA's type: rsa (4096 bits, the default), ecdsa-p384, ed25519,
#                     mldsa44-ed25519 or mldsa87-p384. Refused unless every node's sshd takes it as a CA
#   --identity FILE   log in to the nodes with this key (and its certificate beside it) only. On a cluster already set
#                     up, root has no SSH password login or standing key left: `bg.sh sign <code>`, then --identity
#                     with bg.sh's key, $(bg.sh dir)/k
#   --yes             don't ask before changing anything
#
# What it does, in order (the README's Manual setup is the same steps by hand):
#   1. Logs in to every node as root once (one multiplexed SSH connection per node: your key, or the password if root
#      still has one) and checks each: a Proxmox VE node with python3 3.11 or later, /etc/pve mounted, every node in
#      the same cluster, the config (--config, or each node's own) accepted by this release's pvebreakglass, run from
#      a temporary directory, a CA already there unless --create-ca (and none with it), an sshd that takes a CA of its
#      type, and with --key no other line for that key in authorized_keys. Nothing is changed until every node passes,
#      and you've said yes to the plan.
#   2. Installs bin/pvebreakglass, and the config and webhook files if given, on every node. With --key, also the
#      key's authorized_keys line (once in the cluster's shared file, and in each node's own file where a node has
#      one) and the client config if there isn't one, before install turns SSH passwords off: if a later step fails,
#      enrolling and bg.sh still reach every node. If a node fails here, it says which nodes have changed.
#   3. With --key: pings every node with that key, and stops if one fails, while SSH logins are still as they were.
#   4. Runs `pvebreakglass install` on every node, with --create-ca on the first node if you gave it.
#   5. Checks every node: the same CA, sshd trusting it, the watcher active, the same config.
# It ends by printing the one step it can't do: `pvebreakglass enrol`, in the Proxmox VE web UI's Shell.
#
# Running it again is safe: it installs the same files again and runs install again, which leaves sshd alone when
# nothing changed and restarts the login watcher; a key already in authorized_keys is left alone. It also upgrades:
# run it from the new release without --config. A run that stops after step 4 has begun can leave nodes without SSH
# passwords (unless ROOT_KEY_ONLY=0): it then says how to reach them (the web UI's Shell, or enrol and log in again
# with --identity).
# `install` turns SSH passwords off; the connections opened in step 1 stay open through that, so a password login
# is enough to set up. Works on macOS bash 3.2 and Linux.
set -uo pipefail

die() { echo "setup: $*" >&2; exit 2; }
say() { printf '\n== %s\n' "$*"; }

here=$(cd "$(dirname "$0")" && pwd)
script=$here/bin/pvebreakglass
[[ -f $script ]] || die "no $script: run setup.sh from the unpacked release or a clone"
pbg=/usr/local/sbin/pvebreakglass
version=$(sed -n 's/^VERSION = "\(.*\)"$/\1/p' "$script")
default_ca_type=$(sed -n 's/^CA_TYPE = "\([^"]*\)".*/\1/p' "$script")

domain="" config="" webhook="" key="" as=client from="" identity="" create=0 ca_type="" yes=0 nodes=()
while (( $# )); do
  case $1 in
    --domain|--config|--webhook|--key|--as|--from|--identity|--ca-type)
      (( $# >= 2 )) || die "$1 needs a value"
      case $1 in
        --domain) domain=$2;; --config) config=$2;; --webhook) webhook=$2;;
        --key) key=$2;; --as) as=$2;; --from) from=$2;; --identity) identity=$2;; --ca-type) ca_type=$2;;
      esac
      shift 2;;
    --yes) yes=1; shift;;
    --create-ca) create=1; shift;;
    -h|--help) sed -n '2,/^set -uo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0;;
    -*) die "unknown option $1 (--help)";;
    *) nodes+=("$1"); shift;;
  esac
done

(( ${#nodes[@]} )) || die "usage: setup.sh [options] NODE... (--help)"
for n in "${nodes[@]}"; do
  [[ $n =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || die "'$n' isn't a node name or IPv4 address"
done
[[ -z $domain || $domain =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || die "--domain '$domain' isn't a domain name"
[[ -z $config || -f $config ]] || die "--config $config: no such file"
[[ -z $identity || -f $identity ]] || die "--identity $identity: no such file (bg.sh sign <code> first?)"
if [[ -n $ca_type ]]; then
  (( create )) || die "--ca-type goes with --create-ca"
  [[ $ca_type =~ ^(rsa|ecdsa-p384|ed25519|mldsa44-ed25519|mldsa87-p384)$ ]] \
    || die "--ca-type '$ca_type': rsa, ecdsa-p384, ed25519, mldsa44-ed25519 or mldsa87-p384"
fi
[[ -z $webhook || -s $webhook ]] || die "--webhook $webhook: no such file, or empty"
if [[ -n $config ]]; then
  grep -Eq '^[[:space:]]*CLIENT_NETS=' "$config" || die "$config sets no CLIENT_NETS"
  if [[ -n $webhook ]] && ! grep -Eq '^[[:space:]]*NOTIFY_WEBHOOK_FILE=["'"'"']?/etc/pvebreakglass/webhook["'"'"']?[[:space:]]*$' "$config"
  then
    die "--webhook given, but $config doesn't set NOTIFY_WEBHOOK_FILE=/etc/pvebreakglass/webhook"
  fi
fi

keyline="" keyb64="" ident=""
if [[ -n $key ]]; then
  [[ -f $key ]] || die "--key $key: no such file"
  [[ $as =~ ^[a-z][a-z0-9_-]{0,31}$ ]] || die "--as '$as': a lower case letter, then lower case letters, digits, - and _ (at most 32)"
  [[ -n $from ]] || die "--key needs --from: the addresses that key may be used from"
  [[ $from =~ ^[A-Za-z0-9.:/*?!%,-]+$ ]] || die "--from '$from': addresses, CIDRs or wildcards, comma separated, no spaces"
  read -r ktype keyb64 kcomment < "$key" || true
  [[ $ktype =~ ^(ssh-ed25519|ssh-rsa|ssh-mldsa44-ed25519|ssh-mldsa87-p384|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh.com|sk-ecdsa-sha2-nistp256@openssh.com)$ \
     && $keyb64 =~ ^[A-Za-z0-9+/]+=*$ ]] || die "--key $key isn't an SSH public key"
  [[ -z ${kcomment:-} || $kcomment =~ ^[A-Za-z0-9@._+:\ -]+$ ]] || die "--key $key: its comment has unusual characters"
  keyline="restrict,from=\"$from\",command=\"/usr/local/sbin/pvebreakglass sign --as $as\" $ktype $keyb64${kcomment:+ $kcomment}"
  # the private key beside it, else the .pub itself: ssh -i takes it to pick the key from ssh-agent
  ident=${key%.pub}
  [[ $ident != "$key" && -f $ident ]] || ident=$key
  ident=$(cd "$(dirname "$ident")" && pwd)/$(basename "$ident")
elif [[ -n $from || $as != client ]]; then
  die "--as and --from go with --key"
fi

host() { if [[ -n $domain ]]; then echo "$1.$domain"; else echo "$1"; fi; }

# One master connection per node, in a short private directory (a socket path is at most 104 bytes on macOS); each
# closes after 5 idle minutes even if this script is killed before its cleanup
sockdir=$(mktemp -d /tmp/pbgsetup.XXXXXX) || die "can't make a directory in /tmp"
opened=()
cleanup() {
  local i
  for i in "${opened[@]+"${opened[@]}"}"; do
    ssh -S "$sockdir/$i" -O exit "root@$(host "${nodes[$i]}")" 2>/dev/null
  done
  rm -rf "$sockdir"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# alive <index>: that node's master is still open (it closes after 5 idle minutes)
alive() { ssh -S "$sockdir/$1" -O check "root@$(host "${nodes[$1]}")" 2>/dev/null; }

# on <index> <remote command>: run it as root on that node, through its master, never a login of its own (which after
# install couldn't use a password, nor --identity; ProxyCommand=false makes one fail, if the master closes just after
# the check, as it applies only to a new connection); stdin passes through
on() {
  alive "$1" || { echo "the connection to ${nodes[$1]} has closed" >&2; return 255; }
  ssh -S "$sockdir/$1" -o ControlMaster=no -o BatchMode=yes -o ProxyCommand=false "root@$(host "${nodes[$1]}")" "$2"
}

# put <index> <local file> <remote path> <mode>: install a file through the master, never readable by others on the way
put() {
  on "$1" "set -e; umask 077; t=\$(mktemp); cat > \"\$t\"; install -m $4 \"\$t\" $3; rm -f \"\$t\"" < "$2"
}

# The authorized_keys script, run on a node by bash -c with line, b64 and check set: check=1 only reports a conflict
# shellcheck disable=SC2016 # expanded on the node
ak='f=/root/.ssh/authorized_keys
  if [ -f "$f" ] && grep -qxF -- "$line" "$f"; then echo "already there"; exit 0; fi
  if [ -f "$f" ] && grep -qF -- " $b64" "$f"; then
    echo "a different line for this key is already in $f: change or remove it by hand, then run setup.sh again"
    exit 1
  fi
  [ -z "$check" ] || exit 0
  [ -e "$f" ] || install -d -m 700 /root/.ssh
  if [ -s "$f" ] && [ -n "$(tail -c 1 "$f")" ]; then echo >> "$f"; fi
  printf "%s\n" "$line" >> "$f" && echo added'

keyvars="line=$(printf %q "$keyline"); b64=$(printf %q "$keyb64");"

say "1. Log in to every node and check it"
for i in "${!nodes[@]}"; do
  h=$(host "${nodes[$i]}")
  echo "root@$h"
  if [[ -t 0 ]]; then batch=no; else batch=yes; fi   # at a terminal ssh may ask: a new host key, a password
  ssh -fNM -S "$sockdir/$i" ${identity:+-i "$identity" -o IdentitiesOnly=yes} -o ServerAliveInterval=30 -o ControlPersist=5m -o BatchMode=$batch "root@$h" \
    || die "can't log in to root@$h (check the name, then: ssh root@$h)"
  opened+=("$i")
done
fail=0 cl0=""
for i in "${!nodes[@]}"; do
  # shellcheck disable=SC2016 # expanded on the node
  out=$(on "$i" 'command -v pveversion >/dev/null || { echo "not a Proxmox VE node (no pveversion)"; exit 1; }
    python3 -c "import sys; sys.exit(sys.version_info < (3, 11))" 2>/dev/null \
      || { echo "python3 3.11 or later is needed"; exit 1; }
    grep -qs " /etc/pve fuse" /proc/mounts || { echo "/etc/pve is not mounted (pve-cluster stopped?)"; exit 1; }
    echo "cluster=$(sed -n "s/^[[:space:]]*cluster_name:[[:space:]]*//p" /etc/pve/corosync.conf 2>/dev/null)"
    if [ -f /etc/pvebreakglass/config ]; then echo has-config; else echo no-config; fi' < /dev/null)
  rc=$?
  if (( rc )); then echo "${nodes[$i]}: ${out:-ssh failed ($rc)}"; fail=1; continue; fi
  if [[ -z $config && $out != *has-config ]]; then
    echo "${nodes[$i]}: no /etc/pvebreakglass/config yet: pass --config"; fail=1; continue
  fi
  cl=$(sed -n 's/^cluster=//p' <<< "$out")
  if (( i == 0 )); then cl0=$cl; fi
  if [[ $cl != "$cl0" ]]; then
    echo "${nodes[$i]}: in cluster '${cl:-none}', ${nodes[0]} in '${cl0:-none}': one cluster per run"; fail=1; continue
  fi
  if [[ -z $cl ]] && (( ${#nodes[@]} > 1 )); then
    echo "${nodes[$i]}: not in a cluster: run setup.sh once per standalone node"; fail=1; continue
  fi
  if [[ -n $key ]] && ! out=$(on "$i" "bash -c $(printf %q "$keyvars check=1; $ak")" < /dev/null); then
    echo "${nodes[$i]}: $out"; fail=1; continue
  fi
  echo "${nodes[$i]}: ok"
done
# This release's pvebreakglass, from a temporary directory, must accept the config each node will have (--config, or
# its own), before any node gets the new script; its status on the first node also says whether there's a CA,
# and on each node which types of CA its sshd takes (each must take the cluster's CA, two in a rotation)
ca0=""
for i in "${!nodes[@]}"; do
  (( fail == 0 )) || break
  n=${nodes[$i]} cf=/etc/pvebreakglass/config ok=1 out=""
  d=$(on "$i" "mktemp -d" < /dev/null)
  [[ $d =~ ^/[A-Za-z0-9/._-]+$ ]] || die "$n: mktemp -d failed"
  on "$i" "cat > $d/pvebreakglass" < "$script" || ok=0
  if [[ -n $config ]]; then cf=$d/config; on "$i" "umask 077; cat > $cf" < "$config" || ok=0; fi
  if (( ok )); then out=$(on "$i" "PVEBREAKGLASS_CONFIG=$cf python3 $d/pvebreakglass status 2>&1" < /dev/null) || ok=0; fi
  on "$i" "rm -rf $d" < /dev/null
  if (( ! ok )); then
    echo "$n: config refused by pvebreakglass $version: $(tail -n 1 <<< "$out")"; fail=1; continue
  fi
  (( i )) || ca0=$(sed -n 's/^CA: //p' <<< "$out")
  takes=$(sed -n 's/^CA types sshd takes: //p' <<< "$out")
  # A second CA with no first one: install would refuse, but only after step 2's changes. With both, a rotation is under
  # way: refused below, as any cluster that has a CA
  if (( create )) && grep -q '^CA: none' <<< "$out" && grep -q '^Second CA: ' <<< "$out"; then
    echo "$n: a second CA is there, from a rotation that wasn't finished (README, Rotate the CA)"; fail=1; continue
  fi
  if (( create )); then want=${ca_type:-$default_ca_type}; else want=$(sed -nE 's/^(Second )?CA type: //p' <<< "$out"); fi
  bad=""
  while read -r w; do   # two while the CA is being rotated
    [[ -z $w || " $takes " == *" $w "* ]] || bad=$w
  done <<< "$want"
  if [[ $bad == "not one it takes" ]]; then
    echo "$n: the cluster's CA public key isn't of a type pvebreakglass $version takes (README, Key types)"; fail=1; continue
  elif [[ -n $bad ]]; then
    echo "$n: its sshd doesn't take a CA of type $bad (it takes: ${takes:-?})"; fail=1; continue
  fi
  echo "$n: config accepted"
done
if (( fail == 0 )); then
  if [[ $ca0 == none* ]] && (( ! create )); then
    echo "no CA in this cluster yet: pass --create-ca to create it on ${nodes[0]}, or, if this is a node for a"
    echo "cluster that already has one, join it to that cluster first"; fail=1
  elif [[ $ca0 != none* ]] && (( create )); then
    echo "the cluster has a CA already ($ca0): leave out --create-ca (README, Rotate the CA, to replace it)"; fail=1
  fi
fi
(( fail == 0 )) || die "nothing changed: fix the nodes above, then run setup.sh again"

say "Plan (pvebreakglass $version)"
echo "- install bin/pvebreakglass as /usr/local/sbin/pvebreakglass on ${nodes[*]}"
if [[ -n $config ]]; then echo "- install $config as /etc/pvebreakglass/config on every node"
else echo "- keep each node's /etc/pvebreakglass/config"; fi
[[ -z $webhook ]] || echo "- install $webhook as /etc/pvebreakglass/webhook (root only) on every node"
if [[ -n $key ]]; then
  echo "- add to root's authorized_keys: $keyline"
  echo "- write the client config if there isn't one"
  echo "- ping every node with $key's key, and stop before pvebreakglass install if one fails"
fi
if (( create )); then
  echo "- ${nodes[0]}: pvebreakglass install --create-ca (creates the cluster's CA, type ${ca_type:-$default_ca_type})"
  (( ${#nodes[@]} == 1 )) || echo "- ${nodes[*]:1}: pvebreakglass install"
else
  echo "- ${nodes[*]}: pvebreakglass install (the cluster's CA: $ca0)"
fi
echo "  (SSH by key or certificate only for root, no SSH passwords for anyone, unless the config sets ROOT_KEY_ONLY=0)"
echo "- check every node: the same CA, sshd trusting it, the watcher active, the same config"
if (( ! yes )); then
  [[ -t 0 ]] || die "not a terminal: pass --yes to go ahead without asking"
  read -r -p "Go ahead? [y/N] " a
  [[ $a == [yY]* ]] || die "nothing changed"
fi
for i in "${!nodes[@]}"; do
  alive "$i" || die "nothing changed: the connection to ${nodes[$i]} closed while waiting (5 idle minutes): run setup.sh again"
done

# After install has run on a node, it takes no SSH password: say how to get back in if a later step stops
locked() {
  local enrol="enrol (pvebreakglass enrol, in a node's Shell in the Proxmox VE web UI)"
  # an --identity run is most likely an upgrade, already enrolled; but --identity takes any key, so only say "if"
  [[ -z $identity ]] || enrol="if the cluster isn't enrolled yet, $enrol"
  local how="$enrol, then bg.sh sign <code> and run setup.sh again with --identity (README, Upgrading)"
  [[ -n $key ]] || how="use each node's Shell in the Proxmox VE web UI, or add a client key there; then $how"
  if (( create )); then
    how+=". If ${nodes[0]}'s install --create-ca failed, first check pvebreakglass status in its Shell: with no CA,"
    how+=" nothing can be signed"
  fi
  (( ! create )) || how+=". Once the CA exists, leave out --create-ca: a run with it is refused then"
  die "$1
The nodes that ran install may no longer take SSH passwords (install turns them off unless ROOT_KEY_ONLY=0, and
only once its own checks pass). To finish: $how"
}

# A failure in step 2, on node $n: say which nodes this run has changed, so a mixed cluster isn't a surprise
changed=""   # the nodes that have every new file, comma separated
mixed() {
  die "$n: $1
Changed by this run: ${changed:+$changed (all the new files) and }$n (perhaps only some of them). No node has run
install in this run, so SSH logins are as they were. Fix $n, then run setup.sh again: it installs the same files on
every node"
}

say "2. Install the files (and the client key)"
for i in "${!nodes[@]}"; do
  n=${nodes[$i]}
  on "$i" "install -d -m 755 /etc/pvebreakglass" < /dev/null || mixed "can't make /etc/pvebreakglass"
  put "$i" "$script" /usr/local/sbin/pvebreakglass 755 || mixed "can't install the script"
  [[ -z $config ]] || put "$i" "$config" /etc/pvebreakglass/config 644 || mixed "can't install the config"
  [[ -z $webhook ]] || put "$i" "$webhook" /etc/pvebreakglass/webhook 600 || mixed "can't install the webhook"
  changed+="${changed:+, }$n"
  echo "$n: done"
done
if [[ -n $key ]]; then   # before install, so the key reaches every node even if a later step stops
  script_add="$keyvars check=; $ak"
  shared=0   # each node's root authorized_keys: the cluster's shared file (one line reaches them all) or its own
  for i in "${!nodes[@]}"; do
    if [[ $(on "$i" "readlink -f /root/.ssh/authorized_keys" < /dev/null) == /etc/pve/priv/authorized_keys ]]; then
      if (( shared )); then echo "${nodes[$i]} key (the shared file): done above"; continue; fi
      shared=1; printf '%s key (the shared file): ' "${nodes[$i]}"
    else
      printf '%s key (its own file): ' "${nodes[$i]}"
    fi
    on "$i" "bash -c $(printf %q "$script_add")" < /dev/null || die "${nodes[$i]}: can't add the key to authorized_keys
Every node has the new files, and any node marked added, already there or done above has the key. No node has run
install in this run, so SSH logins are as they were. Check the end of ${nodes[$i]}'s authorized_keys, then run setup.sh
again: a key line already there is left alone"
  done
  # the client config too, so bg.sh works if a later step stops
  client=${BG_CONFIG:-${XDG_CONFIG_HOME:-$HOME/.config}/pvebreakglass/client}
  if [[ -e $client ]]; then
    echo "kept $client (it exists): check its BG_NODES, BG_DOMAIN and BG_SIGN_IDENTITY"
  else
    mkdir -p "$(dirname "$client")" && {
      echo "BG_NODES=\"${nodes[*]}\""
      [[ -z $domain ]] || echo "BG_DOMAIN=$domain"
      echo "BG_SIGN_IDENTITY=$ident"
    } > "$client" && echo "wrote $client"
  fi
fi

if [[ -n $key ]]; then   # before install turns SSH passwords off: a key that can't reach a node stops the run here
  say "3. Ping every node with the client key"
  pingfail=0
  for n in "${nodes[@]}"; do
    for try in 1 2; do   # once more after a pause: a shared authorized_keys takes a moment to reach every node
      out=$(ssh -o BatchMode=yes -o IdentitiesOnly=yes -o ControlPath=none -i "$ident" "root@$(host "$n")" ping \
        < /dev/null 2>&1)
      if [[ $out == *" ok, pvebreakglass "* ]]; then echo "ping $n: $out"; break; fi
      if (( try == 1 )); then sleep 2; continue; fi
      echo "ping $n failed: $out (is this machine within --from and CLIENT_NETS?" \
        "if the key has a passphrase, is it in ssh-agent?)"
      pingfail=1
    done
  done
  (( pingfail == 0 )) || die "the client key failed a ping (above)
Every node has the new files and the key, but none has run install in this run, so SSH logins are as they were.
- If this machine is the client, fix it and run setup.sh again. To change --from or --as, first delete this key's line
  from root's authorized_keys (on one node if the nodes share the file, else on each): setup.sh refuses a different
  line for the same key. To change CLIENT_NETS, give the corrected file with --config.
- If the key is another machine's, don't widen --from: ping each node from that machine (README, Manual setup, step 5),
  then run setup.sh again without --key"
else
  say "3. Ping every node with the client key: skipped (no --key)"
fi

say "4. pvebreakglass install"
for i in "${!nodes[@]}"; do
  c=""; (( i == 0 && create )) && c=" --create-ca${ca_type:+ --ca-type $ca_type}"
  echo "-- ${nodes[$i]}: pvebreakglass install$c"
  on "$i" "$pbg install$c" < /dev/null \
    || locked "${nodes[$i]}: install failed (above). The nodes after it have the new files (step 2) but haven't run install"
done

say "5. Check every node"
ca0="" cfg0="" bad=0
for i in "${!nodes[@]}"; do
  st=$(on "$i" "$pbg status; echo \"config: \$(sha256sum < /etc/pvebreakglass/config | cut -c1-16)\"" < /dev/null)
  ca=$(sed -n 's/^CA: //p' <<< "$st") cfg=$(sed -n 's/^config: //p' <<< "$st")
  trust=$(sed -n 's/^sshd trust: //p' <<< "$st") watch=$(sed -n 's/^watcher: //p' <<< "$st")
  (( i )) || { ca0=$ca; cfg0=$cfg; }
  p=""
  [[ -n $ca && $ca != none* ]] || p+="; no CA"
  [[ $ca == "$ca0" ]] || p+="; a different CA from ${nodes[0]}'s"
  [[ $trust == "this CA" || $trust == "this CA and the second" ]] || p+="; sshd trust: ${trust:-?}"
  [[ $watch == active ]] || p+="; watcher: ${watch:-?}"
  [[ $cfg == "$cfg0" ]] || p+="; a different config from ${nodes[0]}'s"
  if [[ -n $p ]]; then
    bad=1; echo "${nodes[$i]}: ${p#; }"
  else
    echo "${nodes[$i]}: ok (CA $ca)"
  fi
done
(( bad == 0 )) || locked "fix the nodes above (pvebreakglass status on each)"

say "Done. One step left, which needs you"
cat <<EOF
Enrol your authenticator: in the Proxmox VE web UI select a node, open Shell and run

  pvebreakglass enrol

Then put client/bg.sh on your PATH and sign in (README, First sign-in).
If you gave root a key of your own just for this, remove it from root's authorized_keys now: from here on, root is
reached by break-glass.
EOF

#!/usr/bin/env python3
"""Scan a tree (and optionally its git history) for site data before it is published.

Finds addresses, MACs, key material and tokens that must never reach a public repo, plus the site's own
patterns from a denylist file kept OUTSIDE the repo (a denylist names the site, so it is site data itself).
Exits 1 on any finding, 2 on a usage error or a scan that couldn't run, 0 when clean. Python 3 standard library only.

Run it through tools/scan-site-data.sh; `--help` lists the options.
"""

import argparse
import ipaddress
import os
import re
import secrets
import subprocess
import sys

# Addresses that are fine to publish: documentation ranges (RFC 5737, RFC 3849), loopback, unspecified,
# netmasks, and the documentation MAC block (RFC 7042).
DOC_V4 = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
DOC_V6 = [ipaddress.ip_network("2001:db8::/32")]
GLOBAL_UNICAST_V6 = ipaddress.ip_network((0x2000 << 112, 3))   # global unicast, built from numbers so this file holds no address
SHARED_V4 = ipaddress.ip_network((0x64400000, 10))   # RFC 6598 carrier-grade NAT, 100.64/10
ALLOWED_V4_TEXT = {"0.0.0.0", "255.255.255.255"}
DOC_MAC = re.compile(r"^00[:-]00[:-]5e[:-]00[:-]53[:-][0-9a-f]{2}$", re.IGNORECASE)

# [^\W_] is a letter or digit: an underscore on either side ends an address (host_<address>), as a space does
IPV4 = re.compile(r"(?<![^\W_])(?<!\.)(\d{1,3}(?:\.\d{1,3}){3})(?![^\W_]|\.\d)")
V6 = r"([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![^\W_]|:)"
IPV6 = re.compile(r"(?<![^\W_])(?<![:.])" + V6)
MAC6 = r"([0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\2){4}[0-9A-Fa-f]{2})(?![^\W_]|[:-])"
MAC = re.compile(r"(?<![^\W_])(?<![:-])" + MAC6)
# The same after a colon (addr:<address>), which the two above take for a part of the address and so don't match
IPV6_AFTER_COLON = re.compile(r"(?<![\w:])\w*:" + V6)
MAC_AFTER_COLON = re.compile(r"(?<![\w:])\w*:" + MAC6)

# (category, regex, redact): redact=True prints only the first characters, so a CI log never repeats a secret.
PATTERNS = [
    ("pem-block", re.compile(r"-----BEGIN [A-Z0-9 ]+-----"), False),
    ("ssh-public-key", re.compile(
        r"(?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp\d+|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)"
        r"(?:-cert-v01@openssh\.com)? AAAA[0-9A-Za-z+/]{16,}"), True),
    ("slack-token", re.compile(r"xox[abposr]-[0-9A-Za-z-]{10,}"), True),
    ("slack-app-token", re.compile(r"xapp-\d-[0-9A-Za-z-]{10,}"), True),
    ("slack-webhook", re.compile(r"hooks\.slack\.com/services/T[0-9A-Z]{6,}/B[0-9A-Z]{6,}/[0-9A-Za-z]{16,}"), True),
    ("github-token", re.compile(r"gh[pousr]_[0-9A-Za-z]{30,}"), True),
    ("github-pat", re.compile(r"github_pat_[0-9A-Za-z_]{20,}"), True),
    # A token starts a word: not "ops_" inside an identifier (a test named ..._stops_the_build_...)
    ("1password-token", re.compile(r"(?<![0-9A-Za-z_])ops_[0-9A-Za-z_-]{20,}"), True),
    ("aws-access-key", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"), True),
    ("proxmox-token", re.compile(r"[\w.-]+@[\w.-]+![\w.-]+=[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
     True),
    # An authenticator's enrolment URL, or an app's export of several: its secret makes every code. A value that looks
    # like one only, not a placeholder ({secret}, SECRET_HERE)
    ("otpauth-secret", re.compile(r"otpauth(?:://[^\s\"'<>]*[?&]secret=[A-Z2-7]{16,}|"
                                  r"-migration://[^\s\"'<>]*[?&]data=[0-9A-Z%+/=_-]{16,})", re.IGNORECASE), True),
    ("jwt", re.compile(r"eyJ[0-9A-Za-z_-]{10,}\.eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}"), True),
]



def die(message):
    """A broken invocation (bad or unreadable list, not a work tree, git failing): exit 2, never 1, so a caller can
    tell it from a finding. Still fails closed."""
    print(message, file=sys.stderr)
    sys.exit(2)

def ipv4_finding(text):
    try:
        ip = ipaddress.IPv4Address(text)
    except ValueError:
        return None   # 999.1.1.1 and the like: not an address
    if text in ALLOWED_V4_TEXT or ip.is_loopback or any(ip in n for n in DOC_V4):
        return None
    if text.startswith("255."):   # netmasks
        return None
    if ip.is_private or ip.is_link_local or ip in SHARED_V4:
        return "private-ipv4"
    return "ipv4"   # a public address (a WAN address is site data too)


def ipv6_finding(text):
    if text.count(":") < 2 or "::" not in text and text.count(":") != 7:
        return None
    try:
        ip = ipaddress.IPv6Address(text)
    except ValueError:
        return None
    if ip.is_loopback or ip.is_unspecified or any(ip in n for n in DOC_V6):
        return None
    if ip.is_private or ip.is_link_local:
        return "private-ipv6"
    if ip in GLOBAL_UNICAST_V6 and ip.is_global:
        return "ipv6"
    return None   # reserved ranges: what a slice like a[1::2] parses as


def mac_finding(text):
    low = text.lower().replace("-", ":")
    if DOC_MAC.match(low) or low in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return None
    return "mac"


def scan_line(line, site, allow):
    """Yield (category, match, redact) for one line."""
    found = []
    for m in IPV4.finditer(line):
        cat = ipv4_finding(m.group(1))
        if cat:
            found.append((cat, m.group(1), False))
    for finding, plain, after_colon in ((ipv6_finding, IPV6, IPV6_AFTER_COLON), (mac_finding, MAC, MAC_AFTER_COLON)):
        ends = set()   # where one was found whole: its own tail after a colon isn't another
        for m in (*plain.finditer(line), *after_colon.finditer(line)):
            cat = finding(m.group(1))
            if cat and m.end(1) not in ends:
                ends.add(m.end(1))
                found.append((cat, m.group(1), False))
    for cat, rx, redact in PATTERNS:
        for m in rx.finditer(line):
            found.append((cat, m.group(0), redact))
    for rx in site:
        for m in rx.finditer(line):
            found.append(("site-pattern", m.group(0), False))
    for cat, text, redact in found:
        if not any(a.search(text) for a in allow):
            yield cat, text, redact


def show(text, redact):
    return text[:6] + "…(redacted)" if redact else text


def load_patterns(paths, what):
    out = []
    for p in paths:
        try:
            with open(p, encoding="utf-8") as f:
                for n, raw in enumerate(f, 1):
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    try:
                        out.append(re.compile(line, re.IGNORECASE))
                    except re.error as e:
                        die(f"scan-site-data: {what} {p}:{n}: bad regex: {e}")
        except OSError as e:
            die(f"scan-site-data: can't read {what} {p}: {e.strerror}")
    return out


def is_git(root):
    r = subprocess.run(["git", "-C", root, "rev-parse", "--is-inside-work-tree"],
                       check=False, capture_output=True, text=True)
    return r.returncode == 0 and r.stdout.strip() == "true"


def tree_files(root):
    if is_git(root):
        r = subprocess.run(["git", "-C", root, "ls-files", "-z", "-co", "--exclude-standard"],
                           capture_output=True, check=True)
        return [os.path.join(root, p) for p in r.stdout.decode().split("\0") if p]
    files = []
    for d, dirs, names in os.walk(root):
        dirs[:] = [x for x in dirs if x != ".git"]
        files += [os.path.join(d, n) for n in names]
    return files


def text_of(data):
    """Bytes as text to scan, NULs dropped: UTF-16 text reads as itself, and a binary file is scanned like any other
    (git log --text shows --history its bytes too)."""
    return data.replace(b"\0", b"").decode("utf-8", "replace")


def scan_tree(root, site, allow, skip):
    hits = 0
    for path in sorted(tree_files(root)):
        if os.path.realpath(path) in skip or not os.path.isfile(path) or os.path.islink(path):
            continue
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError as e:
            print(f"{path}: can't read: {e.strerror}", file=sys.stderr)
            hits += 1
            continue
        rel = os.path.relpath(path, root)
        for n, line in enumerate(text_of(data).splitlines(), 1):
            for cat, text, redact in scan_line(line, site, allow):
                print(f"{rel}:{n}: {cat}: {show(text, redact)}")
                hits += 1
    return hits


def without_signature(lines):
    """A tag object's lines without the base64 of the signature that ends it (which holds no text, but whose armour
    lines read as key material). Only a block that is the object's last thing; its other lines, a PGP armour header
    say, are kept, and so is everything if it isn't one."""
    begin = [i for i, line in enumerate(lines) if re.match(r"-----BEGIN (SSH|PGP) SIGNATURE-----\Z", line)]
    if not begin or not re.match(r"-----END (SSH|PGP) SIGNATURE-----\Z", lines[-1]):
        return lines
    return lines[:begin[-1]] + [x for x in lines[begin[-1] + 1:-1] if not re.match(r"[0-9A-Za-z+/=]*\Z", x)]


def scan_tags(root, site, allow):
    """Every tag's name, and an annotated one's whole object (tagger, message; a tag of a tag's too): git log shows
    neither."""
    def git(*args):
        r = subprocess.run(["git", "-C", root, *args], capture_output=True, check=False)
        if r.returncode != 0:
            die(f"scan-site-data: git {args[0]} failed: {r.stderr.decode('utf-8', 'replace').strip()}")
        return r.stdout
    hits = 0
    for ref in text_of(git("for-each-ref", "--format=%(objecttype) %(objectname) %(refname:strip=2)",
                           "refs/tags")).splitlines():
        kind, oid, name = ref.split(" ", 2)
        lines = [name]
        while kind == "tag":
            obj = text_of(git("cat-file", "tag", oid)).splitlines()
            lines += without_signature(obj)
            oid, kind = obj[0].split()[1], obj[1].split()[1]   # "object <id>", "type <type>": git's own first two
        for line in lines:
            for cat, text, redact in scan_line(line, site, allow):
                print(f"tag {name}: {cat}: {show(text, redact)}")
                hits += 1
    return hits


def scan_history(root, site, allow):
    """Every commit on every ref: author, committer, message and the whole patch (removed lines too), and every tag."""
    if not is_git(root):
        die(f"scan-site-data: --history: {root} isn't a git work tree")
    # --text and --cc: a branch's .gitattributes (-diff, binary) mustn't hide old patches, and merges show theirs.
    # core.attributesFile=/dev/null and GIT_ATTR_NOSYSTEM: neither the user's global attributes (*.lock binary) nor
    # the system-wide attributes file ($(prefix)/etc/gitattributes) can hide a patch either
    # What starts a commit's entry is random, so a line of a message or a file can't pass for one and go unscanned
    mark = f"@@scan-commit-{secrets.token_hex(16)} "
    cmd = ["git", "-C", root, "-c", "core.attributesFile=/dev/null", "log", "--all", "-p", "--text", "--cc",
           "--no-color", "--no-ext-diff", "--no-textconv",
           f"--format={mark}%H%n%an <%ae>%n%cn <%ce>%n%B"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, env=dict(os.environ, GIT_ATTR_NOSYSTEM="1"))
    hits, commit = 0, "?"
    for raw in proc.stdout:
        line = text_of(raw).rstrip("\n")
        if line.startswith(mark):
            commit = line.split()[1][:12]
            continue
        for cat, text, redact in scan_line(line, site, allow):
            print(f"history {commit}: {cat}: {show(text, redact)}")
            hits += 1
    if proc.wait() != 0:
        die("scan-site-data: git log failed")
    return hits + scan_tags(root, site, allow)


def main():
    ap = argparse.ArgumentParser(
        prog="scan-site-data.sh",
        description="Scan a tree for site data: private and public IPv4/IPv6 addresses (documentation ranges "
                    "allowed), MACs, PEM and SSH key material, tokens, and the site's own patterns.")
    ap.add_argument("path", nargs="?", default=".", help="tree to scan (default: .); a git work tree scans its "
                    "tracked and untracked, not-ignored files")
    ap.add_argument("--history", action="store_true", help="also scan every commit on every ref (git log --all -p) "
                    "and every tag's name and message")
    ap.add_argument("--denylist", action="append", default=[], metavar="FILE",
                    help="site patterns, one case-insensitive Python regex per line (# comments); keep this file "
                         "outside the repo. Repeatable; also $PVEBREAKGLASS_SCAN_DENYLIST")
    ap.add_argument("--allow", action="append", default=[], metavar="FILE",
                    help="regexes; a finding whose matched text matches one is ignored. Repeatable")
    a = ap.parse_args()
    if not os.path.isdir(a.path):
        ap.error(f"not a directory: {a.path}")
    env = os.environ.get("PVEBREAKGLASS_SCAN_DENYLIST")
    deny = a.denylist + ([env] if env else [])
    site = load_patterns(deny, "denylist")
    allow = load_patterns(a.allow, "allowlist")
    skip = {os.path.realpath(p) for p in deny}   # a denylist inside the tree would match itself
    hits = scan_tree(a.path, site, allow, skip)
    if a.history:
        hits += scan_history(a.path, site, allow)
    where = a.path + (" and its history" if a.history else "")
    if hits:
        print(f"scan-site-data: {hits} finding(s) in {where}", file=sys.stderr)
        return 1
    print(f"scan-site-data: clean: {where} ({len(site)} site pattern(s))", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

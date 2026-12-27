#!/usr/bin/env bash
# Scan a tree, and optionally its git history, for site data before it's published: IPv4/IPv6 addresses (RFC 5737
# and RFC 3849 documentation ranges allowed), MACs, PEM and OpenSSH key material, tokens (Slack, GitHub, 1Password
# service accounts, AWS, Proxmox, JWTs), authenticator enrolment URLs and the site's own patterns from a denylist file.
#
#   tools/scan-site-data.sh [--history] [--denylist FILE]... [--allow FILE]... [PATH]
#
# Keep the site's denylist OUTSIDE the repo (tools/denylist.example shows the format): a list of your hostnames,
# domain and names is itself site data. Exits 1 on any finding, 2 on a usage error (a bad or unreadable list, not a
# git work tree, git failing), 0 when clean. Python 3 standard library only.
# Environment: PVEBREAKGLASS_SCAN_DENYLIST adds a denylist here; the pre-push hook (tools/pre-push-site-data.sh) reads
# its list from PVEBREAKGLASS_DENYLIST (default ~/.config/pvebreakglass/denylist) and passes it as --denylist.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
exec python3 -I "$here/scan_site_data.py" "$@"

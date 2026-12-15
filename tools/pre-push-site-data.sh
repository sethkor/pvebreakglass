#!/bin/sh
# pre-push hook for maintainers: a site-data scan before anything leaves the machine.
#
# Scans the checkout's tree, and the messages and diffs of the commits this push adds (those no ref of the remote
# has), against a denylist kept OUTSIDE the repo. Refuses on any finding, or on a branch that isn't this checkout's
# HEAD; deletions pass. A tag (a release) needn't be HEAD: it is refused when a coding agent pushes it ($CLAUDECODE
# set; releases are the maintainer's), when its commit isn't on that remote's default branch (the first of
# refs/remotes/<remote>/HEAD, main, master that exists: fetch first, and push to a named remote, not a URL), and when
# it tags another tag. Otherwise the tag's name and whole object are scanned, tagger and message included. Of a
# signature only the BEGIN and END lines are dropped, so its base64 is scanned too and a fake block hides nothing but
# a key's PEM header; base64 tripping the scan is unlikely, and a fresh signature fixes it. The scanner it runs is
# the one on the local `main` branch, not the checkout's, so a branch that weakens tools/ doesn't weaken its own
# check (before main has the scanner, the checkout's is used).
#
# Install, once per clone (hooks aren't versioned, so a new clone or machine needs it again):
#
#   hooks=$(git rev-parse --path-format=absolute --git-common-dir)/hooks-pvebreakglass
#   mkdir -p "$hooks" && install -m 755 tools/pre-push-site-data.sh "$hooks/pre-push"
#   git config core.hooksPath "$hooks"
#
# Why core.hooksPath and not .git/hooks/pre-push: a tool that (re)installs hooks into every clone's .git/hooks
# would silently replace this scan. With core.hooksPath set, git runs only the hooks in that directory, so copy any
# other hooks you rely on (a pre-commit, say) into it too. Check with `git config core.hooksPath` and
# `ls "$hooks"`. The path is absolute, so linked worktrees use the same hooks.
#
# The denylist: one case-insensitive regex per line (tools/denylist.example shows the format), by default
# ~/.config/pvebreakglass/denylist, or $PVEBREAKGLASS_DENYLIST. It names your site, so it never goes in this repo.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR
top=$(git rev-parse --show-toplevel) || exit 1
deny=${PVEBREAKGLASS_DENYLIST:-$HOME/.config/pvebreakglass/denylist}
[ -r "$deny" ] || { echo "pre-push: no denylist at $deny; push refused" >&2; exit 1; }
zero=0000000000000000000000000000000000000000
head=$(git rev-parse -q --verify HEAD)
def=
for r in HEAD main master; do
  def=$(git rev-parse -q --verify "refs/remotes/$1/$r^{commit}") && break
done
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/commits" "$tmp/tag"
if git show refs/heads/main:tools/scan_site_data.py >"$tmp/scan.py" 2>/dev/null; then
  scan() { python3 -I "$tmp/scan.py" "$@"; }
else
  echo "pre-push: main has no tools/scan_site_data.py yet; using the checkout's" >&2
  scan() { python3 -I "$top/tools/scan_site_data.py" "$@"; }
fi
# main's allowlist (tools/site-data-allow: what is meant to be published), never the
# branch's being pushed: a branch can't allow its own finding
git show refs/heads/main:tools/site-data-allow >"$tmp/allow" 2>/dev/null || : >"$tmp/allow"
rc=0
while read -r _lref lsha rref _rsha; do
  [ "$lsha" = "$zero" ] && continue
  case $rref in refs/tags/*)
    if [ -n "${CLAUDECODE:-}" ]; then
      echo "pre-push: $rref: releases are the maintainer's, not a coding agent's" >&2; rc=1; continue
    fi
    if [ -z "$def" ] || ! git merge-base --is-ancestor "$lsha^{commit}" "$def" 2>/dev/null; then
      echo "pre-push: $rref isn't on $1's default branch (${def:-none found}); fetch, then tag a commit on it" >&2
      rc=1; continue
    fi
    rm -f "$tmp/tag/"*
    printf '%s\n' "${rref#refs/tags/}" >"$tmp/tag/name.txt"
    if [ "$(git cat-file -t "$lsha")" = tag ]; then
      git cat-file tag "$lsha" >"$tmp/tag.raw" || { rc=1; continue; }
      if [ "$(sed -n '/^$/q;s/^type //p' "$tmp/tag.raw")" != commit ]; then
        echo "pre-push: $rref tags a $(sed -n '/^$/q;s/^type //p' "$tmp/tag.raw"), not a commit" >&2; rc=1; continue
      fi
      sed -E '/^-----(BEGIN|END) [A-Z ]*SIGNATURE-----$/d' "$tmp/tag.raw" >"$tmp/tag/object.txt"
    fi
    scan --denylist "$deny" --allow "$tmp/allow" "$tmp/tag" >&2 || rc=1
    continue ;;
  esac
  [ "$lsha" = "$head" ] || { echo "pre-push: $rref isn't this checkout's HEAD; push a branch from its worktree" >&2; rc=1; continue; }
  git log -p --text --cc --no-color --no-ext-diff --no-textconv --format='commit %H%n%an <%ae>%n%cn <%ce>%n%B' "$lsha" --not --remotes="$1" >"$tmp/commits/log.txt" ||
    { rc=1; continue; }
  scan --denylist "$deny" --allow "$tmp/allow" "$top" >&2 || rc=1
  scan --denylist "$deny" --allow "$tmp/allow" "$tmp/commits" >&2 || rc=1
done
[ "$rc" = 0 ] || echo "pre-push: push refused; fix what it says above, then push again" >&2
exit "$rc"

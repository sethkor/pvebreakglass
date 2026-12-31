# Contributing

Thanks for your interest.

## Issues and questions

- **Bugs and ideas:** an issue. Redact addresses, host and node names, keys and tokens from anything you paste.
- **Vulnerabilities:** privately, never in an issue: [SECURITY.md](SECURITY.md).

## Pull requests

For now, **pull requests are limited to collaborators**: changes here are reviewed with the help of an AI agent, and
an outside diff is untrusted input to that reviewer until its review setup is settled. pvebreakglass hands out root,
so the review has to be trustworthy first. Until then, an issue is the way to propose a change.

When they do open:

- **One change per pull request**, with tests and docs in the same PR.
- **Standard library only.** `bin/pvebreakglass` is one file for the node's own `python3` (3.11 or later), nothing
  from pip, so it installs by copying and is easy to audit. The client and `setup.sh` are bash 3.2 compatible.
- **Security semantics are deliberate.** The code check, the lockout, the replay rule and the certificate options
  are described in the README; a change to any of them says why, in the PR and in the README.
- **No site data:** run `tools/scan-site-data.sh --history --allow tools/site-data-allow .` (and with `--denylist` your
  own site's patterns, kept outside the repo; see `tools/denylist.example`). CI runs `main`'s copy of the scanner with
  `main`'s `tools/site-data-allow`, so editing either on a branch changes nothing for that branch. The workflow itself
  is the branch's own copy on a pull request, so a branch could still remove the scan step from
  `.github/workflows/ci.yml`: review any change under `.github/` with that in mind. Examples use documentation
  addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), `example.org`, and generic node
  names (`node1`).
- **CI must pass:** shellcheck, Python compile, ruff and the tests (`python -m unittest discover -s tests`) on
  Python 3.11 and 3.13, the client's and `setup.sh`'s tests on macOS with its bash 3.2, the site-data scan, and
  zizmor on the workflows and `dependabot.yml` (`.github/workflows/zizmor.yml`). CodeQL (`.github/workflows/codeql.yml`) also analyses the Python, in the public
  repository; it isn't a required check. Nor is `.github/workflows/openssh.yml`, which builds OpenSSH 10.7 on a
  throwaway runner and has pvebreakglass sign and log in with real ML-DSA keys (`tests/real_openssh.py`: never run that
  on a machine you want to keep).

## Before you push (maintainers)

`tools/pre-push-site-data.sh` is a pre-push hook that scans the tree and the commits being pushed against your own
denylist (kept outside the repo, by default `~/.config/pvebreakglass/denylist`). Its header says how to install it.
A branch must be the checkout's `HEAD`. A release tag (below) passes without `--no-verify` when its commit is already
on the remote's default branch (fetch first), and its name and the whole tag object (tagger and message included) are
scanned the same way. Its signature's base64 is left out of the scan only when `git verify-tag` verifies it with an SSH
key in your local `main`'s `.github/allowed_signers` (so update your `main` first if your key was only just added). It
refuses a tag whose signature doesn't verify (showing `git verify-tag`'s own reason), a PGP-signed one included, a tag
of a tag, and any tag pushed from a coding agent's session.

## Releasing (maintainers)

Versions follow [semver](https://semver.org/), where only a major version may break something from 1.0. For 0.x, where
semver promises nothing, the rule here is that a minor version may and a patch version never does. The version number
is the breaking-change signal, so there is no separate notice in the release notes. What a user has to do about a
breaking change goes in the README's "Upgrading".

Releases come only from `main`, and only the repository owner makes one: a signed version tag on `main`'s head,
then **Actions → Release → Run workflow** on `main` with that version. `.github/workflows/release.yml` does the
rest. A tag push on its own releases nothing.

The release key is `pvebreakglass-release`, listed in `.github/allowed_signers` (fingerprint
`SHA256:zdE5XRme7gitRrHpOjN0FIMpEO0sx/I4Afmh9N2mu7A`); a tag signed by any other key is refused.
From 0.8.0 a new key signs, RSA-4096 (fingerprint `SHA256:bLRFPUL0H8MxO2QwnlF9mXlTz9fejxnq8qyJJPyc+jE`), published in
README.md's "Install" by 0.7.0. It replaces the old line in `.github/allowed_signers` after 0.7.0 is released.

1. Merge a PR that sets `VERSION` and `VERSION` in `bin/pvebreakglass` to the new `X.Y.Z` (a test checks they agree)
   and adds its notes to README.md's "Upgrading".
2. On your own machine, tag `main`'s head (that merge, with nothing merged after it) with an SSH key listed in
   `.github/allowed_signers`, and push the tag:
   `git -c gpg.format=ssh -c user.signingkey=<your key> tag -s vX.Y.Z -m "pvebreakglass vX.Y.Z" <merge commit>`, then
   `git push origin vX.Y.Z`. Keep that key off GitHub, protected by a passphrase, and out of any ssh-agent an
   automated session (CI, a coding agent) can reach: a signature is the one thing a consumer checks that a stolen
   GitHub login alone can't make.
3. **Actions → Release → Run workflow**, branch `main`, version `vX.Y.Z`. The workflow refuses unless you started
   it, on `main`, and `tools/verify-release-tag.sh` passes (vX.Y.Z, matching `VERSION`, signed by an allowed key, on
   `main`'s first-parent history) with the tag on the commit the run is for. Then it runs the CI checks again on that
   commit and publishes the tarball (without `.github/`, `tests/`, `tools/` and the lint config), `SHA256SUMS`, and
   a build provenance attestation of the tarball, attached as `pvebreakglass-vX.Y.Z.tar.gz.sigstore.json` (README.md,
   "Install", says how to check both). Just before publishing it checks that the tag is still the object it verified,
   and refuses if not (the tag rulesets below cover the seconds after that check). If `main` moved between the tag and
   the run, it refuses: tag the new head with a new version.

Fix a mistake with a new version, not by editing the release: with the repository's immutable releases setting on
(it should be), a published release can't be changed at all. Because a release is a Run workflow on `main`, its
provenance names `refs/heads/main` and this workflow, which the pinned `gh attestation verify` in README.md checks: a
release made any other way (a workflow on a pushed branch, say) fails that check. The repository's
tag rulesets, which let only an admin create, move or delete a tag, are needed too: they keep a tag where it is, from
before the release is made.

Adding or replacing a key is a PR to `.github/allowed_signers` (`ssh-keygen`'s format, one key per line:
`pvebreakglass-release namespaces="git" <public key>`), merged before the first tag it signs, with the key's base64
in `tools/site-data-allow` (merged first: the site-data scan reports SSH key material and reads `main`'s allowlist),
each `+` written `\+` and any `=` at the end left off, as the scan's match stops before it.
A test takes an Ed25519 key there, or an RSA key of at least 3072 bits, and nothing else.
Consumers that check the signature keep their own copy of the key, so tell them too.

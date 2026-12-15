"""tools/pre-push-site-data.sh: which pushed refs the maintainer's pre-push hook lets through.

Each test builds a repo in a temporary directory with a bare "origin", and runs the hook as git would, with the
refs being pushed on stdin. A throwaway denylist names the "site" (secretsite). Nothing touches this checkout.
"""

import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
HOOK = os.path.join(HERE, "..", "tools", "pre-push-site-data.sh")
SCANNER = os.path.join(HERE, "..", "tools", "scan_site_data.py")
ZERO = "0" * 40
DASHES = "-" * 5   # armor lines built from parts, so this file doesn't trip the scan's pem-block pattern
BEGIN_SIG, END_SIG = f"{DASHES}BEGIN SSH SIGNATURE{DASHES}", f"{DASHES}END SSH SIGNATURE{DASHES}"
ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") and k != "CLAUDECODE"} | {
    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.org", "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.org", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


class PrePush(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.t = t.name
        deny = os.path.join(t.name, "denylist")
        with open(deny, "w", encoding="utf-8") as f:
            f.write("secretsite\n")
        self.env = ENV | {"PVEBREAKGLASS_DENYLIST": deny}
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", os.path.join(t.name, "origin.git")],
                       check=True, env=self.env)
        self.d = os.path.join(t.name, "repo")
        os.mkdir(self.d)
        self.git("init", "-q", "-b", "main")
        self.git("remote", "add", "origin", os.path.join(t.name, "origin.git"))
        os.mkdir(os.path.join(self.d, "tools"))
        shutil.copy(SCANNER, os.path.join(self.d, "tools", "scan_site_data.py"))
        self.git("add", "tools")
        self.git("commit", "-q", "-m", "one")
        self.git("push", "-q", "origin", "main")
        self.main = self.rev("HEAD")

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.d, check=True, env=self.env, capture_output=True,
                              text=True).stdout

    def rev(self, ref):
        return self.git("rev-parse", ref).strip()

    def push(self, ref, sha=None, env=None, remote="origin", lref=None):
        lref = lref or ref
        sha = sha or self.rev(lref)
        r = subprocess.run(["sh", HOOK, remote, "unused-url"], cwd=self.d, check=False, env=self.env | (env or {}),
                           input=f"{lref} {sha} {ref} {ZERO}\n", capture_output=True, text=True)
        return r.returncode, r.stderr

    def assertPasses(self, ref, **kw):
        rc, err = self.push(ref, **kw)
        self.assertEqual(rc, 0, err)

    def assertRefused(self, ref, why, **kw):
        rc, err = self.push(ref, **kw)
        self.assertEqual(rc, 1, err)
        self.assertIn(why, err)

    # Branches: today's rule, unchanged
    def test_branch_at_head_passes(self):
        self.git("commit", "-q", "--allow-empty", "-m", "two")
        self.assertPasses("refs/heads/main")

    def test_branch_not_head_refused(self):
        self.git("branch", "other")
        self.git("commit", "-q", "--allow-empty", "-m", "two")
        self.assertRefused("refs/heads/other", "isn't this checkout's HEAD", sha=self.main)

    def test_branch_commit_message_scanned(self):
        self.git("commit", "-q", "--allow-empty", "-m", "about secretsite")
        self.assertRefused("refs/heads/main", "secretsite")

    # Tags: a release on the default branch, scanned
    def test_annotated_tag_on_default_branch_passes(self):
        self.git("commit", "-q", "--allow-empty", "-m", "not pushed")   # HEAD moves on: the tag needn't be HEAD
        self.git("tag", "-a", "v1.0.0", "-m", "pvebreakglass v1.0.0", self.main)
        self.assertPasses("refs/tags/v1.0.0")

    def test_lightweight_tag_on_default_branch_passes(self):
        self.git("tag", "v1.0.0")
        self.assertPasses("refs/tags/v1.0.0")

    def test_tag_deletion_passes(self):
        self.assertPasses("refs/tags/v1.0.0", sha=ZERO)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen (openssh-client)")
    def test_signed_tag_passes(self):
        key = os.path.join(self.t, "key")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "release", "-f", key], check=True)
        self.git("-c", "gpg.format=ssh", "-c", f"user.signingkey={key}", "tag", "-s", "v1.0.0", "-m",
                 "pvebreakglass v1.0.0")
        self.assertIn(BEGIN_SIG, self.git("cat-file", "tag", "v1.0.0"))
        self.assertPasses("refs/tags/v1.0.0")

    def test_tag_message_scanned(self):
        self.git("tag", "-a", "v1.0.0", "-m", "built at secretsite")
        self.assertRefused("refs/tags/v1.0.0", "secretsite")

    def test_text_inside_a_signature_block_still_scanned(self):
        msg = f"v1.0.0\n{BEGIN_SIG}\nsecretsite\n{END_SIG}\n"
        self.git("tag", "-a", "v1.0.0", "-m", msg)
        self.assertRefused("refs/tags/v1.0.0", "secretsite")

    def test_tagger_scanned(self):
        self.env |= {"GIT_COMMITTER_EMAIL": "me@secretsite.lan"}
        self.git("tag", "-a", "v1.0.0", "-m", "x")
        self.assertRefused("refs/tags/v1.0.0", "secretsite")

    def test_tag_name_scanned(self):
        self.git("tag", "-a", "secretsite-1", "-m", "x")
        self.assertRefused("refs/tags/secretsite-1", "secretsite")

    def test_tag_off_default_branch_refused(self):
        self.git("commit", "-q", "--allow-empty", "-m", "not pushed")
        self.git("tag", "-a", "v1.0.0", "-m", "x")
        self.assertRefused("refs/tags/v1.0.0", "isn't on origin's default branch")

    def test_local_branch_named_like_the_remote_doesnt_count(self):
        self.git("commit", "-q", "--allow-empty", "-m", "not pushed")
        self.git("branch", "origin/main")   # refs/heads/origin/main, which a short name would resolve to first
        self.git("tag", "-a", "v1.0.0", "-m", "x")
        self.assertRefused("refs/tags/v1.0.0", "isn't on origin's default branch")

    def test_remote_head_preferred(self):
        self.git("commit", "-q", "--allow-empty", "-m", "on dev")
        self.git("update-ref", "refs/remotes/origin/dev", "HEAD")
        self.git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/dev")
        self.git("tag", "-a", "v1.0.0", "-m", "x")
        self.assertPasses("refs/tags/v1.0.0")

    def test_no_fallback_to_origin_for_another_remote(self):
        self.git("remote", "add", "upstream", os.path.join(self.t, "origin.git"))   # never fetched
        self.git("tag", "-a", "v1.0.0", "-m", "x")
        self.assertRefused("refs/tags/v1.0.0", "isn't on upstream's default branch", remote="upstream")

    def test_branch_pushed_to_a_tag_name_needs_the_default_branch(self):
        self.git("commit", "-q", "--allow-empty", "-m", "not pushed")
        self.assertRefused("refs/tags/v1.0.0", "isn't on origin's default branch", lref="refs/heads/main")

    def test_tag_pushed_to_a_branch_name_refused(self):
        self.git("tag", "-a", "v1.0.0", "-m", "x")
        self.assertRefused("refs/heads/release", "isn't this checkout's HEAD", lref="refs/tags/v1.0.0")

    def test_tag_of_a_blob_refused(self):
        self.git("tag", "v1.0.0", self.rev("HEAD:tools/scan_site_data.py"))
        self.assertRefused("refs/tags/v1.0.0", "isn't on origin's default branch")

    def test_tag_with_no_default_branch_refused(self):
        self.git("update-ref", "-d", "refs/remotes/origin/main")
        self.git("tag", "-a", "v1.0.0", "-m", "x")
        self.assertRefused("refs/tags/v1.0.0", "none found")

    def test_tag_of_a_tag_refused(self):
        self.git("tag", "-a", "inner", "-m", "x")
        self.git("tag", "-a", "v1.0.0", "-m", "x", "inner")
        self.assertRefused("refs/tags/v1.0.0", "tags a tag, not a commit")

    def test_tag_from_a_coding_agent_refused(self):
        self.git("tag", "-a", "v1.0.0", "-m", "x")
        self.assertRefused("refs/tags/v1.0.0", "releases are the maintainer's", env={"CLAUDECODE": "1"})


if __name__ == "__main__":
    unittest.main()

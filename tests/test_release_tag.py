"""tools/verify-release-tag.sh: what release.yml refuses to publish.

Each test builds a small repo in a temporary directory: main with a merged PR (a merge commit whose second parent is
a branch commit), throwaway SSH keys, and tags made with `git tag -s`. Nothing touches this checkout's own tags.
"""

import base64
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
VERIFY = os.path.join(HERE, "..", "tools", "verify-release-tag.sh")
ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")} | {
    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.org", "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.org", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
RSA_MIN = 3072   # bits: the smallest RSA key that may sign a release


def key_problem(ktype, b64):
    """Why a public key may not sign a release, or None: Ed25519 (a security key's too), or RSA of RSA_MIN bits or
    more. The type inside the key must be the one named."""
    if ktype not in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com", "ssh-rsa"):
        return f"type {ktype}"
    blob, parts = base64.b64decode(b64, validate=True), []
    while blob:
        n = int.from_bytes(blob[:4], "big")
        if len(blob) < 4 + n:
            return "cut short"
        parts.append(blob[4:4 + n])
        blob = blob[4 + n:]
    if not parts or parts[0] != ktype.encode():
        return f"not a {ktype} key inside"
    if ktype == "ssh-rsa":   # its name, the exponent, the modulus
        if len(parts) != 3:
            return "not an RSA key"
        bits = int.from_bytes(parts[2], "big").bit_length()
        if bits < RSA_MIN:
            return f"RSA of {bits} bits"
    return None


@unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen (openssh-client)")
class VerifyReleaseTag(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = os.path.join(t.name, "repo")
        os.mkdir(self.d)
        self.keys = {}
        for name in ("release", "other"):
            k = os.path.join(t.name, name)
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", k], check=True)
            with open(k + ".pub", encoding="utf-8") as f:
                self.keys[name] = (k, f.read().split()[:2])
        self.signers = os.path.join(t.name, "allowed_signers")
        self.allow("release")
        self.git("init", "-q", "-b", "main")
        self.commit("0.1.0", "one")
        self.git("checkout", "-q", "-b", "pr")
        self.commit("0.1.0", "on the branch")
        self.branch_commit = self.head()
        self.git("checkout", "-q", "main")
        self.git("merge", "-q", "--no-ff", "-m", "Merge pull request from pr", "pr")
        self.merge = self.head()

    def git(self, *args):
        return subprocess.run(["git", "-C", self.d, *args], check=True, env=ENV, capture_output=True,
                              text=True).stdout.strip()

    def head(self):
        return self.git("rev-parse", "HEAD")

    def commit(self, version, msg):
        with open(os.path.join(self.d, "VERSION"), "w", encoding="utf-8") as f:
            f.write(version + "\n")
        with open(os.path.join(self.d, "f"), "a", encoding="utf-8") as f:
            f.write(msg + "\n")
        self.git("add", "VERSION", "f")
        self.git("commit", "-q", "-m", msg)

    def allow(self, *names, text=None):
        with open(self.signers, "w", encoding="utf-8") as f:
            f.write("# who may sign a release\n")
            f.write(text if text is not None else
                    "".join(f'{n} namespaces="git" {" ".join(self.keys[n][1])}\n' for n in names))

    def tag(self, tag, at=None, key="release", sign="signed"):
        how = {"signed": ["-s"], "annotated": ["-a"], "lightweight": []}[sign]
        self.git("-c", "gpg.format=ssh", "-c", f"user.signingkey={self.keys[key][0]}", "tag", *how,
                 *(["-m", f"pvebreakglass {tag}"] if how else []), tag, at or self.merge)

    def verify(self, tag):
        r = subprocess.run(["bash", VERIFY, tag, self.signers, "main"], cwd=self.d, env=ENV, capture_output=True,
                           text=True, check=False)
        return r.returncode, r.stdout + r.stderr

    def assertRefused(self, tag, why):
        code, out = self.verify(tag)
        self.assertEqual(code, 1, out)
        self.assertIn(why, out)

    def test_a_signed_tag_of_a_merge_on_main_passes(self):
        self.tag("v0.1.0")
        code, out = self.verify("v0.1.0")
        self.assertEqual(code, 0, out)
        self.assertIn(f"v0.1.0: signed by an allowed key, VERSION 0.1.0, {self.merge[:12]} on main", out)

    def test_any_allowed_key_passes(self):
        self.allow("other", "release")
        self.tag("v0.1.0", key="other")
        self.assertEqual(self.verify("v0.1.0")[0], 0)

    def test_an_rsa_key_signs_a_release(self):
        k = os.path.join(os.path.dirname(self.d), "rsa")
        subprocess.run(["ssh-keygen", "-q", "-t", "rsa", "-b", str(RSA_MIN), "-N", "", "-f", k], check=True)
        with open(k + ".pub", encoding="utf-8") as f:
            self.keys["rsa"] = (k, f.read().split()[:2])
        self.tag("v0.1.0", key="rsa")
        self.assertRefused("v0.1.0", "isn't signed by a key in")   # not listed yet
        self.allow("rsa")
        code, out = self.verify("v0.1.0")
        self.assertEqual(code, 0, out)

    def test_an_unsigned_annotated_tag_is_refused(self):
        self.tag("v0.1.0", sign="annotated")
        self.assertRefused("v0.1.0", "isn't signed by a key in")

    def test_a_lightweight_tag_is_refused(self):
        self.tag("v0.1.0", sign="lightweight")
        self.assertRefused("v0.1.0", "isn't an annotated tag")

    def test_a_key_not_in_the_file_is_refused(self):
        self.tag("v0.1.0", key="other")
        self.assertRefused("v0.1.0", "isn't signed by a key in")

    def test_a_pgp_signature_never_counts(self):
        """git takes it from the keyring of whoever runs this: here, a gpg on PATH that says any signature is good."""
        self.tag("v0.1.0", sign="annotated")
        begin, end = ("-" * 5 + w + " PGP SIGNATURE" + "-" * 5 for w in ("BEGIN", "END"))
        body = self.git("cat-file", "tag", "v0.1.0") + f"\n{begin}\n\niQ==\n{end}\n"
        oid = subprocess.run(["git", "-C", self.d, "hash-object", "-t", "tag", "-w", "--stdin"], input=body, check=True,
                             env=ENV, capture_output=True, text=True).stdout.strip()
        self.git("update-ref", "refs/tags/v0.1.0", oid)
        bin_ = os.path.join(os.path.dirname(self.d), "bin")
        os.mkdir(bin_)
        with open(os.path.join(bin_, "gpg"), "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\ncat >/dev/null\necho '[GNUPG:] NEWSIG'\n"
                    "echo '[GNUPG:] GOODSIG 0123456789ABCDEF t'\necho '[GNUPG:] TRUST_ULTIMATE 0 pgp'\n")
        os.chmod(os.path.join(bin_, "gpg"), 0o755)
        env = ENV | {"PATH": f"{bin_}:{os.environ['PATH']}"}
        plain = subprocess.run(["git", "-C", self.d, "verify-tag", "v0.1.0"], env=env, capture_output=True, check=False)
        self.assertEqual(plain.returncode, 0, plain.stderr)      # git alone takes it
        r = subprocess.run(["bash", VERIFY, "v0.1.0", self.signers, "main"], cwd=self.d, env=env, capture_output=True,
                           text=True, check=False)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("isn't signed by a key in", r.stderr)

    def test_a_signed_tag_under_another_name_is_refused(self):
        self.tag("v0.0.9")
        self.git("update-ref", "refs/tags/v0.1.0", self.git("rev-parse", "refs/tags/v0.0.9"))
        self.assertRefused("v0.1.0", "its tag object is named 'v0.0.9'")

    def test_no_allowed_signer_is_refused(self):
        self.tag("v0.1.0")
        self.allow(text="")
        self.assertRefused("v0.1.0", "no allowed signer in")
        os.remove(self.signers)
        self.assertRefused("v0.1.0", "no allowed signer in")

    def test_a_commit_only_on_the_branch_is_refused(self):
        self.tag("v0.1.0", at=self.branch_commit)
        self.assertRefused("v0.1.0", "isn't on main's first-parent history")

    def test_the_tag_must_match_version(self):
        self.tag("v0.2.0")
        self.assertRefused("v0.2.0", "its VERSION says 0.1.0")

    def test_the_tag_must_be_a_version(self):
        for tag, why in (("v0.0.0", "0.0.0 means unreleased"), ("v1.0", "isn't vX.Y.Z"), ("0.1.0", "isn't vX.Y.Z")):
            with self.subTest(tag=tag):
                self.assertRefused(tag, why)

    def test_a_missing_tag_is_refused(self):
        self.assertRefused("v0.1.0", "isn't an annotated tag")


class AllowedSigners(unittest.TestCase):
    FILE = os.path.join(HERE, "..", ".github", "allowed_signers")

    def keys(self):
        with open(self.FILE, encoding="utf-8") as f:
            return [line.split() for line in f if line.strip() and not line.startswith("#")]

    def test_the_repos_signers_file_is_well_formed(self):
        """main's .github/allowed_signers, which release.yml reads: each key line ssh-keygen's format, namespace git,
        principal pvebreakglass-release, a key key_problem takes. No key at all is allowed (nothing can be released
        until one is added)."""
        for k in self.keys():
            with self.subTest(principal=k[0]):
                self.assertEqual(len(k), 4, k)
                self.assertEqual(k[0], "pvebreakglass-release")
                self.assertEqual(k[1], 'namespaces="git"')
                self.assertIsNone(key_problem(k[2], k[3]))

    @unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen (openssh-client)")
    def test_which_keys_may_be_listed(self):
        def made(*how):
            with tempfile.TemporaryDirectory() as t:
                subprocess.run(["ssh-keygen", "-q", *how, "-N", "", "-f", f"{t}/k"], check=True)
                with open(f"{t}/k.pub", encoding="utf-8") as f:
                    return f.read().split()[:2]
        rsa = made("-t", "rsa", "-b", "3072")
        ed25519 = made("-t", "ed25519")
        self.assertIsNone(key_problem(*rsa))
        self.assertIsNone(key_problem(*ed25519))
        self.assertEqual(key_problem(*made("-t", "rsa", "-b", "2048")), "RSA of 2048 bits")
        self.assertEqual(key_problem(*made("-t", "ecdsa", "-b", "256")), "type ecdsa-sha2-nistp256")
        self.assertEqual(key_problem("ssh-rsa", ed25519[1]), "not a ssh-rsa key inside")   # a name isn't enough
        self.assertEqual(key_problem("ssh-rsa", rsa[1][:400]), "cut short")

    @unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen (openssh-client)")
    def test_without_a_key_in_it_every_tag_is_refused(self):
        """With the repo's file as it is now, before a key is added, even a well-made release tag is refused."""
        if self.keys():
            self.skipTest("the repo's file lists a key")
        with tempfile.TemporaryDirectory() as t:
            d = os.path.join(t, "repo")
            key = os.path.join(t, "k")
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
            def git(*args):
                subprocess.run(["git", "-C", d, *args], check=True, env=ENV, capture_output=True)
            os.mkdir(d)
            git("init", "-q", "-b", "main")
            with open(os.path.join(d, "VERSION"), "w", encoding="utf-8") as f:
                f.write("0.1.0\n")
            git("add", "VERSION")
            git("commit", "-q", "-m", "one")
            git("-c", "gpg.format=ssh", "-c", f"user.signingkey={key}", "tag", "-s", "-m", "pvebreakglass v0.1.0",
                "v0.1.0")
            r = subprocess.run(["bash", VERIFY, "v0.1.0", os.path.abspath(self.FILE), "main"], cwd=d, env=ENV,
                               capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("no allowed signer in", r.stderr)


if __name__ == "__main__":
    unittest.main()

"""tools/scan-site-data.sh: finds what it should, passes what it should.

The fixtures are built at run time from pieces, so this file itself holds no address, MAC or token for the
scanner to find when it scans the repo.
"""

import os
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCAN = os.path.join(HERE, "..", "tools", "scan-site-data.sh")


def dotted(*parts):
    return ".".join(str(p) for p in parts)


def coloned(*parts):
    return ":".join(parts)


class ScanSiteData(unittest.TestCase):
    def scan(self, content, *args, history=False, env=None, control=None):
        """env: more environment for git and the scanner; control(d, env): called on the repo before the scan."""
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "f.txt"), "w") as f:
                f.write(content)
            env = dict(os.environ, **(env or {}))
            if history:
                genv = dict(env, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.org",
                            GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.org")
                for c in (["init", "-q"], ["add", "f.txt"], ["commit", "-qm", "one"], ["rm", "-q", "f.txt"],
                          ["commit", "-qm", "two"]):
                    subprocess.run(["git", "-C", d, *c], check=True, env=genv)
            if control:
                control(d, env)
            r = subprocess.run(["bash", SCAN, *args, d], check=False, capture_output=True, text=True, env=env)
            return r.returncode, r.stdout

    def assertHit(self, content, category, *args):
        code, out = self.scan(content, *args)
        self.assertEqual(code, 1, out)
        self.assertIn(category, out)

    def assertClean(self, content, *args):
        code, out = self.scan(content, *args)
        self.assertEqual(code, 0, out)

    def test_private_ipv4(self):
        for ip in (dotted(10, 1, 2, 3), dotted(172, 20, 0, 1), dotted(192, 168, 7, 9), dotted(100, 64, 0, 1)):
            self.assertHit(f"host {ip} here\n", "private-ipv4")

    def test_public_ipv4(self):
        self.assertHit(f"wan {dotted(8, 8, 4, 4)}\n", ": ipv4:")

    def test_documentation_ipv4_allowed(self):
        self.assertClean(" ".join([dotted(192, 0, 2, 10), dotted(198, 51, 100, 1), dotted(203, 0, 113, 5),
                                   dotted(127, 0, 0, 1), dotted(0, 0, 0, 0), dotted(255, 255, 255, 0)]) + "\n")

    def test_not_an_address(self):
        self.assertClean(f"version {dotted(1, 2, 3, 4, 5)} and {dotted(999, 1, 1, 1)}\n")

    def test_ipv6(self):
        self.assertHit("ula " + coloned("fd12", "3456", "789a", "", "1") + "\n", "private-ipv6")
        self.assertClean("docs " + "2001:db8::1 and a[1::2]\n")

    def test_mac(self):
        self.assertHit("mac " + coloned("bc", "24", "11", "aa", "bb", "cc") + "\n", "mac")
        self.assertClean("doc mac " + coloned("00", "00", "5e", "00", "53", "01") + "\n")

    def test_key_material(self):
        self.assertHit("-----" + "BEGIN OPENSSH PRIVATE KEY" + "-----\n", "pem-block")
        self.assertHit("ssh-" + "ed25519 AAAA" + "C3NzaC1lZDI1NTE5AAAAIExample" + " me\n", "ssh-public-key")
        for word in ("mldsa44-ed25519", "mldsa44-ed25519-cert", "mldsa87-p384", "mldsa87-p384-cert"):
            self.assertHit(f"ssh-{word} AAAA" + "E3NzaC1tbGRzYTQ0Example" + " me\n", "ssh-public-key")

    def test_tokens_redacted(self):
        tok = "gh" + "p_" + "A" * 36
        code, out = self.scan(f"token {tok}\n")
        self.assertEqual(code, 1, out)
        self.assertIn("github-token", out)
        self.assertNotIn(tok, out)
        for t in ("xo" + "xb-" + "1" * 12, "github" + "_pat_" + "B" * 30, "op" + "s_" + "eyJ" + "C" * 30):
            self.assertHit(f"{t}\n", "token" if "pat" not in t else "github-pat")

    def test_a_1password_token_starts_a_word(self):
        tok = "op" + "s_" + "eyJ" + "D" * 30
        for line in (f"{tok}\n", f"OP_SERVICE_ACCOUNT_TOKEN={tok}\n", f"token: '{tok}'\n", f"x({tok})\n"):
            self.assertHit(line, "1password-token")
        self.assertClean("def test_a_run_that_sto" + "ps_the_build_when_its_parent_is_gone(self):\n")
        self.assertClean("the_" + "ops_" + "e" * 30 + "\n")

    def test_site_denylist(self):
        with tempfile.NamedTemporaryFile("w", suffix=".deny", delete=False) as f:
            f.write("# comment\n" + r"\bgw-" + "lab" + r"\b" + "\n")
        try:
            self.assertHit("ssh " + "gw-" + "lab now\n", "site-pattern", "--denylist", f.name)
            self.assertClean("ssh " + "gw-" + "laboratory now\n", "--denylist", f.name)
        finally:
            os.unlink(f.name)

    def test_a_broken_invocation_exits_2(self):
        """An unreadable denylist is a usage error (2), not a finding (1)."""
        code, out = self.scan("nothing to see\n", "--denylist", os.path.join(HERE, "no-such-denylist"))
        self.assertEqual(code, 2, out)

    def test_allowlist(self):
        ip = dotted(10, 9, 9, 9)
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("^" + ip.replace(".", r"\.") + "$\n")
        try:
            self.assertClean(f"{ip}\n", "--allow", f.name)
        finally:
            os.unlink(f.name)

    def test_history_finds_removed_lines(self):
        code, out = self.scan(f"gone {dotted(10, 3, 3, 3)}\n", "--history", history=True)
        self.assertEqual(code, 1, out)
        self.assertIn("history ", out)

    def history(self, change, *args):
        """A repo with one clean commit, then change(d, git), scanned with --history: (exit status, output)."""
        def control(d, env):
            genv = dict(env, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.org", GIT_COMMITTER_NAME="t",
                        GIT_COMMITTER_EMAIL="t@example.org")
            change(d, lambda *a, **kw: subprocess.run(["git", "-C", d, *a], check=True, env=genv, capture_output=True,
                                                      text=True, **kw).stdout.strip())
        return self.scan("clean\n", "--history", *args, history=True, control=control)

    def test_history_finds_a_commit_message(self):
        ip = dotted(10, 3, 3, 3)
        for msg in (f"about {ip}", f"subject\n\n@@scan-commit {ip}", f"subject\n\n@@scan-commit-{'0' * 32} {ip}"):
            with self.subTest(msg=msg):   # no line of a message passes for the scan's own marker
                code, out = self.history(lambda d, git, m=msg: git("commit", "-q", "--allow-empty", "-m", m))
                self.assertEqual(code, 1, out)
                self.assertRegex(out, r"history [0-9a-f]{12}: private-ipv4: ")

    def test_utf16_and_binary_files(self):
        ip = dotted(10, 3, 3, 3)
        for name, data in (("LE", f"host {ip}\n".encode("utf-16")), ("BE", f"host {ip}\n".encode("utf-16-be")),
                           ("binary", b"\x7fELF\0\1\2\0host\0" + ip.encode() + b"\0name=x\0")):
            def add(d, git, data=data, gone=False):
                with open(os.path.join(d, "x.bin"), "wb") as f:
                    f.write(data)
                if gone:
                    git("add", "x.bin")
                    git("commit", "-qm", "add")
                    git("rm", "-q", "x.bin")
                    git("commit", "-qm", "remove")
            with self.subTest(name=name):
                code, out = self.history(add)
                self.assertEqual(code, 1, out)
                self.assertEqual(out.count("x.bin:1: private-ipv4: " + ip), 1, out)
                code, out = self.history(lambda d, git, add=add: add(d, git, gone=True))
                self.assertEqual(code, 1, out)
                self.assertIn("history ", out)

    def test_history_finds_a_tags_name_and_message(self):
        ip = dotted(10, 3, 3, 3)

        def nested(d, git):
            git("tag", "-a", "-m", f"at {ip}", "inner")
            git("tag", "-a", "-m", "outer", "outer", "inner")
            git("tag", "-d", "inner")
        for name, change in (("message", lambda d, git: git("tag", "-a", "-m", f"at {ip}", "v1")),
                             ("name", lambda d, git: git("tag", f"at-{ip}")),
                             ("nested", nested)):
            with self.subTest(name=name):
                code, out = self.history(change)
                self.assertEqual(code, 1, out)
                self.assertRegex(out, r"(?m)^tag \S+: private-ipv4: ")

    def test_a_tag_object_is_scanned_whole_but_for_its_signature(self):
        begin, end = ("-" * 5 + w + " SSH SIGNATURE" + "-" * 5 for w in ("BEGIN", "END"))
        ip = dotted(10, 3, 3, 3)

        def tag(tagger="t", message="release", tail=()):
            def change(d, git):
                body = [f"object {git('rev-parse', 'HEAD')}", "type commit", "tag v1",
                        f"tagger {tagger} <t@example.org> 1800000000 +0000", "", message, *tail]
                oid = git("hash-object", "-t", "tag", "-w", "--stdin", input="\n".join(body) + "\n")
                git("update-ref", "refs/tags/v1", oid)
            return change
        sig = (begin, "U1NIU0lHAAAAAQ==", end)
        code, out = self.history(tag(tail=sig))
        self.assertEqual(code, 0, out)
        for name, change in (("tagger", tag(tagger=ip, tail=sig)), ("message", tag(message=ip, tail=sig)),
                             ("in the block", tag(tail=(begin, f"Comment: {ip}", "U1NIU0lH", end))),
                             ("after it", tag(tail=(*sig, ip))), ("not a signature", tag(tail=(begin, ip, end)))):
            with self.subTest(name=name):
                code, out = self.history(change)
                self.assertEqual(code, 1, out)
                self.assertIn("tag v1: private-ipv4", out)

    def test_an_authenticators_url(self):
        b32 = "ABCDEFGH" + "234567AB"
        for url in ("otp" + f"auth://totp/x:root?secret={b32}&issuer=x",
                    "otp" + f"auth://totp/My Lab:root?issuer=x&amp;secret={b32}",
                    "otp" + f"auth://totp/x?issuer=x&secret={b32}",
                    "OTP" + f"AUTH://TOTP/x?SECRET={b32.lower()}",
                    "otp" + "auth-migration://offline?data=" + "C" * 40):
            with self.subTest(url=url):
                code, out = self.scan(f'uri = "{url}"\n')
                self.assertEqual(code, 1, out)
                self.assertIn("otpauth-secret", out)
                self.assertNotIn(b32, out)
        self.assertClean("otp" + "auth://totp/x:root?secret={secret}&issuer=x\n")

    def test_an_address_beside_an_underscore_or_after_a_colon(self):
        v4, v6 = dotted(10, 1, 2, 3), coloned("fd12", "3456", "789a", "", "1")
        mac = coloned("bc", "24", "11", "aa", "bb", "cc")
        for line, cat in ((f"host_{v4}", "private-ipv4"), (f"{v4}_old", "private-ipv4"), (f"ip:{v4}", "private-ipv4"),
                          (f"addr:{v6}", "private-ipv6"), (f"node:{v6}", "private-ipv6"), (f"add:{v6}", "private-ipv6"),
                          (f"'ip':{v6}", "private-ipv6"), (f"ip_{v6}", "private-ipv6"), (f"mac:{mac}", ": mac:"),
                          (f"from {v6}: icmp_seq=1", "private-ipv6"), (f"{mac}: up", ": mac:"),
                          (f"a:addr:{v6}", "private-ipv6"), (f"net:mac:{mac}", ": mac:"),
                          (f"{v6[:-1]}/64", "private-ipv6"),
                          (f"net0_{mac}", ": mac:")):
            with self.subTest(line=line):
                code, out = self.scan(line + "\n")
                self.assertEqual(code, 1, out)
                self.assertIn(cat, out)
                self.assertEqual(len(out.splitlines()), 1, "found once")
        self.assertHit(v6 + "\n", "private-ipv6")
        self.assertClean(coloned(*["ab"] * 7) + " " + coloned(*["cd"] * 16) + "\n")   # 7 bytes, 16: not a MAC
        self.assertClean("addr:2001:db8::1 2001:db8::1: at:12:34:56 std::vector v" + dotted(1, 2, 3, 4) + "\n")

    def test_history_ignores_global_attributes(self):
        """A global attributes file can't hide a patch from --history. A diff driver whose textconv prints nothing
        empties it in a plain git log -p --text; scan_history stops that twice over: --no-textconv turns such drivers
        off, and core.attributesFile=/dev/null doesn't read the file at all (defence in depth: no attribute is known to
        hide a patch past --text, --no-textconv and --no-ext-diff). Either alone keeps this test passing; it fails only
        if both go."""
        ip = dotted(10, 3, 3, 3)
        with tempfile.TemporaryDirectory() as t:
            attrs, cfg = os.path.join(t, "attributes"), os.path.join(t, "gitconfig")
            with open(attrs, "w") as f:
                f.write("* diff=hide\n")
            with open(cfg, "w") as f:
                f.write(f'[core]\n\tattributesFile = {attrs}\n[diff "hide"]\n\ttextconv = true\n')

            def control(d, env):   # with that config a plain log hides the address: the scan below must not
                log = subprocess.run(["git", "-C", d, "log", "-p", "--text"], check=True, env=env,
                                     capture_output=True, text=True).stdout
                self.assertNotIn(ip, log)

            code, out = self.scan(f"gone {ip}\n", "--history", history=True,
                                  env={"GIT_CONFIG_GLOBAL": cfg, "GIT_CONFIG_NOSYSTEM": "1"}, control=control)
        self.assertEqual(code, 1, out)
        self.assertIn("history ", out)


if __name__ == "__main__":
    unittest.main()

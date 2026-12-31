"""install: the CA, the sshd files with their checks and roll-back, the watcher unit. No real sshd or systemd: _run
is replaced by a fake that answers like them."""

import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from _pbg import KEYS, POINT, config, line, pbg, rsa_line

CA_PUB = KEYS["rsa"]   # what --create-ca makes by default
# What sshd -T prints as casignaturealgorithms: Debian 13's 10.0, then 10.7's, which has both hybrids
SIGNS_10_0 = ("ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com,"
              "sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256")
SIGNS_10_7 = SIGNS_10_0 + ",ssh-mldsa44-ed25519,ssh-mldsa87-p384"


class FakeSystem:
    def __init__(self, cfg):
        self.cfg, self.calls = cfg, []
        self.sshd_t_rc, self.reload_rc, self.keyscan, self.override = 0, 0, "127.0.0.1 ssh-ed25519 AAAA\n", None
        self.before = None   # PermitRootLogin while the key-only drop-in isn't there yet
        self.signs, self.mixed_case = SIGNS_10_0, False
        self.journal_end = "s=1;i=5"   # the last line's position, None for an empty journal, or what journalctl raises
        self.starts = 0   # the watcher's, as systemd counts them: it refuses a sixth within 10 s
        self.reset_rc = 0
        self.positions = []   # the watcher's saved one at each reload of sshd and restart of the watcher

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        out, rc = "", 0
        if cmd in (["systemctl", "reload", "ssh"], ["systemctl", "restart", pbg.UNIT]):
            f = pathlib.Path(self.cfg.watch_cursor)
            self.positions.append((cmd[1], f.read_text().strip() if f.exists() else None))
        if cmd == ["systemctl", "restart", pbg.UNIT]:
            self.starts += 1
            rc = int(self.starts > 5)
        elif cmd == ["systemctl", "reset-failed", pbg.UNIT]:
            rc = self.reset_rc
            if rc == 0:
                self.starts = 0
        elif cmd[:2] == ["sshd", "-t"]:
            rc = self.sshd_t_rc
        elif cmd[:2] == ["sshd", "-T"]:
            out = (f"trustedusercakeys {self.cfg.sshd_dir}/pvebreakglass-ca.pub\npermitrootlogin without-password\n"
                   f"passwordauthentication no\nkbdinteractiveauthentication no\ncasignaturealgorithms {self.signs}\n")
            key_only = pathlib.Path(f"{self.cfg.sshd_dir}/sshd_config.d/00-pvebreakglass-key-only.conf")
            if self.before and not key_only.exists():
                out = out.replace("permitrootlogin without-password", f"permitrootlogin {self.before}")
            if self.override:
                out = out.replace(*self.override)
            if self.mixed_case:   # as OpenSSH prints it from 10.4
                for k in ("TrustedUserCAKeys", "PermitRootLogin", "PasswordAuthentication",
                          "KbdInteractiveAuthentication", "CASignatureAlgorithms"):
                    out = out.replace(k.lower() + " ", k + " ")
        elif cmd[:1] == ["ip"]:
            out = "2: eth0    inet 192.0.2.5/24 brd 192.0.2.255 scope global eth0\\       valid_lft forever\n"
        elif cmd[:3] == ["systemctl", "reload", "ssh"]:
            rc = self.reload_rc
        elif cmd[:1] == ["journalctl"] and isinstance(self.journal_end, Exception):
            raise self.journal_end
        elif cmd[:1] == ["journalctl"] and self.journal_end:
            out = json.dumps({"__CURSOR": self.journal_end, "MESSAGE": "the last line"}) + "\n"
        elif cmd[:1] == ["ssh-keyscan"]:
            out = self.keyscan
        elif cmd[:2] == ["ssh-keygen", "-q"]:   # making the CA
            f, how = cmd[cmd.index("-f") + 1], tuple(cmd[2:cmd.index("-N")])
            made = next(name for name, t in pbg.KEY_TYPES.items() if t.make == how)
            pathlib.Path(f).write_text(f"PRIVATE {made}\n")
            pathlib.Path(f + ".pub").write_text(KEYS[made] + " pvebreakglass-ca\n")
        elif cmd[:2] == ["ssh-keygen", "-y"]:
            out = KEYS[pathlib.Path(cmd[-1]).read_text().split()[1]] + "\n"
        elif cmd[:2] == ["ssh-keygen", "-lf"]:
            out = "256 SHA256:fingerprint pvebreakglass-ca (ED25519)\n" if os.path.exists(cmd[2]) else ""
        return mock.Mock(returncode=rc, stdout=out, stderr="")


class InstallTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg = config(self.tmp.name)
        self.sys = FakeSystem(self.cfg)
        bin_ = pathlib.Path(self.tmp.name, "pvebreakglass")
        bin_.write_text("")
        for p in (mock.patch.object(pbg, "_run", self.sys), mock.patch.object(pbg.time, "sleep"),
                  mock.patch.object(pbg, "BIN", str(bin_)), mock.patch("builtins.print")):
            p.start()
            self.addCleanup(p.stop)
        self.files = pbg.sshd_files(self.cfg, [CA_PUB])

    def read(self, p):
        return pathlib.Path(p).read_text() if pathlib.Path(p).exists() else None

    def test_no_ca_without_create(self):
        with self.assertRaisesRegex(pbg.SetupError, "--create-ca"):
            pbg.install(self.cfg, [])
        self.assertFalse(pathlib.Path(self.cfg.ca).exists())

    def test_fresh_install(self):
        pbg.install(self.cfg, ["--create-ca"])
        self.assertEqual(self.read(self.cfg.ca), "PRIVATE rsa\n")
        for p, want in self.files.items():
            self.assertEqual(self.read(p), want, p)
        self.assertIn("TrustedUserCAKeys", self.read(f"{self.cfg.sshd_dir}/sshd_config.d/pvebreakglass-ca.conf"))
        self.assertIn("PermitRootLogin prohibit-password",
                      self.read(f"{self.cfg.sshd_dir}/sshd_config.d/00-pvebreakglass-key-only.conf"))
        self.assertEqual(self.read(f"{self.cfg.unit_dir}/{pbg.UNIT}"), pbg.unit_text())
        self.assertIn(["systemctl", "reload", "ssh"], self.sys.calls)
        self.assertIn(["systemctl", "restart", pbg.UNIT], self.sys.calls)
        sshd_T = [c for c in self.sys.calls if c[:2] == ["sshd", "-T"]]
        addrs = ["127.0.0.1", "192.0.2.1", "2001:db8::1", "192.0.2.5"]   # does it take the CA's type, could the
        self.assertEqual([c[3].split("addr=")[1] for c in sshd_T], addrs * 3)   # drop-in widen it, and after writing

    def test_second_run_changes_nothing_and_existing_ca_kept(self):
        pbg.install(self.cfg, ["--create-ca"])
        self.sys.calls.clear()
        pbg.install(self.cfg, ["--create-ca"])
        self.assertNotIn(["systemctl", "reload", "ssh"], self.sys.calls)
        self.assertFalse(any(c[:2] == ["ssh-keygen", "-q"] for c in self.sys.calls))

    def test_the_watcher_starts_from_before_sshd_trusted_the_ca(self):
        """So a login during or just after a first install is announced. A position it saved itself is left alone."""
        pbg.install(self.cfg, ["--create-ca"])
        self.assertEqual(self.sys.positions, [("reload", "s=1;i=5"), ("restart", "s=1;i=5")])
        self.sys.positions.clear()
        pbg.save_cursor(pbg.Run(self.cfg), "s=1;i=7")   # the watcher, at a login it announced
        self.sys.journal_end = "s=1;i=9"
        pbg.install(self.cfg, [])
        self.assertEqual(self.sys.positions, [("restart", "s=1;i=7")])

    def test_installs_in_quick_succession_all_start_the_watcher(self):
        pbg.install(self.cfg, ["--create-ca"])
        for _ in range(7):
            pbg.install(self.cfg, [])
        self.assertEqual(sum(c == ["systemctl", "restart", pbg.UNIT] for c in self.sys.calls), 8)

    def test_a_watcher_that_doesnt_start_is_still_an_error(self):
        """And a reset that fails (a unit systemd hasn't loaded) isn't one."""
        self.sys.reset_rc = 1
        pbg.install(self.cfg, ["--create-ca"])
        self.sys.starts = 5
        with self.assertRaisesRegex(pbg.SetupError, "didn't start"):
            pbg.install(self.cfg, [])

    def test_no_position_to_save_doesnt_stop_install(self):
        """An empty journal, no journalctl, or a slow one: the watcher is started all the same, and looks itself."""
        for end in (None, FileNotFoundError("journalctl"), subprocess.TimeoutExpired("journalctl", 60)):
            with self.subTest(end=end):
                self.sys.journal_end = end
                self.sys.positions.clear()
                with mock.patch.object(pbg.Run, "log") as log:
                    pbg.install(self.cfg, ["--create-ca"])
                self.assertEqual(self.sys.positions[-1], ("restart", None))
                self.assertRegex(log.call_args.args[1], "^no position ")   # the only sign of it on a real node

    def test_key_only_off_removes_the_drop_in(self):
        pbg.install(self.cfg, ["--create-ca"])
        cfg = config(self.tmp.name, root_key_only=False)
        self.sys.cfg = cfg
        pbg.install(cfg, [])
        self.assertIsNone(self.read(f"{cfg.sshd_dir}/sshd_config.d/00-pvebreakglass-key-only.conf"))

    def assert_rolled_back(self, before):
        with self.assertRaisesRegex(pbg.SetupError, "put back"):
            pbg.install(self.cfg, ["--create-ca"])
        for p in self.files:
            self.assertEqual(self.read(p), before.get(p), p)
        self.assertEqual(self.sys.calls[-1], ["systemctl", "reload", "ssh"])
        self.assertEqual(self.read(self.cfg.watch_cursor), "s=1;i=5\n")   # kept: sshd may have trusted the CA a moment

    def test_sshd_t_failure_restores_previous_files(self):
        conf = f"{self.cfg.sshd_dir}/sshd_config.d/pvebreakglass-ca.conf"
        pathlib.Path(conf).parent.mkdir(parents=True)
        pathlib.Path(conf).write_text("# the old one\n")
        self.sys.sshd_t_rc = 1
        self.assert_rolled_back({conf: "# the old one\n"})

    def test_overridden_setting_restores(self):
        self.sys.override = ("passwordauthentication no", "passwordauthentication yes")
        self.assert_rolled_back({})

    def test_reload_failure_restores(self):
        self.sys.reload_rc = 1
        self.assert_rolled_back({})

    def test_sshd_silent_after_reload_restores(self):
        self.sys.keyscan = ""
        self.assert_rolled_back({})

    def test_tool_missing_restores(self):
        real = self.sys.__call__

        def no_sshd(cmd, **kw):
            if cmd[:2] == ["sshd", "-t"]:
                raise FileNotFoundError("sshd")
            return real(cmd, **kw)
        with mock.patch.object(pbg, "_run", no_sshd):
            self.assert_rolled_back({})

    def existing_ca(self, pub):
        pathlib.Path(self.cfg.ca).write_text("PRIVATE\n")
        pathlib.Path(self.cfg.ca + ".pub").write_text(pub + " pvebreakglass-ca\n")

    def test_bad_ca_public_key_refused(self):
        for pub in ("ssh-rsa AAAAB3", rsa_line(2048), "ssh-ed25519 " + "A" * 68, "ssh-ed25519"):
            with self.subTest(pub=pub[:20]):
                self.existing_ca(pub)
                with self.assertRaisesRegex(pbg.SetupError, "isn't a public key of a type it takes"):
                    pbg.install(self.cfg, [])
                self.assertIsNone(self.read(f"{self.cfg.sshd_dir}/pvebreakglass-ca.pub"))

    def test_an_ed25519_ca_from_before_is_kept(self):
        """A cluster set up by an earlier release: the same files as that release wrote, and nothing reloaded."""
        self.existing_ca(KEYS["ed25519"])
        for p, want in pbg.sshd_files(self.cfg, [KEYS["ed25519"]]).items():
            pathlib.Path(p).parent.mkdir(parents=True, exist_ok=True)
            pathlib.Path(p).write_text(want)
        self.assertEqual(self.read(f"{self.cfg.sshd_dir}/pvebreakglass-ca.pub"),
                         f"{KEYS['ed25519']} pvebreakglass-ca\n")
        for opts in ([], ["--create-ca"]):
            pbg.install(self.cfg, opts)
        self.assertNotIn(["systemctl", "reload", "ssh"], self.sys.calls)
        self.assertEqual(self.read(self.cfg.ca + ".pub"), f"{KEYS['ed25519']} pvebreakglass-ca\n")

    def test_the_ca_type_asked_for(self):
        self.sys.signs = SIGNS_10_7
        for kind in pbg.KEY_TYPES:
            with self.subTest(kind=kind):
                for f in (self.cfg.ca, self.cfg.ca + ".pub"):
                    pathlib.Path(f).unlink(missing_ok=True)
                pbg.install(self.cfg, ["--create-ca", "--ca-type", kind])
                self.assertEqual(self.read(f"{self.cfg.sshd_dir}/pvebreakglass-ca.pub"),
                                 KEYS[kind] + " pvebreakglass-ca\n")
        with self.assertRaisesRegex(pbg.SetupError, "is of type mldsa87-p384, not rsa"):   # kept, but not in silence
            pbg.install(self.cfg, ["--create-ca", "--ca-type", "rsa"])

    def test_bad_install_options(self):
        for opts in (["--ca-type", "rsa"], ["--create-ca", "--ca-type"], ["--create-ca", "--ca-type", "dsa"],
                     ["--create-ca", "rsa"], ["--create-ca", "--ca-type", "rsa", "x"]):
            with self.subTest(opts=opts), self.assertRaises(SystemExit):
                pbg.install(self.cfg, opts)
        self.assertEqual(self.sys.calls, [])

    def test_a_ca_type_sshd_doesnt_take_is_refused_before_anything_is_made(self):
        for kind, signs in (("mldsa44-ed25519", SIGNS_10_0), ("mldsa87-p384", SIGNS_10_0 + ",ssh-mldsa44-ed25519"),
                            ("rsa", "ssh-ed25519"), ("ed25519", "none")):
            with self.subTest(kind=kind):
                self.sys.signs = signs
                with self.assertRaisesRegex(pbg.SetupError, f"doesn't take certificates from a CA of type {kind}"):
                    pbg.install(self.cfg, ["--create-ca", "--ca-type", kind])
                self.assertFalse(pathlib.Path(self.cfg.ca).exists())
                self.assertFalse(any(c[:2] == ["ssh-keygen", "-q"] for c in self.sys.calls))

    def test_a_new_ca_whose_key_isnt_laid_out_as_expected(self):
        """What a real mldsa87-p384 key would meet if a release changed its layout: refused, and nothing left."""
        self.sys.signs = SIGNS_10_7
        with mock.patch.dict(KEYS, {"mldsa87-p384": line("ssh-mldsa87-p384", b"\x01" * 2592 + POINT)}), \
                self.assertRaisesRegex(pbg.SetupError, "isn't a public key of a type it takes"):
            pbg.install(self.cfg, ["--create-ca", "--ca-type", "mldsa87-p384"])
        self.assertEqual(os.listdir(self.cfg.priv_dir), [])
        for p in self.files:
            self.assertIsNone(self.read(p), p)
        self.assertNotIn(["systemctl", "reload", "ssh"], self.sys.calls)
        pbg.install(self.cfg, ["--create-ca"])   # and another type can still be made

    def test_the_clusters_ca_of_a_type_this_node_doesnt_take(self):
        """Made on a node with a newer sshd: this node's sshd files stay as they are."""
        self.existing_ca(KEYS["mldsa44-ed25519"])
        with self.assertRaisesRegex(pbg.SetupError, "nothing changed"):
            pbg.install(self.cfg, [])
        for p in self.files:
            self.assertIsNone(self.read(p), p)
        self.assertNotIn(["systemctl", "reload", "ssh"], self.sys.calls)

    def test_one_address_that_doesnt_take_it_is_enough(self):
        real = self.sys.__call__

        def fake(cmd, **kw):
            r = real(cmd, **kw)
            if cmd[:2] == ["sshd", "-T"] and cmd[3].endswith("addr=192.0.2.1"):
                r.stdout = r.stdout.replace("rsa-sha2-512,", "")
            return r
        with mock.patch.object(pbg, "_run", fake):
            self.assertNotIn("rsa", pbg.ca_types(self.cfg))
            self.assertIn("ed25519", pbg.ca_types(self.cfg))

    def test_sshd_t_in_mixed_case(self):
        """OpenSSH prints PermitRootLogin for permitrootlogin from 10.4: read the same, a stricter value too."""
        self.sys.mixed_case = True
        self.sys.before = "no"
        with self.assertRaisesRegex(pbg.SetupError, "PermitRootLogin is no"):
            pbg.install(self.cfg, ["--create-ca"])
        self.sys.before = None
        pbg.install(self.cfg, [])
        self.assertIn(["systemctl", "reload", "ssh"], self.sys.calls)

    def test_status_names_the_types(self):
        said = []
        with mock.patch("builtins.print", side_effect=lambda *a, **kw: said.append(a[0])):
            pbg.status(self.cfg)
            pbg.install(self.cfg, ["--create-ca", "--ca-type", "ecdsa-p384"])
            pbg.status(self.cfg)
            with mock.patch.object(pbg, "effective", return_value=None):   # sshd -T fails: the rest is still said
                pbg.status(self.cfg)
        self.assertEqual([s for s in said if s.startswith("CA type: ")], ["CA type: ecdsa-p384"] * 2)
        self.assertEqual([s for s in said if s.startswith("CA types sshd takes: ")],
                         ["CA types sshd takes: rsa ecdsa-p384 ed25519"] * 2
                         + ["CA types sshd takes: unknown (sshd -T failed for 127.0.0.1)"])

    def test_needs_the_installed_binary(self):
        with mock.patch.object(pbg, "BIN", self.tmp.name + "/missing"), \
                self.assertRaisesRegex(pbg.SetupError, "copy bin/pvebreakglass"):
            pbg.install(self.cfg, ["--create-ca"])



class RotateTest(unittest.TestCase):
    """The CA rotated with an overlap: --new-ca, --sign-with, --drop-ca, on one node, and plain install on another."""

    read = InstallTest.read

    def setUp(self):
        InstallTest.setUp(self)
        pbg.install(self.cfg, ["--create-ca", "--ca-type", "ed25519"])
        self.trust = f"{self.cfg.sshd_dir}/pvebreakglass-ca.pub"
        self.sys.calls.clear()

    def trusted(self):
        """The types of the CAs sshd trusts, in the file's order."""
        return [pbg.ca_kind(" ".join(s.split()[:2])) for s in self.read(self.trust).splitlines()]

    def signs(self):
        """The type of the CA key that signs."""
        return self.read(pbg.signing_ca(self.cfg)).split()[1]

    def test_the_whole_rotation(self):
        pbg.install(self.cfg, ["--new-ca"])
        self.assertEqual((self.trusted(), self.signs()), (["ed25519", "rsa"], "ed25519"))
        self.assertIn(["systemctl", "reload", "ssh"], self.sys.calls)
        self.sys.calls.clear()
        pbg.install(self.cfg, [])   # as on another node: it trusts both too
        self.assertEqual((self.trusted(), self.signs()), (["ed25519", "rsa"], "ed25519"))
        for word, signs in (("new", "rsa"), ("old", "ed25519"), ("old", "ed25519"), ("new", "rsa"), ("new", "rsa")):
            pbg.install(self.cfg, ["--sign-with", word])
            self.assertEqual((self.trusted(), self.signs()), (["ed25519", "rsa"], signs))
        self.assertNotIn(["systemctl", "reload", "ssh"], self.sys.calls)   # which one signs is no change for sshd
        pbg.install(self.cfg, ["--drop-ca"])
        self.assertEqual((self.trusted(), self.signs()), (["rsa"], "rsa"))
        self.assertIn(["systemctl", "reload", "ssh"], self.sys.calls)
        self.assertEqual(sorted(os.listdir(self.cfg.priv_dir)), ["ca", "ca.pub"])
        self.assertEqual(self.read(self.cfg.ca + ".pub"), KEYS["rsa"] + " pvebreakglass-ca\n")

    def test_backing_out_keeps_the_old_ca(self):
        pbg.install(self.cfg, ["--new-ca", "--ca-type", "ecdsa-p384"])
        pbg.install(self.cfg, ["--drop-ca"])
        self.assertEqual((self.trusted(), self.signs()), (["ed25519"], "ed25519"))
        self.assertEqual(sorted(os.listdir(self.cfg.priv_dir)), ["ca", "ca.pub"])

    def test_a_drop_cut_off_at_any_step(self):
        """The new CA signs throughout, whatever signs is trusted after any install, even going back to the old CA
        where it's still there, and running --drop-ca again finishes."""
        real = {n: getattr(os, n) for n in ("replace", "unlink")}
        # before unlinking ca.pub, the rename, unlinking ca-new.pub, then ca-signs-with; and what's run after it
        for stop, then in [(s, t) for s in range(4) for t in ([], ["--sign-with", "new"], ["--sign-with", "old"])]:
            if stop > 1 and then:
                continue   # one CA is left by then: --sign-with is refused
            with self.subTest(stop=stop, then=then):
                for f in os.listdir(self.cfg.priv_dir):
                    os.unlink(f"{self.cfg.priv_dir}/{f}")
                for opts in (["--create-ca", "--ca-type", "ed25519"], ["--new-ca"], ["--sign-with", "new"]):
                    pbg.install(self.cfg, opts)
                done = []

                def step(name, done=done, stop=stop):
                    def run(*args):
                        if str(args[0]).startswith(self.cfg.priv_dir):
                            if len(done) == stop:
                                raise OSError("cut off")
                            done.append(args)
                        return real[name](*args)
                    return run
                with mock.patch.object(pbg.os, "replace", step("replace")), \
                        mock.patch.object(pbg.os, "unlink", step("unlink")), \
                        self.assertRaisesRegex(OSError, "cut off"):
                    pbg.install(self.cfg, ["--drop-ca"])
                self.assertEqual((self.trusted(), self.signs()), (["rsa"], "rsa"))
                pbg.install(self.cfg, then)
                kept = "ed25519" if then[-1:] == ["old"] else "rsa"
                self.assertEqual((self.trusted(), self.signs()),
                                 (["ed25519", "rsa"] if stop < 2 else ["rsa"], kept))
                pbg.install(self.cfg, ["--drop-ca"])
                self.assertEqual((self.trusted(), self.signs()), ([kept], kept))
                self.assertEqual(sorted(os.listdir(self.cfg.priv_dir)), ["ca", "ca.pub"])
                self.assertEqual(self.read(self.cfg.ca + ".pub"), KEYS[kept] + " pvebreakglass-ca\n")

    def test_the_choice_changed_elsewhere_during_a_drop(self):
        """Another node's --sign-with, after this node's sshd was set to trust one CA only: that one is kept."""
        real = pbg.install_sshd
        for word, other, kept in (("new", "old", "rsa"), ("old", "new", "ed25519")):
            with self.subTest(word=word, other=other):
                for f in os.listdir(self.cfg.priv_dir):
                    os.unlink(f"{self.cfg.priv_dir}/{f}")
                for opts in (["--create-ca", "--ca-type", "ed25519"], ["--new-ca"], ["--sign-with", word]):
                    pbg.install(self.cfg, opts)

                def and_then(cfg, pubs, other=other):
                    done = real(cfg, pubs)
                    if other == "new":
                        pathlib.Path(cfg.signs_with).write_text("new\n")
                    else:
                        os.unlink(cfg.signs_with)
                    return done
                with mock.patch.object(pbg, "install_sshd", and_then):
                    pbg.install(self.cfg, ["--drop-ca"])
                self.assertEqual((self.trusted(), self.signs()), ([kept], kept))
                self.assertEqual(sorted(os.listdir(self.cfg.priv_dir)), ["ca", "ca.pub"])
                self.assertEqual(self.read(self.cfg.ca + ".pub"), KEYS[kept] + " pvebreakglass-ca\n")

    def test_an_install_elsewhere_while_a_drop_replaces_the_ca(self):
        """It reads the old CA's key with ca.pub gone, and the drop finishes before it goes on: ca.pub stays the new
        CA's, beside the new CA's key."""
        for opts in (["--new-ca"], ["--sign-with", "new"]):
            pbg.install(self.cfg, opts)
        os.unlink(self.cfg.ca + ".pub")   # drop_ca's first step, on the other node
        real = pbg.public_key

        def then_the_drop_finishes(ca):
            pub = real(ca)
            pbg.drop_ca(self.cfg, KEYS["rsa"])
            return pub
        with mock.patch.object(pbg, "public_key", then_the_drop_finishes):
            self.assertEqual(pbg.ensure_ca(self.cfg, self.cfg.ca, False), KEYS["ed25519"])
        self.assertEqual(self.read(self.cfg.ca), "PRIVATE rsa\n")
        self.assertEqual(self.read(self.cfg.ca + ".pub"), KEYS["rsa"] + " pvebreakglass-ca\n")
        self.assertEqual(sorted(os.listdir(self.cfg.priv_dir)), ["ca", "ca.pub"])
        pbg.install(self.cfg, [])   # run again there, it trusts the CA that signs
        self.assertEqual((self.trusted(), self.signs()), (["rsa"], "rsa"))

    def test_choosing_the_new_ca_says_the_other_nodes_werent_asked(self):
        pbg.install(self.cfg, ["--new-ca"])
        for word, says in (("new", True), ("old", False)):
            said = []
            with mock.patch("builtins.print", side_effect=lambda *a, said=said, **kw: said.append(a[0])):
                pbg.install(self.cfg, ["--sign-with", word])
            self.assertEqual("the others weren't asked" in "\n".join(said), says, said)

    def test_a_drop_whose_reload_fails_deletes_nothing(self):
        for opts in (["--new-ca"], ["--sign-with", "new"]):
            pbg.install(self.cfg, opts)
        before = sorted(os.listdir(self.cfg.priv_dir))
        self.sys.reload_rc = 1
        with self.assertRaisesRegex(pbg.SetupError, "put back"):
            pbg.install(self.cfg, ["--drop-ca"])
        self.assertEqual((self.trusted(), self.signs()), (["ed25519", "rsa"], "rsa"))
        self.assertEqual(sorted(os.listdir(self.cfg.priv_dir)), before)
        self.sys.reload_rc = 0
        pbg.install(self.cfg, ["--drop-ca"])
        self.assertEqual((self.trusted(), self.signs()), (["rsa"], "rsa"))

    def test_a_new_ca_whose_reload_fails(self):
        """Plain install finishes it, as the refusal to make another says."""
        self.sys.reload_rc = 1
        with self.assertRaisesRegex(pbg.SetupError, "put back"):
            pbg.install(self.cfg, ["--new-ca"])
        self.assertEqual((self.trusted(), self.signs()), (["ed25519"], "ed25519"))
        self.sys.reload_rc = 0
        with self.assertRaisesRegex(pbg.SetupError, "plain `install`"):
            pbg.install(self.cfg, ["--new-ca"])
        pbg.install(self.cfg, [])
        self.assertEqual((self.trusted(), self.signs()), (["ed25519", "rsa"], "ed25519"))

    def test_a_leftover_choice_doesnt_make_a_new_ca_sign(self):
        pathlib.Path(self.cfg.signs_with).write_text("new\n")
        pbg.install(self.cfg, ["--new-ca"])
        self.assertEqual(self.signs(), "ed25519")

    def test_refused_and_nothing_changed(self):
        before = self.read(self.trust)
        for opts, says in ((["--sign-with", "new"], "one CA only"), (["--sign-with", "old"], "one CA only"),
                           (["--drop-ca"], "one CA only"),
                           (["--new-ca", "--ca-type", "mldsa44-ed25519"], "doesn't take certificates from a CA")):
            with self.subTest(opts=opts), self.assertRaisesRegex(pbg.SetupError, says):
                pbg.install(self.cfg, opts)
            self.assertEqual(sorted(os.listdir(self.cfg.priv_dir)), ["ca", "ca.pub"])
            self.assertEqual(self.read(self.trust), before)
        pbg.install(self.cfg, ["--new-ca"])
        with self.assertRaisesRegex(pbg.SetupError, "finish that rotation first"):
            pbg.install(self.cfg, ["--new-ca"])
        self.assertEqual((self.trusted(), self.signs()), (["ed25519", "rsa"], "ed25519"))
        for opts in (["--sign-with"], ["--sign-with", "both"], ["--drop-ca", "old"], ["--new-ca", "rsa"],
                     ["--new-ca", "--create-ca"], ["--sign-with", "new", "--drop-ca"]):
            with self.subTest(opts=opts), self.assertRaises(SystemExit):
                pbg.install(self.cfg, opts)

    def test_without_a_first_ca(self):
        for f in (self.cfg.ca, self.cfg.ca + ".pub"):
            os.unlink(f)
        with self.assertRaisesRegex(pbg.SetupError, "--create-ca"):
            pbg.install(self.cfg, ["--new-ca"])
        self.assertEqual(os.listdir(self.cfg.priv_dir), [])
        pathlib.Path(self.cfg.new_ca).write_text("PRIVATE rsa\n")   # it would be trusted beside the one made now
        with self.assertRaisesRegex(pbg.SetupError, "move it away first"):
            pbg.install(self.cfg, ["--create-ca"])
        self.assertFalse(pathlib.Path(self.cfg.ca).exists())
        for f, text in ((None, ""), (self.cfg.new_ca + ".pub", KEYS["rsa"] + " pvebreakglass-ca\n"),
                        (self.cfg.signs_with, "new\n")):   # status says so: without its .pub, with it, and chosen
            if f:
                pathlib.Path(f).write_text(text)
            said = []
            with mock.patch("builtins.print", side_effect=lambda *a, said=said, **kw: said.append(a[0])):
                pbg.status(self.cfg)
            self.assertTrue([s for s in said if s.startswith("CA: none")], said)
            self.assertRegex("\n".join(said), r"\nSecond CA: \S+, left over with no first one")

    def test_a_second_ca_whose_key_isnt_laid_out_as_expected(self):
        self.sys.signs = SIGNS_10_7
        with mock.patch.dict(KEYS, {"mldsa87-p384": line("ssh-mldsa87-p384", b"\x01" * 2592 + POINT)}), \
                self.assertRaisesRegex(pbg.SetupError, "isn't a public key of a type it takes"):
            pbg.install(self.cfg, ["--new-ca", "--ca-type", "mldsa87-p384"])
        self.assertEqual(sorted(os.listdir(self.cfg.priv_dir)), ["ca", "ca.pub"])
        self.assertEqual((self.trusted(), self.signs()), (["ed25519"], "ed25519"))

    def test_a_node_whose_sshd_doesnt_take_the_second(self):
        """Its sshd is left as it was, and the second can't be made the one that signs from there."""
        self.sys.signs = SIGNS_10_7
        pbg.install(self.cfg, ["--new-ca", "--ca-type", "mldsa87-p384"])
        self.sys.signs = SIGNS_10_0
        before = self.read(self.trust)
        for opts in ([], ["--sign-with", "new"]):
            with self.assertRaisesRegex(pbg.SetupError, "of type mldsa87-p384"):
                pbg.install(self.cfg, opts)
        self.assertEqual((self.read(self.trust), self.signs()), (before, "ed25519"))
        pbg.install(self.cfg, ["--drop-ca"])   # backing out works there
        self.assertEqual(self.trusted(), ["ed25519"])

    def test_sign_with_waits_for_this_nodes_sshd(self):
        pbg.install(self.cfg, ["--new-ca"])
        pathlib.Path(self.trust).write_text(KEYS["ed25519"] + " pvebreakglass-ca\n")   # not trusted here yet
        self.sys.reload_rc = 1
        with self.assertRaisesRegex(pbg.SetupError, "put back"):
            pbg.install(self.cfg, ["--sign-with", "new"])
        self.assertEqual((self.trusted(), self.signs()), (["ed25519"], "ed25519"))

    def test_status(self):
        def said():
            out = []
            with mock.patch("builtins.print", side_effect=lambda *a, **kw: out.append(a[0])):
                pbg.status(self.cfg)
            return [s for s in out if s.startswith(("CA type:", "Second CA type:", "sshd trust:"))]
        self.assertEqual(said(), ["CA type: ed25519", "sshd trust: this CA"])
        pbg.install(self.cfg, ["--new-ca"])
        self.assertEqual(said(), ["CA type: ed25519", "Second CA type: rsa", "sshd trust: this CA and the second"])
        pbg.install(self.cfg, ["--sign-with", "new"])
        self.assertEqual(said(), ["Second CA type: ed25519", "CA type: rsa", "sshd trust: this CA and the second"])
        pathlib.Path(self.trust).write_text(KEYS["ed25519"] + " pvebreakglass-ca\n")
        self.assertEqual(said()[-1], "sshd trust: a DIFFERENT key (run install)")

    def test_two_drops_at_once_that_keep_different_cas(self):
        """The other node's is done between this one's sshd and its files: this one is refused, the CA stays whole."""
        real = pbg.install_sshd
        for word, kept in (("old", "rsa"), ("new", "ed25519")):   # what this node chose, what the other one keeps
            with self.subTest(word=word, kept=kept):
                for f in os.listdir(self.cfg.priv_dir):
                    os.unlink(f"{self.cfg.priv_dir}/{f}")
                for opts in (["--create-ca", "--ca-type", "ed25519"], ["--new-ca"], ["--sign-with", word]):
                    pbg.install(self.cfg, opts)

                def and_then(cfg, pubs, kept=kept):
                    done = real(cfg, pubs)
                    pbg.drop_ca(cfg, KEYS[kept])
                    return done
                with mock.patch.object(pbg, "install_sshd", and_then), \
                        self.assertRaisesRegex(pbg.SetupError, "kept the other CA"):
                    pbg.install(self.cfg, ["--drop-ca"])
                self.assertEqual(self.read(self.cfg.ca + ".pub"), KEYS[kept] + " pvebreakglass-ca\n")
                pbg.install(self.cfg, [])   # as the refusal says
                self.assertEqual((self.trusted(), self.signs()), ([kept], kept))

    def test_the_ca_renamed_while_its_pub_is_written(self):
        """The narrowest case: no ca.pub is left beside another key, and the next install makes the right one."""
        pbg.install(self.cfg, ["--new-ca"])
        os.unlink(self.cfg.ca + ".pub")
        real = pbg.write_private

        def and_then(path, text):
            real(path, text)
            os.replace(self.cfg.new_ca, self.cfg.ca)
        with mock.patch.object(pbg, "write_private", and_then), \
                self.assertRaisesRegex(pbg.SetupError, "kept the other CA"):
            pbg.drop_ca(self.cfg, KEYS["ed25519"])
        self.assertIsNone(self.read(self.cfg.ca + ".pub"))
        pbg.install(self.cfg, [])
        self.assertEqual((self.trusted(), self.signs()), (["rsa"], "rsa"))
        self.assertEqual(self.read(self.cfg.ca + ".pub"), KEYS["rsa"] + " pvebreakglass-ca\n")

    def test_status_names_a_ca_without_its_pub(self):
        """As a --drop-ca cut off at its first step leaves it: plain install doesn't make ca.pub again then."""
        pbg.install(self.cfg, ["--new-ca"])
        os.unlink(self.cfg.ca + ".pub")
        out = []
        with mock.patch("builtins.print", side_effect=lambda *a, **kw: out.append(a[0])):
            pbg.status(self.cfg)
        self.assertIn("CA: SHA256:fingerprint", out)
        self.assertIn("sshd trust: this CA and the second", out)

    def test_fingerprints_of_both(self):
        out = "256 SHA256:one pvebreakglass-ca (ED25519)\n4096 SHA256:two pvebreakglass-ca (RSA)\n"
        for stdout, want in ((out, {"SHA256:one", "SHA256:two"}), ("", set()), ("x is not a public key file\n", set())):
            with mock.patch.object(pbg, "_run", return_value=mock.Mock(stdout=stdout)):
                self.assertEqual(pbg.ca_fingerprints(self.cfg), want)
        with mock.patch.object(pbg, "_run", side_effect=OSError):
            self.assertEqual(pbg.ca_fingerprints(self.cfg), set())


class RootLoginTest(unittest.TestCase):
    """The key-only drop-in never widens a stricter PermitRootLogin, and certificates need root allowed by key."""

    setUp = InstallTest.setUp
    read = InstallTest.read

    def test_stricter_permitrootlogin_refused_and_nothing_written(self):
        for v in ("no", "forced-commands-only"):
            self.sys.before = v
            with self.assertRaises(pbg.SetupError) as e:
                pbg.install_sshd(self.cfg, [CA_PUB])
            self.assertIn(f"PermitRootLogin is {v}", str(e.exception))
            for p in self.files:
                self.assertIsNone(self.read(p), p)
            self.assertNotIn(["systemctl", "reload", "ssh"], self.sys.calls)

    def test_key_only_off_still_needs_root_by_key(self):
        self.cfg = config(self.tmp.name, root_key_only=False)
        self.sys.override = ("permitrootlogin without-password", "permitrootlogin no")
        err = pbg.effective_ok(self.cfg, next(iter(self.files)))
        self.assertIn("root can't log in by key", err)

    def test_keyscan_tries_the_nodes_own_address(self):
        self.sys.keyscan = ""
        calls = []
        real = self.sys.__call__

        def fake(cmd, **kw):
            calls.append(cmd)
            if cmd[:1] == ["ssh-keyscan"] and cmd[-1] == "192.0.2.5":
                return mock.Mock(returncode=0, stdout="192.0.2.5 ssh-ed25519 AAAA\n", stderr="")
            return real(cmd, **kw)
        with mock.patch.object(pbg, "_run", fake):
            pbg.install_sshd(self.cfg, [CA_PUB])
        self.assertIn(["ssh-keyscan", "-T", "5", "192.0.2.5"], calls)


SSHD = shutil.which("sshd", path="/usr/sbin:/usr/local/sbin:" + os.environ.get("PATH", ""))


@unittest.skipUnless(SSHD and shutil.which("ssh-keygen"), "needs sshd and ssh-keygen")
class RealSshdTest(unittest.TestCase):
    """What the CA type check reads, from this machine's own sshd -T, with a config and a host key of its own."""

    def test_ca_types(self):
        with tempfile.TemporaryDirectory() as tmp:
            conf, key, real = pathlib.Path(tmp, "conf"), f"{tmp}/key", pbg._run
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)

            def run(cmd, **kw):
                return real([SSHD, "-T", "-f", str(conf), "-h", key, *cmd[2:]] if cmd[:2] == ["sshd", "-T"] else cmd)
            with mock.patch.object(pbg, "_run", run), mock.patch.object(pbg, "node_addresses", return_value=[]):
                conf.write_text("")
                p = run(["sshd", "-T", "-C", "user=root,host=x,addr=192.0.2.1"])
                if "privilege separation" in p.stderr:   # /run/sshd is made when sshd first starts
                    self.skipTest(p.stderr.strip())
                self.assertLessEqual({"rsa", "ecdsa-p384", "ed25519"}, set(pbg.ca_types(config(tmp))))
                conf.write_text("CASignatureAlgorithms ssh-ed25519\n")
                self.assertEqual(pbg.ca_types(config(tmp)), ["ed25519"])
                conf.write_text("Match Address 192.0.2.0/24\n  CASignatureAlgorithms rsa-sha2-512\n")
                self.assertEqual(pbg.ca_types(config(tmp)), ["rsa"])
                accepted = pbg.algorithms(pbg.effective("192.0.2.1"), "pubkeyacceptedalgorithms")
                for kind in ("rsa", "ecdsa-p384", "ed25519"):
                    self.assertLessEqual(set(pbg.KEY_TYPES[kind].logs_in), accepted)


if __name__ == "__main__":
    unittest.main()

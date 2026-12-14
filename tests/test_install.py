"""install: the CA, the sshd files with their checks and roll-back, the watcher unit. No real sshd or systemd: _run
is replaced by a fake that answers like them."""

import pathlib
import tempfile
import unittest
from unittest import mock

from _pbg import config, pbg

CA_PUB = "ssh-ed25519 " + "A" * 68


class FakeSystem:
    def __init__(self, cfg):
        self.cfg, self.calls = cfg, []
        self.sshd_t_rc, self.reload_rc, self.keyscan, self.override = 0, 0, "127.0.0.1 ssh-ed25519 AAAA\n", None
        self.before = None   # PermitRootLogin while the key-only drop-in isn't there yet

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        out, rc = "", 0
        if cmd[:2] == ["sshd", "-t"]:
            rc = self.sshd_t_rc
        elif cmd[:2] == ["sshd", "-T"]:
            out = (f"trustedusercakeys {self.cfg.sshd_dir}/pvebreakglass-ca.pub\npermitrootlogin without-password\n"
                   "passwordauthentication no\nkbdinteractiveauthentication no\n")
            key_only = pathlib.Path(f"{self.cfg.sshd_dir}/sshd_config.d/00-pvebreakglass-key-only.conf")
            if self.before and not key_only.exists():
                out = out.replace("permitrootlogin without-password", f"permitrootlogin {self.before}")
            if self.override:
                out = out.replace(*self.override)
        elif cmd[:1] == ["ip"]:
            out = "2: eth0    inet 192.0.2.5/24 brd 192.0.2.255 scope global eth0\\       valid_lft forever\n"
        elif cmd[:3] == ["systemctl", "reload", "ssh"]:
            rc = self.reload_rc
        elif cmd[:1] == ["ssh-keyscan"]:
            out = self.keyscan
        elif cmd[:2] == ["ssh-keygen", "-q"]:   # making the CA
            f = cmd[cmd.index("-f") + 1]
            pathlib.Path(f).write_text("PRIVATE\n")
            pathlib.Path(f + ".pub").write_text(CA_PUB + " pvebreakglass-ca\n")
        elif cmd[:2] == ["ssh-keygen", "-lf"]:
            out = "256 SHA256:fingerprint pvebreakglass-ca (ED25519)\n"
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
        self.files = pbg.sshd_files(self.cfg, CA_PUB)

    def read(self, p):
        return pathlib.Path(p).read_text() if pathlib.Path(p).exists() else None

    def test_no_ca_without_create(self):
        with self.assertRaisesRegex(pbg.SetupError, "--create-ca"):
            pbg.install(self.cfg, [])
        self.assertFalse(pathlib.Path(self.cfg.ca).exists())

    def test_fresh_install(self):
        pbg.install(self.cfg, ["--create-ca"])
        self.assertEqual(self.read(self.cfg.ca), "PRIVATE\n")
        for p, want in self.files.items():
            self.assertEqual(self.read(p), want, p)
        self.assertIn("TrustedUserCAKeys", self.read(f"{self.cfg.sshd_dir}/sshd_config.d/pvebreakglass-ca.conf"))
        self.assertIn("PermitRootLogin prohibit-password",
                      self.read(f"{self.cfg.sshd_dir}/sshd_config.d/00-pvebreakglass-key-only.conf"))
        self.assertEqual(self.read(f"{self.cfg.unit_dir}/{pbg.UNIT}"), pbg.unit_text())
        self.assertIn(["systemctl", "reload", "ssh"], self.sys.calls)
        self.assertIn(["systemctl", "restart", pbg.UNIT], self.sys.calls)
        sshd_T = [c for c in self.sys.calls if c[:2] == ["sshd", "-T"]]
        addrs = ["127.0.0.1", "192.0.2.1", "2001:db8::1", "192.0.2.5"]   # read before writing (could the drop-in
        self.assertEqual([c[3].split("addr=")[1] for c in sshd_T], addrs * 2)   # widen it?), then checked after

    def test_second_run_changes_nothing_and_existing_ca_kept(self):
        pbg.install(self.cfg, ["--create-ca"])
        self.sys.calls.clear()
        pbg.install(self.cfg, ["--create-ca"])
        self.assertNotIn(["systemctl", "reload", "ssh"], self.sys.calls)
        self.assertFalse(any(c[:2] == ["ssh-keygen", "-q"] for c in self.sys.calls))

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

    def test_bad_ca_public_key_refused(self):
        pathlib.Path(self.cfg.ca).write_text("PRIVATE\n")
        pathlib.Path(self.cfg.ca + ".pub").write_text("ssh-rsa AAAAB3 pvebreakglass-ca\n")
        with self.assertRaisesRegex(pbg.SetupError, "isn't an ed25519"):
            pbg.install(self.cfg, [])

    def test_needs_the_installed_binary(self):
        with mock.patch.object(pbg, "BIN", self.tmp.name + "/missing"), \
                self.assertRaisesRegex(pbg.SetupError, "copy bin/pvebreakglass"):
            pbg.install(self.cfg, ["--create-ca"])



class RootLoginTest(unittest.TestCase):
    """The key-only drop-in never widens a stricter PermitRootLogin, and certificates need root allowed by key."""

    setUp = InstallTest.setUp
    read = InstallTest.read

    def test_stricter_permitrootlogin_refused_and_nothing_written(self):
        for v in ("no", "forced-commands-only"):
            self.sys.before = v
            with self.assertRaises(pbg.SetupError) as e:
                pbg.install_sshd(self.cfg, CA_PUB)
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
            pbg.install_sshd(self.cfg, CA_PUB)
        self.assertIn(["ssh-keyscan", "-T", "5", "192.0.2.5"], calls)


if __name__ == "__main__":
    unittest.main()

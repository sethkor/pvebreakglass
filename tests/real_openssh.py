"""The ML-DSA key types with real keys: pvebreakglass set up on this machine as on a node, a real CA and a real
throwaway key of each type, a certificate asked for with client/bg.sh, and a root login with it. Also, with
the real systemd, that `install` starts a login watcher systemd has given up on.

Not one of the unit tests (its name keeps `unittest discover` from finding it): it needs root, systemd and an OpenSSH
that has both types (10.7) as the machine's own, and it replaces the machine's sshd settings and root's
authorized_keys. .github/workflows/openssh.yml runs it on a runner that's thrown away afterwards. Never run it on a
machine you want to keep:

    sudo python3 tests/real_openssh.py --change-this-machine

What isn't as on a node: PRIV_DIR is a plain directory (no Proxmox VE, so no pmxcfs), the authenticator secret is
written to its file rather than enrolled in a terminal, and the client is on the same machine."""

import base64
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from _pbg import KEYS, ROOT, pbg

NODE = "127.0.0.1"
CONFIG = f"CLIENT_NETS={NODE}/32\nNOTIFY_COMMAND=/usr/bin/tee -a %s\n"
SSHD_CONFIG = "Include /etc/ssh/sshd_config.d/*.conf\n"
SSH_UNIT = """[Unit]
Description=The OpenSSH under test

[Service]
Type=notify
ExecStart=/usr/sbin/sshd -D
ExecReload=/bin/kill -HUP $MAINPID
KillMode=process
"""
TMP = pathlib.Path(tempfile.gettempdir()) / f"pbg-real-{os.getpid()}"
NOTICES = TMP / "notices"   # what NOTIFY_COMMAND was given


def run(*cmd, **kw):
    """The command's stdout; both its outputs are shown, and a failure raises with them."""
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False, **kw)
    print(f"$ {' '.join(map(str, cmd))}\n{p.stdout}{p.stderr}", flush=True)
    if p.returncode != 0:
        raise AssertionError(f"{cmd[0]} exited {p.returncode}: {p.stdout}{p.stderr}")
    return p.stdout


def fields(b64):
    """The lengths of a public key's fields."""
    blob, out = base64.b64decode(b64), []
    while blob:
        n = int.from_bytes(blob[:4], "big")
        out.append(n)
        blob = blob[4 + n:]
    return out


def setUpModule():
    """This machine as a node before `pvebreakglass install`: sshd as the service `ssh`, on its default settings, and
    the program, its config and the client key in place."""
    TMP.mkdir(mode=0o700)
    unittest.addModuleCleanup(shutil.rmtree, TMP)

    subprocess.run(["systemctl", "disable", "--now", "ssh.socket", "ssh.service"], check=False)
    shutil.rmtree("/etc/ssh/sshd_config.d", ignore_errors=True)
    os.mkdir("/etc/ssh/sshd_config.d")
    pathlib.Path("/etc/ssh/sshd_config").write_text(SSHD_CONFIG)
    pathlib.Path("/etc/systemd/system/ssh.service").write_text(SSH_UNIT)
    run("ssh-keygen", "-A")
    run("usermod", "-p", "*", "root")   # no password, but not locked: an sshd without PAM refuses a locked account
    run("systemctl", "daemon-reload")
    run("systemctl", "start", "ssh")
    pathlib.Path("/etc/ssh/ssh_known_hosts").write_text(run("ssh-keyscan", NODE))

    shutil.copy(ROOT / "bin" / "pvebreakglass", pbg.BIN)
    os.chmod(pbg.BIN, 0o755)
    os.makedirs("/etc/pvebreakglass", exist_ok=True)
    pathlib.Path(pbg.CONFIG_FILE).write_text(CONFIG % NOTICES)
    os.chmod(pbg.CONFIG_FILE, 0o644)

    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", TMP / "client")
    os.makedirs("/root/.ssh", mode=0o700, exist_ok=True)
    pathlib.Path("/root/.ssh/authorized_keys").write_text(
        f'restrict,command="{pbg.BIN} sign --as ci" {(TMP / "client.pub").read_text()}')


class RealKeys(unittest.TestCase):
    def setUp(self):
        """A cluster with an authenticator enrolled and no CA."""
        self.cfg = pbg.load_config()
        subprocess.run(["systemctl", "stop", pbg.UNIT], check=False, stderr=subprocess.DEVNULL)
        for d in (self.cfg.priv_dir, self.cfg.state_dir):
            shutil.rmtree(d, ignore_errors=True)
        os.makedirs(self.cfg.priv_dir, mode=0o700)
        self.secret = base64.b32encode(os.urandom(20)).decode()
        pbg.write_private(self.cfg.totp_file, self.secret + "\n")
        NOTICES.write_text("")

    def bg(self, kind, *args, **kw):
        env = {**os.environ, "BG_NODES": NODE, "BG_SIGN_IDENTITY": str(TMP / "client"), "BG_KEY_TYPE": kind,
               "BG_DIR": str(TMP / "bg"), "BG_CONFIG": "/dev/null"}
        return run(ROOT / "client" / "bg.sh", *args, env=env, **kw)

    def check_layout(self, kind, pub):
        """A real public key: taken as its type, and laid out as the unit tests' made-up key of that type is."""
        word, b64 = pub.split()[:2]
        print(f"{word}: {len(b64)} characters, fields of {fields(b64)} bytes", flush=True)
        self.assertEqual(pbg.key_type(word, b64), kind)
        self.assertEqual((word, fields(b64)), (KEYS[kind].split()[0], fields(KEYS[kind].split()[1])))

    def sign_and_log_in(self, kind, shown):
        """`shown`: the type as ssh-keygen and sshd print it."""
        run(pbg.BIN, "install", "--create-ca", "--ca-type", kind)
        self.check_layout(kind, pathlib.Path(self.cfg.ca + ".pub").read_text())
        self.assertIn(f"CA type: {kind}\n", run(pbg.BIN, "status"))

        self.addCleanup(self.bg, kind, "stop")
        self.bg(kind, "sign", input=pbg.totp(self.secret, int(time.time()) // pbg.STEP) + "\n")
        self.check_layout(kind, (TMP / "bg" / "k.pub").read_text())
        cert = run("ssh-keygen", "-L", "-f", TMP / "bg" / "k-cert.pub")
        self.assertIn(f"Public key: {shown}-CERT SHA256:", cert)
        self.assertIn(f"Signing CA: {shown} SHA256:", cert)
        self.assertIn(f"(using {pbg.KEY_TYPES[kind].signs})", cert)

        self.assertEqual(self.bg(kind, "run", NODE, "id", "-u"), "0\n")
        self.check_announced(shown)

    def check_announced(self, shown):
        """sshd took the certificate, not another key, and the login watcher knew its line in the journal."""
        for _ in range(30):
            if "login as root" in NOTICES.read_text():
                break
            time.sleep(1)
        said = NOTICES.read_text()
        print(said, flush=True)
        if "login as root" not in said:   # the watcher's and sshd's lines, and the watcher's place now
            subprocess.run(["journalctl", "-q", "-o", "short-precise", "-n", "60", "--no-pager", "--show-cursor",
                            "-u", pbg.UNIT, "-u", "ssh"], check=False)
            subprocess.run(["cat", self.cfg.watch_cursor], check=False)
        self.assertRegex(said, rf"login as root from {NODE} with break-glass certificate pvebreakglass:ci@{NODE}:\d+")
        self.assertNotIn("signed by", said)   # which it adds for a CA other than the one installed
        log = run("journalctl", "-q", "-o", "cat", "_COMM=sshd-session")
        self.assertRegex(log, rf"Accepted publickey for root from {NODE} port \d+ ssh2: {shown}-CERT SHA256:\S+ "
                              rf"ID pvebreakglass:ci@{NODE}:\d+ \(serial \d+\) CA {shown} SHA256:")

    def test_mldsa87_p384(self):
        self.sign_and_log_in("mldsa87-p384", "MLDSA87-P384")

    def test_mldsa44_ed25519(self):
        self.sign_and_log_in("mldsa44-ed25519", "MLDSA44-ED25519")

    def test_install_starts_a_watcher_past_its_start_limit(self):
        """systemd refuses a sixth start within 10 s and leaves the unit failed, as many installs in a row would."""
        run(pbg.BIN, "install", "--create-ca")
        for _ in range(10):
            if subprocess.run(["systemctl", "restart", pbg.UNIT], check=False).returncode != 0:
                break
        self.assertIn("Result=start-limit-hit", run("systemctl", "show", "-p", "Result", pbg.UNIT))
        run(pbg.BIN, "install")
        self.assertEqual(run("systemctl", "is-active", pbg.UNIT), "active\n")


if __name__ == "__main__":
    if sys.argv[1:] != ["--change-this-machine"] or os.geteuid() != 0:
        sys.exit("it replaces this machine's sshd settings and root's authorized_keys: as root, on a machine to throw "
                 "away, with --change-this-machine")
    unittest.main(argv=sys.argv[:1], verbosity=2)

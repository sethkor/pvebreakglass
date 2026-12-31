"""setup.sh, run against a fake ssh on PATH that answers as a cluster's nodes would. The fake logs every call; the
authorized_keys script setup.sh sends is run for real, against a file under the test's directory."""

import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import textwrap
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
KEY = "ssh-ed25519 " + "A" * 68
PBG = "/usr/local/sbin/pvebreakglass"

FAKE_SSH = textwrap.dedent(r'''
    #!/usr/bin/env python3
    import json, os, pathlib, re, subprocess, sys
    state = pathlib.Path(os.environ["FAKE_STATE"])
    env = lambda k, d="": os.environ.get(k, d)
    args, i, opts, flags = sys.argv[1:], 0, {}, set()
    while args[i].startswith("-"):
        if args[i] in ("-S", "-o", "-i", "-O"):
            opts.setdefault(args[i], []).append(args[i + 1]); i += 2
        else:
            flags.update(args[i][1:]); i += 1
    host, cmd = args[i].split("@", 1)[1].split(".")[0], " ".join(args[i + 1:])
    stdin = "" if "N" in flags or "-O" in opts else sys.stdin.read()
    with open(state / "log", "a") as f:
        f.write(json.dumps({"host": host, "cmd": cmd, "stdin": stdin, "master": "M" in flags, "opts": opts}) + "\n")
    if "M" in flags:
        sys.exit(255 if host in env("FAKE_DOWN").split(",") else 0)
    if "-O" in opts:
        gone = host in env("FAKE_MASTER_GONE").split(",") or (state / f"{host}.gone").exists()
        sys.exit(1 if opts["-O"] == ["check"] and gone else 0)
    installed, ca = state / f"{host}.installed", state / "ca"
    if cmd == "ping":
        if host in env("FAKE_PING_FAIL").split(","):
            print("Permission denied (publickey)."); sys.exit(255)
        if host in env("FAKE_OUTSIDE_NETS").split(","):
            print("pvebreakglass: 198.51.100.7 is outside 192.0.2.0/24"); sys.exit(1)
        print(f"{host} ok, pvebreakglass 0.1.1")
    elif "command -v pveversion" in cmd:
        if host in env("FAKE_NOT_PVE").split(","):
            print("not a Proxmox VE node (no pveversion)"); sys.exit(1)
        print("cluster=" + env("FAKE_CLUSTER_" + host, "lab"))
        print("has-config" if host in env("FAKE_HAS_CONFIG").split(",") else "no-config")
    elif cmd == "mktemp -d":
        print("/tmp/tmp.fake1")
    elif re.fullmatch(r"(umask 077; )?cat > /tmp/tmp\.fake1/\S+|rm -rf /tmp/tmp\.fake1", cmd):
        if cmd.startswith("rm") and host in env("FAKE_GONE_AFTER_CHECKS").split(","):
            (state / f"{host}.gone").touch()   # its last call in step 1: the master closes while at the prompt
    elif m := re.search(r'install -m (\d+) "\$t" (\S+);', cmd):
        if f"{host}:{m[2]}" == env("FAKE_PUT_FAIL"):
            print("No space left on device", file=sys.stderr); sys.exit(1)
        (state / (host + m[2].replace("/", "_"))).write_text(m[1] + "\n" + stdin)
    elif "pvebreakglass status" in cmd:
        if cmd.startswith("PVEBREAKGLASS_CONFIG=") and host in env("FAKE_BAD_CONFIG").split(","):
            print("config: unknown setting CLIENT_NET"); sys.exit(1)
        print("CA: " + (env("FAKE_CA_" + host) or ca.read_text() if ca.exists() else "none (install --create-ca)"))
        if ca.exists():
            print("CA type: " + env("FAKE_CA_TYPE", "ed25519"))
        if env("FAKE_SECOND"):
            print("Second CA: SHA256:fp2, trusted too, doesn't sign (a rotation)")
            print("Second CA type: " + env("FAKE_SECOND"))
        print("CA types sshd takes: " + env("FAKE_TAKES_" + host, "rsa ecdsa-p384 ed25519"))
        trusts = "this CA and the second" if env("FAKE_SECOND") else "this CA"
        print("sshd trust: " + (trusts if installed.exists() else "not installed (run install)"))
        print("watcher: " + ("active" if installed.exists() else "inactive"))
        if ";" in cmd:
            print("config: " + env("FAKE_CFG_" + host, "0123456789abcdef"))
    elif "pvebreakglass install" in cmd:
        if host in env("FAKE_INSTALL_FAIL").split(","):
            print("install: sshd -t failed"); sys.exit(1)
        if "--create-ca" in cmd:
            ca.write_text("SHA256:fp1")
        elif not ca.exists():
            print("no CA"); sys.exit(1)
        installed.touch()
    elif cmd.startswith("readlink"):
        print("/etc/pve/priv/authorized_keys" if env("FAKE_SHARED") else "/root/.ssh/authorized_keys")
    elif cmd.startswith("bash -c "):
        if host in env("FAKE_KEY_FAIL").split(",") and "check=1" not in cmd:
            sys.exit(1)
        ak = state / f"{host}.ssh"
        ak.mkdir(exist_ok=True)
        sys.exit(subprocess.run(["bash", "-c", cmd.replace("/root/.ssh", str(ak))]).returncode)
''').lstrip()


class Setup(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        (self.tmp / "bin").mkdir()
        (self.tmp / "state").mkdir()
        (self.tmp / "state" / "ca").write_text("SHA256:fp1")   # a cluster with its CA; test_new_cluster has none
        ssh = self.tmp / "bin" / "ssh"
        ssh.write_text(FAKE_SSH)
        ssh.chmod(0o755)
        self.config = self.tmp / "config"
        self.config.write_text("CLIENT_NETS=192.0.2.0/24\nNOTIFY_WEBHOOK_FILE=/etc/pvebreakglass/webhook\n")
        (self.tmp / ".ssh").mkdir()
        self.key = self.tmp / ".ssh" / "pvebreakglass.pub"
        self.key.write_text(KEY + " alice-break-glass\n")
        (self.tmp / ".ssh" / "pvebreakglass").write_text("private\n")

    def run_setup(self, *args, yes=True, **fake):
        env = {k: v for k, v in os.environ.items() if k != "XDG_CONFIG_HOME"}
        env.update(PATH=f"{self.tmp / 'bin'}:{os.environ['PATH']}", HOME=str(self.tmp),
                   FAKE_STATE=str(self.tmp / "state"), **fake)
        argv = [str(ROOT / "setup.sh"), *(["--yes"] if yes else []), *args]
        return subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False)

    def log(self):
        f = self.tmp / "state" / "log"
        return [json.loads(line) for line in f.read_text().splitlines()] if f.exists() else []

    def cmds(self, host=None):
        return [c["cmd"] for c in self.log() if not c["master"] and (host is None or c["host"] == host)]

    def changes(self):
        def is_change(c):
            adds_key = c.startswith("bash -c") and "check=1" not in c
            return "install -m" in c or c.startswith(PBG + " install") or adds_key
        return [c for c in self.cmds() if is_change(c)]

    def installed(self, host, path):
        return (self.tmp / "state" / (host + path.replace("/", "_"))).read_text()

    def test_new_cluster(self):
        (self.tmp / "state" / "ca").unlink()
        r = self.run_setup("--config", str(self.config), "--create-ca", "n1", "n2", "n3")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(PBG + " install --create-ca", self.cmds("n1"))
        for n in ("n2", "n3"):
            self.assertIn(PBG + " install", self.cmds(n))
            self.assertNotIn(PBG + " install --create-ca", self.cmds(n))
        for n in ("n1", "n2", "n3"):
            self.assertEqual(self.installed(n, "/usr/local/sbin/pvebreakglass"),
                             "755\n" + (ROOT / "bin" / "pvebreakglass").read_text())
            self.assertEqual(self.installed(n, "/etc/pvebreakglass/config"), "644\n" + self.config.read_text())
        self.assertIn("pvebreakglass enrol", r.stdout)
        self.assertFalse([c for c in self.cmds() if c.startswith("bash -c")])
        # every call after the login goes through that node's master, never a login of its own: after install has
        # turned SSH passwords off, a password login would fail
        for c in self.log():
            if not c["master"] and "-O" not in c["opts"]:
                self.assertIn("-S", c["opts"], c)
                self.assertIn("BatchMode=yes", c["opts"]["-o"], c)
                self.assertIn("ProxyCommand=false", c["opts"]["-o"], c)   # a closed master can't become a login

    def test_existing_ca_is_kept(self):
        (self.tmp / "state" / "ca").write_text("SHA256:old")
        r = self.run_setup("n1", "n2", FAKE_HAS_CONFIG="n1,n2")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse([c for c in self.cmds() if "--create-ca" in c])
        self.assertFalse([c for c in self.cmds() if "/etc/pvebreakglass/config" in c and "install -m" in c])

    def test_webhook_is_root_only(self):
        hook = self.tmp / "webhook"
        hook.write_text("https://chat.example.org/hooks/x\n")
        r = self.run_setup("--config", str(self.config), "--webhook", str(hook), "n1")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.installed("n1", "/etc/pvebreakglass/webhook"), "600\n" + hook.read_text())

    def test_a_failing_node_changes_nothing(self):
        for fake in ({"FAKE_NOT_PVE": "n2"}, {"FAKE_DOWN": "n3"}):
            with self.subTest(fake=fake):
                (self.tmp / "state" / "log").unlink(missing_ok=True)
                r = self.run_setup("--config", str(self.config), "n1", "n2", "n3", **fake)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertEqual(self.changes(), [])

    def test_a_node_without_config_needs_config(self):
        r = self.run_setup("n1", "n2", FAKE_HAS_CONFIG="n1")
        self.assertEqual(r.returncode, 2)
        self.assertIn("n2: no /etc/pvebreakglass/config yet", r.stdout)
        self.assertEqual(self.changes(), [])

    def test_asks_first(self):
        r = self.run_setup("--config", str(self.config), "n1", yes=False)
        self.assertEqual(r.returncode, 2)
        self.assertIn("not a terminal", r.stderr)
        self.assertEqual(self.changes(), [])

    def test_mismatch_is_reported(self):
        for fake, says in (({"FAKE_CA_n2": "SHA256:other"}, "n2: a different CA"),
                           ({"FAKE_CFG_n3": "fedcba9876543210"}, "n3: a different config")):
            with self.subTest(fake=fake):
                r = self.run_setup("--config", str(self.config), "n1", "n2", "n3", **fake)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn(says, r.stdout)

    def key_args(self):
        return ("--config", str(self.config), "--key", str(self.key), "--as", "alice", "--from", "192.0.2.10")

    def test_key_on_a_shared_authorized_keys(self):
        r = self.run_setup(*self.key_args(), "--domain", "example.org", "n1", "n2", FAKE_SHARED="1")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        want = ('restrict,from="192.0.2.10",command="/usr/local/sbin/pvebreakglass sign --as alice" '
                f"{KEY} alice-break-glass\n")
        self.assertEqual((self.tmp / "state" / "n1.ssh" / "authorized_keys").read_text(), want)
        self.assertFalse((self.tmp / "state" / "n2.ssh" / "authorized_keys").exists())
        client = (self.tmp / ".config" / "pvebreakglass" / "client").read_text()
        self.assertEqual(client, f'BG_NODES="n1 n2"\nBG_DOMAIN=example.org\n'
                                 f"BG_SIGN_IDENTITY={self.tmp / '.ssh' / 'pvebreakglass'}\n")
        pings = [c for c in self.log() if c["cmd"] == "ping"]
        self.assertEqual(len(pings), 2)
        for c in pings:
            self.assertEqual(c["opts"]["-i"], [str(self.tmp / ".ssh" / "pvebreakglass")])
            self.assertIn("ControlPath=none", c["opts"]["-o"])
        self.assertIn("ping n2: n2 ok, pvebreakglass", r.stdout)
        # the key line goes in before install turns SSH passwords off
        cmds = self.cmds()
        add = next(i for i, c in enumerate(cmds) if c.startswith("bash -c") and "check=1" not in c)
        install = next(i for i, c in enumerate(cmds) if c.startswith(PBG + " install"))
        self.assertLess(add, install)
        # and so do the pings of every node, after the key
        pinged = [i for i, c in enumerate(cmds) if c == "ping"]
        self.assertLess(add, min(pinged))
        self.assertLess(max(pinged), install)

        # again: the line is already there, the client config is kept
        r = self.run_setup(*self.key_args(), "--domain", "example.org", "n1", "n2", FAKE_SHARED="1")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("already there", r.stdout)
        self.assertIn("kept", r.stdout)
        self.assertEqual((self.tmp / "state" / "n1.ssh" / "authorized_keys").read_text(), want)

    def test_key_on_each_node_and_a_different_line_refused(self):
        r = self.run_setup(*self.key_args(), "n1", "n2")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for n in ("n1", "n2"):
            self.assertIn("--as alice", (self.tmp / "state" / f"{n}.ssh" / "authorized_keys").read_text())
        r = self.run_setup(*self.key_args(), "n1", "n2")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(r.stdout.count("already there"), 2)
        for n in ("n1", "n2"):
            self.assertEqual((self.tmp / "state" / f"{n}.ssh" / "authorized_keys").read_text().count(KEY), 1)

        # the same key with another line, no newline at the end: refused in the check, before anything changes
        ak = self.tmp / "state" / "n2.ssh" / "authorized_keys"
        ak.write_text(f'from="198.51.100.1" {KEY} old')
        (self.tmp / "state" / "log").unlink()
        r = self.run_setup(*self.key_args(), "n1", "n2")
        self.assertEqual(r.returncode, 2)
        self.assertIn("n2: a different line for this key", r.stdout)
        self.assertEqual(ak.read_text(), f'from="198.51.100.1" {KEY} old')
        self.assertEqual(self.changes(), [])

    def test_an_agent_only_key_and_a_failed_ping(self):
        (self.tmp / ".ssh" / "pvebreakglass").unlink()
        r = self.run_setup(*self.key_args(), "n1", "n2", FAKE_PING_FAIL="n2")   # as from an address outside --from
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("failed a ping", r.stderr)
        self.assertIn("SSH logins are as they were", r.stderr)
        self.assertIn("then run setup.sh again without --key", r.stderr)   # the way on for another machine's key
        self.assertEqual([c["host"] for c in self.log() if c["cmd"] == "ping"], ["n1", "n2", "n2"])   # tried twice
        # no node is locked: install ran on none of them, the one that answered included
        self.assertFalse([c for c in self.cmds() if c.startswith(PBG + " install")])
        client = (self.tmp / ".config" / "pvebreakglass" / "client").read_text()
        self.assertIn(f"BG_SIGN_IDENTITY={self.key}\n", client)
        self.assertIn("ping n1: n1 ok", r.stdout)
        self.assertIn("ping n2 failed: Permission denied", r.stdout)

    def test_a_client_outside_client_nets_stops_before_install(self):
        r = self.run_setup(*self.key_args(), "n1", "n2", FAKE_OUTSIDE_NETS="n1,n2")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("ping n1 failed: pvebreakglass: 198.51.100.7 is outside 192.0.2.0/24", r.stdout)
        self.assertIn("To change CLIENT_NETS", r.stderr)
        self.assertFalse([c for c in self.cmds() if c.startswith(PBG + " install")])

    def test_bg_config_is_honoured(self):
        mine = self.tmp / "mine"
        mine.write_text("BG_NODES=n1\n")
        r = self.run_setup(*self.key_args(), "n1", BG_CONFIG=str(mine))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f"kept {mine}", r.stdout)
        self.assertFalse((self.tmp / ".config" / "pvebreakglass" / "client").exists())

    def test_a_config_this_release_refuses_reaches_no_node(self):
        r = self.run_setup("--config", str(self.config), "n1", "n2", FAKE_BAD_CONFIG="n1")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("n1: config refused by pvebreakglass", r.stdout)
        self.assertIn("unknown setting CLIENT_NET", r.stdout)
        self.assertEqual(self.changes(), [])
        self.assertIn("rm -rf /tmp/tmp.fake1", self.cmds("n1"))
        self.assertIn("PVEBREAKGLASS_CONFIG=/tmp/tmp.fake1/config python3 /tmp/tmp.fake1/pvebreakglass status 2>&1",
                      self.cmds("n1"))

    def test_an_upgrade_checks_each_nodes_own_config(self):
        (self.tmp / "state" / "log").unlink(missing_ok=True)
        r = self.run_setup("n1", "n2", FAKE_HAS_CONFIG="n1,n2", FAKE_BAD_CONFIG="n2")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("n2: config refused by pvebreakglass", r.stdout)
        self.assertIn("PVEBREAKGLASS_CONFIG=/etc/pvebreakglass/config python3 /tmp/tmp.fake1/pvebreakglass status 2>&1",
                      self.cmds("n2"))
        self.assertEqual(self.changes(), [])

    def test_a_ca_is_created_only_when_asked(self):
        r = self.run_setup("--config", str(self.config), "--create-ca", "n1")   # setUp's cluster has one
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("the cluster has a CA already (SHA256:fp1)", r.stdout)
        (self.tmp / "state" / "ca").unlink()
        r = self.run_setup("--config", str(self.config), "n1")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("no CA in this cluster yet: pass --create-ca", r.stdout)
        self.assertIn("join it to that cluster first", r.stdout)
        self.assertEqual(self.changes(), [])

    def test_the_type_of_a_new_ca(self):
        """Given to the first node's install, and refused unless every node's sshd takes it."""
        (self.tmp / "state" / "ca").unlink()
        new = ("--config", str(self.config), "--create-ca")
        hybrid = {"FAKE_TAKES_n1": "rsa ecdsa-p384 ed25519 mldsa44-ed25519"}
        for args, fake, says in (((), {"FAKE_TAKES_n2": "ed25519"}, "n2: its sshd doesn't take a CA of type rsa"),
                                 (("--ca-type", "mldsa44-ed25519"), hybrid,
                                  "n2: its sshd doesn't take a CA of type mldsa44-ed25519 (it takes: rsa ecdsa-p384"),
                                 (("--ca-type", "rsa"), {"FAKE_TAKES_n1": "unknown (sshd -T failed for 192.0.2.1)"},
                                  "n1: its sshd doesn't take a CA of type rsa (it takes: unknown (sshd -T failed")):
            with self.subTest(args=args, fake=fake):
                r = self.run_setup(*new, *args, "n1", "n2", **fake)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn(says, r.stdout)
                self.assertEqual(self.changes(), [])
        r = self.run_setup(*new, "--ca-type", "ecdsa-p384", "n1", "n2")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(PBG + " install --create-ca --ca-type ecdsa-p384", self.cmds("n1"))
        self.assertIn(PBG + " install", self.cmds("n2"))

    def test_a_node_that_doesnt_take_the_clusters_ca(self):
        r = self.run_setup("n1", "n2", FAKE_HAS_CONFIG="n1,n2", FAKE_CA_TYPE="mldsa87-p384",
                           FAKE_TAKES_n1="rsa mldsa87-p384")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("n2: its sshd doesn't take a CA of type mldsa87-p384", r.stdout)
        r = self.run_setup("n1", "n2", FAKE_HAS_CONFIG="n1,n2", FAKE_CA_TYPE="not one it takes")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("n1: the cluster's CA public key isn't of a type", r.stdout)
        self.assertEqual(self.changes(), [])

    def test_an_upgrade_while_the_ca_is_rotated(self):
        """Both CAs' types are checked on every node, and sshd trusting both is as good as trusting the one."""
        r = self.run_setup("n1", "n2", FAKE_HAS_CONFIG="n1,n2", FAKE_SECOND="mldsa87-p384",
                           FAKE_TAKES_n1="ed25519 mldsa87-p384")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("n2: its sshd doesn't take a CA of type mldsa87-p384", r.stdout)
        self.assertEqual(self.changes(), [])
        r = self.run_setup("n1", "n2", FAKE_HAS_CONFIG="n1,n2", FAKE_SECOND="rsa")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_a_second_ca_left_over_without_a_first(self):
        (self.tmp / "state" / "ca").unlink()
        r = self.run_setup("--config", str(self.config), "--create-ca", "n1", "n2", FAKE_SECOND="rsa")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("n1: a second CA is there", r.stdout)
        self.assertEqual(self.changes(), [])

    def test_create_ca_during_a_rotation(self):
        r = self.run_setup("--config", str(self.config), "--create-ca", "n1", "n2", FAKE_SECOND="rsa")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("the cluster has a CA already", r.stdout)
        self.assertNotIn("a second CA is there", r.stdout)
        self.assertEqual(self.changes(), [])

    def test_identity_for_a_cluster_already_set_up(self):
        k = self.tmp / "k"
        k.write_text("key\n")
        r = self.run_setup("--identity", str(k), "n1", "n2", FAKE_HAS_CONFIG="n1,n2")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        masters = [c for c in self.log() if c["master"]]
        self.assertEqual(len(masters), 2)
        for c in masters:
            self.assertEqual(c["opts"]["-i"], [str(k)])
            self.assertIn("IdentitiesOnly=yes", c["opts"]["-o"])

    def test_a_quoted_webhook_file_setting(self):
        hook = self.tmp / "webhook"
        hook.write_text("https://chat.example.org/hooks/x\n")
        self.config.write_text('CLIENT_NETS=192.0.2.0/24\nNOTIFY_WEBHOOK_FILE="/etc/pvebreakglass/webhook"\n')
        r = self.run_setup("--config", str(self.config), "--webhook", str(hook), "n1")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_a_step_2_failure_names_the_nodes_it_changed(self):
        script, config = "/usr/local/sbin/pvebreakglass", "/etc/pvebreakglass/config"
        for fail, says in ((f"n1:{config}", "Changed by this run: n1 (perhaps only some of them)"),
                           (f"n3:{script}", "Changed by this run: n1, n2 (all the new files) and n3 (perhaps only")):
            with self.subTest(fail=fail):
                r = self.run_setup("--config", str(self.config), "n1", "n2", "n3", FAKE_PUT_FAIL=fail)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn(f"setup: {fail[:2]}: can't install the", r.stderr)
                self.assertIn(says, r.stderr)
                self.assertFalse([c for c in self.cmds() if c.startswith(PBG + " install")])

    def test_a_key_that_cant_be_added_stops_before_install(self):
        r = self.run_setup(*self.key_args(), "n1", "n2", FAKE_KEY_FAIL="n2")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("n2: can't add the key to authorized_keys", r.stderr)
        self.assertIn("Every node has the new files", r.stderr)
        self.assertFalse([c for c in self.cmds() if c == "ping" or c.startswith(PBG + " install")])

    def test_install_failing_stops_at_that_node(self):
        r = self.run_setup("--config", str(self.config), "n1", "n2", "n3", FAKE_INSTALL_FAIL="n2")
        self.assertEqual(r.returncode, 2)
        self.assertIn("n2: install failed", r.stderr)
        self.assertIn("have the new files (step 2) but haven't run install", r.stderr)
        self.assertIn("no longer take SSH passwords", r.stderr)
        self.assertIn("use each node's Shell in the Proxmox VE web UI", r.stderr)   # no --key given
        self.assertNotIn(PBG + " install", self.cmds("n3"))

    def test_a_stopped_identity_run_says_to_enrol_only_if_needed(self):
        """An --identity run is most likely an upgrade, enrolled already; --identity takes any key, so only "if"."""
        k = self.tmp / "k"
        k.write_text("key\n")
        r = self.run_setup("--identity", str(k), *self.key_args(), "n1", "n2", FAKE_INSTALL_FAIL="n2")
        self.assertEqual(r.returncode, 2)
        self.assertIn("To finish: if the cluster isn't enrolled yet, enrol (pvebreakglass enrol", r.stderr)
        self.assertIn("then bg.sh sign <code> and run setup.sh again with --identity", r.stderr)

    def test_a_stopped_run_leaves_the_client_able_to_sign(self):
        """With --key, the key line and the client config are in place before install, so bg.sh can finish."""
        r = self.run_setup(*self.key_args(), "n1", "n2", FAKE_INSTALL_FAIL="n2")
        self.assertEqual(r.returncode, 2)
        self.assertIn("then bg.sh sign <code> and run setup.sh again with --identity", r.stderr)
        self.assertIn("BG_NODES=", (self.tmp / ".config" / "pvebreakglass" / "client").read_text())
        for n in ("n1", "n2"):
            self.assertIn("--as alice", (self.tmp / "state" / f"{n}.ssh" / "authorized_keys").read_text())

    def test_a_closed_master_is_never_replaced_by_a_login(self):
        r = self.run_setup("--config", str(self.config), "n1", "n2", FAKE_MASTER_GONE="n2")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("the connection to n2 has closed", r.stderr)
        self.assertFalse([c for c in self.log() if c["host"] == "n2" and c["cmd"] and not c["master"]])
        self.assertEqual(self.changes(), [])

    def test_a_master_that_closes_at_the_prompt_stops_the_run(self):
        r = self.run_setup("--config", str(self.config), "n1", "n2", FAKE_GONE_AFTER_CHECKS="n2")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("nothing changed: the connection to n2 closed while waiting", r.stderr)
        self.assertEqual(self.changes(), [])

    def test_one_cluster_per_run(self):
        for fake, says in (({"FAKE_CLUSTER_n2": "other"}, "n2: in cluster 'other', n1 in 'lab'"),
                           ({"FAKE_CLUSTER_n1": "", "FAKE_CLUSTER_n2": ""}, "not in a cluster")):
            with self.subTest(fake=fake):
                (self.tmp / "state" / "log").unlink(missing_ok=True)
                r = self.run_setup("--config", str(self.config), "n1", "n2", **fake)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn(says, r.stdout)
                self.assertEqual(self.changes(), [])
        r = self.run_setup("--config", str(self.config), "n1", FAKE_CLUSTER_n1="")   # a standalone node
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_bad_arguments_never_reach_a_node(self):
        noweb = self.tmp / "noweb"
        noweb.write_text("CLIENT_NETS=192.0.2.0/24\n")
        (self.tmp / "empty").write_text("")
        for args in ((), ("n1;x",), ("--domain", "a b", "n1"), ("--config", str(noweb), "--webhook", str(noweb), "n1"),
                     ("--key", str(self.key), "n1"), ("--key", str(self.key), "--from", "192.0.2.10 x", "n1"),
                     ("--key", str(self.key), "--from", "192.0.2.10", "--as", "Alice", "n1"),
                     ("--config", str(self.config), "--webhook", str(self.tmp / "empty"), "n1"),
                     ("--as", "alice", "n1"), ("--key", str(self.config), "--from", "192.0.2.10", "n1"),
                     ("--ca-type", "rsa", "n1"), ("--create-ca", "--ca-type", "rsa --x", "n1"),
                     ("--identity", str(self.tmp / "nokey"), "n1"), ("--frob", "n1")):
            with self.subTest(args=args):
                r = self.run_setup(*args)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertEqual(self.log(), [])


if __name__ == "__main__":
    unittest.main()

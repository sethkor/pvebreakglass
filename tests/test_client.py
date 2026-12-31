"""bg.sh's state directory: BG_DIR, else one per agent session (BG_SESSION or CLAUDE_CODE_SESSION_ID), else one per
user. Then sign, run, status and stop against a fake ssh on PATH, which signs with a real CA (ssh-keygen) and keeps a
socket for each open master."""

import json
import os
import pathlib
import pty
import shutil
import subprocess
import tempfile
import termios
import textwrap
import time
import unittest

BG = pathlib.Path(__file__).resolve().parent.parent / "client" / "bg.sh"
UID = os.getuid()


class StateDir(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="bgt", dir="/tmp")   # short: BG_DIR is at most 80 characters
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def bg(self, *args, **env):
        e = {k: v for k, v in os.environ.items()
             if not k.startswith("BG_") and k != "CLAUDE_CODE_SESSION_ID"}
        e.update({"TMPDIR": self.tmp + "/", "BG_CONFIG": "/dev/null", "BG_NODES": "node1"})
        e.update(env)
        return subprocess.run(["bash", str(BG), *args], env=e, capture_output=True, text=True, check=False)

    def test_default_per_user(self):
        self.assertEqual(self.bg("dir").stdout.strip(), f"{self.tmp}/pvebreakglass-{UID}")

    def test_claude_session(self):
        r = self.bg("dir", CLAUDE_CODE_SESSION_ID="0123abcd-4567-89ef")
        self.assertEqual(r.stdout.strip(), f"{self.tmp}/pbg-{UID}-0123abcd")

    def test_bg_session_wins_over_claude(self):
        r = self.bg("dir", BG_SESSION="agent_42x", CLAUDE_CODE_SESSION_ID="0123abcd")
        self.assertEqual(r.stdout.strip(), f"{self.tmp}/pbg-{UID}-agent_42")

    def test_empty_bg_session_is_no_session(self):
        r = self.bg("dir", BG_SESSION="", CLAUDE_CODE_SESSION_ID="0123abcd")
        self.assertEqual(r.stdout.strip(), f"{self.tmp}/pvebreakglass-{UID}")

    def test_bg_dir_wins(self):
        r = self.bg("dir", BG_DIR=f"{self.tmp}/mine", BG_SESSION="0123abcd")
        self.assertEqual(r.stdout.strip(), f"{self.tmp}/mine")

    def test_bg_dir_from_config_wins(self):
        conf = pathlib.Path(self.tmp, "client")
        conf.write_text(f"BG_DIR={self.tmp}/conf\n")
        r = self.bg("dir", BG_CONFIG=str(conf), CLAUDE_CODE_SESSION_ID="0123abcd")
        self.assertEqual(r.stdout.strip(), f"{self.tmp}/conf")

    def test_bad_session_refused(self):
        for s in ("short", "a b/../x", "../../etc"):
            r = self.bg("dir", BG_SESSION=s)
            self.assertEqual(r.returncode, 2, s)
            self.assertIn("BG_SESSION", r.stderr)
        r = self.bg("dir", CLAUDE_CODE_SESSION_ID="x/y")
        self.assertEqual(r.returncode, 2)
        self.assertIn("CLAUDE_CODE_SESSION_ID", r.stderr)

    def test_others_named_when_empty(self):
        left = pathlib.Path(self.tmp, f"pbg-{UID}-deadbeef")
        left.mkdir(mode=0o700)
        user = pathlib.Path(self.tmp, f"pvebreakglass-{UID}")
        user.mkdir(mode=0o700)
        pathlib.Path(self.tmp, f"pbg-{UID}-linked00").symlink_to(left)    # a link: skipped
        pathlib.Path(self.tmp, f"pbg-{UID}-afile000").write_text("")      # not a dir: skipped
        pathlib.Path(self.tmp, f"pbg-{UID}0-otheruid").mkdir(mode=0o700)  # another uid's: not matched
        for cmd in ("stop", "status"):
            r = self.bg(cmd, CLAUDE_CODE_SESSION_ID="0123abcd")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(f"BG_DIR={left} {BG} {cmd}", r.stderr)   # the path it was run by
            self.assertIn(f"BG_DIR={user} {BG} {cmd}", r.stderr)
            self.assertIn("may be a session still running", r.stderr)
            for other in ("linked00", "afile000", "otheruid"):
                self.assertNotIn(other, r.stderr)
        self.assertTrue(left.is_dir() and user.is_dir())   # never touched

    def test_too_long_refused(self):
        long = pathlib.Path(self.tmp, "t" * (80 - len(self.tmp) - 15))   # with pbg-<uid>-<8> it passes 80
        long.mkdir()
        r = self.bg("dir", TMPDIR=str(long), CLAUDE_CODE_SESSION_ID="0123abcd")
        self.assertEqual(r.returncode, 2)
        self.assertIn("too long for a control socket", r.stderr)

    def test_length_in_bytes(self):
        d = self.tmp + "/" + "\u00e9" * (75 - len(self.tmp))   # 76 characters, over 80 bytes
        r = self.bg("dir", BG_DIR=d, LC_ALL="C.UTF-8", LANG="C.UTF-8")
        self.assertEqual(r.returncode, 2)
        self.assertIn("at most 80 bytes", r.stderr)

    def test_node_too_long_for_socket(self):
        d = self.tmp + "/" + "d" * (80 - len(self.tmp) - 1)
        r = self.bg("run", "node12345a", "true", BG_DIR=d, BG_NODES="node12345a")   # 80 + 1 + 10 + 17 > 107
        self.assertEqual(r.returncode, 2)
        self.assertIn("node name 'node12345a' is too long", r.stderr)

    def test_own_dir_not_named(self):
        r = self.bg("stop")
        self.assertEqual(r.stderr, "")
        self.assertIn("nothing to stop", r.stdout)


FAKE_SSH = textwrap.dedent(r"""
    #!/usr/bin/env python3
    import json, os, pathlib, socket, subprocess, sys
    state = pathlib.Path(os.environ["FAKE_STATE"])
    args, i, opts, flags = sys.argv[1:], 0, {}, ""
    while i < len(args) and args[i].startswith("-"):
        if args[i] in ("-o", "-i", "-O", "-F"):
            opts.setdefault(args[i], []).append(args[i + 1]); i += 2
        else:
            flags += args[i][1:]; i += 1
    dest, cmd = args[i], [a for a in args[i + 1:] if a != "--"]
    o = dict(x.split("=", 1) for x in opts.get("-o", []))
    with open(state / "log", "a") as f:
        f.write(json.dumps({"dest": dest, "cmd": cmd, "o": o, "i": opts.get("-i"), "O": opts.get("-O")}) + "\n")
    sock = pathlib.Path(o.get("ControlPath", "/nonexistent"))
    if "-O" in opts:
        if not sock.exists():
            sys.exit(255)
        if opts["-O"] == ["exit"]:
            sock.unlink()
    elif cmd == ["ping"]:
        node = dest.split("@")[1]
        if node in os.environ.get("FAKE_REFUSES", "").split(","):
            print("a banner\npvebreakglass: 198.51.100.7 is outside 192.0.2.0/24", file=sys.stderr); sys.exit(1)
        print(node + " ok, pvebreakglass 0.4.0")
    elif cmd[:1] == ["sign"]:
        if cmd[1] != "123456":
            sys.exit("pvebreakglass: wrong or already used code")
        (state / "k.pub").write_text(" ".join(cmd[2:]) + "\n")
        subprocess.run(["ssh-keygen", "-q", "-s", state / "ca", "-I", "t", "-n", "root", "-V",
                        "-5m:+" + os.environ.get("FAKE_VALID", "3600") + "s", state / "k.pub"], check=True)
        sys.stdout.write((state / "k-cert.pub").read_text())
    elif o.get("ControlMaster") == "yes":
        s = socket.socket(socket.AF_UNIX); s.bind(str(sock)); s.close()   # the file stays, as a master's would
    elif not sock.exists():
        sys.exit("fake: no master, and this login has no key")
    else:
        print("ran " + " ".join(cmd))
""").lstrip()

# Every sleep returns after at most 0.2 s, as one does whose clock stopped while the computer was asleep, and is logged
FAKE_SLEEP = textwrap.dedent("""
    #!/bin/sh
    echo "$1" >> "$FAKE_STATE/sleeps"
    case $1 in 0.*) exec /bin/sleep 0.01;; *) exec /bin/sleep 0.2;; esac
""").lstrip()


class Session(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="bgt", dir="/tmp")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.state = pathlib.Path(self.tmp, "state")
        self.state.mkdir()
        self.dir = pathlib.Path(self.tmp, "d")
        self.bin = pathlib.Path(self.tmp, "bin")
        self.bin.mkdir()
        self.program("ssh", FAKE_SSH)
        self.addCleanup(self.bg, "stop")                         # its watchers too
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.state / "ca")], check=True)

    def program(self, name, text):
        (self.bin / name).write_text(text)
        (self.bin / name).chmod(0o755)

    def env(self, **env):
        e = {k: v for k, v in os.environ.items() if not k.startswith("BG_") and k != "CLAUDE_CODE_SESSION_ID"}
        e.update({"PATH": f"{self.bin}:{os.environ['PATH']}", "FAKE_STATE": str(self.state), "BG_CONFIG": "/dev/null",
                  "BG_NODES": "node1 node2", "BG_DIR": str(self.dir), **env})
        return e

    def bg(self, *args, stdin=None, **env):
        kw = {"input": stdin} if stdin is not None else {"stdin": subprocess.DEVNULL}
        return subprocess.run(["bash", str(BG), *args], env=self.env(**env), capture_output=True, text=True,
                              check=False, timeout=60, **kw)

    def typed(self, keys, **env):
        """bg.sh sign in a terminal where `keys` were typed: (exit status, stderr)."""
        main, sub = pty.openpty()
        self.addCleanup(os.close, main)
        attrs = termios.tcgetattr(sub)
        attrs[3] &= ~termios.ECHO   # on macOS read -s waits until the echo is read, and nothing here reads it
        termios.tcsetattr(sub, termios.TCSANOW, attrs)
        p = subprocess.Popen(["bash", str(BG), "sign"], env=self.env(**env), stdin=sub, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        os.close(sub)
        os.write(main, keys)
        err = p.communicate(timeout=60)[1]
        return p.returncode, err

    def ok(self, *args, **kw):
        r = self.bg(*args, **kw)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r

    def refused(self, says, *args, **kw):
        r = self.bg(*args, **kw)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn(says, r.stderr)
        return r

    def log(self):
        f = self.state / "log"
        return [json.loads(line) for line in f.read_text().splitlines()] if f.exists() else []

    def sent(self):
        return [c["cmd"][1] for c in self.log() if c["cmd"][:1] == ["sign"]]

    def logins(self):
        return [c for c in self.log() if c["o"].get("ControlMaster") == "yes"]

    def expire(self):
        """The certificate in hand becomes one that ended a minute ago."""
        subprocess.run(["ssh-keygen", "-q", "-s", str(self.state / "ca"), "-I", "t", "-n", "root", "-V", "-5m:-1m",
                        str(self.dir / "k.pub")], check=True)

    def test_sign_run_status_stop(self):
        self.assertIn("certificate Valid:", self.ok("sign", "123456").stdout)
        self.assertIn("ran pveversion", self.ok("run", "node1", "pveversion").stdout)
        self.ok("run", "node1", "true")
        self.assertEqual(len(self.logins()), 1)
        self.assertIn("node1: master open, 1 login(s)", self.ok("status").stdout)
        self.ok("stop")
        self.assertFalse(self.dir.exists())

    def test_the_code_from_stdin(self):
        self.ok("sign", stdin="123456\n")
        self.assertEqual(self.sent(), ["123456"])

    def test_the_code_asked_for_in_a_terminal(self):
        rc, err = self.typed(b"123456\n")
        self.assertEqual(rc, 0, err)
        self.assertIn("6-digit code: ", err)
        self.assertEqual(self.sent(), ["123456"])

    def test_a_bad_code_typed_is_never_sent(self):
        rc, err = self.typed(b"12345\n")
        self.assertEqual(rc, 2, err)
        self.assertIn("nothing was sent", err)
        self.assertEqual((self.sent(), [c["cmd"] for c in self.log()]), ([], [["ping"]]))

    def test_no_code_is_asked_for_when_no_node_answers(self):
        rc, err = self.typed(b"123456\n", FAKE_REFUSES="node1,node2")
        self.assertEqual(rc, 2, err)
        self.assertNotIn("6-digit code: ", err)

    def test_through_a_relay(self):
        self.ok("sign", "123456", BG_SIGN_VIA="relay")
        self.assertEqual([(c["dest"], c["cmd"][:3]) for c in self.log()],
                         [("relay", ["sign", "123456", "ecdsa-sha2-nistp384"])])

    def test_the_key_type(self):
        conf = pathlib.Path(self.tmp, "client")
        for kind, word in ((None, "ecdsa-sha2-nistp384"), ("ed25519", "ssh-ed25519"), ("rsa", "ssh-rsa"),
                           ("ecdsa-p384", "ecdsa-sha2-nistp384"), ("mldsa44-ed25519", "ssh-mldsa44-ed25519"),
                           ("mldsa87-p384", "ssh-mldsa87-p384")):
            with self.subTest(kind=kind):
                conf.write_text(f"BG_KEY_TYPE={kind}\n" if kind else "")
                sent = len(self.sent())
                r = self.bg("sign", "123456", BG_CONFIG=str(conf))
                if (kind or "").startswith("mldsa") and "ssh-keygen can't make" in r.stderr:   # an older OpenSSH here
                    self.assertEqual((r.returncode, len(self.sent())), (2, sent))
                    continue
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual(self.log()[-1]["cmd"][2], word)
                self.ok("run", "node1", "true", BG_CONFIG=str(conf))
                self.ok("stop")
        before = self.log()
        for bad in ("dsa", "-f/x", "rsa -b 1024"):
            self.refused("BG_KEY_TYPE '", "sign", "123456", BG_KEY_TYPE=bad)
        self.assertEqual(self.log(), before)

    def test_a_bad_code_is_never_sent(self):
        for args, stdin in ((("sign", "12345"), None), (("sign", ""), None), (("sign",), None),
                            (("sign",), "12 3456\n")):
            with self.subTest(args=args, stdin=stdin):
                self.refused("usage: bg.sh sign", *args, stdin=stdin)
        self.assertEqual(self.log(), [])

    def test_a_node_that_refuses_the_ping_says_why(self):
        self.ok("sign", "123456", FAKE_REFUSES="node1")          # the next one that answers signs
        self.assertEqual([c["dest"] for c in self.log() if c["cmd"][:1] == ["sign"]], ["root@node2"])
        self.ok("stop")
        r = self.refused("the code isn't spent", "sign", "123456", FAKE_REFUSES="node1,node2")
        self.assertIn("  node1: pvebreakglass: 198.51.100.7 is outside 192.0.2.0/24\n", r.stderr)
        self.assertEqual(len(self.sent()), 1)

    def test_a_planted_directory_is_refused(self):
        real = pathlib.Path(self.tmp, "real")
        real.mkdir(mode=0o700)
        self.dir.symlink_to(real)
        for args in (("sign", "123456"), ("run", "node1", "true"), ("status",), ("stop",)):
            with self.subTest(args=args):
                self.refused("set BG_DIR", *args)
        self.assertEqual(list(real.iterdir()), [])
        self.dir.unlink()
        self.dir.write_text("a file")
        self.refused("isn't a directory of your own", "sign", "123456")
        self.dir.unlink()
        self.dir.mkdir()
        self.dir.chmod(0o755)
        for args in (("sign", "123456"), ("run", "node1", "true"), ("status",)):
            with self.subTest(args=args):
                r = self.refused("is open to others (mode 755)", *args)
                self.assertNotIn("bg.sh sign", r.stderr)         # sign refuses it too
        self.assertEqual(self.log(), [])

    def test_the_config_is_read_never_sourced(self):
        conf, ran = pathlib.Path(self.tmp, "client"), pathlib.Path(self.tmp, "ran")
        conf.write_text(f"BG_DOMAIN=example.org\nBG_SIGN_IDENTITY=\"/k $(touch {ran}) `touch {ran}`\"\n")
        self.ok("sign", "123456", BG_CONFIG=str(conf))
        self.assertFalse(ran.exists())
        self.assertEqual(self.log()[0]["i"], [f"/k $(touch {ran}) `touch {ran}`"])
        self.assertEqual(self.log()[0]["dest"], "root@node1.example.org")
        for bad in (f"touch {ran}", "BG_FORCE=1", "PATH=/x"):
            conf.write_text(bad + "\n")
            self.refused(str(conf), "status", BG_CONFIG=str(conf))
        self.assertFalse(ran.exists())

    def test_bad_node_names_and_relay(self):
        for nodes in ("node1 -oProxyCommand=x", "node1 a;b", "*"):
            for args in (("sign", "123456"), ("status",), ("run", "node1", "true")):
                with self.subTest(nodes=nodes, args=args):
                    self.dir.mkdir(mode=0o700, exist_ok=True)
                    self.refused("isn't a node name", *args, BG_NODES=nodes)
        self.refused("isn't a host", "sign", "123456", BG_SIGN_VIA="-oProxyCommand=x")
        self.assertEqual(self.log(), [])
        self.ok("stop", BG_NODES="*")                            # stop still works

    def test_expiry_closes_every_master(self):
        self.ok("sign", "123456")
        self.ok("run", "node1", "true")
        self.ok("run", "node2", "true")
        self.expire()
        self.refused("certificate expired or missing, masters closed", "run", "node1", "true")
        self.assertFalse((self.dir / "node1").exists() or (self.dir / "node2").exists())

    def test_sign_closes_an_expired_certificates_masters(self):
        self.ok("sign", "123456")
        self.ok("run", "node1", "true")
        self.expire()
        self.ok("sign", "123456")
        self.assertFalse((self.dir / "node1").exists())
        self.ok("run", "node1", "true")
        self.assertEqual(len(self.logins()), 2)                  # a login of the new certificate's, counted
        self.assertEqual((self.dir / "logins-node1").read_text().strip(), "1")

    def test_max_logins(self):
        self.ok("sign", "123456")
        for _ in range(2):
            self.ok("run", "node1", "true", BG_MAX_LOGINS="2")
            (self.dir / "node1").unlink()                        # its master died
        self.refused("2 root logins to node1 already", "run", "node1", "true", BG_MAX_LOGINS="2")
        self.assertEqual(len(self.logins()), 2)
        self.ok("run", "node1", "true", BG_MAX_LOGINS="2", BG_FORCE="1")

    def test_the_lock(self):
        self.program("sleep", FAKE_SLEEP)
        self.ok("sign", "123456")
        (self.dir / "lock-node1").mkdir()
        self.refused("lock-node1 held for 60 s", "run", "node1", "true")
        self.assertTrue((self.dir / "lock-node1").is_dir())      # someone else's: left
        self.assertEqual(self.logins(), [])
        (self.dir / "lock-node1").rmdir()
        self.ok("run", "node1", "true")
        self.assertFalse((self.dir / "lock-node1").exists())

    def test_only_the_master_gets_the_key(self):
        """A run whose master has gone can't log in by itself."""
        self.ok("sign", "123456")
        self.ok("run", "node1", "uptime")
        run = next(c for c in self.log() if c["cmd"][-1:] == ["uptime"])
        self.assertIsNone(run["i"])
        self.assertEqual((run["o"]["ControlMaster"], run["o"]["IdentityFile"], run["o"]["IdentitiesOnly"]),
                         ("no", "none", "yes"))
        self.assertEqual(self.logins()[0]["i"], [str(self.dir / "k")])

    def test_stop_kills_only_its_own_watcher(self):
        self.ok("sign", "123456")
        self.ok("run", "node1", "true")
        mine = int((self.dir / "watch-node1").read_text())
        other = subprocess.Popen(["sleep", "60"])                # a pid reused by something else
        self.addCleanup(other.wait)
        self.addCleanup(other.kill)
        (self.dir / "watch-node2").write_text(f"{other.pid}\n")
        self.ok("stop")
        self.assertIsNone(other.poll())
        for _ in range(50):
            if subprocess.run(["ps", "-p", str(mine), "-o", "stat="], capture_output=True, text=True,
                              check=False).stdout.strip()[:1] in ("", "Z"):
                break
            time.sleep(0.1)
        else:
            self.fail("the watcher is still running")

    def test_the_watcher_goes_by_the_wall_clock(self):
        """Sleeps that end early or late (a computer that slept) neither close a master early nor leave it open."""
        self.program("sleep", FAKE_SLEEP)
        self.ok("sign", "123456", FAKE_VALID="15")
        self.ok("run", "node1", "true")
        time.sleep(1)
        self.assertTrue((self.dir / "node1").exists())
        for _ in range(300):
            if not (self.dir / "node1").exists():
                break
            time.sleep(0.1)
        else:
            self.fail("the master is open after the certificate ended")

    def test_the_watcher_looks_at_the_clock_every_15_seconds(self):
        """So a computer waking after the certificate ended closes its masters within that."""
        self.program("sleep", FAKE_SLEEP)
        self.ok("sign", "123456")
        self.ok("run", "node1", "true")
        log, slept = self.state / "sleeps", []
        for _ in range(100):
            slept = [float(x) for x in log.read_text().split()] if log.exists() else []
            if len(slept) > 1:
                break
            time.sleep(0.1)
        self.assertGreater(len(slept), 1)
        self.assertLessEqual(max(slept), 15)

    def test_a_new_master_replaces_the_old_ones_watcher(self):
        self.ok("sign", "123456")
        self.ok("run", "node1", "true")
        old = (self.dir / "watch-node1").read_text().strip()
        (self.dir / "node1").unlink()                            # its master died
        self.ok("run", "node1", "true")
        self.assertNotEqual((self.dir / "watch-node1").read_text().strip(), old)
        out = subprocess.run(["ps", "-p", old, "-o", "command="], capture_output=True, text=True, check=False).stdout
        self.assertNotIn("bg.sh run", out)

    def test_a_live_master_that_doesnt_answer_is_never_orphaned(self):
        """Its process is looked for by a regex, so a BG_DIR with + or ( in it must still match."""
        self.dir = pathlib.Path(self.tmp, "a+(b)[c]")
        self.ok("sign", "123456")
        # a process with a master's command line, and no socket that answers
        p = subprocess.Popen(["bash", "-c", "read x; true", "x", "-o", f"ControlPath={self.dir}/node1", "-o",
                              "ControlMaster=yes"], stdin=subprocess.PIPE)
        self.addCleanup(p.stdin.close)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        self.refused("master is running but didn't answer", "run", "node1", "true")
        self.assertEqual(self.logins(), [])


if __name__ == "__main__":
    unittest.main()

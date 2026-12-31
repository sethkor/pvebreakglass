"""The code check (TOTP, replay, lockout, state), the client address and the certificate arguments."""

import base64
import io
import ipaddress
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from unittest import mock

from _pbg import KEYS, POINT, RFC_SECRET, ROOT, config, line, pbg, rsa_line

T0 = 1_800_000_000.0   # a fixed "now", on a step boundary
OFF_CURVE = POINT[:-1] + b"\x5e"   # a point's shape, but its y is one less than POINT's


def code_at(t):
    return pbg.totp(RFC_SECRET, int(t) // 30)


class TotpTest(unittest.TestCase):
    def test_rfc6238_sha1_vectors(self):
        # RFC 6238 appendix B, SHA-1, the last 6 of its 8 digits
        for t, want in ((59, "287082"), (1111111109, "081804"), (1111111111, "050471"), (1234567890, "005924"),
                        (2000000000, "279037"), (20000000000, "353130")):
            self.assertEqual(pbg.totp(RFC_SECRET, t // 30), want, t)

    def test_window_is_one_step_either_side(self):
        now = int(T0) // 30
        for c in (now - 1, now, now + 1):
            self.assertEqual(pbg.code_counter(RFC_SECRET, pbg.totp(RFC_SECRET, c), 0, now=T0), c)
        for c in (now - 2, now + 2):
            self.assertIsNone(pbg.code_counter(RFC_SECRET, pbg.totp(RFC_SECRET, c), 0, now=T0))

    def test_not_after_last_used(self):
        now = int(T0) // 30
        self.assertIsNone(pbg.code_counter(RFC_SECRET, code_at(T0), now, now=T0))
        self.assertIsNone(pbg.code_counter(RFC_SECRET, pbg.totp(RFC_SECRET, now - 1), now, now=T0))
        self.assertEqual(pbg.code_counter(RFC_SECRET, pbg.totp(RFC_SECRET, now + 1), now, now=T0), now + 1)


def enrolled(cfg):
    """Puts the RFC's published test secret where `enrol` would put a real one, written as it writes it."""
    pbg.write_private(cfg.totp_file, RFC_SECRET + "\n")


class CodeCheckTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = config(self.tmp.name)
        enrolled(self.cfg)
        self.run_ = pbg.Run(self.cfg, "alice@192.0.2.10", "192.0.2.10")
        self.posts = []
        self.run_.post = lambda icon, text: self.posts.append((icon, text))
        self.vposts, self.lines = [], []   # every other Run's (check-code's): (who, icon, text), and log lines
        self.now = T0
        for p in (mock.patch.object(pbg.time, "time", side_effect=lambda: self.now),
                  mock.patch.object(pbg.Run, "post", lambda r, icon, text: self.vposts.append((r.who, icon, text))),
                  mock.patch.object(pbg.Run, "log", lambda r, prio, msg: self.lines.append(msg))):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.tmp.cleanup)

    def check(self, code):
        self.run_.check_code(code, "root certificate")

    def wrong(self):
        return "000000" if code_at(self.now) != "000000" else "111111"

    def test_correct_code_once_then_replay_refused(self):
        self.check(code_at(self.now))
        st = pbg.load_state(self.cfg, now=self.now)
        self.assertEqual(st["last"], int(self.now) // 30)
        with self.assertRaises(SystemExit):
            self.check(code_at(self.now))
        self.assertEqual(len(pbg.load_state(self.cfg, now=self.now)["fails"]), 1)
        self.assertEqual(self.posts[-1][0], "⛔")
        self.assertIn("1/5", self.posts[-1][1])

    def test_older_code_refused_after_newer(self):
        self.check(pbg.totp(RFC_SECRET, int(self.now) // 30 + 1))
        with self.assertRaises(SystemExit):
            self.check(code_at(self.now))

    def test_correct_code_clears_fails(self):
        for _ in range(3):
            with self.assertRaises(SystemExit):
                self.check(self.wrong())
        self.check(code_at(self.now))
        self.assertEqual(pbg.load_state(self.cfg, now=self.now)["fails"], [])

    def test_correct_code_clears_fails_on_the_other_nodes(self):
        """Four wrong codes on node B, a right one on A: B's own copy no longer counts them."""
        b = config(self.tmp.name, state_dir=f"{self.tmp.name}/state-b")   # the same PRIV_DIR, its own STATE_DIR
        on_b = pbg.Run(b, "alice@192.0.2.10")
        for i in range(4):
            self.now = T0 + i
            with self.assertRaises(SystemExit):
                on_b.check_code(self.wrong(), "root certificate")
        self.now = T0 + 10
        self.check(code_at(self.now))
        self.assertEqual(pbg.load_state(b, now=self.now)["fails"], [])
        self.now = T0 + 20
        with self.assertRaises(SystemExit):
            on_b.check_code(self.wrong(), "root certificate")
        self.assertIn("(1/5)", self.vposts[-1][2])

    def test_a_correct_code_keeps_what_it_didnt_know_of(self):
        """A wrong code only in another node's copy still counts, and a time ahead of this clock doesn't hide it."""
        b = config(self.tmp.name, state_dir=f"{self.tmp.name}/state-b")
        self.run_.save_state({"last": 0, "fails": [self.now - 50, self.now + 300], "since": 0})
        pathlib.Path(b.local_state).write_text(json.dumps({"last": 0, "fails": [self.now - 40], "since": 0}))
        self.check(code_at(self.now))
        self.assertEqual(pbg.load_state(b, now=self.now)["fails"], [self.now - 40])

    def test_announced_after_the_lock_is_released(self):
        """A webhook that's down takes longer than LOCK_WAIT: it mustn't hold up the next request."""
        free = []

        def post(icon, text):
            with mock.patch.object(pbg, "LOCK_WAIT", 0), pbg.Run(self.cfg).sign_lock():
                free.append(text)
        self.run_.post = post
        with self.assertRaises(SystemExit):
            self.check(self.wrong())
        self.assertEqual(len(free), 1)

    def test_state_that_cant_be_saved_here(self):
        """Neither code is accepted; the wrong one is announced, and counted in the shared copy. Whoever asked gets one
        answer for both: a wrong code may be counted nowhere, so a different one would help them guess."""
        os.rmdir(self.cfg.state_dir)
        pathlib.Path(self.cfg.state_dir).write_text("a file, not a directory")
        with self.assertRaises(SystemExit) as e:
            self.verb(self.wrong())
        answer = e.exception.code
        self.assertIn("can't save its code state", str(answer))            # a message: exit 1, not REFUSED
        self.assertIn("(1/5); this node can't save its code state", self.vposts[-1][2])
        self.assertEqual(len(pbg.load_state(self.cfg, now=self.now)["fails"]), 1)
        with self.assertRaises(SystemExit) as e:
            self.verb(code_at(self.now))
        self.assertEqual(e.exception.code, answer)
        self.assertNotIn("accepted: deploy override", self.lines)
        self.assertEqual(self.vposts[-1][1], "❌")
        self.assertEqual(pbg.load_state(self.cfg, now=self.now)["last"], int(self.now) // 30)   # used up elsewhere too

    def test_enrol_waits_for_the_code_lock(self):
        new = pbg.base64.b32encode(b"n" * 20).decode()
        with mock.patch.object(pbg.os, "geteuid", return_value=0), \
                mock.patch.object(pbg.sys, "stdin", mock.Mock(isatty=lambda: True)), \
                mock.patch.object(pbg.os, "urandom", return_value=b"n" * 20), \
                mock.patch.object(pbg.shutil, "which", return_value=None), \
                mock.patch.object(pbg.subprocess, "run"), mock.patch("builtins.print"), \
                mock.patch.object(pbg, "LOCK_WAIT", 0), \
                mock.patch("builtins.input", side_effect=lambda prompt: "replace" if "replace" in prompt
                           else pbg.totp(new, int(self.now) // 30)):
            with pbg.Run(self.cfg).sign_lock(), self.assertRaises(SystemExit) as e:
                pbg.enrol(self.cfg)
            self.assertIn("held the code lock", str(e.exception.code))
            self.assertIn("the new secret wasn't saved", str(e.exception.code))
            self.assertNotIn("this code", str(e.exception.code))
            self.assertEqual(pathlib.Path(self.cfg.totp_file).read_text(), RFC_SECRET + "\n")
            pbg.enrol(self.cfg)
        self.assertEqual(pathlib.Path(self.cfg.totp_file).read_text(), new + "\n")
        self.assertEqual(pbg.load_state(self.cfg, now=self.now)["since"], self.now)

    def test_enrol_that_cant_save_the_state_keeps_the_old_secret(self):
        with mock.patch.object(pbg.os, "geteuid", return_value=0), mock.patch("builtins.print"), \
                mock.patch.object(pbg.sys, "stdin", mock.Mock(isatty=lambda: True)), \
                mock.patch.object(pbg.shutil, "which", return_value=None), \
                mock.patch.object(pbg, "code_counter", return_value=1), \
                mock.patch("builtins.input", return_value="replace"), \
                mock.patch.object(pbg.Run, "save_state", side_effect=PermissionError(13, "Permission denied")), \
                self.assertRaises(PermissionError):
            pbg.enrol(self.cfg)
        self.assertEqual(pathlib.Path(self.cfg.totp_file).read_text(), RFC_SECRET + "\n")

    def test_neither_copy_can_be_saved(self):
        self.cfg = config(self.tmp.name)
        for d in (self.cfg.state_dir, self.cfg.shared_state):
            if os.path.isdir(d):
                os.rmdir(d)
        pathlib.Path(self.cfg.state_dir).write_text("a file, not a directory")
        os.mkdir(self.cfg.shared_state)                           # a directory: can't be opened to write
        answers = []
        for code in (code_at(self.now), self.wrong()):
            with self.assertRaises(SystemExit) as e:
                self.verb(code)
            answers.append(e.exception.code)
        self.assertEqual(answers[0], answers[1])                  # nothing counted, so nothing told apart
        self.assertNotIn("accepted: deploy override", self.lines)

    def test_lockout_after_max_fails_refuses_correct_code_silently(self):
        for i in range(5):
            self.now = T0 + i
            with self.assertRaises(SystemExit):
                self.check(self.wrong())
        self.assertEqual(self.posts[-1][0], "\U0001F6A8")
        n_posts = len(self.posts)
        self.now = T0 + 60
        with self.assertRaises(SystemExit) as e:
            self.check(code_at(self.now))
        self.assertIn("5 wrong codes in 15 min", str(e.exception.code))
        self.assertEqual(len(self.posts), n_posts)                 # locked out: not announced
        self.assertEqual(len(pbg.load_state(self.cfg, now=self.now)["fails"]), 5)   # and not counted
        self.assertEqual(pbg.load_state(self.cfg, now=self.now)["last"], 0)

    def test_lockout_ends_when_the_oldest_fail_leaves_the_window(self):
        for i in range(5):
            self.now = T0 + i * 60
            with self.assertRaises(SystemExit):
                self.check(self.wrong())
        self.now = T0 + 900 + 1    # the first fail is out; four remain
        self.check(code_at(self.now))

    def test_one_more_wrong_code_renews_the_lockout(self):
        for i in range(5):
            self.now = T0 + i * 60
            with self.assertRaises(SystemExit):
                self.check(self.wrong())
        self.now = T0 + 901
        with self.assertRaises(SystemExit):
            self.check(self.wrong())
        with self.assertRaises(SystemExit) as e:
            self.check(code_at(self.now))
        self.assertIn("wrong codes", str(e.exception.code))

    def test_fails_before_enrolment_do_not_count(self):
        fails = [self.now - 10 + i for i in range(5)]
        self.run_.save_state({"last": 0, "fails": fails, "since": self.now - 5})
        self.check(code_at(self.now))

    def test_custom_limits(self):
        cfg = config(self.tmp.name, max_fails=2, fail_window=60)
        r = pbg.Run(cfg, "alice@192.0.2.10")
        r.post = lambda icon, text: self.posts.append((icon, text))
        for _ in range(2):
            with self.assertRaises(SystemExit):
                r.check_code(self.wrong(), "x")
        self.assertIn("2 in 1 min", self.posts[-1][1])
        self.now += 61
        r.check_code(code_at(self.now), "x")

    def test_no_secret_refused(self):
        os.unlink(self.cfg.totp_file)
        with self.assertRaises(SystemExit) as e:
            self.check("123456")
        self.assertIn("enrol", str(e.exception.code))

    def test_empty_or_broken_secret_refused(self):
        """Fail closed: an empty secret would make codes anyone can compute."""
        for bad in ("", "   \n", "not base32!", "AAAA"):
            pathlib.Path(self.cfg.totp_file).write_text(bad)
            with self.assertRaises(SystemExit) as e:
                self.check("123456")
            self.assertIn("enrol", str(e.exception.code), repr(bad))

    # `check-code WHAT`: the code on stdin, spent under sign's state, lock and lockout

    def verb(self, code, what="deploy override"):
        pbg.check_code(self.cfg, [what], io.StringIO(code))

    def test_accepts_once_and_shares_the_replay_state_with_sign(self):
        self.verb(code_at(self.now) + "\n")
        self.assertEqual(pbg.load_state(self.cfg, now=self.now)["last"], int(self.now) // 30)
        self.assertEqual(self.lines, ["accepted: deploy override"])
        self.assertEqual(self.vposts, [])
        r = pbg.Run(self.cfg, "alice@192.0.2.10")   # the same code, now for a certificate
        with self.assertRaises(SystemExit):
            r.check_code(code_at(self.now), "root certificate")
        with self.assertRaises(SystemExit):
            self.verb(code_at(self.now))

    def test_a_code_sign_used_is_refused_and_announced_with_what(self):
        pbg.Run(self.cfg, "alice@192.0.2.10").check_code(code_at(self.now), "root certificate")
        with self.assertRaises(SystemExit) as e:
            self.verb(code_at(self.now))
        self.assertEqual(e.exception.code, pbg.REFUSED)   # a refused code, told apart from other failures (1)
        self.assertEqual(self.vposts[-1][:2], ("root", "⛔"))
        self.assertIn("deploy override: wrong or reused code (1/5)", self.vposts[-1][2])

    def test_one_lockout_covers_sign_too(self):
        for i in range(5):
            self.now = T0 + i
            with self.assertRaises(SystemExit):
                self.verb("000000" if code_at(self.now) != "000000" else "111111")
        self.assertEqual(self.vposts[-1][1], "\U0001F6A8")
        self.assertIn("every code refused for 15 min", self.vposts[-1][2])
        with self.assertRaises(SystemExit) as e:
            self.verb(code_at(self.now))
        self.assertEqual(e.exception.code, pbg.REFUSED)
        with self.assertRaises(SystemExit) as e:
            pbg.Run(self.cfg, "alice@192.0.2.10").check_code(code_at(self.now), "root certificate")
        self.assertIn("no codes accepted until", str(e.exception.code))

    def test_bad_input_refused_before_the_code_is_spent(self):
        c = code_at(self.now)
        for what, code in (("deploy override", "12345\n"), ("deploy override", "1234567"), ("deploy override", ""),
                           ("deploy override", c + "\r\n"), ("deploy override", " " + c),
                           ("-x", code_at(self.now)), ("a\nb", code_at(self.now)), ("x" * 65, code_at(self.now)),
                           ("", code_at(self.now)), (c, ""), (c[:3] + " " + c[3:], ""), ("x" + c, ""),
                           ("1st try", c), ("see https://example.com", c), ("example.com", c)):
            with self.assertRaises(SystemExit) as e:
                self.verb(code, what)
            self.assertNotEqual(e.exception.code, pbg.REFUSED, (what, code))
        tty = io.StringIO(c)
        tty.isatty = lambda: True
        for stdin in (tty, None):
            with mock.patch.object(pbg.sys, "stdin", stdin), self.assertRaises(SystemExit) as e:
                pbg.check_code(self.cfg, ["deploy override"])
            self.assertIn("stdin", str(e.exception.code))
        with self.assertRaises(SystemExit):
            pbg.check_code(self.cfg, [], io.StringIO(code_at(self.now)))
        with self.assertRaises(SystemExit):
            pbg.check_code(self.cfg, ["a", "b"], io.StringIO(code_at(self.now)))
        st = pbg.load_state(self.cfg, now=self.now)
        self.assertEqual((st["last"], st["fails"], self.vposts), (0, [], []))
        self.assertFalse(any(code_at(self.now) in line or c[:3] in line for line in self.lines))
        self.verb(c, "deploy 2 of 3 (retry 1 of 2)")   # digits, but never 3 in a row: fine

    def test_main_runs_it_as_root_only(self):
        with mock.patch.object(pbg.os, "geteuid", return_value=1000), self.assertRaises(SystemExit) as e:
            pbg.main(["check-code", "deploy override"])
        self.assertIn("run it as root", str(e.exception.code))
        with mock.patch.object(pbg.os, "geteuid", return_value=0), \
                mock.patch.object(pbg, "load_config", return_value=self.cfg) as lc, \
                mock.patch.object(pbg.sys, "stdin", io.StringIO(code_at(self.now) + "\n")), \
                mock.patch.dict(pbg.os.environ, {"PVEBREAKGLASS_CONFIG": "/elsewhere"}):
            self.assertEqual(pbg.main(["check-code", "deploy override"]), 0)
        lc.assert_called_once_with(pbg.CONFIG_FILE)   # never the environment's choice
        self.assertEqual(pbg.load_state(self.cfg, now=self.now)["last"], int(self.now) // 30)


class StateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg = config(self.tmp.name)

    def write(self, path, d):
        pathlib.Path(path).write_text(json.dumps(d))

    def test_merge_takes_later_last_and_since_and_union_of_fails(self):
        self.write(self.cfg.shared_state, {"last": 10, "fails": [T0 - 100, T0 - 50], "since": T0 - 500})
        self.write(self.cfg.local_state, {"last": 12, "fails": [T0 - 50, T0 - 20], "since": T0 - 400})
        st = pbg.load_state(self.cfg, now=T0)
        self.assertEqual(st, {"last": 12, "fails": [T0 - 100, T0 - 50, T0 - 20], "since": T0 - 400})

    def test_old_fails_and_fails_before_since_dropped(self):
        self.write(self.cfg.shared_state, {"last": 1, "fails": [T0 - 1000, T0 - 300, T0 - 100], "since": T0 - 200})
        self.assertEqual(pbg.load_state(self.cfg, now=T0)["fails"], [T0 - 100])

    def test_since_in_the_future_is_ignored(self):
        """A node with a fast clock enrolled: its since mustn't hide wrong codes recorded since (fail safe)."""
        self.write(self.cfg.local_state, {"last": 1, "fails": [T0 - 10], "since": T0 + 10_000})
        st = pbg.load_state(self.cfg, now=T0)
        self.assertEqual(st["since"], 0)
        self.assertEqual(st["fails"], [T0 - 10])

    def test_a_past_since_still_drops_older_fails(self):
        self.write(self.cfg.local_state, {"last": 1, "fails": [T0 - 100, T0 - 10], "since": T0 - 50})
        st = pbg.load_state(self.cfg, now=T0)
        self.assertEqual(st["since"], T0 - 50)
        self.assertEqual(st["fails"], [T0 - 10])

    def test_missing_or_broken_copies_ignored(self):
        pathlib.Path(self.cfg.shared_state).write_text("{not json")
        self.write(self.cfg.local_state, {"last": "x"})
        self.assertEqual(pbg.load_state(self.cfg, now=T0), {"last": 0, "fails": [], "since": 0})

    def test_save_survives_shared_copy_failing_but_not_local(self):
        cfg = config(self.tmp.name, priv_dir=f"{self.tmp.name}/no/such/dir")
        os.rmdir(cfg.priv_dir)
        os.rmdir(os.path.dirname(cfg.priv_dir))
        r = pbg.Run(cfg)
        r.save_state({"last": 5, "fails": [], "since": 0})
        self.assertEqual(json.loads(pathlib.Path(cfg.local_state).read_text())["last"], 5)
        self.assertEqual(os.stat(cfg.local_state).st_mode & 0o777, 0o600)
        self.assertFalse(os.path.exists(cfg.local_state + ".tmp"), "written through a temp file and renamed")
        cfg2 = config(self.tmp.name, state_dir=f"{self.tmp.name}/file")
        os.rmdir(cfg2.state_dir)
        pathlib.Path(cfg2.state_dir).write_text("a file, not a directory")
        with self.assertRaises(OSError):
            pbg.Run(cfg2).save_state({"last": 5, "fails": [], "since": 0})


class ClientAddressTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg = config(self.tmp.name)

    def test_inside_and_outside(self):
        self.assertEqual(pbg.client_address(self.cfg, "alice@192.0.2.7"), ipaddress.ip_address("192.0.2.7"))
        self.assertEqual(pbg.client_address(self.cfg, "alice@2001:db8::7"), ipaddress.ip_address("2001:db8::7"))
        self.assertEqual(pbg.client_address(self.cfg, "alice@::ffff:192.0.2.7"), ipaddress.ip_address("192.0.2.7"))
        self.assertIn("outside", pbg.client_address(self.cfg, "alice@198.51.100.7"))
        for who in ("alice", "?", "alice@", "Alice@192.0.2.7", "alice@not-an-ip", "alice@192.0.2.7 x"):
            self.assertIn("no client address", pbg.client_address(self.cfg, who), who)


class ServeTest(unittest.TestCase):
    """The forced command: who asked and from where, before any code is looked at."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg = config(self.tmp.name)
        p = mock.patch.object(pbg, "load_config", return_value=self.cfg)
        p.start()
        self.addCleanup(p.stop)
        self.signed = []
        p2 = mock.patch.object(pbg, "sign", side_effect=lambda r, rest: self.signed.append((r.who, rest)))
        p2.start()
        self.addCleanup(p2.stop)

    def env(self, cmd, client="192.0.2.10"):
        return {"SSH_ORIGINAL_COMMAND": cmd, "SSH_CONNECTION": f"{client} 50000 192.0.2.1 22"}

    def test_direct_uses_connection_address(self):
        pbg.serve(["--as", "alice"], self.env("sign 123456 ssh-ed25519 AAAA"))
        self.assertEqual(self.signed, [("alice@192.0.2.10", ["123456", "ssh-ed25519", "AAAA"])])
        pbg.serve([], self.env("sign 123456 ssh-ed25519 AAAA"))
        self.assertEqual(self.signed[-1][0], "client@192.0.2.10")

    def test_direct_refuses_by(self):
        with self.assertRaises(SystemExit):
            pbg.serve(["--as", "alice"], self.env("by=alice@192.0.2.99 sign 123456 ssh-ed25519 AAAA"))
        self.assertEqual(self.signed, [])

    def test_relay_trusts_by_and_requires_it(self):
        pbg.serve(["--relay"], self.env("by=bob@192.0.2.99 sign 123456 ssh-ed25519 AAAA", "198.51.100.5"))
        self.assertEqual(self.signed[-1][0], "bob@192.0.2.99")
        for cmd in ("sign 123456 ssh-ed25519 AAAA", "by=bob sign 1 2 3", "by=BOB@192.0.2.9 sign 1 2 3"):
            with self.assertRaises(SystemExit):
                pbg.serve(["--relay"], self.env(cmd))

    def test_a_code_is_masked_in_the_log_whatever_the_command(self):
        """A typo or a malformed request mustn't put an unspent code in the journal."""
        logged = []
        with mock.patch.object(pbg.Run, "log", lambda r, prio, msg: logged.append(msg)):
            for cmd in ("sign 123456 ssh-ed25519 AAAA", "Sign 654321 ssh-ed25519 AAAA", "junk 112233",
                        "sign 123 456 ssh-ed25519 AAAA",
                        "sign '123 456' ssh-ed25519 AAAA", "sign 123-456 x", "sign 12345o x", "'sign 123456 x'",
                        "sign １２３４５６ x"):
                try:
                    pbg.serve(["--as", "alice"], self.env(cmd))
                except SystemExit:
                    pass
        runs = [m for m in logged if m.startswith("run: ")]
        self.assertEqual(len(runs), 9, logged)
        for m in runs:
            self.assertNotRegex(m.replace("ssh-ed25519", ""), r"\d")
            self.assertIn("******", m)
        for m in logged:
            self.assertNotRegex(m, r"123|654|112|456")

    def test_a_public_key_is_logged_whole(self):
        key = "AAAAC3NzaC1lZDI1NTE5AAAAI" + "A1" * 21 + "A"
        self.assertEqual(pbg.masked(key), key)
        self.assertNotIn("1", pbg.masked(key + "1"))   # not a key's shape: masked
        for kind, pub in KEYS.items():
            with self.subTest(kind=kind):
                for word in pub.split():
                    self.assertEqual(pbg.masked(word), word)
        self.assertEqual(pbg.masked("ecdsa-sha2-nistp256"), "ecdsa-sha******-nistp******")   # not a type taken

    def test_ping_refuses_an_address_sign_would(self):
        with mock.patch("builtins.print") as out:
            pbg.serve(["--as", "alice"], self.env("ping"))
            self.assertIn(" ok, pvebreakglass ", out.call_args[0][0])
            out.reset_mock()
            for opts, cmd in ((["--as", "alice"], "ping"), (["--relay"], "by=bob@198.51.100.7 ping")):
                with self.assertRaises(SystemExit) as e:
                    pbg.serve(opts, self.env(cmd, "198.51.100.7"))
                self.assertIn("198.51.100.7 is outside", str(e.exception.code))
            pbg.serve(["--relay"], self.env("by=bob@192.0.2.9 ping", "198.51.100.7"))   # the client's address counts
        out.assert_called_once()

    def test_serve_never_reads_the_environments_config(self):
        with mock.patch.dict(pbg.os.environ, {"PVEBREAKGLASS_CONFIG": "/elsewhere"}), mock.patch("builtins.print"):
            pbg.serve([], {**self.env("ping"), "PVEBREAKGLASS_CONFIG": "/elsewhere"})
        pbg.load_config.assert_called_once_with(pbg.CONFIG_FILE)

    def test_a_held_lock_refuses_after_the_wait(self):
        run = pbg.Run(self.cfg, "alice@192.0.2.10", "192.0.2.10")
        with run.sign_lock():
            self.assertEqual(os.stat(self.cfg.lock_file).st_mode & 0o777, 0o600)
            with mock.patch.object(pbg, "LOCK_WAIT", 0.3), mock.patch.object(pbg.Run, "refuse",
                                                                         side_effect=SystemExit("refused")), \
                    self.assertRaises(SystemExit), pbg.Run(self.cfg, "bob@192.0.2.11", "192.0.2.11").sign_lock():
                pass

    def test_the_lock_directory_must_be_private(self):
        """No other user may reach the lock file: its directory is made 700, and an open one is refused."""
        d = os.path.join(self.tmp.name, "run", "pvebreakglass")
        os.makedirs(os.path.dirname(d))
        cfg = config(self.tmp.name, lock_file=f"{d}/sign.lock")
        with pbg.Run(cfg, "alice@192.0.2.10", "192.0.2.10").sign_lock():
            self.assertEqual(os.stat(d).st_mode & 0o777, 0o700)
        os.chmod(d, 0o755)
        with mock.patch.object(pbg.Run, "refuse", side_effect=SystemExit("refused")) as refuse, \
                self.assertRaises(SystemExit), pbg.Run(cfg, "alice@192.0.2.10", "192.0.2.10").sign_lock():
            pass
        self.assertIn("mode 700", refuse.call_args[0][0])

    def test_the_lock_never_follows_a_link(self):
        run = os.path.join(self.tmp.name, "run")
        real = os.path.join(run, "real")
        os.makedirs(real, mode=0o700)
        os.symlink(real, os.path.join(run, "linked"))                       # its directory, a link to a private one
        os.symlink(os.path.join(run, "target"), os.path.join(real, "sign.lock"))   # the file itself, a link
        for d, says in (("linked", "not a link"), ("real", "can't open the code lock"),
                        ("no/such", "can't make")):   # and a missing parent
            cfg = config(self.tmp.name, lock_file=f"{run}/{d}/sign.lock")
            with self.subTest(d=d), self.assertRaises(SystemExit) as e, pbg.Run(cfg).sign_lock():
                pass
            self.assertIn(says, str(e.exception.code))
            self.assertIn("this code wasn't used", str(e.exception.code))
        self.assertFalse(os.path.exists(os.path.join(run, "target")))

    LOGIN = ("Accepted publickey for root from 192.0.2.10 port 50000 ssh2: ED25519-CERT SHA256:abc ID "
             "pvebreakglass:alice@192.0.2.10:1800000000 (serial 1800000000) CA ED25519 SHA256:def")
    SAID = "login as root from 192.0.2.10 with break-glass certificate pvebreakglass:alice@192.0.2.10:1800000000"

    @staticmethod
    def entry(cursor, message, at=None):
        return json.dumps({"__CURSOR": cursor, "MESSAGE": message,
                           "__REALTIME_TIMESTAMP": str(int((time.time() if at is None else at) * 1e6))}) + "\n"

    def watch(self, *passes, trusted="SHA256:def", newest="s=1;i=1", probe=0):
        """watch_root with each journalctl it starts printing one of `passes`: (announcements, their arguments)."""
        posts, argvs, out = [], [], list(passes)

        def popen(argv, **kw):
            argvs.append(argv)
            return mock.Mock(stdout=iter(out.pop(0) if out else []), wait=mock.Mock(return_value=0))

        def run(argv, **kw):
            has = any(a.startswith("--cursor=") for a in argv)
            return mock.Mock(returncode=probe if has else 0, stdout=self.entry(newest, "x") if newest else "")
        with mock.patch.object(pbg, "ca_fingerprints", return_value=set(trusted.split())), \
                mock.patch.object(pbg.subprocess, "Popen", side_effect=popen), \
                mock.patch.object(pbg, "_run", side_effect=run), \
                mock.patch.object(pbg.Run, "post", lambda r, icon, text: posts.append(text)), \
                self.assertRaises(SystemExit):
            pbg.watch_root(self.cfg)
        return posts, argvs

    def saved(self):
        return pathlib.Path(self.cfg.watch_cursor).read_text().strip()

    def test_the_watcher_reads_only_roots_sshd_lines(self):
        """_UID=0: a local user can name a process sshd-session (_COMM), but can't log as root."""
        for argv in self.watch()[1]:
            self.assertIn("_UID=0", argv)
            self.assertIn("_COMM=sshd-session", argv)
            self.assertIn("_COMM=sshd", argv)

    def test_the_watcher_announces_every_certificate_login(self):
        def posts(message, **kw):
            pathlib.Path(self.cfg.watch_cursor).unlink(missing_ok=True)
            return self.watch([], [self.entry("s=1;i=5", message)], **kw)[0]
        self.assertEqual(posts(self.LOGIN), [self.SAID])
        for key, ca in (("RSA", "RSA"), ("ECDSA", "ECDSA"), ("MLDSA44-ED25519", "MLDSA44-ED25519"),
                        ("MLDSA87-P384", "MLDSA87-P384")):   # sshd's names for the other types (sshkey.c's shortname)
            self.assertEqual(posts(self.LOGIN.replace("ED25519-CERT", key + "-CERT").replace("CA ED25519", "CA " + ca)),
                             [self.SAID], key)
        other = posts(self.LOGIN, trusted="SHA256:zzz")
        self.assertEqual(len(other), 1)
        self.assertIn("not the CA this node trusts", other[0])
        for both in ("SHA256:def SHA256:new", "SHA256:new SHA256:def"):   # a rotation: sshd trusts two
            self.assertEqual(posts(self.LOGIN, trusted=both), [self.SAID])
        self.assertIn("not the CA this node trusts", posts(self.LOGIN, trusted="SHA256:new SHA256:zzz")[0])
        unread = posts(self.LOGIN, trusted="")     # e.g. the CA file can't be read: still announced
        self.assertEqual(len(unread), 1)
        self.assertIn("couldn't be read", unread[0])
        self.assertEqual(posts("Invalid user " + self.LOGIN), [])
        self.assertEqual(posts([1, 2, 3]), [])         # journalctl's form for a message that isn't text

    def test_the_watcher_picks_up_where_it_stopped(self):
        a, b, c = (self.entry(f"s=1;i={i}", self.LOGIN) for i in (5, 6, 7))
        posts, argvs = self.watch([], [a])             # the first start: from the journal's end, saved at once
        self.assertEqual(posts, [self.SAID])
        self.assertEqual([x for x in argvs[0] if "cursor" in x], ["--cursor=s=1;i=1"])
        self.assertEqual(self.saved(), "s=1;i=5")
        # started again: b was made meanwhile. Every entry since the saved one, any boot (no -f), then it follows
        posts, argvs = self.watch([a, b], [b, "not json\n", c])
        self.assertEqual(posts, [self.SAID] * 2)       # b and c, once each; a was announced before
        self.assertIn("--cursor=s=1;i=5", argvs[0])
        self.assertNotIn("-f", argvs[0])
        self.assertIn("--cursor=s=1;i=6", argvs[1])
        self.assertIn("-f", argvs[1])
        self.assertIn("--no-tail", argvs[1])
        self.assertEqual(self.saved(), "s=1;i=7")

    def test_the_watcher_doesnt_read_the_same_lines_twice(self):
        """Once it has caught up it follows from the last line it read, a login or not, and a restart starts there."""
        self.watch()
        other = "Accepted publickey for root from 192.0.2.3 port 5 ssh2: ED25519 SHA256:abc"
        old = [self.entry("s=1;i=5", self.LOGIN), self.entry("s=1;i=6", other), self.entry("s=1;i=7", other)]
        posts, argvs = self.watch(old, [old[-1], self.entry("s=1;i=8", self.LOGIN)])
        self.assertEqual(posts, [self.SAID] * 2)
        self.assertIn("--cursor=s=1;i=7", argvs[1])
        self.assertEqual(self.saved(), "s=1;i=8")
        self.watch([self.entry("s=1;i=8", self.LOGIN), self.entry("s=1;i=9", other)])
        self.assertEqual(self.saved(), "s=1;i=9")

    def test_a_login_announced_late_says_when(self):
        posts, _ = self.watch([self.entry("s=1;i=5", self.LOGIN, at=time.time() - 3600)])
        self.assertRegex(posts[0], r" \(at \d{4}-\d\d-\d\d \d\d:\d\d, announced late\)$")

    def test_an_unusable_position_starts_from_now_and_says_so(self):
        for bad, probe in (("s=9;i=9", 1), ("--flush", 0), ("\udcff", 0)):   # journalctl refuses it; not one at all
            pathlib.Path(self.cfg.watch_cursor).write_bytes(os.fsencode(bad))
            with self.subTest(bad=bad):
                posts, argvs = self.watch(probe=probe)
                self.assertIn("--cursor=s=1;i=1", argvs[0])
                self.assertIn("lost its place in the journal", posts[0])
                self.assertEqual(self.saved(), "s=1;i=1")

    def test_a_position_that_cant_be_saved_still_announces(self):
        self.cfg = config(self.tmp.name, state_dir=f"{self.tmp.name}/file")
        os.rmdir(self.cfg.state_dir)
        pathlib.Path(self.cfg.state_dir).write_text("a file, not a directory")
        posts, _ = self.watch([], [self.entry("s=1;i=5", self.LOGIN)])
        self.assertEqual(posts[-1], self.SAID)

    def test_an_empty_journal_follows_from_its_end(self):
        argvs = self.watch(newest=None)[1]
        self.assertEqual(len(argvs), 1)
        self.assertIn("-f", argvs[0])
        self.assertEqual(argvs[0][argvs[0].index("-n") + 1], "0")

    def test_a_trailing_newline_is_refused(self):
        """In Python $ matches before a final newline; the shapes end in \\Z so it can't reach the key ID."""
        self.assertIsNone(pbg.WHO.match("bob@192.0.2.9\n"))
        self.assertIsNone(pbg.CODE.match("123456\n"))
        self.assertIsNone(pbg.NAME.match("bob\n"))
        with self.assertRaises(SystemExit):
            pbg.serve(["--relay"], self.env("'by=bob@192.0.2.9\n' sign 123456 ssh-ed25519 AAAA"))
        self.assertEqual(self.signed, [])

    def test_bad_options_and_not_ssh(self):
        for opts in (["--as"], ["--as", "Bad Name"], ["--relay", "x"], ["--other"]):
            with self.assertRaises(SystemExit):
                pbg.serve(opts, self.env("ping"))
        with self.assertRaises(SystemExit):
            pbg.serve([], {"SSH_CONNECTION": "192.0.2.10 1 192.0.2.1 22"})
        with self.assertRaises(SystemExit):
            pbg.serve([], {"SSH_ORIGINAL_COMMAND": "ping"})
        with self.assertRaises(SystemExit):
            pbg.serve([], self.env("shell"))
        self.assertEqual(self.signed, [])

    def test_code_masked_in_log(self):
        lines = []
        with mock.patch.object(pbg.Run, "log", lambda self, prio, msg: lines.append(msg)):
            pbg.serve([], self.env("sign 123456 ssh-ed25519 AAAA"))
        self.assertEqual(lines, ["run: sign '******' ssh-ed25519 AAAA"])


class KeyTypeTest(unittest.TestCase):
    """Which public keys are taken, as the CA or from a client: the type, its fields and an RSA key's size."""

    def test_each_type(self):
        self.assertEqual(set(KEYS), set(pbg.KEY_TYPES))
        for kind, pub in KEYS.items():
            with self.subTest(kind=kind):
                self.assertEqual(pbg.key_type(*pub.split()), kind)

    def test_rsa_sizes(self):
        for bits, ok in ((1024, False), (2048, False), (3071, False), (3072, True), (3073, True), (4096, True),
                         (16384, True), (16385, False)):
            with self.subTest(bits=bits):
                self.assertEqual(pbg.key_type(*rsa_line(bits).split()), "rsa" if ok else None)
        big = (1 << 3071) | 1
        for why, bad in (("exponent 3", rsa_line(4096, b"\x03")), ("exponent 1", rsa_line(4096, b"\x01")),
                         ("a padded exponent", rsa_line(4096, b"\x00\x01\x00\x01")),
                         ("a padded modulus", line("ssh-rsa", b"\x01\x00\x01", big.to_bytes(386, "big"))),
                         ("a negative modulus", line("ssh-rsa", b"\x01\x00\x01", big.to_bytes(384, "big"))),
                         ("an even modulus", line("ssh-rsa", b"\x01\x00\x01", (big - 1).to_bytes(385, "big"))),
                         ("a small one padded to size", line("ssh-rsa", b"\x01\x00\x01", b"\0" * 257 + b"\xff" * 128)),
                         ("no modulus", line("ssh-rsa", b"\x01\x00\x01")),
                         ("a field after it", line("ssh-rsa", b"\x01\x00\x01", big.to_bytes(385, "big"), b"x"))):
            with self.subTest(why=why):
                self.assertIsNone(pbg.key_type(*bad.split()))

    def test_bad_keys(self):
        for why, bad in (("a curve too small", line("ecdsa-sha2-nistp256", b"nistp256", b"\x04" + b"\x01" * 64)),
                         ("another curve inside", line("ecdsa-sha2-nistp384", b"nistp256", POINT)),
                         ("a compressed point", line("ecdsa-sha2-nistp384", b"nistp384", b"\x02" + b"\x01" * 48)),
                         ("not a point", line("ecdsa-sha2-nistp384", b"nistp384", b"\x05" + POINT[1:])),
                         ("no curve", line("ecdsa-sha2-nistp384", POINT)),
                         ("a point off the curve", line("ecdsa-sha2-nistp384", b"nistp384", OFF_CURVE)),
                         ("ML-DSA-87 and a point off the curve",
                          line("ssh-mldsa87-p384", b"\x01" * 2592 + b"\0\0\0\x61" + OFF_CURVE)),
                         ("the point 0, 0", line("ecdsa-sha2-nistp384", b"nistp384", b"\x04" + bytes(96))),
                         ("an empty point", line("ecdsa-sha2-nistp384", b"nistp384", b"")),
                         ("a short ed25519", line("ssh-ed25519", b"\x01" * 31)),
                         ("ed25519 and more", line("ssh-ed25519", b"\x01" * 32, b"")),
                         ("ML-DSA-44 alone", line("ssh-mldsa44-ed25519", b"\x01" * 1312)),
                         ("ML-DSA-87 alone", line("ssh-mldsa87-p384", b"\x01" * 2592)),
                         ("ML-DSA-87 and no point", line("ssh-mldsa87-p384", b"\x01" * (2592 + 4 + 97))),
                         ("the earlier experimental name", line("ssh-mldsa44-ed25519@openssh.com", b"\x01" * 1344)),
                         ("a certificate", line("ssh-mldsa44-ed25519-cert", b"\x01" * 32, b"\x01" * 1344)),
                         ("DSA", line("ssh-dss", b"\x01" * 128))):
            with self.subTest(why=why):
                self.assertIsNone(pbg.key_type(*bad.split()))
        for kind, pub in KEYS.items():
            word, b64 = pub.split()
            for other in KEYS.values():
                if other != pub:
                    self.assertIsNone(pbg.key_type(other.split()[0], b64), "another type's name")
            for bad in (b64[:-4], b64 + "AAAA", b64 + "\n", " " + b64, b64[:40] + "\n" + b64[40:], b64 + "=", "",
                        "AAAA", "A", "é" + b64[1:]):
                with self.subTest(kind=kind, bad=bad[-12:]):
                    self.assertIsNone(pbg.key_type(word, bad))
        # a long word is refused by its length, before it's decoded, and masked without that work either
        long = base64.b64encode(b"\0" * 180_000).decode()
        with mock.patch.object(pbg.base64, "b64decode", side_effect=AssertionError("decoded")):
            for word in pbg.KEY_WORDS:
                self.assertIsNone(pbg.key_type(word, long))
            self.assertEqual(pbg.masked(long), long)   # no digits in it to mask
        self.assertLess(max(len(pub.split()[1]) for pub in (*KEYS.values(), rsa_line(16384))), pbg.KEY_B64)
        # base64 whose last character has bits over: it decodes to the same key, and only one way of writing it counts
        word, b64 = KEYS["mldsa87-p384"].split()
        self.assertTrue(b64.endswith("8="), b64[-4:])
        self.assertEqual(base64.b64decode(b64[:-2] + "9="), base64.b64decode(b64))
        self.assertIsNone(pbg.key_type(word, b64[:-2] + "9="))


class SignTest(unittest.TestCase):
    KEY = "AAAAC3NzaC1lZDI1NTE5AAAAI" + "A" * 43

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg = config(self.tmp.name, cert_minutes=30, key_id_prefix="bg")
        enrolled(self.cfg)
        pathlib.Path(self.cfg.ca).write_text("not really a key")
        self.posts = []
        self.calls = []

    def fake_keygen(self, argv, **kw):
        self.calls.append(argv)
        pub = argv[-1]
        pathlib.Path(pub[:-len(".pub")] + "-cert.pub").write_text("ssh-ed25519-cert-v01@openssh.com CERT\n")
        return mock.Mock(returncode=0, stderr="")

    def sign(self, who, code=None, pub=None):
        r = pbg.Run(self.cfg, who)
        r.post = lambda icon, text: self.posts.append((icon, text))
        with mock.patch.object(pbg.time, "time", return_value=T0), \
                mock.patch.object(pbg.subprocess, "run", side_effect=self.fake_keygen), \
                mock.patch.object(pbg.sys, "stdout") as out:
            pbg.sign(r, [code or code_at(T0), *(pub or f"ssh-ed25519 {self.KEY}").split()])
        return out.write.call_args[0][0]

    def test_other_key_types_need_an_sshd_that_accepts_them(self):
        """Asked for the client's address, and before the code is spent. ed25519 asks nothing, as before."""
        logs_in = "pubkeyacceptedalgorithms " + ",".join(a for t in pbg.KEY_TYPES.values() for a in t.logs_in)
        with mock.patch.object(pbg, "effective") as effective:
            for kind, pub in KEYS.items():
                for says in ({logs_in.replace(a, "x") for a in pbg.KEY_TYPES[kind].logs_in}, set(), None):
                    if kind == "ed25519" or (kind == "rsa" and says):   # rsa: either name will do, below
                        continue
                    effective.return_value = says
                    with self.subTest(kind=kind, says=says), self.assertRaises(SystemExit) as e:
                        self.sign("alice@192.0.2.10", pub=pub)
                    self.assertIn(f"doesn't accept a certificate for a {kind} key", str(e.exception.code))
                    self.assertEqual(effective.call_args[0], (ipaddress.ip_address("192.0.2.10"),))
            self.assertEqual((self.posts, self.calls), ([], []))
            self.assertEqual(pbg.load_state(self.cfg, now=T0)["last"], 0)
            effective.reset_mock()
            effective.return_value = {logs_in.replace("rsa-sha2-512-cert-v01@openssh.com,", "")}
            for kind, pub in KEYS.items():
                for f in (self.cfg.shared_state, self.cfg.local_state):
                    pathlib.Path(f).unlink(missing_ok=True)
                with self.subTest(kind=kind):
                    self.assertIn("CERT", self.sign("alice@192.0.2.10", pub=pub))
            self.assertEqual(effective.call_count, len(KEYS) - 1)

    def test_the_ca_chosen_signs(self):
        """`ca`, unless ca-signs-with says new and ca-new is really there."""
        def signer():
            for f in (self.cfg.shared_state, self.cfg.local_state):
                pathlib.Path(f).unlink(missing_ok=True)
            self.sign("alice@192.0.2.10")
            return self.calls[-1][self.calls[-1].index("-s") + 1]
        self.assertEqual(signer(), self.cfg.ca)
        pathlib.Path(self.cfg.new_ca).write_text("not really a key either")
        self.assertEqual(signer(), self.cfg.ca)
        for says, ca in (("new\n", self.cfg.new_ca), ("old\n", self.cfg.ca), ("", self.cfg.ca)):
            pathlib.Path(self.cfg.signs_with).write_text(says)
            self.assertEqual(signer(), ca, says)
            self.assertIn("Two CAs are trusted", self.posts[-1][1])
        pathlib.Path(self.cfg.signs_with).write_text("new\n")
        pathlib.Path(self.cfg.new_ca).unlink()
        self.assertEqual(signer(), self.cfg.ca)
        self.assertNotIn("Two CAs", self.posts[-1][1])
        os.rename(self.cfg.ca, self.cfg.new_ca)   # no first one: refused before the code is spent
        with self.assertRaises(SystemExit) as e:
            signer()
        self.assertIn("no CA key", str(e.exception.code))
        self.assertEqual(pbg.load_state(self.cfg, now=T0)["last"], 0)

    def test_a_small_rsa_key_is_refused_before_the_code_is_spent(self):
        with self.assertRaises(SystemExit) as e:
            self.sign("alice@192.0.2.10", pub=rsa_line(2048))
        self.assertIn("not a ssh-rsa public key of at least 3072 bits", str(e.exception.code))
        self.assertEqual(pbg.load_state(self.cfg, now=T0)["last"], 0)

    def test_a_point_off_the_curve_is_refused_before_the_code_is_spent(self):
        """By the signer's own arithmetic: no command is run."""
        with mock.patch.object(pbg, "effective") as effective, self.assertRaises(SystemExit) as e:
            self.sign("alice@192.0.2.10", pub=line("ecdsa-sha2-nistp384", b"nistp384", OFF_CURVE))
        self.assertIn("not a ", str(e.exception.code))
        effective.assert_not_called()
        self.assertEqual((self.posts, self.calls), ([], []))
        self.assertEqual(pbg.load_state(self.cfg, now=T0)["last"], 0)

    def test_nothing_reads_the_key_before_the_code_is_accepted(self):
        """With a wrong code, no command is given a key of any type, and sshd is asked by address only."""
        accepts = {"pubkeyacceptedalgorithms " + ",".join(a for t in pbg.KEY_TYPES.values() for a in t.logs_in)}
        wrong = f"{(int(code_at(T0)) + 1) % 10**6:06d}"
        for kind, pub in KEYS.items():
            for f in (self.cfg.shared_state, self.cfg.local_state):
                pathlib.Path(f).unlink(missing_ok=True)
            with self.subTest(kind=kind), mock.patch.object(pbg, "effective", return_value=accepts) as effective:
                with self.assertRaises(SystemExit):
                    self.sign("alice@192.0.2.10", code=wrong, pub=pub)
                self.assertEqual(self.calls, [])
                for c in effective.call_args_list:
                    self.assertEqual(c, mock.call(ipaddress.ip_address("192.0.2.10")))

    @unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen")
    def test_real_keys_and_certificates(self):
        """Every type this machine's ssh-keygen can make, as the CA and as the client's key, signed for real."""
        d, have = pathlib.Path(self.tmp.name), {}
        for kind, t in pbg.KEY_TYPES.items():
            p = subprocess.run(["ssh-keygen", "-q", *t.make, "-N", "", "-C", "x", "-f", str(d / kind)],
                               stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False)
            pub = (d / f"{kind}.pub").read_text().split()[:2] if p.returncode == 0 else [""]
            if pub[0].endswith("@openssh.com"):   # an experimental form some releases before 10.6 make
                self.assertIsNone(pbg.key_type(*pub))
            elif p.returncode == 0:
                have[kind] = " ".join(pub)
                self.assertEqual(pbg.key_type(*have[kind].split()), kind)
        self.assertLessEqual({"rsa", "ecdsa-p384", "ed25519"}, set(have))
        accepts = {"pubkeyacceptedalgorithms " + ",".join(a for t in pbg.KEY_TYPES.values() for a in t.logs_in)}
        for ca in have:
            self.cfg = config(self.tmp.name)
            shutil.copy(d / ca, self.cfg.ca)
            for kind, pub in have.items():
                for f in (self.cfg.shared_state, self.cfg.local_state):
                    pathlib.Path(f).unlink(missing_ok=True)
                with self.subTest(ca=ca, kind=kind), mock.patch.object(pbg, "effective", return_value=accepts), \
                        mock.patch.object(pbg.Run, "post"), mock.patch.object(pbg.sys, "stdout") as out:
                    pbg.sign(pbg.Run(self.cfg, "alice@192.0.2.10"), [code_at(time.time()), *pub.split()])
                    (d / "out-cert.pub").write_text(out.write.call_args[0][0])
                    said = subprocess.run(["ssh-keygen", "-L", "-f", str(d / "out-cert.pub")], capture_output=True,
                                          text=True, check=True).stdout
                    word = pbg.KEY_TYPES[kind].word
                    self.assertRegex(said, rf"Type: {word}-cert(-v01@openssh\.com)? user certificate")
                    self.assertIn(f"(using {pbg.KEY_TYPES[ca].signs})", said)
                    self.assertRegex(said, r"Principals:\s+root\n")
                    self.assertRegex(said, r"Critical Options:\s+source-address 192\.0\.2\.10/32\n")
                    self.assertRegex(said, r"Extensions:\s+permit-pty\n")

    def test_certificate_arguments(self):
        cert = self.sign("alice@192.0.2.10")
        self.assertIn("CERT", cert)
        argv = self.calls[0]
        self.assertEqual(argv[:-1], ["ssh-keygen", "-q", "-s", self.cfg.ca, "-I", f"bg:alice@192.0.2.10:{int(T0)}",
                                     "-n", "root", "-z", str(int(T0)), "-V", "-5m:+30m", "-O", "clear",
                                     "-O", "permit-pty", "-O", "source-address=192.0.2.10/32"])
        self.assertEqual(self.posts[-1][0], "\U0001F513")
        self.assertIn("192.0.2.10 only", self.posts[-1][1])

    def test_ipv6_is_a_128(self):
        self.sign("alice@2001:db8::10")
        self.assertIn("source-address=2001:db8::10/128", self.calls[0])

    def test_refusals_before_the_code_is_spent(self):
        for who, rest in (("alice@198.51.100.1", None), ("alice", None),
                          ("alice@192.0.2.10", ["12345", "ssh-ed25519", self.KEY]),
                          ("alice@192.0.2.10", ["123456", "ssh-rsa", self.KEY]),
                          ("alice@192.0.2.10", ["123456", "ssh-ed25519", "AAAA"])):
            r = pbg.Run(self.cfg, who)
            r.post = lambda icon, text: self.posts.append((icon, text))
            with self.assertRaises(SystemExit):
                pbg.sign(r, rest or [code_at(T0), "ssh-ed25519", self.KEY])
        self.assertEqual(self.posts, [])
        self.assertEqual(pbg.load_state(self.cfg, now=T0)["last"], 0)

    def test_no_ca_refused_before_the_code_is_spent(self):
        os.unlink(self.cfg.ca)
        with self.assertRaises(SystemExit) as e:
            self.sign("alice@192.0.2.10")
        self.assertIn("--create-ca", str(e.exception.code))
        self.assertEqual(pbg.load_state(self.cfg, now=T0)["last"], 0)

    def test_a_signing_failure_is_announced_and_gives_no_certificate(self):
        def missing(argv, **kw):
            raise FileNotFoundError(2, "No such file or directory", "ssh-keygen")

        def slow(argv, **kw):
            raise subprocess.TimeoutExpired(argv, 30)
        for fake, says in ((lambda argv, **kw: mock.Mock(returncode=1, stderr="bad CA\n"), "bad CA"),
                           (lambda argv, **kw: mock.Mock(returncode=0, stderr=""), "k-cert.pub"),   # no file made
                           (missing, "FileNotFoundError"), (slow, "TimeoutExpired")):
            with self.subTest(says=says), mock.patch.object(self, "fake_keygen", fake), \
                    self.assertRaises(SystemExit) as e:
                pathlib.Path(self.cfg.shared_state).unlink(missing_ok=True)
                pathlib.Path(self.cfg.local_state).unlink(missing_ok=True)
                self.sign("alice@192.0.2.10")
            self.assertIn("signing failed", str(e.exception.code))
            self.assertEqual(self.posts[-1][0], "❌")
            self.assertIn(says, self.posts[-1][1])

    def test_a_failed_announcement_doesnt_lose_the_certificate(self):
        """The code is spent by then. Bytes that aren't UTF-8 from the command or in the webhook file, and anything
        else that goes wrong."""
        hook = pathlib.Path(self.tmp.name, "webhook")
        hook.write_bytes(b"https://hooks.example.org/\xff\xfe\n")
        noisy = (sys.executable, "-c", r"import sys; sys.stdout.buffer.write(b'\xff\xfe'); sys.exit(1)")
        self.cfg = config(self.tmp.name, notify_webhook_file=str(hook), notify_command=noisy)
        real = subprocess.run

        def run(argv, **kw):
            if argv[0] == "ssh-keygen":
                return self.fake_keygen(argv)
            if argv[0] == "curl":
                return mock.Mock(returncode=22)
            return real(argv, **kw)
        for announce in (pbg.Run.announce, mock.Mock(side_effect=RuntimeError("boom"))):
            for f in (self.cfg.shared_state, self.cfg.local_state):
                pathlib.Path(f).unlink(missing_ok=True)
            with mock.patch.object(pbg.time, "time", return_value=T0), \
                    mock.patch.object(pbg.subprocess, "run", side_effect=run), \
                    mock.patch.object(pbg.Run, "announce", announce), mock.patch.object(pbg.sys, "stdout") as out:
                pbg.sign(pbg.Run(self.cfg, "alice@192.0.2.10"), [code_at(T0), "ssh-ed25519", self.KEY])
            self.assertIn("CERT", out.write.call_args[0][0])


class NotifyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.hook = pathlib.Path(self.tmp.name, "webhook")
        self.hook.write_text("# comment\nhttps://hooks.example.org/T/x\n")

    def test_webhook_config_on_stdin_quoted(self):
        with mock.patch.object(pbg.subprocess, "run", return_value=mock.Mock(returncode=0)) as run:
            self.assertEqual(pbg.send_webhook(str(self.hook), 'a "quote" \\ and\na newline'), "ok")
        argv, kw = run.call_args[0][0], run.call_args[1]
        self.assertNotIn("https://hooks.example.org/T/x", " ".join(argv))
        lines = kw["input"].decode().splitlines()
        self.assertEqual(lines[0], 'url = "https://hooks.example.org/T/x"')
        data = lines[2][len('data-raw = "'):-1].replace('\\"', '"').replace("\\\\", "\\")
        self.assertEqual(json.loads(data), {"text": 'a "quote" \\ and\na newline'})

    def test_bad_url_or_no_file_is_none(self):
        self.hook.write_text('https://x.example.org/"injected"\n')
        self.assertEqual(pbg.send_webhook(str(self.hook), "m"), "none")
        self.assertEqual(pbg.send_webhook(str(self.hook) + ".missing", "m"), "none")

    def test_post_uses_both_and_escapes_only_the_webhook(self):
        cfg = config(self.tmp.name, notify_webhook_file=str(self.hook), notify_command=("/bin/announce",))
        with mock.patch.object(pbg, "send_webhook", return_value="failed") as hook, \
                mock.patch.object(pbg.subprocess, "run", return_value=mock.Mock(returncode=1)) as run:
            pbg.Run(cfg, "alice@192.0.2.10").post("x", "a <b>")
        self.assertIn("a &lt;b&gt;", hook.call_args[0][1])
        self.assertIn(b"a <b>", run.call_args[1]["input"])


class ProcessTest(unittest.TestCase):
    """check-code as real processes, by a driver that only replaces the root check and the config."""

    DRIVER = textwrap.dedent("""
        import sys
        sys.path.insert(0, sys.argv[1])
        from _pbg import config, pbg
        pbg.os.geteuid = lambda: 0
        pbg.load_config = lambda path=None: config(sys.argv[2])
        sys.exit(pbg.main(["check-code", "deploy override"]))
    """)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg = config(self.tmp.name)
        enrolled(self.cfg)

    def start(self, code):
        p = subprocess.Popen([sys.executable, "-c", self.DRIVER, str(ROOT / "tests"), self.tmp.name], text=True,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        p.stdin.write(code + "\n")
        p.stdin.close()
        p.stdin = None   # so communicate() doesn't flush it
        return p

    def finish(self, p):
        err = p.communicate(timeout=60)[1]
        self.assertNotIn("Traceback", err)
        return p.returncode

    def test_two_processes_racing_one_code(self):
        """The next step's code, so it's still valid if this straddles a step."""
        code = code_at(time.time() + 30)
        with pbg.Run(self.cfg).sign_lock():   # both wait for the lock, then go at once
            ps = [self.start(code) for _ in range(2)]
            time.sleep(1.5)
        self.assertEqual(sorted(self.finish(p) for p in ps), [0, pbg.REFUSED])
        self.assertEqual(len(pbg.load_state(self.cfg)["fails"]), 1)

    def test_exit_status_tells_a_refused_code_from_a_failure(self):
        good = code_at(time.time() + 30)
        self.assertEqual(self.finish(self.start("12345")), 1)                                    # not a code
        near = {pbg.totp(RFC_SECRET, int(time.time()) // 30 + i) for i in range(-2, 4)}
        self.assertEqual(self.finish(self.start(next(c for c in ("000000", "111111", "222222", "333333", "444444",
                                                                 "555555", "666666") if c not in near))), 2)
        os.rename(self.cfg.totp_file, self.cfg.totp_file + ".away")
        self.assertEqual(self.finish(self.start(good)), 1)                                       # no secret
        os.rename(self.cfg.totp_file + ".away", self.cfg.totp_file)
        self.assertEqual(self.finish(self.start(good)), 0)


class JournalctlTest(unittest.TestCase):
    """What watch_root counts on from the real journalctl, where there's a journal this user can read."""

    def setUp(self):
        try:
            out = pbg._run([*pbg.JOURNAL, "-n", "1"]).stdout.strip()
        except OSError:
            self.skipTest("no journalctl")
        self.cursor = pbg._entry(out).get("__CURSOR")
        if not self.cursor:
            self.skipTest("no journal to read")

    def test_a_cursor_starts_at_its_own_entry(self):
        self.assertRegex(self.cursor, pbg.CURSOR)
        where = f"--cursor={self.cursor}"
        p = pbg._run([*pbg.JOURNAL, where])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(pbg._entry(p.stdout.splitlines()[0])["__CURSOR"], self.cursor)
        with self.assertRaises(subprocess.TimeoutExpired) as e:   # -f doesn't end by itself
            subprocess.run([*pbg.JOURNAL, "-f", "--no-tail", where], capture_output=True, timeout=5, check=False)
        self.assertEqual(pbg._entry(e.exception.stdout.splitlines()[0])["__CURSOR"], self.cursor)

    def test_a_bad_cursor_is_refused(self):
        self.assertNotEqual(pbg._run([*pbg.JOURNAL, "-n", "1", "--cursor=nonsense"]).returncode, 0)


class FailureTest(unittest.TestCase):
    def test_an_unhandled_failure_is_one_line(self):
        with mock.patch.object(pbg.os, "geteuid", return_value=0), mock.patch.object(pbg, "load_config"):
            for e in (PermissionError(13, "Permission denied", "/x"), subprocess.TimeoutExpired(["sshd"], 60)):
                with mock.patch.object(pbg, "status", side_effect=e), self.assertRaises(SystemExit) as x:
                    pbg.main(["status"])
                self.assertIn(f"pvebreakglass status: {type(e).__name__}", str(x.exception.code))

    def test_write_private_never_follows_a_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = pathlib.Path(tmp, "target")
            target.write_text("untouched")
            os.symlink(target, f"{tmp}/link")
            with self.assertRaises(OSError):
                pbg.write_private(f"{tmp}/link", "secret")
            self.assertEqual(target.read_text(), "untouched")
            pbg.write_private(f"{tmp}/file", "secret")
            self.assertEqual(stat.S_IMODE(os.stat(f"{tmp}/file").st_mode), 0o600)


class LoginPatternTest(unittest.TestCase):
    def test_matches_sshd_certificate_login(self):
        with tempfile.TemporaryDirectory() as tmp:
            pat = pbg.login_pattern(config(tmp))
        line = ("Accepted publickey for root from 192.0.2.10 port 50000 ssh2: ED25519-CERT SHA256:abc ID "
                "pvebreakglass:alice@192.0.2.10:1800000000 (serial 1800000000) CA ED25519 SHA256:def")
        m = pat.match(line)
        self.assertEqual(m.groups(), ("root", "192.0.2.10", "pvebreakglass:alice@192.0.2.10:1800000000",
                                      "1800000000", "SHA256:def"))
        self.assertIsNone(pat.match(line.replace("ID pvebreakglass:", "ID other:")))
        self.assertIsNone(pat.match(line.replace("for root ", "for alice ")))
        self.assertIsNone(pat.match("Invalid user " + line + " from 192.0.2.9 port 1"))   # a planted user name


if __name__ == "__main__":
    unittest.main()

"""bg.sh's state directory: BG_DIR, else one per agent session (BG_SESSION or CLAUDE_CODE_SESSION_ID), else one per
user. Only `dir`, `status` and `stop` with nothing signed: no ssh is run."""

import os
import pathlib
import shutil
import subprocess
import tempfile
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
        d = self.tmp + "/" + "\u00e9" * (75 - len(self.tmp))   # at most 75 characters, over 80 bytes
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


if __name__ == "__main__":
    unittest.main()

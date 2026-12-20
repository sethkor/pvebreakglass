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
        e.update(TMPDIR=self.tmp + "/", BG_CONFIG="/dev/null", BG_NODES="node1", **env)
        return subprocess.run(["bash", str(BG), *args], env=e, capture_output=True, text=True)

    def test_default_per_user(self):
        self.assertEqual(self.bg("dir").stdout.strip(), f"{self.tmp}/pvebreakglass-{UID}")

    def test_claude_session(self):
        r = self.bg("dir", CLAUDE_CODE_SESSION_ID="0123abcd-4567-89ef")
        self.assertEqual(r.stdout.strip(), f"{self.tmp}/pvebreakglass-{UID}-0123abcd")

    def test_bg_session_wins_over_claude(self):
        r = self.bg("dir", BG_SESSION="agent_42x", CLAUDE_CODE_SESSION_ID="0123abcd")
        self.assertEqual(r.stdout.strip(), f"{self.tmp}/pvebreakglass-{UID}-agent_42")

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
        left = pathlib.Path(self.tmp, f"pvebreakglass-{UID}-deadbeef")
        left.mkdir(mode=0o700)
        for cmd in ("stop", "status"):
            r = self.bg(cmd, CLAUDE_CODE_SESSION_ID="0123abcd")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(f"BG_DIR={left} bg.sh {cmd}", r.stderr)
        self.assertTrue(left.is_dir())   # never touched

    def test_own_dir_not_named(self):
        r = self.bg("stop")
        self.assertEqual(r.stderr, "")
        self.assertIn("nothing to stop", r.stdout)


if __name__ == "__main__":
    unittest.main()

"""The agent skill (skills/pvebreakglass/SKILL.md) against the code, so the page can't drift from what bg.sh and the
signer do: its header and the Claude Code marketplace file that points at it, the commands, settings and defaults it
names, its links into this repository's README, and its example session, which runs as written against test_client's
fake ssh. Standard library only, like every test here, so the header is checked as text, not by a YAML parser."""

import json
import os
import pathlib
import re
import subprocess
import unittest

import test_client
from _pbg import RFC_SECRET, pbg

ROOT = pathlib.Path(__file__).resolve().parent.parent
SKILL_DIR = ROOT / "skills" / "pvebreakglass"
BG = ROOT / "client" / "bg.sh"
BLOB = "https://github.com/sethkor/pvebreakglass/blob/main/"
HOME = "https://github.com/sethkor/pvebreakglass"


def read(*path):
    return ROOT.joinpath(*path).read_text(encoding="utf-8")


def slug(heading):
    """A Markdown heading's anchor, as GitHub makes it."""
    return re.sub(r"[^a-z0-9 _-]", "", heading.lower()).replace(" ", "-")


def prose(text):
    """<text> without its fenced code blocks."""
    return re.sub(r"^```.*?^```", "", text, flags=re.MULTILINE | re.DOTALL)


def anchors(text):
    return {slug(h) for h in re.findall(r"^#+ (.+)$", prose(text), re.MULTILINE)}


def verbs():
    """bg.sh's commands, from its own usage line."""
    usage = re.search(r'^  \*\) die "usage: bg\.sh ([^"]+)"', read("client", "bg.sh"), re.MULTILINE)
    return [part.split()[0] for part in usage[1].split(" | ")]


class Page(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = read("skills", "pvebreakglass", "SKILL.md")
        cls.body = cls.text.split("\n---\n", 1)[1]
        cls.spans = re.findall(r"`([^`\n]+)`", prose(cls.body))
        cls.blocks = re.findall(r"^```sh\n(.*?)^```$", cls.body, re.MULTILINE | re.DOTALL)

    def test_header(self):
        """What the Agent Skills format asks for (https://agentskills.io/specification): a name that is the folder's,
        and a one-line description of at most 1024 characters."""
        head = re.fullmatch(r"---\nname: (\S+)\ndescription: ([^\n]+)\n---\n.*", self.text, re.DOTALL)
        self.assertIsNotNone(head, "a header of name and description, each on one line")
        self.assertEqual(head[1], SKILL_DIR.name)
        self.assertRegex(head[1], r"^[a-z0-9]+(-[a-z0-9]+)*$")
        self.assertLessEqual(len(head[2]), 1024)
        # A plain YAML scalar: it starts with a letter, and has nothing that would end it or make it a mapping
        self.assertRegex(head[2], r"^[A-Za-z]")
        for sign in (": ", " #", "\t"):
            self.assertNotIn(sign, head[2])
        self.assertFalse(head[2].endswith((":", " ")))

    def test_marketplace_points_at_the_skill(self):
        doc = json.loads(read(".claude-plugin", "marketplace.json"))
        self.assertEqual(doc["name"], "pvebreakglass")
        self.assertEqual([p["name"] for p in doc["plugins"]], ["pvebreakglass"])
        # The plugin's root is the skill's folder, which Claude Code's plugins reference documents
        # (https://code.claude.com/docs/en/plugins-reference): "A plugin with SKILL.md at its root, no skills/, and no
        # skills key loads as a single skill". So: no skills key here, and no skills/ in the folder (the next test)
        plugin = doc["plugins"][0]
        self.assertTrue(plugin["source"].startswith("./"), "a path inside this repository")
        self.assertTrue(os.path.samefile(ROOT / plugin["source"], SKILL_DIR))
        self.assertNotIn("skills", plugin)
        # The README says the plugin carries no hooks or scripts. An entry can also declare hooks, commands, agents
        # or MCP servers, and a copy that follows main would get them at its next update: these keys and no others
        self.assertEqual(set(plugin), {"name", "source", "description", "homepage", "license"})
        self.assertEqual(set(doc), {"name", "description", "owner", "plugins"})
        self.assertFalse((SKILL_DIR / ".claude-plugin").exists(), "the marketplace entry is its whole manifest")
        self.assertEqual(plugin["homepage"], HOME)
        self.assertEqual(plugin["license"], "Apache-2.0")
        self.assertIn("Apache License", read("LICENSE"))

    def test_the_folder_is_the_page_alone(self):
        # The marketplace copies this folder and nothing beside it, so the page can't lean on another file here
        self.assertEqual(os.listdir(SKILL_DIR), ["SKILL.md"])
        self.assertEqual(re.findall(r"\]\((?!https://|#)[^)]*\)", self.text), [], "links are full URLs or in-page")

    def test_it_is_the_only_skill(self):
        # One page to maintain: examples/claude-skill, its hand-copied predecessor, mustn't come back beside it
        found = [str(pathlib.Path(d, f).relative_to(ROOT)) for d, dirs, files in os.walk(ROOT)
                 for f in files if f == "SKILL.md" and ".git" not in pathlib.Path(d).relative_to(ROOT).parts]
        self.assertEqual(found, ["skills/pvebreakglass/SKILL.md"])

    def test_commands_are_bg_shs(self):
        named = {s.split()[1] for s in self.spans if s.startswith("bg.sh ")}
        self.assertEqual(named, set(verbs()), "every command, and no other, as `bg.sh <command>`")
        lines = [ln for block in self.blocks for ln in block.splitlines()]
        self.assertTrue(lines)
        for line in lines:
            with self.subTest(line):
                # Each is a bg.sh command, the code alone piped to it (a pipe, since sh has no here-string)
                self.assertRegex(line, rf"^(printf '%s\\n' \d{{6}} \| )?bg\.sh ({'|'.join(verbs())})\b")
        # And a command's name alone in code is one too (the shell's loops, `ps` and `ssh` are the only other single
        # words)
        alone = {s for s in self.spans if re.fullmatch(r"[a-z]+", s)} - {"while", "until", "ps", "ssh"}
        self.assertLessEqual(alone, set(verbs()))

    def test_settings_are_the_codes(self):
        bg = read("client", "bg.sh")
        table = set(re.findall(r"^\| `(BG_[A-Z_]+)` \|", read("README.md"), re.MULTILINE))
        named = {w for s in self.spans for w in re.findall(r"\b[A-Z]+(?:_[A-Z]+)+\b", s)}
        self.assertLessEqual({"BG_NODES", "BG_SESSION", "BG_DIR", "BG_MAX_LOGINS", "BG_FORCE", "CERT_MINUTES"}, named)
        for name in sorted(named):
            with self.subTest(name):
                if name.startswith("BG_"):
                    self.assertIn(name, table, "a row of the README's client settings")
                    self.assertRegex(bg, rf"\b{name}\b")
                elif name == "CLAUDE_CODE_SESSION_ID":
                    self.assertIn("${CLAUDE_CODE_SESSION_ID:-}", bg)
                else:
                    self.assertIn(name, pbg.DEFAULTS, "a setting of the signer's config")

    def test_defaults(self):
        flat = " ".join(self.body.split())
        logins = re.search(r"^max_logins=\$\{BG_MAX_LOGINS:-(\d+)\}$", read("client", "bg.sh"), re.MULTILINE)
        self.assertIn(f"`BG_MAX_LOGINS` (default {logins[1]})", flat)
        self.assertEqual(pbg.DEFAULTS["CERT_MINUTES"], "60")
        self.assertIn("`CERT_MINUTES`, an hour by default", flat)

    def test_the_code(self):
        # "a 6-digit code", good "only in its own 30-second step and the one either side"
        flat = " ".join(self.body.split())
        self.assertIn("6-digit code", flat)
        self.assertIn(f"its own {pbg.STEP}-second step and the one either side", flat)
        for code, ok in (("123456", True), ("12345", False), ("1234567", False)):
            self.assertEqual(bool(pbg.CODE.match(code)), ok, code)
        now = 1_000_000 * pbg.STEP
        for off, ok in ((-2, False), (-1, True), (0, True), (1, True), (2, False)):
            with self.subTest(off):
                step = now // pbg.STEP + off
                got = pbg.code_counter(RFC_SECRET, pbg.totp(RFC_SECRET, step), 0, now=now)
                self.assertEqual(got, step if ok else None)

    def test_links_into_this_repository(self):
        links = re.findall(r"\]\((https://github\.com/sethkor/pvebreakglass[^)]*)\)", self.text)
        self.assertTrue(any(u.startswith(BLOB) for u in links))
        for url in links:
            with self.subTest(url):
                if url == HOME:
                    continue
                self.assertTrue(url.startswith(BLOB), "the repository's page, or a file on main")
                path, _, anchor = url[len(BLOB):].partition("#")
                doc = read(path)
                if anchor:
                    self.assertIn(anchor, anchors(doc))

    def test_the_readme_says_how_to_install_it(self):
        readme = read("README.md")
        self.assertIn("/plugin marketplace add sethkor/pvebreakglass", readme)
        self.assertIn("/plugin install pvebreakglass@pvebreakglass", readme)
        self.assertIn("(skills/pvebreakglass/SKILL.md)", readme)
        self.assertNotIn("(examples/claude-skill", readme, "no link to the page's old place")
        # It follows main unless pinned: the README says so, and how to stay at a release
        self.assertIn("/plugin marketplace add sethkor/pvebreakglass#vX.Y.Z", readme)
        limits = readme[readme.index("\n### Limits\n"):readme.index("\n## Troubleshooting\n")]
        self.assertIn("- **The agent skill's plugin follows `main`**, by the maintainer's choice", limits)
        self.assertIn("[The agent skill](#the-agent-skill)", limits)
        self.assertIn("the-agent-skill", anchors(readme))

    def test_a_release_carries_it(self):
        # The README says the tarball holds it: none of release.yml's pathspecs may leave it out
        left_out = re.findall(r"':\(exclude\)([^']+)'", read(".github", "workflows", "release.yml"))
        self.assertIn("tests", left_out)
        for path in left_out:
            self.assertFalse("skills/pvebreakglass/SKILL.md".startswith(path.rstrip("/")), path)
        self.assertRegex(read("README.md"), r"(?m)^It holds .*`skills/pvebreakglass/`")


class Session(unittest.TestCase):
    """What the page says of bg.sh, run: test_client's fake ssh stands in for the nodes."""
    setUp = test_client.Session.setUp
    program = test_client.Session.program
    env = test_client.Session.env
    bg = test_client.Session.bg
    log = test_client.Session.log
    sent = test_client.Session.sent
    logins = test_client.Session.logins

    def refused(self, says, *args, **env):
        r = self.bg(*args, **env)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn(says, r.stderr)

    def test_the_example_session_runs_as_written(self):
        """The first sh block: one code, on stdin, three runs through one login to node1, and nothing left after
        stop."""
        page = read("skills", "pvebreakglass", "SKILL.md")
        block = re.search(r"^```sh\n(.*?)^```$", page, re.MULTILINE | re.DOTALL)[1]
        self.assertEqual(len(re.findall(r"^bg\.sh run node1 ", block, re.MULTILINE)), 3)
        self.assertRegex(block, r"(?m)^printf '%s\\n' 123456 \| bg\.sh sign ", "not as an argument, which `ps` shows")
        self.program("bg.sh", f'#!/bin/sh\nexec bash "{BG}" "$@"\n')
        # The fake ssh prints what reaches its stdin too, so the script given to `bash -s` must get through run
        self.program("ssh", test_client.FAKE_SSH.replace(
            'print("ran " + " ".join(cmd))', 'print("ran " + " ".join(cmd)); sys.stdout.write(sys.stdin.read())'))
        self.assertIn("sys.stdin.read()", (self.bin / "ssh").read_text())
        (self.state / "script.sh").write_text("echo from-the-script\n")
        p = subprocess.run(["bash", "-e", "-c", block], env=self.env(), cwd=self.state, capture_output=True,
                           text=True, check=False, timeout=120, stdin=subprocess.DEVNULL)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.sent(), ["123456"])
        self.assertEqual([c["dest"] for c in self.logins()], ["root@node1"])
        for ran in ("ran pveversion", "ran zfs list -H -o name", "ran bash -s\necho from-the-script\n"):
            self.assertIn(ran, p.stdout)
        self.assertIn("certificate Valid:", p.stdout, "sign prints its validity")
        self.assertRegex(p.stdout, r"certificate: \d+ min left\nnode1: master open, 1 login\(s\)")
        self.assertFalse(self.dir.exists(), "stop deletes the key and the certificate")

    def test_no_command_prints_the_commands(self):
        r = self.bg()
        self.assertEqual(r.returncode, 2)
        for verb in verbs():
            self.assertRegex(r.stderr, rf"usage: bg\.sh .*\b{verb}\b")

    def test_what_run_and_sign_refuse(self):
        self.refused("no interactive shells: give the command", "run", "node1")
        self.refused("unknown node 'node9' (BG_NODES has: node1 node2)", "run", "node9", "true")
        self.refused("no nodes: set BG_NODES", "sign", "123456", BG_NODES="")
        self.assertEqual(self.log(), [], "nothing was sent")

    def test_a_session_has_its_own_directory_and_bg_dir_names_it(self):
        tmp = {"TMPDIR": self.tmp, "BG_DIR": ""}
        mine = self.bg("dir", CLAUDE_CODE_SESSION_ID="0123abcd-4567", **tmp).stdout.strip()
        other = self.bg("dir", BG_SESSION="89abcdef-0123", CLAUDE_CODE_SESSION_ID="0123abcd-4567", **tmp).stdout.strip()
        user = self.bg("dir", **tmp).stdout.strip()
        self.assertEqual(len({mine, other, user}), 3, "a session's own, another agent's by BG_SESSION, and the user's")
        self.assertTrue(mine.startswith(self.tmp + "/"))
        # The user signing for the session from a terminal: BG_DIR set to what the session's `bg.sh dir` printed
        self.assertEqual(self.bg("dir", BG_DIR=mine, TMPDIR="/nonexistent").stdout.strip(), mine)


if __name__ == "__main__":
    unittest.main()

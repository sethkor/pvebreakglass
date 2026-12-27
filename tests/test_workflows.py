"""The release's packaging rules, read from the files themselves (standard library only, so no YAML parser: zizmor
parses every workflow in CI). .gitattributes marks nothing export-ignore, which would hide the workflows from OpenSSF
Scorecard; release.yml's git archive pathspecs are what keep CI, the tests and the dev tooling out of the tarball;
and the VERSION file, which a release tag must match, agrees with the version bin/pvebreakglass reports."""
import os
import re
import subprocess
import tempfile
import textwrap
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*path):
    with open(os.path.join(ROOT, *path), encoding="utf-8") as f:
        return f.read()


class Packaging(unittest.TestCase):
    def test_nothing_is_export_ignore(self):
        # GitHub's tarball of the repository honours export-ignore, and OpenSSF Scorecard reads the repository
        # through it: an ignored .github hides every workflow from it. release.yml leaves files out itself
        rules = [line for line in read(".gitattributes").splitlines()
                 if line.strip() and not line.lstrip().startswith("#")]
        self.assertEqual([line for line in rules if "export-ignore" in line], [])

    def test_the_release_tarball_leaves_ci_tests_and_dev_files_out(self):
        release = read(".github", "workflows", "release.yml")
        archive = re.findall(r"git archive --format.*?\| gzip", release, re.DOTALL)
        self.assertEqual(len(archive), 1, "one command runs git archive, piped to gzip")
        for path in (".github", "tests", "tools", ".gitattributes", ".gitignore", "requirements-dev.txt", "ruff.toml"):
            with self.subTest(path):
                self.assertIn(f"':(exclude){path}'", archive[0])

    def test_the_release_reruns_ci(self):
        self.assertIn("uses: $/.github/workflows/ci.yml", read(".github", "workflows", "release.yml"))
        self.assertRegex(read(".github", "workflows", "ci.yml"), r"(?m)^  workflow_call:")

    def test_the_site_data_scan_runs_mains_scanner_and_allowlist(self):
        # A pull request that weakens tools/scan_site_data.py or adds to tools/site-data-allow can't pass its own scan:
        # CI runs main's copies, as the pre-push hook does, and never falls back to the checkout's scanner
        ci = read(".github", "workflows", "ci.yml")
        run = ci[ci.index("- name: Scan the tree and every commit"):]
        self.assertIn("git show origin/main:tools/scan_site_data.py", run)
        self.assertIn("git show origin/main:tools/site-data-allow", run)
        self.assertIn('python3 -I "$RUNNER_TEMP/scan_site_data.py" --history', run)
        self.assertNotIn("scanner=tools/scan_site_data.py", ci)
        self.assertEqual(ci.count("tools/scan_site_data.py"), 1, "main's copy only: no fallback to the checkout's")

    def test_version_matches_the_script(self):
        version = read("VERSION").strip()
        self.assertRegex(version, r"^\d+\.\d+\.\d+$")
        m = re.search(r'(?m)^VERSION = "([^"]+)"$', read("bin", "pvebreakglass"))
        self.assertIsNotNone(m, "bin/pvebreakglass sets VERSION")
        self.assertEqual(m.group(1), version, "VERSION and bin/pvebreakglass's VERSION differ")


WORKFLOWS = sorted(f for f in os.listdir(os.path.join(ROOT, ".github", "workflows")) if f.endswith((".yml", ".yaml")))


def code(workflow):
    """A workflow's text without its comment lines."""
    return "\n".join(x for x in read(".github", "workflows", workflow).splitlines() if not x.lstrip().startswith("#"))


class Hardening(unittest.TestCase):
    """What zizmor checks too, kept here so that turning it off, or an ignore of its own, doesn't lose it."""

    def test_every_action_is_pinned_by_commit(self):
        for w in WORKFLOWS:
            for use in re.findall(r"\buses:\s*(\S+)", code(w)):
                with self.subTest(workflow=w, uses=use):
                    self.assertRegex(use, r"^(\$/\.github/workflows/[\w.-]+|[\w.-]+/[\w./-]+@[0-9a-f]{40})$")

    def test_no_checkout_leaves_the_token_behind(self):
        for w in WORKFLOWS:
            with self.subTest(workflow=w):
                steps = re.split(r"(?m)^\s*- (?=\w+:)", code(w))
                for step in (s for s in steps if "actions/checkout@" in s):
                    self.assertRegex(step, r"persist-credentials:\s*false")

    def test_no_workflow_runs_a_forks_code_with_our_token(self):
        for w in WORKFLOWS:
            with self.subTest(workflow=w):
                self.assertNotIn("pull_request_target", code(w))
                self.assertNotIn("workflow_run", code(w))

    def test_the_default_token_only_reads_and_only_publish_writes_contents(self):
        for w in WORKFLOWS:
            with self.subTest(workflow=w):
                top = re.search(r"(?m)^permissions:(.*(?:\n[ \t]+.*)*)", code(w))
                self.assertIsNotNone(top, "a workflow-level permissions block")
                self.assertNotIn("write", top.group(1))
        self.assertEqual([w for w in WORKFLOWS if "contents: write" in code(w)], ["release.yml"])
        release = code("release.yml")
        self.assertEqual(release.count("contents: write"), 1)
        self.assertGreater(release.index("contents: write"), release.index("\n  publish:"))


class ReleaseGuards(unittest.TestCase):
    """release.yml's own checks, each step's script taken from the file and run as the runner would (bash -e)."""

    SHA, OTHER = "a" * 40, "b" * 40

    def script(self, name):
        text = read(".github", "workflows", "release.yml")
        self.assertEqual(text.count(f"- name: {name}"), 1)
        m = re.search(r"\n        run: \|\n((?:          .*\n|\n)+)", text[text.index(f"- name: {name}"):] + "\n")
        return textwrap.dedent(m.group(1))

    def run_step(self, name, programs=None, cwd=None, **env):
        """(exit status, output, GITHUB_OUTPUT), with `programs` ({name: shell script}) first on PATH."""
        with tempfile.TemporaryDirectory() as t:
            for prog, body in (programs or {}).items():
                with open(os.path.join(t, prog), "w", encoding="utf-8") as f:
                    f.write("#!/bin/sh\n" + body + "\n")
                os.chmod(os.path.join(t, prog), 0o755)
            out = os.path.join(t, "output")
            open(out, "w", encoding="utf-8").close()
            r = subprocess.run(["bash", "-e", "-c", self.script(name)], cwd=cwd or t, capture_output=True, text=True,
                               check=False, env={"PATH": f"{t}:{os.environ['PATH']}", "GITHUB_OUTPUT": out, **env})
            with open(out, encoding="utf-8") as f:
                return r.returncode, r.stdout + r.stderr, f.read()

    def test_only_the_owner_on_main_with_a_version(self):
        good = {"ACTOR": "o", "OWNER": "o", "GITHUB_REF": "refs/heads/main", "VERSION": "v1.2.3"}
        rc, out, output = self.run_step("Who, which version, and from main", **good)
        self.assertEqual((rc, output), (0, "tag=v1.2.3\n"), out)
        for bad, says in (({"ACTOR": "x"}, "only o releases"), ({"GITHUB_REF": "refs/heads/x"}, "run it on main"),
                          ({"GITHUB_REF": "refs/tags/main"}, "run it on main"),
                          ({"VERSION": "v1.2"}, "isn't a version"),
                          ({"VERSION": "v1.2.3\nx=y"}, "isn't a version"), ({"VERSION": ""}, "isn't a version")):
            with self.subTest(bad=bad):
                rc, out, output = self.run_step("Who, which version, and from main", **{**good, **bad})
                self.assertEqual((rc, output), (1, ""), out)
                self.assertIn(says, out)

    def test_only_the_owner_publishes(self):
        self.assertEqual(self.run_step("Still the owner", ACTOR="o", OWNER="o")[0], 0)
        self.assertEqual(self.run_step("Still the owner", ACTOR="x", OWNER="o")[0], 1)

    def test_the_tag_must_verify_and_be_this_runs_commit(self):
        name = "Check the tag (vX.Y.Z, VERSION, signed by an allowed key, on main) and that it is this run's commit"
        git = 'case $3$2 in *commit*) echo "$AT";; *) echo "$OBJ";; esac'
        with tempfile.TemporaryDirectory() as t:
            os.mkdir(os.path.join(t, "tools"))
            verify = os.path.join(t, "tools", "verify-release-tag.sh")
            for ok, at, want in ((0, self.SHA, 0), (0, self.OTHER, 1), (1, self.SHA, 1)):
                with self.subTest(ok=ok, at=at):
                    with open(verify, "w", encoding="utf-8") as f:
                        f.write(f'[ "$*" = "v1.2.3 .github/allowed_signers origin/main" ] && exit {ok}; exit 9\n')
                    rc, out, output = self.run_step(name, {"git": git}, cwd=t, TAG="v1.2.3", GITHUB_SHA=self.SHA,
                                                    AT=at, OBJ="c" * 40)
                    self.assertEqual(rc, want, out)
                    self.assertEqual(output, "" if want else f"object={'c' * 40}\n")

    def test_publish_refuses_a_tag_that_changed(self):
        name = "The tag is still the one that was checked"
        env = {"TAG": "v1.2.3", "GH_REPO": "o/r", "GH_TOKEN": "x"}
        gh = '[ "$2" = repos/o/r/git/ref/tags/v1.2.3 ] || exit 9; [ "$NOW" != fails ] || exit 1; echo "$NOW"'
        for obj, now, want in ((self.SHA, self.SHA, 0), (self.SHA, self.OTHER, 1), (self.SHA, "fails", 1),
                               (self.SHA, "", 1), ("", "", 1)):
            with self.subTest(obj=obj, now=now):
                self.assertEqual(self.run_step(name, {"gh": gh}, OBJECT=obj, NOW=now, **env)[0], want)

    def test_nothing_is_built_or_published_before_the_checks(self):
        text = code("release.yml")
        needs = dict(re.findall(r"(?m)^  (\w+):\n(?:    .*\n)*?    needs: (.+)$", text))
        self.assertEqual(needs, {"checks": "version", "build": "[version, checks]", "publish": "[version, build]"})
        publish = text[text.index("\n  publish:"):]
        order = [publish.index(x) for x in ("- name: Still the owner", "- name: The tag is still",
                                            "actions/attest-build-provenance@", "gh release create")]
        self.assertEqual(order, sorted(order))


if __name__ == "__main__":
    unittest.main()

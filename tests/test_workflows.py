"""The release's packaging rules, read from the files themselves (standard library only, so no YAML parser: zizmor
parses every workflow in CI). .gitattributes marks nothing export-ignore, which would hide the workflows from OpenSSF
Scorecard; release.yml's git archive pathspecs are what keep CI, the tests and the dev tooling out of the tarball;
and the VERSION file, which a release tag must match, agrees with the version bin/pvebreakglass reports."""
import os
import re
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


if __name__ == "__main__":
    unittest.main()

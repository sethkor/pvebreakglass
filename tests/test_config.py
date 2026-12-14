"""The config file: defaults, required CLIENT_NETS, validation, ownership."""

import os
import pathlib
import tempfile
import unittest
from unittest import mock

from _pbg import pbg

parse = pbg.parse_config


class ParseTest(unittest.TestCase):
    def test_defaults(self):
        c = parse("CLIENT_NETS=192.0.2.0/24\n")
        self.assertEqual([str(n) for n in c.client_nets], ["192.0.2.0/24"])
        self.assertEqual((c.cert_minutes, c.max_fails, c.fail_window), (60, 5, 900))
        self.assertEqual(c.ca, "/etc/pve/priv/pvebreakglass/ca")
        self.assertEqual(c.local_state, "/var/lib/pvebreakglass/totp-state")
        self.assertTrue(c.root_key_only)
        self.assertEqual((c.notify_webhook_file, c.notify_command), ("", ()))

    def test_everything_set(self):
        c = parse('# comment\n\nCLIENT_NETS="192.0.2.0/24, 2001:db8::/32 198.51.100.0/25"\nCERT_MINUTES=30\n'
                  "MAX_FAILS=3\nFAIL_WINDOW=600\nPRIV_DIR=/etc/pve/priv/bg/\nSTATE_DIR=/var/lib/bg\n"
                  "KEY_ID_PREFIX=bg-root\nTOTP_ISSUER=example.org\nROOT_KEY_ONLY=0\n"
                  "NOTIFY_WEBHOOK_FILE=/etc/pvebreakglass/webhook\n"
                  "NOTIFY_COMMAND='/usr/local/bin/announce --tag break-glass'\n")
        self.assertEqual(len(c.client_nets), 3)
        self.assertEqual((c.cert_minutes, c.max_fails, c.fail_window), (30, 3, 600))
        self.assertEqual(c.totp_file, "/etc/pve/priv/bg/totp")
        self.assertFalse(c.root_key_only)
        self.assertEqual(c.notify_command, ("/usr/local/bin/announce", "--tag", "break-glass"))

    def test_client_nets_required(self):
        for text in ("", "CLIENT_NETS=\n", "CLIENT_NETS=' , '\n"):
            with self.assertRaisesRegex(pbg.ConfigError, "CLIENT_NETS is required"):
                parse(text)

    def test_bad_client_nets(self):
        for nets in ("0.0.0.0/0", "::/0", "192.0.2.1/24", "192.0.2.0/33", "example.org"):
            with self.assertRaisesRegex(pbg.ConfigError, "CLIENT_NETS", msg=nets):
                parse(f"CLIENT_NETS={nets}\n")

    def test_refusals(self):
        base = "CLIENT_NETS=192.0.2.0/24\n"
        for line, want in (("CLEINT_NETS=x", "unknown setting"), ("just words", "not KEY=VALUE"),
                           ("CERT_MINUTES=0", "CERT_MINUTES"), ("CERT_MINUTES=1441", "CERT_MINUTES"),
                           ("CERT_MINUTES=sixty", "CERT_MINUTES"), ("MAX_FAILS=-1", "MAX_FAILS"),
                           ("FAIL_WINDOW=10", "FAIL_WINDOW"), ("PRIV_DIR=relative", "PRIV_DIR"),
                           ("STATE_DIR=/a b", "STATE_DIR"), ("KEY_ID_PREFIX=a:b", "KEY_ID_PREFIX"),
                           ("TOTP_ISSUER=a b", "TOTP_ISSUER"), ("ROOT_KEY_ONLY=yes", "ROOT_KEY_ONLY"),
                           ("NOTIFY_WEBHOOK_FILE=webhook", "NOTIFY_WEBHOOK_FILE"),
                           ("NOTIFY_COMMAND=announce", "absolute path"), ("NOTIFY_COMMAND='/bin/x", "NOTIFY_COMMAND")):
            with self.assertRaisesRegex(pbg.ConfigError, want, msg=line):
                parse(base + line + "\n")


class LoadTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = pathlib.Path(self.tmp.name, "config")
        self.path.write_text("CLIENT_NETS=192.0.2.0/24\n")
        os.chmod(self.path, 0o644)

    def test_env_names_the_file(self):
        with mock.patch.dict(os.environ, {pbg.CONFIG_ENV: str(self.path)}):
            self.assertEqual(str(pbg.load_config().client_nets[0]), "192.0.2.0/24")

    def test_missing_file(self):
        with self.assertRaisesRegex(pbg.ConfigError, "CLIENT_NETS must be set"):
            pbg.load_config(str(self.path) + ".missing")

    def test_as_root_the_file_must_be_roots_and_not_writable_by_others(self):
        st = os.stat(self.path)
        with mock.patch.object(pbg.os, "geteuid", return_value=0):
            if st.st_uid != 0:
                with self.assertRaisesRegex(pbg.ConfigError, "owned by root"):
                    pbg.load_config(str(self.path))
            os.chmod(self.path, 0o666)
            with self.assertRaisesRegex(pbg.ConfigError, "owned by root"):
                pbg.load_config(str(self.path))


if __name__ == "__main__":
    unittest.main()

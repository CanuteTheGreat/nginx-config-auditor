"""docs/CLI-STANDARD.md: --fail-on, --min-severity case, help width, errors, typo hints, no-args, exit 3."""
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from contract_support import run_cli  # noqa: E402

ROOT = os.path.dirname(HERE)
TOOL = os.path.join(ROOT, "nginx_config_auditor.py")

# one HIGH (autoindex), no MEDIUM beyond the missing headers; LOW-only and INFO-only variants below
HIGH = "server { listen 80; autoindex on; }\n"
FULL = """server_tokens off;
server {
    listen 443 ssl http2;
    server_name example.test;
    ssl_certificate /x.pem;
    ssl_certificate_key /x.key;
    ssl_dhparam /dh.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header Content-Security-Policy "default-src 'self'" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    location / { root /srv; }
}
"""
MEDIUM = FULL.replace('    add_header X-Frame-Options "SAMEORIGIN" always;\n', "")
LOW = FULL.replace("server_tokens off;", "server_tokens on;")
INFO = FULL.replace("listen 443 ssl http2;", "listen 443 ssl;")


class StandardBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="nca-std-")
        cls.files = {}
        for name, text in (("high", HIGH), ("medium", MEDIUM), ("low", LOW), ("info", INFO), ("clean", FULL)):
            p = os.path.join(cls.dir, name + ".conf")
            with open(p, "w") as f:
                f.write(text)
            cls.files[name] = p

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def cli(self, *args, **kw):
        return run_cli(TOOL, args, **kw)


class TestFailOn(StandardBase):
    # severity of the worst finding of each fixture -> exit code per --fail-on value (the mapping the README lists)
    EXPECT = {
        "high":   {"high": 1, "medium": 0, "low": 0, "info": 0, "clean": 0},
        "medium": {"high": 1, "medium": 1, "low": 0, "info": 0, "clean": 0},
        "low":    {"high": 1, "medium": 1, "low": 1, "info": 0, "clean": 0},
        "never":  {"high": 0, "medium": 0, "low": 0, "info": 0, "clean": 0},
    }

    def test_every_value_gives_the_documented_exit_code(self):
        for value, per_file in self.EXPECT.items():
            for name, code in per_file.items():
                with self.subTest(fail_on=value, config=name):
                    rc, _out, err = self.cli("--fail-on", value, self.files[name])
                    self.assertEqual(rc, code, err)

    def test_default_is_high(self):
        for name, code in self.EXPECT["high"].items():
            rc, _out, err = self.cli(self.files[name])
            self.assertEqual(rc, code, (name, err))

    def test_min_severity_does_not_change_the_exit_code(self):
        rc, out, _err = self.cli("--min-severity", "HIGH", "--fail-on", "low", self.files["low"])
        self.assertEqual(rc, 1)
        self.assertIn("0 finding(s)", out)

    def test_no_aliases_old_values_are_the_canonical_ones(self):
        rc, _out, err = self.cli("--fail-on", "info", self.files["high"])
        self.assertEqual(rc, 2)
        self.assertIn("invalid value 'info' for --fail-on", err)

    def test_fail_on_value_typo_is_suggested(self):
        rc, out, err = self.cli("--fail-on", "hgh", self.files["high"])
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("did you mean 'high'?", err)


class TestMinSeverityCase(StandardBase):
    def test_lower_and_upper_case_give_the_same_report(self):
        for sev in ("high", "medium", "low", "info"):
            _, lower, err1 = self.cli("--min-severity", sev, self.files["high"])
            _, upper, err2 = self.cli("--min-severity", sev.upper(), self.files["high"])
            self.assertEqual((err1, err2), ("", ""))
            self.assertEqual(lower, upper)

    def test_mixed_case(self):
        rc, out, _ = self.cli("--min-severity", "High", "--json", self.files["high"])
        self.assertEqual(rc, 1)
        self.assertIn('"HIGH"', out)
        self.assertNotIn('"MEDIUM"', out)

    def test_bad_value_is_a_usage_error_with_hint(self):
        rc, out, err = self.cli("--min-severity", "hihg", self.files["high"])
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("error: invalid value 'HIHG' for --min-severity", err)
        self.assertIn("did you mean 'HIGH'?", err)


class TestHelpAndErrors(StandardBase):
    def test_help_width_and_sections(self):
        for cols in ("200", "40"):
            rc, out, err = self.cli("--help", env={"COLUMNS": cols, "NO_COLOR": "1"})
            self.assertEqual((rc, err), (0, ""))
            self.assertLessEqual(max(len(ln) for ln in out.splitlines()), 80, cols)
        for word in ("Target:", "Output:", "Failing:", "Examples:", "Exit codes:", "  $ nginx-config-auditor "):
            self.assertIn(word, out)
        self.assertTrue(out.split("\n\n")[1].startswith("Audit nginx configuration"))

    def test_no_arguments_prints_help_on_stderr_and_exits_2(self):
        rc, out, err = self.cli()
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("usage: nginx-config-auditor", err)
        self.assertIn("Exit codes:", err)

    def test_flag_typo_is_suggested(self):
        rc, out, err = self.cli("--fail-no", "high", self.files["high"])
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("nginx-config-auditor: error: unknown option --fail-no (did you mean --fail-on", err)

    def test_abbreviation_is_not_accepted(self):
        rc, _out, err = self.cli("--min-sev", "high", self.files["high"])
        self.assertEqual(rc, 2)
        self.assertIn("unknown option --min-sev", err)

    def test_two_targets_is_one_error_line(self):
        rc, out, err = self.cli(self.files["high"], "--local")
        self.assertEqual((rc, out), (2, ""))
        self.assertTrue(err.startswith("nginx-config-auditor: error: give exactly one of"), err)

    def test_every_error_is_in_the_one_style(self):
        cases = [(os.path.join(self.dir, "nope"),), (self.dir + "/", "--dump", "x"),
                 ("--dump", os.path.join(self.dir, "nope.txt")), ("--local", "--docker", "x")]
        for args in cases:
            rc, out, err = self.cli(*args, env={"PATH": self.dir})
            self.assertEqual((rc, out), (2, ""), args)
            self.assertRegex(err, r"^nginx-config-auditor: error: .+ \(.+\)\n$", args)

    def test_unexpected_error_is_exit_3_one_line(self):
        rc, out, err = self.cli(self.files["clean"], env={"ERRANT_SELFTEST_CRASH": "1"})
        self.assertEqual((rc, out), (3, ""))
        self.assertRegex(err, r"^nginx-config-auditor: error: unexpected RuntimeError: .* \(this is a bug in ")
        self.assertNotIn("Traceback", err)

    def test_not_a_network_tool_has_no_timeout_flag(self):
        rc, _out, err = self.cli("--timeout", "5", self.files["clean"])
        self.assertEqual(rc, 2)
        self.assertIn("unknown option --timeout", err)


if __name__ == "__main__":
    unittest.main()

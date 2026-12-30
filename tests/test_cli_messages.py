"""The words and wiring of nginx-config-auditor's own usage errors (the shared parser's are in test_errant_parser.py):
every message with its exit code on stderr and nothing on stdout, the --docker copy-out, and --dump decoding.
No docker and no nginx needed: the docker calls are stubbed."""
import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import nginx_config_auditor as nca  # noqa: E402


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = nca.main(argv)
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


class TestUsageErrors(unittest.TestCase):
    def test_two_targets(self):
        rc, out, err = run(["/etc/nginx", "--local"])
        self.assertEqual((rc, out), (2, ""))
        self.assertEqual(err, "nginx-config-auditor: error: give exactly one of: a path, --docker, --local or --dump "
                              "(run `nginx-config-auditor --help`)\n")

    def test_missing_path(self):
        missing = os.path.join(tempfile.mkdtemp(), "nope")
        rc, out, err = run([missing])
        self.assertEqual((rc, out), (2, ""))
        self.assertEqual(err, "nginx-config-auditor: error: path not found: %s (check the path)\n" % missing)

    def test_directory_without_conf_files(self):
        d = tempfile.mkdtemp()
        rc, out, err = run([d])
        self.assertEqual((rc, out), (2, ""))
        self.assertEqual(err, "nginx-config-auditor: error: no .conf files found under %s (point it at nginx.conf or "
                              "a directory with .conf files)\n" % d)

    def test_parse_error(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "nginx.conf")
        with open(p, "w") as f:
            f.write("events {\n")
        rc, out, err = run([p])
        self.assertEqual((rc, out), (2, ""))
        self.assertTrue(err.startswith("nginx-config-auditor: error: parse error: "), err)
        self.assertTrue(err.endswith(" (fix the config syntax, `nginx -t` shows the same problem)\n"), err)

    def test_unreadable_dump(self):
        missing = os.path.join(tempfile.mkdtemp(), "nope")
        rc, out, err = run(["--dump", missing])
        self.assertEqual((rc, out), (2, ""))
        self.assertEqual(err, "nginx-config-auditor: error: [Errno 2] No such file or directory: %r (check the target "
                              "and that nginx or docker works; see --help)\n" % missing)


class TestParser(unittest.TestCase):
    def test_min_severity_default_is_info(self):
        self.assertEqual(nca.build_parser().parse_args(["x"]).min_severity, "INFO")


class TestInclude(unittest.TestCase):
    def test_unreadable_include_is_an_info_finding(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "nginx.conf"), "w") as f:
            f.write("events {}\nhttp { include sub/*.conf; }\n")
        os.makedirs(os.path.join(d, "sub", "x.conf"))
        _files, findings = nca.scan_paths(d)
        got = [x for x in findings if x["rule"] == "include_unreadable"]
        self.assertEqual(len(got), 1)
        self.assertEqual((got[0]["severity"], got[0]["line"], got[0]["file"]),
                         ("INFO", 2, os.path.join(d, "nginx.conf")))
        self.assertTrue(got[0]["message"].startswith("cannot read %s: " % os.path.join(d, "sub", "x.conf")))


class TestDump(unittest.TestCase):
    def test_bytes_that_are_not_utf8_are_replaced(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "dump.txt")
        with open(p, "wb") as f:
            f.write(b"# configuration file /etc/nginx/nginx.conf:\nevents {}\nhttp { # \xff\xfe\n}\n")
        rc, out, err = run(["--dump", p, "--json"])
        self.assertIn(rc, (0, 1))
        self.assertEqual(err, "")
        self.assertIn('"tool": "nginx-config-auditor"', out)


class TestDocker(unittest.TestCase):
    def _extract(self, container):
        tmp = tempfile.mkdtemp(prefix="nginx-audit-")
        os.makedirs(os.path.join(tmp, "nginx"))
        os.makedirs(os.path.join(tmp, "nginx", "conf.d"))
        with open(os.path.join(tmp, "nginx", "nginx.conf"), "w") as f:
            f.write("events {}\nhttp {\n include conf.d/*.conf;\n}\n")
        with open(os.path.join(tmp, "nginx", "conf.d", "x.conf"), "w") as f:
            f.write("server {\n listen 80;\n server_tokens on;\n}\n")
        self.extracted = (container, tmp)
        return tmp

    def test_copied_out_config_is_scanned_and_cleaned_up(self):
        with mock.patch.object(nca, "docker_dump", return_value=None), \
                mock.patch.object(nca, "docker_extract", side_effect=self._extract) as ex, \
                mock.patch.object(nca.shutil, "rmtree", wraps=shutil.rmtree) as rm:
            rc, out, err = run(["--docker", "web1", "--json"])
        ex.assert_called_once_with("web1")
        self.assertEqual(err, "")
        self.assertIn('"file": "web1:/etc/nginx/nginx.conf"', out)
        self.assertIn('"file": "web1:/etc/nginx/conf.d/x.conf"', out)
        # scanned as one tree from nginx.conf: x.conf is audited once, in the http context it is included from
        self.assertEqual(out.count('"rule": "server_tokens"'), 1)
        self.assertEqual(out.count('"rule": "ssl_protocols_unset"'), 1)
        self.assertNotIn(self.extracted[1], out)
        rm.assert_called_once_with(self.extracted[1], ignore_errors=True)
        self.assertFalse(os.path.exists(self.extracted[1]))


if __name__ == "__main__":
    unittest.main()

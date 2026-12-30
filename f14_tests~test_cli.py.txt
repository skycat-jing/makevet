import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from makevet.cli import expand_targets, main


class CliTests(unittest.TestCase):
    def run_cli(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def make_dir(self, files):
        root = tempfile.mkdtemp()
        for name, body in files.items():
            with open(os.path.join(root, name), "w", encoding="utf-8") as handle:
                handle.write(body)
        return root

    def test_list_rules(self):
        code, out, _ = self.run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip().splitlines()), 14)

    def test_vulnerable_file_exits_1(self):
        root = self.make_dir({"Makefile": "clean:\n\trm -rf /\n"})
        code, out, _ = self.run_cli([root])
        self.assertEqual(code, 1)
        self.assertIn("dangerous-rm", out)

    def test_clean_file_exits_0(self):
        root = self.make_dir({"Makefile": ".PHONY: all\nall:\n\techo hi\n"})
        code, out, _ = self.run_cli([root])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_fail_on_low_catches_low_findings(self):
        root = self.make_dir({"Makefile": "clean:\n\trm -rf build\n"})
        code, _, _ = self.run_cli([root, "--fail-on", "low"])
        self.assertEqual(code, 1)

    def test_fail_on_never_exits_0(self):
        root = self.make_dir({"Makefile": "clean:\n\trm -rf /\n"})
        code, _, _ = self.run_cli([root, "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_json_format(self):
        root = self.make_dir({"Makefile": "clean:\n\trm -rf /\n"})
        code, out, _ = self.run_cli([root, "--format", "json"])
        payload = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(payload["files_scanned"], 1)
        self.assertEqual(payload["findings"][0]["rule"], "dangerous-rm")

    def test_directory_finds_makefile_and_mk_files(self):
        root = self.make_dir({"Makefile": "all:\n\techo hi\n", "extra.mk": "x = 1\n"})
        self.assertEqual(len(expand_targets([root])), 2)

    def test_missing_target_returns_2(self):
        code, _, err = self.run_cli(["/nonexistent/Makefile"])
        self.assertEqual(code, 2)
        self.assertIn("no Makefiles found", err)

    def test_empty_directory_returns_2(self):
        root = tempfile.mkdtemp()
        code, _, err = self.run_cli([root])
        self.assertEqual(code, 2)
        self.assertIn("no Makefiles found", err)


if __name__ == "__main__":
    unittest.main()

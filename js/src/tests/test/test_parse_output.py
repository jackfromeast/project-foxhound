#!/usr/bin/env python3
"""Tests of parse_output.py, which CI runs to report the jstests results.

Like parse_output.py, it needs junit-xml, which mach does not vendor, so it is
not in python.toml. Run it with python3 after `pip install junit-xml`.
"""

import contextlib
import io
import os
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import parse_output  # noqa: E402

# Result lines as ./mach jstests --tinderbox prints them.
PASS = 'TEST-PASS | non262/taint/concat.js | (args: "") [0.1 s]'
KNOWN_FAIL = (
    'TEST-KNOWN-FAIL | non262/Array/regress-157652.js | (args: "") | (SKIP) [0.0 s]'
)
UNEXPECTED_PASS = (
    'TEST-UNEXPECTED-PASS | non262/taint/eval.js | (args: "--blinterp-eager") [0.0 s]'
)


def run_main(dump):
    """Runs parse_output.main() on a jstests dump in a new directory.

    Returns the exit code, the root of the JUnit report and the Markdown summary.
    """
    with tempfile.TemporaryDirectory() as directory:
        with open(os.path.join(directory, "jstest_dump.txt"), "w") as f:
            f.write(dump)
        cwd = os.getcwd()
        os.chdir(directory)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                exit_code = parse_output.main()
        finally:
            os.chdir(cwd)
        with open(os.path.join(directory, "jstest_output.xml")) as f:
            junit = ET.fromstring(f.read())
        with open(os.path.join(directory, "jstest_output.md")) as f:
            markdown = f.read()
    return exit_code, junit, markdown


class ParseOutputTest(unittest.TestCase):
    def setUp(self):
        for name, value in (("run_tests", False), ("failure_message", "")):
            patcher = mock.patch.object(parse_output, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_unexpected_pass_is_a_failure(self):
        suite = parse_output.parse_report(f"{PASS}\n{UNEXPECTED_PASS}\n")
        failures = [case for case in suite.test_cases if case.is_failure()]
        self.assertEqual([case.name for case in failures], ["non262/taint/eval.js"])
        self.assertIn("Remove its fails annotation", failures[0].failures[0]["output"])

    def test_unexpected_pass_fails_the_run(self):
        exit_code, junit, markdown = run_main(
            f"{PASS}\n{KNOWN_FAIL}\n{UNEXPECTED_PASS}\n"
        )
        self.assertEqual(exit_code, 1)
        failures = junit.findall(".//testcase[@name='non262/taint/eval.js']/failure")
        self.assertEqual(len(failures), 1)
        self.assertIn("Remove its fails annotation", failures[0].get("message"))
        self.assertIn("### non262/taint/eval.js", markdown)
        self.assertIn(UNEXPECTED_PASS, markdown)

    def test_known_failures_keep_the_run_green(self):
        exit_code, junit, markdown = run_main(f"{PASS}\n{KNOWN_FAIL}\n")
        self.assertEqual(exit_code, 0)
        self.assertEqual(junit.findall(".//failure"), [])
        self.assertIn("No failed tests", markdown)


if __name__ == "__main__":
    unittest.main()

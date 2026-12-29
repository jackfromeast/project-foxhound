#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.
"""Fails when a test of taint or of the input records stands in no list.

No run ever has such a test. A page test has to stand in the manifest of its
folder, a C++ test in the moz.build, a manifest in the moz.build above it, and
node finds a Playwright test by the end of its name, .test.mjs. The engine
tests in js/src/tests need no list.

Usage: python3 taint/test/check_lists.py
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TESTS = [
    "taint/test/**/test_*.html",
    "taint/test/**/Test*.cpp",
    "taint/test/**/*.ini",
    "taint/test/**/*.toml",
    "dom/base/test/test_input_*.html",
    "js/src/jsapi-tests/testInput*.cpp",
    "js/src/jsapi-tests/test*Taint*.cpp",
]
PLAYWRIGHT = ROOT / "taint/test/playwright"


def names(path, listed_as):
    """Tells whether a list names a test in a line that is no comment."""
    name = re.escape(listed_as)
    return re.search(rf'^[^#\n]*["\[]{name}["\]]', path.read_text(), re.M)


def is_listed(test):
    if test.suffix in (".ini", ".toml"):
        above = test.parent.parent
        return names(above / "moz.build", str(test.relative_to(above)))
    lists = [
        path
        for pattern in ("*.ini", "*.toml", "moz.build")
        for path in test.parent.glob(pattern)
    ]
    return any(names(path, test.name) for path in lists)


def playwright_leftovers():
    """Gives the scripts that are no test and that no test imports."""
    tests = [path.read_text() for path in PLAYWRIGHT.glob("*.test.mjs")]
    for path in PLAYWRIGHT.glob("*.mjs"):
        if not path.name.endswith(".test.mjs") and not any(
            f"'./{path.name}'" in text for text in tests
        ):
            yield path


def main():
    tests = sorted({path for pattern in TESTS for path in ROOT.glob(pattern)})
    left = [test for test in tests if not is_listed(test)]
    left += playwright_leftovers()
    for path in left:
        print(f"{path.relative_to(ROOT)} stands in no list, so no run has it")
    print(f"{len(tests)} tests and lists, {len(left)} in no list")
    return 1 if left else 0


if __name__ == "__main__":
    sys.exit(main())

"""Regression controls for dependencies lost from hashed CI closures."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1] / "requirements" / "ci"
RULES = {
    "base-python-ci.txt": {
        "colorama": ("sys_platform == 'win32'",),
        "httpx2-jsfetch": ("python_full_version >= '3.12'", "sys_platform == 'emscripten'"),
        "setuptools": (),
    },
    "gates.txt": {"typing-extensions": ()},
}


def validate(text, rules):
    for name, markers in rules.items():
        entries = list(re.finditer(
            r"(?m)^" + re.escape(name) + r"==[^\n]*\n(?:[ \t]+[^\n]*\n)*", text
        ))
        if len(entries) != 1:
            raise ValueError(f"missing or duplicate locked dependency: {name}")
        entry = entries[0].group()
        first = entry.splitlines()[0]
        if any(marker not in first for marker in markers):
            raise ValueError(f"missing platform marker: {name}")
        if not markers and ";" in first:
            raise ValueError(f"unexpected platform restriction: {name}")
        if not re.search(r"--hash=sha256:[0-9a-f]{64}\b", entry):
            raise ValueError(f"missing distribution hash: {name}")


class TestUniversalLockRegression(unittest.TestCase):
    def test_real_locks(self):
        for filename, rules in RULES.items():
            with self.subTest(filename=filename):
                validate((ROOT / filename).read_text(), rules)

    def test_missing_entry_rejected(self):
        for filename, rules in RULES.items():
            text = (ROOT / filename).read_text()
            for name in rules:
                with self.subTest(name=name), self.assertRaises(ValueError):
                    validate(re.sub(r"(?m)^" + re.escape(name) + r"==", "removed==", text), rules)

    def test_missing_hash_rejected(self):
        with self.assertRaises(ValueError):
            validate("setuptools==84.2.1 \\\n", {"setuptools": ()})

    def test_missing_marker_rejected(self):
        with self.assertRaises(ValueError):
            validate("colorama==0.4.6 \\\n    --hash=sha256:" + "a" * 64 + "\n",
                     {"colorama": ("sys_platform == 'win32'",)})


if __name__ == "__main__":
    unittest.main()

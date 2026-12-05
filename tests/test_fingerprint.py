"""Tests for allow entries by fingerprint of the exact value. Fake secrets only, built at runtime."""
import os
import re
import stat
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_secret_guard import A, MUST_BLOCK, SCANNER, Repo  # noqa: E402

FP = re.compile(r"fp:([0-9a-f]{16})\b")
OTHER = "Zy9xW8vU7tS6rQ5pO4nM3lK2jI1h"


def github(value):
    return "gh" + "p_" + value + "12345678\n"


class FingerprintTest(Repo):
    def allow(self, text):
        path = self.root / ".git/info/secret-guard-allow"
        path.parent.mkdir(exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def stage(self, name, text):
        self.write(name, text)
        self.git("add", "-A")

    def fp_of(self, name="a.txt", text=None):
        self.stage(name, text or github(A))
        code, out = self.scan("--staged")
        self.assertEqual(code, 3, out)
        return FP.search(out).group(0)

    def test_output_has_fingerprint_and_no_value(self):
        self.stage("a.txt", github(A))
        code, out = self.scan("--staged")
        self.assertEqual(code, 3)
        self.assertRegex(out, r"a\.txt:1  \[github-token\]  fp:[0-9a-f]{16}\n")
        self.assertNotIn(A, out)
        key = (self.root / ".git/info/secret-guard-key").read_text().strip()
        self.assertNotIn(key, out)

    def test_same_value_same_fingerprint_other_value_other(self):
        first = self.fp_of()
        self.stage("b.txt", github(A))
        self.assertIn(first, self.scan("--staged")[1])
        self.git("reset", "-q", "--hard")
        self.assertNotEqual(first, self.fp_of("c.txt", github(OTHER)))

    def test_fp_entry_allows_that_value_anywhere(self):
        fp = self.fp_of()
        self.allow(f"{fp} | fake value for tests\n")
        self.assertEqual(self.scan("--staged")[0], 0)
        self.stage("sub/b.txt", github(A))
        self.assertEqual(self.scan("--staged")[0], 0)

    def test_other_secret_in_the_same_file_is_still_blocked(self):
        fp = self.fp_of()
        self.allow(f"{fp} | fake value for tests\n")
        self.stage("a.txt", github(A) + github(OTHER))
        code, out = self.scan("--staged")
        self.assertEqual(code, 3, out)
        self.assertEqual(out.count("[github-token]"), 1)
        self.assertNotIn(fp, out)

    def test_old_form_still_works(self):
        self.allow("a.txt | github-token | fake value for tests\n")
        self.stage("a.txt", github(A) + github(OTHER))
        self.assertEqual(self.scan("--staged")[0], 0)

    def test_malformed_fp_line_is_skipped_with_a_warning(self):
        fp = self.fp_of()
        for bad in (f"{fp[:-1]} | reason\n", f"{fp}\n", f"{fp} |\n", f"{fp.upper()} | reason\n"):
            with self.subTest(bad):
                self.allow(bad)
                code, out = self.scan("--staged")
                self.assertEqual(code, 3, out)
                self.assertIn("ignored", out)

    def test_name_only_findings_use_the_path(self):
        self.stage("prod.env", "x\n")
        code, out = self.scan("--staged")
        self.assertEqual(code, 3)
        fp = FP.search(out).group(0)
        self.allow(f"{fp} | fake value for tests\n")
        self.assertEqual(self.scan("--staged")[0], 0)
        self.stage("other.env", "x\n")
        self.assertEqual(self.scan("--staged")[0], 3)

    def test_every_rule_prints_a_fingerprint(self):
        for name, (path, text, hidden) in MUST_BLOCK.items():
            with self.subTest(name):
                self.write(path, text)
                self.git("add", "-A", "-f")
                code, out = self.scan("--staged")
                self.assertEqual(code, 3, out)
                self.assertRegex(out, r"\[[a-z-]+\]  fp:[0-9a-f]{16}\n")
                self.assertNotIn(hidden, out)
                self.git("reset", "-q", "--hard")

    def test_hint_mentions_fingerprint_first(self):
        self.stage("a.txt", github(A))
        out = self.scan("--staged")[1]
        hint = out[out.index("False positive"):]
        self.assertLess(hint.index("fp:"), hint.index("<path>"))

    @unittest.skipIf(os.name == "nt", "POSIX modes")
    def test_key_mode_and_shared_by_worktrees(self):
        fp = self.fp_of()
        key = self.root / ".git/info/secret-guard-key"
        self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)
        self.assertRegex(key.read_text().strip(), r"^[0-9a-f]{64}$")
        tree = self.root / "wt"
        self.git("worktree", "add", "-q", str(tree), "-b", "task")
        (tree / "a.txt").write_text(github(A))
        subprocess.run(["git", "add", "a.txt"], cwd=tree, env=self.env, check=True)
        result = subprocess.run([sys.executable, str(SCANNER), "--staged"], cwd=tree, env=self.env,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 3)
        self.assertIn(fp, result.stdout)
        self.assertFalse((tree / ".git").is_dir())  # a linked worktree has no key of its own

    @unittest.skipIf(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), "needs a non-root POSIX user")
    def test_read_only_git_dir_omits_fingerprints(self):
        info = self.root / ".git/info"
        self.stage("a.txt", github(A))
        self.allow("fp:0123456789abcdef | fake value for tests\n")
        info.chmod(0o500)
        try:
            code, out = self.scan("--staged")
        finally:
            info.chmod(0o700)
        self.assertEqual(code, 3, out)
        self.assertIn("[github-token]", out)
        self.assertNotIn("fp:0123", out.split("False positive")[0])
        self.assertNotRegex(out.split("secret-guard:")[0], r"fp:")
        self.assertNotIn("Traceback", out)
        self.assertFalse((info / "secret-guard-key").exists())

    def test_unreadable_key_file_content_is_not_overwritten(self):
        key = self.root / ".git/info/secret-guard-key"
        key.parent.mkdir(exist_ok=True)
        key.write_text("garbage\n")
        self.stage("a.txt", github(A))
        code, out = self.scan("--staged")
        self.assertEqual(code, 3, out)
        self.assertNotRegex(out.split("secret-guard:")[0], r"fp:")
        self.assertEqual(key.read_text(), "garbage\n")



class OneValueNeverSilencesAnother(Repo):
    def test_two_secrets_of_one_rule_on_one_line(self):
        first = "gh" + "p_" + A + "11111111"
        second = "gh" + "p_" + A + "22222222"
        self.write("a.txt", f"{first} {second}\n")
        self.git("add", "-A")
        code, out = self.scan("--staged")
        self.assertEqual(code, 3)
        fps = sorted(set(re.findall(r"fp:[0-9a-f]{16}", out)))
        self.assertEqual(len(fps), 2, out)
        allow = self.root / ".git/info/secret-guard-allow"
        allow.write_text(f"{fps[0]} | fake value for tests\n")
        code, out = self.scan("--staged")
        self.assertEqual(code, 3, "allowing one value must not silence the other")
        allow.write_text(f"{fps[0]} | fake\n{fps[1]} | fake\n")
        self.assertEqual(self.scan("--staged")[0], 0)

if __name__ == "__main__":
    unittest.main()

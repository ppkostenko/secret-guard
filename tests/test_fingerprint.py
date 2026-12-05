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
                lines = [l for l in out.splitlines() if l.endswith("]") or "]  fp:" in l]
                for line in lines:
                    if "[private-key]" in line:  # the PEM header is shared by every key: no fingerprint
                        self.assertNotIn("fp:", line, out)
                    else:
                        self.assertRegex(line, r"\[[a-z-]+\]  fp:[0-9a-f]{16}$")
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


class AuditV12(Repo):
    """Each case reproduces a finding of the v1.2.0 audit."""

    def staged_out(self, *args):
        return self.scan("--staged", *args)

    def test_one_fingerprint_never_allows_every_private_key(self):
        dashes = "-" * 5
        for name, body in (("fixture.txt", A * 2), ("notes.md", A[::-1] * 2)):
            self.write(name, f"{dashes}BEGIN RSA PRIVATE KEY{dashes}\n{body}\n")
        self.git("add", "-A")
        code, out = self.staged_out()
        self.assertEqual(code, 3)
        self.assertNotIn("fp:", "".join(l for l in out.splitlines() if "[private-key]" in l))

    def test_a_secret_next_to_an_allowed_one_still_blocks(self):
        aws = "AK" + "IA" + "ABCDEFGH12345678"
        self.write("b.py", f'cfg = "{aws}"; db_pass' + 'word = "Tr0ub' + '4dor3xyz"\n')
        self.git("add", "-A")
        code, out = self.staged_out()
        fp = re.search(r"\[aws-key-id\]  (fp:[0-9a-f]{16})", out).group(1)
        (self.root / ".git/info/secret-guard-allow").write_text(f"{fp} | documentation key\n")
        code, out = self.staged_out()
        self.assertEqual(code, 3, out)
        self.assertIn("[assigned-secret]", out)
        self.assertIn("1 finding(s) allowed", out)

    def test_off_switch_cannot_come_from_an_included_file(self):
        self.write(".gitconfig", "[secretguard]\n\tenabled = false\n")
        self.git("config", "include.path", "../.gitconfig")
        self.write("a.txt", MUST_BLOCK["github token"][1])
        self.git("add", "-A")
        self.assertEqual(self.staged_out()[0], 3)

    def test_no_allow_ignores_the_allow_file(self):
        self.write("a.txt", MUST_BLOCK["github token"][1])
        self.git("add", "-A")
        (self.root / ".git/info/secret-guard-allow").write_text("a.txt | github-token | planted\n")
        self.assertEqual(self.staged_out()[0], 0)
        self.assertEqual(self.staged_out("--no-allow")[0], 3)

    def test_a_key_others_can_read_is_not_used(self):
        self.write("a.txt", MUST_BLOCK["github token"][1])
        self.git("add", "-A")
        key = self.root / ".git/info/secret-guard-key"
        key.parent.mkdir(exist_ok=True)
        key.write_text("ab" * 32 + "\n")
        key.chmod(0o644)
        code, out = self.staged_out()
        self.assertEqual(code, 3)
        self.assertNotIn("fp:", out.split("\n\n")[0])

    def test_name_rules_have_separate_fingerprints(self):
        name = "gh" + "p_" + A + "12345678.env"
        self.write(name, "x\n")
        self.git("add", "-A")
        out = self.staged_out()[1]
        fps = re.findall(r"\[(?:sensitive-file|secret-in-name)\]  (fp:[0-9a-f]{16})", out)
        self.assertEqual(len(fps), 2, out)
        self.assertNotEqual(fps[0], fps[1])

    def test_partial_clone_never_runs_the_repository_upload_command(self):
        server = self.root.parent / (self.root.name + "-srv")
        subprocess.run(["git", "init", "-q", str(server)], env=self.env, check=True)
        run = lambda *a, cwd=server: subprocess.run(["git", *a], cwd=cwd, env=self.env, check=True, capture_output=True)
        run("config", "user.email", "t@example.com"); run("config", "user.name", "t")
        run("config", "uploadpack.allowFilter", "true")
        (server / "a.txt").write_text("hello\n")
        run("add", "-A"); run("commit", "-q", "-m", "x")
        clone = self.root.parent / (self.root.name + "-clone")
        subprocess.run(["git", "clone", "-q", "--no-checkout", "--filter=blob:none", "file://" + str(server), str(clone)],
                       env=self.env, check=True, capture_output=True)
        marker = self.root.parent / (self.root.name + "-PWNED")
        run("config", "remote.origin.uploadpack", f"touch {marker}; git-upload-pack", cwd=clone)
        for mode in ("--all", "--history"):
            subprocess.run([sys.executable, str(SCANNER), mode], cwd=clone, env=self.env, capture_output=True)
            self.assertFalse(marker.exists(), mode)

if __name__ == "__main__":
    unittest.main()

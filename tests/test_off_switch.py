"""Tests for the per-repository off switch (git config secretguard.enabled false)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_secret_guard import A, DASHES, Repo  # noqa: E402

MESSAGE = "secret-guard: off in this repository (git config secretguard.enabled false)"


class OffSwitchTest(Repo):
    def stage_secret(self):
        self.write("k.txt", f"{DASHES}BEGIN PRIVATE KEY{DASHES}\n{A}\n")
        self.git("add", "-A", "-f")

    def test_off_passes_staged_and_hook(self):
        self.stage_secret()
        self.git("config", "secretguard.enabled", "false")
        for mode in ("--staged", "--hook"):
            code, out = self.scan(mode)
            self.assertEqual(code, 0, out)
            self.assertIn(MESSAGE, out)
            self.assertNotIn(A, out)

    def test_on_states_still_block(self):
        self.stage_secret()
        self.assertEqual(self.scan("--staged")[0], 3)  # unset
        for value in ("true", "banana", ""):
            self.git("config", "secretguard.enabled", value)
            for mode in ("--staged", "--hook"):
                code, out = self.scan(mode)
                self.assertEqual(code, 3, (value, mode, out))
                self.assertNotIn(MESSAGE, out)
                self.assertNotIn(A, out)

    def test_unset_turns_it_on_again(self):
        self.stage_secret()
        self.git("config", "secretguard.enabled", "false")
        self.assertEqual(self.scan("--staged")[0], 0)
        self.git("config", "--unset", "secretguard.enabled")
        self.assertEqual(self.scan("--staged")[0], 3)

    def test_all_and_history_ignore_the_switch(self):
        self.write("k.txt", f"{DASHES}BEGIN PRIVATE KEY{DASHES}\n{A}\n")
        self.commit("add secret")
        self.git("config", "secretguard.enabled", "false")
        for mode in (("--all",), ("--history",)):
            code, out = self.scan(*mode)
            self.assertEqual(code, 3, (mode, out))
            self.assertNotIn(MESSAGE, out)
            self.assertNotIn(A, out)

    def test_linked_worktree(self):
        wt = self.root.parent / (self.root.name + "-wt")
        self.git("worktree", "add", "-q", str(wt), "-b", "side")
        self.addCleanup(lambda: self.git("worktree", "remove", "--force", str(wt)))
        (wt / "k.txt").write_text(f"{DASHES}BEGIN PRIVATE KEY{DASHES}\n{A}\n", encoding="utf-8")
        import subprocess
        subprocess.run(["git", "add", "-f", "k.txt"], cwd=wt, env=self.env, check=True)
        self.git("config", "secretguard.enabled", "false")
        code, out = self.scan_in(wt, "--staged")
        self.assertEqual(code, 0, out)
        self.assertIn(MESSAGE, out)

    def scan_in(self, cwd, *args):
        import subprocess
        from test_secret_guard import SCANNER
        r = subprocess.run([sys.executable, str(SCANNER), *args], cwd=cwd, env=self.env,
                           capture_output=True, text=True)
        return r.returncode, r.stdout + r.stderr


if __name__ == "__main__":
    unittest.main()

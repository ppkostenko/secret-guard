"""A scan must not run anything that the scanned repository's config, attributes or the
environment ask git to run. Each hook below is a script that drops a marker file."""
import os
import stat
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_secret_guard import A, Repo  # noqa: E402

# local config key -> value template ({s} is the marker script)
CONFIG = {
    "core.fsmonitor": "{s}",
    "core.hooksPath": "{d}",
    "core.pager": "{s}",
    "pager.diff": "{s}",
    "core.editor": "{s}",
    "core.askPass": "{s}",
    "core.sshCommand": "{s}",
    "core.gitProxy": "{s}",
    "core.attributesFile": "{d}/attrs",
    "credential.helper": "!{s}",
    "diff.external": "{s}",
    "diff.hook.command": "{s}",
    "diff.hook.textconv": "{s}",
    "filter.hook.clean": "{s}",
    "filter.hook.smudge": "{s}",
    "filter.hook.process": "{s}",
    "filter.hook.required": "true",
    "merge.hook.driver": "{s}",
    "gpg.program": "{s}",
    "uploadpack.packObjectsHook": "{s}",
    "receive.hook": "{s}",
    "alias.diff": "!{s}",
}
ENV_VARS = ["GIT_EXTERNAL_DIFF", "GIT_PAGER", "GIT_ASKPASS", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_PROXY_COMMAND",
            "GIT_EDITOR"]


class Hardening(Repo):
    def setUp(self):
        super().setUp()
        self.marks = self.root.parent / (self.root.name + "-marks")
        self.marks.mkdir()
        self.script = self.marks / "run.sh"
        self.script.write_text('#!/bin/sh\ntouch "' + str(self.marks) + '/fired"\nexit 0\n')
        self.script.chmod(self.script.stat().st_mode | stat.S_IXUSR)
        (self.marks / "attrs").write_text("* filter=hook diff=hook merge=hook\n")
        self.write(".gitattributes", "* filter=hook diff=hook merge=hook text\n")
        self.write("a.txt", "one\n")
        self.commit("attrs")

    def arm(self):
        """Last step of the setup, so that git runs used to build the repo are not hooked."""
        self.git("config", "include.path", str(self.marks / "inc.cfg"))
        (self.marks / "inc.cfg").write_text(f"[core]\n\tfsmonitor = {self.script}\n")
        for key, value in CONFIG.items():
            self.git("config", key, value.format(s=self.script, d=self.marks))
        for var in ENV_VARS:
            self.env[var] = str(self.script)
        self.env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="core.fsmonitor", GIT_CONFIG_VALUE_0=str(self.script))
        self.env["GIT_CONFIG_PARAMETERS"] = f"'core.fsmonitor={self.script}'"

    def env_commit(self):
        saved = self.env
        self.env = {k: v for k, v in saved.items() if k not in ENV_VARS and not k.startswith("GIT_CONFIG_") or k in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM")}
        try:
            self.git("-c", "core.fsmonitor=false", "-c", "filter.hook.required=false", "-c", "filter.hook.process=",
                     "-c", "filter.hook.clean=cat", "-c", "filter.hook.smudge=cat", "commit", "-q", "--no-verify", "-m", "s")
        finally:
            self.env = saved

    def assertQuiet(self, *args, code):
        for mark in self.marks.glob("fired"):
            mark.unlink()
        got, out = self.scan(*args)
        self.assertEqual(got, code, out)
        self.assertFalse((self.marks / "fired").exists(), f"a hook ran during {args}")

    def test_clean_repo_runs_nothing(self):
        self.write("a.txt", "two\n")  # tracked file modified in the worktree: gives fsmonitor work to do
        self.arm()
        self.assertQuiet("--staged", code=0)
        self.assertQuiet("--history", code=0)
        self.assertQuiet("--all", code=0)

    def test_secret_still_found_and_nothing_runs(self):
        self.write("k.py", "x = '" + "AK" + "IA" + "ABCDEFGH12345678'\n")
        self.git("add", "-f", "k.py")
        self.write("a.txt", "two\n")
        self.arm()
        self.assertQuiet("--staged", code=3)
        self.env_commit()
        self.assertQuiet("--history", code=3)
        self.assertQuiet("--all", code=3)


if __name__ == "__main__":
    unittest.main()

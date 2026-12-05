#!/bin/sh
# Install secret_guard as the pre-commit hook of one repository:  sh install.sh /path/to/repo
# Changes nothing when the repository already has a pre-commit hook of its own, uses
# core.hooksPath, or has a symlink where a file would go. Run again to update the copy.
set -eu
unset CDPATH
src=$(cd -- "$(dirname -- "$0")" && pwd)
cd -- "${1:?usage: sh install.sh /path/to/repo}"

refuse() { echo "secret-guard: nothing was changed: $*" >&2; exit 1; }

# With core.hooksPath, git ignores .git/hooks: the hook would never run.
if git config --get core.hooksPath >/dev/null; then refuse "core.hooksPath is set"; fi
hooks=$(git rev-parse --path-format=absolute --git-common-dir)/hooks

hook_text='#!/bin/sh
# Installed by secret_guard/install.sh. Blocks the commit only when a possible secret is found
# (exit 3). Anything else - no python3, a crash, a slow scan - prints a warning and lets the
# commit through, so the hook can never stop work.
scanner="$(git rev-parse --git-common-dir)/hooks/secret_guard.py"
python3 -I "$scanner" --staged
code=$?
if [ "$code" -eq 3 ]; then exit 1; fi
if [ "$code" -ne 0 ]; then
  echo "secret-guard: WARNING: the check did not run (code $code), the commit was NOT checked" >&2
fi
exit 0'

for name in pre-commit secret_guard.py; do
  if [ -L "$hooks/$name" ]; then refuse "$hooks/$name is a symlink"; fi
done
if [ -e "$hooks/pre-commit" ] && [ "$(cat "$hooks/pre-commit")" != "$hook_text" ]; then
  refuse "$hooks/pre-commit already exists and is not ours"
fi
mkdir -p "$hooks"
cp "$src/secret_guard.py" "$hooks/secret_guard.py"
printf '%s\n' "$hook_text" > "$hooks/pre-commit"
chmod +x "$hooks/pre-commit"
echo "secret-guard: installed in $hooks"

# secret-guard

A pre-commit hook that stops secret keys from getting into git.

- **Never shows the key.** It prints the file, the line and the type of key. Hook output ends up in terminals, CI logs and the context of AI coding agents, so the value stays hidden.
- **Never blocks your work by accident.** If the hook itself crashes, hangs for over 60 seconds or can't find Python, the commit goes through with a warning.
- **Fast.** It adds about a tenth of a second to a normal commit.
- **No dependencies.** One Python file (3.9+), standard library only, no network.

```
$ git commit -m "add config"
config.py:1  [stripe-key]

secret-guard: 1 possible secret(s). Values are hidden on purpose.
Real secret: take it out and load it from the environment or a secret manager.
Already pushed: revoke it first. Deleting the line does not remove it from history.
False positive: add '<path> | <rule> | <reason>' to .git/info/secret-guard-allow
```

## Install

macOS or Linux, Python 3.9 or newer.

```bash
git clone https://github.com/ppkostenko/secret-guard.git ~/secret-guard
```

```bash
sh ~/secret-guard/install.sh /path/to/your/repo
```

That's it: every commit in that repository is now checked. The hook lives in `.git/hooks`, so it is never committed and nothing changes for your teammates.

### With the pre-commit framework

If the repository already uses [pre-commit](https://pre-commit.com) 3.2 or newer, add this to `.pre-commit-config.yaml` instead:

```yaml
  - repo: https://github.com/ppkostenko/secret-guard
    rev: v1.1.0
    hooks:
      - id: secret-guard
```

`.pre-commit-config.yaml` is committed, so this turns the hook on for everyone who uses pre-commit in that repository. `pre-commit autoupdate` moves it to the latest release. It checks what is staged. In CI, `pre-commit run --all-files` stages nothing, so this hook has nothing to check there: use `secret_guard.py --history <base>` for CI instead. If python3 is missing, the framework itself stops the commit with an error. The hook lives in `install.sh` changes nothing and tells you why if the repository already has its own pre-commit hook, uses `core.hooksPath`, or has a symlink where a hook would go. Read the script before you run it: it is 39 lines.

To update, pull and install again:

```bash
git -C ~/secret-guard pull && sh ~/secret-guard/install.sh /path/to/your/repo
```

## What it catches: 39 rules

**Formats that are a secret whatever the variable is called**

| Rule | What it finds |
|---|---|
| `private-key` | PEM and OpenSSH private keys, when the key body follows |
| `gcp-key-id` | `private_key_id` in a Google Cloud service account JSON |
| `google-api-key` | Google API keys (`AIza...`) |
| `google-oauth` | Google OAuth client secrets, refresh tokens and access tokens |
| `aws-key-id` | AWS access key IDs (`AKIA...`, `ASIA...`), except AWS's own documentation examples |
| `aws-secret` | AWS secret access keys next to their name |
| `slack-token` | Slack tokens (`xoxb-`, `xoxp-`, `xapp-` and others) |
| `slack-webhook` | Slack webhook URLs |
| `github-token` | GitHub tokens (`ghp_`, `gho_`, `github_pat_` and others) |
| `asana-token` | Asana personal access tokens |
| `stripe-key` | Stripe keys (`sk_live_`, `rk_test_` and others) and webhook secrets (`whsec_`) |
| `sendgrid-key` | SendGrid API keys |
| `payment-key` | PayPal, Adyen and Braintree keys next to their name |
| `meta-token` | Meta access tokens (`EAA...`) |
| `brevo-key` | Brevo keys (`xkeysib-`, `xsmtpsib-`) |
| `ai-api-key` | Anthropic and OpenAI keys (`sk-ant-`, `sk-proj-`, `sk-admin-` and others) |
| `jwt` | JSON Web Tokens |
| `gitlab-token` | GitLab tokens (`glpat-`, `glptt-`, `gldt-`, `glft-` and others) |
| `huggingface-token` | Hugging Face tokens (`hf_`) |
| `npm-token` | npm tokens (`npm_`) |
| `pypi-token` | PyPI and TestPyPI API tokens |
| `digitalocean-token` | DigitalOcean tokens (`dop_v1_`, `doo_v1_`, `dor_v1_`) |
| `telegram-bot-token` | Telegram bot tokens |
| `discord-bot-token` | Discord bot tokens |
| `shopify-token` | Shopify access tokens (`shpat_`, `shpca_`, `shppa_`, `shpss_`) |
| `square-token` | Square access tokens and secrets (`EAAA...`, `sq0atp-`, `sq0csp-`) |
| `hubspot-token` | HubSpot private app tokens (`pat-na1-...`) |
| `mailgun-key` | Mailgun API keys (`key-...`) |
| `azure-storage-key` | Azure Storage account keys in connection strings (`AccountKey=...`) |
| `alibaba-key-id` | Alibaba Cloud AccessKey IDs (`LTAI...`) |
| `tencent-key-id` | Tencent Cloud SecretIds (`AKID...`) |
| `webhook-url` | Microsoft Teams (connectors and Workflows), Zapier and Discord webhook URLs |

**Secrets found by context**

| Rule | Example that is blocked |
|---|---|
| `assigned-secret` | `api_key = "..."`, `password: ...`, `{"access_token": "..."}`, `def f(token: str = "...")`, `os.getenv("X", "...")` |
| `auth-header` | `Authorization: Bearer ...`, `Basic ...`, `Token ...` |
| `cli-secret` | `--token ...`, `--password ...`, `curl -u user:pass`, `docker login -p ...`, `sshpass -p ...`, `kubectl ... --from-literal=key=value`, `_authToken=` in `.npmrc` |
| `url-password` | `postgres://user:password@host/db` |
| `sql-password` | `CREATE USER ... PASSWORD '...'`, `ALTER USER ... IDENTIFIED BY '...'` |
| `sensitive-file` | `.env`, `*.pem`, `*.key`, `id_rsa`, `credentials.json`, `.netrc` and similar files |
| `secret-in-name` | A secret inside a file name. The name is hidden in the report |

**Where simple hooks break, and this one is tested**

- It checks the staged version of a file, the one that goes into the commit, not your working copy.
- A rename counts as a new file, so `git mv config.txt prod.env` is caught.
- Your git config and `.gitattributes` can't hide added lines (`diff.interHunkContext`, `-diff`, external diff tools).
- File names with accents on macOS, UTF-16 files, several assignments on one line, keys after `\n` in JSON or `%3D` in URLs.
- Merges: a line counts as new only if no parent has it, so an old line from another branch won't block your merge.
- Long lines: no regex hangs on a 1 MB line.
- Worktrees and subdirectories.

## What it does not catch

These are deliberate limits. Each one keeps the hook from blocking normal code.

| Not caught | Why |
|---|---|
| Values without digits (`abcdefghijklmnop`) | Real keys almost always mix letters and digits. Plain words would block ordinary code |
| Weak passwords on a local database (`postgres123`, `user:pass123@localhost`) | These are typical docker-compose and test defaults |
| Letters-only passwords in URLs (`airflow:airflow@`) | The same documentation defaults |
| A secret split across lines, base64 blobs | No reliable shape to look for |
| `mysql -p...`, `auth=(...)` in Python, `.pgpass` lines | Not covered yet |
| The `name = value` rule on lines over 5,000 characters | Minified JavaScript is full of `token=...`. Service formats still work on long lines |
| Commit messages | The hook looks at files |
| Commits over about 230 MB | The check doesn't finish in 60 seconds, so the commit goes through with a warning |
| `git commit --no-verify` and commits from other machines | A local hook can always be skipped. For a team, also add a check on the server |

## What this does not protect

The hook keeps secrets out of git. It does not keep them out of an AI agent's context. When an agent reads a `.env` file or the output of a command, that text goes to the model provider, whatever happens to your commits. Protecting that path needs a different tool: one that redacts secrets from what the agent reads, or a local gateway between the agent and the provider.

This is also why the hook never prints a value: its own output is something an agent reads.

## False positives

Add a line to `.git/info/secret-guard-allow` in that repository. The file is local and never committed.

```
<exact path> | <rule> | <reason>
```

For example:

```
docs/setup.md | private-key | example key in the guide
```

A broken line in that file is skipped with a warning. The rest of the guard keeps working.

To skip the hook once: `git commit --no-verify`.

## Scan what is already there

The hook only checks new commits. To check a whole repository:

```bash
python3 -I ~/secret-guard/secret_guard.py --all
```

```bash
python3 -I ~/secret-guard/secret_guard.py --history
```

`--all` checks every tracked file as it is now. `--history` checks every commit on every branch, including a key that was added and later deleted. Deleting a file does not remove the key from history: if a real key was ever pushed, revoke it.

Exit codes: `0` clean, `3` possible secret, anything else means the scan failed. With `--hook`, a failed scan exits `0` with a warning instead.

## Uninstall

Delete `.git/hooks/pre-commit` and `.git/hooks/secret_guard.py` in that repository.

## Tests

```bash
python3 -m unittest tests/test_secret_guard.py
```

45 tests build real git repositories with fake keys. The fake keys are assembled at runtime, so the test file itself contains no secret. Every test checks both sides: the secret is blocked, and no part of it appears in the output.

The repository passes its own scan: `python3 -I secret_guard.py --all` and `--history` find nothing.

## License

MIT

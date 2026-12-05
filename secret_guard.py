#!/usr/bin/env python3
"""secret-guard: a pre-commit hook that stops secrets from getting into git.
Standard library only, no network, reads nothing outside git.

  secret_guard.py --staged          what is about to be committed (the pre-commit hook)
  secret_guard.py --history [BASE]  every commit on every branch, or only those after BASE
  secret_guard.py --all             every tracked file as of HEAD

Exit codes: 0 clean, 3 possible secret, anything else the scan failed. Python itself exits with 1
on a crash and 2 on a usage error, so a finding gets a code of its own: the hook from install.sh
blocks the commit only on 3, and a broken or slow scanner never stops work.

A finding shows the file, the line number and the rule. It never shows the line or the value:
hook output ends up in terminals, logs and the context of coding agents.

False positive: add a line to .git/info/secret-guard-allow (local, never committed):
  fp:<16 hex from the finding line> | <reason>     only that exact value, in any file
  <exact path> | <rule> | <reason>                 that rule in that whole file
"""
import argparse
import hashlib
import hmac
import os
import re
import signal
import subprocess
import sys
import tempfile

ALLOW_FILE = "info/secret-guard-allow"
KEY_FILE = "info/secret-guard-key"
FP_ENTRY = re.compile(r"fp:([0-9a-f]{16})\s*\|\s*(\S.*)", re.S)
FOUND = 3
TIME_LIMIT = 60  # seconds, for --staged only: the hook lets the commit through when the scan takes longer

# --- Rules --------------------------------------------------------------------------------------
# Formats that are a secret whatever the variable is called. The left guards replace \b where
# \b would let a regex retry at every position of a long run of the same characters.
L = r"(?<![0-9A-Za-z_/+])"
TOKEN_RULES = [(name, re.compile(pattern)) for name, pattern in [
    ("private-key", r"-----BEGIN (?:[A-Z0-9]+ ){0,4}PRIVATE KEY(?: BLOCK)?-----(?:(?:\\+n)?\s*[\"'`,]?\s*\+?\s*$|\s{0,3}[A-Za-z0-9+/=]{20,})"),
    ("gcp-key-id", r"private_key_id\\?[\"']?\s{0,3}[:=]\s{0,3}\\?[\"']?[0-9a-f]{40}(?![0-9a-f])"),
    ("google-api-key", L + r"AIza[0-9A-Za-z_-]{35}"),
    ("google-oauth", L + r"(?:GOCSPX-[0-9A-Za-z_-]{20,}|1//0[0-9A-Za-z_-]{25,}|ya29\.[0-9A-Za-z_-]{20,})"),
    ("aws-key-id", L + r"(?:AKIA|ASIA)(?![0-9A-Z]{9}EXAMPLE(?![0-9A-Z]))[0-9A-Z]{16}(?![0-9A-Z])"),
    ("aws-secret", r"(?i:aws_?secret_?(?:access_?)?key)[\"']?\W{1,6}[0-9A-Za-z/+]{40}(?![0-9A-Za-z/+])"),
    ("slack-token", L + r"(?:xox[a-z]-(?=[A-Za-z%-]{0,40}[0-9])[0-9A-Za-z%-]{10,}|xapp-[0-9A-Za-z-]{10,})"),
    ("slack-webhook", r"hooks\.slack\.com/(?:services|workflows|triggers)/[0-9A-Za-z]+/[0-9A-Za-z]+/[0-9A-Za-z]{8,}"),
    ("github-token", L + r"(?:gh[pousr]_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{30,})"),
    ("asana-token", r"(?<![0-9/])[0-9]/[0-9]{10,}(?:/[0-9]{10,})?:[0-9a-f]{32}(?![0-9a-f])"),
    ("stripe-key", L + r"(?:(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}|whsec_[0-9A-Za-z+/=]{16,})"),
    ("sendgrid-key", L + r"SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}"),
    ("payment-key", r"(?<![A-Za-z])(?i:(?:paypal|adyen|braintree)_?(?:api_?|secret_?|private_?|merchant_?|hmac_?)?key)"
                    r"[\"']?\W{1,6}(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9A-Za-z_-]{32,})"),
    ("meta-token", L + r"EAA[0-9A-Za-z]{60,}"),
    ("brevo-key", L + r"x(?:keysib|smtpsib)-[0-9a-f]{32,}"),
    ("ai-api-key", r"(?<![0-9A-Za-z_-])sk-(?:(?:ant|proj|svcacct|admin)-[0-9A-Za-z_-]{20,}|[0-9A-Za-z]{20,})"),
    ("jwt", r"(?<![0-9A-Za-z_-])eyJ[0-9A-Za-z_-]{10,}\.eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}"),
    ("gitlab-token", L + r"gl(?:pat|ptt|dt|rt|cbt|oas|ft|soat|imt|agent)-[0-9A-Za-z_-]{20,}"),
    ("huggingface-token", L + r"hf_[0-9A-Za-z]{34}(?![0-9A-Za-z])"),
    ("npm-token", L + r"npm_[0-9A-Za-z]{36}(?![0-9A-Za-z])"),
    ("pypi-token", L + r"pypi-(?:AgEIcHlwaS5vcmc|AgENdGVzdC5weXBpLm9yZw)[0-9A-Za-z_-]{50,}"),
    ("digitalocean-token", L + r"do[opr]_v1_[0-9a-f]{64}(?![0-9a-f])"),
    ("telegram-bot-token", r"(?<![0-9A-Za-z_])[0-9]{8,11}:AA[0-9A-Za-z_-]{33}(?![0-9A-Za-z_-])"),
    ("discord-bot-token", r"(?<![0-9A-Za-z_./+-])[MNO][0-9A-Za-z_-]{23,25}\.[0-9A-Za-z_-]{6}\.[0-9A-Za-z_-]{27,38}(?![0-9A-Za-z_-])"),
    ("shopify-token", L + r"shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}(?![0-9a-fA-F])"),
    ("square-token", L + r"(?:sq0(?:atp-[0-9A-Za-z_-]{22}|csp-[0-9A-Za-z_-]{43})|EAAA[0-9A-Za-z_-]{60})(?![0-9A-Za-z_-])"),
    ("hubspot-token", L + r"pat-(?:na|eu|ap)[0-9]-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![0-9a-f])"),
    ("mailgun-key", L + r"key-[0-9a-f]{32}(?![0-9a-f])"),
    ("azure-storage-key", r"AccountKey=[0-9A-Za-z+/]{86}=="),
    ("alibaba-key-id", L + r"LTAI(?=[0-9A-Za-z]{0,19}[0-9])[0-9A-Za-z]{12,20}(?![0-9A-Za-z])"),
    ("tencent-key-id", L + r"AKID(?=[0-9A-Za-z]{0,39}[0-9])[0-9A-Za-z]{13,40}(?![0-9A-Za-z])"),
    ("webhook-url", r"(?:\.webhook\.office\.com/webhookb2/[^\s\"'<>]{20,}|outlook\.office(?:365)?\.com/webhook/[^\s\"'<>]{20,}|"
                    r"logic\.azure\.com[:/][^\s\"'<>]{0,300}?/workflows/[^\s\"'<>]{0,300}?[?&]sig=[0-9A-Za-z_%-]{20,}|"
                    r"hooks\.zapier\.com/hooks/catch/[0-9]+/[0-9A-Za-z]{4,}|"
                    r"discord(?:app)?\.com/api/webhooks/[0-9]{5,}/[0-9A-Za-z_-]{20,})"),
]]
# Text inside JSON, notebooks and URLs: \n or %3D glued to a token would hide where it starts.
ESCAPES = re.compile(r"\\+[nrt]|%(?:3[ADad]|2[02Cc]|26)")

BEARER = re.compile(r"(?<![A-Za-z])(?:Bearer|Basic|(?-i:Token))[ \t]{1,4}([0-9A-Za-z._~+/=-]{20,})", re.I)
CLI_TOKEN = re.compile(r"--(?:token|password|api-key|secret|access-token)[ =]{1,3}[\"']?([^\s\"']{12,})", re.I)
# Passwords on a command line: curl -u user:pass, wget --password, docker login -p, sshpass -p,
# kubectl create secret --from-literal=key=value, and npm's _authToken / _password lines.
CLI_PASSWORD = re.compile(
    r"(?:\bcurl\b[^\n]{0,200}?(?:(?<![\w-])-u\s{0,3}|--(?:proxy-)?user[ =]{1,3})[\"']?[^\s:\"'@]{1,64}:([^\s\"'@]{6,200})"
    r"|\bwget\b[^\n]{0,200}?--(?:http-|ftp-|proxy-)?password[ =]{1,3}[\"']?([^\s\"']{6,200})"
    r"|\b(?:docker|podman|helm)\b[^\n]{0,60}?\blogin\b[^\n]{0,200}?(?<![\w-])(?:-p|--password)[ =]{1,3}[\"']?([^\s\"'-][^\s\"']{5,199})"
    r"|\bsshpass\s{1,3}-p\s{0,3}[\"']?([^\s\"']{6,200})"
    r"|\bcreate\s{1,3}secret\b[^\n]{0,200}?--from-literal[ =]{1,3}[\"']?[\w.-]{1,64}=([^\s\"']{6,200})"
    r"|(?:^\s{0,8}|(?<=:))_(?:authToken|auth|password)\s{0,3}=\s{0,3}[\"']?([^\s\"']{8,400}))")
URL_PASSWORD = re.compile(r"://[^\s/:@\"'<>]{0,200}:([^\s/@\"'<>]{4,200})@([^\s/:?\"'<>]{0,100})")
# Passwords set in SQL: CREATE USER ... PASSWORD '...', ALTER USER ... IDENTIFIED BY '...'.
SQL_PASSWORD = re.compile(r"(?<![A-Za-z_])(?:PASSWORD|IDENTIFIED\s{1,3}BY)\s{1,3}'([^'\s]{6,200})'", re.I)
# Hosts of a local or docker-compose database, where user:password are dev defaults.
LOCAL_HOST = re.compile(r"^(?:localhost|127\.0\.0\.1|db|postgres|mysql|redis|host\.docker\.internal)$", re.I)

# A name that holds a secret, then a separator. The value is parsed separately after it.
KEY = (r"(?P<key>secret(?:key)?|passw(?:or)?d|passphrase|pwd|(?<![A-Za-z])pass|(?-i:(?<=[a-z])Pass)|token|"
       r"api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key|signing[_-]?key|encryption[_-]?key|"
       r"credential)(?-i:(?![a-jl-rt-z]))s?")
TAIL = r"(?P<tail>[_-][0-9A-Za-z_-]{0,60}|(?-i:[A-Z])[0-9A-Za-z_]{0,60}|[0-9]{0,6})"
ANNOTATION = (r"(?:\s{0,3}:\s{0,3}(?:typing\.)?(?:(?:Final|ClassVar|Optional)\[)?(?:str|string|SecretStr)\]?"
              r"(?:\s{0,3}\|\s{0,3}None)?(?=\s{0,3}=))?")
ASSIGN = re.compile(KEY + TAIL + r"\\?[\"']?\]?" + ANNOTATION + r"\s{0,3}(?::=|=>|={1,3}|:)\s{0,3}", re.I)
NOT_SECRET_NAME = re.compile(
    r"(?:^|[_-])(?:id|ids|name|path|file|dir|url|uri|ref|version|type|count|limit|expir\w*|at|in|column|"
    r"field|var|env|length|len|size|header|hash|hashes|endpoint|host|server|prefix|arn|scope|sha[0-9]*|"
    r"page)$|(?-i:(?:Id|Name|Path|File|Url|Uri|Version|Type|"
    r"Count|Limit|Length|Header|Hash)$)", re.I)
QUOTED = re.compile(r"[rbfuRBFU]{0,2}(\"\"\"|'''|[\"'`])(.{0,400}?)\1")
LOOKUP = re.compile(r"(?:getenv|environ\.get|env\.get|env_var|setdefault)\(\s{0,3}([\"'])[^\"']{0,200}\1\s{0,3},\s{0,3}([\"'])([^\"']{0,400})\2")
FALLBACK = re.compile(r"(?:(?<![A-Za-z])or|\|\||\?\?)\s{0,3}([\"'`])([^\"'`]{8,400})\1")
PLACEHOLDER = re.compile(
    r"your[_-]|[_-]here(?![A-Za-z])|example|placeholder|change[_-]?me|replace[_-]?me|redacted|dummy|"
    r"x{6,}|\*{3,}|\.{3}|<[A-Za-z][\w -]{0,40}>|^(?:test|fake|none|null|true|false|undefined)$|^\$[0-9]", re.I)
REFERENCE = re.compile(
    r"^\$[A-Za-z_({]|^%[A-Za-z_(]|\$\{|\{\{|^\{[A-Za-z_][\w.\[\]]*\}$|^projects/[^/]+/secrets/|^op://|"
    r"^(?:https?|gs)://[^@]*$|^[./~][\w./-]*/|^[\w./~-]+\.(?:json|pem|key|txt|env|ya?ml)$")
# Names, not values: snake_case or kebab-case words with short numbers (next_token123,
# bq-db-password-v3, prod-scope-2024a), a.column, a dev default like postgres123, a UUID.
# Pure hex is NOT exempt: TikTok and many other tokens are 32-64 hex characters. Git shas and
# hashes are recognised by their names instead (commit_token, token_sha256: NOT_SECRET_*).
IDENTIFIER = re.compile(
    r"^[a-z]+[0-9]{0,4}(?:[_-](?:[a-z]+[0-9]{0,4}|v?[0-9]{1,4}[a-z]?))*$|^[a-z][a-z0-9_]{0,9}\.[a-z_][a-z0-9_]*$|"
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$|^arn:")
# Tokens that identify something rather than grant access.
NOT_SECRET_TOKEN = re.compile(r"(?:app|event|idempotency|commit|page|next|nextpage|continuation|request|trace|"
                              r"run|model|sync|cursor|max|num|total|csrf|xsrf)[_-]?$", re.I)
STRONG = re.compile(r"(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9])")
MAX_ASSIGN_LINE = 5000  # minified JS is full of token=...; longer lines get only the format rules

SAFE_ENV = re.compile(r"\.(?:example|sample|template|dist)$")
FILE_RULE = re.compile(
    r"(?:^|/)(?:\.env(?:\..+)?|\.envrc|[^/]+\.env(?:\.(?:local|prod|production|stage|dev|test))?|"
    r"id_(?:rsa|dsa|ecdsa|ed25519)|[^/]+\.(?:pem|key|p12|pfx|jks|keystore|ppk)|"
    r"credentials\.json|client_secret[^/]*\.json|service[_-]?account[^/]*\.json|\.netrc|\.pypirc|\.pgpass)$",
    re.I | re.S)


def looks_random(value):
    """Letters and digits mixed: a key, not a word or a number."""
    return bool(re.search(r"[A-Za-z]", value) and re.search(r"[0-9]", value))


def is_literal(value):
    return not (PLACEHOLDER.search(value) or REFERENCE.search(value))


def parse_value(rest):
    """(value, quoted) right after a separator."""
    lookup = LOOKUP.search(rest[:300])
    if lookup:
        return lookup.group(3), True
    found = QUOTED.match(rest)
    if found:
        return found.group(2), True
    if rest[:1] in "\"'`":  # a string that continues on the next line
        return re.split(r"[\s,;\"'`]", rest[1:], maxsplit=1)[0], True
    fallback = FALLBACK.search(rest[:300])
    if fallback:
        return fallback.group(2), True
    # Stop at the quote or bracket that closes an enclosing string, as in a DSN inside quotes,
    # and drop a trailing \n that belongs to the string around the config line.
    value = re.split(r"[\s,;\"'`)]", rest, maxsplit=1)[0]
    return re.sub(r"(?:\\[nrt])+$", "", value), False


def assigned_secret(line):
    """Every secret value assigned to a secret-looking name on the line."""
    values = []
    for match in ASSIGN.finditer(line):
        if NOT_SECRET_NAME.search(match.group("tail") or ""):
            continue
        # Adjust app and event tokens identify an app; they are in every build of it.
        if (match.group("key").lower() == "token"
                and NOT_SECRET_TOKEN.search(line[max(0, match.start() - 14):match.start()])):
            continue
        password_name = bool(re.match(r"pass|pwd", match.group("key"), re.I))
        value, quoted = parse_value(line[match.end():match.end() + 1000])
        if not value or not is_literal(value) or " " in value:
            continue
        # A quoted single word with digits ("shortpw12") stays suspect; names with separators do not.
        if IDENTIFIER.match(value) and (not quoted or not re.fullmatch(r"[a-z]+[0-9]{0,4}", value)):
            continue
        if quoted and "{" in value and "}" in value:  # an f-string or template
            continue
        if quoted and len(value) >= (8 if password_name else 16) and looks_random(value):
            values.append(value)
            continue
        # Unquoted code such as obj.attr, call() or items[0] is an expression, not a value.
        if not quoted and not re.search(r"[()\[\]{}]", value) and looks_random(value):
            # 8 is enough for a password with upper, lower and digits, as in a DSN.
            if len(value) >= (10 if password_name else 12) or (password_name and len(value) >= 8 and STRONG.match(value)):
                values.append(value)
    return values


def url_password(match):
    """user:password@ - except the defaults and examples of docs and docker-compose (letters only)."""
    value = match.group(1)
    if LOCAL_HOST.match(match.group(2)) and not STRONG.match(value):
        return False
    return is_literal(value) and not re.match(r"[{$%<]", value) and not re.fullmatch(r"[A-Za-z_-]{1,12}", value)


def rules_for(line):
    """[(rule, matched secret text)], one entry per distinct value, so each value gets its own
    fingerprint and allowing one value never silences another. The text is for fingerprints only."""
    clean = ESCAPES.sub(" ", line)
    hits = []

    def add(rule, values):
        for value in dict.fromkeys(values):  # distinct, in order
            hits.append((rule, value))

    for name, pattern in TOKEN_RULES:
        add(name, (m.group(0) for m in pattern.finditer(clean) if not PLACEHOLDER.search(m.group(0))))
    add("auth-header", (m.group(1) for m in BEARER.finditer(clean) if is_literal(m.group(1)) and looks_random(m.group(1))))
    cli = [m.group(1) for m in CLI_TOKEN.finditer(clean) if is_literal(m.group(1)) and looks_random(m.group(1))]
    cli += [v for m in CLI_PASSWORD.finditer(clean) for v in m.groups()
            if v and is_literal(v) and looks_random(v) and not re.search(r"[()]|/(?:tcp|udp)$", v)]
    add("cli-secret", cli)
    add("url-password", (m.group(1) for m in URL_PASSWORD.finditer(line) if url_password(m)))
    add("sql-password", (m.group(1) for m in SQL_PASSWORD.finditer(clean) if is_literal(m.group(1)) and looks_random(m.group(1))))
    # Always run, so a value next to another finding is still reported on its own. A value that
    # another rule already reported is not reported twice.
    if len(line) <= MAX_ASSIGN_LINE:
        seen = {value for _, value in hits}
        add("assigned-secret", (v for v in assigned_secret(line)
                                if v not in seen and not any(v in other or other in v for other in seen)))
    return hits


# --- Fingerprints -------------------------------------------------------------------------------
_key = []  # the key is read once per run; [None] when it cannot be had


def fingerprint_key():
    """Random local key from <git common dir>/info/secret-guard-key, created on first use (0600).
    None when it cannot be read or created: fingerprints are then left out."""
    if _key:
        return _key[0]
    key = None
    try:
        path = os.path.join(os.path.abspath(os.fsdecode(git("rev-parse", "--git-common-dir").rstrip(b"\n"))), KEY_FILE)
        if not os.path.exists(path):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            # Write a complete temporary file, then link it into place: a second process either
            # sees no key or a whole key, never an empty file.
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".secret-guard-key-")
            try:
                with os.fdopen(fd, "w") as handle:
                    handle.write(os.urandom(32).hex() + "\n")
                os.chmod(tmp, 0o600)
                try:
                    os.link(tmp, path)
                except FileExistsError:  # another process won the race; use its key
                    pass
            finally:
                os.unlink(tmp)
        info = os.stat(path)
        # A key that someone else owns or can read may be known to them, for example one that came
        # inside a downloaded archive: then fingerprints could be guessed, so do not use it.
        if info.st_mode & 0o077 or (hasattr(os, "getuid") and info.st_uid != os.getuid()):
            raise ValueError("untrusted key file")
        with open(path, encoding="ascii") as handle:
            text = handle.read().strip()
        if re.fullmatch(r"[0-9a-f]{64}", text):
            key = text.encode("ascii")
    except (OSError, ValueError, ScanError):
        key = None
    _key.append(key)
    return key


def fingerprint(value):
    """'fp:' + 16 hex chars of HMAC-SHA256(key, value), or '' when there is no key."""
    key = fingerprint_key()
    if key is None:
        return ""
    return "fp:" + hmac.new(key, value.encode("utf-8", "surrogateescape"), hashlib.sha256).hexdigest()[:16]


# --- Git ----------------------------------------------------------------------------------------
class ScanError(Exception):
    pass


# Settings that change what a diff or a path looks like are pinned, so that no user config,
# attribute or environment variable can hide an added line.
# They also stop anything the scanned repository's own .git/config asks git to run (see ENV below):
# core.fsmonitor ran a command during our calls (git 2.39, ls-files and index refresh), and so did the lazy
# fetch of a partial clone (see protocol.allow below);
# core.hooksPath and --no-pager are belt and braces, since none of our commands runs hooks or a pager.
# filters, textconv, diff.<driver>.command and diff.external only act on worktree or external diffs,
# which DIFF_ARGS already switch off.
# protocol.allow=never: a partial clone fetches missing objects on demand, and that fetch runs
# remote.<name>.uploadpack or core.sshCommand from the repository's own config. With no transport
# allowed, a missing object makes the scan fail instead of running anything.
GIT = ["git", "--no-pager", "--no-replace-objects", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
       "-c", "protocol.allow=never",
       "-c", "core.precomposeunicode=false", "-c", "core.quotepath=true",
       "-c", "diff.orderFile=", "-c", "diff.noprefix=false", "-c", "diff.mnemonicPrefix=false",
       "-c", "diff.relative=false"]
DIFF_ARGS = ["-p", "-U0", "--inter-hunk-context=0", "--no-color", "--no-ext-diff", "--no-textconv",
             "--no-renames", "--text", "--ignore-submodules=all", "--diff-filter=ACMT", "-O/dev/null"]
HUNK = re.compile(rb"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
ENV = {k: v for k, v in os.environ.items()
       if k not in ("GIT_DIFF_OPTS", "GIT_EXTERNAL_DIFF", "GIT_ICASE_PATHSPECS", "GIT_GLOB_PATHSPECS",
                    "GIT_NOGLOB_PATHSPECS", "GIT_LITERAL_PATHSPECS", "GIT_REPLACE_REF_BASE",
                    # config injected through the environment could re-enable core.fsmonitor and friends;
                    # the other variables name programs git would run (pager, editor, ssh, askpass, proxy)
                    "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS", "GIT_PAGER", "GIT_EDITOR", "GIT_SEQUENCE_EDITOR",
                    "GIT_ASKPASS", "SSH_ASKPASS", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_PROXY_COMMAND")
       and not k.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))}
ENV["GIT_NO_LAZY_FETCH"] = "1"  # git 2.44+: never fetch missing objects of a partial clone


def git(*args, ok=(0,)):
    result = subprocess.run(GIT + list(args), capture_output=True, env=ENV)
    if result.returncode not in ok:
        # git's stderr may quote file content, so only the subcommand and the code are reported.
        raise ScanError(f"git {args[0]} failed with code {result.returncode}")
    return result.stdout


def changed_paths(diff):
    """Paths in patch order. A type change prints two sections, so it is listed twice."""
    fields = [os.fsdecode(f) for f in git(*diff, "--name-status", "-z", *DIFF_ARGS[3:]).split(b"\0")[:-1]]
    paths = []
    for status, path in zip(fields[::2], fields[1::2]):
        paths += [path, path] if status == "T" else [path]
    return paths


def scan_diff(diff, where, found):
    """diff: a git diff command up to its revisions. Scans names and added lines."""
    paths = changed_paths(diff)
    for path in set(paths):
        check_name(path, where, found)
    section = -1
    number = removed = added = 0
    for raw in git(*diff, *DIFF_ARGS).split(b"\n"):
        if removed or added:  # inside a hunk, the counts from its header say what each line is
            if raw.startswith(b"+") and added:
                check_line(paths[section], number, raw[1:], where, found)
                number += 1
                added -= 1
            elif raw.startswith(b"-") and removed:
                removed -= 1
            elif raw.startswith(b" "):
                number += 1
                added, removed = max(added - 1, 0), max(removed - 1, 0)
            elif not raw.startswith(b"\\"):
                raise ScanError("unexpected line inside a hunk")
        elif raw.startswith(b"diff --git "):
            section += 1
        elif raw.startswith(b"@@ "):
            hunk = HUNK.match(raw)
            old = re.match(rb"^@@ -\d+(?:,(\d+))?", raw)
            if not hunk or section < 0:
                raise ScanError("unreadable hunk header")
            number = int(hunk.group(1))
            added = int(hunk.group(2)) if hunk.group(2) is not None else 1
            removed = int(old.group(1)) if old.group(1) is not None else 1
    if section + 1 != len(paths):
        raise ScanError("the patch and the list of changed files disagree")


# The private-key rule matches the PEM header line, which is the same for every key of a type,
# so a fingerprint would allow every such key. These findings get no fingerprint: allow them by path.
NO_FINGERPRINT = {"private-key"}


def check_name(path, where, found):
    # The rule is part of the fingerprinted value, so allowing one never allows the other.
    if FILE_RULE.search(path) and not SAFE_ENV.search(path):
        found.add((where, path, 0, "sensitive-file", fingerprint("sensitive-file\0" + path)))
    if rules_for(path):
        found.add((where, path, 0, "secret-in-name", fingerprint("secret-in-name\0" + path)))


def check_line(path, number, raw, where, found):
    # Dropping NUL bytes turns UTF-16 text with Latin characters into readable ASCII.
    line = raw.replace(b"\0", b"").decode("utf-8", "replace")
    for rule, value in rules_for(line):
        found.add((where, path, number, rule, "" if rule in NO_FINGERPRINT else fingerprint(value)))


def scan_staged(found):
    scan_diff(["diff", "--cached"], "", found)
    # While merging, a line is new only if no parent has it: lines that come from the other
    # branch were checked when they were committed there.
    merge_heads = git("rev-parse", "-q", "--verify", "MERGE_HEAD", ok=(0, 1)).split()
    for head in merge_heads:
        other = set()
        scan_diff(["diff", "--cached", head.decode()], "", other)
        found &= other


def scan_history(base, found):
    if git("rev-parse", "--is-shallow-repository").strip() == b"true":
        raise ScanError("shallow clone: older commits are missing, run git fetch --unshallow")
    if base:
        base = git("rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}").decode().strip()
        revisions = ["HEAD", "--not", base]
    else:
        revisions = ["--all"]
    commits = git("rev-list", "--parents", *revisions).decode().splitlines()
    if not commits:
        raise ScanError("no commits to scan")
    for line in commits:
        commit, *parents = line.split()
        if len(parents) < 2:
            scan_diff(["diff-tree", "-r", "--root", "--no-commit-id", commit], commit[:10], found)
            continue
        per_parent = []
        for parent in parents:
            hits = set()
            scan_diff(["diff-tree", "-r", parent, commit], commit[:10], hits)
            per_parent.append(hits)
        found |= set.intersection(*per_parent)


def scan_all(found):
    entries = [e for e in git("ls-tree", "-r", "-z", "--full-tree", "HEAD").split(b"\0") if e]
    blobs = []
    for entry in entries:
        meta, raw_path = entry.split(b"\t", 1)
        _, kind, sha = meta.decode().split()
        if kind == "blob":
            path = os.fsdecode(raw_path)
            check_name(path, "", found)
            blobs.append((path, sha))
    # One git process for all contents instead of one per file.
    batch = subprocess.run(GIT + ["cat-file", "--batch"], input="".join(f"{sha}\n" for _, sha in blobs).encode(),
                           capture_output=True, env=ENV)
    if batch.returncode:
        raise ScanError("git cat-file failed")
    data, at = batch.stdout, 0
    for path, sha in blobs:
        end = data.index(b"\n", at)
        size = int(data[at:end].split()[2])
        content = data[end + 1:end + 1 + size]
        at = end + 2 + size
        for number, raw in enumerate(content.split(b"\n"), 1):
            check_line(path, number, raw, "", found)


def load_allow():
    """(set of (path, rule), set of 'fp:...' strings)."""
    path = os.path.join(os.fsdecode(git("rev-parse", "--git-common-dir").rstrip(b"\n")), ALLOW_FILE)
    if not os.path.exists(path):
        return set(), set()
    allowed, values = set(), set()
    with open(path, encoding="utf-8-sig") as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            entry = FP_ENTRY.fullmatch(line.strip())
            if entry:
                values.add("fp:" + entry.group(1))
                continue
            parts = [part.strip() for part in line.rsplit("|", 2)]
            if len(parts) != 3 or not all(parts):
                print(f"secret-guard: .git/{ALLOW_FILE}:{number} ignored, expected "
                      "'fp:<16 hex> | <reason>' or '<path> | <rule> | <reason>'", file=sys.stderr)
                continue
            allowed.add((parts[0], parts[1]))
    return allowed, values


def show(path):
    if rules_for(path) or ASSIGN.search(path):
        return "<file name hidden: it may hold a secret>"
    return path if path.isprintable() else ascii(path)


def main():
    parser = argparse.ArgumentParser(description="Stop secrets from getting into git.", allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--staged", action="store_true")
    mode.add_argument("--hook", action="store_true", help="--staged for a hook runner: only a finding fails")
    mode.add_argument("--history", nargs="?", const="", metavar="BASE")
    mode.add_argument("--all", action="store_true")
    parser.add_argument("--no-allow", action="store_true",
                        help="ignore .git/info/secret-guard-allow, for example in a repository you downloaded")
    parser.add_argument("--time-limit", type=int, help=f"seconds, 0 for none (default: {TIME_LIMIT} for --staged, none otherwise)")
    args = parser.parse_args()
    args.staged = args.staged or args.hook
    if args.time_limit is None:
        args.time_limit = TIME_LIMIT if args.staged else 0

    if args.time_limit and hasattr(signal, "SIGALRM"):
        def too_slow(*_):
            raise ScanError(f"the scan took longer than {args.time_limit} s")
        signal.signal(signal.SIGALRM, too_slow)
        signal.alarm(args.time_limit)

    # Paths printed by git are relative to the top directory, so run from there.
    os.chdir(os.fsdecode(git("rev-parse", "--show-toplevel").rstrip(b"\n")))
    # Read from .git/config only, never through include.path: a committed file that a project asks
    # people to include must not be able to turn the check off.
    switch = ("config", "--local", "--no-includes")
    if (args.staged and git(*switch, "--bool", "--get", "secretguard.enabled", ok=(0, 1, 128)).strip() == b"false"
            and git(*switch, "--get", "secretguard.enabled", ok=(0, 1, 128)).strip()):  # an empty value is not explicit
        print("secret-guard: off in this repository (git config secretguard.enabled false)", file=sys.stderr)
        return 0  # only an explicit false; unset, true or an invalid value (code 128) keep the scan on
    allowed, allowed_values = (set(), set()) if args.no_allow else load_allow()
    found = set()
    if args.staged:
        scan_staged(found)
    elif args.history is not None:
        scan_history(args.history, found)
    else:
        scan_all(found)
    if hasattr(signal, "SIGALRM"):
        signal.alarm(0)

    findings = sorted(f for f in found if (f[1], f[3]) not in allowed and not (f[4] and f[4] in allowed_values))
    if len(found) > len(findings):
        print(f"secret-guard: {len(found) - len(findings)} finding(s) allowed by .git/{ALLOW_FILE}"
              " (--no-allow shows them)", file=sys.stderr)
    for where, path, number, rule, fp in findings:
        print(f"{where + ' ' if where else ''}{show(path)}{':' + str(number) if number else ''}  [{rule}]"
              f"{'  ' + fp if fp else ''}")
    if findings:
        print(f"\nsecret-guard: {len(findings)} possible secret(s). Values are hidden on purpose.")
        print("Real secret: take it out and load it from the environment or a secret manager.")
        print("Already pushed: revoke it first. Deleting the line does not remove it from history.")
        if any(f[4] for f in findings):
            print(f"False positive: add 'fp:<16 hex from the line> | <reason>' to .git/{ALLOW_FILE} (that exact value only),")
            print("  or '<path> | <rule> | <reason>' (that rule in the whole file).")
        else:
            print(f"False positive: add '<path> | <rule> | <reason>' to .git/{ALLOW_FILE}")
        return FOUND
    return 0


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except AttributeError:
            pass
    # Under --hook (pre-commit framework and similar runners) every failure of the scan itself
    # lets the commit through with a warning, because those runners block on any non-zero code.
    failed = 0 if "--hook" in sys.argv[1:] else 2
    try:
        code = main()
    except SystemExit as exit_:  # argparse rejected the arguments
        code = None if failed == 0 and exit_.code not in (0, None) else exit_.code
        if code is not None:
            raise
    except ScanError as error:
        print(f"secret-guard: scan failed: {error}", file=sys.stderr)
    except Exception as error:  # A traceback could print the scanned line: show only the type.
        print(f"secret-guard: scan failed: {type(error).__name__}", file=sys.stderr)
    else:
        sys.exit(code)
    if not failed:
        print("secret-guard: WARNING: the check did not run, the commit was NOT checked", file=sys.stderr)
    sys.exit(failed)

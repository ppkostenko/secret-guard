"""Every rule needs at least one positive and one negative example.

A new rule added to TOKEN_RULES (or a new context rule) fails here until it gets both.
Positives come from MUST_BLOCK and BLOCKED_NAMES in test_secret_guard.py (plus EXTRA_POSITIVES
below), and the rule itself must fire on them: rules_for(line) and the check_name logic decide,
not the case names. Fake secrets are assembled from pieces, so this file holds no real-looking
token. Run: python3 -m unittest discover -s tests -v
"""
import importlib.util
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_secret_guard import A, BLOCKED_NAMES, DASHES, HEX, MUST_BLOCK, SCANNER  # noqa: E402

_spec = importlib.util.spec_from_file_location("secret_guard_under_test", SCANNER)
sg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sg)

# Rules that are not in TOKEN_RULES. Keep in step with rules_for() and check_name().
CONTEXT_RULES = ("auth-header", "cli-secret", "url-password", "sql-password", "assigned-secret",
                 "sensitive-file", "secret-in-name")

# Positives for rules that MUST_BLOCK / BLOCKED_NAMES did not cover when this file was written.
# kind "line" is checked with rules_for(); kind "path" with the check_name logic.
EXTRA_POSITIVES = {
    "brevo-key": [("line", "BREVO=x" + "keysib-" + HEX * 2 + "\n")],
    "secret-in-name": [("path", "backup-gh" + "p_" + A + "12345678.txt")],
}

# rule -> near misses: lines (or paths, for the two file rules) that look like the rule's target
# but are not a secret. None of them may fire ANY rule.
NEGATIVES = {
    "private-key": ['grep -q "BEGIN PRIVATE' + ' KEY" server.pem', DASHES + "BEGIN PUBLIC KEY" + DASHES],
    "gcp-key-id": ['"private_key_id": "' + HEX[:8] + '"', 'private_key_id = os.environ["KEY_ID"]'],
    "google-api-key": ["key = 'AI" + "za" + "SyShort'", "AIza" + " is the prefix of Google API keys"],
    "google-oauth": ["GOC" + "SPX-short", "# client secrets start with GOC" + "SPX- in the console"],
    "aws-key-id": ["AK" + "IA" + "IOSFODNN7" + "EXAMPLE", "AK" + "IA" + "SHORT"],
    "aws-secret": ["# aws_secret_access_" + "key must be 40 characters long", "aws_secret_" + "key: ${AWS_SECRET}"],
    "slack-token": ["xo" + "xb-short", "token starts with xo" + "xb- in the docs"],
    "slack-webhook": ["https://hooks.slack" + ".com/services/T0/B0/XXX", "see hooks.slack" + ".com/services in the docs"],
    "github-token": ["gh" + "p_short", "# personal tokens look like gh" + "p_<token>"],
    "asana-token": ["1/" + "1234567890:" + HEX[:8], "ratio 1/" + "1234567890 of 3"],
    "stripe-key": ["sk_" + "live_short", "stripe.api_key = os.environ['STRIPE_" + "SECRET']"],
    "sendgrid-key": ["S" + "G." + "short", "S" + "G.Hello is not a key"],
    "payment-key": ["PAYPAL_" + "KEY=short", "adyen_api_" + "key = settings.ADYEN"],
    "meta-token": ["EA" + "A" + "short", "token begins with EA" + "A and is long"],
    "brevo-key": ["x" + "keysib-abc", "# Brevo keys start with x" + "keysib-"],
    "ai-api-key": ["sk-" + "short", "task-description-for-the-new-release-checklist"],
    "jwt": ["ey" + "J" + "hbGciOiJIUzI1NiJ9", "header ey" + "Jabc.short.x"],
    "gitlab-token": ["gl" + "pat-short", "# gl" + "pat- prefix marks project tokens"],
    "huggingface-token": ["h" + "f_short", "from hf_hub import download"],
    "npm-token": ["n" + "pm_config_registry", "n" + "pm_" + "short"],
    "pypi-token": ["py" + "pi-server run", "py" + "pi-AgEI" + "short"],
    "digitalocean-token": ["do" + "p_v1_" + HEX[:8], "do" + "p_v1_ prefix in docs"],
    "telegram-bot-token": ["bot = Bot('123456789:" + "AAshort')", "id 123456789:" + "AA only"],
    "discord-bot-token": ["client.run('M" + "short.x.y')", "version M1.2.3"],
    "shopify-token": ["sh" + "pat_short", "sh" + "pat_" + HEX[:8]],
    "square-token": ["sq" + "0atp-short", "sq" + "0csp-short"],
    "hubspot-token": ["pa" + "t-na1-short", "pa" + "t-na1-01234567-89ab"],
    "mailgun-key": ["k" + "ey-value", "k" + "ey-" + HEX[:8]],
    "azure-storage-key": ["Account" + "Key=short", "Account" + "Key=${STORAGE_KEY}"],
    "alibaba-key-id": ["LT" + "AI-short", "LT" + "AIabc"],
    "tencent-key-id": ["AK" + "ID-short", "AK" + "IDabc"],
    "webhook-url": ["https://hooks.zapier" + ".com/docs", "https://discord" + ".com/api/docs"],
    "auth-header": ["Authorization: Bearer " + "$ACCESS_VALUE", "Authorization: Bearer <your " + "token>"],
    "cli-secret": ["./run.sh --" + "token $SERVICE_VALUE", "./run.sh --pass" + "word-file /run/secrets/db"],
    "url-password": ["https://user:" + "${DB_VALUE}@example.com/a", "https://user:" + "pass" + "@localhost/a"],
    "sql-password": ["CREATE USER app WITH PASS" + "WORD 'short';", "ALTER USER app IDENTIFIED " + "BY :new_value"],
    "assigned-secret": ["pass" + 'word = os.getenv("DB_VALUE")', "pass" + 'word = "your_password_here"'],
    "sensitive-file": [".env.example", "env.py", "docs/keys.md", "config.sample"],
    "secret-in-name": ["docs/token-rotation.md", "notes/gh" + "p_short.txt"],
}

FILE_RULES = ("sensitive-file", "secret-in-name")


def rule_names(module=sg):
    return [name for name, _ in module.TOKEN_RULES] + list(CONTEXT_RULES)


def fires_on_path(rule, path, module=sg):
    found = set()
    module.check_name(path, "x", found)
    return rule in {entry[3] for entry in found}


def hit_names(hits):
    """rules_for() returns (rule, value) pairs; only the rule names matter here."""
    return {hit[0] if isinstance(hit, tuple) else hit for hit in hits}


def fires_on_line(rule, line, module=sg):
    return rule in hit_names(module.rules_for(line.rstrip("\n")))


def positives(rule, module=sg):
    """Examples that make `rule` fire, found by running the scanner on every known positive."""
    hits = []
    for name, (_, content, _) in MUST_BLOCK.items():
        if any(fires_on_line(rule, line, module) for line in content.splitlines()):
            hits.append("MUST_BLOCK:" + name)
    for path in BLOCKED_NAMES:
        if fires_on_path(rule, path, module):
            hits.append("BLOCKED_NAMES:" + repr(path))
    for kind, text in EXTRA_POSITIVES.get(rule, []):
        check = fires_on_path if kind == "path" else fires_on_line
        if check(rule, text, module):
            hits.append("EXTRA_POSITIVES")
    return hits


def missing_positive(module=sg):
    return [r for r in rule_names(module) if not positives(r, module)]


def missing_negative(module=sg):
    return [r for r in rule_names(module) if not NEGATIVES.get(r)]


def source_rule_names():
    """Rule names written in the scanner source, to catch a context rule missing from CONTEXT_RULES."""
    source = SCANNER.read_text(encoding="utf-8")
    names = set(re.findall(r'hits\.append\("([a-z-]+)"\)', source))
    names |= set(re.findall(r'found\.add\(\(where, path, \d+, "([a-z-]+)"\)\)', source))
    return names


class RuleExamples(unittest.TestCase):
    def test_every_rule_has_a_positive_that_fires(self):
        missing = missing_positive()
        self.assertEqual(missing, [], "rules with no MUST_BLOCK/BLOCKED_NAMES/EXTRA_POSITIVES example "
                                      "that makes the rule fire: " + ", ".join(missing))

    def test_every_rule_has_a_negative(self):
        missing = missing_negative()
        self.assertEqual(missing, [], "rules with no entry in NEGATIVES: " + ", ".join(missing))

    def test_negatives_name_only_known_rules(self):
        unknown = sorted(set(NEGATIVES) - set(rule_names()))
        self.assertEqual(unknown, [], "NEGATIVES has rules that do not exist: " + ", ".join(unknown))

    def test_rule_list_matches_scanner_source(self):
        extra = sorted(source_rule_names() - set(rule_names()))
        self.assertEqual(extra, [], "scanner emits rules missing from CONTEXT_RULES: " + ", ".join(extra))

    def test_no_negative_fires_any_rule(self):
        for rule, examples in NEGATIVES.items():
            for text in examples:
                with self.subTest(rule=rule, example=text if rule not in FILE_RULES else repr(text)):
                    if rule in FILE_RULES:
                        found = set()
                        sg.check_name(text, "x", found)
                        self.assertEqual(found, set(), f"negative for {rule!r} is blocked as {sorted(e[3] for e in found)}")
                    else:
                        hits = hit_names(sg.rules_for(text))
                        self.assertEqual(hits, set(), f"negative for {rule!r} is blocked as {sorted(hits)}")


if __name__ == "__main__":
    unittest.main()

## Rule examples

Every rule needs one positive and one negative example, or the tests fail.

- A rule is a name in `TOKEN_RULES` or one of the context rules (`auth-header`, `cli-secret`, `url-password`, `sql-password`, `assigned-secret`, `sensitive-file`, `secret-in-name`).
- Positive: a `MUST_BLOCK` case or a `BLOCKED_NAMES` entry in `tests/test_secret_guard.py`, or an `EXTRA_POSITIVES` entry in `tests/test_rule_examples.py`. The scanner runs on it, and that exact rule must fire.
- Negative: an entry in `NEGATIVES` in `tests/test_rule_examples.py`. It is a near miss (placeholder, short value, documentation line) that must not trigger any rule.
- Build fake secrets from pieces, so the test file itself passes the scanner and GitHub push protection.
- A new context rule must also be added to `CONTEXT_RULES`. A test compares that tuple with the rule names in `secret_guard.py`.

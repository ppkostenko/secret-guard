"""End-to-end tests for secret_guard.py: real git repositories, fake secrets.

Every fake secret is assembled at runtime, so this file never contains a string the scanner
would report. Run: python3 -m unittest discover -s tests -v
"""
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

SCANNER = Path(__file__).resolve().parents[1] / "secret_guard.py"
A = "Ab3dE6gH1jK4mN7pQ9sT2vW5xY8z"  # 28 mixed characters
HEX = "0123456789abcdef"
DASHES = "-" * 5

# name -> (file name, content, the part that must never be printed)
MUST_BLOCK = {
    "private key": ("k.txt", f"{DASHES}BEGIN PRIVATE KEY{DASHES}\n{A}\n", A),
    "openssh key": ("k.txt", f"{DASHES}BEGIN OPENSSH PRIVATE KEY{DASHES}\n{A}\n", A),
    "gcp json": ("sa.json", '{"private_key": "' + DASHES + "BEGIN PRIVATE KEY" + DASHES + "\\n" + A + '"}\n', A),
    "gcp key id": ("sa.json", '{"private_key_id": "' + HEX * 2 + HEX[:8] + '"}\n', HEX * 2),
    "google api key": ("a.py", "x = f('AI" + "za" + A + "1234567')\n", A),
    "google oauth secret": ("a.py", "x('GOC" + "SPX-" + A + "')\n", A),
    "google refresh token": ("a.py", "x('1/" + "/0" + A + "abcd')\n", A),
    "aws key id": ("a.txt", "AK" + "IA" + "ABCDEFGH12345678\n", "ABCDEFGH12345678"),
    "aws secret": ("a.txt", "AWS_SECRET_ACCESS_" + f"KEY={A}/abc+12\n", A),
    "slack token": ("a.txt", "xo" + "xb-123456789012-" + A + "\n", A),
    "slack webhook": ("a.txt", "https://hooks.slack" + ".com/services/T0ABCDEF1/B0ABCDEF1/" + A + "\n", A),
    "github token": ("a.txt", "gh" + "p_" + A + "12345678\n", A),
    "asana token": ("a.txt", "2/" + "1234567890123456/1234567890123456:" + HEX * 2 + "\n", HEX * 2),
    "stripe live": ("a.txt", "sk_" + "live_" + A + "\n", A),
    "stripe webhook": ("a.txt", "wh" + "sec_" + A + "\n", A),
    "meta token": ("a.txt", "EA" + "A" + A * 3 + "\n", A),
    "anthropic key": ("a.txt", "sk-" + "ant-api03-" + A + "\n", A),
    "openai key": ("a.txt", "sk-" + "proj-" + A + "\n", A),
    "jwt": ("a.txt", "ey" + "J" + A + ".ey" + "J" + A + "." + A + "\n", A),
    "url password": ("a.txt", "postgres" + "://user:" + "Qw7" + "xyzPass" + "@db/prod\n", "xyzPass"),
    "bearer": ("a.txt", "Authorization: " + "Bearer " + A + "\n", A),
    "cli token": ("Makefile", "\t./config.sh --" + "token " + A.upper() + "\n", A.upper()),
    "json style": ("a.json", '{"api_' + 'key": "' + A + '"}\n', A),
    "secret_key_base": ("a.rb", "secret_key_" + f'base = "{A}"\n', A),
    "db pass": ("a.txt", "DB_" + "PASS=Tr0ub" + "4dor3xyz\n", "Tr0ub4dor3xyz"),
    "short password": ("a.py", "pass" + 'word = "shortpw12"\n', "shortpw12"),
    "dots and parens": ("a.py", "pass" + 'word = "abc.def(ghi)9jk"\n', "def(ghi)"),
    "yaml token": ("a.yml", "to" + f"ken: {A}\n", A),
    "camel case": ("a.js", "const api" + f'Key = "{A}";\n', A),
    "python dict": ("a.py", "d['client_" + f"secret'] = '{A}'\n", A),
    "keyword default": ("a.py", "def f(to" + f'ken: str = "{A}"): pass\n', A),
    "env default": ("a.py", "pass" + 'word = os.getenv("DB", "' + A + '")\n', A),
    "second field in json": ("a.json", '{"to' + 'ken_type": "bearer", "access_to' + f'ken": "{A}"}}\n', A),
    "second argument": ("a.py", "connect(pass" + "word=pw, api_" + f'key="{A}")\n', A),
    "camel secretKey": ("a.js", "const secret" + f'Key = "{A}";\n', A),
    "camel tokenValue": ("a.js", "to" + f'kenValue: "{A}",\n', A),
    "camel dbPass": ("a.js", "db" + 'Pass = "Tr0ub' + '4dor3"\n', "Tr0ub4dor3"),
    "triple quotes": ("a.py", "to" + f'ken = """{A}"""\n', A),
    "or default": ("a.py", "to" + f'ken = os.getenv("X") or "{A}"\n', A),
    "js default": ("a.js", "const to" + f'ken = process.env.X || "{A}"\n', A),
    "final annotation": ("a.py", "TO" + f'KEN: Final[str] = "{A}"\n', A),
    "yaml value with padding": ("a.yml", "to" + f"ken: {A}==\n", A),
    "openai admin key": ("a.txt", "sk-" + "admin-" + A + "\n", A),
    "token after literal newline": ("a.ipynb", '"x\\n' + "gh" + "p_" + A + '12345678"\n', A),
    "token after url escape": ("a.txt", "q%3D" + "gh" + "p_" + A + "12345678\n", A),
    "ten character password": ("a.txt", "DB_PASS" + "WORD=Tr0ub4dor3\n", "Tr0ub4dor3"),
    "aws secret like a path": ("a.txt", "aws_secret_access_" + "key = /abc/" + A + "1234567\n", A),
    "paypal uuid": ("a.txt", "PAYPAL_" + "KEY=01234567-89ab-4def-8123-456789abcdef\n", "456789abcdef"),
    "sendgrid key": ("a.txt", "S" + "G." + A[:22] + "." + A + A[:15] + "\n", A[:22]),
    "pem body on the next line": ("k.txt", DASHES + "BEGIN RSA PRIVATE KEY" + DASHES + "\n" + A * 2 + "\n", A),
    "pem with escaped newline": ("sa.json", '"k": "' + DASHES + "BEGIN PRIVATE KEY" + DASHES + "\\n" + A + '"\n', A),
    "real slack token": ("a.py", 'token = "xo' + 'xb-1234567890-' + A + '"\n', A),
    "url password with digits": ("a.txt", "mysql" + "://app:" + "Tr0ub4dor3x" + "@10.0.0.1/prod\n", "Tr0ub4dor3x"),
    "app secret next to app token": ("a.txt", "FB_APP_" + "SECRET=" + HEX * 2 + "\n", HEX * 2),
    "sql create user": ("a.sql", "CREATE USER app WITH PASS" + "WORD 'Xk9mP2vLq7';\n", "Xk9mP2vLq7"),
    "sql identified by": ("a.sql", "ALTER USER app IDENTIFIED " + "BY 'Xk9mP2vLq7';\n", "Xk9mP2vLq7"),
    "dsn password": ("a.py", 'psycopg2.connect("host=db dbname=prod pass' + 'word=Xk9mP2vL")\n', "Xk9mP2vL"),
    "profiles yml": ("profiles.yml", "      pass" + "word: Xk9mP2vLq\n", "Xk9mP2vLq"),
    "token header": ("a.txt", "Authorization: To" + "ken " + HEX * 2 + "\n", HEX * 2),
    "lowercase secretkey": ("a.yml", "secret" + f"key: {A}\n", A),
    "pem concatenated": ("a.js", "const k = '" + DASHES + "BEGIN PRIVATE KEY" + DASHES + "\\n' +\n", DASHES + "\\n"),
    "pem double escaped": ("a.json", '"private_' + 'key": "' + DASHES + "BEGIN PRIVATE KEY" + DASHES + "\\\\nMIIE" + A + '"\n', A),
    "remote url password": ("a.py", 'url = "postgresql://user:pass123' + '@prod-db.example.net/app"\n', "pass123"),
    "gitlab token": ("a.txt", "gl" + "pat-" + A + "\n", A),
    "huggingface token": ("a.txt", "h" + "f_" + A + "abcdef\n", A),
    "npm token": ("a.npmrc", "n" + "pm_" + A + "12345678\n", A),
    "pypi token": ("a.txt", "py" + "pi-AgEIcHlwaS5vcmc" + A * 2 + "\n", A),
    "digitalocean token": ("a.txt", "do" + "p_v1_" + HEX * 4 + "\n", HEX * 4),
    "telegram bot token": ("a.py", "bot = Bot('123456789:A" + "A" + A + "12345')\n", A),
    "discord bot token": ("a.py", "client.run('M" + A[:23] + ".Ab3dE6." + A + "')\n", A),
    "shopify token": ("a.txt", "sh" + "pat_" + HEX * 2 + "\n", HEX * 2),
    "square token": ("a.txt", "sq" + "0atp-" + A[:22] + "\n", A[:22]),
    "teams webhook": ("a.txt", "https://acme.webhook.office" + ".com/webhookb2/" + A + "@x/IncomingWebhook/" + A + "\n", A),
    "zapier webhook": ("a.txt", "https://hooks.zapier" + ".com/hooks/catch/123456/" + A[:10] + "\n", A[:10]),
    "discord webhook": ("a.txt", "https://discord" + ".com/api/webhooks/123456789012/" + A + "\n", A),
    "curl user": ("a.sh", "curl -u admin:" + "Tr0ub4dor3x https://api.example.net\n", "Tr0ub4dor3x"),
    "docker login": ("a.sh", "docker login -u ci -p " + "Tr0ub4dor3x registry.example.net\n", "Tr0ub4dor3x"),
    "sshpass": ("a.sh", "sshpass -p " + "'Tr0ub4dor3x' ssh deploy@10.0.0.5\n", "Tr0ub4dor3x"),
    "kubectl literal": ("a.sh", "kubectl create secret generic db --from-literal=pass" + "word=Tr0ub4dor3x\n", "Tr0ub4dor3x"),
    # The legacy npm token is a UUID. Built from pieces, so GitHub push protection does not see a token here.
    "npmrc auth token": (".npmrc", "//registry.npmjs.org/:_auth" + "Token=" + "-".join(["01234567", "89ab", "4def", "8123", "456789abcdef"]) + "\n", "456789abcdef"),
    "curl user no space": ("a.sh", "curl -uadmin:" + "Tr0ub4dor3x https://api.example.net\n", "Tr0ub4dor3x"),
    "curl proxy user": ("a.sh", "curl --proxy-user admin:" + "Tr0ub4dor3x https://api.example.net\n", "Tr0ub4dor3x"),
    "wget password": ("a.sh", "wget --user=ci --pass" + "word=Tr0ub4dor3x https://files.example.net/a\n", "Tr0ub4dor3x"),
    "gitlab feed token": ("a.txt", "gl" + "ft-" + A + "\n", A),
    "testpypi token": ("a.txt", "py" + "pi-AgENdGVzdC5weXBpLm9yZw" + A * 2 + "\n", A),
    "square eaaa token": ("a.txt", "SQUARE=EA" + "AA" + A * 2 + "1234\n", A),
    "teams workflow": ("a.txt", "https://prod-12.westeurope.logic.azure" + ".com:443/workflows/" + HEX * 2 + "/triggers/manual/paths/invoke?api-version=1&sig=" + A + "\n", A),
    "hubspot token": ("a.txt", "pa" + "t-na1-01234567-89ab-4def-8123-456789abcdef\n", "456789abcdef"),
    "mailgun key": ("a.txt", "MAILGUN=k" + "ey-" + HEX * 2 + "\n", HEX * 2),
    "azure storage key": ("a.txt", "DefaultEndpointsProtocol=https;AccountName=acme;Account" + "Key=" + (A * 4)[:86] + "==;\n", A),
    "alibaba key id": ("a.txt", "LT" + "AI5tAb3dE6gH1jK4mN\n", "5tAb3dE6gH1jK4mN"),
    "tencent key id": ("a.txt", "AK" + "IDAb3dE6gH1jK4mN7pQ9sT2v\n", "Ab3dE6gH1jK4mN7pQ9sT2v"),
    "tiktok access token": ("a.env.txt", "TIKTOK_ACCESS_" + "TOKEN=" + (HEX * 3)[:40] + "\n", (HEX * 3)[:40]),
    "tiktok token quoted": ("a.py", 'access_to' + 'ken = "' + (HEX * 3)[:40] + '"\n', (HEX * 3)[:40]),
    "google ads developer token": ("google-ads.yaml", "developer_" + "token: " + A[:22] + "\n", A[:22]),
    "line starting with ++": ("a.txt", "++ to" + f"ken={A}\n", A),
}

MUST_PASS = {
    "env lookup js": ("a.js", "const password = process.env.PASSWORD;\n"),
    "env lookup py": ("a.py", 'api_key = os.environ["SERVICE_API_KEY"]\n'),
    "getenv": ("a.py", 'token = os.getenv("SERVICE_TOKEN")\n'),
    "call": ("a.py", "password = get_password_from_manager()\n"),
    "variable": ("a.py", "password = input_password_value\n"),
    "shell variable": ("a.sh", 'TOKEN="${SERVICE_TOKEN_VALUE}"\n'),
    "gha secret": ("a.yml", "token: ${{ secrets.DEPLOY_TOKEN_2 }}\n"),
    "jinja": ("a.yml", "password: \"{{ env_var('DBT_PASSWORD1') }}\"\n"),
    "placeholder": ("a.py", 'api_key = "your_api_key_here_1"\n'),
    "angle placeholder": ("a.txt", "API_KEY=<paste-key-number-1-here>\n"),
    "secret manager path": ("a.py", 'secret = "projects/123/secrets/stripe-key/versions/1"\n'),
    "sql column": ("a.sql", "select token_count as tokens, primary_key = 12345678901234 from t\n"),
    "max tokens": ("a.py", "max_tokens = 1234567890123\n"),
    "doc mention": ("a.md", "Rotate the token and the password every quarter.\n"),
    "url without password": ("a.txt", "https://example.com/path?x=1\n"),
    "credentials path": ("a.sh", "GOOGLE_APPLICATION_CREDENTIALS=config/my-project-123456-1a2b.json\n"),
    "placeholder in json": ("a.md", """KEY_HASHES: '{"reader_ai":"<sha256>"}'\n"""),
    "aws documentation key": ("a.txt", "AK" + "IAIOSFODNN7EXAMPLE\n"),
    "sql join": ("a.sql", "join t2 on t1.token = t2.token_hash\n"),
    "secret manager id": ("a.py", 'SECRET_ID = "stripe-webhook-prod-v1"\n'),
    "versioned variable": ("a.py", "token = response_v2_token\n"),
    "expiry date": ("a.yml", "token_expires_at: 2026-01-01T00:00:00Z\n"),
    "adjust app token": ("config.yaml", "adjust_app_token: ab3cde9fgh1k\n"),
    "adjust event token": ("config.yaml", "event_" + "token: abc123\n"),
    "slack test string": ("test_slack.py", 'token = "xo' + 'xb-test-token-value"\n'),
    "pem in docs": ("a.md", "privateKey: " + DASHES + "BEGIN PRIVATE KEY" + DASHES + "\\nMII...\\n" + DASHES + "END PRIVATE KEY" + DASHES + "\n"),
    "price per token": ("a.md", "- **Price** per 1K to" + 'kens: $0.002/input = ~$0.0021 per call\n'),
    "token endpoint": ("a.json", '"to' + 'ken_endpoint": "OIDC_URL/oauth2/v1/token",\n'),
    "url default password": ("docker-compose.yaml", "CONN: postgresql+psycopg2://airflow:airflow@postgres/airflow\n"),
    "url docs password": ("a.md", "engine = create_engine(\"postgresql://user:pass@localhost/db\")\n"),
    "notebook image": ("a.ipynb", '"image/png": "iVBORw0KGgo/EAA' + A * 3 + '+EAA' + A * 3 + '",\n'),
    "uuid idempotency token": ("a.py", 'idempotency_to' + 'ken = "550e8400-e29b-41d4-a716-446655440000"\n'),
    "git sha": ("a.py", 'commit_to' + 'ken = "' + HEX * 2 + HEX[:8] + '"\n'),
    "sha256 name": ("a.py", 'to' + 'ken_sha256 = "' + HEX * 4 + '"\n'),
    "model name": ("a.py", 'model_to' + 'ken = "claude-opus-4-1-20250805"\n'),
    "run id": ("a.py", 'run_to' + 'ken = "run_20240101_abc123def456"\n'),
    "secret arn": ("a.py", 'secret_arn = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/db-AbCdEf"\n'),
    "page token": ("a.json", '{"nextPageToken": "CiAKGjBpNDd2Nmp2Zml2cXRpM2Mw"}\n'),
    "secret scope": ("a.py", 'secret_scope = "prod-scope-2024a"\n'),
    "secret name": ("a.yml", "db_password_secret: bq-db-password-v3\n"),
    "f-string": ("a.py", 'auth_' + 'key = f"{date}_{product}_2024"\n'),
    "identifier with digits": ("a.py", "to" + "ken = next_token123\n"),
    "compose default": ("docker-compose.yaml", "POSTGRES_PASS" + "WORD: postgres123\n"),
    "local url": ("a.py", 'url = "postgresql://user:pass123' + '@localhost/test"\n'),
    "curl user variable": ("a.sh", 'curl -u "$USER:$TOKEN" https://api.example.net\n'),
    "curl user word password": ("a.md", "curl -u user:password https://api.example.net\n"),
    "docker login stdin": ("a.sh", 'echo "$PW" | docker login -u ci --password-stdin registry.example.net\n'),
    "docker port flag": ("a.sh", "docker run -p 8080:80 -p 5432:5432 postgres:16\n"),
    "kubectl from file": ("a.sh", "kubectl create secret generic db --from-file=creds.json\n"),
    "npmrc env token": (".npmrc", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n"),
    "base64 in a notebook": ("a.ipynb", '"image/png": "iVBORw0KGgo/M' + A[:23] + '.Ab3dE6.' + A + '",\n'),
    "docker port tcp": ("Makefile", "\tdocker run -p 8080:80/tcp nginx\n"),
    "podman port": ("a.sh", "podman run -p 127.0.0.1:5432:5432/tcp postgres\n"),
    "compose project": ("Makefile", "\tdocker compose -p myapp_v2 up -d\n"),
    "docker exec mkdir": ("a.sh", "docker exec app mkdir -p logs2024\n"),
    "pytest plugin flag": ("a.sh", "docker run --rm app pytest -p no:cacheprovider2\n"),
    "configmap literal": ("a.sh", "kubectl create configmap cfg --from-literal=region=eu-west1\n"),
    "python private attribute": ("a.py", "self._pass" + "word = hashlib.sha256(raw).hexdigest()\n"),
    "python auth attribute": ("a.py", "self._auth = OAuth2Session(client_id2)\n"),
    "gitlab doc placeholder": ("a.md", "GITLAB_TOKEN=gl" + "pat-xxxxxxxxxxxxxxxxxxxx\n"),
    "gitlab your token": ("a.md", "gl" + "pat-your-personal-access-token\n"),
    "hf placeholder": ("a.md", "h" + "f_" + "x" * 34 + "\n"),
    "turnkey word": ("a.md", "A turnkey-" + HEX * 2 + " setup.\n"),
    "akid word": ("a.md", "AKIDS_ARE_WELCOME_HERE_TODAY\n"),
    "azure placeholder": ("a.md", "AccountKey=<your-account-key>\n"),
    "git sha assigned": ("a.py", 'COMMIT = "' + HEX * 2 + HEX[:8] + '"\n'),
    "checksum": ("a.json", '{"sha512": "' + HEX * 8 + '", "integrity": "x"}\n'),
    "minified line": ("a.html", "x" * 5000 + " to" + f"ken={A}\n"),
    "env example": (".env.example", "API_KEY=\n"),
    "environment.md": ("environment.md", "text\n"),
}

BLOCKED_NAMES = [
    ".env", "prod.env", ".env.local", ".envrc", "my notes.env", "dir/key.pem", "id_rsa",
    "id_ed25519", "cert.p12", "credentials.json", "client_secret_123.json", "ключ.pem", "new\nline.pem",
]


class Repo(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)
        self.git("init", "-q")
        self.git("config", "user.email", "t@example.com")
        self.git("config", "user.name", "t")
        self.write("base.txt", "base\n")
        self.commit("init")

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.root, env=self.env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def commit(self, message):
        self.git("add", "-A", "-f")
        self.git("commit", "-q", "--no-verify", "-m", message)
        return self.git("rev-parse", "HEAD")

    def scan(self, *args):
        result = subprocess.run([sys.executable, str(SCANNER), *args], cwd=self.root, env=self.env,
                                capture_output=True, text=True)
        return result.returncode, result.stdout + result.stderr


class StagedTest(Repo):
    def test_secrets_are_blocked_and_never_printed(self):
        for name, (path, text, hidden) in MUST_BLOCK.items():
            with self.subTest(name):
                self.write(path, text)
                self.git("add", "-A", "-f")
                code, out = self.scan("--staged")
                self.assertEqual(code, 3, out)
                self.assertNotIn(hidden, out)
                self.git("reset", "-q", "--hard")

    def test_safe_lines_pass(self):
        for name, (path, text) in MUST_PASS.items():
            with self.subTest(name):
                self.write(path, text)
                self.git("add", "-A", "-f")
                code, out = self.scan("--staged")
                self.assertEqual(code, 0, out)
                self.git("reset", "-q", "--hard")

    def test_sensitive_file_names(self):
        for name in BLOCKED_NAMES:
            with self.subTest(name):
                self.write(name, "x\n")
                self.git("add", "-A", "-f")
                self.assertEqual(self.scan("--staged")[0], 3)
                self.git("reset", "-q", "--hard")

    def test_rename_to_env_is_blocked(self):
        self.git("mv", "base.txt", "prod.env")
        self.assertEqual(self.scan("--staged")[0], 3)

    def test_removing_a_secret_is_allowed(self):
        self.write("a.txt", MUST_BLOCK["github token"][1])
        self.commit("leak")
        self.write("a.txt", "clean\n")
        self.git("add", "-A")
        self.assertEqual(self.scan("--staged")[0], 0)

    def test_staged_version_is_scanned_not_the_working_copy(self):
        self.write("a.txt", MUST_BLOCK["github token"][1])
        self.git("add", "-A")
        self.write("a.txt", "clean\n")
        self.assertEqual(self.scan("--staged")[0], 3)

    def test_works_from_a_subdirectory(self):
        self.write("sub/a.txt", MUST_BLOCK["github token"][1])
        self.git("add", "-A")
        result = subprocess.run([sys.executable, str(SCANNER), "--staged"], cwd=self.root / "sub",
                                env=self.env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)

    def test_gitattributes_cannot_hide_a_file(self):
        self.write(".gitattributes", "*.txt -diff\n")
        self.write("a.txt", MUST_BLOCK["github token"][1])
        self.git("add", "-A")
        self.assertEqual(self.scan("--staged")[0], 3)

    def test_line_number(self):
        self.write("base.txt", "base\nsecond\n" + MUST_BLOCK["github token"][1])
        self.git("add", "-A")
        self.assertIn("base.txt:3", self.scan("--staged")[1])


class AuditTest(Repo):
    """Every case here was a real bypass found by the audit."""

    def leak(self):
        return MUST_BLOCK["github token"][1]

    def many_hunks(self):
        lines = [f"line {n}\n" for n in range(1, 61)]
        self.write("big.txt", "".join(lines))
        self.commit("big")
        lines[2] = "changed 3\n"
        lines[6] = "changed 7\n"
        lines[40:40] = ["new\n"] * 9 + [self.leak()]
        self.write("big.txt", "".join(lines))
        self.git("add", "-A")

    def test_inter_hunk_context(self):
        self.git("config", "diff.interHunkContext", "5")
        self.many_hunks()
        self.assertEqual(self.scan("--staged")[0], 3)

    def test_git_diff_opts(self):
        self.env["GIT_DIFF_OPTS"] = "-u3"
        self.many_hunks()
        self.assertEqual(self.scan("--staged")[0], 3)

    def test_missing_order_file_and_pathspec_env(self):
        self.git("config", "diff.orderFile", "no-such-file")
        self.env["GIT_ICASE_PATHSPECS"] = "1"
        self.write("a.txt", "clean\n")
        self.git("-c", "diff.orderFile=", "add", "-A")
        self.assertEqual(self.scan("--staged")[0], 0)

    def test_decomposed_unicode_name(self):
        # A tree written on Linux can hold a decomposed name; macOS git would recompose it.
        self.git("config", "core.precomposeunicode", "true")
        blob = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=self.root, env=self.env,
                              input=self.leak(), capture_output=True, text=True, check=True).stdout.strip()
        entry = f"100644 {blob}\t".encode() + "e\u0301.txt".encode() + b"\0"
        subprocess.run(["git", "update-index", "-z", "--index-info"], cwd=self.root, env=self.env,
                       input=entry, check=True)
        self.assertEqual(self.scan("--staged")[0], 3)

    def test_type_change_keeps_paths_in_step(self):
        self.write("a.txt", "x\n")
        self.commit("file")
        (self.root / "a.txt").unlink()
        (self.root / "a.txt").symlink_to("base.txt")
        self.write("b.txt", self.leak())
        self.git("add", "-A")
        code, out = self.scan("--staged")
        self.assertEqual(code, 3)
        self.assertIn("b.txt:1", out)

    def test_shallow_clone_fails_closed(self):
        self.write("a.txt", "x\n")
        self.commit("second")
        head = self.git("rev-parse", "HEAD")
        (self.root / ".git/shallow").write_text(head + "\n")
        self.assertEqual(self.scan("--history")[0], 2)

    def test_empty_range_fails_closed(self):
        self.assertEqual(self.scan("--history", "HEAD")[0], 2)

    def test_replaced_commit_is_still_scanned(self):
        base = self.git("rev-parse", "HEAD")
        self.write("a.txt", self.leak())
        leak = self.commit("leak")
        clean = self.git("commit-tree", base + "^{tree}", "-p", base, "-m", "clean")
        self.git("replace", leak, clean)
        self.assertEqual(self.scan("--history", base)[0], 3)

    def test_secret_in_a_file_name_is_found_and_hidden(self):
        token = self.leak().strip()
        for text in ("clean\n", self.leak()):
            self.write(token + ".txt", text)
            self.git("add", "-A")
            code, out = self.scan("--staged")
            self.assertEqual(code, 3)
            self.assertNotIn(A, out)

    def test_name_with_a_short_password_is_hidden(self):
        self.write("pw/db_pass=Qw9erTy7.txt", self.leak())
        self.git("add", "-A")
        code, out = self.scan("--staged")
        self.assertEqual(code, 3)
        self.assertNotIn("Qw9erTy7", out)

    def test_utf16_file(self):
        for encoding in ("utf-16-le", "utf-16-be", "utf-16"):
            with self.subTest(encoding):
                (self.root / "w.txt").write_bytes(("x\n" + self.leak()).encode(encoding))
                self.git("add", "-A")
                self.assertEqual(self.scan("--staged")[0], 3)

    def test_non_utf8_output_still_shows_the_finding(self):
        self.env["PYTHONIOENCODING"] = "latin-1"
        self.write("ключ.txt", self.leak())
        self.git("add", "-A")
        self.assertEqual(self.scan("--staged")[0], 3)

    def test_long_lines_do_not_hang(self):
        for piece in ("a.", "a-", "a+", "sk-", "eyJaaaaaaaaaa-", "eyJaaaaaaaaaa.", "token_", "://a:", "Bearer "):
            with self.subTest(piece):
                self.write("long.txt", piece * (1_000_000 // len(piece)) + "\n")
                self.git("add", "-A")
                started = time.monotonic()
                self.scan("--staged")
                self.assertLess(time.monotonic() - started, 5)
        self.write("long.txt", (("token_" * 800) + "\n") * 40)
        self.git("add", "-A")
        started = time.monotonic()
        self.scan("--staged")
        self.assertLess(time.monotonic() - started, 5)

    def test_many_files_are_fast(self):
        for number in range(1000):
            self.write(f"many/{number}.txt", "x\n")
        self.git("add", "-A")
        started = time.monotonic()
        self.assertEqual(self.scan("--staged")[0], 0)
        self.assertLess(time.monotonic() - started, 5)


class AllowTest(Repo):
    """Exceptions live in .git/info, so they never reach a shared repository."""

    def allow(self, text, encoding="utf-8"):
        path = self.root / ".git/info/secret-guard-allow"
        path.parent.mkdir(exist_ok=True)
        path.write_text(text, encoding=encoding)

    def stage_leak(self, name="a.txt", tail=""):
        self.write(name, MUST_BLOCK["github token"][1].rstrip() + tail + "\n")
        self.git("add", "-A")

    def test_limited_to_its_path_and_rule(self):
        self.allow("a.txt | github-token | fake value for tests\n", "utf-8-sig")
        self.stage_leak()
        self.assertEqual(self.scan("--staged")[0], 0)
        self.stage_leak("b.txt")
        self.assertEqual(self.scan("--staged")[0], 3)

    def test_path_with_a_separator(self):
        self.allow("a|b.txt | github-token | fake value for tests\n")
        self.stage_leak("a|b.txt")
        self.assertEqual(self.scan("--staged")[0], 0)

    def test_works_in_a_worktree(self):
        self.allow("a.txt | github-token | fake value for tests\n")
        tree = self.root / "wt"
        self.git("worktree", "add", "-q", str(tree), "-b", "task")
        (tree / "a.txt").write_text(MUST_BLOCK["github token"][1])
        subprocess.run(["git", "add", "a.txt"], cwd=tree, env=self.env, check=True)
        result = subprocess.run([sys.executable, str(SCANNER), "--staged"], cwd=tree, env=self.env)
        self.assertEqual(result.returncode, 0)

    def test_a_bad_line_is_skipped_and_the_guard_still_works(self):
        self.allow("a.txt | github-token\nb.txt | github-token | fake value for tests\n")
        self.stage_leak()
        code, out = self.scan("--staged")
        self.assertEqual(code, 3)
        self.assertIn("ignored", out)
        self.stage_leak("b.txt")
        self.git("rm", "-q", "--cached", "a.txt")
        self.assertEqual(self.scan("--staged")[0], 0)

    def test_nothing_inside_the_repository_can_allow_a_secret(self):
        self.write(".secret-guard-allow", "a.txt | github-token | fake value for tests\n")
        self.stage_leak(tail="  # secret-guard: allow fake value for tests")
        self.assertEqual(self.scan("--staged")[0], 3)


class HookModeTest(Repo):
    """--hook is the mode for runners like the pre-commit framework, which block on any non-zero code."""

    def test_finding_fails_and_clean_passes(self):
        self.write("a.txt", MUST_BLOCK["github token"][1])
        self.git("add", "-A")
        self.assertEqual(self.scan("--hook")[0], 3)
        self.write("a.txt", "clean\n")
        self.git("add", "-A")
        self.assertEqual(self.scan("--hook")[0], 0)

    def test_bad_arguments_do_not_block(self):
        for extra in (["--no-such-flag"], ["--time-limit", "soon"]):
            with self.subTest(extra):
                self.assertEqual(self.scan("--hook", *extra)[0], 0)
                self.assertEqual(self.scan("--staged", *extra)[0], 2)

    def test_a_failed_scan_lets_the_commit_through(self):
        outside = self.root.parent / (self.root.name + "-not-a-repo")
        outside.mkdir()
        result = subprocess.run([sys.executable, str(SCANNER), "--hook"], cwd=outside, env=self.env,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("NOT checked", result.stderr)
        result = subprocess.run([sys.executable, str(SCANNER), "--staged"], cwd=outside, env=self.env,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)


class HistoryAndAllTest(Repo):
    def test_secret_added_then_removed_is_found(self):
        base = self.git("rev-parse", "HEAD")
        self.write("a.txt", MUST_BLOCK["github token"][1])
        self.commit("leak")
        self.write("a.txt", "clean\n")
        self.commit("remove")
        self.assertEqual(self.scan("--history")[0], 3)
        self.assertEqual(self.scan("--history", base)[0], 3)
        self.assertEqual(self.scan("--all")[0], 0)

    def test_history_covers_the_first_commit_and_other_branches(self):
        main = self.git("rev-parse", "--abbrev-ref", "HEAD")
        self.assertEqual(self.scan("--history")[0], 0)
        self.git("checkout", "-q", "-b", "other")
        self.write("a.txt", MUST_BLOCK["github token"][1])
        self.commit("leak")
        self.git("checkout", "-q", main)
        self.assertEqual(self.scan("--history")[0], 3)
        self.git("branch", "-q", "-D", "other")
        self.git("checkout", "-q", "--orphan", "root")
        self.write("r.txt", MUST_BLOCK["github token"][1])
        self.commit("root leak")
        self.assertEqual(self.scan("--history")[0], 3)

    def merge(self, conflict_text=None):
        """Merge main, which holds an old leak, into feature. Leaves the merge uncommitted."""
        main = self.git("rev-parse", "--abbrev-ref", "HEAD")
        self.git("checkout", "-q", "-b", "feature")
        self.write("f.txt", "f\n")
        self.commit("feature")
        self.git("checkout", "-q", main)
        self.write("m.txt", MUST_BLOCK["github token"][1])
        tip = self.commit("main")
        self.git("checkout", "-q", "feature")
        self.git("merge", "-q", "--no-commit", "--no-ff", main)
        return tip

    def test_merge_is_not_blocked_by_a_line_already_on_the_other_branch(self):
        self.merge()
        self.assertEqual(self.scan("--staged")[0], 0)
        self.write("evil.txt", MUST_BLOCK["slack webhook"][1])
        self.git("add", "-A")
        self.assertEqual(self.scan("--staged")[0], 3)

    def test_secret_added_in_a_merge_commit_is_found(self):
        tip = self.merge()
        self.write("evil.txt", MUST_BLOCK["slack webhook"][1])
        self.commit("merge")
        code, out = self.scan("--history", tip)
        self.assertEqual(code, 3)
        self.assertIn("evil.txt", out)
        self.assertNotIn("m.txt", out)

    def test_all_scans_tracked_files(self):
        self.write("a.txt", MUST_BLOCK["slack webhook"][1])
        self.commit("leak")
        self.assertEqual(self.scan("--all")[0], 3)

    def test_unknown_revision_fails_closed(self):
        self.assertEqual(self.scan("--history", "no-such-rev")[0], 2)


class InstallSafetyTest(Repo):
    def install(self):
        return subprocess.run(["sh", str(SCANNER.parent / "install.sh"), str(self.root)], env=self.env,
                              capture_output=True, text=True).returncode

    def test_edited_hook_that_calls_the_scanner_is_kept(self):
        hook = self.root / ".git/hooks/pre-commit"
        hook.parent.mkdir(exist_ok=True)
        text = "#!/bin/sh\nnpm run lint\npython3 scripts/secret_guard.py --staged\n"
        hook.write_text(text)
        self.assertEqual(self.install(), 1)
        self.assertEqual(hook.read_text(), text)

    def test_symlinks_are_not_followed(self):
        hooks = self.root / ".git/hooks"
        hooks.mkdir(exist_ok=True)
        for name in ("pre-commit", "secret_guard.py"):
            for target in (self.root / "base.txt", self.root / "missing.txt"):
                with self.subTest(name=name, target=target.name):
                    (hooks / name).symlink_to(target)
                    self.assertEqual(self.install(), 1)
                    self.assertEqual((self.root / "base.txt").read_text(), "base\n")
                    self.assertFalse((self.root / "missing.txt").exists())
                    (hooks / name).unlink()

    def test_cdpath(self):
        self.env["CDPATH"] = "/tmp"
        self.assertEqual(self.install(), 0)


class InstallTest(Repo):
    INSTALL = SCANNER.parent / "install.sh"

    def install(self):
        return subprocess.run(["sh", str(self.INSTALL), str(self.root)], env=self.env,
                              capture_output=True, text=True).returncode

    def try_commit(self, cwd):
        return subprocess.run(["git", "commit", "-q", "-m", "x"], cwd=cwd, env=self.env,
                              capture_output=True, text=True).returncode

    def test_hook_blocks_a_real_commit_also_in_a_worktree(self):
        self.assertEqual(self.install(), 0)
        self.assertEqual(self.install(), 0)  # a second run updates the copy
        tree = self.root / "wt"
        self.git("worktree", "add", "-q", str(tree), "-b", "task")
        for cwd in (self.root, tree):
            (cwd / "a.txt").write_text(MUST_BLOCK["github token"][1])
            subprocess.run(["git", "add", "a.txt"], cwd=cwd, env=self.env, check=True)
            self.assertNotEqual(self.try_commit(cwd), 0)
            (cwd / "a.txt").write_text("clean\n")
            subprocess.run(["git", "add", "a.txt"], cwd=cwd, env=self.env, check=True)
            self.assertEqual(self.try_commit(cwd), 0)

    def test_a_broken_scanner_never_blocks_a_commit(self):
        self.assertEqual(self.install(), 0)
        scanner = self.root / ".git/hooks/secret_guard.py"
        for broken in ("raise SystemExit(4)\n", "import time\ntime.sleep(0)\nraise ValueError\n", "syntax error(\n"):
            with self.subTest(broken):
                scanner.write_text(broken)
                self.write("a.txt", broken)
                self.git("add", "-A")
                result = subprocess.run(["git", "commit", "-q", "-m", "x"], cwd=self.root, env=self.env,
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 0)
                self.assertIn("NOT checked", result.stderr)

    def test_without_python_the_commit_goes_through(self):
        self.assertEqual(self.install(), 0)
        bin_dir = self.root.parent / (self.root.name + "-bin")
        bin_dir.mkdir()
        for tool in ("git", "sh"):
            (bin_dir / tool).symlink_to(subprocess.check_output(["which", tool], text=True).strip())
        self.write("a.txt", "x\n")
        self.git("add", "-A")
        result = subprocess.run(["git", "commit", "-q", "-m", "x"], cwd=self.root,
                                env=dict(self.env, PATH=str(bin_dir)), capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("NOT checked", result.stderr)

    def test_slow_scan_is_cut_off(self):
        self.write("big.txt", "password = abc\n" * 2_000_000)
        self.git("add", "-A")
        started = time.monotonic()
        code, out = self.scan("--staged", "--time-limit", "1")
        self.assertEqual(code, 2, out)
        self.assertLess(time.monotonic() - started, 10)

    def test_existing_hook_and_hooks_path_are_left_alone(self):
        hook = self.root / ".git/hooks/pre-commit"
        hook.parent.mkdir(exist_ok=True)
        hook.write_text("#!/bin/sh\nexit 0\n")
        self.assertEqual(self.install(), 1)
        self.assertEqual(hook.read_text(), "#!/bin/sh\nexit 0\n")
        hook.unlink()
        self.git("config", "core.hooksPath", ".githooks")
        self.assertEqual(self.install(), 1)
        self.assertFalse(hook.exists())


if __name__ == "__main__":
    unittest.main()

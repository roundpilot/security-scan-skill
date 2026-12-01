#!/usr/bin/env python3
"""Test suite for assets/redact.py."""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ASSETS = os.path.join(os.path.dirname(HERE), "skills", "security-scan", "assets")
sys.path.insert(0, ASSETS)

import redact as mod  # noqa: E402
import check_snippets_match_source as chk  # noqa: E402

# made-up values, split so no scanner reads a whole one from this file
GH = "ghp_" + "x1y2z3w4v5u6t7s8r9q0p1o2n3m4l5k6j7i8"
AKIA = "AKIA" + "Q7ZX3MRT9LWB2VKD"
LIVE = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
PROJ = "sk-" + "proj-" + "Zq81mX0aLp27Vbn4Rt6Ye3Wc"
SLACK = "xoxb-" + "2213456789012-Hk8fPq2LmZ"
GOOG = "AIza" + "SyB4xq9Lm2Nk7Pw3Rt8Vz1Cd6Fh0Jg5Ks2Q"
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
PEM_BODY = "MIIEow" + "IBAAKCAQEAq8Zr"
PEM_ESC = "-----BEGIN RSA PRIVATE KEY-----\\n%s\\n-----END RSA PRIVATE KEY-----\\n" % PEM_BODY
PW = "hunter2" + "hunter2"
PROSE = "<prose>"  # masked as prose (a finding's description), not as a source line

# (file, source line, expected masked line, the credential value or None)
CORPUS = [
    # code that holds no credential is never touched
    ("app/auth.py", "def verify_password(plain_password: str, hashed_password: str) -> bool:", None, None),
    ("app/users.py", "User(email=email, password=hashed_pw, name=name)", None, None),
    ("app/db.py", "psycopg2.connect(host=h, password=pw, dbname=d)", None, None),
    ("app/client.py", 'api_key = api_key or os.environ.get("API_KEY")', None, None),
    ("app/client.py", "token = token if token else default_token", None, None),
    ("src/client.ts", "constructor(private token: string, private url: string) {}", None, None),
    ("app/views.py", 'password = form["password"]', None, None),
    ("app/views.py", 'token = request.headers.get("Authorization")', None, None),
    ("app/auth.py", "if user.password == hash(pw):", None, None),
    ("src/config.ts", "  password: process.env.PASS,", None, None),
    ("app/auth.py", "if password != confirm:", None, None),
    ("app/auth.py", "if len(password) >= 8:", None, None),
    ("app/settings.py", "api_key = settings.API_KEY", None, None),
    ("src/auth.js", "const token = req.headers.authorization;", None, None),
    ("app/auth.py", "password = salt + pw", None, None),
    ("app/auth.py", "token = await fetch_token()", None, None),
    ("app/auth.py", "auth_token = header.split()[1]", None, None),
    ("app/auth.py", "self.token = tok", None, None),
    ("app/log.py", 'logger.info("token: %s", token)', None, None),
    ("app/db.py", 'cur.execute("UPDATE users SET password = ? WHERE id = ?", (pw, uid))', None, None),
    ("app/db.py", 'cur.execute("SELECT id FROM users WHERE password=%s", (pw,))', None, None),
    ("app/api.py", 'url = f"{base}/auth?token={token}&page={page}"', None, None),
    ("app/api.py", 'headers = {"Authorization": f"Bearer {token}"}', None, None),
    ("src/api.js", "const auth = `Bearer ${token}`;", None, None),
    ("app/api.py", 'token = "Bearer " + raw', None, None),
    ("src/Auth.java", 'String password = request.getParameter("password");', None, None),
    ("src/auth.go", 'password := r.FormValue("password")', None, None),
    ("app/settings.py", 'SECRET_KEY = os.environ["SECRET_KEY"]', None, None),
    ("app/settings.py", 'SECRET_KEY = os.environ.get("SECRET_KEY", default)', None, None),
    ("app/auth.py", "def authenticate(username, password):", None, None),
    ("app/meta.py", 'author = "Jane Doe"', None, None),
    ("app/forms.py", "password = forms.CharField(widget=forms.PasswordInput)", None, None),
    ("app/auth.py", "x = 1  # token rotation happens nightly", None, None),
    ("README.md", "Set `DB_PASSWORD` in your environment.", None, None),
    (".github/workflows/ci.yml", "secret: ${{ secrets.DEPLOY_KEY }}", None, None),
    ("config/app.yml", "password: ${DB_PASSWORD}", None, None),
    ("config/app.yml", "region: us-east-1", None, None),
    ("config/app.yml", "  token:", None, None),
    ("config/app.yml", "  password: |", None, None),
    ("package.json", '  "auth": {', None, None),
    (".env", "DB_HOST=localhost", None, None),
    (".env", "DB_PASSWORD=", None, None),
    ("Dockerfile", "RUN pip install -r requirements.txt", None, None),
    ("Dockerfile", "ARG NPM_TOKEN", None, None),
    # code: a sensitive name assigned or compared to a quoted literal loses the literal's contents
    ("app/__init__.py", "app.secret_key = b'k3x9mQ2w8e7rT5'", "app.secret_key = b'[REDACTED]'", "k3x9mQ2w8e7rT5"),
    ("app/settings.py", "PASSWORD = r'p4ss\\w0rd!x9'", "PASSWORD = r'[REDACTED]'", "p4ss\\w0rd!x9"),
    ("src/Db.cs", 'var pwd = @"Sup3r""Secr3t";', 'var pwd = @"[REDACTED]";', 'Sup3r""Secr3t'),
    ("src/keys.js", "const API_KEY = `%s`;" % PROJ, "const API_KEY = `[REDACTED]`;", PROJ),
    ("cmd/db.go", "password := `%s`" % PW, "password := `[REDACTED]`", PW),
    ("app/auth.py", 'if password == "letmein123":', 'if password == "[REDACTED]":', "letmein123"),
    ("app/gh.py", 'TOKEN = "%s"' % GH, 'TOKEN = "[REDACTED]"', GH),
    ("app/auth.py", 'login(user, password="%s")' % PW, 'login(user, password="[REDACTED]")', PW),
    ("app/api.py", 'requests.get(url, auth=("admin", "%s"))' % PW, 'requests.get(url, auth=("[REDACTED]", "[REDACTED]"))', PW),
    ("app/settings.py", 'SECRET_KEY = os.getenv("SECRET_KEY", "django-insecure-q8w7e6r5")',
     'SECRET_KEY = os.getenv("SECRET_KEY", "[REDACTED]")', "django-insecure-q8w7e6r5"),
    ("app/settings.py", 'config["password"] = "%s"' % PW, 'config["password"] = "[REDACTED]"', PW),
    ("app/models.py", 'password: str = "%s"' % PW, 'password: str = "[REDACTED]"', PW),
    ("src/api.ts", 'private readonly apiKey: string = "abcd1234efgh";', 'private readonly apiKey: string = "[REDACTED]";',
     "abcd1234efgh"),
    ("src/Db.java", 'String dbPassword = "%s";' % PW, 'String dbPassword = "[REDACTED]";', PW),
    ("src/db.php", "$password = '%s';" % PW, "$password = '[REDACTED]';", PW),
    ("src/db.php", "    'password' => '%s'," % PW, "    'password' => '[REDACTED]',", PW),
    ("app/db.py", 'DB = {"password": "%s", "host": "db"}' % PW, 'DB = {"password": "[REDACTED]", "host": "db"}', PW),
    ("app/api.py", 'headers = {"Authorization": "Bearer abcd1234efgh"}', 'headers = {"Authorization": "[REDACTED]"}',
     "abcd1234efgh"),
    ("app/settings.py", 'API_KEY = """abcd1234efgh"""', 'API_KEY = """[REDACTED]"""', "abcd1234efgh"),
    # a credential shape anywhere: literal form inside a literal, token form outside
    ("app/x.py", 'x = "%s"' % GH, 'x = "[REDACTED]"', GH),
    ("app/db.py", 'URL = "postgres://admin:Sup3rPass@db/app"', 'URL = "[REDACTED]"', "Sup3rPass"),
    ("app/aws.py", "# old key %s was rotated" % AKIA, "# old key [REDACTED] was rotated", AKIA),
    ("app/jwt.py", 'session = "%s"' % JWT, 'session = "[REDACTED]"', JWT),
    ("app/slack.py", 'SLACK = "%s"' % SLACK, 'SLACK = "[REDACTED]"', SLACK),
    ("app/maps.py", 'MAPS = "%s"' % GOOG, 'MAPS = "[REDACTED]"', GOOG),
    ("app/pay.py", 'client = Stripe("%s")' % LIVE, 'client = Stripe("[REDACTED]")', LIVE),
    ("app/keys.py", 'k = "%s"' % PEM_ESC, 'k = "[REDACTED]"', PEM_BODY),
    # inside any quoted literal: NAME=token or NAME: token loses the token
    ("app/run.py", 'cmd = "DB_PASSWORD=%s node app.js"' % PW, 'cmd = "DB_PASSWORD=[REDACTED] node app.js"', PW),
    ("deploy.sh", 'curl -H "Authorization: Bearer abcd1234efgh" https://api.example.com',
     'curl -H "[REDACTED]" https://api.example.com', "abcd1234efgh"),
    (None, '"evidence": "API_KEY = \\"hunter22x\\" in config"', '"evidence": "API_KEY = \\"[REDACTED]\\" in config"',
     "hunter22x"),
    # shell: NAME=value at a command's start is a string, not an expression
    ("deploy.sh", "export DB_PASSWORD=%s" % PW, "export DB_PASSWORD=[REDACTED]", PW),
    ("deploy.sh", "DB_PASSWORD=%s node app.js" % PW, "DB_PASSWORD=[REDACTED] node app.js", PW),
    # config files: a sensitive key's quoted value or single unquoted token
    (".env", "DJANGO_SECRET_KEY=k3(x9!m@q#z8)w", "DJANGO_SECRET_KEY=[REDACTED]", "k3(x9!m@q#z8)w"),
    (".env", "DB_PASSWORD=hunter2", "DB_PASSWORD=[REDACTED]", "hunter2"),
    (".env", "export API_TOKEN=abc123def456", "export API_TOKEN=[REDACTED]", "abc123def456"),
    (".env", 'DB_PASSWORD="hunter2 with spaces"', 'DB_PASSWORD="[REDACTED]"', "hunter2 with spaces"),
    (".env", "DB_PASSWORD=hunter22x # dev", "DB_PASSWORD=[REDACTED] # dev", "hunter22x"),
    (".env.local", "SECRET=abc123def", "SECRET=[REDACTED]", "abc123def"),
    ("config/app.yaml", "password: hunter2", "password: [REDACTED]", "hunter2"),
    ("config/app.yml", "  api_key: 'abcd1234efgh'", "  api_key: '[REDACTED]'", "abcd1234efgh"),
    ("config/app.yml", "Authorization: Bearer abcd1234efgh", "Authorization: Bearer [REDACTED]", "abcd1234efgh"),
    ("config/aws.yml", "aws_access_key_id: %s" % AKIA, "aws_access_key_id: [REDACTED]", AKIA),
    ("config/app.yml", "url: postgres://admin:Sup3rPass@db/app", "url: [REDACTED]", "Sup3rPass"),
    ("docker-compose.yml", "      - POSTGRES_PASSWORD=%s" % PW, "      - POSTGRES_PASSWORD=[REDACTED]", PW),
    ("docker-compose.yml", '    environment: ["POSTGRES_PASSWORD=%s"]' % PW,
     '    environment: ["POSTGRES_PASSWORD=[REDACTED]"]', PW),
    ("config/db.json", '  "password": "%s",' % PW, '  "password": "[REDACTED]",', PW),
    ("package.json", '  "scripts": {"start": "DB_PASSWORD=%s node app.js"}' % PW,
     '  "scripts": {"start": "DB_PASSWORD=[REDACTED] node app.js"}', PW),
    ("config/sa.json", '{"private_key": "%s"}' % PEM_ESC.replace("RSA ", ""), '{"private_key": "[REDACTED]"}', PEM_BODY),
    ("config/app.ini", "password = %s" % PW, "password = [REDACTED]", PW),
    ("src/main/resources/application.properties", "spring.datasource.password=%s" % PW,
     "spring.datasource.password=[REDACTED]", PW),
    ("config/app.toml", 'api_key = "abcd1234efgh"', 'api_key = "[REDACTED]"', "abcd1234efgh"),
    ("config/app.conf", "auth_token: abcd1234efgh", "auth_token: [REDACTED]", "abcd1234efgh"),
    ("setup.cfg", "token = abcd1234efgh", "token = [REDACTED]", "abcd1234efgh"),
    ("Dockerfile", "ENV DB_PASSWORD=%s APP_ENV=prod" % PW, "ENV DB_PASSWORD=[REDACTED] APP_ENV=prod", PW),
    ("Dockerfile", "ENV API_TOKEN abcd1234efgh", "ENV API_TOKEN [REDACTED]", "abcd1234efgh"),
    ("Dockerfile", "ARG NPM_TOKEN=abcd1234efgh", "ARG NPM_TOKEN=[REDACTED]", "abcd1234efgh"),
    (".npmrc", "//registry.npmjs.org/:_authToken=npm_abcd1234efgh5678", "//registry.npmjs.org/:_authToken=[REDACTED]",
     "npm_abcd1234efgh5678"),
    (".pypirc", "password = pypi-abcd1234efgh", "password = [REDACTED]", "pypi-abcd1234efgh"),
    (".netrc", "machine api.example.com login deploy password %s" % PW,
     "machine api.example.com login deploy password [REDACTED]", PW),
    (".htpasswd", "admin:$apr1$abcd1234$efgh5678ijkl9012", "admin:[REDACTED]", "$apr1$abcd1234$efgh5678ijkl9012"),
    # docs and prose fields: NAME=token and NAME: token anywhere, the first token
    ("README.md", "Run with `DB_PASSWORD=%s npm start`." % PW, "Run with `DB_PASSWORD=[REDACTED] npm start`.", PW),
    ("docs/setup.md", "password: %s" % PW, "password: [REDACTED]", PW),
    (PROSE, "The deploy uses %s for uploads." % AKIA, "The deploy uses [REDACTED] for uploads.", AKIA),
    (PROSE, "DB_PASSWORD=hunter22x in .env", "DB_PASSWORD=[REDACTED] in .env", "hunter22x"),
    (PROSE, "token: hunter22hunter", "token: [REDACTED]", "hunter22hunter"),
    (PROSE, "Send Authorization: Bearer abcd1234efgh to the API", "Send Authorization: Bearer [REDACTED] to the API",
     "abcd1234efgh"),
]

# (file, text, expected masked text, credential values): values that span lines
MULTILINE = [
    ("config/app.yml", "db:\n  password: |\n    s3cretValue99\n    m0reLine99\n  user: app\n",
     "db:\n  password: |\n    [REDACTED]\n    [REDACTED]\n  user: app\n", ["s3cretValue99", "m0reLine99"]),
    ("config/app.yml", "key: >-\n  f0ldedValue88 and more\nother: 1\n",
     "key: >-\n  f0ldedValue88 and more\nother: 1\n", []),
    ("config/app.yml", "private_key: >-\n  f0ldedValue88 and more\nother: 1\n",
     "private_key: >-\n  [REDACTED] [REDACTED] [REDACTED]\nother: 1\n", ["f0ldedValue88"]),
    ("config/app.yml", "token:\n  t0kenValue77\nother: 1\n", "token:\n  [REDACTED]\nother: 1\n", ["t0kenValue77"]),
    ("config/app.yml", "tokens:\n  - abcd1234efgh\n  - ijkl5678mnop\n", "tokens:\n  - [REDACTED]\n  - [REDACTED]\n",
     ["abcd1234efgh", "ijkl5678mnop"]),
    ("config/app.yml", "credentials:\n  username: admin\n  region: us-east-1\n",
     "credentials:\n  username: admin\n  region: us-east-1\n", []),
    ("config/app.yml", "credentials:\n  username: admin\n  password: %s\n" % PW,
     "credentials:\n  username: admin\n  password: [REDACTED]\n", [PW]),
    ("config/app.json", '{\n  "auth": {\n    "user": "app",\n    "password": "%s"\n  }\n}\n' % PW,
     '{\n  "auth": {\n    "user": "app",\n    "password": "[REDACTED]"\n  }\n}\n', [PW]),
    ("app/settings.py", 'API_TOKEN = (\n    "abcdef123456"\n    "ghijkl789"\n)\n',
     'API_TOKEN = (\n    "[REDACTED]"\n    "[REDACTED]"\n)\n', ["abcdef123456", "ghijkl789"]),
    ("app/settings.py", 'API_TOKEN = (\n    os.environ["A"]\n    + suffix\n)\n',
     'API_TOKEN = (\n    os.environ["A"]\n    + suffix\n)\n', []),
    ("app/settings.py", 'DB_PASSWORD = """\nzyxwv98765\n"""\n', 'DB_PASSWORD = """\n[REDACTED]\n"""\n', ["zyxwv98765"]),
    ("src/keys.js", 'const API_KEYS = [\n  "abcd1234efgh",\n  "ijkl5678mnop",\n];\n',
     'const API_KEYS = [\n  "[REDACTED]",\n  "[REDACTED]",\n];\n', ["abcd1234efgh", "ijkl5678mnop"]),
    ("keys/id_rsa", "-----BEGIN RSA PRIVATE KEY-----\n%s\nZm9vYmFy\n-----END RSA PRIVATE KEY-----\n" % PEM_BODY,
     "-----BEGIN RSA PRIVATE KEY-----\n", [PEM_BODY]),
    ("keys/id_rsa", "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,AB\n\n%s\n" % PEM_BODY,
     "-----BEGIN RSA PRIVATE KEY-----\n", [PEM_BODY]),
]


def _mask(path, text):
    return mod.mask_credentials(text, prose=True) if path == PROSE else mod.mask_credentials(text, path)


def _leaks(secret, text):
    """True when any 4-character piece of secret is still in text."""
    return any(secret[i:i + 4] in text for i in range(len(secret) - 3))


class Corpus(unittest.TestCase):
    """The rule's table: each line masks as expected, and P1 validity, P2 no leak, P3 code untouched hold."""

    def test_expected(self):
        for path, line, want, _ in CORPUS:
            with self.subTest(path=path, line=line):
                self.assertEqual(_mask(path, line)[0], line if want is None else want)
        for path, text, want, _ in MULTILINE:
            with self.subTest(path=path, text=text):
                self.assertEqual(_mask(path, text)[0], want)

    def test_p1_snippet_check_accepts_the_masked_line(self):
        for path, line, _, _ in CORPUS:
            with self.subTest(path=path, line=line):
                self.assertTrue(chk._line_matches(line.strip(), _mask(path, line)[0].strip()))
        for path, text, _, _ in MULTILINE:
            with self.subTest(path=path, text=text):
                found = chk._find_occurrences(chk._normalised_lines(text), chk._normalised_lines(_mask(path, text)[0]))
                self.assertTrue(found)

    def test_p2_no_part_of_a_credential_survives(self):
        cases = [(p, line, [s]) for p, line, _, s in CORPUS if s] + [(p, t, s) for p, t, _, s in MULTILINE]
        for path, text, secrets in cases:
            masked, count = _mask(path, text)
            for secret in secrets:
                with self.subTest(path=path, text=text):
                    self.assertFalse(_leaks(secret, masked))  # not assertNotIn, whose message would print it
                    self.assertGreater(count, 0)

    def test_p3_lines_without_a_credential_untouched(self):
        for path, line, want, secret in CORPUS:
            if secret is None:
                with self.subTest(path=path, line=line):
                    self.assertEqual(_mask(path, line), (line, 0))

    def test_idempotent(self):
        for path, text, _, _ in CORPUS + MULTILINE:
            masked = _mask(path, text)[0]
            with self.subTest(path=path, text=text):
                self.assertEqual(_mask(path, masked), (masked, 0))
AUTH_CODE = [
    'password = form["password"]',
    'token = request.headers.get("Authorization")',
    "if user.password == hash(pw):",
    "if password != confirm:",
    "if len(password) >= 8:",
    "api_key = settings.API_KEY",
    "const token = req.headers.authorization;",
    "password = salt + pw",
    "token = await fetch_token()",
    "secret: ${{ secrets.DEPLOY_KEY }}",
    "auth_token = header.split()[1]",
]


class RedactTests(unittest.TestCase):
    def test_quoted_literal(self):
        self.assertEqual(mod.mask_credentials('API_KEY = "sk_live_abcdef123456"'),
                         ('API_KEY = "[REDACTED]"', 1))

    def test_unquoted_value_one_token(self):
        self.assertEqual(mod.mask_credentials("token: " + GH), ("token: [REDACTED]", 1))
        self.assertEqual(mod.mask_credentials("DB_PASSWORD=abcd efgh", prose=True), ("DB_PASSWORD=[REDACTED] efgh", 1))
        # a config value of several tokens is left, as the rule says; a credential shape in it is not
        self.assertEqual(mod.mask_credentials("DB_PASSWORD=abcd efgh", ".env"), ("DB_PASSWORD=abcd efgh", 0))
        self.assertEqual(mod.mask_credentials("TOKEN=x %s y" % GH, ".env"), ("TOKEN=x [REDACTED] y", 1))

    def test_token_shape_in_literal_without_key(self):
        self.assertEqual(mod.mask_credentials('x = "%s"' % GH), ('x = "[REDACTED]"', 1))

    def test_url_password_whole_literal(self):
        self.assertEqual(mod.mask_credentials('URL = "postgres://u:pw1@h/db"'),
                         ('URL = "[REDACTED]"', 1))

    def test_mask_record_skips_structural_fields(self):
        rec = {"sink_ref": "app/secrets.py:42", "d": ["API_KEY = \"sk_live_abcdef123456\""]}
        self.assertEqual(mod.mask_record(rec), ({"sink_ref": "app/secrets.py:42", "d": ['API_KEY = "[REDACTED]"']}, 1))

    def test_prose_untouched(self):
        text = "The parser reads a file and returns a list."
        self.assertEqual(mod.mask_credentials(text), (text, 0))

    def test_pem_keeps_opening_line_only(self):
        pem = "-----BEGIN RSA PRIVATE KEY-----\nAAAA\nBBBB\n-----END RSA PRIVATE KEY-----\nafter"
        self.assertEqual(mod.mask_credentials(pem),
                         ("-----BEGIN RSA PRIVATE KEY-----\nafter", 1))

    def test_pem_idempotent(self):
        pem = "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\nthe key was loaded.\n"
        masked, n = mod.mask_credentials(pem)
        self.assertEqual(n, 1)
        self.assertEqual(mod.mask_credentials(masked), (masked, 0))
        self.assertFalse(mod.looks_unredacted(masked))

    def test_truncated_pem_masked(self):
        body1, body2 = "MIIEowIBAAKCAQEA" + "x" * 20, "Zm9vYmFyYmF6" + "y" * 10
        pem = "-----BEGIN RSA PRIVATE KEY-----\n%s\n%s\n" % (body1, body2)
        masked, n = mod.mask_credentials(pem)
        self.assertEqual((masked, n), ("-----BEGIN RSA PRIVATE KEY-----\n", 1))
        self.assertTrue(mod.looks_unredacted(pem))
        self.assertFalse(mod.looks_unredacted(masked))

    def test_complete_then_truncated_pem(self):
        b = "MIIEowIBAAKCAQEA" + "z" * 20
        head = "-----BEGIN PRIVATE KEY-----\n"
        pem = head + b + "\n-----END PRIVATE KEY-----\nmid\n" + head + b + "\n"
        masked, n = mod.mask_credentials(pem)
        self.assertEqual((masked, n), (head + "mid\n" + head, 2))

    def test_truncated_pem_short_body(self):
        head = "-----BEGIN RSA PRIVATE KEY-----\n"
        pem = head + "AAAA\nBBBB\n"
        self.assertEqual(mod.mask_credentials(pem), (head, 1))
        self.assertTrue(mod.looks_unredacted(pem))

    def test_encrypted_pem_with_headers(self):
        head = "-----BEGIN RSA PRIVATE KEY-----\n"
        pem = (head + "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,ABCDEF\n\nQUJDREVGR0hJSktM\nTU5PUA==\n"
               "-----END RSA PRIVATE KEY-----\nafter\n")
        self.assertEqual(mod.mask_credentials(pem), (head + "after\n", 1))

    def test_encrypted_pem_truncated(self):
        head = "-----BEGIN RSA PRIVATE KEY-----\n"
        pem = head + "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,ABCDEF\n\nQUJDREVGR0hJSktM\n"
        self.assertEqual(mod.mask_credentials(pem), (head, 1))

    def test_citation_then_prose_kept(self):
        text = "-----BEGIN RSA PRIVATE KEY-----\nThe key above is loaded at start."
        self.assertEqual(mod.mask_credentials(text), (text, 0))

    def test_citation_then_blank_then_prose_unchanged(self):
        text = "-----BEGIN RSA PRIVATE KEY-----\n\nthe next para"
        self.assertEqual(mod.mask_credentials(text), (text, 0))
        self.assertFalse(mod.looks_unredacted(text))

    def test_citation_then_headers_only_unchanged(self):
        text = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nmore prose here"
        self.assertEqual(mod.mask_credentials(text), (text, 0))

    def test_truncated_body_then_blank_keeps_blank(self):
        head = "-----BEGIN RSA PRIVATE KEY-----\n"
        masked, n = mod.mask_credentials(head + "AAAA\nBBBB\n\nNext paragraph")
        self.assertEqual((masked, n), (head + "\nNext paragraph", 1))
        self.assertEqual(mod.mask_credentials(masked), (masked, 0))

    def test_idempotent_and_looks_unredacted(self):
        masked, _ = mod.mask_credentials('password = "hunter22"')
        self.assertEqual(mod.mask_credentials(masked), (masked, 0))
        self.assertTrue(mod.looks_unredacted('password = "hunter22"'))
        self.assertFalse(mod.looks_unredacted(masked))

    def test_code_expressions_never_masked(self):
        for line in AUTH_CODE:
            with self.subTest(line=line):
                self.assertEqual(mod.mask_credentials(line), (line, 0))

    def test_single_bare_token_still_masked(self):
        for path, line, want in ((".env", "PASSWORD=hunter2hunter2", "PASSWORD=[REDACTED]"),
                                 ("a.yml", "password: hunter2hunter2 # dev only", "password: [REDACTED] # dev only"),
                                 (PROSE, "DB_PASSWORD=hunter22 in .env", "DB_PASSWORD=[REDACTED] in .env")):
            with self.subTest(line=line):
                self.assertEqual(_mask(path, line), (want, 1))
        # in code an unquoted value is an expression
        self.assertEqual(mod.mask_credentials("self.token = tok", "a.py"), ("self.token = tok", 0))

    def test_comparison_masks_only_a_literal(self):
        self.assertEqual(mod.mask_credentials('if password == "hunter22":'), ('if password == "[REDACTED]":', 1))
        self.assertEqual(mod.mask_credentials("if password == other:"), ("if password == other:", 0))

    def test_shared_grammar(self):
        self.assertIs(chk.literal_spans, mod.literal_spans)
        self.assertIs(chk.token_ok, mod.token_ok)

    def test_auth_lines_pass_the_snippet_check(self):
        import tempfile
        files = {"auth.py": AUTH_CODE + ['PASSWORD = "%s"' % PW],
                 ".env": ["PASSWORD=%s" % PW, "token: %s # dev" % PW, "DJANGO_SECRET_KEY=k3(x9!m@q#z8)w"]}
        with tempfile.TemporaryDirectory() as root:
            for name, lines in files.items():
                src = "\n".join(lines) + "\n"
                with open(os.path.join(root, name), "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(src)
                n = len(lines)
                f = {"id": "x", "file": name, "line_start": 1, "line_end": n, "code_snippet": src,
                     "source_ref": "%s:1" % name, "sink_ref": "%s:%d" % (name, n)}
                masked, count = mod.mask_record(f)
                self.assertEqual(count, 1 if name == "auth.py" else 3)
                self.assertFalse(PW in json.dumps(masked) or "q#z8" in json.dumps(masked))
                problems = []
                chk.check_finding(masked, root, problems)
                self.assertEqual(problems, [])

    def test_record_fields_masked_by_their_kind(self):
        rec = {"file": "app/views.py", "code_snippet": 'password = form["password"]',
               "description": "falls back to DB_PASSWORD=%s from .env" % PW,
               "verification": {"corrections": [{"field": "code_snippet", "was": 'password = form["password"]',
                                                 "now": 'p = "%s"' % GH}]}}
        out, n = mod.mask_record(rec)
        self.assertEqual(out["code_snippet"], rec["code_snippet"])
        self.assertEqual(out["description"], "falls back to DB_PASSWORD=[REDACTED] from .env")
        fix = out["verification"]["corrections"][0]
        self.assertEqual((fix["was"], fix["now"], n), (rec["code_snippet"], 'p = "[REDACTED]"', 2))
        env = mod.mask_record({"file": ".env", "code_snippet": "SECRET=abcd1234efgh"})[0]
        self.assertEqual(env["code_snippet"], "SECRET=[REDACTED]")

    def test_escaped_quote_literal(self):
        line = '"evidence": "API_KEY = \\"hunter22\\" in config"'
        self.assertEqual(mod.mask_credentials(line), ('"evidence": "API_KEY = \\"[REDACTED]\\" in config"', 1))

    def test_json_escaped_pem(self):
        body = "MIIEowIBAAKCAQEA" + "q" * 20
        line = '{"key": "-----BEGIN RSA PRIVATE KEY-----\\n%s\\nZm9v\\n-----END RSA PRIVATE KEY-----\\n", "n": 1}' % body
        masked, n = mod.mask_credentials(line + "\nnext line\n")
        self.assertNotIn(body, masked)
        # inside a literal the escaped block is a credential shape: the literal's whole contents go
        self.assertEqual(masked, '{"key": "[REDACTED]", "n": 1}\nnext line\n')
        self.assertEqual((n, mod.mask_credentials(masked)), (1, (masked, 0)))
        truncated = '"k": "-----BEGIN PRIVATE KEY-----\\n%s\\nabc", "n": 1' % body
        self.assertEqual(mod.mask_credentials(truncated), ('"k": "[REDACTED]", "n": 1', 1))
        # a literal cut off before its closing quote keeps the opening marker only, as before
        cut = '"k": "-----BEGIN PRIVATE KEY-----\\n%s\\nabc' % body
        self.assertEqual(mod.mask_credentials(cut), ('"k": "-----BEGIN PRIVATE KEY-----', 1))

    def test_structural_lists_and_corrections_kept(self):
        rec = {"file_refs": ["app/secrets.py:12-20"], "description": "d",
               "verification": {"corrections": [
                   {"field": "sink_ref", "was": "app/secrets.py:4", "now": "app/secrets.py:9", "stage": "s10"},
                   {"field": "description", "was": "token: hunter22", "now": "ok", "stage": "s10"}]}}
        out, n = mod.mask_record(rec)
        self.assertEqual(out["file_refs"], ["app/secrets.py:12-20"])
        fixes = out["verification"]["corrections"]
        self.assertEqual((fixes[0]["was"], fixes[0]["now"]), ("app/secrets.py:4", "app/secrets.py:9"))
        self.assertEqual((fixes[1]["was"], n), ("token: [REDACTED]", 1))

    def test_raw_fields_still_lose_credential_shapes(self):
        rec = {"sink_ref": "app/x.py:%s" % GH, "also_seen_at": ["a.py:1", GH], "file": "a.py"}
        out, n = mod.mask_record(rec)
        self.assertEqual((out, n), ({"sink_ref": "app/x.py:[REDACTED]", "also_seen_at": ["a.py:1", "[REDACTED]"],
                                     "file": "a.py"}, 2))


if __name__ == "__main__":
    unittest.main()

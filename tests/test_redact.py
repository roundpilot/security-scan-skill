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
B64 = "dXNlcjpw" + "YXNzd29yZA=="
S2 = "Qz7mWp4k" + "Rt9x"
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
    ("app/api.py", 'headers = {"Authorization": "Bearer abcd1234efgh"}', 'headers = {"Authorization": "Bearer [REDACTED]"}',
     "abcd1234efgh"),
    ("app/settings.py", 'API_KEY = """abcd1234efgh"""', 'API_KEY = """[REDACTED]"""', "abcd1234efgh"),
    # a credential shape anywhere: literal form inside a literal, token form outside
    ("app/x.py", 'x = "%s"' % GH, 'x = "[REDACTED]"', GH),
    ("app/db.py", 'URL = "postgres://admin:Sup3rPass@db/app"', 'URL = "postgres://admin:[REDACTED]@db/app"', "Sup3rPass"),
    ("app/cache.py", 'REDIS = "redis://:Sup3rPass@cache:6379/0"', 'REDIS = "redis://:[REDACTED]@cache:6379/0"', "Sup3rPass"),
    ("app/aws.py", "# old key %s was rotated" % AKIA, "# old key [REDACTED] was rotated", AKIA),
    ("app/jwt.py", 'session = "%s"' % JWT, 'session = "[REDACTED]"', JWT),
    ("app/slack.py", 'SLACK = "%s"' % SLACK, 'SLACK = "[REDACTED]"', SLACK),
    ("app/maps.py", 'MAPS = "%s"' % GOOG, 'MAPS = "[REDACTED]"', GOOG),
    ("app/pay.py", 'client = Stripe("%s")' % LIVE, 'client = Stripe("[REDACTED]")', LIVE),
    ("app/keys.py", 'k = "%s"' % PEM_ESC, 'k = "[REDACTED]"', PEM_BODY),
    # inside any quoted literal: NAME=token or NAME: token loses the token
    ("app/run.py", 'cmd = "DB_PASSWORD=%s node app.js"' % PW, 'cmd = "DB_PASSWORD=[REDACTED] node app.js"', PW),
    ("deploy.sh", 'curl -H "Authorization: Bearer abcd1234efgh" https://api.example.com',
     'curl -H "Authorization: Bearer [REDACTED]" https://api.example.com', "abcd1234efgh"),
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
    ("config/app.yml", "url: postgres://admin:Sup3rPass@db/app", "url: postgres://admin:[REDACTED]@db/app", "Sup3rPass"),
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
    # more config files: AWS, MySQL, s3cmd, git, boto, pgpass, systemd, Ansible
    (".aws/credentials", "aws_secret_access_key = wJalrXUtnFEMIabcd1234xyz", "aws_secret_access_key = [REDACTED]",
     "wJalrXUtnFEMIabcd1234xyz"),
    (".aws/config", "aws_session_token=FwoGZXIvYXdzEBYabcd1234", "aws_session_token=[REDACTED]", "FwoGZXIvYXdzEBYabcd1234"),
    ("etc/mysql/my.cnf", "password = %s" % PW, "password = [REDACTED]", PW),
    (".my.cnf", "password=%s" % PW, "password=[REDACTED]", PW),
    (".s3cfg", "secret_key = abcd1234efgh5678", "secret_key = [REDACTED]", "abcd1234efgh5678"),
    (".gitconfig", "\textraheader = AUTHORIZATION: basic YWJjZDEyMzRlZmdo", "\textraheader = AUTHORIZATION: basic [REDACTED]",
     "YWJjZDEyMzRlZmdo"),
    (".boto", "aws_secret_access_key = abcd1234efgh5678", "aws_secret_access_key = [REDACTED]", "abcd1234efgh5678"),
    (".pgpass", "db.example.com:5432:app:admin:%s" % PW, "db.example.com:5432:app:admin:[REDACTED]", PW),
    ("deploy/app.service", "Environment=DB_PASSWORD=%s APP_ENV=prod" % PW, "Environment=DB_PASSWORD=[REDACTED] APP_ENV=prod",
     PW),
    ("deploy/app.socket", 'Environment="API_TOKEN=abcd1234efgh"', 'Environment="API_TOKEN=[REDACTED]"', "abcd1234efgh"),
    ("group_vars/all", "ansible_become_pass: %s" % PW, "ansible_become_pass: [REDACTED]", PW),
    ("host_vars/web1", "db_password: %s" % PW, "db_password: [REDACTED]", PW),
    ("inventory/prod", "web1 ansible_host=10.0.0.5 ansible_password=%s ansible_user=deploy" % PW,
     "web1 ansible_host=10.0.0.5 ansible_password=[REDACTED] ansible_user=deploy", PW),
    ("hosts", "db1 ansible_ssh_pass=%s" % PW, "db1 ansible_ssh_pass=[REDACTED]", PW),
    ("deploy/secrets", "DB_PASSWORD=%s" % PW, "DB_PASSWORD=[REDACTED]", PW),  # no extension, no shebang
    # shell startup files and makefiles
    (".bashrc", "export GITHUB_TOKEN=abcd1234efgh5678", "export GITHUB_TOKEN=[REDACTED]", "abcd1234efgh5678"),
    (".bash_profile", "export DB_PASSWORD=%s" % PW, "export DB_PASSWORD=[REDACTED]", PW),
    (".profile", "API_KEY=abcd1234efgh; export API_KEY", "API_KEY=[REDACTED]; export API_KEY", "abcd1234efgh"),
    (".zshrc", "export NPM_TOKEN=abcd1234efgh5678", "export NPM_TOKEN=[REDACTED]", "abcd1234efgh5678"),
    ("scripts/prod.env.sh", "DB_PASSWORD=%s" % PW, "DB_PASSWORD=[REDACTED]", PW),
    ("Makefile", "API_TOKEN := abcd1234efgh5678", "API_TOKEN := [REDACTED]", "abcd1234efgh5678"),
    ("build/rules.mk", "DB_PASS = %s" % PW, "DB_PASS = [REDACTED]", PW),
    # templates and backups take the type of their inner extension
    (".env.example", "DB_PASSWORD=%s" % PW, "DB_PASSWORD=[REDACTED]", PW),
    ("config/app.yml.j2", "password: %s" % PW, "password: [REDACTED]", PW),
    ("app/settings.py.bak", 'PASSWORD = "%s"' % PW, 'PASSWORD = "[REDACTED]"', PW),
    ("app/settings.py.orig", "password = form_password", None, None),
    ("config/app.ini.dist", "password = %s" % PW, "password = [REDACTED]", PW),
    ("config/app.json.sample", '  "token": "abcd1234efgh",', '  "token": "[REDACTED]",', "abcd1234efgh"),
    ("config/app.conf.tmpl", "token = abcd1234efgh", "token = [REDACTED]", "abcd1234efgh"),
    ("config/app.yaml.template", "api_key: abcd1234efgh", "api_key: [REDACTED]", "abcd1234efgh"),
    # a config value of several words loses every word
    ("config/app.yml", "password: correct horse battery staple",
     "password: [REDACTED] [REDACTED] [REDACTED] [REDACTED]", "correct horse battery staple"),
    (".env", "DB_PASSWORD=abcd efgh ijkl", "DB_PASSWORD=[REDACTED] [REDACTED] [REDACTED]", "abcd efgh ijkl"),
    # the other quote kind inside a literal is a literal of its own
    ("app/x.py", "payload = '{\"password\":\"%s\"}'" % PW, "payload = '{\"password\":\"[REDACTED]\"}'", PW),
    ("app/x.py", "payload = \"{'token': 'abcd1234efgh'}\"", "payload = \"{'token': '[REDACTED]'}\"", "abcd1234efgh"),
    # escaped JSON with quoted keys
    (None, '"body": "{\\"password\\": \\"%s\\"}"' % PW, '"body": "{\\"password\\": \\"[REDACTED]\\"}"', PW),
    (None, '"body": "{\\"token\\":\\"abcd1234efgh\\"}"', '"body": "{\\"token\\":\\"[REDACTED]\\"}"', "abcd1234efgh"),
    # more names: whole-word pass, *_KEY, *_PASS
    (".env", "APP_KEY=base64:abcd1234efgh5678", "APP_KEY=[REDACTED]", "abcd1234efgh5678"),
    ("app/crypto.py", 'ENCRYPTION_KEY = "abcd1234efgh5678"', 'ENCRYPTION_KEY = "[REDACTED]"', "abcd1234efgh5678"),
    ("app/sign.py", 'SIGNING_KEY = b"abcd1234efgh5678"', 'SIGNING_KEY = b"[REDACTED]"', "abcd1234efgh5678"),
    (".env", "DB_PASS=%s" % PW, "DB_PASS=[REDACTED]", PW),
    (".env", "SMTP_PASS=%s" % PW, "SMTP_PASS=[REDACTED]", PW),
    ("src/db.js", 'const pass = "%s";' % PW, 'const pass = "[REDACTED]";', PW),
    ("app/db.py", "if x: pass", None, None),
    # a fallback literal after a sensitive name's lookup
    ("app/settings.py", 'API_KEY = os.environ.get("API_KEY") or "dev-abcd1234efgh"',
     'API_KEY = os.environ.get("API_KEY") or "[REDACTED]"', "dev-abcd1234efgh"),
    ("src/config.js", 'const token = process.env.API_TOKEN || "abcd1234efgh";',
     'const token = process.env.API_TOKEN || "[REDACTED]";', "abcd1234efgh"),
    ("src/config.ts", 'const secret = getenv("JWT_SECRET") ?? "abcd1234efgh";',
     'const secret = getenv("JWT_SECRET") ?? "[REDACTED]";', "abcd1234efgh"),
    # name/value pairs on one line
    ("k8s/env.json", '{"name": "DB_PASSWORD", "value": "%s"}' % PW, '{"name": "DB_PASSWORD", "value": "[REDACTED]"}', PW),
    ("k8s/deploy.yaml", "env: [{name: API_TOKEN, value: abcd1234efgh}]", "env: [{name: API_TOKEN, value: [REDACTED]}]",
     "abcd1234efgh"),
    ("app/Web.config", '  <add key="ApiToken" value="abcd1234efgh" />', '  <add key="[REDACTED]" value="[REDACTED]" />',
     "abcd1234efgh"),
    # typed declarations, #define, XML elements
    ("src/main.rs", 'const API_KEY: &str = "abcd1234efgh";', 'const API_KEY: &str = "[REDACTED]";', "abcd1234efgh"),
    ("src/a.ts", 'let password: string | undefined = "%s";' % PW, 'let password: string | undefined = "[REDACTED]";', PW),
    ("src/a.c", 'char password[] = "%s";' % PW, 'char password[] = "[REDACTED]";', PW),
    ("src/a.h", '#define API_TOKEN "abcd1234efgh"', '#define API_TOKEN "[REDACTED]"', "abcd1234efgh"),
    ("config/app.xml", "  <password>%s</password>" % PW, "  <password>[REDACTED]</password>", PW),
    # command-line flags
    ("deploy.sh", "mysql -u root --password=%s app" % PW, "mysql -u root --password=[REDACTED] app", PW),
    ("deploy.sh", "vault login --token abcd1234efgh", "vault login --token [REDACTED]", "abcd1234efgh"),
    (".github/workflows/ci.yml", "      run: curl -u deploy:abcd1234efgh https://x.example",
     "      run: curl -u deploy:[REDACTED] https://x.example", "abcd1234efgh"),
    ("Dockerfile", 'RUN ./setup --api-key "abcd1234efgh"', 'RUN ./setup --api-key "[REDACTED]"', "abcd1234efgh"),
    ("deploy.sh", "docker login --password-stdin --username deploy", None, None),
    # prose: emphasis between the name and the value
    (PROSE, "**Password:** %s" % PW, "**Password:** [REDACTED]", PW),
    ("README.md", "**Password**: %s" % PW, "**Password**: [REDACTED]", PW),
    # evidence values are never masked
    (".github/workflows/ci.yml", "  authorization: disabled", None, None),
    (".github/workflows/ci.yml", "      persist-credentials: false", None, None),
    (".github/workflows/ci.yml", "    secrets: inherit", None, None),
    (".github/workflows/ci.yml", "  id-token: write", None, None),
    (".env", "PASSWORD_FILE=/run/secrets/db_password", None, None),
    ("package.json", '    "jsonwebtoken": "^8.5.1",', None, None),
    ("app/settings.py", 'PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]', None, None),
    (".env", "TOKEN=$(cat /run/secrets/token)", None, None),
    ("deploy.sh", "TOKEN=$(cat /run/secrets/token)", None, None),
    ("config/app.yml", "password_min_length: 4", None, None),
    ("deploy.sh", 'curl -u "deploy:$DEPLOY_TOKEN" https://x.example', None, None),
    (".env", "DB_PASSWORD=${DB_PASSWORD:-}", None, None),
    (".env", "DB_PASSWORD=${DB_PASSWORD:-hunter2default}", "DB_PASSWORD=${DB_PASSWORD:-[REDACTED]}", "hunter2default"),
    # round 2: auth schemes; base64 padding is no key separator
    (".env", "AUTH_HEADER=Basic %s" % B64, "AUTH_HEADER=Basic [REDACTED]", B64[:-2]),
    ("config/app.yml", "Authorization: Basic %s" % B64, "Authorization: Basic [REDACTED]", B64[:-2]),
    ("config/app.ini", "auth = Basic %s" % B64, "auth = Basic [REDACTED]", B64[:-2]),
    ("README.md", "Authorization: Basic %s" % B64, "Authorization: Basic [REDACTED]", B64[:-2]),
    (PROSE, "send Authorization: Basic %s" % B64, "send Authorization: Basic [REDACTED]", B64[:-2]),
    ("app/x.py", 'H = {"Authorization": "Basic %s"}' % B64, 'H = {"Authorization": "Basic [REDACTED]"}', B64[:-2]),
    ("app/x.py", 'H = {"Authorization": "Bearer %s"}' % JWT, 'H = {"Authorization": "[REDACTED]"}', JWT),  # a shape
    ("deploy.sh", 'curl -H "Authorization: Token abcd1234efgh" https://x.example',
     'curl -H "Authorization: Token [REDACTED]" https://x.example', "abcd1234efgh"),
    ("config/app.yml", "password: Zm9v YmFyYmF6cXV4MTIz=", "password: [REDACTED] [REDACTED]", "YmFyYmF6cXV4MTIz"),
    ("app/x.py", "# Bearer credentials expire after an hour", None, None),
    # round 2: a name is sensitive by its last word
    ("app/models.py", 'primary_key = "id"', None, None),
    ("app/models.py", 'sort_key = "name"', None, None),
    ("app/cache.py", 'cache_key = f"user:{uid}"', None, None),
    ("app/models.py", "foreign_key = 'user_id'", None, None),
    ("config/app.yml", "  token_ttl: 1h", None, None),
    ("config/app.yml", "  auth_mode: oauth2", None, None),
    ("config/app.yml", "  auth_provider: google", None, None),
    ("config/app.yml", "  token_endpoint: https://idp.example/token", None, None),
    (".env", "PASSWORD_FILE=/run/secrets/x", None, None),
    ("app/settings.py", 'secret_key = "abcd1234efgh"', 'secret_key = "[REDACTED]"', "abcd1234efgh"),
    (".env", "API_KEY=abcd1234efgh", "API_KEY=[REDACTED]", "abcd1234efgh"),
    ("src/sign.ts", '  signingKey: "abcd1234efgh",', '  signingKey: "[REDACTED]",', "abcd1234efgh"),
    (".env", "PGPASSWORD=%s" % PW, "PGPASSWORD=[REDACTED]", PW),
    # round 2: integers under a sensitive name
    ("config/app.yml", "password: 1234", "password: [REDACTED]", "1234"),
    ("config/app.yml", "pin: 0000", "pin: [REDACTED]", "0000"),
    ("app/x.py", 'password = "1234567890"', 'password = "[REDACTED]"', "1234567890"),
    # round 2: a sensitive config key's value runs to the end of the line
    ("config/app.yml", "password: abc def=%s" % S2, "password: [REDACTED] [REDACTED]", S2),
    ("config/app.yml", "password: abc %s: x" % S2, "password: [REDACTED] [REDACTED] [REDACTED]", S2),
    ("config/app.yml", "password: $abc %s" % S2, "password: [REDACTED] [REDACTED]", S2),
    ("config/app.yml", "password: {{ a }} %s" % S2, "password: [REDACTED] [REDACTED] [REDACTED] [REDACTED]", S2),
    ("config/app.yml", "password: (%s) x" % S2, "password: [REDACTED] [REDACTED]", S2),
    ("config/app.yml", "password: [%s, other]" % S2, "password: [REDACTED] [REDACTED]", S2),
    ("config/app.yml", "password: x //%s" % S2, "password: [REDACTED] [REDACTED]", S2),
    ("config/app.ini", "password = %s ; rotated" % S2, "password = [REDACTED] ; rotated", S2),
    ("config/app.yml", "password: ${DB_PASS:-%s}" % S2, "password: ${DB_PASS:-[REDACTED]}", S2),
    ("config/app.yml", "password: ${DB_PASS}", None, None),
    (".env", "PASSWORD=$DB_PASS", None, None),
    # round 2: prose tables and backticked values
    (PROSE, "| DB_PASSWORD | %s |" % S2, "| DB_PASSWORD | [REDACTED] |", S2),
    (PROSE, "|password|%s|" % S2, "|password|[REDACTED]|", S2),
    (PROSE, "| `DB_PASSWORD` | `%s` |" % S2, "| `DB_PASSWORD` | `[REDACTED]` |", S2),
    ("README.md", "| password | `%s` | rotated monthly |" % S2, "| password | `[REDACTED]` | rotated monthly |", S2),
    (PROSE, "**Password:** `%s`" % S2, "**Password:** `[REDACTED]`", S2),
    ("README.md", "- **DB_PASSWORD**: `%s`" % S2, "- **DB_PASSWORD**: `[REDACTED]`", S2),
    ("README.md", '- **DB_PASSWORD**: "%s"' % S2, '- **DB_PASSWORD**: "[REDACTED]"', S2),
    ("README.md", "| Name | Value |", None, None),
    # round 2: env lookups with a default
    ("app/x.py", 'SECRET_KEY = os.getenv("DJANGO_SK") or "%s"' % S2, 'SECRET_KEY = os.getenv("DJANGO_SK") or "[REDACTED]"', S2),
    ("src/a.js", "const secret = process.env.S || '%s';" % S2, "const secret = process.env.S || '[REDACTED]';", S2),
    ("src/a.js", "  secret: process.env.S || '%s'," % S2, "  secret: process.env.S || '[REDACTED]',", S2),
    ("app/x.py", 'SECRET_KEY = env("DJANGO_SECRET_KEY", default="%s")' % S2,
     'SECRET_KEY = env("DJANGO_SECRET_KEY", default="[REDACTED]")', S2),
    ("app/x.py", 'SECRET_KEY = config("SECRET_KEY", default="%s")' % S2,
     'SECRET_KEY = config("SECRET_KEY", default="[REDACTED]")', S2),
    ("app/x.py", 'API_TOKEN = os.getenv("API_TOKEN", "%s")' % S2, 'API_TOKEN = os.getenv("API_TOKEN", "[REDACTED]")', S2),
    ("app/x.py", 'debug = os.getenv("DEBUG") or "false"', None, None),
    # round 2: versions take only a prerelease suffix; crypt hashes are no references
    ("app/x.py", 'PASSWORD = "1.0-%s"' % S2, 'PASSWORD = "[REDACTED]"', S2),
    ("config/app.yml", "password: 2024.1-%s" % S2, "password: [REDACTED]", S2),
    ("config/app.yml", "token: 1.4.0-rc.1", None, None),
    ("config/app.yml", "password: $2b$12$%s" % S2, "password: [REDACTED]", S2),
    ("app/x.py", 'PASSWORD = "$%s"' % S2, 'PASSWORD = "[REDACTED]"', S2),
    (".env", "PASSWORD=$%s" % S2, "PASSWORD=[REDACTED]", S2),
    ("app/x.py", 'API_KEY = "/%s"' % S2, 'API_KEY = "[REDACTED]"', S2),
    ("config/app.yml", "token: /%s" % S2, "token: [REDACTED]", S2),
    ("config/app.yml", "password: a.b.%s" % S2, "password: [REDACTED]", S2),
    # round 3: names with any credential word whose last word is no qualifier, plurals included
    (".env", "STRIPE_KEY=abcd1234efgh", "STRIPE_KEY=[REDACTED]", "abcd1234efgh"),
    (".env", "SENDGRID_KEY=SG.abcd1234efgh", "SENDGRID_KEY=[REDACTED]", "abcd1234efgh"),
    ("src/keys.js", 'const API_KEYS = ["abcd1234efgh", "ijkl5678mnop"];', 'const API_KEYS = ["[REDACTED]", "[REDACTED]"];',
     "abcd1234efgh"),
    ("config/app.yml", "tokens: abcd1234efgh ijkl5678mnop", "tokens: [REDACTED] [REDACTED]", "abcd1234efgh"),
    ("config/secrets.yml", "  secret_key_base: 9f3a1c0b7e6d5a4f3e2d", "  secret_key_base: [REDACTED]", "9f3a1c0b7e6d5a4f3e2d"),
    (".npmrc", "_auth=c2VjcmV0dXNlcg", "_auth=[REDACTED]", "c2VjcmV0dXNlcg"),
    ("config/docker.json", '{"auths": {"r.io": {"auth": "c2VjcmV0dXNlcg"}}}', '{"auths": {"r.io": {"auth": "[REDACTED]"}}}',
     "c2VjcmV0dXNlcg"),
    ("config/app.yml", '"Authorization": "abcd1234efgh"', '"Authorization": "[REDACTED]"', "abcd1234efgh"),
    ("app/keys.py", 'PUBLISHABLE_KEY = "pk_test_abcd1234"', None, None),
    ("app/keys.py", 'public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"', None, None),
    ("app/auth.py", 'token_type = "bearer"', None, None),
    ("app/auth.py", 'password_hash = "pbkdf2_sha256"', None, None),
    ("app/aws.py", 'api_key_id = "AKID1234"', None, None),
    ("app/settings.py", 'AUTH_BACKEND = "django.contrib.auth.backends.ModelBackend"', None, None),
    ("app/settings.py", 'AUTH_USER_MODEL = "accounts.User"', None, None),
    # round 3: auth= takes a tuple of literals
    ("app/api.py", 'requests.get(url, auth=("admin", "%s"))' % PW, 'requests.get(url, auth=("[REDACTED]", "[REDACTED]"))', PW),
    # round 3: an auth scheme only in an authorization context, any token after it
    ("config/app.yml", "Authorization: Bearer changeme-token", "Authorization: Bearer [REDACTED]", "changeme-token"),
    (".env", "AUTHORIZATION=Bearer changeme-token", "AUTHORIZATION=Bearer [REDACTED]", "changeme-token"),
    ("config/app.ini", "authorization = Token q8w7e6r5t4", "authorization = Token [REDACTED]", "q8w7e6r5t4"),
    ("config/app.yml", "Authorization: Bearer SECRETVALUEHERE", "Authorization: Bearer [REDACTED]", "SECRETVALUEHERE"),
    ("config/app.yml", 'auth: Digest username="admin", response="6629fae49393a05397450978507c4ef1"',
     'auth: Digest username="admin", response="[REDACTED]"', "6629fae49393a05397450978507c4ef1"),
    ("app/x.py", "h = {'Authorization': 'Token abcd1234efgh'}", "h = {'Authorization': 'Token [REDACTED]'}", "abcd1234efgh"),
    ("app/x.js", "fetch(u, {headers: {Authorization: `Bearer abcd1234efgh`}})",
     "fetch(u, {headers: {Authorization: `Bearer [REDACTED]`}})", "abcd1234efgh"),
    ("app/auth.py", "return Response('Login required', 401, {'WWW-Authenticate': 'Basic realm=\"Login Required\"'})",
     None, None),
    ("app/auth.py", "resp.headers['WWW-Authenticate'] = 'Bearer realm=\"api\"'", None, None),
    ("src/Lexer.java", "    Token nextToken = lexer.next();", None, None),
    ("src/Parser.java", "    public Token nextToken() {", None, None),
    ("src/Parser.cs", "    private Token lookahead1;", None, None),
    ("db/schema.sql", "  token varchar2(64) NOT NULL,", None, None),
    ("app/x.rb", 'request.headers["Authorization"] = "Token token=#{api_key}"', None, None),
    # round 3: inventory rules only for inventory files; group_vars/host_vars are YAML
    ("shop/inventory/settings.py", 'SECRET_KEY = os.getenv("SECRET_KEY", "%s")' % S2,
     'SECRET_KEY = os.getenv("SECRET_KEY", "[REDACTED]")', S2),
    ("shop/inventory/views.py", "User(email=email, password=hashed_pw, name=name)", None, None),
    ("shop/inventory/client.py", 'token = request.headers.get("Authorization")', None, None),
    ("inventory/group_vars/all", "ansible_password: correct horse %s" % S2,
     "ansible_password: [REDACTED] [REDACTED] [REDACTED]", S2),
    ("ansible/inventory/prod/host_vars/db1", "ansible_become_password: two words %s" % S2,
     "ansible_become_password: [REDACTED] [REDACTED] [REDACTED]", S2),
    # round 3: comments by file type
    ("config/app.yml", "password: abc ;%s" % S2, "password: [REDACTED] [REDACTED]", S2),
    ("config/app.yml", "password: abc ; %s" % S2, "password: [REDACTED] [REDACTED] [REDACTED]", S2),
    ("config/app.ini", "password = abcd1234 ;rotated", "password = [REDACTED] ;rotated", "abcd1234"),
    # round 3: a reference holding a literal is no reference
    ("config/app.yml", "password: $(echo %s)" % S2, "password: [REDACTED] [REDACTED]", S2),
    (".env", "DB_PASSWORD=$(echo %s)" % S2, "DB_PASSWORD=[REDACTED] [REDACTED]", S2),
    ("config/app.yml", "password: {{ vault_db_password }}", None, None),
    ("playbook.yml", "    password: \"{{ '%s' | password_hash('sha512') }}\"" % S2,
     "    password: \"{{ '[REDACTED]' | password_hash('sha512') }}\"", S2),
    ("config/app.yml", 'password: {{ "%s" }}' % S2, 'password: {{ "[REDACTED]" }}', S2),
    # round 3: lookups only in lookup calls; defaults among keyword arguments
    ("app/x.py", '@click.option("--password", "-p", prompt=True, hide_input=True)', None, None),
    ("app/x.py", 'log.info("token", "refreshed")', None, None),
    ("app/x.py", 'k = config("SECRET_KEY", cast=str, default="%s")' % S2,
     'k = config("SECRET_KEY", cast=str, default="[REDACTED]")', S2),
    ("app/x.rb", 'k = ENV.fetch("SECRET_KEY_BASE", "%s")' % S2, 'k = ENV.fetch("SECRET_KEY_BASE", "[REDACTED]")', S2),
    ("app/x.php", "$pw = getenv('DB_PASSWORD') ?: '%s';" % S2, "$pw = getenv('DB_PASSWORD') ?: '[REDACTED]';", S2),
    # round 3: numbers under a sensitive name, also unquoted in code; versions need two dots or a range sign
    ("app/x.py", "PIN = 98765432", "PIN = [REDACTED]", "98765432"),
    ("src/a.js", "const config = { password: 98765432 };", "const config = { password: [REDACTED] };", "98765432"),
    ("config/app.yml", "password: 12.34", "password: [REDACTED]", "12.34"),
    # round 3: legacy ENV and a literal followed by more words
    ("Dockerfile", "ENV DB_PASSWORD correct horse %s" % S2, "ENV DB_PASSWORD [REDACTED] [REDACTED] [REDACTED]", S2),
    ("config/app.yml", "password: 'a' %s" % S2, "password: '[REDACTED]' [REDACTED]", S2),
    # round 3: a table's value cells, not its descriptions
    ("README.md", "| POSTGRES_PASSWORD | Database password | %s |" % S2,
     "| POSTGRES_PASSWORD | Database password | [REDACTED] |", S2),
    ("README.md", "| `api_key` | string | Your API key |", None, None),
    (PROSE, "| DB_PASSWORD | correct horse %s |" % S2, "| DB_PASSWORD | [REDACTED] [REDACTED] [REDACTED] |", S2),
    ("config/app.yml", "  Authorization: Digest abcd1234efgh", "  Authorization: Digest [REDACTED]", "abcd1234efgh"),
    ("README.md", "Send `Authorization: Bearer <token>` with each call.", None, None),
    ("app/x.py", 'k = env.str("DB_PASSWORD", default="%s")' % S2, 'k = env.str("DB_PASSWORD", default="[REDACTED]")', S2),
    ("config/app.yml", "token: 3.1-alpha", None, None),
    ("security-scan/findings.json", '      "source_ref": "app/auth.py:18",', None, None),
    ("config/app.yml", "  secrets.yml: 4", None, None),
    ("config/app.yml", "password: Bearer abc %s" % S2, "password: Bearer [REDACTED] [REDACTED]", S2),
]

# (file, text, expected masked text, credential values): values that span lines
MULTILINE = [
    ("config/app.yml", "db:\n  password: |\n    s3cretValue99\n    m0reLine99\n  user: app\n",
     "db:\n  password: |\n    [REDACTED]\n    [REDACTED]\n  user: app\n", ["s3cretValue99", "m0reLine99"]),
    ("config/app.yml", "note: >-\n  f0ldedValue88 and more\nother: 1\n",
     "note: >-\n  f0ldedValue88 and more\nother: 1\n", []),
    ("config/app.yml", "private_key: >-\n  f0ldedValue88 and more\nother: 1\n",
     "private_key: >-\n  [REDACTED] [REDACTED] [REDACTED]\nother: 1\n", ["f0ldedValue88"]),
    ("config/app.yml", "token:\n  t0kenValue77\nother: 1\n", "token:\n  [REDACTED]\nother: 1\n", ["t0kenValue77"]),
    ("config/app.yml", "secret:\n  - abcd1234efgh\n  - ijkl5678mnop\n", "secret:\n  - [REDACTED]\n  - [REDACTED]\n",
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
    ("src/keys.js", 'const API_TOKEN = [\n  "abcd1234efgh",\n  "ijkl5678mnop",\n];\n',
     'const API_TOKEN = [\n  "[REDACTED]",\n  "[REDACTED]",\n];\n', ["abcd1234efgh", "ijkl5678mnop"]),
    ("keys/id_rsa", "-----BEGIN RSA PRIVATE KEY-----\n%s\nZm9vYmFy\n-----END RSA PRIVATE KEY-----\n" % PEM_BODY,
     "-----BEGIN RSA PRIVATE KEY-----\n", [PEM_BODY]),
    ("keys/id_rsa", "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,AB\n\n%s\n" % PEM_BODY,
     "-----BEGIN RSA PRIVATE KEY-----\n", [PEM_BODY]),
    ("k8s/deploy.yaml", "env:\n  - name: DB_PASSWORD\n    value: %s\n  - name: LOG_LEVEL\n    value: debug\n" % PW,
     "env:\n  - name: DB_PASSWORD\n    value: [REDACTED]\n  - name: LOG_LEVEL\n    value: debug\n", [PW]),
    ("bin/run", "#!/bin/sh\nDB_PASSWORD=%s ./server --port 80\n" % PW, "#!/bin/sh\nDB_PASSWORD=[REDACTED] ./server --port 80\n",
     [PW]),
    ("bin/run", "#!/usr/bin/env python3\npassword = form_password\n", "#!/usr/bin/env python3\npassword = form_password\n",
     []),
    ("app/x.py", 'API_TOKEN = os.getenv(\n    "API_TOKEN", "%s")\n' % S2, 'API_TOKEN = os.getenv(\n    "API_TOKEN", "[REDACTED]")\n',
     [S2]),
    ("src/keys.js", 'const API_TOKEN = [ // rotated\n  "abcd1234efgh",\n];\n',
     'const API_TOKEN = [ // rotated\n  "[REDACTED]",\n];\n', ["abcd1234efgh"]),
    ("app/x.py", 'print(\n    "token", "hello world")\n', 'print(\n    "token", "hello world")\n', []),
]


def _mask(path, text):
    return mod.mask_credentials(text, kind="prose") if path == PROSE else mod.mask_credentials(text, path)


def _leaks(secret, text):
    """True when any 4-character piece of secret is still in text."""
    return any(secret[i:i + 4] in text for i in range(len(secret) - 3))


def _check(path, text, snippet):
    """The snippet check's problems for snippet quoted from text saved at path (no path: a .py file)."""
    import tempfile
    rel = path or "app/unknown.py"
    with tempfile.TemporaryDirectory() as root:
        full = os.path.join(root, *rel.split("/"))
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text if text.endswith("\n") else text + "\n")
        n = len(text.splitlines())
        f = {"id": "x", "file": rel, "line_start": 1, "line_end": n, "code_snippet": snippet,
             "source_ref": rel + ":1", "sink_ref": rel + ":1"}
        problems = []
        chk.check_finding(f, root, problems)
        return problems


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
        for path, text, _, _ in CORPUS + MULTILINE:
            if path != PROSE:
                with self.subTest(path=path, text=text):
                    self.assertEqual(_check(path, text, _mask(path, text)[0]), [])

    def test_snippet_check_rejects_an_unmasked_credential(self):
        for path, text, _, secret in CORPUS + MULTILINE:
            if path != PROSE and secret:
                with self.subTest(path=path, text=text):
                    problems = _check(path, text, text)
                    self.assertEqual(len(problems), 1)
                    self.assertIn("unredacted credential", problems[0])
                    self.assertFalse(any(s in problems[0] for s in ([secret] if isinstance(secret, str) else secret)))

    def test_adversarial_40kb_lines_mask_and_check_fast(self):
        import time

        def rep(unit):
            return (unit * (40000 // len(unit) + 1))[:40000]
        shapes = [("a.sh", rep("--token a ")), ("a.py", rep("--token a ")), ("a.md", rep("--token a ")),
                  ("a.yml", rep("password : a ")), (".env", rep("password : a ")), ("a.md", rep("**password**: ")),
                  ("a.py", "x = " + rep("sk-")), ("a.json", rep('"key":"token",')), ("a.yml", rep("name: password "))]
        for path, line in shapes:
            with self.subTest(path=path, line=line[:20]):
                start = time.perf_counter()
                problems = _check(path, line, mod.mask_credentials(line, path)[0])
                self.assertEqual(problems, [])
                self.assertLess(time.perf_counter() - start, 0.5)

    def test_dotted_camel_values_mask_fast(self):
        import time
        for path, line in (("a.yml", "password: a." + "Aa" * 20000 + "!"), ("a.py", 'password = "a.' + "Aa" * 20000 + '!"')):
            with self.subTest(path=path):
                start = time.perf_counter()
                self.assertEqual(_check(path, line, mod.mask_credentials(line, path)[0]), [])
                self.assertLess(time.perf_counter() - start, 0.5)

    def test_a_40kb_line_masks_and_checks_fast(self):
        import time
        unit = 'x%d = {"password": "%s", "note": "plain text here", "url": "https://example.com/a/b"}, '
        line = "".join(unit % (i, PW) for i in range(400))[:40000]
        start = time.perf_counter()
        masked = mod.mask_credentials(line, "app/big.js")[0]
        problems = _check("app/big.js", line, masked)
        elapsed = time.perf_counter() - start
        self.assertEqual(problems, [])
        self.assertFalse(PW in masked)
        self.assertLess(elapsed, 2.0)  # about 0.1 s here; the bound only catches a quadratic scan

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

    def test_unquoted_value_tokens(self):
        self.assertEqual(mod.mask_credentials("token: " + GH), ("token: [REDACTED]", 1))
        self.assertEqual(mod.mask_credentials("DB_PASSWORD=abcd efgh", kind="prose"), ("DB_PASSWORD=[REDACTED] efgh", 1))
        # a config value of several words loses every word
        self.assertEqual(mod.mask_credentials("DB_PASSWORD=abcd efgh", ".env"), ("DB_PASSWORD=[REDACTED] [REDACTED]", 2))
        self.assertEqual(mod.mask_credentials("TOKEN=x %s y" % GH, ".env"),
                         ("TOKEN=[REDACTED] [REDACTED] [REDACTED]", 3))

    def test_token_shape_in_literal_without_key(self):
        self.assertEqual(mod.mask_credentials('x = "%s"' % GH), ('x = "[REDACTED]"', 1))

    def test_url_password_only(self):
        self.assertEqual(mod.mask_credentials('URL = "postgres://u:pw1@h/db"'),
                         ('URL = "postgres://u:[REDACTED]@h/db"', 1))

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

    def test_checker_uses_the_masker(self):
        self.assertIs(chk.mask_lines, mod.mask_lines)
        self.assertFalse(hasattr(mod, "token_ok"))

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

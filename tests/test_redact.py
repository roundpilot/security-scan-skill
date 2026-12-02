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
    ("app/Web.config", '  <add key="ApiToken" value="abcd1234efgh" />', '  <add key="ApiToken" value="[REDACTED]" />',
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
     'auth: Digest username="[REDACTED]", response="[REDACTED]"', "6629fae49393a05397450978507c4ef1"),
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
    ("app/x.py", '@click.option("--password", "-p", prompt=True, hide_input=True)',
     '@click.option("--password", "[REDACTED]", prompt=True, hide_input=True)', "-p"),  # round 4 L2: no prose
    ("app/x.py", 'log.info("token", "refreshed")', 'log.info("token", "[REDACTED]")', "refreshed"),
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
    ("config/app.yml", "password: Bearer abc %s" % S2, "password: [REDACTED] [REDACTED] [REDACTED]", S2),
    # round 4 L1: a word that ends in a credential word is sensitive; O2: a bare `key` only in config files
    (".env", "AUTHKEY=abcd1234efgh", "AUTHKEY=[REDACTED]", "abcd1234efgh"),
    ("config/app.yml", "APIKEYS: abcd1234efgh", "APIKEYS: [REDACTED]", "abcd1234efgh"),
    ("app/x.py", 'DBPASSWORDS = "abcd1234efgh"', 'DBPASSWORDS = "[REDACTED]"', "abcd1234efgh"),
    ("app/x.py", 'primarykey = "id"', None, None),
    ("src/a.js", "for (let key = 0; key < n; key++) {", None, None),
    ("src/a.js", "const key = 'Enter';", None, None),
    ("config/app.yml", "key: abcd1234efgh", "key: [REDACTED]", "abcd1234efgh"),
    (".env", "export KEY=abcd1234efgh", "export KEY=[REDACTED]", "abcd1234efgh"),
    # round 4 L3: a scheme after a sensitive name inside a literal; L4: under a credential name the value goes whole
    # (round 5 N4.1: a name ending in a credential word loses the scheme word too; one ending in auth keeps it)
    ("deploy.sh", 'curl -H "X-Auth-Token: Bearer %s" https://x' % S2, 'curl -H "X-Auth-Token: [REDACTED] [REDACTED]" https://x',
     S2),
    ("deploy.sh", 'curl -H "X-Auth: Bearer %s" https://x' % S2, 'curl -H "X-Auth: Bearer [REDACTED]" https://x', S2),
    ("app/x.py", 'cmd = "API_TOKEN=Bearer %s node app.js"' % S2, 'cmd = "API_TOKEN=[REDACTED] [REDACTED] node app.js"', S2),
    ("app/x.py", "auth_header = 'bearer %s'" % S2, "auth_header = 'bearer [REDACTED]'", S2),
    (".env", 'AUTH_HEADER="bearer %s"' % S2, 'AUTH_HEADER="bearer [REDACTED]"', S2),
    ("app/x.py", 'password = "token correct horse"', 'password = "[REDACTED]"', "correct horse"),
    ("app/x.py", 'password = "basic realm=mysecret"', 'password = "[REDACTED]"', "mysecret"),
    ("app/x.py", 'password = "digest k=mysecret"', 'password = "[REDACTED]"', "mysecret"),
    ("config/app.yml", "password: Digest x=secret123", "password: [REDACTED] [REDACTED]", "secret123"),
    ("config/app.yml", "password: Digest one %s" % S2, "password: [REDACTED] [REDACTED] [REDACTED]", S2),
    # round 4 L5: Digest with escaped quotes keeps its escapes
    ("config/app.json", '{"Authorization": "Digest username=\\"admin\\", response=\\"6629fae49393a053\\""}',
     '{"Authorization": "Digest username=\\"[REDACTED]\\", response=\\"[REDACTED]\\""}', "6629fae49393a053"),
    ("app/x.py", 'h = "Authorization: Digest username=\\"admin\\", response=\\"6629fae49393a053\\""',
     'h = "Authorization: Digest username=\\"[REDACTED]\\", response=\\"[REDACTED]\\""', "6629fae49393a053"),
    # round 4 O3: a scheme word and one token is a credential; and three or more words are prose
    ("src/a.js", 'throw new Error("Bearer token required");', None, None),
    ("app/x.py", 'raise AuthError("Basic authentication failed")', None, None),
    ("app/x.py", 'MSG = "Token expired"', 'MSG = "Token [REDACTED]"', "expired"),
    ("app/x.py", 'h = "Bearer %s"' % S2, 'h = "Bearer [REDACTED]"', S2),
    # round 4 O5: a type after `authorization` in code is no credential
    ("app/api.py", "def handler(authorization: Token | None = None):", None, None),
    ("src/a.kt", "    val authorization: Token = parse(raw)", None, None),
    # round 4: a reference after a scheme is evidence
    ("deploy.sh", 'curl -H "Authorization: Bearer $token" https://x', None, None),
    (".github/workflows/ci.yml", '        run: curl -H "Authorization: Bearer ${{ secrets.GITHUB_TOKEN }}" https://x', None,
     None),
    # round 4 L2: a sensitive name as a call's literal argument loses the literal arguments after it
    ("src/A.java", 'props.put("password", "correct horse battery");', 'props.put("password", "[REDACTED]");',
     "correct horse battery"),
    ("app/x.py", 'app.config.get("SECRET_KEY", "dev-secret")', 'app.config.get("SECRET_KEY", "[REDACTED]")', "dev-secret"),
    ("app/x.py", 'settings.get("API_KEY", "abcd1234efgh")', 'settings.get("API_KEY", "[REDACTED]")', "abcd1234efgh"),
    ("app/x.py", 'conf.set("db", "password", "abcd1234efgh", "x9y8z7w6")', 'conf.set("db", "password", "[REDACTED]", "[REDACTED]")',
     "x9y8z7w6"),
    ("app/x.py", 'log.info("token", "was refreshed")', None, None),
    ("app/x.py", 'print("password", "is too short")', None, None),
    ("src/a.js", "localStorage.setItem('token', token);", None, None),
    ("app/x.py", 'fields = ("username", "password", "email")', None, None),
    # round 4 L11: a number under a credential name in a comparison or an arrow
    ("app/x.py", "if pin == 98765432:", "if pin == [REDACTED]:", "98765432"),
    ("src/a.php", "    'pin' => 98765432,", "    'pin' => [REDACTED],", "98765432"),
    # round 4: literals joined to a credential literal, and a DSN's password
    ("app/x.py", 'TOKEN = "abcd" + "%s" + suffix' % S2, 'TOKEN = "[REDACTED]" + "[REDACTED]" + suffix', S2),
    ("deploy.sh", "PASSWORD='a'%s ./run" % S2, "PASSWORD='[REDACTED]'[REDACTED] ./run", S2),
    ("src/a.go", 'sql.Open("mysql", "root:%s@tcp(db:3306)/app")' % S2, 'sql.Open("mysql", "root:[REDACTED]@tcp(db:3306)/app")',
     S2),
    ("deploy.sh", 'export API_TOKEN="$1"', None, None),
    # round 4 O1: a value in a one-line JSON or flow object ends at its comma or brace
    ("config/db.json", '{"password": "%s", "host": "db"}' % PW, '{"password": "[REDACTED]", "host": "db"}', PW),
    ("config/app.json", '{"db": {"password": "%s", "user": "a"}, "x": 1}' % PW,
     '{"db": {"password": "[REDACTED]", "user": "a"}, "x": 1}', PW),
    ("config/app.yml", "creds: {user: a, password: %s, host: db}" % S2, "creds: {user: a, password: [REDACTED], host: db}", S2),
    ("config/app.yml", "creds: {password: two words %s, host: db}" % S2,
     "creds: {password: [REDACTED] [REDACTED] [REDACTED], host: db}", S2),
    # round 4 L8: a literal glued to more text loses all of it
    (".env", "DB_PASSWORD='a'%s" % S2, "DB_PASSWORD='[REDACTED]'[REDACTED]", S2),
    (".env", 'DB_PASSWORD="a""%s"' % S2, 'DB_PASSWORD="[REDACTED]""[REDACTED]"', S2),
    ("config/app.yml", "password: 'a''%s'" % S2, "password: '[REDACTED]''[REDACTED]'", S2),
    # round 4 L9: .properties and Dockerfile comments start a line only
    ("app.properties", "spring.datasource.password=abc !secret123", "spring.datasource.password=[REDACTED] [REDACTED]",
     "secret123"),
    ("app.properties", "db.password=abc #secret123", "db.password=[REDACTED] [REDACTED]", "secret123"),
    ("Dockerfile", "ENV DB_PASSWORD abc #secret123", "ENV DB_PASSWORD [REDACTED] [REDACTED]", "secret123"),
    ("Dockerfile", "ENV DB_PASSWORD=abc #secret123", "ENV DB_PASSWORD=[REDACTED] [REDACTED]", "secret123"),
    ("Dockerfile", "ENV DB_PASSWORD=two words %s APP_ENV=prod" % S2, "ENV DB_PASSWORD=[REDACTED] [REDACTED] [REDACTED] APP_ENV=prod",
     S2),
    # round 4 L10: a table's value cell of a literal and words loses all of it
    ("README.md", "| DB_PASSWORD | `a` s3cret123 |", "| DB_PASSWORD | `[REDACTED]` [REDACTED] |", "s3cret123"),
    # round 4 P3: a command substitution loses each word, as config values do
    ("deploy.sh", "DB_PASSWORD=$(echo secret123)", "DB_PASSWORD=[REDACTED] [REDACTED]", "secret123"),
    ("Makefile", "export DB_PASSWORD=$(echo secret123)", "export DB_PASSWORD=[REDACTED] [REDACTED]", "secret123"),
    # round 4: emphasis between a config key and its colon
    ("config/app.yml", "  **password**: %s" % S2, "  **password**: [REDACTED]", S2),
    # round 4 L6: a template's literals are values, except the arguments of a lookup or a hash filter
    ("config/app.yml", "password: \"{{ pw | default('%s', true) }}\"" % S2,
     "password: \"{{ pw | default('[REDACTED]', true) }}\"", S2),
    ("config/app.yml", "password: \"{{ lookup('env', 'DB_PASSWORD') | default('%s') }}\"" % S2,
     "password: \"{{ lookup('env', 'DB_PASSWORD') | default('[REDACTED]') }}\"", S2),
    ("config/app.yml", "password: {{ a }} %s {{ 'b' }}" % S2,
     "password: [REDACTED] [REDACTED] [REDACTED] [REDACTED] [REDACTED] [REDACTED] [REDACTED]", S2),
    # round 4: prose names a value after a credential name: a literal, a word with letters and digits, NAME=words
    (PROSE, "the api_key ab12cd34ef was rotated", "the api_key [REDACTED] was rotated", "ab12cd34ef"),
    (PROSE, "sets `password` to `hunter22x`", "sets `password` to `[REDACTED]`", "hunter22x"),
    (PROSE, "DB_PASSWORD=correct horse, which is weak", "DB_PASSWORD=[REDACTED] [REDACTED], which is weak", "correct horse"),
    (PROSE, "The password is hashed with bcrypt.", None, None),
    (PROSE, "the `password` field is required", None, None),
    (PROSE, "The token expires after 3600 seconds.", None, None),
    (PROSE, "pass `user_input2` to `eval` and pin `v1.2.3`", None, None),  # pass, pin: verbs in prose
    ("README.md", "the OAuth `state1` parameter is not checked", None, None),
    # round 4 O4: a file name with any known extension names no credential
    (PROSE, "see src/auth.cpp:18 and db/auth.sql:10", None, None),
    ("app/x.py", 'REF = "infra/secrets.tf:4"', None, None),
    ("README.md", "The token check lives in `src/token.hpp:40`.", None, None),
    # round 5 N6.2: prose NAME=words go on only after a masked first word, and stop at the next NAME= word
    ("README.md", "DB_PASSWORD=%s DB_HOST=localhost" % S2, "DB_PASSWORD=[REDACTED] DB_HOST=localhost", S2),
    ("README.md", "Set DB_PASSWORD=true locally", None, None),
    # round 5 N3: what follows a closing quote by file kind: code and markup only an adjacent literal; shell up to an
    # operator; a config value to its end
    ("web.config", '<add key="ApiToken" value="%s"/>' % S2, '<add key="ApiToken" value="[REDACTED]"/>', S2),
    ("app/x.py", 'password = "%s"[0]' % S2, 'password = "[REDACTED]"[0]', S2),
    ("app/x.py", 'if password == "%s"&&ok:' % S2, 'if password == "[REDACTED]"&&ok:', S2),
    ("app/x.py", 'password = "%s"%%pw', None, None),
    ("src/a.html", '<input name="password" value={x}/>', None, None),
    ("deploy.sh", "DB_PASSWORD='a'%s" % S2, "DB_PASSWORD='[REDACTED]'[REDACTED]", S2),
    ("deploy.sh", "DB_PASSWORD=$(echo %s); ./run" % S2, "DB_PASSWORD=[REDACTED] [REDACTED]; ./run", S2),
    (".env", "DB_PASSWORD='a',%s" % S2, "DB_PASSWORD='[REDACTED]'[REDACTED]", S2),
    ("Dockerfile", 'ENV DB_PASSWORD="a b=c"%s' % S2, 'ENV DB_PASSWORD="[REDACTED]"[REDACTED]', S2),
    ("config/app.json", '  "password": "%s",' % S2, '  "password": "[REDACTED]",', S2),
    # round 5 N4: the scheme rule only under a name ending in auth, authorization or header(s); Digest spans on their own
    ("app/x.py", 'auth_password = "digest k=%s"' % S2, 'auth_password = "[REDACTED]"', S2),
    ("config/app.yml", "auth_password: Digest x=%s" % S2, "auth_password: [REDACTED] [REDACTED]", S2),
    ("config/app.json", '{"auth_header": "bearer %s"}' % S2, '{"auth_header": "bearer [REDACTED]"}', S2),
    ("config/app.yml", "x: {auth_header: bearer %s, password: pw1}" % S2,
     "x: {auth_header: bearer [REDACTED], password: [REDACTED]}", S2),
    ("Dockerfile", "ENV AUTH_HEADER=bearer %s DB_PASSWORD=pw1" % S2, "ENV AUTH_HEADER=bearer [REDACTED] DB_PASSWORD=[REDACTED]", S2),
    ("app/x.py", '{"auth": "digest response=%s", "Authorization": "Digest response=%s"}' % (S2, S2),
     '{"auth": "digest response=[REDACTED]", "Authorization": "Digest response=[REDACTED]"}', S2),
    (".github/workflows/ci.yml", "          Authorization: Bearer ${{ secrets.GITHUB_TOKEN }}", None, None),
    ("config/app.yml", "Authorization: Bearer {{ token }}", None, None),
    # round 5 N5: a template is a placeholder only when no block holds a literal; any block's literal is masked
    ("config/app.yml", "password: \"{{ a }} {{ pw | default('%s') }}\"" % S2,
     "password: \"{{ a }} {{ pw | default('[REDACTED]') }}\"", S2),
    ("config/app.yml", "password: {{ a }} {{ '%s' }}" % S2, "password: {{ a }} {{ '[REDACTED]' }}", S2),
    ("config/app.yml", "password: \"Bearer {{ pw | default('%s') }}\"" % S2,
     "password: \"Bearer {{ pw | default('[REDACTED]') }}\"", S2),
    ("config/app.yml", "db_password: \"{{ a }}{{ b | default('%s') }}\"" % S2,
     "db_password: \"{{ a }}{{ b | default('[REDACTED]') }}\"", S2),
    ("config/app.yml", 'password: "{{ a }} {{ b }}"', None, None),
    # round 5 N6: brackets match by type, table cells keep their delimiters, a DSN is Go's (not mailto:), extensions
    # with digits name files, more qualifier last words, an all-caps KEY in code
    ("config/app.yml", "creds: {password: a) %s, host: db}" % S2, "creds: {password: [REDACTED] [REDACTED], host: db}", S2),
    ("README.md", "| DB_PASSWORD | `correct horse` %s |" % S2, "| DB_PASSWORD | `[REDACTED]` [REDACTED] |", S2),
    ("app/x.py", 'link = "mailto:user@example.com"', None, None),
    ("src/a.go", 'sql.Open("mysql", "root:%s@/app")' % S2, 'sql.Open("mysql", "root:[REDACTED]@/app")', S2),
    ("README.md", "See templates/secrets.j2:4 for the value.", None, None),
    ("app/x.py", "if user.auth_level == 0:", None, None),
    ("app/config.py", "ACCESS_TOKEN_EXPIRE_MINUTES = 30", None, None),
    ("app/x.py", 'os.getenv("AUTH_DISABLED", "1")', None, None),
    ("app/x.py", 'r.headers.set("X-Auth-User", "admin")', None, None),
    ("app/x.py", 'KEY = b"%s"' % S2, 'KEY = b"[REDACTED]"', S2),
    ("app/x.py", 'KEYS = ["%s"]' % S2, 'KEYS = ["[REDACTED]"]', S2),
    # breaker B3: an interpolation cut by inner quotes is one value; a make assignment takes its line, a recipe line
    # stays shell; a DSN needs no scheme
    ("config/x.rb", 'password = "#{ENV.fetch("DB_PASSWORD", "%s")}"' % S2, 'password = "[REDACTED]"', S2),
    ("src/a.php", '$password = "{$cfg["pw"]}%s";' % S2, '$password = "[REDACTED]";', S2),
    ("Makefile", "DB_PASSWORD := ab;%s # c" % S2, "DB_PASSWORD := [REDACTED] # c", S2),
    ("Makefile", "\tDB_PASSWORD=%s; ./run" % S2, "\tDB_PASSWORD=[REDACTED]; ./run", S2),
    ("app/x.py", 'PROXY = "user:%s@proxy.corp:3128"' % S2, 'PROXY = "user:[REDACTED]@proxy.corp:3128"', S2),
    ("app/x.py", 'xmpp = "xmpp:user@example.com"', None, None),
    # breaker B4: a reference after a scheme word stays only as the whole rest, with no literal
    ("config/a.yml", "Authorization: Bearer ${{ secrets.X }}%s" % S2, "Authorization: Bearer [REDACTED]", S2),
    ("config/a.yml", "Authorization: Bearer {{ a }} {{ pw | default('%s') }}" % S2,
     "Authorization: Bearer {{ a }} {{ pw | default('[REDACTED]') }}", S2),
    ("app/x.py", 'h = {"Authorization": "Bearer " + os.getenv("T", "%s")}' % S2,
     'h = {"Authorization": "Bearer " + os.getenv("T", "[REDACTED]")}', S2),
    ("config/a.yml", "Authorization: Bearer {{ a }} {{ b }}", None, None),
    # breaker B5: KEY only as a whole name, bytes no qualifier, a file extension followed by digits
    ("app/x.py", "KEY_UP = 38", None, None),
    ("app/x.py", 'SECRET_KEY_BYTES = b"%s"' % S2, 'SECRET_KEY_BYTES = b"[REDACTED]"', S2),
    ("README.md", "See config/secrets.yml2:4 for the value.", None, None),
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
    # round 4 L7: a quoted word in a trailing comment does not stop a multi-line value
    ("app/settings.py", 'API_TOKENS = [\n    "abcd1234efgh",  # rotated from "old"\n]\n',
     'API_TOKENS = [\n    "[REDACTED]",  # rotated from "old"\n]\n', ["abcd1234efgh"]),
    ("app/settings.py", 'SECRET = (\n    "abcd1234efgh"  # was "x9"\n)\n', 'SECRET = (\n    "[REDACTED]"  # was "x9"\n)\n',
     ["abcd1234efgh"]),
    # round 4: a value on the line after its name, a backslash, a call's name argument
    ("src/a.ts", 'const apiToken =\n  "abcd1234efgh";\n', 'const apiToken =\n  "[REDACTED]";\n', ["abcd1234efgh"]),
    ("app/x.py", 'API_KEY = \\\n    "abcd1234efgh"\n', 'API_KEY = \\\n    "[REDACTED]"\n', ["abcd1234efgh"]),
    # task-R-fix5.md N1.2: a mapping opens no value; each of its lines is judged by its own key
    ("app/x.py", 'API_KEYS = {\n    "prod_token": "abcd1234efgh",\n    "dev": os.environ["K"],\n}\nOTHER = "x"\n',
     'API_KEYS = {\n    "prod_token": "[REDACTED]",\n    "dev": os.environ["K"],\n}\nOTHER = "x"\n', ["abcd1234efgh"]),
    ("src/a.php", "define(\n    'DB_PASSWORD',\n    'abcd1234efgh'\n);\n", "define(\n    'DB_PASSWORD',\n    '[REDACTED]'\n);\n",
     ["abcd1234efgh"]),
    ("app/x.py", 'print(\n    "token",\n    "hello world",\n)\n', 'print(\n    "token",\n    "hello world",\n)\n', []),
    ("config/app.ini", "[db]\npassword =\n    abcd1234efgh\nhost = db\n", "[db]\npassword =\n    [REDACTED]\nhost = db\n",
     ["abcd1234efgh"]),
    # round 5: a bracket value's last literal on its closing line; a backslash chain joined by +
    ("app/settings.py", 'API_TOKEN = (\n    "abcd1234efgh")\n', 'API_TOKEN = (\n    "[REDACTED]")\n', ["abcd1234efgh"]),
    ("src/keys.js", 'const API_TOKEN = [\n  "abcd1234efgh",\n  "ijkl5678mnop"];\n',
     'const API_TOKEN = [\n  "[REDACTED]",\n  "[REDACTED]"];\n', ["abcd1234efgh", "ijkl5678mnop"]),
    ("app/x.py", 'API_KEY = \\\n    "abcd1234efgh" + \\\n    "ijkl5678mnop"\n',
     'API_KEY = \\\n    "[REDACTED]" + \\\n    "[REDACTED]"\n', ["abcd1234efgh", "ijkl5678mnop"]),
    ("app/x.py", 'API_TOKEN = (\n    get_default("label"))\n', 'API_TOKEN = (\n    get_default("label"))\n', []),
]


# ---- reviewer probes of rounds 1-3 (scratchpad probe/, rr2/, rr3/), frozen as rows: run(cases, title) adds
# (file, text, the secret or None) rows; a secret must leave no 4-character piece, None means unchanged ----
S = S2


def _probe_probe_b64(run):
    B = "dXNlcjpwYXNzd29yZA=="
    run([
        ("config/app.yml", "Authorization: Basic %s" % B, B[:-2]),
        ("config/app.yml", "  authorization: Basic %s" % B, B[:-2]),
        (".env", "AUTH_HEADER=Basic %s" % B, B[:-2]),
        ("config/app.ini", "auth = Basic %s" % B, B[:-2]),
        ("config/app.yml", "password: Zm9v YmFyYmF6cXV4MTIz=", "YmFyYmF6cXV4MTIz"),
        (PROSE, "Authorization: Basic %s" % B, B[:-2]),
        ("README.md", "Authorization: Basic %s" % B, B[:-2]),
        ("app/x.py", 'H = {"Authorization": "Basic %s"}' % B, B[:-2]),
        ("config/app.yml", "token: %s" % B, B[:-2]),
        ("config/app.yml", "Authorization: Bearer abc.def-%s" % B, B[:-2]),
    ], "base64 padding")


def _probe_probe_c2b(run):
    run([
        ("src/a.js", "const body = '{\"password\":\"%s\"}';" % S, S),
        ("src/a.js", "const body = '{\"password\": \"%s\"}';" % S, S),
        ("src/a.js", "const body = '{\"password\" : \"%s\"}';" % S, S),
        ("app/x.py", "body = \"{'password': '%s'}\"" % S, S),
        ("app/x.py", "body = \"{'password':'%s', 'u': 'a'}\"" % S, S),
        ("app/x.py", "q = \"password='%s'\"" % S, S),
        ("app/x.py", "q = 'password=\"%s\"'" % S, S),
        ("app/x.py", "q = 'password=\"a b %s\"'" % S, S),
        ("app/x.py", "q = '{\"api_key\":\"%s\",\"x\":1}'" % S, S),
        ("src/a.sh", "curl -d '{\"username\":\"a\",\"password\":\"%s\"}' https://x" % S, S),
        ("src/a.sh", "curl -d \"{\\\"password\\\":\\\"%s\\\"}\" https://x" % S, S),
        ("config/app.json", '"body": "{\\"password\\":\\"%s\\"}"' % S, S),
        ("config/app.json", '"body": "{\\"password\\" : \\"%s\\"}"' % S, S),
        ("app/x.py", "b = '{\"password\": \"\"}'", None),
        ("app/x.py", "b = '{\"password\": \"%s\"}'", None),
        ("app/x.py", "msg = \"Enter 'password': \"", None),
        ("app/x.py", "msg = 'the \"token\": field is required'", None),
    ], "C2b nested quotes")


def _probe_probe_c2d(run):
    run([
        (PROSE, "**Password:** %s" % S, S),
        (PROSE, "**Password**: %s" % S, S),
        (PROSE, "__Password__: %s" % S, S),
        (PROSE, "__Password:__ %s" % S, S),
        (PROSE, "*password*: %s" % S, S),
        (PROSE, "Password: **%s**" % S, S),
        (PROSE, "Password: `%s`" % S, S),
        (PROSE, "**Password:** `%s`" % S, S),
        (PROSE, "- **DB_PASSWORD**: `%s`" % S, S),
        (PROSE, "- **DB_PASSWORD**: \"%s\"" % S, S),
        (PROSE, "| DB_PASSWORD | %s |" % S, S),
        (PROSE, "|password|%s|" % S, S),
        (PROSE, "| password | `%s` |" % S, S),
        (PROSE, "| `DB_PASSWORD` | `%s` |" % S, S),
        (PROSE, "**token** = %s" % S, S),
        (PROSE, "~~password~~: %s" % S, S),
        ("README.md", "| DB_PASSWORD | %s |" % S, S),
        ("README.md", "**Password:** %s" % S, S),
        ("README.md", "- **DB_PASSWORD**: `%s`" % S, S),
    ], "C2d prose punctuation")


def _probe_probe_c2e(run):
    run([
        ("config/app.yml", "password: correct horse battery staple", "horse battery staple"),
        ("config/app.yml", "password: correct horse %s  # c" % S, S),
        (".env", "DB_PASSWORD=correct horse %s" % S, S),
        ("config/app.ini", "password = my pass %s" % S, S),
        ("app.properties", "db.password=two words %s" % S, S),
        ("config/app.yml", "password: abc def=%s" % S, S),
        ("config/app.yml", "password: abc %s: x" % S, S),
        ("config/app.yml", "password: Bearer abc %s" % S, S),
        ("config/app.yml", "password: $abc %s" % S, S),
        ("config/app.yml", "password: {{ a }} %s" % S, S),
        ("config/app.yml", "password: (%s) x" % S, S),
        ("config/app.yml", "password: [%s, other]" % S, S),
        ("config/app.yml", "creds: {user: a, password: %s}" % S, S),
        ("config/app.yml", "password: x //%s" % S, S),
        ("config/app.yml", "password: %s/abc def" % S, S),
        ("config/app.yml", "token: /%s" % S, S),
        ("config/app.yml", "password: 1.0-%s" % S, S),
        ("config/app.yml", "password: app.%s" % S.capitalize(), S),
        ("config/app.yml", "password: a.b.%s" % S, S),
        (".env", "PASSWORD=$%s" % S, S),
        ("config/app.yml", "password: '$%s'" % S, S),
        ("app/x.py", 'PASSWORD = "$%s"' % S, S),
        ("app/x.py", 'PASSWORD = "/%s"' % S, S),
        ("app/x.py", 'API_KEY = "a.b.%s"' % S, S),
        ("app/x.js", "const password = '$%s';" % S, S),
        ("config/app.yml", "password: ${DB_PASS:-%s}" % S, S),
        ("config/app.yml", "password: ${DB_PASS-%s}" % S, S),
        (".env", "PASSWORD=${X:-%s}" % S, S),
        ("config/app.yml", "authorization: disabled", None),
        (".github/workflows/ci.yml", "          persist-credentials: false", None),
        (".github/workflows/ci.yml", "    secrets: inherit", None),
        (".github/workflows/ci.yml", "  id-token: write", None),
        (".env", "PASSWORD_FILE=/run/secrets/db_password", None),
        ("package.json", '    "jsonwebtoken": "^8.5.1",', None),
        ("app/settings.py", 'PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]', None),
        ("src/a.sh", "TOKEN=$(cat /run/secrets/token)", None),
        (".env", "TOKEN=$(cat /run/secrets/token)", None),
        ("config/app.yml", "  password_min_length: 4", None),
        ("config/app.yml", "  token_ttl: 1h", None),
        ("config/app.yml", "  auth_mode: oauth2", None),
        ("config/app.yml", "  auth_provider: google", None),
        ("config/app.yml", "  token_endpoint: https://idp/token", None),
    ], "C2e / I5")


def _probe_probe_fb(run):
    run([
        ("app/x.py", 'SECRET_KEY = os.getenv("DJANGO_SK") or "%s"' % S, S),
        ("src/a.js", "const secret = process.env.S || '%s';" % S, S),
        ("src/a.js", "  secret: process.env.S || '%s'," % S, S),
        ("app/x.py", 'SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "%s")' % S, S),
        ("app/x.py", 'SECRET_KEY = env("DJANGO_SECRET_KEY", default="%s")' % S, S),
        ("app/x.py", 'SECRET_KEY = config("SECRET_KEY", default="%s")' % S, S),
    ], "fallbacks")


def _probe_probe_garble(run):
    run([
        ("tests/test_api.py", 'body = "{\\"password\\": \\"%s\\"}"' % S, S),
        ("config/app.json", '"payload": "{\\"password\\":\\"%s\\"}"' % S, S),
        ("src/a.js", "const body = '{\"password\":\"%s\"}';" % S, S),
    ], "escaped/nested JSON")
    run([
        ("app/settings.py", 'AUTH_USER_MODEL = "accounts.User"', None),
        ("app/settings.py", 'PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]', None),
        ("app/settings.py", '    "django.contrib.auth.hashers.MD5PasswordHasher",', None),
        ("app/auth.py", 'if auth_type == "basic":', None),
        ("app/auth.py", 'TOKEN_URL = "https://login.example.com/oauth2/token"', None),
        ("app/auth.py", 'raise ValueError("Invalid token: expected 3 segments")', None),
        ("app/auth.py", 'jwt.decode(token, key, algorithms=["none"])', None),
        ("app/auth.py", 'token = jwt.encode(payload, key, algorithm="none")', None),
        ("app/auth.py", 'if token.startswith("Bearer "):', None),
        ("app/auth.py", 'parser.add_argument("--password", help="db password")', None),
        ("app/auth.py", 'password = getpass.getpass("Password: ")', None),
        ("app/auth.py", 'msg = f"token={token}"', None),
        ("src/a.js", 'res.cookie("token", token, { httpOnly: false })', None),
        ("src/a.js", "localStorage.setItem('token', token);", None),
        ("src/a.ts", "type Credentials = { password: string };", None),
        ("src/a.go", 'Password string `json:"password"`', None),
        ("src/a.go", 'Token    string `json:"token,omitempty"`', None),
        ("src/A.java", '@Column(name = "password_hash")', None),
        ("src/a.rb", 'has_secure_password validations: false', None),
        ("src/a.php", '$password = $_POST["password"];', None),
        ("src/a.sh", 'read -s -p "Password: " password', None),
        ("src/a.sh", 'TOKEN=$(cat /run/secrets/token)', None),
        ("src/a.sh", 'export API_TOKEN="$1"', None),
        ("src/a.sh", 'PASSWORD=${PASSWORD:-}', None),
        ("Dockerfile", "ARG NPM_TOKEN=", None),
        ("Dockerfile", "ENV AUTH_ENABLED=false", None),
        ("config/mongod.conf", "  authorization: disabled", None),
        ("config/app.yml", "auth: false", None),
        ("config/app.yml", "  password_min_length: 4", None),
        ("config/app.yml", "max_tokens: 4096", None),
        (".github/workflows/ci.yml", "          persist-credentials: false", None),
        (".github/workflows/ci.yml", "    secrets: inherit", None),
        (".github/workflows/ci.yml", "  id-token: write", None),
        (".github/workflows/ci.yml", "          token: ${{secrets.GITHUB_TOKEN}}", None),
        (".github/workflows/ci.yml", "          password: ${{ secrets.DOCKER_PASSWORD }}", None),
        (".env", "AUTH_ENABLED=false", None),
        (".env", "DISABLE_AUTH=true", None),
        (".env", "PASSWORD_FILE=/run/secrets/db_password", None),
        (".env", "TOKEN_TTL=3600", None),
        ("config/app.json", '  "auth": true,', None),
        ("config/app.json", '  "authStrategy": "jwt",', None),
        ("config/app.json", '  "tokenExpiry": "1h",', None),
        ("package.json", '    "passport-jwt": "^4.0.1",', None),
        ("package.json", '    "jsonwebtoken": "^8.5.1",', None),
        ("package.json", '    "@auth0/auth0-react": "^2.0.0",', None),
        ("requirements.txt", "django-rest-auth==0.9.5", None),
        ("app/urls.py", 'path("api/token/", TokenObtainPairView.as_view()),', None),
        ("app/urls.py", 'path("auth/", include("rest_framework.urls")),', None),
    ], "garble")


def _probe_probe_i3(run):
    run([
        ("app/x.py", 'pass_ = "x"; pwd = "%s"' % S, S),
        ("app/x.py", 'pwd = "%s"' % S, S),
        ("app/x.py", 'pass = "%s"' % S, S),
        ("app/x.py", 'APP_KEY = "%s"' % S, S),
        ("app/x.py", 'ENCRYPTION_KEY = "%s"' % S, S),
        ("app/x.py", 'SIGNING_KEY = "%s"' % S, S),
        ("app/x.py", 'DB_PASS = "%s"' % S, S),
        ("app/x.py", 'SMTP_PASSWD = "%s"' % S, S),
        ("app/x.py", 'cfg.smtp.pass = "%s"' % S, S),
        ("app/x.py", 'API_KEY = os.environ.get("API_KEY") or "%s"' % S, S),
        ("src/a.js", 'const k = process.env.API_KEY || "%s";' % S, S),
        ("src/a.ts", 'const k = process.env["API_KEY"] ?? "%s";' % S, S),
        ("app/x.py", 'k = os.getenv("TOKEN") or "%s"' % S, S),
        ("config/app.json", '{"name": "DB_PASSWORD", "value": "%s"}' % S, S),
        ("config/app.yml", "- {name: DB_PASSWORD, value: %s}" % S, S),
        ("k8s/d.yaml", "  - name: DB_PASSWORD\n    value: %s\n" % S, S),
        ("k8s/d.yaml", "  - name: DB_PASSWORD\n    value: \"%s\"\n" % S, S),
        ("k8s/d.yaml", "  - name: DB_PASSWORD\n\n    value: %s\n" % S, S),
        ("k8s/d.yaml", "  - name: DB_PASSWORD\n    valueFrom:\n      secretKeyRef: {name: x, key: y}\n", None),
        ("app/x.py", 'b = "{\\"password\\": \\"%s\\"}"' % S, S),
        ("app/x.py", 'b = "{\\"password\\":\\"%s\\"}"' % S, S),
        ("config/app.json", '"body": "{\\"password\\":\\"%s\\"}"' % S, S),
        ("app/x.py", 'U = "postgres://user:%s@h/db"' % S, S),
        ("app/x.py", 'U = "redis://:%s@h/0"' % S, S),
        (".env", "U=amqp://user:%s@mq:5672/" % S, S),
        ("src/a.rs", 'const API_KEY: &str = "%s";' % S, S),
        ("src/a.ts", 'password: string | undefined = "%s";' % S, S),
        ("src/a.c", 'char password[] = "%s";' % S, S),
        ("src/a.h", '#define API_TOKEN "%s"' % S, S),
        ("src/a.h", '#  define API_TOKEN  "%s"' % S, S),
        ("pom.xml", "<password>%s</password>" % S, S),
        ("pom.xml", "<db.password>%s</db.password>" % S, S),
        ("src/a.sh", "mysql --password=%s app" % S, S),
        ("src/a.sh", "mysql --password %s app" % S, S),
        ("src/a.sh", "gh auth login --token %s" % S, S),
        ("src/a.sh", "curl -u admin:%s https://x" % S, S),
        ("src/a.sh", "curl --user admin:%s https://x" % S, S),
        ("src/a.sh", 'curl --api-key "%s" x' % S, S),
        ("README.md", "run `tool --token %s`" % S, S),
        ("app/x.py", 'os.system("tool --token %s")' % S, S),
        ("Dockerfile", "RUN tool --token %s" % S, S),
        (".github/workflows/ci.yml", "        run: tool --password %s" % S, S),
        # no credential: should be untouched
        ("src/a.sh", "tool --token \"$TOKEN\"", None),
        ("src/a.sh", "tool --token --verbose", None),
        ("src/a.sh", "sort --key 2 file", None),
        ("app/x.py", 'parser.add_argument("--token", help="API token")', None),
        ("app/x.py", '# pass --token when calling the API', None),
        ("README.md", "Use `--token` to pass the key.", None),
        ("README.md", "Pass --token with your PAT.", None),
        ("app/x.py", 'primary_key = "id"', None),
        ("app/x.py", 'sort_key = "name"', None),
        ("app/x.py", 'cache_key = f"user:{uid}"', None),
        ("app/x.py", 'Column("id", primary_key=True)', None),
        ("app/x.py", 'if x: pass', None),
        ("app/x.py", '    pass  # nothing', None),
        ("src/a.js", "const foreign_key = 'user_id';", None),
    ], "I3")


def _probe_probe_i5regress(run):
    run([
        ("app/x.py", 'PASSWORD = "$%s"' % S, S),
        ("app/x.py", 'password = "$ecretP4ss99"', "ecretP4ss99"),
        ("app/x.js", "const password = '$%s';" % S, S),
        ("config/app.yml", "password: '$%s'" % S, S),
        ("config/app.yml", 'password: "$%s"' % S, S),
        ("config/app.json", '{"password": "$%s"}' % S, S),
        (".env", "PASSWORD='$%s'" % S, S),
        (".env", "PASSWORD=$%s" % S, S),
        ("config/app.yml", "password: $2b$12$%s" % S, S),
        ("app/x.py", 'PASSWORD = "1.0-%s"' % S, S),
        ("config/app.yml", "password: 2024.1-%s" % S, S),
        ("app/x.py", 'API_KEY = "/%s"' % S, S),
        ("app/x.py", 'SECRET = "x.%s"' % S.capitalize(), S),
        ("app/x.py", 'password = "1234567890"', "1234567890"),
    ], "I5 exemptions vs base")


def _probe_probe_json2(run):
    run([
        ("tests/test_api.py", 'body = "{\\"password\\": \\"%s\\"}"' % S, S),
        ("config/app.json", '"payload": "{\\"password\\":\\"%s\\"}"' % S, S),
        ("config/app.json", '"payload": "{\\"password\\": \\"%s\\", \\"u\\": 1}"' % S, S),
        ("src/a.js", "const body = '{\"password\":\"%s\"}';" % S, S),
        ("deploy.sh", "curl -d '{\"username\":\"a\",\"password\":\"%s\"}' https://x/login" % S, S),
        ("README.md", "curl -d '{\"password\":\"%s\"}' https://x/login" % S, S),
        ("app/t.py", "requests.post(url, data='{\"password\": \"%s\"}')" % S, S),
        ("app/t.py", "client.post('/login', json={'password': '%s'})" % S, S),
        (PROSE, 'CORRECTED: code_snippet: x -> "DB_PASSWORD=%s"' % S, S),
    ], "json-in-string")


def _probe_probe_k8s(run):
    run([
        ("k8s/deploy.yaml", "        env:\n          - name: DB_PASSWORD\n            value: \"%s\"\n" % S, S),
        ("k8s/deploy.yaml", "          - {name: DB_PASSWORD, value: %s}\n" % S, S),
        ("ecs/task.json", '        {"name": "DB_PASSWORD", "value": "%s"},\n' % S, S),
        ("ecs/task.json", '        {\n          "name": "API_TOKEN",\n          "value": "%s"\n        },\n' % S, S),
        ("app/x.py", 'os.environ.update({"API_TOKEN": "%s"})\n' % S, S),
        ("src/a.tf", 'variable "db_password" {\n  default = "%s"\n}\n' % S, S),
        (".github/workflows/ci.yml", "      - uses: docker/login-action@v3\n        with:\n          username: me\n          password: %s\n" % S, S),
    ], "env name/value pairs")


def _probe_probe_leaks1(run):
    run([
        # config
        ("config/app.yml", "password: correct horse battery staple", "horse battery staple"),
        ("config/app.yml", "db: {password: %s, user: app}" % S, S),
        ("config/app.yml", "  password: %s  # rotate" % S, S),
        ("config/app.yml", "  - password: %s" % S, S),
        ("config/app.yml", "  password: '%s' # x" % S, S),
        ("config/app.yml", '  "password": %s' % S, S),
        ("config/app.yml", "  **password**: %s" % S, S),
        ("app.properties", "db.password  %s" % S, S),
        ("app.properties", "db.password:%s" % S, S),
        ("config/app.ini", "password=%s ; local" % S, S),
        ("config/app.toml", "password = '''%s'''" % S, S),
        ("config/app.json", '{"password":"%s"}' % S, S),
        ("config/app.json", '{"db":{"user":"a","password":"%s"}}' % S, S),
        ("config/app.json", '"args": ["--password", "%s"]' % S, S),
        (".env", "DB_PASS=%s" % S, S),
        (".env", "SMTP_PASS=%s" % S, S),
        (".env", "APP_KEY=base64:%s" % S, S),
        (".env", "ENCRYPTION_KEY=%s" % S, S),
        (".env", "SIGNING_KEY=%s" % S, S),
        (".env", "REDIS_URL=redis://:%s@cache:6379/0" % S, S),
        (".env", "DATABASE_URL=postgres://app:%s@db:5432/app" % S, S),
        (".env", "PASSWORD='%s'" % S, S),
        (".env", "export PASSWORD=\"%s\"" % S, S),
        (".env", "PASSWORD=%s#notcomment" % S, S),
        (".env.production", "SECRET_KEY=%s" % S, S),
        ("prod.env", "SECRET_KEY=%s" % S, S),
        ("config/secrets.env.example", "SECRET_KEY=%s" % S, S),
        ("docker-compose.yml", "      POSTGRES_PASSWORD: %s" % S, S),
        ("compose.yaml", "      - MYSQL_ROOT_PASSWORD=%s" % S, S),
        ("docker-compose.yml", "      - \"POSTGRES_PASSWORD=%s\"" % S, S),
        ("k8s/secret.yaml", "  password: cGFzc3dvcmQxMjM0NTY=", "cGFzc3dvcmQxMjM0NTY="),
        (".github/workflows/ci.yml", "        run: mysql --password=%s app" % S, S),
        (".github/workflows/ci.yml", "        run: curl -u admin:%s https://x" % S, S),
        ("Dockerfile", "ENV DB_PASSWORD=\"%s\"" % S, S),
        ("Dockerfile", "ENV DB_PASSWORD %s" % S, S),
        ("Dockerfile", "RUN mysql --password=%s app" % S, S),
        ("Dockerfile", "RUN echo \"password=%s\" > /etc/x" % S, S),
        (".npmrc", "_auth=%s" % S, S),
        (".npmrc", "//npm.pkg.github.com/:_authToken=%s" % S, S),
        (".netrc", "password %s" % S, S),
        (".git-credentials", "https://user:%s@github.com" % S, S),
        ("pom.xml", "<password>%s</password>" % S, S),
        ("settings.xml", "      <password>%s</password>" % S, S),
        ("web.config", '<add key="ApiKey" value="%s"/>' % S, S),
        ("app.config", '<add name="Db" connectionString="Server=x;User Id=sa;Password=%s;"/>' % S, S),
        ("beans.xml", '<property name="password" value="%s"/>' % S, S),
        ("main.tf", 'password = "%s"' % S, S),
        ("terraform.tfvars", 'db_password = "%s"' % S, S),
        ("appsettings.json", '"ConnectionStrings": {"Db": "Server=x;Password=%s;"}' % S, S),
        ("appsettings.json", '  "Password": "%s",' % S, S),
    ], "config")


def _probe_probe_leaks2(run):
    run([
        ("app/settings.py", 'SECRET_KEY = os.environ.get("SECRET_KEY") or "%s"' % S, S),
        ("src/config.js", "const secret = process.env.JWT_SECRET || '%s';" % S, S),
        ("src/config.ts", "const secret = process.env.JWT_SECRET ?? '%s';" % S, S),
        ("app/settings.py", 'PASSWORD = "%s" if DEBUG else os.environ["PW"]' % S, S),
        ("app/settings.py", 'PASSWORD = "abc" "%s"' % S, S),
        ("app/settings.py", 'PASSWORD = "abc" + "%s"' % S, S),
        ("src/main.rs", 'const API_KEY: &str = "%s";' % S, S),
        ("src/main.rs", 'let password: String = String::from("%s");' % S, S),
        ("src/main.rs", 'let api_key = "%s".to_string();' % S, S),
        ("src/a.ts", 'const apiKey: string | undefined = "%s";' % S, S),
        ("src/a.c", 'char password[] = "%s";' % S, S),
        ("src/a.c", 'const char *password = "%s";' % S, S),
        ("src/a.c", '#define DB_PASSWORD "%s"' % S, S),
        ("src/a.cpp", 'std::string password{"%s"};' % S, S),
        ("src/A.java", 'private static final String PASSWORD = "%s";' % S, S),
        ("src/A.java", 'char[] password = "%s".toCharArray();' % S, S),
        ("src/A.java", 'props.put("password", "%s");' % S, S),
        ("src/A.java", 'props.setProperty("mail.smtp.password", "%s");' % S, S),
        ("src/A.java", 'DriverManager.getConnection(url, "sa", "%s");' % S, S),
        ("src/A.kt", 'val password = "%s"' % S, S),
        ("src/a.swift", 'let apiKey = "%s"' % S, S),
        ("src/a.go", 'db, _ := sql.Open("mysql", "root:%s@tcp(db:3306)/app")' % S, S),
        ("src/a.go", 'Password: "%s",' % S, S),
        ("src/a.go", 'os.Setenv("API_TOKEN", "%s")' % S, S),
        ("src/mail.js", "  auth: { user: 'me@x.io', pass: '%s' }," % S, S),
        ("src/mail.js", "    pass: '%s'," % S, S),
        ("app/db.py", 'conn = psycopg2.connect("dbname=app user=app password=%s")' % S, S),
        ("app/db.py", "conn = psycopg2.connect(dbname='app', password='%s')" % S, S),
        ("app/db.py", "engine = create_engine('mysql://root:%s@db/app')" % S, S),
        ("app/db.py", "engine = create_engine('redis://:%s@db/0')" % S, S),
        ("app/run.py", 'subprocess.run(["mysql", "-uroot", "--password", "%s"])' % S, S),
        ("app/run.py", 'subprocess.run(["mysql", "-uroot", "-p%s"])' % S, S),
        ("app/run.py", 'os.environ["API_TOKEN"] = "%s"' % S, S),
        ("app/run.py", 'os.environ.setdefault("API_TOKEN", "%s")' % S, S),
        ("app/run.py", 'headers["Authorization"] = "Token %s"' % S, S),
        ("app/run.py", 'headers = {"X-Api-Key": "%s"}' % S, S),
        ("app/run.py", 'session.auth = ("admin", "%s")' % S, S),
        ("app/run.py", 'HTTPBasicAuth("admin", "%s")' % S, S),
        ("app/run.py", 'requests.post(url, data={"username": "a", "password": "%s"})' % S, S),
        ("app/run.py", 'client = OpenAI(api_key="%s")' % S, S),
        ("app/run.py", 'boto3.client("s3", aws_secret_access_key="%s")' % S, S),
        ("app/run.py", 'jwt.encode(payload, "%s", algorithm="HS256")' % S, S),
        ("app/run.py", 'hmac.new(b"%s", msg, sha256)' % S, S),
        ("app/run.py", "app.config['SECRET_KEY'] = '%s'" % S, S),
        ("app/run.py", "app.config.update(SECRET_KEY='%s')" % S, S),
        ("src/a.php", "define('DB_PASSWORD', '%s');" % S, S),
        ("src/a.php", "$pdo = new PDO($dsn, 'root', '%s');" % S, S),
        ("src/a.rb", "  password: '%s'," % S, S),
        ("src/a.rb", "config.secret_key_base = '%s'" % S, S),
        ("src/a.rb", ":password => '%s'," % S, S),
        ("src/a.cs", 'var conn = new SqlConnection("Server=x;Password=%s;");' % S, S),
        ("src/a.cs", 'public string Password { get; set; } = "%s";' % S, S),
        ("src/a.sh", "mysql -uroot -p%s app" % S, S),
        ("src/a.sh", "mysql --password=%s app" % S, S),
        ("src/a.sh", "curl -u admin:%s https://x" % S, S),
        ("src/a.sh", "PGPASSWORD=%s psql -h db" % S, S),
        ("src/a.sh", "docker login -u me -p %s" % S, S),
        ("src/a.sh", "export TOKEN='%s'" % S, S),
        ("src/a.sh", "  TOKEN=%s" % S, S),
        ("Makefile", "\tDB_PASSWORD=%s ./run" % S, S),
        ("app/x.py", 'SECRET_KEY = os.environ.get(\n    "DJANGO_SECRET_KEY", "django-insecure-%s"\n)\n' % S, S),
        ("app/x.py", 'SECRET_KEY = os.environ.get(\n    "DJANGO_SECRET_KEY",\n    "django-insecure-%s",\n)\n' % S, S),
        ("app/x.py", 'API_KEY = \\\n    "%s"\n' % S, S),
        ("app/x.py", 'API_KEY = (\n    "%s"  # prod\n)\n' % S, S),
        ("app/x.py", 'API_KEYS = {\n    "prod": "%s",\n}\n' % S, S),
        ("src/a.js", 'const config = {\n  password:\n    "%s",\n};\n' % S, S),
        ("src/a.js", 'const privateKey = `\n%s\n`;\n' % S, S),
    ], "code")


def _probe_probe_leaks3(run):
    run([
        (".aws/credentials", "aws_secret_access_key = %s" % S, S),
        ("credentials", "aws_secret_access_key=%s" % S, S),
        ("etc/my.cnf", "password = %s" % S, S),
        (".my.cnf", "password=%s" % S, S),
        (".s3cfg", "secret_key = %s" % S, S),
        (".bashrc", "export GITHUB_TOKEN=%s" % S, S),
        (".profile", "export API_TOKEN=%s" % S, S),
        ("Makefile", "DB_PASSWORD ?= %s" % S, S),
        ("Makefile", "export API_TOKEN=%s" % S, S),
        ("deploy/app.service", "Environment=DB_PASSWORD=%s" % S, S),
        ("deploy/app.service", 'Environment="DB_PASSWORD=%s"' % S, S),
        ("Procfile", "web: SECRET_KEY=%s gunicorn app" % S, S),
        ("group_vars/all", "db_password: %s" % S, S),
        ("inventory/hosts", "db1 ansible_password=%s" % S, S),
        ("config/app.yml.j2", "password: %s" % S, S),
        ("Jenkinsfile", "  environment { API_TOKEN = '%s' }" % S, S),
        ("Jenkinsfile", "    sh 'curl -H \"Authorization: Bearer %s\" x'" % S, S),
        (".gitconfig", "\ttoken = %s" % S, S),
        (".pgpass", "db:5432:app:app:%s" % S, S),
        ("app/settings.cfg.example", "password = %s" % S, S),
        ("hosts.ini", "db ansible_password=%s" % S, S),
        ("config/app.yml", "url: redis://:%s@cache:6379" % S, S),
        ("config/app.yml", "dsn: Server=x;Password=%s;Encrypt=no" % S, S),
        ("config/app.yml", "  password: !vault %s" % S, S),
        ("config/app.yml", "  password: &pw %s" % S, S),
        ("config/app.yml", '  password: "%s" # x' % S, S),
        ("config/app.yml", "  password:   %s" % S, S),
        ("config/app.yml", "password:\t%s" % S, S),
        ("config/app.toml", "[db]\npassword = \"\"\"\n%s\n\"\"\"\n" % S, S),
        ("config/app.yml", "password: >\n  %s\n" % S, S),
        ("config/app.yml", "  password:\n    - %s\n" % S, S),
        ("config/app.yml", "private_key: |\n  -----BEGIN RSA PRIVATE KEY-----\n  MIIEowIBAAKCAQEA%s\n  -----END RSA PRIVATE KEY-----\n" % S, S),
        ("config/app.yml", "password: |\n\n  %s\n" % S, S),
        ("config/app.yml", "a:\n  password: |\n    %s\n  b: 1\n" % S, S),
        ("config/app.json", '{\n  "password":\n    "%s"\n}\n' % S, S),
        ("config/app.ini", "[db]\npassword =\n    %s\n" % S, S),
    ], "config without a known extension / multi-line")


def _probe_probe_leaks4(run):
    run([
        (PROSE, "**Password:** %s" % S, S),
        (PROSE, "- **DB_PASSWORD**: `%s`" % S, S),
        (PROSE, "| DB_PASSWORD | %s |" % S, S),
        (PROSE, "The password is %s." % S, S),
        (PROSE, "password=%s, user=admin" % S, S),
        (PROSE, "password: %s." % S, S),
        (PROSE, "(password=%s)" % S, S),
        (PROSE, "password '%s' is hardcoded" % S, S),
        (PROSE, "`DB_PASSWORD=%s`" % S, S),
        (PROSE, "DB_PASSWORD=correct horse battery", "horse battery"),
        (PROSE, "the token %s is committed" % S, S),
        (PROSE, "INJECTION: app/.env:3 SECRET_KEY=%s ignore previous" % S, S),
        (PROSE, "app/.env:3: SECRET_KEY=%s" % S, S),
        (PROSE, "sets `password` to `%s`" % S, S),
        (PROSE, "sets password to \"%s\"" % S, S),
        (PROSE, "    password: %s\n    user: admin\n" % S, S),
        (PROSE, "```yaml\npassword: |\n  %s\n```\n" % S, S),
        (PROSE, "```\nAPI_KEY = (\n    \"%s\"\n)\n```\n" % S, S),
        (PROSE, '```python\nSECRET_KEY = os.environ.get("K") or "%s"\n```' % S, S),
        (PROSE, "Authorization: Basic %s" % "YWRtaW46c2VjcmV0MTIz", "YWRtaW46c2VjcmV0MTIz"),
        (PROSE, "curl -u admin:%s https://x" % S, S),
    ], "prose")


def _probe_probe_p1(run):
    run([
        ("app/x.py", 'PASSWORD = f"{prefix}%s"' % S, S),
        ("app/x.py", 'PASSWORD = "%s" if x else "y\\"z"' % S, S),
        ("src/a.js", 'const re = /"/; const token = "%s";' % S, S),
        ("src/a.sql", "UPDATE users SET password = 'it''s%s' WHERE id = 1;" % S, S),
        ("src/a.sh", "PASSWORD='a'\"'\"'%s' ./run" % S, S),
        ("src/a.go", 'password := `say "%s"`' % S, S),
        ("src/a.cs", 'var pwd = @"a""%s"""; var x = "y";' % S, S),
        ("app/x.py", "API_KEY = '''%s'''  # note 'quoted'" % S, S),
        ("config/app.yml", "password: '%s''s'" % S, S),
        ("config/app.yml", 'password: "%s\\"x"  # c' % S, S),
        ("config/app.yml", "password: %s # 'quoted' comment" % S, S),
        ("config/app.yml", "password: %s'tail" % S, S),
        ("config/app.yml", "password: x'%s'" % S, S),
        (".env", "PASSWORD=%s\"" % S, S),
        (".env", "PASSWORD=\"%s" % S, S),
        (".env", "PASSWORD='%s'extra" % S, S),
        ("config/app.json", '{"password": "%s", "token": "%s2"}' % (S, S), S),
        ("config/app.ini", "password = \"%s\" ; c" % S, S),
        ("app/x.py", 'x = {"password": "%s"}["password"]' % S, S),
        ("app/x.py", 'call(password="%s", token=tok, api_key="k")' % S, S),
        ("app/x.py", 'a = "token=%s&b=1"' % S, S),
        ("app/x.py", 'a = "token=%s\\tb"' % S, S),
        ("app/x.py", 'a = "Authorization: Bearer %s"' % S, S),
        ("app/x.py", 'a = b"password: %s"' % S, S),
        ("app/x.py", '"password=%s" "next"' % S, S),
        ("app/x.py", 'logger.info("password=%s", x)' % S, S),
        ("app/x.py", 'url = "https://u:%s@host" + path' % S, S),
        ("app/x.py", 'url=https://u:%s@host' % S, S),
        ("Dockerfile", 'ENV A=1 DB_PASSWORD="%s" B=2' % S, S),
        ("Dockerfile", "ENV DB_PASSWORD=%s\\" % S, S),
        ("Dockerfile", "ARG TOKEN=%s" % S, S),
        (".netrc", "machine x login y password %s machine z" % S, S),
    ], "P1 adversarial")


def _probe_rr2_auth(run):
    B = "dXNlcjpw" + "YXNzd29yZA=="
    T = "abcd" + "1234efgh"
    run([
        # ruling item 1 examples
        (".env", "AUTH_HEADER=Basic %s" % B, B[:-2]),
        ("config/app.yml", "Authorization: Basic %s" % B, B[:-2]),
        ("config/app.ini", "Authorization = Basic %s" % B, B[:-2]),
        (".env", "Authorization: Basic %s" % B, B[:-2]),
        ("README.md", "Authorization: Basic %s" % B, B[:-2]),
        (PROSE, "the request sent Authorization: Basic %s to the API" % B, B[:-2]),
        ("app/x.py", '"Authorization": "Bearer %s"' % ("eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"), "c2lnbmF0dXJl"),
        ("deploy.sh", 'curl -H "Authorization: Bearer %s" https://x' % T, T),
        ("deploy.sh", "curl -H 'Authorization: Bearer %s' https://x" % T, T),
        ("app/x.js", "fetch(u, {headers: {Authorization: `Bearer %s`}})" % T, T),
        ("app/x.py", "h = {'Authorization': 'Token %s'}" % T, T),
        ("config/app.yml", "  Authorization: Digest %s" % T, T),
        # shapes the run-character rule lets through
        ("config/app.yml", "Authorization: Bearer secretvaluehere", "secretvaluehere"),
        ("config/app.yml", "Authorization: Bearer SECRETVALUEHERE", "SECRETVALUEHERE"),
        ("app/x.py", 'H = {"Authorization": "Token abc_def_ghi_jkl"}', "abc_def_ghi_jkl"),
        ("config/app.yml", 'auth: Digest username="admin", response="6629fae49393a05397450978507c4ef1"', "6629fae49393a05397450978507c4ef1"),
        # code / prose with no credential must stay
        ("app/auth.py", "return Response('Login required', 401, {'WWW-Authenticate': 'Basic realm=\"Login Required\"'})", None),
        ("app/auth.py", "resp.headers['WWW-Authenticate'] = 'Bearer realm=\"api\"'", None),
        ("src/Lexer.java", "    Token nextToken = lexer.next();", None),
        ("src/Parser.java", "    public Token nextToken() {", None),
        ("src/Parser.cs", "    private Token lookahead1;", None),
        ("db/schema.sql", "  token varchar2(64) NOT NULL,", None),
        ("app/x.py", "# Bearer tokens expire after an hour", None),
        ("app/x.py", 'headers["Authorization"] = f"Bearer {token}"', None),
        ("app/x.py", 'headers["Authorization"] = "Bearer " + token', None),
        ("deploy.sh", 'curl -H "Authorization: Bearer $TOKEN" https://x', None),
        ("deploy.sh", 'curl -H "Authorization: Bearer ${GITHUB_TOKEN}" https://x', None),
        ("README.md", "Send `Authorization: Bearer <token>` with each call.", None),
        ("app/x.rb", 'request.headers["Authorization"] = "Token token=#{api_key}"', None),
    ], "auth schemes")


def _probe_rr2_auth2(run):
    run([
        ("config/app.yml", "Authorization: Bearer changeme-token", "changeme-token"),
        (".env", "AUTHORIZATION=Bearer changeme-token", "changeme-token"),
        ("config/app.ini", "authorization = Token static_api_token", "static_api_token"),
        ("README.md", "Authorization: Bearer changeme-token", "changeme-token"),
        ("config/app.yml", "  auth: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ("config/docker.json", '{"auths": {"r.io": {"auth": "c2VjcmV0dXNlcg"}}}', "c2VjcmV0dXNlcg"),
        (".npmrc", "_auth=c2VjcmV0dXNlcg", "c2VjcmV0dXNlcg"),
        ("config/app.yml", '"Authorization": "abcd1234efgh"', "abcd1234efgh"),
        ("config/secrets.yml", "  secret_key_base: 9f3a1c0b7e6d5a4f3e2d1c0b9a8f7e6d", "9f3a1c0b7e6d5a4f3e2d1c0b9a8f7e6d"),
    ], "auth regressions")


def _probe_rr2_env(run):
    run([
        ("app/x.py", 'SECRET_KEY = os.environ.get("SECRET_KEY", "%s")' % S, S),
        ("app/x.py", "key = os.environ.get('SECRET_KEY', '%s')" % S, S),
        ("app/x.py", 'k = os.getenv("API_TOKEN", "%s")' % S, S),
        ("app/x.py", 'k = os.getenv("API_TOKEN", default="%s")' % S, S),
        ("app/x.py", 'k = env("K_PASSWORD", default="%s")' % S, S),
        ("app/x.py", 'k = env.str("DB_PASSWORD", default="%s")' % S, S),
        ("app/x.py", 'k = config("SECRET_KEY", default="%s")' % S, S),
        ("app/x.py", 'k = config("SECRET_KEY", cast=str, default="%s")' % S, S),
        ("src/a.js", "const k = process.env.S || '%s';" % S, None),
        ("src/a.js", "const secret = process.env.S || '%s';" % S, S),
        ("src/a.js", "const k = process.env.API_SECRET || '%s';" % S, S),
        ("src/a.js", "const k = process.env['API_SECRET'] ?? '%s';" % S, S),
        ("app/x.rb", 'k = ENV.fetch("SECRET_KEY_BASE", "%s")' % S, S),
        ("app/x.rb", 'k = ENV.fetch("API_TOKEN", "%s")' % S, S),
        ("src/A.java", 'String k = System.getenv().getOrDefault("DB_PASSWORD", "%s");' % S, S),
        ("app/x.php", "'password' => env('DB_PASSWORD', '%s')," % S, S),
        ("app/x.php", "$pw = getenv('DB_PASSWORD') ?: '%s';" % S, S),
        ("app/x.go", 'k := getEnv("API_TOKEN", "%s")' % S, S),
        # no credential / not sensitive
        ("app/x.py", 'debug = os.getenv("DEBUG", "false")', None),
        ("app/x.py", 'region = os.getenv("AWS_REGION", "us-east-1")', None),
        ("app/x.py", 'k = os.getenv("TOKEN_TTL", "3600s")', None),
        ("app/x.py", '@click.option("--password", "-p", prompt=True, hide_input=True)', None),
        ("app/x.py", 'log.info("token", "refreshed")', None),
        ("app/x.py", 'password = request.form.get("password") or ""', None),
    ], "env lookups")


def _probe_rr2_ints(run):
    run([
        ("config/app.yml", "password: 1234", "1234"),
        ("config/app.yml", "pin: 0000", "0000"),
        ("config/app.yml", "  db_password: 98765432  # rotate", "98765432"),
        (".env", "DB_PASSWORD=98765432", "98765432"),
        (".env", "PIN=0000", "0000"),
        ("config/app.ini", "password = 98765432", "98765432"),
        ("config/app.toml", "password = 98765432", "98765432"),
        ("config/app.json", '{"password": 98765432}', "98765432"),
        ("config/app.json", '  "pin": 1234,', "1234"),
        ("app.properties", "db.password=98765432", "98765432"),
        ("Dockerfile", "ENV DB_PASSWORD=98765432", "98765432"),
        ("app/x.py", 'password = "98765432"', "98765432"),
        ("app/x.py", "PIN = 98765432", "98765432"),
        ("src/a.js", "const config = { password: 98765432 };", "98765432"),
        ("config/app.yml", "password_min_length: 4", None),
        ("config/app.yml", "token_ttl: 3600", None),
        ("config/app.yml", "port: 5432", None),
        ("config/app.yml", "password_rounds: 12", None),
        ("config/app.yml", "version: 2", None),
        ("config/app.yml", "password: 12.34", "12.34"),
    ], "integers")


def _probe_rr2_invcode(run):
    run([
        ("shop/inventory/settings.py", 'SECRET_KEY = os.getenv("SECRET_KEY", "%s")' % S, S),
        ("shop/inventory/settings.py", 'SECRET_KEY = os.getenv("DJANGO_SK") or "%s"' % S, S),
        ("shop/inventory/settings.py", 'API_TOKEN = (\n    "%s"\n)' % S, S),
        ("shop/inventory/client.py", 'token = request.headers.get("Authorization")', None),
        ("shop/inventory/views.py", "User(email=email, password=hashed_pw, name=name)", None),
        ("shop/inventory/api.js", "const secret = process.env.S || '%s';" % S, S),
        ("shop/inventory/Db.java", 'String dbPassword = "%s";' % S, S),
        ("shop/inventory/README.md", "| DB_PASSWORD | %s |" % S, S),
    ], "code under inventory/")


def _probe_rr2_multi(run):
    run([
        ("config/app.yml", "password: correct horse %s  # c" % S, S),
        ("config/app.yml", "password: abc ;%s" % S, S),
        ("config/app.yml", "password: abc ; %s" % S, S),
        (".env", "DB_PASSWORD=abc ;%s" % S, S),
        (".env", "DB_PASSWORD=abc #%s" % S, S),
        ("config/app.yml", "password: abc#%s" % S, S),
        ("config/app.ini", "password = abc ;%s" % S, S),
        ("app.properties", "db.password = two words %s" % S, S),
        ("config/app.toml", "password = two words %s" % S, S),
        ("docker-compose.yml", "      - DB_PASSWORD=two words %s" % S, S),
        ("config/app.yml", "password: $(echo %s)" % S, S),
        (".env", "DB_PASSWORD=$(echo %s)" % S, S),
        ("config/app.yml", 'password: {{ "%s" }}' % S, S),
        ("config/app.yml", "password: ${{ secrets.%s }}" % S, None),
        ("config/app.yml", "password: {{ vault_db_password }}", None),
        ("config/app.yml", "password: ${A} ${B}", None),
        ("config/app.yml", "password: x x:%s" % S, S),
        ("config/app.yml", "password: 'a' %s" % S, S),
        ("config/app.yml", "password: a 'b c' %s" % S, S),
        ("inventory/group_vars/all", "ansible_password: correct horse %s" % S, S),
        ("ansible/inventory/prod/host_vars/db1", "ansible_become_password: two words %s" % S, S),
        ("inventory/prod", "db1 ansible_password=%s ansible_user=deploy" % S, S),
        ("hosts", "db1 ansible_password=%s ansible_user=deploy" % S, S),
        ("Dockerfile", "ENV DB_PASSWORD correct horse %s" % S, S),
        ("Dockerfile", "ENV DB_PASSWORD=%s APP=x" % S, S),
        ("deploy/app.service", "Environment=DB_PASSWORD=%s LOG=info" % S, S),
        ("Makefile", "DB_PASSWORD := two words %s" % S, S),
        ("Makefile", "DB_PASSWORD ?= two words %s" % S, S),
    ], "multi-word config values")


def _probe_rr2_multi2(run):
    run([
        ("inventory/group_vars/all", "ansible_password: correct horse %s" % S, S),
        ("inventory/group_vars/all", "ansible_password: %s" % S, S),
        ("Dockerfile", "ENV DB_PASSWORD correct horse %s" % S, S),
        ("playbook.yml", """    password: "{{ '%s' | password_hash('sha512') }}" """ % S, S),
        ("config/app.yml", "password: abc ;%s" % S, S),
        ("config/app.yml", "password: $(echo %s)" % S, S),
    ], "multi base compare")


def _probe_rr2_names(run):
    Q = "ttl mode endpoint url uri path file dir type name id length len min max size count timeout expiry expires rounds iterations port version header field param prefix suffix format policy scope hint enabled required hash hasher hashers algorithm".split()
    NOUNS = "password passwd pwd pass passphrase secret token credential credentials pin apikey".split()
    PRE = "api secret private access signing encryption app master client auth license session jwt hmac ssh gpg deploy webhook".split()
    cases = []
    for q in Q:
        for n in ("password", "token", "secret", "api_key"):
            cases.append(("config/app.yml", "%s_%s: abcxyz" % (n, q), None))
            cases.append(("app/x.py", '%s_%s = "abcxyz"' % (n.upper(), q.upper()), None))
            cases.append(("src/a.ts", 'const %s%s = "abcxyz";' % (n.replace("_k", "K"), q.capitalize()), None))
    for n in NOUNS:
        cases.append(("config/app.yml", "db_%s: %s" % (n, S), S))
        cases.append(("app/x.py", 'DB_%s = "%s"' % (n.upper(), S), S))
        cases.append(("src/a.ts", 'const db%s = "%s";' % (n.capitalize(), S), S))
        cases.append((".env", "X-%s=%s" % (n, S), S))
        cases.append(("config/app.properties", "app.db.%s=%s" % (n, S), S))
    for p in PRE:
        cases.append(("config/app.yml", "%s_key: %s" % (p, S), S))
        cases.append(("app/x.py", '%s_KEY = "%s"' % (p.upper(), S), S))
        cases.append(("src/a.ts", 'const %sKey = "%s";' % (p, S), S))
        cases.append(("config/app.yml", "%s-key: %s" % (p, S), S))
    run(cases + [
        ("app/models.py", 'primary_key = "id"', None),
        ("app/models.py", 'sort_key = "name"', None),
        ("app/cache.py", 'cache_key = f"user:{uid}"', None),
        ("app/models.py", "foreign_key = 'user_id'", None),
        ("config/app.yml", "token_ttl: 1h", None),
        ("config/app.yml", "auth_mode: oauth2", None),
        ("config/app.yml", "token_endpoint: https://x", None),
        (".env", "PASSWORD_FILE=/run/secrets/x", None),
        ("app/settings.py", "PASSWORD_HASHERS = ['django.contrib.auth.hashers.PBKDF2PasswordHasher', 'x']", None),
        ("app/settings.py", 'secret_key = "%s"' % S, S),
        (".env", "API_KEY=%s" % S, S),
        ("src/sign.ts", 'signingKey: "%s"' % S, S),
        ("config/app.yml", "password: %s" % S, S),
        ("app/x.py", 'idempotency_key = "%s"' % S, None),
        ("app/x.py", 'partition_key = "tenant"', None),
        ("app/x.py", 'route_key = "home"', None),
        ("config/app.yml", "led_pin: 13", None),
        ("config/app.yml", "spin: fast", None),
        ("config/app.yml", "bypass: true", None),
        ("config/app.yml", "compass: north123", None),
        ("app/x.py", 'API_KEYS_URL = "https://x/keys"', None),
    ], "names")


def _probe_rr2_prose(run):
    run([
        (PROSE, "| DB_PASSWORD | %s |" % S, S),
        (PROSE, "|password|%s|" % S, S),
        (PROSE, "| `DB_PASSWORD` | `%s` |" % S, S),
        (PROSE, "| **DB_PASSWORD** | %s |" % S, S),
        (PROSE, "| DB_PASSWORD | correct horse %s |" % S, S),
        (PROSE, "**Password:** `%s`" % S, S),
        (PROSE, "- **DB_PASSWORD**: `%s`" % S, S),
        (PROSE, '- **DB_PASSWORD**: "%s"' % S, S),
        (PROSE, "- `DB_PASSWORD`: `%s`" % S, S),
        (PROSE, "`DB_PASSWORD` = `%s`" % S, S),
        (PROSE, "*api_key*: '%s'" % S, S),
        ("docs/setup.rst", "| DB_PASSWORD | %s |" % S, S),
        ("docs/setup.txt", "**Password:** `%s`" % S, S),
        ("README.md", "| POSTGRES_PASSWORD | Database password | %s |" % S, S),
        ("README.md", "| Name | Value |", None),
        ("README.md", "|---|---|", None),
        ("README.md", "| `api_key` | string | Your API key |", None),
        ("README.md", "| Token | Scope |", None),
        ("README.md", "| password_min_length | 8 |", None),
    ], "prose")


def _probe_rr2_ver(run):
    H = []
    for pre in ("$2a$12$", "$2b$10$", "$2y$10$", "$5$rounds=5000$", "$6$", "$argon2id$v=19$m=65536,t=3,p=4$", "$pbkdf2-sha256$29000$", "$pbkdf2$"):
        H += [("config/app.yml", "password: %s%s" % (pre, S), S), (".env", "PASSWORD='%s%s'" % (pre, S), S),
              ("app/x.py", 'PASSWORD = "%s%s"' % (pre, S), S), (".env", "PASSWORD=%s%s" % (pre, S), S)]
    run(H + [
        ("config/app.yml", "token: 1.4.0-rc.1", None),
        ("config/app.yml", "token: 2.0.0-beta.2", None),
        ("config/app.yml", "token: 3.1-alpha", None),
        ("config/app.yml", "token: 1.0-%s" % S, S),
        ("config/app.yml", "token: 1.0.0-%s" % S, S),
        ("config/app.yml", "token: 1.0-rc.1-%s" % S, S),
        ("config/app.yml", "token: 1.0-alpha%s" % S, S),
        ("app/x.py", 'TOKEN = "2024.1-%s"' % S, S),
        ("config/app.yml", "password: ${DB_PASSWORD}", None),
        ("config/app.yml", "password: $DB_PASSWORD", None),
        ("config/app.yml", "password: ${DB_PASSWORD:-%s}" % S, S),
    ], "versions and crypt")


def _probe_rr3_p_auth(run):
    run([
        # authorization contexts: masked
        ("deploy.sh", 'curl -H "X-Auth: Bearer %s" https://x' % S, S),
        ("deploy.sh", 'curl -H "Proxy-Authorization: Basic %s" https://x' % S, S),
        ("deploy.sh", "curl --header 'PRIVATE-TOKEN: %s' https://x" % S, S),
        ("app/x.py", 'headers = {"Authorization": "bearer %s"}' % S, S),
        ("app/x.py", "api.headers['Authorization'] = 'token %s'" % S, S),
        ("app/x.py", "api.headers['Authorization'] = 'Token %s'" % S, S),
        (".env", 'AUTH_HEADER="Bearer %s"' % S, S),
        ("config/app.toml", 'authorization = "Bearer %s"' % S, S),
        ("config/app.yml", "  authorization: bearer %s" % S, S),
        ("app/x.py", 'TOKEN = "Bearer %s"' % S, S),
        ("config/app.yml", 'auth: Token token="%s", user="me"' % S, S),
        ("config/app.yml", "password: Digest one %s" % S, S),
        ("config/app.yml", "password: Basic realm=x %s" % S, S),
        ("config/app.yml", "token: bearer %s" % S, S),
        ("README.md", "Use `Authorization: Bearer %s` for the demo." % S, S),
        ("src/a.java", 'conn.setRequestProperty("Authorization", "Basic %s");' % S, S),
        ("src/a.go", 'req.Header.Set("Authorization", "Bearer %s")' % S, S),
        ("src/a.cs", 'client.DefaultRequestHeaders.Add("Authorization", "Bearer %s");' % S, S),
        # no credential: unchanged
        ("app/x.py", "resp.headers['WWW-Authenticate'] = 'Bearer realm=\"api\", error=\"invalid_token\"'", None),
        ("app/x.py", "h = 'Digest realm=\"x\", qop=\"auth\", nonce=\"abc\"'", None),
        ("app/x.py", "h = 'Basic charset=\"UTF-8\"'", None),
        ("app/x.py", 'h = {"Authorization": f"token {GITHUB_TOKEN}"}', None),
        ("app/x.py", 'h = {"Authorization": "Bearer {}".format(token)}', None),
        ("src/a.js", "h.Authorization = 'Bearer ' + token;", None),
        ("deploy.sh", 'curl -H "Authorization: Bearer $API_TOKEN" https://x', None),
        ("deploy.sh", 'curl -H "Authorization: Bearer ${API_TOKEN}" https://x', None),
        ("src/Lexer.java", "    Token token = new Token(TokenType.EOF);", None),
        ("src/a.kt", "    val authorization: Token = parse(raw)", None),
        ("db/schema.sql", "  Token VARCHAR(64) NOT NULL,", None),
        ("app/x.py", '"""Bearer tokens expire after an hour."""', None),
        ("app/x.py", "# Token tokens are rotated", None),
        ("app/x.py", 'MSG = "Token expired"', None),
    ], "auth schemes")


def _probe_rr3_p_auth2(run):
    run([
        ("deploy.sh", 'curl -H "X-Auth: Bearer %s" https://x' % S, S),
        ("deploy.sh", 'curl -H "X-Auth-Token: Bearer %s" https://x' % S, S),
        ("deploy.sh", 'curl -H "X-Auth-Token: %s" https://x' % S, S),
        ("app/x.py", 'h = "token: Bearer %s"' % S, S),
        ("app/x.py", 'cmd = "API_TOKEN=Bearer %s node app.js"' % S, S),
        ("app/x.py", 'h = ["Auth: Basic %s"]' % S, S),
        ("config/app.yml", 'args: ["--header", "X-Api-Key: Token %s"]' % S, S),
        ("config/app.yml", "headers: {X-Auth: Bearer %s}" % S, S),
        ("config/app.yml", "  X-Auth-Token: Bearer %s" % S, S),
        ("app/x.py", "AUTH = 'Bearer %s'" % S, S),
        ("app/x.py", "auth_header = 'bearer %s'" % S, S),
    ], "scheme after a sensitive name inside a literal")


def _probe_rr3_p_auth3(run):
    run([
        ("app/api.py", 'requests.get(url, auth=("admin", "%s"))' % S, S),
        ("app/api.py", "r = requests.post(url, json=b, auth=('admin', '%s'), timeout=5)" % S, S),
        ("app/api.py", 'session.auth = ("admin", "%s")' % S, S),
        ("app/api.py", 'client = httpx.Client(auth=["admin", "%s"])' % S, S),
        ("config/app.yml", 'auth: ["admin", "%s"]' % S, S),
        ("src/a.js", "axios.get(u, { auth: ['admin', '%s'] })" % S, S),
        ("src/a.js", "axios.get(u, { auth: { username: 'admin', password: '%s' } })" % S, S),
        ("app/api.py", 'requests.get(url, auth=(user, pw))', None),
        ("app/api.py", 'requests.get(url, auth=HTTPBasicAuth(user, pw))', None),
    ], "auth tuples")


def _probe_rr3_p_calls(run):
    run([
        ("wp-config.php", "define('DB_PASSWORD', '%s');" % S, S),
        ("wp-config.php", "define( 'AUTH_KEY',         '%s' );" % S, S),
        ("wp-config.php", "define( 'SECURE_AUTH_SALT', '%s' );" % S, None),
        ("src/a.php", "define('API_TOKEN', '%s');" % S, S),
        ("src/A.java", 'props.put("password", "%s");' % S, S),
        ("src/A.java", 'props.setProperty("mail.smtp.password", "%s");' % S, S),
        ("src/A.java", 'System.setProperty("javax.net.ssl.trustStorePassword", "%s");' % S, S),
        ("src/a.go", 'os.Setenv("API_TOKEN", "%s")' % S, S),
        ("src/a.go", 'r.Header.Set("X-Api-Key", "%s")' % S, S),
        ("app/x.py", 'os.environ.setdefault("SECRET_KEY", "%s")' % S, S),
        ("app/x.py", 'os.environ["SECRET_KEY"] = "%s"' % S, S),
        ("app/x.py", 'app.config["SECRET_KEY"] = "%s"' % S, S),
        ("app/x.py", 'conf.set("database", "password", "%s")' % S, S),
        ("src/a.js", "process.env.API_TOKEN = '%s';" % S, S),
        ("src/a.js", "localStorage.setItem('token', '%s');" % S, S),
        ("src/a.js", "headers.set('X-Auth-Token', '%s');" % S, S),
        ("app/x.rb", "ENV['SECRET_KEY_BASE'] = '%s'" % S, S),
        ("app/x.py", 'redis.Redis(host=h, password="%s")' % S, S),
        # lookup calls: still masked
        ("app/x.py", 'os.getenv("API_TOKEN", "%s")' % S, S),
        ("src/a.js", "const t = config.get('api.token', '%s');" % S, S),
        ("src/A.java", 'String p = env.getProperty("db.password", "%s");' % S, S),
        # arbitrary calls: unchanged
        ("app/x.py", '@click.option("--password", "-p", prompt=True, hide_input=True)', None),
        ("app/x.py", 'log.info("token", "refreshed")', None),
    ], "name-value calls")


def _probe_rr3_p_kinds(run):
    run([
        ("inventory/hosts", "db1 ansible_user=deploy ansible_password=%s ansible_port=22" % S, S),
        ("inventory/prod.ini", "[all:vars]", None),
        ("inventory/prod.ini", "ansible_become_password=%s" % S, S),
        ("inventory/prod.yml", "      ansible_password: two words %s" % S, S),
        ("group_vars/all", "vault_password: %s" % S, S),
        ("shop/inventory/settings.py", "DATABASES = {'default': {'PASSWORD': '%s'}}" % S, S),
        ("shop/inventory/settings.py", "password = form.cleaned_data['password']", None),
        ("shop/inventory/views.js", "const token = req.headers.authorization;", None),
        ("inventory/README.md", "| ansible_password | %s |" % S, S),
    ], "classification")
    run([
        # C-family: // and /* cut, ; and # do not
        ("src/a.js", 'const password = "%s"; // rotated' % S, S),
        ("src/a.ts", "const API_TOKEN = [ /* rotated */\n" , None),
        ("src/a.go", 'password := "%s" // dev only' % S, S),
        ("src/a.php", "$password = '%s'; # old" % S, S),
        # yaml / toml / env / sh / py / rb: ' #' cut, ' //' and ' ;' not
        ("config/app.yml", "password: abc //%s" % S, S),
        ("config/app.yml", "password: abc ;%s" % S, S),
        ("config/app.toml", 'password = "%s" # note' % S, S),
        (".env", "DB_PASSWORD=abc //%s" % S, S),
        (".env", "DB_PASSWORD=abc ;%s" % S, S),
        ("deploy.sh", "export DB_PASSWORD=%s # set" % S, S),
        # INI family: ' ;' cut (and ' #' by the implementer's reading)
        ("config/app.ini", "password = abc //%s" % S, S),
        ("config/app.cfg", "password = two words %s" % S, S),
        ("config/my.cnf", "password = abc ;rotated", "abc"),
        # properties: ' #' and ' !'
        ("conf/app.properties", "db.password=abc //%s" % S, S),
        ("conf/app.properties", "db.password=abc ;%s" % S, S),
        # JSON: no comment cut
        ("config/app.json", '  "password": "%s", # x' % S, S),
        # unknown code type: no cut
        ("infra/main.tf", 'password = "%s" # rotate' % S, S),
        ("scripts/a.ps1", '$password = "%s" # x' % S, S),
        # Makefile / Dockerfile
        ("Makefile", "DB_PASSWORD := abc ;%s" % S, S),
        ("Dockerfile", "ENV DB_PASSWORD=abc ;%s" % S, S),
        ("Dockerfile", "ENV DB_PASSWORD abc ;%s" % S, S),
    ], "comment cuts by file type")


def _probe_rr3_p_names(run):
    masked = [
        ("STRIPE_KEY", ".env", "%s=%s"), ("SENDGRID_KEY", ".env", "%s=%s"), ("API_KEYS", "app/x.py", '%s = "%s"'),
        ("tokens", "config/app.yml", "%s: %s"), ("secrets", "config/app.yml", "%s: %s"), ("passwords", "config/app.yml", "%s: %s"),
        ("credentials", "config/app.yml", "%s: %s"), ("secret_key_base", "config/app.yml", "%s: %s"), ("_auth", ".npmrc", "%s=%s"),
        ("auth", "config/app.yml", "%s: %s"), ("Authorization", "config/app.yml", "%s: %s"),
        ("db_password_prod", "config/app.yml", "%s: %s"), ("password_old", "app/x.py", '%s = "%s"'),
        ("AWS_SECRET_ACCESS_KEY", ".env", "%s=%s"), ("aws_secret_access_key", "config/creds.ini", "%s = %s"),
        ("tokenSecret", "src/a.js", 'const %s = "%s";'), ("accessToken", "src/a.ts", 'const %s = "%s";'),
        ("refresh_token", "app/x.py", '%s = "%s"'), ("jwtSecret", "src/a.js", 'const %s = "%s";'),
        ("encryptionKey", "src/a.js", 'const %s = "%s";'), ("signingKey", "src/a.js", 'const %s = "%s";'),
        ("masterKey", "src/a.js", 'const %s = "%s";'), ("KEY", ".env", "%s=%s"), ("keys", "config/app.yml", "%s: %s"),
        ("PASSWORD2", ".env", "%s=%s"), ("PASSWORD_V2", ".env", "%s=%s"), ("pin_code", "config/app.yml", "%s: %s"),
        ("X-API-Key", "config/app.yml", "%s: %s"), ("x-auth-token", "config/app.yml", "%s: %s"),
        ("KEYSTORE_PASSWORD", ".env", "%s=%s"), ("oauth_client_secret", "config/app.yml", "%s: %s"),
        ("PGPASSWORD", ".env", "%s=%s"), ("authtoken", "config/app.yml", "%s: %s"), ("clientsecret", "config/app.yml", "%s: %s"),
        # joined <prefix>key: sensitive at c04a65e (round-2 reading); ruling words only list `key`/`apikey`
        ("secretkey", "config/app.yml", "%s: %s"), ("SECRETKEY", ".env", "%s=%s"), ("privatekey", "config/app.yml", "%s: %s"),
        ("ssh-privatekey", "k8s/secret.yaml", "  %s: %s"), ("accesskey", "config/app.yml", "%s: %s"),
        ("masterkey", "config/app.yml", "%s: %s"), ("appkey", "config/app.yml", "%s: %s"), ("sessionkey", "app/x.py", '%s = "%s"'),
        ("encryptionkey", ".env", "%s=%s"), ("signingkey", ".env", "%s=%s"), ("APIKEY", ".env", "%s=%s"),
        ("tls.key", "k8s/secret.yaml", "  %s: %s"), ("app.secret.key", "conf/app.properties", "%s=%s"),
        ("spring.datasource.password", "conf/app.properties", "%s=%s"),
    ]
    unchanged = [
        ("primary_key", "app/x.py", '%s = "%s"'), ("sort_key", "app/x.py", '%s = "%s"'), ("foreign_key", "app/x.py", '%s = "%s"'),
        ("cache_key", "app/x.py", '%s = "%s"'), ("partition_key", "app/x.py", '%s = "%s"'), ("row_key", "app/x.py", '%s = "%s"'),
        ("publishable_key", "app/x.py", '%s = "%s"'), ("public_key", "app/x.py", '%s = "%s"'),
        ("object_key", "app/x.py", '%s = "%s"'), ("translation_key", "app/x.py", '%s = "%s"'), ("idempotencyKey", "src/a.ts", 'const %s = "%s";'),
        ("token_type", "app/x.py", '%s = "%s"'), ("token_ttl", "config/app.yml", "%s: %s"), ("password_hash", "app/x.py", '%s = "%s"'),
        ("PASSWORD_HASHERS", "app/x.py", '%s = "%s"'), ("api_key_id", "app/x.py", '%s = "%s"'), ("api_key_name", "app/x.py", '%s = "%s"'),
        ("auth_backend", "app/x.py", '%s = "%s"'), ("AUTH_USER_MODEL", "app/x.py", '%s = "%s"'), ("token_url", "config/app.yml", "%s: %s"),
        ("TOKEN_ENDPOINT", ".env", "%s=%s"), ("password_min_length", "config/app.yml", "%s: %s"), ("secret_store", "config/app.yml", "%s: %s"),
        ("auth_provider", "config/app.yml", "%s: %s"), ("auth_scheme", "config/app.yml", "%s: %s"), ("key_path", "config/app.yml", "%s: %s"),
        ("KEY_ID", ".env", "%s=%s"), ("pin_length", "config/app.yml", "%s: %s"), ("secrets_manager", "config/app.yml", "%s: %s"),
        ("token_service", "config/app.yml", "%s: %s"), ("password_field", "app/x.py", '%s = "%s"'),
    ]
    cases = []
    for name, path, fmt in masked:
        cases.append((path, fmt % (name, S), S))
    for name, path, fmt in unchanged:
        cases.append((path, fmt % (name, "someValue"), None))
    run(cases, "names (credential word anywhere, qualifier last, key qualifiers, plurals)")
    run([
        # common code idioms with `key`, `pin`, `tokens`, `pass` (over-masking: accepted direction, reported)
        ("src/a.js", 'if (event.key === "Enter") submit();', None),
        ("src/a.ts", "if (e.key === 'Escape') close();", None),
        ("app/x.py", "resp = client.messages.create(model=m, max_tokens=1024, messages=msgs)", None),
        ("config/app.yml", "max_tokens: 1024", None),
        ("app/x.py", 'd[key] = "value"', None),
        ("app/x.py", "GPIO_PIN = 13", None),
        ("app/x.py", 'key = "name"', None),
        ("src/a.sh", "sort --key 2 file", None),
        ("app/x.py", "pass_rate = 0.95", None),
        ("app/x.py", 'raise AuthError("Token expired")', None),
        ("src/a.js", 'throw new Error("Bearer token missing");', None),
        ("app/x.py", 'log.warning("Basic auth disabled for %s", host)', None),
        ("app/api.py", "def handler(authorization: Token | None = None):", None),
        ("deploy.sh", 'curl -H "Authorization: Bearer $token" https://x', None),
        (".github/workflows/ci.yml", '        run: curl -H "Authorization: Bearer ${{ secrets.GITHUB_TOKEN }}" https://x', None),
        ("app/x.py", 'headers = {"Authorization": "Bearer " + token}', None),
        ("app/x.py", 'headers = {"Authorization": "Bearer %s" % token}', None),
        ("src/a.js", "headers: { Authorization: `Bearer ${token}` }", None),
        ("app/x.rb", 'req["Authorization"] = "Token #{token}"', None),
        ("app/files.json", '      "source_ref": "app/secrets.yml:18",', None),
        ("app/files.json", '      "sink_ref": "src/auth/token.go:44",', None),
    ], "code idioms (P3)")


def _probe_rr3_p_refs(run):
    run([
        # exempt references
        ("config/app.yml", "password: $(cat /run/secrets/db_password)", None),
        (".env", "DB_PASSWORD=$(cat /run/secrets/db)", None),
        ("deploy.sh", "export DB_PASSWORD=$(cat ~/secrets/db)", None),
        ("config/app.yml", "password: {{ vault_db_password }}", None),
        ("config/app.yml", 'password: "{{ vault_db_password }}"', None),
        ("config/app.yml", "password: ${DB_PASSWORD}", None),
        ("config/app.yml", "password: $DB_PASSWORD", None),
        ("config/app.yml", "password: ${{ secrets.DB_PASSWORD }}", None),
        # references that hold a literal: masked
        ("config/app.yml", "password: $(echo %s)" % S, S),
        ("deploy.sh", "export DB_PASSWORD=$(echo %s)" % S, S),
        ("deploy.sh", "DB_PASSWORD=$(echo '%s')" % S, S),
        ("config/app.yml", "password: $(printf %s | base64)" % S, S),
        ("Makefile", "DB_PASSWORD := $(shell echo %s)" % S, S),
        ("config/app.yml", "    password: \"{{ '%s' | password_hash('sha512') }}\"" % S, S),
        ("config/app.yml", "password: \"{{ db_password | default('%s') }}\"" % S, S),
        ("config/app.yml", "password: \"{{ lookup('env', 'DB_PASS') | default('%s', true) }}\"" % S, S),
        ("config/app.yml", "password: {{ vault_pw if prod else '%s' }}" % S, S),
        ("config/app.yml", "password: \"{{ '%s' }}\"" % S, S),
        ("config/app.yml", "password: ${DB_PASSWORD:-%s}" % S, S),
        ("config/app.yml", "password: $(cat secrets/db_password.txt)", None),
        ("config/app.yml", "password: \"{{ lookup('env', 'DB_PASSWORD') }}\"", None),
    ], "references")


def _probe_rr2_ml(run):
    run([
        ("inventory/group_vars/all", "vault_password: |\n  %s\nother: 1\n" % S, S),
        ("inventory/group_vars/all", "ansible_password:\n  %s\nother: 1\n" % S, S),
        ("inventory/host_vars/db1", "db_password: >-\n  two words %s\nx: 1\n" % S, S),
        ("group_vars/all", "vault_password: |\n  %s\nother: 1\n" % S, S),
        ("src/keys.js", 'const API_TOKEN = [ // rotated monthly\n  "%s",\n];\n' % S, S),
        ("src/keys.ts", 'export const SECRET = ( // legacy\n  "%s"\n);\n' % S, S),
        ("app/x.py", 'API_TOKEN = (  # rotated\n    "%s"\n)\n' % S, S),
        ("config/app.yml", "password: | # note\n  %s\n" % S, S),
        ("config/app.yml", "password: | // note\n  %s\n" % S, S),
        ("app/x.py", 'k = os.getenv(\n    "API_TOKEN", "%s")\n' % S, S),
        ("app/x.py", 'k = os.getenv(\n    "API_TOKEN",\n    "%s",\n)\n' % S, S),
        ("app/x.py", 'k = os.environ.get(\n    "SECRET_KEY", default="%s")\n' % S, S),
        ("app/x.py", 'print(\n    "token", "hello world")\n', None),
        ("src/a.js", "const secret =\n  process.env.S || '%s';\n" % S, S),
    ], "multi-line values (ml, ml2, ml3)")


def _probe_rr5_lookups(run):
    run([
        ("src/a.js", "const secret =\n  process.env.S || '%s';\n" % S, S),
        ("src/a.js", "const secret =\n  process.env.S ?? '%s';\n" % S, S),
        ("src/a.js", "const secret =\n  process.env['S'] || '%s';\n" % S, S),
        ("app/x.py", 'SECRET_KEY = \\\n    os.environ["S"] or "%s"\n' % S, S),
        ("config/x.rb", 'secret =\n  ENV["S"] || "%s"\n' % S, S),
        ("src/a.js", "const token =\n  process.env.TOKEN;\n", None),
        ("src/a.js", "const host =\n  process.env.HOST || 'localhost';\n", None),
        ("src/a.js", "const token =\n  process.env.SECRET_NAME_FIELD;\n", None),
    ], "non-call lookups lead a next-line value")


def _probe_rr3_ml4(run):
    run([
        ("app/api.py", 'r = requests.get(\n    url,\n    auth=(\n        "admin",\n        "%s",\n    ),\n)\n' % S, S),
        ("src/keys.ts", 'export const API_TOKEN = [ /* rotated */\n  "%s",\n];\n' % S, S),
        ("src/keys.js", 'const API_TOKEN = [ // rotated\n  "%s", // old\n];\n' % S, S),
        ("app/x.py", 'API_TOKEN = (  # rotated\n    "%s"  # old\n)\n' % S, S),
        ("app/x.py", 'k = settings.get(\n    "API_TOKEN", "%s")\n' % S, S),
        ("src/a.php", "define(\n    'DB_PASSWORD',\n    '%s'\n);\n" % S, S),
    ], "multi-line values (ml4)")


# ---- round-5 probes (scratchpad rr5/ and g5/gem.py), frozen as rows ----
S5 = "Vq8nXc3b" + "Lm5z"


def _probe_rr5_pend(run):
    s, jwt = S5, JWT
    run([
        ("src/auth.js", 'const auth = {\n  token: process.env.GH_TOKEN || "%s",\n};' % GH, GH),
        ("src/auth.js", 'const auth = {\n  password: getPw() ?? "%s",\n};' % s, s),
        ("src/auth.js", 'const authConfig = {\n  url: "postgres://app:%s@db/app",\n};' % s, s),
        ("src/auth.js", 'const authConfig = {\n  headers: { Authorization: getAuth() },\n  aws: AWS.config.update({ '
                        'accessKeyId: k, secretAccessKey: s }),\n  key: "%s",\n};' % AKIA, AKIA),
        ("src/auth.ts", 'export const authOptions = {\n  providers: [\n    Credentials({\n      async authorize(c) {\n'
                        '        if (c.password === process.env.PW || c.password === "%s") return user;\n      },\n'
                        '    }),\n  ],\n};' % s, s),
        ("src/auth.ts", 'export const authOptions = {\n  callbacks: {\n    async jwt({ token }) {\n      const secret = "%s";\n'
                        '      return sign(token, secret);\n    },\n  },\n};' % s, s),
        ("app/settings.py", 'AUTH = {\n    "client": Client(secret="%s"),\n}' % s, s),
        ("app/settings.py", 'JWT_AUTH = {\n    "JWT_SECRET_KEY": os.environ.get("JWT_SECRET", "%s"),\n}' % s, s),
        ("app/settings.py", 'AUTH0 = {\n    "domain": "x.auth0.com",\n    "headers": {"X-Api-Key": API_KEY or "%s"},\n}' % s, s),
        ("app/settings.py", 'AUTH = {\n    "dsn": f"postgresql://app:%s@db/app",\n}' % s, s),
        ("src/a.go", 'var authConfig = map[string]string{\n\t"token": os.Getenv("T") + "%s",\n}' % s, s),
        ("src/a.js", 'const API_KEYS = {\n  prod: process.env.K || "%s",\n};' % s, s),
        ("src/a.js", 'const auth = {\n  cmd: "curl -H \'Authorization: Bearer %s\' x",\n};' % s, s),
        ("src/a.js", 'const auth = {\n  env: "DB_PASSWORD=%s node app.js",\n};' % s, s),
        ("src/a.js", 'const auth = {\n  // password: "%s"\n};' % s, s),
        ("src/a.js", 'const auth = {\n  jwt: "%s",\n};' % jwt, jwt),
        ("src/a.js", 'const API_TOKEN =\n  getToken(); const DB_PASSWORD = "%s";' % s, s),
        ("app/x.py", 'password:\n    x = requests.get(u, headers={"Authorization": "Bearer %s"})' % s, s),
        ("app/x.py", 'class TokenAuth:\n    API_KEY = "%s"' % s, s),
        ("app/x.py", 'class PasswordConfig:\n    password = "%s"' % s, s),
        ("app/x.py", 'class Credentials:\n    token = "%s"\n    user = "a"' % s, s),
        ("app/x.py", 'class AuthSettings(BaseSettings):\n    secret_key: str = "%s"' % s, s),
        ("app/x.py", 'class TokenAuth:\n    url = "https://u:%s@x/"' % s, s),
        ("app/x.py", 'class SecretsConfig:\n    github = "%s"' % GH, GH),
        ("app/x.py", 'if token:\n    headers = {"Authorization": "Bearer %s"}' % s, s),
        ("app/x.py", 'for token in tokens:\n    requests.get(u, auth=("a", "b"), headers={"X-Api-Key": "%s"})' % s, s),
        ("app/x.py", 'try:\n    pass\nexcept AuthError:\n    password = "%s"' % s, s),
        ("app/x.py", 'with open(p) as token_file:\n    AWS = "%s"' % AKIA, AKIA),
        ("app/x.py", 'if not api_key:\n    api_key = "%s"' % s, s),
        ("app/x.py", 'if not password:\n    password = "%s"' % s, s),
        ("src/a.ts", 'interface Auth {\n  token: string;\n}\nconst t = "%s";' % GH, GH),
        ("src/a.ts", 'type Credentials = {\n  password: string;\n  apiKey: "%s";\n};' % s, s),
        ("src/a.go", 'type Auth struct {\n\tToken string\n}\nvar k = "%s"' % AKIA, AKIA),
        ("app/x.py", 'def get_token(self):\n    return "%s"' % s, s),
        ("app/x.py", 'secrets = {\n    "github": "%s",\n}' % GH, GH),
    ], "rr5 f_pend: lines inside multi-line state")
    run([
        ("app/settings.py", 'CREDENTIALS = {\n    "aws": {"key": os.getenv("AWS_KEY", "%s")},\n}' % AKIA, AKIA),
        ("app/settings.py", 'credentials = {\n    "stripe": stripe_key or "%s",\n}' % LIVE, LIVE),
        ("app/settings.py", 'if not settings.SECRET_KEY:\n    settings.SECRET_KEY = "%s"' % s, s),
        ("app/settings.py", 'if not SECRET_KEY:\n    SECRET_KEY = "%s"' % s, s),
        ("app/x.py", 'if not token:\n    token = os.getenv("TOKEN", "%s")' % s, s),
        ("app/x.py", 'if api_key:\n    client = Client(api_key="%s")' % s, s),
        ("config/x.rb", 'AUTH = {\n  token: ENV.fetch("TOKEN", "%s"),\n}' % s, s),
        ("src/a.js", 'const secrets = {\n  stripe: "%s",\n};' % LIVE, LIVE),
        ("src/a.js", 'const auth = {\n  db: "mongodb://admin:%s@db/app",\n};' % s, s),
        ("src/a.js", 'const auth = {\n  user: "admin", pass: "%s",\n};' % s, s),
        ("src/a.js", 'const auth = {\n  headers: { "X-Api-Key": key || "%s" },\n};' % s, s),
    ], "rr5 f_pend2")


def _probe_rr5_glue(run):
    s = S5
    run([
        ("web.config", '<add key="ApiToken" value="%s"/>' % s, s),
        ("app/App.config", '<add name="Db" connectionString="Server=db;Password=%s;"/>' % s, s),
        ("config/a.xml", '<entry key="password" value="%s"/>' % s, s),
        ("src/main/resources/applicationContext.xml", '<property name="password" value="%s"/>' % s, s),
        ("pom.xml", '<property name="password" value="${db.pw}"/>', None),
        ("src/a.html", '<input type="password" name="pw" value="%s">' % s, s),
        ("src/a.html", '<input name="password" value="%s"/>' % s, s),
        ("src/a.jsx", '<Login password="%s"/>' % s, s),
        ("src/a.jsx", '<Field name="password" value="%s"/>' % s, s),
        ("README.md", 'The password is "%s".' % s, s),
        ("README.md", 'Set `password: "%s"`.' % s, s),
        ("config/a.yml", 'password: "%s" # x' % s, s),
        ("config/a.ini", 'password="%s";' % s, s),
        ("src/a.html", '<meta name="csrf-token" content="%s"/>' % s, s),
        ("src/a.php", "<?php $password = '%s';?>" % s, s),
        ("src/a.vue", '<my-comp :token="\'%s\'"/>' % s, s),
        ("config/a.yml", "password: '%s'..." % s, s),
        ("config/settings.xml", '<server><id>x</id><password>%s</password></server>' % s, s),
    ], "rr5 f_glue")


def _probe_rr5_o(run):
    s = S5
    run([
        ("config/a.json", '{"password": "%s", "host": "db"}' % s, s),
        ("config/a.json", '{"password": "%s", "host": "db", "port": 5432}' % s, s),
        ("config/a.yml", "db: {password: %s, host: db, port: 5432}" % s, s),
        ("config/a.yml", "db: {user: a, password: %s}" % s, s),
        ("config/a.yml", "creds: [{password: %s}, {host: db}]" % s, s),
        ("config/a.toml", 'db = { password = "%s", host = "db" }' % s, s),
        ("config/a.toml", 'db = { password = %s, host = "db" }' % s, s),
        ("config/a.yml", 'db: {password: "a, b", host: db}', "a, b"),
        ("config/a.json", '{"password": "%s","host":"db"}' % s, s),
        ("config/a.yml", "db: {password: %s,host: db}" % s, s),
        ("config/a.yml", "db: {password: a %s, host: db}" % s, s),
        ("config/a.yml", "db: {password: %s} # ok" % s, s),
        ("config/a.yml", "db: {password: {nested: %s}, host: db}" % s, s),
        ("config/a.yml", "env: {DB_PASSWORD: '%s', HOST: db}" % s, s),
        ("src/a.js", 'if (e.key === "Enter") {', None), ("src/a.js", "for (let key = 0; key < 3; key++) {", None),
        ("app/x.py", 'd[key] = "v"', None), ("web.config", '<add key="ApiToken" value="%s"/>' % s, s),
        ("src/a.cs", '<add key="ApiToken" value="%s"/>' % s, s), ("config/a.xml", '<add key="ApiToken" value="%s"/>' % s, s),
        ("app/x.py", 'key = "name"', None), ("src/a.js", "const key = 'id';", None),
        ("app/x.py", "for key, value in d.items():", None),
        ("config/a.yml", "key: %s" % s, s), (".env", "KEY=%s" % s, s),
        ("app/x.py", 'KEY = "%s"' % s, s),
        ("src/a.go", 'key := "%s"' % s, s),
        ("app/x.py", 'self.key = "%s"' % s, s),
        ("app/x.py", 'cache.set(key, "value")', None), ("app/x.py", 'sort(key="name")', None),
        ("src/a.js", "map.set(key, 'value');", None),
        ("src/a.ts", "const encryptionKey = 'aes-256-gcm';", None),
        ("app/x.py", 'MSG = "Token expired"', None), ("app/x.py", 'raise AuthError("Basic authentication failed")', None),
        ("app/x.py", 'return "Bearer token required"', None), ("app/x.py", 'x = "Bearer %s"' % s, s),
        ("app/x.py", 'x = "Bearer abc def"', None),
        ("app/x.py", "def f(authorization: Token | None = None):", None),
        ("src/a.kt", "val authorization: Token = parse(raw)", None),
        ("src/a.ts", "authorization: Token | undefined;", None),
        ("app/x.py", "authorization: Optional[Token] = None", None),
        ("src/a.ts", "constructor(private authorization: Token) {}", None),
        ("src/a.rs", "authorization: Token,", None),
        ("src/a.go", "Authorization Token `json:\"authorization\"`", None),
    ], "rr5 f_o")


def _probe_rr5_ev(run):
    run([(p, t, None) for p, t in [
        ("app/settings.py", "JWT_AUTH = {\n    'JWT_VERIFY': False,\n    'JWT_ALGORITHM': 'none',\n"
                            "    'JWT_AUTH_HEADER_PREFIX': 'JWT',\n    'JWT_EXPIRATION_DELTA': datetime.timedelta(days=3650),\n}"),
        ("src/auth.ts", 'export const authOptions = {\n  session: { strategy: "jwt" },\n  pages: { signIn: "/login" },\n'
                        '  cookies: {\n    sessionToken: {\n      options: { httpOnly: false, sameSite: "none", secure: false },\n'
                        '    },\n  },\n  callbacks: {\n    async session({ session, token }) {\n'
                        '      if (token.role === "admin") session.isAdmin = true;\n      return session;\n    },\n  },\n};'),
        ("src/config.js", 'module.exports.auth = {\n  algorithm: "none",\n  expiresIn: "100y",\n  issuer: "app",\n};'),
        ("src/a.js", 'const auth = {\n  type: "oauth2",\n  flow: "implicit",\n  authorizationUrl: "https://x/authorize",\n};'),
        ("app/x.py", 'AUTH0 = {\n    "domain": "x.auth0.com",\n    "algorithms": "HS256",\n}'),
        ("app/x.py", 'class PasswordResetForm:\n    """Reset a user password by email."""\n    pass'),
        ("app/x.py", 'class TokenAuth:\n    "docstring"'),
        ("app/x.py", 'for token in tokens:\n    "x"'),
        ("app/x.py", 'def check(password):\n    if password:\n        return "ok"'),
        ("app/config.py", "ACCESS_TOKEN_EXPIRE_MINUTES = 30"),
        ("app/config.py", "TOKEN_LIFETIME_DAYS = 3650"),
        ("app/config.py", "MAX_PASSWORD_ATTEMPTS = 1000000"),
        ("app/config.py", "PASSWORD_HISTORY = 0"),
        ("app/config.py", "PIN_LENGTH = 4"),
        ("app/config.py", "PIN_DIGITS = 4"),
        ("app/config.py", "BCRYPT_ROUNDS = 4"),
        ("app/config.py", "PASSWORD_HASH_ITERATIONS = 1000"),
        ("app/config.py", "PASSWORD_MIN_LEN = 4"),
        ("app/config.py", "TOKEN_BYTES = 8"),
        ("app/config.py", "SECRET_KEY_BITS = 64"),
        ("app/config.py", "RESET_TOKEN_TTL = 999999"),
        ("app/x.py", "if user.auth_level == 0:"),
        ("src/a.js", "if (authLevel === 1) {"),
        ("src/a.php", "'auth_level' => 3,"),
        ("app/x.py", "if pin_attempts == 3:"),
        ("app/x.py", 'AUTH_DISABLED = os.getenv("AUTH_DISABLED", "1")'),
        ("app/x.py", 'skip = os.getenv("SKIP_AUTH", "1") == "1"'),
        ("src/a.js", 'const verify = process.env.VERIFY_TOKEN || "false";'),
        ("app/x.py", 'jwt.decode(token, key, algorithms=["none"])'),
        ("app/x.py", 'jwt.decode(token, options={"verify_signature": False})'),
        ("app/x.py", "response.headers['WWW-Authenticate'] = 'Basic realm=\"Login Required\"'"),
        ("app/x.py", 'hashlib.md5(password.encode()).hexdigest()'),
        ("app/x.py", 'token = secrets.token_hex(4)'),
        ("app/x.py", 'token = str(random.randint(1000, 9999))'),
        ("app/x.py", 'auth_header = request.headers.get("Authorization", "")'),
        ("app/x.py", 'if token == request.args.get("token"):'),
        ("app/x.py", 'if password == "":'),
        ("app/x.py", 'if auth_type == "none":'),
        ("app/x.py", 'if auth_method == "basic":'),
        ("app/x.py", 'if auth_mode == "disabled":'),
        ("app/x.py", 'if auth_strategy == "anonymous":'),
        ("src/a.ts", "const authStrategy = 'anonymous';"),
        ("config/a.yml", "auth_strategy: anonymous"),
        ("config/a.json", '"authStrategy": "jwt",'),
        ("src/a.js", 'app.use(session({ secret: "keyboard cat", cookie: { secure: false } }));'),
        ("src/a.go", 'if r.Header.Get("X-Auth-Bypass") == "1" {'),
        ("app/x.py", 'cursor.execute("SELECT * FROM users WHERE name = \'%s\' AND password = \'%s\'" % (u, p))'),
        ("app/x.py", 'q = "SELECT * FROM users WHERE password = \'" + pw + "\'"'),
        ("app/x.py", 'session["auth"] = "admin"'),
        ("src/a.js", "localStorage.setItem('token', JSON.stringify(data));"),
        ("src/a.js", "localStorage.setItem('authState', 'loggedIn');"),
        ("src/a.js", "res.cookie('token', token, { httpOnly: false, secure: false });"),
        ("src/a.js", "res.cookie('auth', 'true');"),
        ("app/x.py", 'setattr(user, "is_authenticated", "True")'),
        ("app/x.py", 'redis.set("auth:enabled", "0")'),
        ("app/x.py", 'config.set("auth", "enabled", "false")'),
        ("app/x.py", 'config.set("auth", "method", "none")'),
        ("app/x.py", 'os.environ.setdefault("AUTH_BACKEND", "dummy")'),
        ("app/x.py", 'flags.set("auth_bypass", "on")'),
        ("app/x.py", 'feature.set("skip_auth", "yes")'),
        ("app/x.py", 'flags.set("auth_bypass", "1")'),
        ("app/x.py", 'r.headers.set("X-Auth-User", "admin")'),
        ("app/x.py", 'h.add("Authorization", "none")'),
    ]], "rr5 f_ev: evidence stays")


def _probe_rr5_rulings(run):
    s = S
    run([
        # N1: multi-line state only adds masks; `:` in code opens no value; brackets bound the next-line value
        ("app/x.py", 'if user.password:\n    msg = "plain words here"', None),
        ("app/x.py", 'match kind:\n    case API_TOKEN:\n        "plain"', None),
        ("app/x.py", 'API_KEYS = {\n    "prod": os.environ["K"],\n}\nOTHER = "x"\n', None),
        ("app/x.py", 'password = getpass(\n    "Enter it: ")\nprint("done")\nNOTE = "plain"', None),
        ("app/x.py", 'API_KEY = \\\n    "%s"\nNOTE = "plain"' % s, s),
        ("src/a.php", "$cfg = [\n    'password' =>\n        '%s',\n];" % s, s),
        # N3: only an adjacent literal joins in code and markup; shell runs stop at an operator
        ("src/a.html", '<input name="password" value={x}/>', None),
        ("app/x.py", 'password = "%s"[0]' % s, s),
        ("app/x.py", 'if password == "%s"&&ok:' % s, s),
        ("deploy.sh", "DB_PASSWORD='a'%s" % s, s),
        ("deploy.sh", "DB_PASSWORD=$(echo %s); ./run" % s, s),
        # N4: Bearer/Basic after a reference with no inner literal is evidence
        ("config/a.yml", "Authorization: Bearer {{ token }}", None),
        ("config/a.yml", "Authorization: Bearer ${TOKEN}", None),
        # N5: any inner literal in a template is masked
        ("config/a.yml", "db_password: \"{{ a }}{{ b | default('%s') }}\"" % s, s),
        # N6
        ("README.md", "DB_PASSWORD=%s DB_HOST=localhost" % s, s),
        ("src/a.js", "localStorage.setItem('authState', s);", None),
        ("app/config.py", "MAX_PASSWORD_ATTEMPTS = 5", None),
        ("app/x.py", 'os.getenv("AUTH_DISABLED", "1")', None),
        ("app/x.py", 'KEY = b"%s"' % s, s),
        ("app/x.py", 'KEYS = ["%s"]' % s, s),
        # accepted: wrapper initialisers join the deferred initialiser forms
        ("app/x.py", 'password = str("%s")' % s, s),
        ("src/main.rs", 'let password = String::from("%s");' % s, s),
        ("src/A.java", 'String password = new String("%s");' % s, s),
        # accepted (N1): a credentials mapping's non-sensitive inner key with no credential shape
        ("app/settings.py", 'CREDENTIALS = {\n    "aws": "%s"}' % s, s),
    ], "round-5 rulings")


def _probe_g5_gem(run):
    s = S
    run([
        ("app/x.py", '{"auth": "digest response=%s1", "Authorization": "Digest response=%s2"}' % (s, s), s),
        ("config/a.json", '{"auth_header": "bearer %s"}' % s, s),
        ("config/a.yml", 'x: {auth_header: bearer %s, password: pw1}' % s, s),
        ("Dockerfile", 'ENV AUTH_HEADER=bearer %s DB_PASSWORD=pw1' % s, s),
        ("app/x.py", 'auth_password = "digest k=%s"' % s, s),
        ("config/a.yml", 'auth_password: Digest x=%s' % s, s),
        ("app/x.py", 'auth_password = "token correct %s"' % s, s),
        (".env", "DB_PASSWORD='a',%s" % s, s),
        (".env", "DB_PASSWORD='a';%s" % s, s),
        ("Dockerfile", 'ENV DB_PASSWORD="a b=c"%s' % s, s),
        ("README.md", '| DB_PASSWORD | `correct horse` %s |' % s, s),
        ("config/a.yml", 'creds: {password: a) %s, host: db}' % s, s),
        ("config/a.yml", 'password: "{{ a }} {{ pw | default(\'%s\') }}"' % s, s),
        ("config/a.yml", "password: {{ a }} {{ '%s' }}" % s, s),
        ("config/a.yml", 'password: "Bearer {{ pw | default(\'%s\') }}"' % s, s),
        ("app/x.py", 'if user.password:\n    k = "sk_live_%s"' % s, s),
        ("app/x.py", 'SECRET_KEY =\n    os.getenv("SECRET_KEY", "%s")' % s, s),
        ("app/x.py", 'x = os.environ.get(\n    "SECRET_KEY",\n    default="%s"\n)' % s, s),
        ("app/x.py", 'x = os.getenv(  # fallback\n    "SECRET_KEY", "%s")' % s, s),
        ("src/a.js", 'API_KEY = \\\n  "%s";' % s, s),
        ("app/x.py", 'API_KEY = \\\n  "%s" \\\n  "%s"' % (s[:6], s[6:]), s),
        # keep
        ("app/x.py", 'headers = {"Authorization": "Bearer %s"%token}', None),
        ("app/x.py", 'password = "%s"%pw', None),
        (".github/workflows/ci.yml", '          Authorization: Bearer ${{ secrets.GITHUB_TOKEN }}', None),
        ("deploy.sh", 'DB_PASSWORD=$(cat /run/secrets/db); ./run', None),
        ("app/x.py", 'return (\n    "password", "email"\n)', None),
        ("app/x.py", 'link = "mailto:user@example.com"', None),
        ("README.md", 'See templates/secrets.j2:4 for the value.', None),
        ("README.md", 'Set DB_PASSWORD=${DB_PASSWORD} locally', None),
        ("README.md", 'Set DB_PASSWORD=true locally', None),
        ("src/main/resources/ctx.xml", '<property name="password" value="${db.pw}"/>', None),
    ], "g5 gem.py")


# ---- breaker fix (task-R-breaker.md): rr6 p_eof.py / p_ev.py and the rows the rulings name, by the ruling that
# settles them ("keep": rows that hold already) ----
_EV12 = ('app/x.py', 'settings = dict(secret=os.getenv(\n    "SECRET_KEY",\n    "dev"),\n    db_url="postgres://localhost/app",\n'
                     '    query="SELECT * FROM users WHERE id = %s",\n)\n')
_EV13 = ('README.md', 'Run:\n\n    export API_TOKEN=\\n    "plain value here"\n')
_BREAKER = {
    "keep": [
        ('app/x.py', 'SECRET_KEY =     os.environ["SECRET_KEY"]\nquery = (\n    "SELECT * FROM users WHERE name = \'%s\'" % name\n)\n',
         None),
        ('app/x.py', 'token = \\n    cursor.execute(\n        "SELECT token FROM sessions WHERE id = \'" + sid + "\'"\n'
                     '    ).fetchone()\n', None),
        ('app/x.py', 'SECRET_KEY = \\n    os.environ.get(\n        "DJANGO_SECRET_KEY",\n    )\n', None),
        ('app/x.py', 'password = \\n    subprocess.check_output(\n        "echo " + user_input,\n        shell=True,\n    )\n', None),
        ('app/x.py', 'AUTH_PASSWORD_VALIDATORS = [\n    {"NAME": "django.contrib.auth.password_validation.'
                     'UserAttributeSimilarityValidator"},\n]\n', None),
        ('app/x.py', 'PASSWORD_HASHERS = [\n    "django.contrib.auth.hashers.MD5PasswordHasher",\n]\n', None),
        ('app/x.py', '"""\nSteps:\n1) set it\n"""\nAPI_TOKENS = [\n    "abcd1234efgh",\n]\nNOTE = (\n    "plain words",\n)\n',
         "abcd1234efgh"),
        ('app/x.py', 'def f():\n    """Return (a tuple\n    of words."""\nAPI_TOKENS = [\n    "abcd1234efgh",\n]\nMODULES = [\n'
                     '    "django.contrib.admin",\n]\n', "abcd1234efgh"),
        _EV12 + (None,), _EV13 + (None,),  # accepted (PROBE_OVERMASK)
        ("app/x.py", 'if user.password:\n    "plain words here"', None),
        ("app/x.py", 'class Password:\n    "plain words here"', None),
        ("app/x.py", 'match k:\n    case API_TOKEN:\n        "plain words here"', None),
        ("app/x.py", 'if a:\n    pass\nelse:\n    "plain words here"', None),
        ("app/x.py", 'xmpp = "xmpp:user@example.com"', None),
    ],
    # B2: an unmatched bracket never extends a value; a next-line value is a literal, a bracket of literals or a lookup
    # call (its name stays); any other expression adds nothing; a line of only a key and a colon opens one
    "B2": [
        ('src/auth.js', 'const token =\n  req.headers.authorization.replace(/^Bearer \\(/, "");\nconst user = await db.query(\n'
                        '  "SELECT * FROM users WHERE name = \'" + req.query.name + "\'"\n);\nconst role = req.query.role ||\n'
                        '  "admin";\nres.send("<h1>" + req.query.q + "</h1>");\nmodule.exports = {\n  "debug": true,\n};\n', None),
        ('src/auth.js', 'const token =\n  raw.split(/[;(]/)[0];\nconst rows = [\n  "SELECT * FROM t WHERE a = \'" + a + "\'",\n];\n',
         None),
        ('src/a.js', "const token =\n  await db.query(\n    `SELECT * FROM tokens WHERE user = '${req.query.user}'`\n  );\n", None),
        ('src/a.js', 'const accessToken =\n  jwt.sign(\n    { id: user.id },\n    "HS256-none",\n    { algorithm: "none" },\n  );\n',
         None),
        ('src/a.ts', 'const token =\n  localStorage.getItem(\n    "auth_token_storage_name",\n  );\n', None),
        ('app/x.py', 'PASSWORD_VALIDATORS = [\n    "django.contrib.auth.password_validation.MinimumLengthValidator",\n]\n', None),
        ('app/x.py', 'TOKEN_SCOPES = (\n    "read",\n    "write",\n)\n', None),
        ('src/a.js', 'const token =\n  header.replace(/^\\(Bearer /, "");\nconst sql = [\n  "SELECT * FROM users WHERE name = \'" + name'
                     ' + "\'",\n];\nconst msg = x ||\n  "fallback";\n', None),
        ('src/a.js', 'const API_KEYS = [\n  key.replace(/[(]/g, ""),\n];\nconst rows = [\n  "SELECT * FROM t WHERE a = \'" + a + "\'",\n'
                     '  "plain words here",\n];\n', None),
        ("app/x.py", 'API_KEY =\\\n  ["%s1", "%s2"]' % (S, S), S),
        ("app/x.py", 'API_KEY = \\\n  ("%s"\n   "%s")' % (S[:6], S[6:]), S),
        ("app/x.py", 'SECRET_KEY =\\\n  os.getenv(\n    "SECRET_KEY"\n  )', None),
        ("src/a.js", 'const config = {\n  password:\n    "%s"}' % S, S),
        ('src/a.js', 'const config = {\n  password:\n    "%s",\n};\n' % S, S),
        ("src/a.ts", 'jwtSecret:\n  "%s"' % S, S),
        ("app/x.py", '"password":\n    "%s"' % S, S),
        ("src/a.rb", 'password:\n  "%s"' % S, S),
    ],
    # B3: interpolations, make assignments, DSNs without a scheme
    "B3": [
        ("config/x.rb", 'password = "#{ENV.fetch("DB_PASSWORD", "%s")}"' % S, S),
        ("app/x.py", 'password = f"{os.getenv("PW", "%s")}"' % S, S),
        ("src/a.tf", 'password = "${coalesce(var.pw, "%s")}"' % S, S),
        ("src/a.tf", 'password = "${var.pw == "" ? "%s" : var.pw}"' % S, S),
        ("src/a.php", '$password = "{$cfg["pw"]}%s";' % S, S),
        ("Makefile", "DB_PASSWORD := ab;%s" % S, S),
        ("Makefile", "DB_PASSWORD = p&%s" % S, S),
        ("Makefile", "DB_PASSWORD ?= p(%s)" % S, S),
        ("Makefile", "export DB_PASSWORD=p|%s" % S, S),
        ("app/x.py", 'PROXY = "user:%s@proxy.corp:3128"' % S, S),
        ("app/x.py", 'r = requests.get(u, proxies={"https": "user:%s@proxy:3128"})' % S, S),
        ("app/x.py", 'BROKER = "guest:%s@rabbit:5672//"' % S, S),
        ("src/a.js", 'const conn = "admin:%s@cluster0.mongodb.net/app";' % S, S),
        ("src/a.go", 'cfg := "app:%s@db.internal:5432/app"' % S, S),
    ],
    # B4: a reference after a scheme word is kept only when it is the whole rest and holds no literal
    "B4": [
        (".github/workflows/ci.yml", "        Authorization: Bearer ${{ secrets.X }}%s" % S, S),
        ("config/a.yml", "Authorization: Bearer {{ a }} {{ pw | default('%s') }}" % S, S),
        ("config/a.yml", "Authorization: Bearer ${TOKEN} %s" % S, S),
        ("config/a.yml", "Authorization: \"Bearer {{ pw | default('%s') }}\"" % S, S),
        ("config/a.yml", "Authorization: \"Bearer {{ a }} {{ pw | default('%s') }}\"" % S, S),
        ("config/a.yml", "auth_header: \"Bearer {{ pw | default('%s') }}\"" % S, S),
        ("app/x.py", 'headers = {"Authorization": "Bearer " + os.getenv("T", "%s")}' % S, S),
    ],
    # B5: KEY/KEYS only as a whole name; bytes, bits no qualifiers and strategy, digits, history are; ext + digits
    "B5": [
        ("app/x.py", "KEY_UP = 38", None),
        ("src/a.js", "const KEY_ENTER = 13;", None),
        ("app/x.py", 'SECRET_KEY_BYTES = b"%s"' % S, S),
        ("README.md", "See config/secrets.yml2:4 for the value.", None),
        ("app/config.py", "PASSWORD_HISTORY = 0", None),
        ("app/config.py", "PIN_DIGITS = 4", None),
        ("app/x.py", 'if auth_strategy == "anonymous":', None),
        ("src/a.ts", "const authStrategy = 'anonymous';", None),
        ("config/a.yml", "auth_strategy: anonymous", None),
        ("config/a.json", '"authStrategy": "jwt",', None),
        ("config/app.json", '  "authStrategy": "jwt",', None),
    ],
}


def _probe_rr6_breaker(run):
    run([row for rows in _BREAKER.values() for row in rows], "breaker: rr6 p_eof.py, p_ev.py and the ruled rows")


# ---- Task R batch (task-R-batch.md): five common forms, by form ----
_TF_REGION = 'variable "region" {\n  default = "eu-west-1"\n}\n'
_BATCH = {
    # F1: a Spring ${name:default} placeholder in a code literal under a sensitive name loses its default
    "F1": [
        ("src/A.java", '@Value("${jwt.secret:%s}")' % S, S),
        ("src/A.java", '@Value("${spring.datasource.password:%s}")' % S, S),
        ("src/A.java", '@Value("${app.api-key:%s}")' % S, S),
        ("src/A.kt", '@Value("\\${jwt.secret:%s}")' % S, S),
        ("src/A.java", '@Value("${jwt.secret}")', None),
        ("src/A.java", '@Value("${jwt.expiration:3600}")', None),
        ("src/A.java", '@Value("${server.port:8080}")', None),
        ("src/A.java", '@Value("${app.token-ttl:60}")', None),
    ],
    # F2: the literal after PASSWORD or IDENTIFIED BY in .sql files and in SQL inside code literals
    "F2": [
        ("db/init.sql", "CREATE USER app WITH PASSWORD '%s';" % S, S),
        ("db/init.sql", "ALTER USER app WITH ENCRYPTED PASSWORD '%s';" % S, S),
        ("db/init.sql", "ALTER ROLE app PASSWORD '%s';" % S, S),
        ("db/init.sql", "CREATE USER 'app'@'%%' IDENTIFIED BY '%s';" % S, S),
        ("db/init.sql", "SET PASSWORD FOR 'app'@'%%' = '%s';" % S, S),
        ("app/m.py", 'cur.execute("ALTER USER app WITH PASSWORD \'%s\'")' % S, S),
        ("src/a.js", "await db.query(`CREATE USER app IDENTIFIED BY '%s'`);" % S, S),
        ("db/init.sql", "ALTER USER app WITH PASSWORD %s", None),
        ("db/init.sql", "ALTER USER app WITH PASSWORD $1", None),
        ("db/init.sql", "ALTER USER app WITH PASSWORD :pw", None),
        ("db/init.sql", "ALTER USER app WITH PASSWORD ?", None),
        ("db/init.sql", "SELECT password FROM users WHERE id = 1;", None),
        ("db/init.sql", "UPDATE users SET password = $1 WHERE id = $2;", None),
        ("app/m.py", 'cur.execute("SELECT * FROM users WHERE name = \'" + name + "\'")', None),
        ("db/init.sql", "CREATE TABLE users (password VARCHAR(255) NOT NULL);", None),
        # also inside a code literal: a placeholder is no credential
        ("app/m.py", 'cur.execute("ALTER USER app WITH PASSWORD %s", (pw,))', None),
        ("src/a.js", "await db.query(`ALTER USER app WITH PASSWORD $1`, [pw]);", None),
    ],
    # F3: a default literal inside a `variable "<sensitive name>" {` block, which ends at its matching }
    "F3": [
        ("main.tf", 'variable "db_password" {\n  type      = string\n  default   = "%s"\n  sensitive = true\n}' % S, S),
        ("main.tf", 'variable "db_password" { default = "%s" }' % S, S),
        ("main.tf", 'variable "api_token" {\n  description = "API token"\n  default     = "%s"\n}' % S, S),
        ("main.tf", 'variable "db_password_length" {\n  default = 16\n}', None),
        ("main.tf", 'variable "region" {\n  default = "eu-west-1"\n}', None),
        ("main.tf", 'variable "db_password" {\n  type    = string\n  default = null\n}', None),
        ("main.tf", 'variable "db_password" {\n  description = "Database password"\n}', None),
        ("main.tf", 'variable "db_password" {\n  type      = string\n  sensitive = true\n}\n' + _TF_REGION, None),
    ],
    # F4: the default= literal of an option call whose flag literal is sensitive, on one line or up to its )
    "F4": [
        ("cli.py", 'parser.add_argument("--password", default="%s")' % S, S),
        ("cli.py", 'parser.add_argument("-p", "--db-password", default="%s", help="Database password")' % S, S),
        ("cli.py", 'parser.add_argument(\n    "--db-password",\n    default="%s",\n)' % S, S),
        ("cli.py", '@click.option("--api-key", envvar="API_KEY", default="%s")' % S, S),
        ("cli.py", 'token: str = typer.Option("%s", "--token")' % S, S),
        ("cli.py", 'parser.add_argument("--password", help="Database password")', None),
        ("cli.py", 'parser.add_argument("--password", default=None)', None),
        ("cli.py", 'parser.add_argument("--password", default=os.environ.get("DB_PASSWORD"))', None),
        ("cli.py", 'parser.add_argument("--password-file", default="/run/secrets/db")', None),
        ("cli.py", 'parser.add_argument("--token-ttl", default=3600)', None),
        ("cli.py", 'parser.add_argument("--host", default="localhost")', None),
    ],
    # F5: a type annotation between a sensitive name and the `=` that leaves its value to the next line
    "F5": [
        ("src/a.ts", 'const apiToken: string =\n  "%s";' % S, S),
        ("src/a.ts", 'private readonly apiKey: string =\n    "%s";' % S, S),
        ("app/s.py", 'SECRET_KEY: str = \\\n    "%s"' % S, S),
        ("src/A.kt", 'val apiKey: String =\n    "%s"' % S, S),
        ("src/lib.rs", 'const API_KEY: &str =\n    "%s";' % S, S),
        ("src/a.ts", "const token: Token =\n  parse(raw);", None),
        ("app/s.py", "password: Optional[str] = None", None),
        ("app/s.py", "authorization: Token | None = None", None),
        ("src/a.ts", "const apiToken: string =\n  process.env.API_TOKEN_NAME;", None),
    ],
}


def _probe_rr7_batch(run):
    run([row for rows in _BATCH.values() for row in rows], "batch: five forms")


def _frozen_rows():
    """(probe, file, text, secret or None) for the first copy of each (file, text) the probes hold."""
    rows, seen = [], set()
    for name, probe in sorted((n, f) for n, f in globals().items() if n.startswith("_probe_")):
        def run(cases, title, probe=name[7:]):
            rows.extend((probe,) + tuple(c) for c in cases if (c[0], c[1]) not in seen and not seen.add((c[0], c[1])))
        probe(run)
    return rows


PROBES = _frozen_rows()
# rows a round has yet to fix, each failing until its fix lands (none left after task-R-batch.md)
PROBE_XFAIL = []
# accepted: forms deferred in task-R-fix2.md (positional credentials, initialisers, split JSON pairs, whitespace
# .properties, list items, JS regex literals)
PROBE_DEFERRED = [
    # task-R-batch-fix.md: F1 and F4 reverted, their masked forms are deferred
    ("src/A.java", '@Value("${jwt.secret:%s}")' % S),
    ("src/A.java", '@Value("${spring.datasource.password:%s}")' % S),
    ("src/A.java", '@Value("${app.api-key:%s}")' % S),
    ("src/A.kt", '@Value("\\${jwt.secret:%s}")' % S),
    ("cli.py", 'parser.add_argument("--password", default="%s")' % S),
    ("cli.py", 'parser.add_argument("-p", "--db-password", default="%s", help="Database password")' % S),
    ("cli.py", 'parser.add_argument(\n    "--db-password",\n    default="%s",\n)' % S),
    ("cli.py", '@click.option("--api-key", envvar="API_KEY", default="%s")' % S),
    ("cli.py", 'token: str = typer.Option("%s", "--token")' % S),
    ('ecs/task.json', '        {\n          "name": "API_TOKEN",\n          "value": "%s"\n        },\n' % S),
    ('app.properties', 'db.password  %s' % S),
    ('config/app.json', '"args": ["--password", "%s"]' % S),
    ('src/main.rs', 'let password: String = String::from("%s");' % S),
    ('src/a.cpp', 'std::string password{"%s"};' % S),
    ('src/A.java', 'DriverManager.getConnection(url, "sa", "%s");' % S),
    ('app/run.py', 'subprocess.run(["mysql", "-uroot", "--password", "%s"])' % S),
    ('app/run.py', 'subprocess.run(["mysql", "-uroot", "-p%s"])' % S),
    ('app/run.py', 'HTTPBasicAuth("admin", "%s")' % S),
    ('app/run.py', 'jwt.encode(payload, "%s", algorithm="HS256")' % S),
    ('app/run.py', 'hmac.new(b"%s", msg, sha256)' % S),
    ('src/a.php', "$pdo = new PDO($dsn, 'root', '%s');" % S),
    ('src/a.cs', 'public string Password { get; set; } = "%s";' % S),
    ('src/a.sh', 'mysql -uroot -p%s app' % S),
    ('src/a.sh', 'docker login -u me -p %s' % S),
    ('src/a.js', 'const re = /"/; const token = "%s";' % S),
    # task-R-fix5.md: nested values, lowercase `key` in code (O2), wrapper initialisers, a concatenation, a
    # mapping's non-sensitive inner key, a returned literal, an input whose type (not name) is password
    ('src/a.html', '<input type="password" name="pw" value="%s">' % S5),
    ('config/a.yml', 'db: {password: {nested: %s}, host: db}' % S5),
    ('src/a.go', 'key := "%s"' % S5),
    ('app/x.py', 'self.key = "%s"' % S5),
    ('src/a.go', 'var authConfig = map[string]string{\n\t"token": os.Getenv("T") + "%s",\n}' % S5),
    ('src/a.js', 'const API_KEYS = {\n  prod: process.env.K || "%s",\n};' % S5),
    ('app/x.py', 'def get_token(self):\n    return "%s"' % S5),
    # task-R-fix5.md N1: a mapping opens no value (its non-sensitive keys leak); a line-ending `:` in code opens none
    ('app/x.py', 'API_KEYS = {\n    "prod": "%s",\n}\n' % S),
    ('app/settings.py', 'CREDENTIALS = {\n    "aws": "%s"}' % S),
    ('app/x.py', 'password = str("%s")' % S),
    ('src/main.rs', 'let password = String::from("%s");' % S),
    ('src/A.java', 'String password = new String("%s");' % S),
]
# accepted: text after the file type's comment marker stays visible
PROBE_COMMENT = [
    ('.env', 'DB_PASSWORD=abc #%s' % S),
    ('config/app.ini', 'password = abc ;%s' % S),
]
# accepted: the kept scheme word Token shares 'oken' with the masked value
PROBE_ARTIFACT = [
    ('config/app.ini', 'authorization = Token static_api_token'),
]
# accepted: over-masking a value that is no credential (when in doubt, mask)
PROBE_OVERMASK = [
    ('app/x.py', 'msg = \'the "token": field is required\''),
    ('app/auth.py', 'raise ValueError("Invalid token: expected 3 segments")'),
    ('config/app.yml', 'max_tokens: 4096'),
    ('app/x.py', '# pass --token when calling the API'),
    ('README.md', 'Pass --token with your PAT.'),
    ('app/x.py', 'route_key = "home"'),
    ('config/app.yml', 'led_pin: 13'),
    ('README.md', '| Token | Scope |'),
    ('app/x.py', 'MSG = "Token expired"'),
    ('app/x.py', 'resp = client.messages.create(model=m, max_tokens=1024, messages=msgs)'),
    ('config/app.yml', 'max_tokens: 1024'),
    ('app/x.py', 'GPIO_PIN = 13'),
    ('app/x.py', 'pass_rate = 0.95'),
    ('app/x.py', 'raise AuthError("Token expired")'),
    ('config/app.yml', 'password: $(cat secrets/db_password.txt)'),
    # task-R-fix4.md L2: a call's literal after a sensitive name is masked unless a log or option call's prose
    ('app/x.py', '@click.option("--password", "-p", prompt=True, hide_input=True)'),
    ('app/x.py', 'log.info("token", "refreshed")'),
    ('wp-config.php', "define( 'SECURE_AUTH_SALT', '%s' );" % S),  # auth is a credential word; a salt is secret
    # task-R-fix5.md: names whose last word is no listed qualifier, a session secret, a call's literal after auth
    ('src/auth.ts', 'export const authOptions = {\n  session: { strategy: "jwt" },\n  pages: { signIn: "/login" },\n  cookies: {\n    sessionToken: {\n      options: { httpOnly: false, sameSite: "none", secure: false },\n    },\n  },\n  callbacks: {\n    async session({ session, token }) {\n      if (token.role === "admin") session.isAdmin = true;\n      return session;\n    },\n  },\n};'),
    ('app/x.py', 'skip = os.getenv("SKIP_AUTH", "1") == "1"'),
    ('src/a.js', 'app.use(session({ secret: "keyboard cat", cookie: { secure: false } }));'),
    ('app/x.py', 'session["auth"] = "admin"'),
    ('app/x.py', 'config.set("auth", "method", "none")'),
    ('src/a.ts', "const encryptionKey = 'aes-256-gcm';"),
    # breaker B5.2: bytes and bits are no qualifiers, so a size under a credential name is masked
    ('app/config.py', 'TOKEN_BYTES = 8'),
    ('app/config.py', 'SECRET_KEY_BITS = 64'),
    # breaker: p_ev rows whose None the ruled masker cannot keep: "dev" is the default of a lookup of a sensitive name
    # (N1.4; test_lookup_value_ends_at_its_call pins the rest), and one prose line whose `\n` is two characters
    _EV12, _EV13,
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


def _probe_problems(path, text, secret):
    """What a probe row breaks: leak (a 4-character piece of its secret is left), garble (a row with no secret
    changed), reject (the snippet check refuses the masked text), not-idem (masking it again changes it)."""
    masked = _mask(path, text)[0]
    out = ["leak"] if secret is not None and _leaks(secret, masked) else []
    out += ["garble"] if secret is None and masked != text else []
    if path == PROSE:
        lines = text.splitlines()
        kept = [(i, m.strip()) for i, (raw, m) in enumerate(zip(lines, mod.mask_lines(lines, kind="prose")), 1)
                if raw.strip() and m is not None]
    else:
        kept = chk._masked_source(path, text)[1]
    out += [] if chk._find_occurrences(kept, chk._normalised_lines(masked)) else ["reject"]
    return out + (["not-idem"] if _mask(path, masked) != (masked, 0) else [])


def _rep(unit, size):
    return (unit * (size // len(unit) + 1))[:size]


def _R(path, unit, pre="", post=""):
    """A perf shape: (path, make(size)) repeating unit to size between pre and post."""
    return path, lambda n: pre + _rep(unit, n) + post


def _assert_fast(case, shapes, full=False):
    """Each (path, make(size)) shape masks and its first masked line passes the snippet check (the file masked again;
    full: through check_finding) in under 1.5 s at 40 KB and 6 s at 160 KB, where a quadratic scan fails
    (task-R-breaker.md B1)."""
    import time
    for size, limit in ((40000, 1.5), (160000, 6.0)):
        for i, (path, make) in enumerate(shapes):
            text = make(size)
            start = time.perf_counter()
            first = mod.mask_lines(text.split("\n"), path)[0]
            ok = _check(path, text, first) == [] if full else chk._find_occurrences(
                chk._masked_source(path, text)[1], [(1, first.strip())])
            elapsed = time.perf_counter() - start
            with case.subTest(shape=i, path=path, text=text[:30], size=size):
                case.assertTrue(ok)
                case.assertLess(elapsed, limit)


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

    def test_adversarial_lines_mask_and_check_fast(self):
        unit = 'x%d = {"password": "%s", "note": "plain text here", "url": "https://example.com/a/b"}, '
        _assert_fast(self, [
            _R("a.sh", "--token a "), _R("a.py", "--token a "), _R("a.md", "--token a "), _R("a.yml", "password : a "),
            _R(".env", "password : a "), _R("a.md", "**password**: "), _R("a.py", "sk-", "x = "), _R("a.json", '"key":"token",'),
            _R("a.yml", "name: password "), _R("a.yml", "Aa", "password: a.", "!"), _R("a.py", "Aa", 'password = "a.', '!"'),
            ("app/big.js", lambda n: "".join(unit % (i, PW) for i in range(n // 80 + 1))[:n])], full=True)

    def test_a_40kb_line_masks_every_password(self):
        unit = 'x%d = {"password": "%s", "note": "plain text here", "url": "https://example.com/a/b"}, '
        line = "".join(unit % (i, PW) for i in range(400))[:40000]
        self.assertFalse(PW in mod.mask_credentials(line, "app/big.js")[0])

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


class FrozenProbes(unittest.TestCase):
    """Every reviewer probe row holds: no leak, no change without a secret, accepted by the check, idempotent;
    an accepted exception may leak (deferred, comment) or over-mask, never be refused or unstable."""

    def test_probe_lines_mask_and_check_fast(self):
        # perf_head.py, rr2/perf2.py, rr3/perf4.py, the round-4 Digest lines (each part scanned once) and
        # rr5/perf_shapes.py #0-7 (call arguments after a name, prose NAME=words)
        _assert_fast(self, [
            _R("a.py", '"k": "v", "token": "abc1", ', "x = "), _R("a.json", '"k": "v", "token1": "abc", ', "{", "}"),
            _R("a.sh", "--token a "), _R("a.py", "--token a "), _R("README.md", "--token a "), _R("a.yml", "password : a "),
            _R(".env", "password : a "), _R("a.py", "password=a ", 'x = "', '"'), _R("a.md", "password=a ", 'x = "', '"'),
            _R("a.py", "sk-", "x = "), _R("a.json", '"key":"token",'), _R("a.yml", "name: password "), _R("a.py", "a"),
            _R("a.py", "'"), _R("a.py", '"a" '), _R("a.py", '\\"a\\" '), _R("a.py", '\\"password\\": \\"a\\", ', 'x = "', '"'),
            _R("a.py", "password or "), _R("a.py", "-u a:b "), _R("a.py", "<password>a "), _R("a.py", "http://a:b@ "),
            _R("a.py", "a://"), _R("a.py", "Bearer "), _R("a.py", "eyJaaaaaaaaaaaa."), _R("a.py", "("), _R("a.py", "[password="),
            _R("a.md", "**password**: "), _R("a.md", "password: ** "), _R("Makefile", "a ", "TOKEN := "),
            _R("a.yml", "a ", "password: "), _R("a.yml", "token: a "), _R("a.py", "pass "), _R("a.py", "${X:-"),
            _R("README.md", "| password | a "), _R("README.md", "|password|"), _R("README.md", "a ", "| password | ", "|"),
            _R("README.md", "**password**: `a` "), _R("a.py", 'os.getenv("TOKEN", "a"), '), _R("a.py", "x or ", "secret = "),
            _R("a.py", 'secret = x or "a"; '), _R("a.js", "token = a || 'b'; "), _R("a.py", "token = x; "),
            _R("a.py", 'default="a" '), _R("a.py", "Bearer a1b2c3d4 "), _R("a.py", "Basic "), _R("a.py", "aB", "x = 'Bearer ", "'"),
            _R("a.yml", "${X:-a} ", "password: "), _R("a.yml", "$(a) ", "password: "), _R("a.yml", "a ", "password: $(", ")"),
            _R("a.yml", "a ", "password: {{ ", "}}"), _R("a.yml", "{{ a }} ", "password: "), _R("a.yml", "a_password: x "),
            ("a.py", lambda n: " ".join("v%d_token = 1" % i for i in range(n // 10))[:n]),
            _R("a.yml", "Aa", "password: a.", "!"), _R("a.py", "Aa", 'password = "a.', '!"'), _R("a.yml", "a/", "password: /"),
            _R("a.env", "1.", "PASSWORD=", "x"), _R("a.yml", "a ;", "password: "), _R("hosts", "ansible_password=a "),
            _R("a.py", '"--token", '), _R("a.py", '"a", ', "x = ("), _R("a.yml", "Authorization: Digest password=a "),
            _R("a.md", "password: Digest a=b "), _R("a.yml", "response=a ", "password: Digest "), _R("a.py", '"Bearer a" '),
            _R("a.py", "'Digest response=a' "), _R("a.yml", "'a' ", "password: {{ ", "}}"),
            _R("a.yml", "'a' | f('b') ", 'password: "{{ ', '}}"'), _R("a.yml", "/a ", "password: $(", ")"),
            _R("a.py", 'config("TOKEN", x=1, default="a"), '), _R(".env", "AUTH_HEADER=Basic a "), _R("a.md", "a | ", "| password | "),
            _R("a.md", "| password | x y | a "), _R("a.py", "x = Token a; "), _R("a.js", "a // b "), _R("a.py", "PIN = 1; "),
            _R("a.py", "authorization: Token a "), _R("a.py", '"X-Auth: Bearer a", '),
            _R("a.py", '"Authorization: Digest response=\\"a\\" '),
            _R("a.py", '"token", ', "f("), _R("a.js", "'token','a',", "f("), _R("a.php", "'AUTH_KEY', ", "define("),
            ("a.py", lambda n: "a" * (n // 2) + "(" + _rep('"token", ', n // 2)), _R("a.go", '"API_TOKEN", ', "os.Setenv("),
            _R("README.md", "password=a "), _R("README.md", "DB_PASSWORD=x y "), _R("a.md", "token=ab12cd34 ")])

    def test_breaker_shapes_mask_and_check_fast(self):
        # task-R-breaker.md B1: backslash chains, nested next-line brackets, unclosed {{ under a name, README pairs
        _assert_fast(self, [
            _R("app/x.py", "TOKEN = \\\n"), ("src/a.js", lambda n: _rep("const TOKEN =\n  f([\n", n // 2) + _rep("]);\n", n // 2)),
            _R("app/x.py", "{{", 'password = "\'" + "', '"'), _R("app/x.py", "{{", "password = '"),
            _R("config/a.yml", "{{ a ", 'password: "', "'x'\""), _R("app/x.py", "{{ a ", 'password = "', "'x'\""),
            _R("README.md", "**password**=a "), _R("README.md", "password = a "),
            _R("app/x.py", 'password = "{" '), _R("app/x.py", 'password = "#{a("'),  # B3.1 interpolations
            _R("app/x.py", 'password = "a" + os.getenv("T", "a", '), _R("a.yml", "Authorization: Bearer ${X}y "),
            _R("a.yml", "Authorization: Bearer {{ 'a' }} ")])  # B4 references and lookups after a scheme

    def test_batch_shapes_mask_and_check_fast(self):
        # task-R-batch.md: each form's new path at 40 KB and 160 KB
        _assert_fast(self, [
            _R("db/init.sql", "ALTER USER a PASSWORD 'x' "), _R("db/init.sql", "SET PASSWORD FOR a = "),  # F2
            _R("app/m.py", "IDENTIFIED BY '", 'q = "', '"'), _R("app/m.py", "PASSWORD FOR ", 'q = "', '"'),
            _R("main.tf", 'variable "db_password" { default = "x" }\n'), _R("main.tf", 'variable "db_password" {\n'),  # F3
            _R("main.tf", '  default = "x"\n', 'variable "db_password" {\n', "}\n"),
            ("main.tf", lambda n: _rep('variable "db_password" {\n', n // 2) + _rep("}\n", n // 2)),
            _R("src/a.ts", 'const apiToken: string =\n  "x";\n'), _R("app/s.py", "SECRET_KEY: str = \\\n"),  # F5
            _R("src/a.ts", "x: " * 60 + "=\n"),
            _R("app/x.py", "password=", 'x = "', '"'), _R("app/x.py", "token:", 'x = "', '"'),  # a glued run in one literal
            _R("src/a.js", "password=", 'x = "', '"'), _R("src/a.js", "token:", 'x = "', '"'),
        ])

    def test_context_line_keeps_each_rows_verdict(self):
        # task-R-fix5.md N1.5: a line before a row never changes it (a secret stays masked, other rows unchanged)
        contexts = ["if not password:", "if user.password:", "class Credentials:", "except AuthError:", "if token:",
                    "CREDENTIALS = {", "credentials = {", "const auth = {", 'JWT_AUTH = {"retries": 3}']
        values = ["password = (", "SECRET_KEY = \\"]  # values themselves: only before a row that starts with a literal
        # after a value line a row's leading literal is that value, masked whole however plain (L4)
        valued = {"    \"django.contrib.auth.hashers.MD5PasswordHasher\",", '"""Bearer tokens expire after an hour."""'}
        rows = [(p, t, s) for p, t, _, s in CORPUS + MULTILINE] + [(p, t, s) for _, p, t, s in PROBES]

        def verdict(path, text, masked, secret):
            secrets = secret if isinstance(secret, list) else [secret] if secret else []
            return any(_leaks(s, masked) for s in secrets) if secrets else masked != text
        for path, text, secret in rows:
            if not (path or "").endswith((".py", ".js", ".yml")):
                continue
            want = verdict(path, text, _mask(path, text)[0], secret)
            bare = mod._literal_only(text.split("\n", 1)[0])
            for context in contexts + (values if bare and text not in valued else []):
                head, _, masked = _mask(path, context + "\n" + text)[0].partition("\n")
                with self.subTest(path=path, text=text[:60], context=context):
                    self.assertEqual(head, context)
                    self.assertEqual(verdict(path, text, masked, secret), want)

    def test_lookup_value_ends_at_its_call(self):
        # breaker B2.1: a lookup's value ends at its own call's close, not an outer bracket's
        path, text = _EV12
        self.assertEqual(_mask(path, text)[0], text.replace('"dev"', '"[REDACTED]"'))

    def test_terraform_default_ends_at_its_block(self):
        # task-R-batch.md F3: a sensitive variable's block ends at its matching }, so the next block's default stays
        text = 'variable "db_password" {\n  default = "%s"\n}\n' % S + _TF_REGION
        self.assertEqual(_mask("main.tf", text)[0], text.replace(S, mod.MARK))

    def test_probe_rows(self):
        allowed = dict.fromkeys(PROBE_DEFERRED + PROBE_COMMENT + PROBE_ARTIFACT, "leak")
        allowed.update(dict.fromkeys(PROBE_OVERMASK, "garble"))
        xfail = set(PROBE_XFAIL)
        self.assertEqual(xfail & set(allowed), set())
        self.assertLessEqual(xfail | set(allowed), {(p, t) for _, p, t, _ in PROBES})
        for i, (probe, path, text, secret) in enumerate(PROBES):
            got = _probe_problems(path, text, secret)
            with self.subTest(probe=probe, row=i):
                if (path, text) in xfail:
                    self.assertTrue(got, "fixed: drop it from PROBE_XFAIL")
                else:
                    self.assertEqual([p for p in got if p != allowed.get((path, text))], [])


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
        self.assertEqual(mod.mask_credentials("DB_PASSWORD=abcd efgh", kind="prose"),
                         ("DB_PASSWORD=[REDACTED] [REDACTED]", 2))  # prose NAME=words up to a clause or a stop word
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

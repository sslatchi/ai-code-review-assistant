import pytest

from app.rules.engine import detect_language, scan_code


def ids(code: str, filename: str = "x.py") -> list[str]:
    return [f.rule_id for f in scan_code(code, filename)]


@pytest.mark.parametrize(
    ("code", "rule"),
    [
        ("db.execute(f\"SELECT * FROM t WHERE name = '{name}'\")", "PY001"),
        ('cur.execute("SELECT * FROM t WHERE id = %s" % user_id)', "PY001"),
        ('cur.execute("SELECT * FROM t WHERE id = " + user_id)', "PY001"),
        ('cur.execute("SELECT * FROM t WHERE id = {}".format(user_id))', "PY001"),
        ("result = eval(request.args['expr'])", "PY002"),
        ("subprocess.run(cmd, shell=True)", "PY003"),
        ("os.system('rm -rf ' + path)", "PY003"),
        ("obj = pickle.loads(blob)", "PY004"),
        ("cfg = yaml.load(text)", "PY004"),
        ("cfg = yaml.load(text, Loader=yaml.Loader)", "PY004"),
        ('jwt.decode(tok, options={"verify_signature": False})', "PY005"),
        ('jwt.decode(tok, key, algorithms=["none"])', "PY005"),
        ("h = hashlib.md5(pw.encode()).hexdigest()", "PY006"),
        ("requests.get(url, verify=False, timeout=5)", "PY007"),
        ("app.run(host='0.0.0.0', debug=True)", "PY008"),
        ("reset_token = ''.join(random.choice(chars) for _ in range(16))", "PY009"),
        ("path = tempfile.mktemp()", "PY010"),
        ("requests.post(url, json=data)", "PY011"),
        ("def f(items=[]):\n    return items", "PY012"),
        ("def f(*, seen=dict()):\n    return seen", "PY012"),
        ("try:\n    x()\nexcept:\n    raise", "PY013"),
        ("try:\n    x()\nexcept ValueError:\n    pass", "PY014"),
        ('STRIPE_SECRET = "sk_live_51HxT9a2Qe8Lmzz"', "SEC001"),
        ('aws = "AKIAIOSFODNN7EXAMPLE"', "SEC002"),
    ],
)
def test_python_rules_flag_problems(code, rule):
    assert rule in ids(code)


@pytest.mark.parametrize(
    "code",
    [
        'cur.execute("SELECT * FROM t WHERE id = %s", (user_id,))',
        "cfg = yaml.load(text, Loader=yaml.SafeLoader)",
        "cfg = yaml.safe_load(text)",
        "subprocess.run(['ls', path], check=True)",
        "requests.get(url, timeout=5)",
        "h = hashlib.md5(data, usedforsecurity=False)",
        "h = hashlib.sha256(data)",
        'jwt.decode(tok, key, algorithms=["HS256"])',
        "app.run(debug=False)",
        "token = secrets.token_urlsafe(32)",
        "def f(items=None):\n    return items or []",
        'API_KEY = os.environ["API_KEY"]',
        'PASSWORD = "changeme-please"',
        "# subprocess.run(cmd, shell=True)  just a comment",
        'print("eval(x) inside a string is fine")',
        "model.evaluate(x)",
    ],
)
def test_python_safe_code_is_not_flagged(code):
    assert ids(code) == []


@pytest.mark.parametrize(
    ("code", "rule"),
    [
        ("el.innerHTML = userInput;", "JS001"),
        ("<div dangerouslySetInnerHTML={{ __html: bio }} />", "JS001"),
        ("const fn = new Function('a', body);", "JS002"),
        ("const v = eval(input);", "JS002"),
        ("exec(`git clone ${repoUrl}`)", "JS003"),
        ("const sessionToken = Math.random().toString(36);", "JS004"),
        ("localStorage.setItem('authToken', jwt);", "JS005"),
        ("https.request({ host, rejectUnauthorized: false })", "JS006"),
        ('const githubToken = "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";', "SEC002"),
    ],
)
def test_javascript_rules(code, rule):
    assert rule in ids(code, "x.ts")


def test_javascript_comments_are_ignored():
    assert ids("// el.innerHTML = x;", "x.js") == []


def test_findings_carry_line_numbers_and_snippets():
    code = "import pickle\n\n\ndef load(blob):\n    return pickle.loads(blob)\n"
    [finding] = scan_code(code, "loader.py")
    assert finding.line == 5
    assert finding.snippet == "return pickle.loads(blob)"
    assert finding.cwe == "CWE-502"
    assert finding.file == "loader.py"


def test_one_finding_per_rule_per_line():
    findings = scan_code("subprocess.run(cmd, shell=True); os.system(cmd)", "x.py")
    assert [f.rule_id for f in findings] == ["PY003"]


def test_unparseable_python_falls_back_to_patterns():
    broken = "def f(:\n    rows = db.execute(f'SELECT {x}')\n    data = pickle.loads(b)"
    found = ids(broken, "x.py")
    assert "PY001" in found and "PY004" in found


def test_language_detection():
    assert detect_language("a.tsx", "") == "typescript"
    assert detect_language(None, "def f():\n    return 1") == "python"
    assert detect_language(None, "const x = () => 1;") == "javascript"
    assert detect_language("a.js", "", "python") == "python"

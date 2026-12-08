"""Every rule the scanner knows, with its severity, explanation and suggested fix."""

import re

from ..models import Severity
from .base import Rule

H, M, L = Severity.high, Severity.medium, Severity.low
PY = ("python",)
JS = ("javascript", "typescript")
ANY = ("python", "javascript", "typescript")

PLACEHOLDER = re.compile(r"(change.?me|example|placeholder|your[_-]|xxx|dummy|<.*>|\$\{|test)", re.I)


def _real_secret(line: str) -> bool:
    match = re.search(r"""["']([^"']{8,})["']""", line)
    return bool(match) and not PLACEHOLDER.search(match.group(1))


RULES: dict[str, Rule] = {
    r.id: r
    for r in [
        # ---------- secrets (all languages) ----------
        Rule(
            "SEC001",
            "Hardcoded credential",
            H,
            "A password, token or API key is written into the source. Anyone with the repo can use it.",
            ANY,
            fix='API_KEY = os.environ["API_KEY"]  # or a secrets manager',
            cwe="CWE-798",
            pattern=re.compile(
                r"""\b\w*(api[_-]?key|secret|passwd|password|access[_-]?token|auth[_-]?token|private[_-]?key)\w*"""
                r"""\s*[:=]\s*["'][^"']{8,}["']""",
                re.I,
            ),
            line_filter=_real_secret,
        ),
        Rule(
            "SEC002",
            "Known secret format",
            H,
            "This looks like a real cloud or service key (AWS, GitHub, Stripe, Slack or a private key). Revoke it.",
            ANY,
            fix="Revoke the key, remove it from git history, and load it from the environment.",
            cwe="CWE-798",
            pattern=re.compile(
                r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk_live_[A-Za-z0-9]{10,}|xox[baprs]-[A-Za-z0-9-]{10,}"
                r"|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----)"
            ),
        ),
        # ---------- python ----------
        Rule(
            "PY001",
            "SQL built with string formatting",
            H,
            "The query is built from strings at runtime, so user input can change the SQL (SQL injection).",
            PY,
            fix='cursor.execute("SELECT * FROM issues WHERE title LIKE %s", (f"%{q}%",))',
            cwe="CWE-89",
            pattern=re.compile(r"""\.(execute|executemany|raw)\s*\(\s*(f["']|["'][^"']*["']\s*(%|\+|\.format\())"""),
        ),
        Rule(
            "PY002",
            "eval or exec",
            H,
            "eval and exec run any code they are given. With outside input this is remote code execution.",
            PY,
            fix="ast.literal_eval(text)  # for Python literals; json.loads for JSON",
            cwe="CWE-95",
            pattern=re.compile(r"(^|[^.\w])(eval|exec)\s*\("),
        ),
        Rule(
            "PY003",
            "Shell command injection",
            H,
            "The command runs through a shell, so characters like ; or $( ) in input run extra commands.",
            PY,
            fix='subprocess.run(["tar", "-czf", out_path, "exports/"], check=True)',
            cwe="CWE-78",
            pattern=re.compile(r"shell\s*=\s*True|\bos\.(system|popen)\s*\("),
        ),
        Rule(
            "PY004",
            "Unsafe deserialization",
            H,
            "pickle, marshal and yaml.load can build arbitrary objects and run code from untrusted data.",
            PY,
            fix="data = json.loads(raw)  # or yaml.safe_load(raw)",
            cwe="CWE-502",
            pattern=re.compile(r"\b(pickle|marshal|dill)\.loads?\s*\(|\byaml\.load\s*\((?![^)]*SafeLoader)"),
        ),
        Rule(
            "PY005",
            "JWT signature not checked",
            H,
            "The token is decoded without verifying its signature, so anyone can forge one.",
            PY,
            fix='jwt.decode(token, SECRET, algorithms=["HS256"])',
            cwe="CWE-347",
            pattern=re.compile(r"verify_signature['\"]?\s*:\s*False|algorithms\s*=\s*\[\s*['\"]none['\"]", re.I),
        ),
        Rule(
            "PY006",
            "Weak hash algorithm",
            M,
            "MD5 and SHA-1 are broken for security use. For passwords use a slow hash such as bcrypt.",
            PY,
            fix="bcrypt.hashpw(password.encode(), bcrypt.gensalt())",
            cwe="CWE-327",
            pattern=re.compile(r"hashlib\.(md5|sha1)\s*\(|hashlib\.new\(\s*['\"](md5|sha1)"),
        ),
        Rule(
            "PY007",
            "TLS verification disabled",
            M,
            "Certificate checks are off, so a man-in-the-middle can read or change the traffic.",
            PY,
            fix="requests.post(url, json=payload, timeout=10)",
            cwe="CWE-295",
            pattern=re.compile(r"verify\s*=\s*False"),
        ),
        Rule(
            "PY008",
            "Debug mode enabled",
            M,
            "Flask's debugger lets anyone who reaches the app run Python code if it ships to production.",
            PY,
            fix='app.run(debug=os.getenv("FLASK_DEBUG") == "1")',
            cwe="CWE-489",
            pattern=re.compile(r"\.run\([^)]*debug\s*=\s*True"),
        ),
        Rule(
            "PY009",
            "Insecure randomness for a secret",
            M,
            "The random module is predictable. Tokens, passwords and keys need the secrets module.",
            PY,
            fix="token = secrets.token_urlsafe(32)",
            cwe="CWE-330",
            pattern=re.compile(r"(token|secret|password|passwd|key|otp|nonce)\w*\s*=.*\brandom\.\w+\(", re.I),
        ),
        Rule(
            "PY010",
            "Insecure temporary file",
            M,
            "tempfile.mktemp returns a name another process can claim before you open it.",
            PY,
            fix="with tempfile.NamedTemporaryFile(delete=False) as f: ...",
            cwe="CWE-377",
            pattern=re.compile(r"tempfile\.mktemp\s*\("),
        ),
        Rule(
            "PY011",
            "HTTP request without timeout",
            L,
            "Without a timeout a slow server can hang this worker forever.",
            PY,
            fix="requests.get(url, timeout=10)",
            cwe="CWE-400",
            pattern=re.compile(r"\brequests\.(get|post|put|patch|delete|head)\s*\((?![^)]*timeout)"),
        ),
        Rule(
            "PY012",
            "Mutable default argument",
            L,
            "The default list or dict is created once and shared by every call, so changes leak between calls.",
            PY,
            fix="def notify(ids=None):\n    ids = [] if ids is None else ids",
            pattern=re.compile(r"def\s+\w+\s*\([^)]*=\s*(\[\]|\{\}|set\(\))"),
        ),
        Rule(
            "PY013",
            "Bare except",
            L,
            "A bare except also catches KeyboardInterrupt and SystemExit and hides real bugs.",
            PY,
            fix='except requests.RequestException as exc:\n    log.warning("sync failed: %s", exc)',
            pattern=re.compile(r"^\s*except\s*:"),
        ),
        Rule(
            "PY014",
            "Exception silently ignored",
            L,
            "The error is caught and dropped with no log, so failures disappear.",
            PY,
            fix='except ValueError:\n    log.exception("could not parse %r", raw)',
        ),
        # ---------- javascript / typescript ----------
        Rule(
            "JS001",
            "HTML injection sink",
            M,
            "Writing raw HTML from data lets an attacker inject scripts (cross-site scripting).",
            JS,
            fix="element.textContent = value;",
            cwe="CWE-79",
            pattern=re.compile(r"\.(innerHTML|outerHTML)\s*\+?=|dangerouslySetInnerHTML|document\.write\s*\("),
        ),
        Rule(
            "JS002",
            "eval or Function constructor",
            H,
            "eval and new Function run arbitrary code.",
            JS,
            fix="JSON.parse(text)",
            cwe="CWE-95",
            pattern=re.compile(r"(^|[^.\w])eval\s*\(|new\s+Function\s*\("),
        ),
        Rule(
            "JS003",
            "Shell command injection",
            H,
            "child_process.exec runs a shell; input in the string can run extra commands.",
            JS,
            fix='execFile("tar", ["-czf", outPath, "exports/"])',
            cwe="CWE-78",
            pattern=re.compile(r"\bexec(Sync)?\s*\(\s*(`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)"),
        ),
        Rule(
            "JS004",
            "Insecure randomness for a secret",
            M,
            "Math.random is predictable. Use crypto.randomUUID or crypto.getRandomValues for secrets.",
            JS,
            fix="const token = crypto.randomUUID();",
            cwe="CWE-330",
            pattern=re.compile(r"(token|secret|password|key|otp|nonce)\w*\s*=.*Math\.random\(", re.I),
        ),
        Rule(
            "JS005",
            "Token stored in localStorage",
            L,
            "Any script on the page can read localStorage, so one XSS bug leaks the session.",
            JS,
            fix="Keep session tokens in an HttpOnly, Secure, SameSite cookie.",
            cwe="CWE-922",
            pattern=re.compile(r"localStorage\.setItem\(\s*['\"`][^'\"`]*(token|jwt|session)", re.I),
        ),
        Rule(
            "JS006",
            "TLS verification disabled",
            M,
            "rejectUnauthorized: false turns off certificate checks.",
            JS,
            fix="Remove rejectUnauthorized: false and trust the right CA instead.",
            cwe="CWE-295",
            pattern=re.compile(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0"),
        ),
    ]
}

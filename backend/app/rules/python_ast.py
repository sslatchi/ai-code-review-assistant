"""Python checks that walk the syntax tree. More precise than regex: they see real calls and
keyword arguments, not text, so comments and strings don't trigger them."""

import ast
import re

from .base import Hit
from .catalog import RULES

SECRET_NAME = re.compile(r"(token|secret|password|passwd|key|otp|nonce)", re.I)
REQUEST_METHODS = {"get", "post", "put", "patch", "delete", "head", "request"}


def _dotted(node: ast.AST) -> str:
    """'os.path.join' for an Attribute chain, 'eval' for a Name, '' otherwise."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _kw(call: ast.Call, name: str) -> ast.expr | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _is_const(node: ast.AST | None, value) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


def _is_dynamic_string(node: ast.AST) -> bool:
    """f-strings with placeholders, "..." % x, "..." + x, and "...".format(x)."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
        return any(isinstance(side, (ast.Constant, ast.JoinedStr)) for side in (node.left, node.right))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str)
    return False


class _Visitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.hits: list[Hit] = []

    def hit(self, rule_id: str, node: ast.AST) -> None:
        self.hits.append(Hit(RULES[rule_id], node.lineno))

    # ----- calls -----
    def visit_Call(self, node: ast.Call) -> None:
        name = _dotted(node.func)
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else name
        root = name.split(".")[0] if name else ""

        if attr in {"execute", "executemany", "raw"} and node.args and _is_dynamic_string(node.args[0]):
            self.hit("PY001", node)

        if name in {"eval", "exec"}:
            self.hit("PY002", node)

        if _is_const(_kw(node, "shell"), True) or name in {"os.system", "os.popen"}:
            self.hit("PY003", node)

        if root in {"pickle", "cPickle", "marshal", "dill"} and attr in {"load", "loads"}:
            self.hit("PY004", node)
        if name == "yaml.load":
            loader = _kw(node, "Loader") or (node.args[1] if len(node.args) > 1 else None)
            if loader is None or "Safe" not in _dotted(loader):
                self.hit("PY004", node)

        if name == "jwt.decode":
            options = _kw(node, "options")
            if isinstance(options, ast.Dict):
                for k, v in zip(options.keys, options.values, strict=False):
                    if _is_const(v, False) and isinstance(k, ast.Constant) and k.value == "verify_signature":
                        self.hit("PY005", node)
            algorithms = _kw(node, "algorithms")
            if isinstance(algorithms, (ast.List, ast.Tuple)) and any(
                isinstance(e, ast.Constant) and str(e.value).lower() == "none" for e in algorithms.elts
            ):
                self.hit("PY005", node)

        weak = name in {"hashlib.md5", "hashlib.sha1"} or (
            name == "hashlib.new"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and str(node.args[0].value).lower() in {"md5", "sha1"}
        )
        if weak and not _is_const(_kw(node, "usedforsecurity"), False):
            self.hit("PY006", node)

        if _is_const(_kw(node, "verify"), False):
            self.hit("PY007", node)

        if attr == "run" and _is_const(_kw(node, "debug"), True):
            self.hit("PY008", node)

        if name == "tempfile.mktemp":
            self.hit("PY010", node)

        if root == "requests" and attr in REQUEST_METHODS and _kw(node, "timeout") is None:
            self.hit("PY011", node)

        self.generic_visit(node)

    # ----- assignments -----
    def visit_Assign(self, node: ast.Assign) -> None:
        names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        names += [t.attr for t in node.targets if isinstance(t, ast.Attribute)]
        if any(SECRET_NAME.search(n) for n in names):
            for sub in ast.walk(node.value):
                if isinstance(sub, ast.Call) and _dotted(sub.func).startswith("random."):
                    self.hit("PY009", node)
                    break
        self.generic_visit(node)

    # ----- functions -----
    def _check_defaults(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for default in [*node.args.defaults, *[d for d in node.args.kw_defaults if d is not None]]:
            mutable = isinstance(default, (ast.List, ast.Dict, ast.Set)) or (
                isinstance(default, ast.Call) and _dotted(default.func) in {"list", "dict", "set"} and not default.args
            )
            if mutable:
                self.hit("PY012", default)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_defaults(node)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._check_defaults(node)
        self.generic_visit(node)

    # ----- exceptions -----
    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type is None:
            self.hit("PY013", node)
        elif len(node.body) == 1 and isinstance(node.body[0], (ast.Pass, ast.Continue)):
            self.hit("PY014", node)
        self.generic_visit(node)


def scan_python_ast(tree: ast.AST) -> list[Hit]:
    visitor = _Visitor()
    visitor.visit(tree)
    return visitor.hits

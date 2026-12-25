"""Bounded admission for Python additions. Never import or execute candidate code."""
import ast
from difflib import SequenceMatcher
import io
import re
import tokenize
import unicodedata


# Only audited, pure calls with literal input. No fixture, runner or import changes.
TESTS = {
    "scripts/test_maintenance.py": ("MaintenanceTests", {"m.heavy_source", "m.parse_plan"}),
    "scripts/test_honk_dns.py": ("HonkDNSTests", {"honk_dns.with_listener"}),
    "scripts/test_weekly.py": ("WeeklyPatch", {"w.sha"}),
}
OFFLINE = "tools/offline/"
TOOL = re.compile(OFFLINE + r"(?!(?:test_|conftest\.|sitecustomize\.|usercustomize\.))[a-z][a-z0-9_]{0,47}\.py")
GROUPS = {"tests", "tools"}
VERSION = 1


def require(ok):
    if not ok:
        raise ValueError("Manual code review required")


def candidate(files):
    if not 1 <= len(files) <= 2 or any(f.get("previous_filename") for f in files):
        return None
    if not all(0 < f["changes"] <= 60 for f in files) or sum(f["changes"] for f in files) > 60:
        return None
    if all(f["filename"] in TESTS and f["status"] == "modified" and f.get("deletions") == 0
           for f in files):
        return "tests"
    if (len(files) == 1 and TOOL.fullmatch(files[0]["filename"])
            and files[0]["status"] in ("added", "modified")):
        return "tools"
    return None


def parsed(raw):
    require(0 < len(raw) <= 65536 and tokenize.detect_encoding(io.BytesIO(raw).readline)[0] == "utf-8")
    source = raw.decode("utf-8")
    require(source.count("\n") <= 1200)
    require(source.endswith("\n") and "\r" not in source)
    return source.split("\n")[:-1], ast.parse(source)


def literal(node, types=(str, bool, int)):
    require(isinstance(node, ast.Constant) and type(node.value) in types and len(str(node.value)) <= 256)
    if isinstance(node.value, str):
        require(all(c in "\n\t" or unicodedata.category(c)[0] != "C" for c in node.value))
    return node.value


def assertion(stmt, calls):
    require(isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call))
    check = stmt.value
    require(not check.keywords and check.args)
    name = ast.unparse(check.func)
    if name == "self.assertRaises":
        require(len(check.args) == 3 and ast.unparse(check.args[0]) == "ValueError"
                and ast.unparse(check.args[1]) in calls)
        literal(check.args[2], (str,))
        return
    if name in ("self.assertTrue", "self.assertFalse"):
        require(len(check.args) == 1)
    else:
        require(name == "self.assertEqual" and len(check.args) == 2)
        literal(check.args[1])
    actual = check.args[0]
    if isinstance(actual, ast.Subscript):
        require(literal(actual.slice, (str,)) in {"buildCount", "fetchCount", "download"})
        actual = actual.value
    require(isinstance(actual, ast.Call) and not actual.keywords and len(actual.args) == 1
            and ast.unparse(actual.func) in calls)
    literal(actual.args[0], (str,))


def check_tests(path, before, after, added):
    cls, calls = TESTS[path]
    classes = [c for c in after.body if isinstance(c, ast.ClassDef) and c.name == cls]
    require(len(classes) == 1)
    target = classes[0]
    seen = set()
    count = 0
    for fn in list(target.body):
        if not isinstance(fn, ast.FunctionDef) or not fn.name.startswith("test_"):
            continue
        require(fn.name not in seen)
        seen.add(fn.name)
        inserts = [stmt for stmt in fn.body if stmt.lineno in added]
        if not inserts:
            continue
        require(not fn.decorator_list and ast.unparse(fn.args) == "self" and fn.returns is None
                and not getattr(fn, "type_params", ()) and re.fullmatch(r"test_[a-z0-9_]+", fn.name))
        for stmt in inserts:
            require(set(range(stmt.lineno, stmt.end_lineno + 1)) <= added)
            assertion(stmt, calls)
            fn.body.remove(stmt)
            count += 1
        if fn.lineno in added:
            require(not fn.body and set(range(fn.lineno, fn.end_lineno + 1)) <= added)
            target.body.remove(fn)
    # Removing only admitted insertions must reproduce the entire original module.
    require(count and ast.dump(before) == ast.dump(after))


# A tiny grammar for one-line stdin -> stdout utilities. Interpret literal examples
# with built-in operations on strings only. Never evaluate the submitted function.
METHODS = {
    "strip": (str.strip, 0), "lstrip": (str.lstrip, 0), "rstrip": (str.rstrip, 0),
    "lower": (str.lower, 0), "upper": (str.upper, 0), "casefold": (str.casefold, 0),
    "removeprefix": (str.removeprefix, 1), "removesuffix": (str.removesuffix, 1),
    "replace": (str.replace, 2), "count": (str.count, 1),
}


def transform(expr, text, depth=0):
    require(depth <= 6)
    if isinstance(expr, ast.Name):
        require(expr.id == "text")
        return text
    require(isinstance(expr, ast.Call) and not expr.keywords)
    if isinstance(expr.func, ast.Name):
        require(expr.func.id == "len" and len(expr.args) == 1)
        value = transform(expr.args[0], text, depth + 1)
        require(type(value) is str)
        return len(value)
    require(isinstance(expr.func, ast.Attribute) and expr.func.attr in METHODS)
    op, arity = METHODS[expr.func.attr]
    require(len(expr.args) == arity)
    args = [literal(x, (str,)) for x in expr.args]
    if op is str.replace:
        require(args[0] and len(args[1]) <= len(args[0]))
    value = transform(expr.func.value, text, depth + 1)
    require(type(value) is str and len(value) <= 2048)
    return op(value, *args)


def utility(tree):
    require(len(tree.body) == 2)
    fn, main = tree.body
    require(isinstance(fn, ast.FunctionDef) and fn.name == "transform" and ast.unparse(fn.args) == "text"
            and not fn.decorator_list and fn.returns is None and not getattr(fn, "type_params", ())
            and len(fn.body) == 1 and isinstance(fn.body[0], ast.Return))
    require(isinstance(main, ast.If) and not main.orelse and len(main.body) >= 3
            and ast.unparse(main.test) == "__name__ == '__main__'"
            and ast.unparse(main.body[-1]) == "print(transform(input()))")
    examples = set()
    for stmt in main.body[:-1]:
        require(isinstance(stmt, ast.Assert) and stmt.msg is None)
        test = stmt.test
        require(isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq))
        call = test.left
        require(isinstance(call, ast.Call) and ast.unparse(call.func) == "transform"
                and not call.keywords and len(call.args) == 1)
        text = literal(call.args[0], (str,))
        expected = literal(test.comparators[0], (str, int))
        require(transform(fn.body[0].value, text) == expected)
        examples.add((text, expected))
    require(len(examples) >= 2)
    return examples


def validate(path, old, new):
    try:
        original, before = parsed(old) if old is not None else ([], None)
        current, after = parsed(new)
        rows = []
        added = set()
        for kind, a, b, i, j in SequenceMatcher(None, original, current, autojunk=False).get_opcodes():
            if kind == "equal":
                continue
            if path in TESTS:
                require(kind == "insert")
            rows.extend([path, n+1, "-" + original[n]] for n in range(a, b))
            rows.extend([path, n+1, "+" + current[n]] for n in range(i, j))
            added.update(range(i+1, j+1))
        require(0 < len(rows) <= 60)
        # A comment directive could silence a test or coverage check without changing the AST.
        for token in tokenize.tokenize(io.BytesIO(new).readline):
            if token.start[0] in added and token.type == tokenize.COMMENT:
                require(not re.search(r"(?i)coding[:=]|pragma:|noqa|nosec|type:\s*ignore|skip|pylint:", token.string))
        for _, _, line in rows:
            require(len(line) < 400 and all(unicodedata.category(c) not in ("Cc", "Cf") for c in line))
        if path in TESTS:
            require(before is not None)
            check_tests(path, before, after, added)
        else:
            require(TOOL.fullmatch(path) and len(current) <= 100 and (before is None or len(original) <= 100))
            examples = utility(after)
            if before is not None:
                require(utility(before) <= examples)
        return rows
    except (SyntaxError, UnicodeError, RecursionError, LookupError, TypeError, tokenize.TokenError) as exc:
        raise ValueError("Invalid Python source") from exc

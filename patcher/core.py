"""Rule-based detector and patcher for a few risky Python patterns."""
import ast
import sys
from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    line: int
    rule: str


def _name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_name(node.value)}.{node.attr}"
    return ""


def scan(source):
    findings = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        name = _name(node.func)
        if name == "eval":
            findings.append(Finding(node.lineno, "eval-call"))
        if name == "yaml.load" and len(node.args) == 1 and not node.keywords:
            findings.append(Finding(node.lineno, "unsafe-yaml-load"))
        if any(k.arg == "shell" and getattr(k.value, "value", None) is True for k in node.keywords):
            findings.append(Finding(node.lineno, "shell-true"))
    return sorted(findings, key=lambda f: (f.line, f.rule))


def patch(source):
    """Fix yaml.load(x). Other findings are left for a person to review."""
    lines = source.encode().splitlines(keepends=True)
    targets = [
        n.func for n in ast.walk(ast.parse(source))
        if isinstance(n, ast.Call) and _name(n.func) == "yaml.load"
        and len(n.args) == 1 and not n.keywords
    ]
    for func in sorted(targets, key=lambda f: (f.end_lineno, f.end_col_offset), reverse=True):
        row, end = func.end_lineno - 1, func.end_col_offset
        lines[row] = lines[row][:end - len("load")] + b"safe_load" + lines[row][end:]
    return b"".join(lines).decode()


def verify(patched):
    """A patch passes if the code parses and the patched rule no longer fires."""
    return all(f.rule != "unsafe-yaml-load" for f in scan(patched))


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as handle:
        for finding in scan(handle.read()):
            print(f"{sys.argv[1]}:{finding.line}: {finding.rule}")

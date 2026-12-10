from __future__ import annotations

import ast
import re
from collections.abc import Iterable

from security_analyzer.models import Finding

SECRET_NAME_RE = re.compile(
    r"(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)",
    re.IGNORECASE,
)
SECRET_PLACEHOLDERS = {
    "",
    "changeme",
    "change_me",
    "your_api_key",
    "your-secret-here",
    "placeholder",
    "example",
    "dummy",
    "none",
    "null",
    "xxx",
}
_SECRET_NAME_PATTERN = (
    r"(?:[A-Za-z_]\w*\.)*(?:[A-Za-z_]\w*?)?"
    r"(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)\w*"
)
SECRET_ASSIGNMENT_RE = re.compile(
    rf"(?i)(?P<name>{_SECRET_NAME_PATTERN})(?P<equals>\s*=\s*)"
    r"(?P<prefix>[rRuUbBfF]*)(?P<quote>'''|\"\"\"|'(?!')|\"(?!\"))(?P<value>.*?)(?P=quote)"
)
SECRET_ASSIGNMENT_OPEN_RE = re.compile(
    rf"(?i)(?P<name>{_SECRET_NAME_PATTERN})(?P<equals>\s*=\s*)"
    r"(?P<prefix>[rRuUbBfF]*)(?P<quote>'''|\"\"\"|'(?!')|\"(?!\"))(?P<tail>.*)$"
)
SECRET_MAPPING_RE = re.compile(
    r"(?i)(?P<key_quote>['\"])(?P<key>[^'\"]*(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)[^'\"]*)"
    r"(?P=key_quote)(?P<separator>\s*:\s*)(?P<prefix>[rRuUbBfF]*)"
    r"(?P<value_quote>'''|\"\"\"|'(?!')|\"(?!\"))(?P<value>.*?)(?P=value_quote)"
)
SECRET_MAPPING_OPEN_RE = re.compile(
    r"(?i)(?P<key_quote>['\"])(?P<key>[^'\"]*(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)[^'\"]*)"
    r"(?P=key_quote)(?P<separator>\s*:\s*)(?P<prefix>[rRuUbBfF]*)"
    r"(?P<value_quote>'''|\"\"\"|'(?!')|\"(?!\"))(?P<tail>.*)$"
)
SQL_KEYWORD_RE = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|REPLACE|CREATE|ALTER|DROP)\b", re.I)


def redact_evidence(line: str) -> str:
    """Mask likely secret literals in assignments and dictionary entries."""
    if SECRET_ASSIGNMENT_RE.search(line):
        redacted = SECRET_ASSIGNMENT_RE.sub(
            lambda match: (
                f"{match.group('name')}{match.group('equals')}{match.group('prefix')}"
                f"{match.group('quote')}[REDACTED]{match.group('quote')}"
            ),
            line,
        )
    else:
        redacted = SECRET_ASSIGNMENT_OPEN_RE.sub(
            lambda match: (
                f"{match.group('name')}{match.group('equals')}{match.group('prefix')}"
                f"{match.group('quote')}[REDACTED]"
            ),
            line,
        )

    if SECRET_MAPPING_RE.search(redacted):
        return SECRET_MAPPING_RE.sub(
            lambda match: (
                f"{match.group('key_quote')}{match.group('key')}{match.group('key_quote')}"
                f"{match.group('separator')}{match.group('prefix')}"
                f"{match.group('value_quote')}[REDACTED]{match.group('value_quote')}"
            ),
            redacted,
        )
    return SECRET_MAPPING_OPEN_RE.sub(
        lambda match: (
            f"{match.group('key_quote')}{match.group('key')}{match.group('key_quote')}"
            f"{match.group('separator')}{match.group('prefix')}"
            f"{match.group('value_quote')}[REDACTED]"
        ),
        redacted,
    )

def _name_of(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _name_of(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def _target_names(target: ast.AST) -> Iterable[str]:
    if isinstance(target, ast.Name):
        yield target.id
    elif isinstance(target, ast.Attribute):
        name = _name_of(target)
        if name:
            yield name
    elif isinstance(target, (ast.Tuple, ast.List)):
        for element in target.elts:
            yield from _target_names(element)


def _sql_expression_parts(node: ast.AST) -> tuple[str, bool]:
    """Return SQL-like constant text and whether the expression is dynamic."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value, False

    if isinstance(node, ast.JoinedStr):
        text_parts: list[str] = []
        dynamic = False
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                text_parts.append(value.value)
            else:
                dynamic = True
        return " ".join(text_parts), dynamic

    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        left_text, left_dynamic = _sql_expression_parts(node.left)
        right_text, right_dynamic = _sql_expression_parts(node.right)
        if isinstance(node.op, ast.Mod):
            # The left operand is the format string for expressions such as
            # "SELECT ... WHERE id = %s" % user_id.
            return left_text, left_dynamic or right_dynamic or not bool(left_text)
        both_static_strings = (
            isinstance(node.left, ast.Constant)
            and isinstance(node.left.value, str)
            and isinstance(node.right, ast.Constant)
            and isinstance(node.right.value, str)
        )
        return f"{left_text} {right_text}", left_dynamic or right_dynamic or not both_static_strings

    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        base_text, base_dynamic = _sql_expression_parts(node.func.value)
        has_values = bool(node.args or node.keywords)
        return base_text, base_dynamic or has_values

    return "", not isinstance(node, ast.Constant)


def _is_dynamic_sql(node: ast.AST) -> bool:
    text, dynamic = _sql_expression_parts(node)
    return dynamic and bool(SQL_KEYWORD_RE.search(text))


class SecurityRuleVisitor(ast.NodeVisitor):
    """AST-based security checks for common unsafe Python coding patterns."""

    _TRACKED_MODULES = {
        "os",
        "subprocess",
        "pickle",
        "builtins",
        "yaml",
        "hashlib",
        "requests",
        "httpx",
        "ssl",
    }

    def __init__(self, source: str, file_path: str) -> None:
        self.source_lines = source.splitlines()
        self.file_path = file_path
        self.findings: list[Finding] = []
        self.sql_query_variables: set[str] = set()
        self.module_aliases: dict[str, str] = {}
        self.imported_symbols: dict[str, str] = {}

    def _resolved_name(self, node: ast.AST) -> str:
        raw_name = _name_of(node) or ""
        if isinstance(node, ast.Name):
            return self.imported_symbols.get(raw_name, raw_name)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            module = self.module_aliases.get(node.value.id)
            if module:
                return f"{module}.{node.attr}"
        return raw_name

    def _add(
        self,
        node: ast.AST,
        rule_id: str,
        title: str,
        severity: str,
        confidence: str,
        description: str,
        recommendation: str,
        cwe_id: str | None = None,
    ) -> None:
        line_number = max(1, int(getattr(node, "lineno", 1)))
        raw_line = self.source_lines[line_number - 1] if line_number <= len(self.source_lines) else ""
        evidence = redact_evidence(raw_line.strip())
        sequence = len(self.findings) + 1
        self.findings.append(
            Finding(
                finding_id=f"{rule_id}-{line_number}-{sequence:03d}",
                rule_id=rule_id,
                file_path=self.file_path,
                line_number=line_number,
                severity=severity,
                confidence=confidence,
                title=title,
                description=description,
                evidence=evidence,
                recommendation=recommendation,
                cwe_id=cwe_id,
            )
        )

    def _check_secret_assignment(self, node: ast.AST, targets: Iterable[ast.AST], value: ast.AST) -> None:
        if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
            return
        secret_value = value.value.strip()
        if secret_value.lower() in SECRET_PLACEHOLDERS or len(secret_value) < 4:
            return
        for target in targets:
            for name in _target_names(target):
                if SECRET_NAME_RE.search(name):
                    self._add(
                        node,
                        "PY-SEC-001",
                        "Possible hardcoded secret",
                        "HIGH",
                        "MEDIUM",
                        "A variable, attribute, or mapping key with a secret-like name is assigned a string literal. This may expose a credential in source control.",
                        "Read the value from an environment variable or a dedicated secret manager. Do not commit real credentials.",
                        "CWE-798",
                    )
                    return

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            root_module = alias.name.split(".", 1)[0]
            if root_module not in self._TRACKED_MODULES:
                continue
            bound_name = alias.asname or root_module
            self.module_aliases[bound_name] = alias.name if alias.asname else root_module
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        if module in self._TRACKED_MODULES:
            for alias in node.names:
                if alias.name == "*":
                    continue
                bound_name = alias.asname or alias.name
                self.imported_symbols[bound_name] = f"{module}.{alias.name}"
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        self._check_secret_assignment(node, node.targets, node.value)
        if _is_dynamic_sql(node.value):
            for target in node.targets:
                self.sql_query_variables.update(_target_names(target))
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self._check_secret_assignment(node, [node.target], node.value)
            if _is_dynamic_sql(node.value):
                self.sql_query_variables.update(_target_names(node.target))
        self.generic_visit(node)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self._check_secret_assignment(node, [node.target], node.value)
        if _is_dynamic_sql(node.value):
            self.sql_query_variables.update(_target_names(node.target))
        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict) -> None:
        for key, value in zip(node.keys, node.values):
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                if SECRET_NAME_RE.search(key.value):
                    self._check_secret_assignment(
                        node,
                        [ast.Name(id=key.value, ctx=ast.Load())],
                        value,
                    )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        function_name = self._resolved_name(node.func)
        short_name = function_name.rsplit(".", 1)[-1]

        # Secret values passed as literal keyword arguments are also exposed in source.
        for keyword in node.keywords:
            if keyword.arg and SECRET_NAME_RE.search(keyword.arg):
                self._check_secret_assignment(
                    node,
                    [ast.Name(id=keyword.arg, ctx=ast.Load())],
                    keyword.value,
                )

        if function_name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            self._add(
                node,
                "PY-SEC-002",
                "Dynamic code execution",
                "HIGH",
                "HIGH",
                f"The code calls {short_name}(), which interprets a string as Python code.",
                "Avoid evaluating untrusted input. Use a safe parser or a narrowly scoped expression evaluator instead.",
                "CWE-95",
            )

        if function_name == "os.system":
            self._add(
                node,
                "PY-SEC-003",
                "Shell command execution risk",
                "HIGH",
                "MEDIUM",
                "os.system() passes a command string to the system shell.",
                "Prefer subprocess calls with an argument list and shell=False. Validate any externally supplied arguments.",
                "CWE-78",
            )
        elif function_name.startswith("subprocess."):
            shell_true = any(
                keyword.arg == "shell"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is True
                for keyword in node.keywords
            )
            if shell_true:
                self._add(
                    node,
                    "PY-SEC-003",
                    "Shell command execution risk",
                    "HIGH",
                    "HIGH",
                    "A subprocess call enables shell=True, which can make command construction vulnerable to injection.",
                    "Prefer an argument list with shell=False. Validate and constrain values passed to the process.",
                    "CWE-78",
                )

        if function_name in {"pickle.load", "pickle.loads"}:
            self._add(
                node,
                "PY-SEC-004",
                "Possible unsafe deserialization",
                "HIGH",
                "MEDIUM",
                f"The code uses {function_name}(). Untrusted pickle data can cause arbitrary code execution during deserialization.",
                "Do not deserialize untrusted pickle data. Prefer a safer data format such as JSON for simple data exchange.",
                "CWE-502",
            )

        if function_name in {"yaml.load", "yaml.load_all", "yaml.unsafe_load"}:
            loader = next((keyword.value for keyword in node.keywords if keyword.arg == "Loader"), None)
            loader_name = self._resolved_name(loader) if loader is not None else ""
            safe_loader = loader_name in {"yaml.SafeLoader", "yaml.CSafeLoader"}
            if function_name == "yaml.unsafe_load" or not safe_loader:
                self._add(
                    node,
                    "PY-SEC-006",
                    "Potential unsafe YAML deserialization",
                    "HIGH",
                    "MEDIUM",
                    "The YAML loader may construct arbitrary Python objects when processing untrusted input.",
                    "Use yaml.safe_load() or explicitly pass yaml.SafeLoader when parsing untrusted YAML data.",
                    "CWE-502",
                )

        if function_name in {"hashlib.md5", "hashlib.sha1"}:
            algorithm = short_name.upper()
            self._add(
                node,
                "PY-SEC-007",
                f"Weak cryptographic hash: {algorithm}",
                "LOW",
                "LOW",
                f"{algorithm} is not suitable for security-sensitive collision resistance. This may be acceptable for non-security checksums, so review the use case.",
                "For security-sensitive integrity checks, use a modern hash such as SHA-256 or a stronger approved algorithm. Use a password-hashing function for passwords.",
                "CWE-328",
            )

        if function_name.startswith(("requests.", "httpx.")):
            verify_disabled = any(
                keyword.arg == "verify"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is False
                for keyword in node.keywords
            )
            if verify_disabled:
                self._add(
                    node,
                    "PY-SEC-008",
                    "TLS certificate verification disabled",
                    "HIGH",
                    "HIGH",
                    "The HTTP client call disables TLS certificate verification, allowing an attacker to intercept or impersonate the remote endpoint.",
                    "Keep certificate verification enabled. Configure a trusted CA bundle when using a private certificate authority.",
                    "CWE-295",
                )

        if function_name == "ssl._create_unverified_context":
            self._add(
                node,
                "PY-SEC-008",
                "TLS certificate verification disabled",
                "HIGH",
                "HIGH",
                "The code creates an SSL context that does not verify the peer certificate.",
                "Use the default verified SSL context or configure a trusted CA bundle.",
                "CWE-295",
            )

        if short_name == "execute" and node.args:
            query = node.args[0]
            is_variable_query = isinstance(query, ast.Name) and query.id in self.sql_query_variables
            if is_variable_query or _is_dynamic_sql(query):
                self._add(
                    node,
                    "PY-SEC-005",
                    "Possible SQL injection",
                    "HIGH",
                    "MEDIUM",
                    "A dynamically constructed SQL statement is passed to execute(). String interpolation, formatting, or concatenation may allow input to alter the query.",
                    "Use parameterized queries and pass values separately from the SQL statement.",
                    "CWE-89",
                )

        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        exception_name = self._resolved_name(node.type) if node.type is not None else None
        is_broad = node.type is None or exception_name in {"Exception", "BaseException"}
        silently_ignored = len(node.body) == 1 and isinstance(node.body[0], ast.Pass)
        if is_broad and (node.type is None or silently_ignored):
            self._add(
                node,
                "PY-QUAL-001",
                "Overly broad or silently ignored exception",
                "LOW",
                "HIGH",
                "A broad exception handler can hide unexpected failures, especially when the handler does nothing.",
                "Catch the specific exception types that are expected and handle or log them explicitly.",
                None,
            )
        self.generic_visit(node)

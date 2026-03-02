import ast
from pathlib import Path
from typing import List, Dict


class BaseRule(ast.NodeVisitor):
    def __init__(self, filepath: Path):
        self.filepath = filepath
        self.results = []

    def add_result(self, vulnerability_type: str, lineno: int, description: str = ""):
        self.results.append({
            "file": str(self.filepath),
            "line": lineno,
            "type": vulnerability_type,
            "desc": description,
        })

    def get_results(self) -> List[Dict]:
        return self.results


class HardcodedSecretRule(BaseRule):
    def visit_Assign(self, node):
        for target in node.targets:
            if isinstance(target, ast.Name):
                var_name = target.id.upper()
                keywords = {"KEY", "SECRET", "PASSWORD", "TOKEN", "CREDENTIALS"}
                if any(k in var_name for k in keywords):
                    if isinstance(node.value, ast.Constant):
                        val = node.value.value
                        if isinstance(val, (str, bytes)) and val:
                            self.add_result(
                                "Hardcoded Secret",
                                node.lineno,
                                f"Secret: {target.id}"
                            )
        self.generic_visit(node)


class SQLInjectionRule(BaseRule):
    def visit_Call(self, node):
        if isinstance(node.func, ast.Attribute):
            method_name = node.func.attr
            if method_name in ["execute", "executemany"]:
                if node.args:
                    first_arg = node.args[0]
                    if isinstance(first_arg, ast.JoinedStr):
                        self.add_result(
                            "Potential SQL Injection",
                            node.lineno,
                            "Dangerous execute() call (f-string)"
                        )
                    elif isinstance(first_arg, ast.BinOp) and isinstance(first_arg.op, ast.Add):
                        self.add_result(
                            "Potential SQL Injection",
                            node.lineno,
                            "Dangerous execute() call (string concatenation)"
                        )
                    elif isinstance(first_arg, ast.Constant):
                        pass
                    else:
                        self.add_result(
                            "Potential SQL Injection",
                            node.lineno,
                            "Unsafe parameter in execute()"
                        )
        self.generic_visit(node)


class PickleRule(BaseRule):
    def visit_Import(self, node):
        for alias in node.names:
            if alias.name == "pickle":
                self.add_result(
                    "Dangerous Pickle Usage",
                    node.lineno,
                    "Import of pickle module"
                )
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.module == "pickle":
            self.add_result(
                "Dangerous Pickle Usage",
                node.lineno,
                "Import from pickle module"
            )
        self.generic_visit(node)

    def visit_Call(self, node):
        if isinstance(node.func, ast.Attribute):
            if node.func.attr in ["loads", "load"] and node.func.value.id == "pickle":
                if node.args:
                    arg = node.args[0]
                    if not isinstance(arg, ast.Constant):
                        self.add_result(
                            "Dangerous Pickle Usage",
                            node.lineno,
                            "Unsafe pickle.loads() on variable"
                        )
        self.generic_visit(node)


class FlaskDebugRule(BaseRule):
    def visit_Call(self, node):
        if isinstance(node.func, ast.Attribute):
            if node.func.attr == "run":
                for kw in node.keywords:
                    if kw.arg == "debug" and isinstance(kw.value, ast.Constant):
                        if kw.value.value is True:
                            self.add_result(
                                "Debug Mode in Production",
                                node.lineno,
                                "app.run(debug=True)"
                            )
        self.generic_visit(node)

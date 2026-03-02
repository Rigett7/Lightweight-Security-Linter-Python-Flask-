import ast
import sys
import os
from pathlib import Path
from rules import HardcodedSecretRule, SQLInjectionRule, PickleRule, FlaskDebugRule


class Scanner:
    def __init__(self, path: str):
        self.path = Path(path)
        self.results = []

    def scan_file(self, filepath: Path):
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                tree = ast.parse(f.read(), filename=str(filepath))
        except SyntaxError:
            return

        rules = [
            HardcodedSecretRule(filepath),
            SQLInjectionRule(filepath),
            PickleRule(filepath),
            FlaskDebugRule(filepath),
        ]

        for rule in rules:
            rule.visit(tree)
            self.results.extend(rule.get_results())

    def scan(self):
        if self.path.is_file():
            self.scan_file(self.path)
        elif self.path.is_dir():
            for file in self.path.rglob('*.py'):
                self.scan_file(file)
        else:
            print(f"Ошибка: путь {self.path} не существует.")
            sys.exit(1)

    def report(self):
        if not self.results:
            print("[✓] Уязвимостей не найдено.")
            return

        for res in self.results:
            print(f"[!] Vulnerability found: {res['type']}")
            print(f"  File: {res['file']}, Line: {res['line']}, {res.get('desc', '')}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Использование: python scanner.py <path_to_file_or_dir>")
        sys.exit(1)

    scanner = Scanner(sys.argv[1])
    scanner.scan()
    scanner.report()

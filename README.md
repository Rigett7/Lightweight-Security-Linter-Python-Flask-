# Lightweight Security Linter для Python (Flask)

## Возможности

Ищет 4 типа уязвимостей:
1. Hardcoded Secrets — пароли, ключи в коде (исключая `os.getenv`).
2. SQL Injection — конкатенация или f-строки в `execute()`.
3. Pickle — опасная десериализация из внешних данных.
4. Flask Debug Mode — `debug=True` в `app.run()`.

## Установка

Не требуется.

## Использование

```bash
python scanner.py /path/to/your/project
python scanner.py bad_example.py
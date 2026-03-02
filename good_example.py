import os
import sqlite3
import json
from flask import Flask

app = Flask(__name__)

ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD")
API_KEY = os.getenv("API_KEY")

def get_user(user_id):
    conn = sqlite3.connect("db.sqlite")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))

def load_profile(data):
    profile = json.loads(data)

if __name__ == "__main__":
    app.run(debug=False)

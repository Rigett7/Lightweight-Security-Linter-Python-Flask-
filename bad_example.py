import pickle
import sqlite3
from flask import Flask, request

app = Flask(__name__)

ADMIN_PASSWORD = "password123" 
API_KEY = "apikey123"           

def get_user(user_id):
    conn = sqlite3.connect("db.sqlite")
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")

def load_profile(data):
    profile = pickle.loads(data)

if __name__ == "__main__":
    app.run(debug=True) 

from flask import Flask, request, jsonify
from flask_cors import CORS
from datetime import timedelta
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
import hashlib
import sqlite3
import os

app = Flask(__name__)
CORS(app, supports_credentials=True, origins=["http://localhost:3000"])

app.config["JWT_SECRET_KEY"] = "super-secret-key"
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(hours=1)
jwt = JWTManager(app)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE_DIR, "contacts.db")

def init_db():
    with sqlite3.connect(DB) as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL
            )
        """)
        con.execute("""
            CREATE TABLE IF NOT EXISTS contacts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT NOT NULL,
                name TEXT NOT NULL,
                phone TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)

def hash_pw(pw):
    return hashlib.sha256(pw.encode()).hexdigest()

@app.after_request
def apply_cors_headers(response):
    response.headers["Access-Control-Allow-Origin"] = "http://localhost:3000"
    response.headers["Access-Control-Allow-Credentials"] = "true"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type,Authorization"
    response.headers["Access-Control-Allow-Methods"] = "GET,POST,DELETE,OPTIONS"
    return response

@app.route("/register", methods=["POST"])
def register():
    data = request.get_json()
    try:
        with sqlite3.connect(DB) as con:
            cur = con.cursor()
            cur.execute("INSERT INTO users (username, password) VALUES (?, ?)",
                        (data['username'], hash_pw(data['password'])))
            user_id = str(cur.lastrowid)  # 👈 Fix: convert to string
            token = create_access_token(identity=user_id)
        return jsonify(token=token)
    except Exception:
        return jsonify(message="User already exists"), 400

@app.route("/login", methods=["POST"])
def login():
    data = request.get_json()
    with sqlite3.connect(DB) as con:
        cur = con.cursor()
        cur.execute("SELECT id, password FROM users WHERE username = ?", (data['username'],))
        user = cur.fetchone()
        if user and hash_pw(data['password']) == user[1]:
            token = create_access_token(identity=str(user[0]))  # 👈 Fix: convert to string
            return jsonify(token=token)
    return jsonify(message="Invalid credentials"), 401

@app.route("/contacts", methods=["POST"])
@jwt_required()
def add_contact():
    uid = get_jwt_identity()
    data = request.get_json()
    with sqlite3.connect(DB) as con:
        con.execute("INSERT INTO contacts (user_id, name, phone) VALUES (?, ?, ?)",
                     (uid, data['name'], data['phone']))
    return jsonify(message="Contact added")

@app.route("/contacts", methods=["GET"])
@jwt_required()
def get_contacts():
    uid = get_jwt_identity()
    print("Authenticated UID:", uid)
    with sqlite3.connect(DB) as con:
        contacts = con.execute("SELECT id, name, phone FROM contacts WHERE user_id=?", (uid,)).fetchall()
    return jsonify([{"id": c[0], "name": c[1], "phone": c[2]} for c in contacts])

@app.route("/contacts/<int:contact_id>", methods=["DELETE"])
@jwt_required()
def delete_contact(contact_id):
    uid = get_jwt_identity()
    with sqlite3.connect(DB) as con:
        con.execute("DELETE FROM contacts WHERE id=? AND user_id=?", (contact_id, uid))
    return jsonify(message="Deleted")

if __name__ == "__main__":
    init_db()
    app.run(debug=True, port=5000)


from flask import Flask, render_template, request, jsonify, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
import sqlite3
import os

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "hireflow-development-secret-change-this")

DATABASE = os.path.join(app.root_path, "hireflow.db")


def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    connection = get_db()

    connection.execute("""
        CREATE TABLE IF NOT EXISTS candidates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL,
            phone TEXT,
            position TEXT NOT NULL,
            status TEXT DEFAULT 'Applied',
            interview_date TEXT DEFAULT '',
            interview_time TEXT DEFAULT '',
            interview_mode TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    connection.commit()
    connection.close()


def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Please log in first"}), 401
            return redirect(url_for("login"))
        return function(*args, **kwargs)
    return wrapper


@app.route("/")
def home():
    if "user_id" in session:
        return render_template("index.html")
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not name or not email or not password:
            flash("Please fill in all required fields.", "error")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return redirect(url_for("register"))

        connection = get_db()

        try:
            connection.execute(
                "INSERT INTO users (name, email, password) VALUES (?, ?, ?)",
                (name, email, generate_password_hash(password))
            )
            connection.commit()
            flash("Account created successfully. Please log in.", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("This email is already registered.", "error")
            return redirect(url_for("register"))
        finally:
            connection.close()

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        connection = get_db()
        user = connection.execute(
            "SELECT * FROM users WHERE email = ?",
            (email,)
        ).fetchone()
        connection.close()

        if user and check_password_hash(user["password"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["user_name"] = user["name"]
            return redirect(url_for("home"))

        flash("Invalid email or password.", "error")

    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/api/candidates", methods=["GET"])
@login_required
def get_candidates():
    connection = get_db()
    candidates = connection.execute(
        "SELECT * FROM candidates ORDER BY id DESC"
    ).fetchall()
    connection.close()

    return jsonify([dict(candidate) for candidate in candidates])


@app.route("/api/candidates", methods=["POST"])
@login_required
def add_candidate():
    data = request.get_json()

    if not data or not data.get("name") or not data.get("email") or not data.get("position"):
        return jsonify({"error": "Name, email and position are required"}), 400

    connection = get_db()

    cursor = connection.execute("""
        INSERT INTO candidates (name, email, phone, position)
        VALUES (?, ?, ?, ?)
    """, (
        data["name"],
        data["email"],
        data.get("phone", ""),
        data["position"]
    ))

    connection.commit()
    candidate_id = cursor.lastrowid
    connection.close()

    return jsonify({
        "message": "Candidate added successfully",
        "id": candidate_id
    }), 201


@app.route("/api/candidates/<int:candidate_id>", methods=["PUT"])
@login_required
def update_candidate(candidate_id):
    data = request.get_json() or {}

    connection = get_db()

    candidate = connection.execute(
        "SELECT id FROM candidates WHERE id = ?",
        (candidate_id,)
    ).fetchone()

    if not candidate:
        connection.close()
        return jsonify({"error": "Candidate not found"}), 404

    fields = {
        "name": data.get("name"),
        "email": data.get("email"),
        "phone": data.get("phone"),
        "position": data.get("position"),
        "status": data.get("status"),
        "interview_date": data.get("interview_date"),
        "interview_time": data.get("interview_time"),
        "interview_mode": data.get("interview_mode")
    }

    for field, value in fields.items():
        if value is not None:
            connection.execute(
                f"UPDATE candidates SET {field} = ? WHERE id = ?",
                (value, candidate_id)
            )

    connection.commit()
    connection.close()

    return jsonify({"message": "Candidate updated successfully"})


@app.route("/api/candidates/<int:candidate_id>", methods=["DELETE"])
@login_required
def delete_candidate(candidate_id):
    connection = get_db()

    cursor = connection.execute(
        "DELETE FROM candidates WHERE id = ?",
        (candidate_id,)
    )

    connection.commit()
    connection.close()

    if cursor.rowcount == 0:
        return jsonify({"error": "Candidate not found"}), 404

    return jsonify({"message": "Candidate deleted successfully"})


initialize_database()


if __name__ == "__main__":
    app.run(debug=True)

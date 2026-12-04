import sqlite3
import secrets
import os

from pathlib import Path
from functools import wraps
from flask import (
    Flask, render_template, request,
    redirect, url_for, session, abort, g
)
from werkzeug.security import check_password_hash

app = Flask(__name__)

app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax"
)

DB_PATH = Path(__file__).resolve().parent / "clinic.db"


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")

    return g.db


@app.teardown_appcontext
def close_db(error):
    db = g.pop("db", None)

    if db is not None:
        db.close()


def audit(user_id, action, result, record_id=None):
    db = get_db()

    db.execute("""
        INSERT INTO audit_logs
        (user_id, action, record_id, result)
        VALUES (?, ?, ?, ?)
    """, (user_id, action, record_id, result))

    db.commit()


@app.before_request
def load_user():
    g.user = None

    if "user_id" in session:
        g.user = get_db().execute(
            "SELECT * FROM users WHERE id = ?",
            (session["user_id"],)
        ).fetchone()

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)

    if request.method == "POST":
        token = request.form.get("csrf_token", "")

        if not secrets.compare_digest(
            token, session["csrf_token"]
        ):
            abort(400)


@app.after_request
def security_headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("login"))

        if not g.user["active"]:
            audit(
                g.user["id"],
                "Revoked account request",
                "DENIED"
            )

            session.clear()
            abort(403)

        return view(*args, **kwargs)

    return wrapped


def role_required(*roles):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if g.user["role"] not in roles:
                audit(
                    g.user["id"],
                    f"Unauthorized route: {request.path}",
                    "DENIED"
                )

                abort(403)

            return view(*args, **kwargs)

        return wrapped

    return decorator


@app.route("/")
def home():
    if g.user is None:
        return redirect(url_for("login"))

    destinations = {
        "administrator": "admin",
        "security_analyst": "logs",
        "physician": "patients",
        "receptionist": "patients"
    }

    return redirect(url_for(
        destinations.get(g.user["role"], "login")
    ))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = get_db().execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if (
            user
            and user["active"]
            and check_password_hash(
                user["password_hash"], password
            )
        ):
            session.clear()
            session["user_id"] = user["id"]
            session["csrf_token"] = secrets.token_hex(32)

            audit(user["id"], "Login", "SUCCESS")

            return redirect(url_for("home"))

        audit(
            user["id"] if user else None,
            "Login",
            "DENIED"
        )

        error = "Invalid credentials or inactive account."

    return render_template("login.html", error=error)


@app.route("/logout", methods=["POST"])
def logout():
    if g.user:
        audit(g.user["id"], "Logout", "SUCCESS")

    session.clear()

    return redirect(url_for("login"))


@app.route("/patients")
@role_required("physician", "receptionist")
def patients():
    db = get_db()

    if g.user["role"] == "physician":
        records = db.execute("""
            SELECT id, name FROM patients
            WHERE physician_id = ?
        """, (g.user["id"],)).fetchall()

    else:
        records = db.execute("""
            SELECT id, name FROM patients
        """).fetchall()

    audit(g.user["id"], "View patient directory", "SUCCESS")

    return render_template(
        "patients.html",
        patients=records,
        selected=None
    )


@app.route("/patients/<int:patient_id>")
@role_required("physician")
def patient_record(patient_id):
    patient = get_db().execute("""
        SELECT * FROM patients
        WHERE id = ? AND physician_id = ?
    """, (patient_id, g.user["id"])).fetchone()

    if patient is None:
        audit(
            g.user["id"],
            "View medical record",
            "DENIED",
            patient_id
        )

        abort(403)

    audit(
        g.user["id"],
        "View medical record",
        "SUCCESS",
        patient_id
    )

    return render_template(
        "patients.html",
        patients=[],
        selected=patient
    )


@app.route("/admin")
@role_required("administrator")
def admin():
    users = get_db().execute("""
        SELECT id, username, role, active
        FROM users ORDER BY id
    """).fetchall()

    return render_template("admin.html", users=users)


@app.route("/admin/toggle/<int:user_id>", methods=["POST"])
@role_required("administrator")
def toggle_user(user_id):
    if user_id == g.user["id"]:
        audit(
            g.user["id"],
            "Attempted self-revocation",
            "DENIED"
        )
        abort(400)

    db = get_db()

    user = db.execute(
        "SELECT * FROM users WHERE id = ?",
        (user_id,)
    ).fetchone()

    if user is None:
        abort(404)

    new_status = 0 if user["active"] else 1

    db.execute("""
        UPDATE users SET active = ?
        WHERE id = ?
    """, (new_status, user_id))

    action = "Restored" if new_status else "Revoked"

    audit(
        g.user["id"],
        f"{action} employee #{user_id}",
        "SUCCESS"
    )

    return redirect(url_for("admin"))


@app.route("/logs")
@role_required("security_analyst")
def logs():
    records = get_db().execute("""
        SELECT audit_logs.*, users.username
        FROM audit_logs
        LEFT JOIN users
        ON audit_logs.user_id = users.id
        ORDER BY audit_logs.id DESC
    """).fetchall()

    return render_template("logs.html", logs=records)


@app.errorhandler(403)
def forbidden(error):
    return render_template(
        "base.html",
        error_message="403 - Access Denied"
    ), 403


if __name__ == "__main__":
    app.run()
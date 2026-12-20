"""Secure Notes v2 - Flask + SQLite. Security controls are tagged [C1]..[C15]."""
import json, logging, os, re, secrets, sqlite3, sys, time
from functools import wraps
from flask import (Flask, Response, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,30}$")          # C6
PASSWORD_MIN, PASSWORD_MAX, NOTE_MAX, SEARCH_MAX, PER_PAGE = 8, 128, 500, 50, 10
MAX_FAILS, WINDOW, LOCK_BASE, LOCK_CAP = 5, 900, 30, 900      # C8
ABSOLUTE, IDLE = 3600, 900                                    # C4 (seconds)
# C11: small bundled list of very common passwords
COMMON = {"password", "password1", "12345678", "123456789", "qwerty123", "iloveyou",
          "admin123", "welcome1", "letmein1", "abc12345", "11111111", "password123",
          "qwertyuiop", "1q2w3e4r", "football1", "monkey123", "dragon123"}
DUMMY_HASH = generate_password_hash("dummy-password-for-timing")  # C8: equalise timing

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  session_version INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS notes(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body TEXT NOT NULL,
  pinned INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS login_attempts(
  key TEXT PRIMARY KEY, fails INTEGER NOT NULL, first_fail REAL NOT NULL,
  locked_until REAL NOT NULL DEFAULT 0);
"""
MESSAGES = {400: "Bad request.", 403: "Forbidden.", 404: "Page not found.",
            405: "Method not allowed.", 413: "Request too large.", 429: "Too many requests."}


def create_app(test_config=None):
    app = Flask(__name__)
    secret = os.environ.get("SECRET_KEY")
    if not secret and not test_config:                         # C7: refuse to start without a key
        raise RuntimeError("SECRET_KEY environment variable is required")
    app.config.update(
        SECRET_KEY=secret or secrets.token_hex(32),
        DATABASE=os.environ.get("DATABASE_PATH", "notes.db"),
        SESSION_COOKIE_HTTPONLY=True,                          # C4: JS cannot read cookie (XSS theft)
        SESSION_COOKIE_SAMESITE="Lax",                         # C4: limits cross-site sends
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "1") == "1",  # C4
        PERMANENT_SESSION_LIFETIME=ABSOLUTE,
        MAX_CONTENT_LENGTH=16 * 1024,                          # C6: reject huge bodies
        DEBUG=False)                                           # C7
    if test_config:
        app.config.update(test_config)
    if os.environ.get("TRUSTED_PROXY") == "1":                 # C13: trust ONE proxy hop only,
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)         # never blindly trust X-Forwarded-For

    audit_log = logging.getLogger("audit")                     # C12
    if not audit_log.handlers:
        h = logging.StreamHandler(sys.stdout)
        h.setFormatter(logging.Formatter("%(asctime)s AUDIT %(message)s"))
        audit_log.addHandler(h)
        audit_log.setLevel(logging.INFO)

    def audit(event, **kw):
        # C12: repr() escapes newlines (log injection); never pass passwords/tokens/notes
        kw.setdefault("ip", request.remote_addr)
        audit_log.info("event=%s %s", event, " ".join(f"{k}={str(v)[:40]!r}" for k, v in kw.items()))

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"], timeout=10)
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys=ON")
        return g.db

    @app.teardown_appcontext
    def close_db(_):
        conn = g.pop("db", None)
        if conn:
            conn.close()

    with app.app_context():
        os.makedirs(os.path.dirname(os.path.abspath(app.config["DATABASE"])), exist_ok=True)
        db().executescript(SCHEMA)

    # ---- C4: server-side session validity (absolute, idle, version) ----------
    @app.before_request
    def session_guard():
        if "user_id" not in session:
            return None
        now = time.time()
        ok = now - session.get("start", 0) < ABSOLUTE and now - session.get("last", 0) < IDLE
        if ok:
            row = db().execute("SELECT session_version v FROM users WHERE id=?",
                               (session["user_id"],)).fetchone()
            ok = bool(row) and row["v"] == session.get("sv")   # password change kills old sessions
        if not ok:
            session.clear()
            return redirect(url_for("login"))
        session["last"] = now
        return None

    # ---- C9: CSRF on every POST ---------------------------------------------
    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(32)
        return session["csrf"]
    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def csrf_protect():
        if request.method == "POST":
            sent = request.form.get("csrf_token", "").encode()
            exp = session.get("csrf", "").encode()
            if not exp or not secrets.compare_digest(sent, exp):
                audit("csrf_failure", path=request.path)
                abort(400)

    def only(*allowed):                                        # C6: reject unexpected fields
        if set(request.form) - set(allowed) - {"csrf_token"}:
            abort(400)

    # ---- C10: security headers ----------------------------------------------
    @app.after_request
    def headers(r):
        r.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
            "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        r.headers["X-Frame-Options"] = "DENY"
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["Referrer-Policy"] = "no-referrer"
        r.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
        r.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        r.headers["Cache-Control"] = "no-store"
        if app.config["SESSION_COOKIE_SECURE"]:
            r.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return r

    # ---- C7: generic errors; details only in the log -------------------------
    @app.errorhandler(Exception)
    def handle_error(e):
        code = getattr(e, "code", 500)
        code = code if isinstance(code, int) else 500
        if code == 500:
            app.logger.exception("internal error")
        elif code in (403, 404):
            audit("http_error", code=code, path=request.path)   # C12: spot enumeration bursts
        return render_template("error.html", message=MESSAGES.get(code, "Something went wrong.")), code

    def login_required(view):
        @wraps(view)
        def wrapped(*a, **kw):
            if "user_id" not in session:
                return redirect(url_for("login"))
            return view(*a, **kw)
        return wrapped

    # ---- C8/C14: brute-force defence ------------------------------------------
    def attempt_keys(username):
        return [f"user:{username.lower()}", f"ip:{request.remote_addr}"]

    def locked(keys):
        now = time.time()
        for k in keys:
            r = db().execute("SELECT locked_until FROM login_attempts WHERE key=?", (k,)).fetchone()
            if r and r["locked_until"] > now:
                return True
        return False

    def record_fail(keys):
        now = time.time()
        for k in keys:
            r = db().execute("SELECT fails, first_fail FROM login_attempts WHERE key=?", (k,)).fetchone()
            fails, first = (1, now) if not r or now - r["first_fail"] > WINDOW else (r["fails"] + 1, r["first_fail"])
            # exponential backoff: 30s, 60s, 120s ... capped at 15 min
            until = now + min(LOCK_BASE * 2 ** (fails - MAX_FAILS), LOCK_CAP) if fails >= MAX_FAILS else 0
            db().execute("INSERT OR REPLACE INTO login_attempts VALUES(?,?,?,?)", (k, fails, first, until))
        db().commit()

    def clear_fails(keys):
        db().execute("DELETE FROM login_attempts WHERE key=?", (keys[0],))
        db().commit()

    def password_problem(pw, username):                         # C11
        if not PASSWORD_MIN <= len(pw) <= PASSWORD_MAX:
            return f"Password must be {PASSWORD_MIN}-{PASSWORD_MAX} characters."
        if pw.lower() in COMMON:
            return "That password is too common."
        if username.lower() in pw.lower():
            return "Password must not contain your username."
        return None

    def start_session(uid, version):
        session.clear()                                         # C4: prevents fixation
        session.update(user_id=uid, sv=version, start=time.time(), last=time.time())
        session.permanent = True

    # ---- Public routes ---------------------------------------------------------
    @app.route("/")
    def index():
        return redirect(url_for("notes" if "user_id" in session else "login"))

    @app.route("/healthz")
    def healthz():
        return Response('{"status":"ok"}', mimetype="application/json")   # no version info

    @app.route("/.well-known/security.txt")
    def security_txt():
        c = os.environ.get("SECURITY_CONTACT", "mailto:security@example.com")
        return Response(f"Contact: {c}\nPreferred-Languages: en\n", mimetype="text/plain")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            only("username", "password")
            u, p = request.form.get("username", "").strip(), request.form.get("password", "")
            if not USERNAME_RE.match(u):
                flash("Username must be 3-30 characters: letters, digits, _ . -")
            elif password_problem(p, u):
                flash(password_problem(p, u))
            else:
                try:                                            # C1 hash, C2 parameterized
                    db().execute("INSERT INTO users(username,password_hash) VALUES(?,?)",
                                 (u, generate_password_hash(p)))
                    db().commit()
                    flash("Account created. Please log in.")
                    return redirect(url_for("login"))
                except sqlite3.IntegrityError:
                    flash("Could not create account with those details.")  # no enumeration
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            only("username", "password")
            u = request.form.get("username", "")[:30]
            p = request.form.get("password", "")[:PASSWORD_MAX]
            keys = attempt_keys(u)
            if locked(keys):
                audit("login_locked", user=u)
                flash("Too many failed attempts. Try again later.")
                return render_template("login.html"), 429
            row = db().execute("SELECT id, password_hash, session_version FROM users WHERE username=?", (u,)).fetchone()
            ok = check_password_hash(row["password_hash"] if row else DUMMY_HASH, p)
            if row and ok:
                clear_fails(keys)
                start_session(row["id"], row["session_version"])
                audit("login_success", user=u)
                return redirect(url_for("notes"))
            record_fail(keys)
            audit("login_failure", user=u)
            flash("Invalid username or password.")
        return render_template("login.html")

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        return redirect(url_for("login"))

    # ---- Notes (C5: ownership inside SQL) -------------------------------------
    def owned_note(nid):
        r = db().execute("SELECT id, body, pinned FROM notes WHERE id=? AND user_id=?",
                         (nid, session["user_id"])).fetchone()
        if r is None:
            abort(404)                                          # foreign == missing
        return r

    def valid_body():
        b = request.form.get("body", "").strip()
        if not b or len(b) > NOTE_MAX:
            flash(f"Note must be 1-{NOTE_MAX} characters.")
            return None
        return b

    @app.route("/notes", methods=["GET", "POST"])
    @login_required
    def notes():
        uid = session["user_id"]
        if request.method == "POST":
            only("body")
            b = valid_body()
            if b:
                db().execute("INSERT INTO notes(user_id,body) VALUES(?,?)", (uid, b))
                db().commit()
                return redirect(url_for("notes"))
        if set(request.args) - {"q", "page"}:
            abort(400)
        q = request.args.get("q", "")[:SEARCH_MAX]
        try:
            page = int(request.args.get("page", "1"))
        except ValueError:
            abort(400)
        if not 1 <= page <= 10000:
            abort(400)
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"  # escape wildcards
        where = "user_id=? AND (?='' OR body LIKE ? ESCAPE '\\')"
        total = db().execute(f"SELECT COUNT(*) c FROM notes WHERE {where}", (uid, q, like)).fetchone()["c"]  # nosec B608 (fixed text)
        rows = db().execute(f"SELECT id,body,pinned,created_at FROM notes WHERE {where} "  # nosec B608
                            "ORDER BY pinned DESC, id DESC LIMIT ? OFFSET ?",
                            (uid, q, like, PER_PAGE, (page - 1) * PER_PAGE)).fetchall()
        return render_template("notes.html", notes=rows, q=q, page=page, note_max=NOTE_MAX,
                               has_next=page * PER_PAGE < total)

    @app.route("/notes/<int:nid>/edit", methods=["GET", "POST"])
    @login_required
    def edit_note(nid):
        note = owned_note(nid)
        if request.method == "POST":
            only("body")
            b = valid_body()
            if b:
                db().execute("UPDATE notes SET body=? WHERE id=? AND user_id=?", (b, nid, session["user_id"]))
                db().commit()
                return redirect(url_for("notes"))
        return render_template("edit.html", note=note, note_max=NOTE_MAX)

    @app.route("/notes/<int:nid>/delete", methods=["POST"])
    @login_required
    def delete_note(nid):
        only()
        owned_note(nid)
        db().execute("DELETE FROM notes WHERE id=? AND user_id=?", (nid, session["user_id"]))
        db().commit()
        return redirect(url_for("notes"))

    @app.route("/notes/<int:nid>/pin", methods=["POST"])
    @login_required
    def pin_note(nid):
        only()
        owned_note(nid)
        db().execute("UPDATE notes SET pinned=1-pinned WHERE id=? AND user_id=?", (nid, session["user_id"]))
        db().commit()
        return redirect(url_for("notes"))

    @app.route("/export", methods=["POST"])
    @login_required
    def export():
        only()
        rows = db().execute("SELECT id,body,pinned,created_at FROM notes WHERE user_id=? ORDER BY id",
                            (session["user_id"],)).fetchall()
        return Response(json.dumps([dict(r) for r in rows], indent=2), mimetype="application/json",
                        headers={"Content-Disposition": "attachment; filename=notes.json"})

    # ---- Account ---------------------------------------------------------------
    @app.route("/account")
    @login_required
    def account():
        return render_template("account.html")

    def current_user():
        return db().execute("SELECT id, username, password_hash FROM users WHERE id=?",
                            (session["user_id"],)).fetchone()

    @app.route("/account/password", methods=["POST"])
    @login_required
    def change_password():
        only("current", "new")
        u = current_user()
        cur, new = request.form.get("current", "")[:PASSWORD_MAX], request.form.get("new", "")
        if not check_password_hash(u["password_hash"], cur):
            audit("password_change_denied", user=u["username"])
            flash("Current password is incorrect.")
        elif password_problem(new, u["username"]):
            flash(password_problem(new, u["username"]))
        else:
            db().execute("UPDATE users SET password_hash=?, session_version=session_version+1 WHERE id=?",
                         (generate_password_hash(new), u["id"]))
            db().commit()
            v = db().execute("SELECT session_version v FROM users WHERE id=?", (u["id"],)).fetchone()["v"]
            start_session(u["id"], v)                           # keep this device, drop all others
            audit("password_changed", user=u["username"])
            flash("Password changed. Other devices were logged out.")
        return redirect(url_for("account"))

    @app.route("/account/delete", methods=["POST"])
    @login_required
    def delete_account():
        only("password")
        u = current_user()
        if not check_password_hash(u["password_hash"], request.form.get("password", "")[:PASSWORD_MAX]):
            flash("Password is incorrect.")
            return redirect(url_for("account"))
        db().execute("DELETE FROM notes WHERE user_id=?", (u["id"],))
        db().execute("DELETE FROM users WHERE id=?", (u["id"],))
        db().commit()
        audit("account_deleted", user=u["username"])
        session.clear()
        return redirect(url_for("login"))

    return app


if __name__ == "__main__":   # local dev only; production uses gunicorn (wsgi.py)
    if not os.environ.get("SECRET_KEY"):
        os.environ["SECRET_KEY"] = secrets.token_hex(32)
        print("Dev mode: temporary SECRET_KEY (logins reset on restart).")
    os.environ.setdefault("SESSION_COOKIE_SECURE", "0")
    create_app().run(host="127.0.0.1", port=5000, debug=False)

import hmac
import os
import secrets
import sqlite3
import uuid
from functools import wraps

from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template_string,
    request,
    send_from_directory,
    session,
)
from markupsafe import Markup
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename


app = Flask(__name__)

# A signing key must be supplied explicitly. Never ship a predictable fallback.
secret_key = os.environ.get("SECRET_KEY")
if not secret_key or len(secret_key) < 32:
    raise RuntimeError(
        "Set a random SECRET_KEY of at least 32 characters before starting CyberRange."
    )

app.config.update(
    SECRET_KEY=secret_key,
    DATABASE=os.path.join(app.root_path, "instance", "cyberrange.sqlite"),
    UPLOAD_FOLDER=os.path.join(app.root_path, "instance", "uploads"),
    MAX_CONTENT_LENGTH=16 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    # Set SESSION_COOKIE_SECURE=1 when serving the app over HTTPS.
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "0") == "1",
)
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)


LAYOUT = """
<!doctype html><html><head><title>CyberRange CTF</title>
<meta charset="utf-8">
<style>
body{background:#101722;color:#e8eef7;font:16px Arial;margin:35px auto;max-width:1000px;padding:0 20px}
a{color:#65d6c5;margin-right:12px} input,textarea,select{display:block;margin:8px 0 16px;padding:10px;width:95%;background:#172333;color:white;border:1px solid #52647b}
button{padding:10px 16px;background:#55cdbb;border:0;border-radius:5px;cursor:pointer}
.card{background:#1b293a;border:1px solid #30445c;padding:18px;border-radius:10px;margin:12px 0}
small,.muted{color:#a9b7c8}.flash{background:#493c22;padding:10px;margin:10px 0}
table{width:100%;border-collapse:collapse}td,th{padding:10px;border-bottom:1px solid #34475e;text-align:left}
</style></head><body>
<nav>
  <a href="/dashboard">CyberRange</a><a href="/profile">Profile</a>
  <form method="post" action="/logout" style="display:inline">
    <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
    <button type="submit">Logout</button>
  </form>
</nav>
{% for m in get_flashed_messages() %}<div class="flash">{{m}}</div>{% endfor %}
{{ body|safe }}
</body></html>
"""


def page(body, **kwargs):
    """Render a trusted, fixed template; pass all untrusted values as context."""
    rendered_body = render_template_string(body, **kwargs)
    return render_template_string(LAYOUT, body=Markup(rendered_body))


def csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": csrf_token}


SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE,
    email TEXT UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'player'
);
CREATE TABLE IF NOT EXISTS teams(
    id INTEGER PRIMARY KEY,
    name TEXT UNIQUE,
    captain_id INTEGER,
    invite_code TEXT
);
CREATE TABLE IF NOT EXISTS members(
    team_id INTEGER,
    user_id INTEGER,
    member_role TEXT DEFAULT 'member',
    PRIMARY KEY(team_id,user_id)
);
CREATE TABLE IF NOT EXISTS competitions(
    id INTEGER PRIMARY KEY,
    name TEXT,
    description TEXT,
    status TEXT
);
CREATE TABLE IF NOT EXISTS challenges(
    id INTEGER PRIMARY KEY,
    competition_id INTEGER,
    title TEXT,
    category TEXT,
    description TEXT,
    points INTEGER,
    flag_hash TEXT,
    hint TEXT,
    file_name TEXT,
    is_published INTEGER DEFAULT 1
);
CREATE TABLE IF NOT EXISTS submissions(
    id INTEGER PRIMARY KEY,
    user_id INTEGER,
    team_id INTEGER,
    challenge_id INTEGER,
    submitted_flag TEXT,
    is_correct INTEGER,
    submitted_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS solves(
    id INTEGER PRIMARY KEY,
    team_id INTEGER,
    challenge_id INTEGER,
    points_awarded INTEGER,
    solved_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS announcements(
    id INTEGER PRIMARY KEY,
    author_id INTEGER,
    title TEXT,
    body TEXT
);
"""


def db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"], timeout=10)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def setup():
    """Create the schema and predictable demo content without fixed credentials."""
    conn = db()
    conn.executescript(SCHEMA)

    # Demo accounts are opt-in and every password is supplied by the operator.
    demo_accounts = [
        ("admin", "admin@cyberrange.local", os.environ.get("CYBERRANGE_ADMIN_PASSWORD"), "admin"),
        ("maya", "maya@cyberrange.local", os.environ.get("CYBERRANGE_MAYA_PASSWORD"), "player"),
        ("omar", "omar@cyberrange.local", os.environ.get("CYBERRANGE_OMAR_PASSWORD"), "player"),
        ("sara", "sara@cyberrange.local", os.environ.get("CYBERRANGE_SARA_PASSWORD"), "author"),
    ]
    for username, email, password, role in demo_accounts:
        if password and len(password) < 12:
            raise RuntimeError(f"{username} demo password must be at least 12 characters")
        if password and not conn.execute(
            "SELECT 1 FROM users WHERE username=?", (username,)
        ).fetchone():
            conn.execute(
                "INSERT INTO users(username,email,password_hash,role) VALUES(?,?,?,?)",
                (username, email, generate_password_hash(password), role),
            )

    if conn.execute("SELECT COUNT(*) FROM teams").fetchone()[0] == 0:
        conn.execute(
            "INSERT INTO teams(name,invite_code) VALUES(?,?)",
            ("NullPointers", os.environ.get("CYBERRANGE_TEAM1_INVITE_CODE") or secrets.token_urlsafe(18)),
        )
        conn.execute(
            "INSERT INTO teams(name,invite_code) VALUES(?,?)",
            ("PacketPirates", os.environ.get("CYBERRANGE_TEAM2_INVITE_CODE") or secrets.token_urlsafe(18)),
        )

    # Preserve the starter's demo team memberships only when those opt-in users exist.
    maya = conn.execute("SELECT id FROM users WHERE username='maya'").fetchone()
    omar = conn.execute("SELECT id FROM users WHERE username='omar'").fetchone()
    if maya:
        conn.execute("INSERT OR IGNORE INTO members(team_id,user_id,member_role) VALUES(1,?,'captain')", (maya["id"],))
    if omar:
        conn.execute("INSERT OR IGNORE INTO members(team_id,user_id,member_role) VALUES(2,?,'captain')", (omar["id"],))

    if conn.execute("SELECT COUNT(*) FROM competitions").fetchone()[0] == 0:
        conn.execute(
            "INSERT INTO competitions(id,name,description,status) VALUES(1,?,?,?)",
            (
                "Winter CTF",
                "Practice competition for web, crypto, forensics and reversing.",
                "open",
            ),
        )

    if conn.execute("SELECT COUNT(*) FROM challenges").fetchone()[0] == 0:
        challenges = [
            (
                "Cookie Crumbs", "Web",
                "Inspect how identity and session state are handled.", 100,
                "flag{cookie_crumbs}",
                "What does the browser send on every request?", 1,
            ),
            (
                "Hidden in Plain Sight", "Forensics",
                "Download the evidence bundle and inspect its metadata.", 150,
                "flag{metadata_matters}",
                "Look beyond the visible file contents.", 1,
            ),
            (
                "Team Spirit", "Web",
                "A challenge about team membership and access boundaries.", 200,
                "flag{teams_need_boundaries}",
                "Compare the UI with what the server enforces.", 0,
            ),
            (
                "The Scorekeeper", "Business Logic",
                "One successful solve should count once.", 250,
                "flag{one_solve_one_score}",
                "Think about simultaneous requests.", 0,
            ),
        ]
        for title, category, description, points, flag, hint, published in challenges:
            conn.execute(
                """INSERT INTO challenges(
                    competition_id,title,category,description,points,flag_hash,hint,is_published
                ) VALUES(1,?,?,?,?,?,?,?)""",
                (
                    title, category, description, points,
                    generate_password_hash(flag), hint, published,
                ),
            )

    admin = conn.execute("SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1").fetchone()
    if admin and conn.execute("SELECT COUNT(*) FROM announcements").fetchone()[0] == 0:
        conn.execute(
            "INSERT INTO announcements(author_id,title,body) VALUES(?,?,?)",
            (admin["id"], "Welcome to Winter CTF", "Welcome! Read the rules before submitting flags."),
        )

    # Remove legacy duplicate solves before enforcing one solve per team/challenge.
    conn.execute(
        """DELETE FROM solves
           WHERE id NOT IN (
               SELECT MIN(id) FROM solves GROUP BY team_id, challenge_id
           )"""
    )
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_solves_team_challenge "
        "ON solves(team_id, challenge_id)"
    )
    conn.commit()


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user_id = session.get("user_id")
        if not user_id or not db().execute(
            "SELECT 1 FROM users WHERE id=?", (user_id,)
        ).fetchone():
            session.clear()
            return redirect("/login")
        return fn(*args, **kwargs)

    return wrapper


def role_required(*roles):
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user_id = session.get("user_id")
            if not user_id:
                return redirect("/login")
            row = db().execute(
                "SELECT role FROM users WHERE id=?", (user_id,)
            ).fetchone()
            if not row or row["role"] not in roles:
                abort(403)
            return fn(*args, **kwargs)

        return wrapper

    return deco


@app.before_request
def initialize():
    setup()


@app.before_request
def protect_state_changing_requests():
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        expected = session.get("_csrf_token", "")
        supplied = request.form.get("_csrf_token", "") or request.headers.get(
            "X-CSRF-Token", ""
        )
        if not expected or not supplied or not hmac.compare_digest(expected, supplied):
            abort(400, description="Missing or invalid CSRF token")


@app.after_request
def security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
    )
    return response


@app.route("/")
def index():
    return redirect("/dashboard" if session.get("user_id") else "/login")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        if len(username) < 3 or len(password) < 12 or not email:
            flash("Use a username of at least 3 characters, a valid email, and a password of at least 12 characters.")
            return redirect("/register")
        try:
            cur = db().execute(
                "INSERT INTO users(username,email,password_hash) VALUES(?,?,?)",
                (username, email, generate_password_hash(password)),
            )
            db().commit()
            session.clear()
            session["user_id"] = cur.lastrowid
            return redirect("/dashboard")
        except sqlite3.IntegrityError:
            flash("Username or email is already registered.")
            return redirect("/register")
    return page("""<h1>Create player account</h1><form method="post">
      <input type="hidden" name="_csrf_token" value="{{csrf_token()}}">
      <label>Username</label><input name="username" required>
      <label>Email</label><input name="email" type="email" required>
      <label>Password</label><input name="password" type="password" minlength="12" required>
      <button>Create account</button></form>""")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        identity = request.form.get("identity", "").strip()
        password = request.form.get("password", "")
        user = db().execute(
            "SELECT * FROM users WHERE username=? OR email=?",
            (identity, identity),
        ).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session.permanent = True
            return redirect("/dashboard")
        flash("Invalid credentials.")
    return page("""<h1>Sign in to CyberRange</h1><form method="post">
      <input type="hidden" name="_csrf_token" value="{{csrf_token()}}">
      <label>Username or email</label><input name="identity" required>
      <label>Password</label><input name="password" type="password" required>
      <button>Sign in</button></form><a href="/register">Register</a>""")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    return redirect("/login")


@app.route("/dashboard")
@login_required
def dashboard():
    comps = db().execute("SELECT * FROM competitions ORDER BY id DESC").fetchall()
    anns = db().execute(
        """SELECT announcements.*,users.username author
           FROM announcements JOIN users ON users.id=announcements.author_id
           ORDER BY announcements.id DESC"""
    ).fetchall()
    return page(
        """<h1>CyberRange Operations Hub</h1>
        <p>Welcome, {{ username }}</p>
        {% for c in comps %}
          <div class="card"><h2>{{c.name}}</h2><p>{{c.description}}</p>
          <a href="/competition/{{c.id}}">Open competition</a>
          <a href="/leaderboard/{{c.id}}">Leaderboard</a></div>
        {% endfor %}
        {% for a in anns %}
          <div class="card"><h3>{{a.title}}</h3><div>{{a.body}}</div>
          <small>By {{a.author}}</small></div>
        {% endfor %}""",
        username=db().execute(
            "SELECT username FROM users WHERE id=?", (session["user_id"],)
        ).fetchone()["username"],
        comps=comps,
        anns=anns,
    )


@app.route("/competition/<int:cid>")
@login_required
def competition(cid):
    comp = db().execute("SELECT * FROM competitions WHERE id=?", (cid,)).fetchone()
    if not comp:
        abort(404)
    rows = db().execute(
        "SELECT * FROM challenges WHERE competition_id=? AND is_published=1 ORDER BY id",
        (cid,),
    ).fetchall()
    return page(
        """<h1>{{comp.name}}</h1><p>{{comp.description}}</p>
        {% for c in rows %}
          <div class="card"><h3>{{c.title}}</h3>
          <p>{{c.category}} · {{c.points}} points</p><p>{{c.description}}</p>
          <a href="/challenge/{{c.id}}">Open challenge</a></div>
        {% endfor %}""",
        comp=comp,
        rows=rows,
    )


@app.route("/challenge/<int:challenge_id>")
@login_required
def challenge(challenge_id):
    c = db().execute(
        "SELECT * FROM challenges WHERE id=? AND is_published=1", (challenge_id,)
    ).fetchone()
    if not c:
        abort(404)
    return page(
        """<h1>{{c.title}}</h1><p>{{c.category}} · {{c.points}} points</p>
        <div class="card">{{c.description}}</div>
        <details><summary>Hint</summary><p>{{c.hint}}</p></details>
        {% if c.file_name %}<a href="/challenge-file/{{c.file_name}}">Download challenge file</a>{% endif %}
        <form method="post" action="/submit/{{c.id}}">
          <input type="hidden" name="_csrf_token" value="{{csrf_token()}}">
          <label>Flag</label><input name="flag" required><button>Submit flag</button>
        </form>""",
        c=c,
    )


@app.route("/submit/<int:challenge_id>", methods=["POST"])
@login_required
def submit(challenge_id):
    conn = db()
    c = conn.execute(
        "SELECT * FROM challenges WHERE id=? AND is_published=1", (challenge_id,)
    ).fetchone()
    if not c:
        abort(404)
    team = conn.execute(
        """SELECT t.* FROM teams t JOIN members m ON m.team_id=t.id
           WHERE m.user_id=? ORDER BY t.id LIMIT 1""",
        (session["user_id"],),
    ).fetchone()
    if not team:
        flash("Join a team first.")
        return redirect(f"/challenge/{challenge_id}")

    flag = request.form.get("flag", "").strip()
    correct = check_password_hash(c["flag_hash"], flag)
    # Do not persist raw submitted flags; retain only correctness and timing metadata.
    conn.execute(
        """INSERT INTO submissions(user_id,team_id,challenge_id,submitted_flag,is_correct)
           VALUES(?,?,?,?,?)""",
        (session["user_id"], team["id"], challenge_id, None, int(correct)),
    )

    if correct:
        cur = conn.execute(
            """INSERT OR IGNORE INTO solves(team_id,challenge_id,points_awarded)
               VALUES(?,?,?)""",
            (team["id"], challenge_id, c["points"]),
        )
        if cur.rowcount == 1:
            flash("Correct flag! Points added.")
        else:
            flash("Your team has already solved this challenge.")
    else:
        flash("Incorrect flag.")
    conn.commit()
    return redirect(f"/challenge/{challenge_id}")


@app.route("/leaderboard/<int:cid>")
@login_required
def leaderboard(cid):
    rows = db().execute(
        """SELECT t.name,
                  COALESCE(SUM(CASE WHEN c.id IS NOT NULL THEN s.points_awarded ELSE 0 END),0) score
           FROM teams t
           LEFT JOIN solves s ON s.team_id=t.id
           LEFT JOIN challenges c ON c.id=s.challenge_id AND c.competition_id=?
           GROUP BY t.id ORDER BY score DESC""",
        (cid,),
    ).fetchall()
    return page(
        """<h1>Leaderboard</h1><table><tr><th>Team</th><th>Score</th></tr>
        {% for r in rows %}<tr><td>{{r.name}}</td><td>{{r.score}}</td></tr>{% endfor %}
        </table>""",
        rows=rows,
    )


@app.route("/team/<int:team_id>")
@login_required
def team_detail(team_id):
    is_member = db().execute(
        "SELECT 1 FROM members WHERE team_id=? AND user_id=?",
        (team_id, session["user_id"]),
    ).fetchone()
    if not is_member:
        abort(403)
    team = db().execute("SELECT * FROM teams WHERE id=?", (team_id,)).fetchone()
    if not team:
        abort(404)
    members = db().execute(
        """SELECT users.username,members.member_role
           FROM members JOIN users ON users.id=members.user_id
           WHERE members.team_id=?""",
        (team_id,),
    ).fetchall()
    return page(
        """<h1>Team: {{team.name}}</h1><ul>
        {% for m in members %}<li>{{m.username}} — {{m.member_role}}</li>{% endfor %}
        </ul><a href="/api/team/{{team.id}}/activity">Activity API</a>""",
        team=team,
        members=members,
    )


@app.route("/team/join", methods=["POST"])
@login_required
def join_team():
    team_id = request.form.get("team_id", type=int)
    code = request.form.get("invite_code", "")
    team = db().execute("SELECT * FROM teams WHERE id=?", (team_id,)).fetchone()
    if not team or not hmac.compare_digest(team["invite_code"], code):
        flash("Invalid invite.")
        return redirect("/dashboard")
    existing = db().execute(
        "SELECT 1 FROM members WHERE user_id=?", (session["user_id"],)
    ).fetchone()
    if existing:
        flash("You are already assigned to a team.")
        return redirect("/dashboard")
    db().execute(
        "INSERT OR IGNORE INTO members(team_id,user_id) VALUES(?,?)",
        (team_id, session["user_id"]),
    )
    db().commit()
    return redirect(f"/team/{team_id}")


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        db().execute(
            "UPDATE users SET email=? WHERE id=?", (email, session["user_id"])
        )
        db().commit()
        flash("Profile updated.")
        return redirect("/profile")
    user = db().execute(
        "SELECT username,email,role FROM users WHERE id=?", (session["user_id"],)
    ).fetchone()
    return page(
        """<h1>Profile</h1><p>Username: {{user.username}}</p>
        <p>Account role: {{user.role}}</p>
        <form method="post">
          <input type="hidden" name="_csrf_token" value="{{csrf_token()}}">
          <label>Email</label><input name="email" type="email" value="{{user.email}}" required>
          <button>Save</button>
        </form>""",
        user=user,
    )


@app.route("/challenge-file/<path:filename>")
@login_required
def challenge_file(filename):
    # A file is downloadable only when attached to a currently published challenge.
    attached = db().execute(
        "SELECT 1 FROM challenges WHERE file_name=? AND is_published=1",
        (filename,),
    ).fetchone()
    if not attached:
        abort(404)
    return send_from_directory(
        app.config["UPLOAD_FOLDER"], filename, as_attachment=True
    )


@app.route("/search")
@login_required
def search():
    query = request.args.get("q", "")
    like_query = f"%{query}%"
    rows = db().execute(
        """SELECT id,title,category,points FROM challenges
           WHERE is_published=1 AND (title LIKE ? OR category LIKE ?)
           ORDER BY id""",
        (like_query, like_query),
    ).fetchall()
    return page(
        """<h1>Search</h1><form method="get">
          <label>Search challenges</label><input name="q" value="{{query}}">
          <button>Search</button></form><ul>
          {% for r in rows %}<li><a href="/challenge/{{r.id}}">{{r.title}}</a></li>{% endfor %}
          </ul>""",
        query=query,
        rows=rows,
    )


@app.route("/manage")
@role_required("admin", "author")
def manage():
    rows = db().execute("SELECT * FROM challenges ORDER BY id").fetchall()
    return page(
        """<h1>Challenge Management</h1><a href="/manage/new">New challenge</a><ul>
        {% for r in rows %}<li>{{r.title}} · {{r.points}} points</li>{% endfor %}
        </ul>""",
        rows=rows,
    )


@app.route("/manage/new", methods=["GET", "POST"])
@role_required("admin", "author")
def new_challenge():
    if request.method == "POST":
        uploaded = request.files.get("file")
        filename = None
        if uploaded and uploaded.filename:
            safe_name = secure_filename(uploaded.filename)
            if not safe_name:
                abort(400, description="Invalid upload filename")
            filename = f"{uuid.uuid4().hex}_{safe_name}"
            destination = os.path.join(app.config["UPLOAD_FOLDER"], filename)
            uploaded.save(destination)

        points = request.form.get("points", 100, type=int)
        if points is None or points < 0:
            abort(400, description="Points must be a non-negative integer")
        flag = request.form.get("flag", "")
        if not flag:
            abort(400, description="A challenge flag is required")

        db().execute(
            """INSERT INTO challenges(
                competition_id,title,category,description,points,flag_hash,hint,file_name,is_published
            ) VALUES(1,?,?,?,?,?,?,?,1)""",
            (
                request.form.get("title", "").strip(),
                request.form.get("category", "").strip(),
                request.form.get("description", ""),
                points,
                generate_password_hash(flag),
                request.form.get("hint", ""),
                filename,
            ),
        )
        db().commit()
        return redirect("/manage")
    return page(
        """<h1>New challenge</h1><form method="post" enctype="multipart/form-data">
          <input type="hidden" name="_csrf_token" value="{{csrf_token()}}">
          <label>Title</label><input name="title" required>
          <label>Category</label><input name="category" required>
          <label>Description</label><textarea name="description"></textarea>
          <label>Points</label><input name="points" type="number" min="0" value="100">
          <label>Flag</label><input name="flag" required>
          <label>Hint</label><textarea name="hint"></textarea>
          <label>Challenge file</label><input name="file" type="file">
          <button>Create</button></form>"""
    )


@app.route("/manage/announcement", methods=["POST"])
@role_required("admin", "author")
def announcement():
    db().execute(
        "INSERT INTO announcements(author_id,title,body) VALUES(?,?,?)",
        (
            session["user_id"],
            request.form.get("title", ""),
            request.form.get("body", ""),
        ),
    )
    db().commit()
    return redirect("/dashboard")


@app.route("/api/me")
@login_required
def api_me():
    user = db().execute(
        "SELECT id,username,email,role FROM users WHERE id=?",
        (session["user_id"],),
    ).fetchone()
    return jsonify(dict(user))


@app.route("/api/challenge/<int:cid>")
@login_required
def api_challenge(cid):
    challenge_row = db().execute(
        """SELECT id,competition_id,title,category,description,points,is_published
           FROM challenges WHERE id=? AND is_published=1""",
        (cid,),
    ).fetchone()
    if not challenge_row:
        abort(404)
    return jsonify(dict(challenge_row))


@app.route("/api/team/<int:tid>/activity")
@login_required
def api_team_activity(tid):
    is_member = db().execute(
        "SELECT 1 FROM members WHERE team_id=? AND user_id=?",
        (tid, session["user_id"]),
    ).fetchone()
    if not is_member:
        abort(403)
    rows = db().execute(
        """SELECT submissions.id,users.username,submissions.is_correct,
                  submissions.submitted_at
           FROM submissions JOIN users ON users.id=submissions.user_id
           WHERE submissions.team_id=? ORDER BY submissions.id DESC""",
        (tid,),
    ).fetchall()
    return jsonify([dict(row) for row in rows])


if __name__ == "__main__":
    with app.app_context():
        setup()
    app.run(host="127.0.0.1", port=5000, debug=False)

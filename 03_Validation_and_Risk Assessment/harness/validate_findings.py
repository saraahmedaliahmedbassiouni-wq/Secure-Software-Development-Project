import importlib.util
import io
import json
import os
import re
import sys
import tempfile
import io


def load_app(target_dir, mode):
    tmp = tempfile.mkdtemp(prefix=f"cr_{mode}_")
    uploads = os.path.join(tmp, "uploads")
    os.makedirs(uploads, exist_ok=True)

    os.environ["SECRET_KEY"] = "validation-harness-secret-key-not-for-production-use-0123456789"
    if mode == "patched":
        os.environ["CYBERRANGE_ADMIN_PASSWORD"] = "Admin_Harness_Password_2026!"
        os.environ["CYBERRANGE_MAYA_PASSWORD"] = "Maya_Harness_Password_2026!"
        os.environ["CYBERRANGE_OMAR_PASSWORD"] = "Omar_Harness_Password_2026!"
        os.environ["CYBERRANGE_SARA_PASSWORD"] = "Sara_Harness_Password_2026!"

    app_path = os.path.join(target_dir, "app.py")
    spec = importlib.util.spec_from_file_location(f"cr_app_{mode}", app_path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)

    app = module.app
    app.config.update(
        TESTING=True,
        DATABASE=os.path.join(tmp, "cyberrange.sqlite"),
        UPLOAD_FOLDER=uploads,
        SECRET_KEY=os.environ["SECRET_KEY"],
        SESSION_COOKIE_SECURE=False,
    )
    with app.app_context():
        module.setup()
    return module, app, tmp


def creds(mode):
    if mode == "original":
        return {"admin": "AdminPass!2026", "maya": "MayaPass!2026",
                "omar": "OmarPass!2026", "sara": "SaraPass!2026"}
    return {"admin": "Admin_Harness_Password_2026!", "maya": "Maya_Harness_Password_2026!",
            "omar": "Omar_Harness_Password_2026!", "sara": "Sara_Harness_Password_2026!"}


def get_csrf(client, path):
    r = client.get(path)
    m = re.search(rb'name="_csrf_token" value="([^"]+)"', r.data)
    return m.group(1).decode() if m else None


def login(client, mode, user):
    pw = creds(mode)[user]
    token = get_csrf(client, "/login")
    data = {"identity": user, "password": pw}
    if token:
        data["_csrf_token"] = token
    return client.post("/login", data=data, follow_redirects=False)


def snippet(data, limit=400):
    if isinstance(data, bytes):
        data = data.decode("utf-8", "replace")
    data = data.replace("\n", " ")
    return (data[:limit] + ("…" if len(data) > limit else "")).strip()


def chk_P2_01_secret(module, app, mode):
    known = "cyberrange-dev-secret-change-me"
    uses_known = app.config["SECRET_KEY"] == known
    return {
        "present": uses_known,
        "request": f"inspect app.config['SECRET_KEY'] == '{known}'",
        "observed": f"configured key {'EQUALS' if uses_known else 'differs from'} the public default",
        "note": "Harness overrides SECRET_KEY; the original build is validated by probe_p2_01_p3_04.py.",
    }


def chk_P2_02_role_escalation(module, app, mode):
    with app.test_client() as c:
        login(c, mode, "maya")
        token = get_csrf(c, "/profile")
        data = {"email": "maya@cyberrange.local", "role": "admin"}
        if token:
            data["_csrf_token"] = token
        c.post("/profile", data=data, follow_redirects=False)
        r = c.get("/manage")
        present = r.status_code == 200
        return {
            "present": present,
            "request": "POST /profile  (email=…&role=admin)  then  GET /manage  as player 'maya'",
            "observed": f"/manage returned HTTP {r.status_code} after the profile POST",
            "note": "200 = player reached admin/author-only management page (privilege gained).",
        }


def chk_P2_03_login_sqli(module, app, mode):
    from werkzeug.security import generate_password_hash
    chosen = "Known_Harness_Password_2026!"
    h = generate_password_hash(chosen)
    payload = f"zzz' UNION SELECT 1,'x','x@x.test','{h}','admin' -- "
    with app.test_client() as c:
        token = get_csrf(c, "/login")
        data = {"identity": payload, "password": chosen}
        if token:
            data["_csrf_token"] = token
        r = c.post("/login", data=data, follow_redirects=False)
        authed = r.status_code == 302 and r.headers.get("Location", "").endswith("/dashboard")
        return {
            "present": authed,
            "request": "POST /login identity=\"zzz' UNION SELECT 1,'x','x@x.test','<hash>','admin' -- \"",
            "observed": f"HTTP {r.status_code} → {r.headers.get('Location','-')}",
            "note": "302→/dashboard with an attacker-chosen UNION row = authentication bypass via SQLi.",
        }


def chk_P2_04_csrf(module, app, mode):
    with app.test_client() as c:
        login(c, mode, "maya")
        r = c.post("/profile", data={"email": "x@x.test"}, follow_redirects=False)
        accepted = r.status_code in (302, 200)
        return {
            "present": accepted,
            "request": "POST /profile with no _csrf_token header or field",
            "observed": f"HTTP {r.status_code}",
            "note": "Accepted (302/200) = no anti-CSRF token enforced. 400 = rejected (fixed).",
        }


def chk_P2_05_demo_creds(module, app, mode):
    with app.test_client() as c:
        r = c.get("/login")
        leaked = b"AdminPass!2026" in r.data
        return {
            "present": leaked,
            "request": "GET /login (unauthenticated)",
            "observed": "login page " + ("CONTAINS" if leaked else "does not contain") + " demo passwords",
            "note": "Password string printed on the public login page.",
        }


def chk_P3_01_ssti(module, app, mode):
    with app.test_client() as c:
        login(c, mode, "maya")
        r = c.get("/search?q={{7*7}}")
        evaluated = b"49" in r.data and b"{{7*7}}" not in r.data
        return {
            "present": evaluated,
            "request": "GET /search?q={{7*7}}",
            "observed": ("response contains 49 (expression evaluated)" if evaluated
                         else "expression returned literally / escaped"),
            "note": "Server-side evaluation of user input = SSTI. Harmless math proof only.",
        }


def chk_P3_02_search_sqli(module, app, mode):
    with app.test_client() as c:
        login(c, mode, "maya")
        r = c.get("/search?q=' OR 1=1 -- ")
        leaked_unpublished = b"Team Spirit" in r.data
        return {
            "present": leaked_unpublished,
            "request": "GET /search?q=' OR 1=1 -- ",
            "observed": ("unpublished 'Team Spirit' present in results" if leaked_unpublished
                         else "only normal matches returned"),
            "note": "Tautology returns rows the search term should not match, incl. unpublished.",
        }


def chk_P3_03_upload_traversal(module, app, mode):
    uploads = app.config["UPLOAD_FOLDER"]
    outside = os.path.join(os.path.dirname(uploads), "upload-poc.txt")

    def upload(c, name, content):
        data = {"title": "Upload-Probe", "category": "Web", "description": "probe",
                "points": "1", "flag": "flag{x}", "hint": "",
                "file": (io.BytesIO(content), name)}
        token = get_csrf(c, "/manage/new")
        if token:
            data["_csrf_token"] = token
        return c.post("/manage/new", data=data, content_type="multipart/form-data")

    with app.test_client() as c:
        login(c, mode, "sara")
        r = upload(c, "../upload-poc.txt", b"harmless proof")
        escaped = os.path.exists(outside)
        big = upload(c, "big.bin", b"0" * (17 * 1024 * 1024))
        return {
            "present": escaped,
            "request": "POST /manage/new as author with filename '../upload-poc.txt', then a 17 MB file",
            "observed": f"HTTP {r.status_code}; file written outside uploads: {escaped}; 17 MB upload: HTTP {big.status_code}",
            "note": "A file outside the upload directory proves the traversal. 413 = size limit enforced.",
        }


def chk_P3_04_download_traversal(module, app, mode):
    with app.test_client() as c:
        login(c, mode, "maya")
        r = c.get("/challenge-file/..%2f..%2fapp.py")
        got_source = b"Flask(__name__)" in r.data and r.status_code == 200
        return {
            "present": got_source,
            "request": "GET /challenge-file/..%2f..%2fapp.py",
            "observed": f"HTTP {r.status_code}; body " + ("contains app.py source" if got_source else "not source"),
            "note": "Returning app.py through the download route = arbitrary file read (read-only proof).",
        }


def chk_P3_05_idor_activity(module, app, mode):
    from werkzeug.security import check_password_hash
    with app.test_client() as c:
        login(c, mode, "maya")
        r = c.get("/api/team/2/activity")
        ok = r.status_code == 200
        exposes_flag = b"submitted_flag" in r.data
        present = ok
        return {
            "present": present,
            "request": "GET /api/team/2/activity  as 'maya' (member of team 1 only)",
            "observed": f"HTTP {r.status_code}; submitted_flag field "
                        + ("present" if exposes_flag else "absent"),
            "note": "200 for a non-member = IDOR. submitted_flag present = answer disclosure.",
        }


def chk_P3_06_api_flaghash(module, app, mode):
    with app.test_client() as c:
        login(c, mode, "maya")
        r = c.get("/api/challenge/1")
        leaks = b"flag_hash" in r.data
        return {
            "present": leaks,
            "request": "GET /api/challenge/1",
            "observed": "JSON " + ("includes flag_hash" if leaks else "omits secret fields"),
            "note": "flag_hash in a player-facing API = offline-guessable answer target.",
        }


def chk_P3_07_unpublished(module, app, mode):
    with app.test_client() as c:
        login(c, mode, "maya")
        r = c.get("/challenge/3")
        visible = r.status_code == 200 and b"Team Spirit" in r.data
        return {
            "present": visible,
            "request": "GET /challenge/3 (seeded is_published=0)",
            "observed": f"HTTP {r.status_code}; unpublished content "
                        + ("visible" if visible else "blocked"),
            "note": "Direct access to a draft challenge by ID.",
        }


def chk_P3_08_double_score(module, app, mode):
    with app.test_client() as c:
        login(c, mode, "maya")
        results = []
        for _ in range(2):
            token = get_csrf(c, "/challenge/1")
            data = {"flag": "flag{cookie_crumbs}"}
            if token:
                data["_csrf_token"] = token
            rr = c.post("/submit/1", data=data, follow_redirects=False)
            results.append(rr.status_code)
        with app.app_context():
            n = module.db().execute(
                "SELECT COUNT(*) FROM solves WHERE challenge_id=1"
            ).fetchone()[0]
        return {
            "present": n > 1,
            "request": "POST /submit/1 flag=flag{cookie_crumbs} (twice)",
            "observed": f"solves rows for challenge 1 = {n} (submit statuses {results})",
            "note": ">1 solve row = points awarded more than once for one challenge.",
        }


def chk_P3_09_stored_xss(module, app, mode):
    payload = "<script>alert(1)</script>"
    with app.test_client() as c:
        login(c, mode, "sara")
        token = get_csrf(c, "/manage/new")
        data = {"title": "XSS-Probe", "category": "Web", "description": payload,
                "points": "100", "flag": "flag{x}", "hint": "h"}
        if token:
            data["_csrf_token"] = token
        c.post("/manage/new", data=data, follow_redirects=False)
        with app.app_context():
            row = module.db().execute(
                "SELECT id FROM challenges WHERE title='XSS-Probe' ORDER BY id DESC LIMIT 1"
            ).fetchone()
        if not row:
            return {"present": False, "request": "create challenge w/ <script> desc",
                    "observed": "challenge not created", "note": ""}
        r = c.get(f"/challenge/{row[0]}")
        raw = payload.encode() in r.data
        return {
            "present": raw,
            "request": "create challenge description '<script>alert(1)</script>', then view it",
            "observed": "page renders script " + ("UNescaped (executes)" if raw else "escaped as text"),
            "note": "Unescaped <script> in a player-viewed page = stored XSS.",
        }


CHECKS = [
    ("P2-01", "Predictable Flask session signing key", chk_P2_01_secret),
    ("P2-02", "Player self-promotion to admin via /profile", chk_P2_02_role_escalation),
    ("P2-03", "SQL injection in login identity lookup", chk_P2_03_login_sqli),
    ("P2-04", "Missing CSRF protection on state-changing routes", chk_P2_04_csrf),
    ("P2-05", "Demo credentials disclosed on login page", chk_P2_05_demo_creds),
    ("P3-01", "Server-side template injection in /search", chk_P3_01_ssti),
    ("P3-02", "SQL injection in challenge search", chk_P3_02_search_sqli),
    ("P3-03", "Path traversal arbitrary file write (upload)", chk_P3_03_upload_traversal),
    ("P3-04", "Path traversal arbitrary file read (download)", chk_P3_04_download_traversal),
    ("P3-05", "IDOR + flag disclosure in team activity API", chk_P3_05_idor_activity),
    ("P3-06", "Challenge API discloses flag_hash", chk_P3_06_api_flaghash),
    ("P3-07", "Unpublished challenges directly accessible", chk_P3_07_unpublished),
    ("P3-08", "Repeated correct submissions double-score", chk_P3_08_double_score),
    ("P3-09", "Stored XSS in challenge content", chk_P3_09_stored_xss),
]


def main():
    target_dir, mode, out = sys.argv[1], sys.argv[2], sys.argv[3]
    module, app, tmp = load_app(target_dir, mode)
    results = []
    for fid, title, fn in CHECKS:
        try:
            res = fn(module, app, mode)
            res.update(id=fid, title=title, error=None)
        except Exception as e:
            res = {"id": fid, "title": title, "present": None,
                   "request": "-", "observed": f"harness error: {e!r}",
                   "note": "", "error": repr(e)}
        results.append(res)
    with open(out, "w") as f:
        json.dump({"mode": mode, "target": target_dir, "results": results}, f, indent=2)
    print(f"[{mode}] wrote {out}: " +
          ", ".join(f"{r['id']}={r['present']}" for r in results))


if __name__ == "__main__":
    main()

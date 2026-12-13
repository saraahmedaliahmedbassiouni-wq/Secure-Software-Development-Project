# CyberRange — Vulnerability Validation & Evidence

**Role:** Person 4 — Vulnerability Validation and Risk Assessment (Testing and Evidence)
**Date:** 2026-12-09
**Target application:** CyberRange CTF Platform (Flask)
**Test stack:** Python 3.11, Flask 3.1.x, Werkzeug 3.1.3
**Method:** each finding was exercised against **two** builds —
the **original vulnerable starter** and the team's **patched** `app.py` — using
Flask's in-process test client (and, where path handling mattered, a real
`werkzeug` server reached over a raw socket). Every run uses a throwaway
SQLite database and the local uploads folder only. No external network, no
third-party systems. All proofs are harmless (arithmetic evaluation,
read-only reads, temporary records).

> Scope & safety: run only on localhost / an isolated teaching VM, exactly as
> the course brief requires. The payloads below are included because the brief
> requires reproduction steps and before/after evidence; they are not to be
> used against any system you do not own.

## 1. Summary of results

| # | ID | Finding | STRIDE | Original | Patched | Verdict |
|---|----|---------|--------|----------|---------|---------|
| 1 | P2-01 | Predictable Flask session signing key | S, EoP | **Exploitable** | Fixed | ✅ Validated |
| 2 | P2-02 | Player self-promotion to admin (`/profile`) | EoP, T | **Exploitable** | Fixed | ✅ Validated |
| 3 | P2-03 | SQL injection in login identity lookup | S, EoP | **Exploitable** | Fixed | ✅ Validated |
| 4 | P2-04 | Missing CSRF protection | T | **Exploitable** | Fixed | ✅ Validated |
| 5 | P2-05 | Demo credentials disclosed on login page | S, EoP | **Exploitable** | Fixed | ✅ Validated |
| 6 | P3-01 | Server-side template injection (`/search`) | ID, EoP | **Exploitable** | Fixed | ✅ Validated |
| 7 | P3-02 | SQL injection in challenge search | ID, T | **Exploitable** | Fixed | ✅ Validated |
| 8 | P3-03 | Path traversal file write (upload) | T, EoP, DoS | **Exploitable** | Fixed | ✅ Validated |
| 9 | P3-04 | Path traversal file read (download) | ID | *Latent* | Fixed + gated | ⚠️ See §3.9 |
| 10 | P3-05 | IDOR + flag disclosure in team activity API | ID | **Exploitable** | Fixed | ✅ Validated |
| 11 | P3-06 | Challenge API discloses `flag_hash` | ID | **Exploitable** | Fixed | ✅ Validated |
| 12 | P3-07 | Unpublished challenges accessible | ID, T | **Exploitable** | Fixed | ✅ Validated |
| 13 | P3-08 | Repeated correct submissions double-score | T | **Exploitable** | Fixed | ✅ Validated |
| 14 | P3-09 | Stored XSS in challenge content | T, ID | **Exploitable** | Fixed | ✅ Validated |

**13 of 14 findings validated** as reproducible on the original and confirmed fixed on
the patched build; **1 (P3-04)** is latent in code but not remotely exploitable on
the shipped Werkzeug version — documented honestly below. The brief requires at
least 5 validated findings; this exceeds it.

**Regression suite:** the patched project's `pytest` suite was executed in this
environment — **15 passed** — independently confirming the team's Windows run.

---

## 2. How to reproduce the evidence

`ORIG` is the untouched vulnerable starter, included here as `original_build/CyberRange_Vulnerable_Starter_Project`; `PATCHED` is the team's fixed project, `../04_Fixes and Regression` (relative to this folder). Run the commands below from `harness/`.

```bash
ORIG=/path/to/original/CyberRange_Vulnerable_Starter_Project
PATCHED="/path/to/CyberRange_Project/04_Fixes and Regression"

python validate_findings.py "$ORIG"    original original.json
python validate_findings.py "$PATCHED" patched  patched.json

python probe_p2_01_p3_04.py "$ORIG" probes.json
python probe_p3_05.py "$ORIG"
python probe_p3_03.py "$ORIG" original
python probe_p3_03.py "$PATCHED" patched

cd "$PATCHED"
export SECRET_KEY="$(python -c 'import secrets;print(secrets.token_hex(32))')"
pytest -q
```

The machine-readable results are in `VALIDATION_EVIDENCE.json`.

---

## 3. Per-finding evidence (before → after)

Each entry records the exact request, what was observed on the **original**
build (proof the vulnerability is real), and what the **patched** build does
instead (proof the fix holds).

### 3.1 P2-01 — Predictable Flask session signing key  *(Critical)*
- **Attacker / preconditions:** unauthenticated; the shipped default
  `SECRET_KEY` (`cyberrange-dev-secret-change-me`) is left in place.
- **Request (original):** forge a cookie
  `serializer.dumps({"user_id": 1})` signed with the known default key, set it
  as the `session` cookie, then `GET /manage` — **without ever logging in**.
- **Observed (original):** app's configured key **equals** the public default;
  `/manage` returned **HTTP 200**. An admin session was minted from a value
  published in source code.
- **Observed (patched):** startup **refuses** to run unless an operator supplies
  a ≥32-char `SECRET_KEY`; the default is gone, so no attacker-known key exists.
- **Screenshots:**
  - Before — forged-cookie script using the known default key, then `/dashboard`
    reached with no login: [10_P2-01 BEFORE SESSION KEY.png](<Screenshots/10_P2-01 BEFORE SESSION KEY.png>), [10_P2-01 BEFORE.png](<Screenshots/10_P2-01 BEFORE.png>)
  - After — same script against the patched key, access denied: [P2-01 AFTER SCRIPT.png](<Screenshots/P2-01 AFTER SCRIPT.png>), [P2-01 AFTER.png](<Screenshots/P2-01 AFTER.png>)

### 3.2 P2-02 — Player self-promotion to admin  *(High)*
- **Attacker / preconditions:** any authenticated player (`maya`).
- **Request (original):** `POST /profile` with `email=…&role=admin`, then
  `GET /manage`.
- **Observed (original):** `/manage` returned **HTTP 200** after the POST — the
  player reached the admin/author-only management page.
- **Observed (patched):** `/profile` updates **email only**; role is read-only.
  `/manage` returns **403** for a player.
- **Screenshots:**
  - Before — profile form with `role` field, then `/manage` = 200: [02_P2-02 BEFORE(1).png](<Screenshots/02_P2-02 BEFORE(1).png>), [02_P2-02 BEFORE(2).png](<Screenshots/02_P2-02 BEFORE(2).png>)
  - After — email-only form, `/manage` = 403: [02_P2-02 AFTER(1).png](<Screenshots/02_P2-02 AFTER(1).png>), [02_P2-02 AFTER(2).png](<Screenshots/02_P2-02 AFTER(2).png>)

### 3.3 P2-03 — SQL injection in login identity lookup  *(High)*
- **Attacker / preconditions:** unauthenticated.
- **Request (original):**
  `POST /login` with
  `identity = zzz' UNION SELECT 1,'x','x@x.test','<locally-generated-hash>','admin' -- `
  and the matching password.
- **Observed (original):** **HTTP 302 → /dashboard** — the injected UNION row
  (with an attacker-chosen password hash) satisfied the login check and
  authenticated as the admin ID.
- **Observed (patched):** parameterised `WHERE username=? OR email=?`; the same
  input is treated as data — login fails, no redirect to dashboard.
- **Screenshots:**
  - Before — locally-generated password hash, then the UNION payload logging in
    as admin: [P2-03 sql injection BEFORE.png](<Screenshots/P2-03 sql injection BEFORE.png>), [P2-03 sql injection BEFORE2.png](<Screenshots/P2-03 sql injection BEFORE2.png>), [P2-03 BEFORE.png](<Screenshots/P2-03 BEFORE.png>)
  - After — same payload rejected: [P2-03 AFTER sql injection.png](<Screenshots/P2-03 AFTER sql injection.png>), [P2-03 AFTER .png](<Screenshots/P2-03 AFTER .png>)

### 3.4 P2-04 — Missing CSRF protection  *(Medium)*
- **Attacker / preconditions:** signed-in victim is lured to an attacker page.
- **Request (original):** `POST /profile` with **no** `_csrf_token`.
- **Observed (original):** **HTTP 302** — accepted with no anti-CSRF token.
- **Observed (patched):** state-changing methods require a per-session token;
  the token-less POST is **rejected with HTTP 400**.
- **Screenshots:**
  - Script — local HTML page auto-submitting a cross-site POST to `/profile`:
    [P2-04 SCRIPT.png](<Screenshots/P2-04 SCRIPT.png>)
  - Before — victim's email changed with no CSRF token: [P2-04 BEFORE.png](<Screenshots/P2-04 BEFORE.png>)
  - After — request rejected, email unchanged: [P2-04 AFTER.png](<Screenshots/P2-04 AFTER.png>)

### 3.5 P2-05 — Demo credentials disclosed on login page  *(Critical)*
- **Attacker / preconditions:** unauthenticated.
- **Request (original):** `GET /login`.
- **Observed (original):** the page body **contains** the demo passwords
  (e.g. `AdminPass!2026`) in plain text.
- **Observed (patched):** no credentials on `/login`; demo accounts are opt-in
  via environment variables only.
- **Screenshots:**
  - Before — demo passwords printed on `/login`: [01_P2-05 BEFORE.png](<Screenshots/01_P2-05 BEFORE.png>)
  - After — no credentials on `/login`: [01_P2-05 AFTER.png](<Screenshots/01_P2-05 AFTER.png>)

### 3.6 P3-01 — Server-side template injection in `/search`  *(High)*
- **Attacker / preconditions:** authenticated player.
- **Request (original):** `GET /search?q={{7*7}}` (harmless math proof).
- **Observed (original):** response contains **`49`** — the input was compiled
  and evaluated as a Jinja template on the server.
- **Observed (patched):** `/search` uses a fixed template with `q` passed as a
  context value; the response shows the literal text, not `49`.
- **Screenshots:**
  - Before — `q={{7*7}}` renders `49`: [05_P3-01 BEFORE.png](<Screenshots/05_P3-01 BEFORE.png>)
  - After — literal `{{7*7}}` shown: [05_P3-01 AFTER.png](<Screenshots/05_P3-01 AFTER.png>)

### 3.7 P3-02 — SQL injection in challenge search  *(Medium)*
- **Attacker / preconditions:** authenticated player.
- **Request (original):** `GET /search?q=' OR 1=1 -- `.
- **Observed (original):** results include the **unpublished** "Team Spirit"
  challenge — the tautology bypassed both the search term and the publication
  filter.
- **Observed (patched):** parameterised `LIKE ?` plus `is_published=1`; the
  injected query returns no unintended rows.
- **Screenshots:**
  - Before — payload `' OR 1=1--` returns the draft "Team Spirit" among results: [09_P3-02 BEFORE.png](<Screenshots/09_P3-02 BEFORE.png>)
  - After — same payload returns no results: [09_P3-02 AFTER.png](<Screenshots/09_P3-02 AFTER.png>)

### 3.8 P3-03 — Path traversal file write (upload)  *(High)*
- **Attacker / preconditions:** authenticated author or admin (`sara`); the
  application process can write to the target path.
- **Request (original):** `POST /manage/new` with a harmless attachment named
  `../upload-poc.txt`, then a second upload of 17 MB.
- **Expected:** files stay inside the upload directory and oversized files are
  rejected.
- **Observed (original):** the file was written **outside** the upload directory,
  and the 17 MB upload was accepted (**HTTP 302**).
- **Observed (patched):** the file stays inside the upload directory under a
  sanitized, UUID-prefixed name; the 17 MB upload is rejected (**HTTP 413**).
- **Regression test:** `test_upload_filename_cannot_escape_upload_directory`.
- **Screenshots:**
  - Before — upload script run, then the project's top folder showing the file
    written outside `instance/uploads`: [P3-03 BEFORE COMMAND.png](<Screenshots/P3-03 BEFORE COMMAND.png>), [P3-03 BEFORE.png](<Screenshots/P3-03 BEFORE.png>), [P3-03_before.png](<Screenshots/P3-03_before.png>)
  - After — same script run, file lands inside `instance/uploads` under a
    sanitized name: [P3-03 AFTER COMMAND.png](<Screenshots/P3-03 AFTER COMMAND.png>), [P3-03 AFTER.png](<Screenshots/P3-03 AFTER.png>)

### 3.9 P3-04 — Path traversal file read  *(latent — see nuance)*  *(Medium)*
This is the one finding that does **not** reproduce over HTTP on the shipped
stack, and the honest result matters for risk scoring.
- **Code-level fact:** the original route builds `os.path.join(UPLOAD_FOLDER,
  filename)` and `send_file`s it with no containment check. A unit test confirms
  the join escapes the uploads directory: `../../app.py → /app.py`,
  `../secret.txt → /tmp/secret.txt` (both `inside_uploads=False`). The code is
  genuinely unsafe.
- **HTTP reproduction:** every traversal shape tested against a live Werkzeug
  3.1.3 server — raw `../../`, `%2e%2e/`, `..%2f..%2f`, double-encoding,
  `....//` — returned **HTTP 404**. Werkzeug's routing normalises/strips the
  `..` segments *before* they reach the vulnerable view.
- **Verdict:** latent code weakness, **not remotely exploitable on this
  framework version**; could become exploitable under an older/mis-configured
  server or a different file-serving layer. Scored Medium severity / **Low
  likelihood** accordingly (see risk assessment).
- **Observed (patched):** the route additionally requires the file to be
  attached to a published challenge and uses `send_from_directory`
  (safe path handling) — defence in depth regardless of the routing layer.
- **Screenshots:**
  - Before — `/challenge-file/../../app.py` returns 404 on the original build:
    [P3-04_before.png](<Screenshots/P3-04_before.png>)
  - After — same request returns 404 on the patched build: [P3-04 AFTER.png](<Screenshots/P3-04 AFTER.png>)

### 3.10 P3-05 — IDOR + flag disclosure in team activity API  *(High)*
- **Attacker / preconditions:** authenticated player who is **not** a member of
  the target team.
- **Request (original):** as `maya` (team 1), `GET /api/team/2/activity`. To show
  the disclosure, `omar` (team 2) first submitted a flag guess.
- **Observed (original):** **HTTP 200**, and the JSON leaked team 2's row
  including the raw `submitted_flag` value `flag{omar-secret-guess}` and
  `omar`'s username — a rival team's answers are readable by changing one
  integer in the URL.
- **Observed (patched):** membership is checked first (**403** for a non-member),
  and the response no longer includes submitted-flag text.
- **Screenshots:**
  - Before — JSON of team 2 readable by a non-member, incl. `submitted_flag`: [03_P3-05 BEFORE.png](<Screenshots/03_P3-05 BEFORE.png>)
  - After — 403 Forbidden: [03_P3-05 AFTER.png](<Screenshots/03_P3-05 AFTER.png>)

### 3.11 P3-06 — Challenge API discloses `flag_hash`  *(Medium)*
- **Request (original):** `GET /api/challenge/1`.
- **Observed (original):** JSON **includes `flag_hash`** (and other internal
  fields) — an offline-guessable target for the correct answer.
- **Observed (patched):** an explicit allow-list of public columns is returned;
  `flag_hash`, hint and file internals are omitted.
- **Screenshots:**
  - Before — `flag_hash` present in API JSON: [07_P3-06 BEFORE.png](<Screenshots/07_P3-06 BEFORE.png>)
  - After — public fields only: [07_P3-06 AFTER.png](<Screenshots/07_P3-06 AFTER.png>)

### 3.12 P3-07 — Unpublished challenges accessible  *(Medium)*
- **Request (original):** `GET /challenge/3` (seeded `is_published=0`).
- **Observed (original):** **HTTP 200** showing the draft "Team Spirit" content
  and hint.
- **Observed (patched):** detail, listing, API, download and submit all require
  `is_published=1`; draft content is not served to players.
- **Screenshots:**
  - Before — draft challenge 3 served (200): [08_P3-07 BEFORE.png](<Screenshots/08_P3-07 BEFORE.png>)
  - After — 404 Not Found: [08_P3-07 AFTER.png](<Screenshots/08_P3-07 AFTER.png>)

### 3.13 P3-08 — Repeated correct submissions double-score  *(Medium)*
- **Request (original):** `POST /submit/1` with `flag{cookie_crumbs}` **twice**.
- **Observed (original):** the `solves` table held **2 rows** for challenge 1 —
  points counted twice for one challenge.
- **Observed (patched):** a unique `(team_id, challenge_id)` index plus
  `INSERT OR IGNORE`; a second correct submission adds no row and the user is
  told the team already solved it.
- **Screenshots:**
  - Before — leaderboard shows 200 after two correct submissions: [06_P3-08 BEFORE.png](<Screenshots/06_P3-08 BEFORE.png>)
  - After — leaderboard stays at 100: [06_P3-08 AFTER.png](<Screenshots/06_P3-08 AFTER.png>)

### 3.14 P3-09 — Stored XSS in challenge content  *(High)*
- **Attacker / preconditions:** an author account (`sara`); players later view
  the content.
- **Request (original):** create a challenge whose description is
  `<script>alert(1)</script>`, then view the challenge page.
- **Observed (original):** the page renders the `<script>` **unescaped** — it
  executes in any viewer's browser.
- **Observed (patched):** Jinja autoescaping is retained (the `|safe` filter was
  removed); the script is shown as inert text, and a restrictive CSP is added as
  defence in depth.
- **Screenshots:**
  - Before — `alert(1)` executes on challenge 5: [04_P3-09 BEFORE.png](<Screenshots/04_P3-09 BEFORE.png>)
  - After — script shown as inert text: [04_P3-09 AFTER.png](<Screenshots/04_P3-09 AFTER.png>)

---

## 4. Notes on method and honesty

- **Before/after is real, not asserted.** Each row was produced by running the
  same request against both builds in the same session type; the "Patched"
  column is the observed behaviour of the submitted fix, not a claim.
- **No overstatement.** P3-01 is proven only as server-side expression
  evaluation / config disclosure, not RCE. P3-04 is reported as latent, not a
  working remote exploit on this stack.
- **Reproducibility plus screenshots.** The proofs are code-driven, so a
  reviewer can re-run the harness and obtain the same verdicts. Browser
  screenshots (before/after, captured manually on `127.0.0.1:5000`) are
  provided in `Screenshots/` for all 14 findings, listed in section 5.

---

## 5. Screenshot index

| ID | Before | After |
|----|--------|-------|
| P2-01 | `10_P2-01 BEFORE SESSION KEY.png`, `10_P2-01 BEFORE.png` | `P2-01 AFTER SCRIPT.png`, `P2-01 AFTER.png` |
| P2-03 | `P2-03 sql injection BEFORE.png`, `P2-03 sql injection BEFORE2.png`, `P2-03 BEFORE.png` | `P2-03 AFTER sql injection.png`, `P2-03 AFTER .png` |
| P2-04 | `P2-04 SCRIPT.png`, `P2-04 BEFORE.png` | `P2-04 AFTER.png` |
| P2-05 | `01_P2-05 BEFORE.png` | `01_P2-05 AFTER.png` |
| P2-02 | `02_P2-02 BEFORE(1).png`, `02_P2-02 BEFORE(2).png` | `02_P2-02 AFTER(1).png`, `02_P2-02 AFTER(2).png` |
| P3-05 | `03_P3-05 BEFORE.png` | `03_P3-05 AFTER.png` |
| P3-09 | `04_P3-09 BEFORE.png` | `04_P3-09 AFTER.png` |
| P3-01 | `05_P3-01 BEFORE.png` | `05_P3-01 AFTER.png` |
| P3-08 | `06_P3-08 BEFORE.png` | `06_P3-08 AFTER.png` |
| P3-06 | `07_P3-06 BEFORE.png` | `07_P3-06 AFTER.png` |
| P3-07 | `08_P3-07 BEFORE.png` | `08_P3-07 AFTER.png` |
| P3-02 | `09_P3-02 BEFORE.png` | `09_P3-02 AFTER.png` |
| P3-03 | `P3-03 BEFORE COMMAND.png`, `P3-03 BEFORE.png`, `P3-03_before.png` | `P3-03 AFTER COMMAND.png`, `P3-03 AFTER.png` |
| P3-04 | `P3-04_before.png` | `P3-04 AFTER.png` |

Notes:
- The manual P3-05 screenshot used the test flag text `omar-secret`; the harness
  used `flag{omar-secret-guess}`. Both are throwaway values and prove the same leak.
- Screenshots were taken manually in a browser against the local build, so values
  such as timestamps differ from the harness output. The verdicts are identical.

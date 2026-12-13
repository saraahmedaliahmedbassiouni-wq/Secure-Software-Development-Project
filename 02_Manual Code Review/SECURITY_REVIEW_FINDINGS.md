# CyberRange - Manual Code Review Findings

**Scope:** Person 2 (authentication, registration, sessions and authorization) and Person 3 (challenge submission, file handling, search, APIs and related business logic).

**Review basis:** the supplied `CyberRange_Vulnerable_Starter_Project/app.py`, `README.md`, `requirements.txt`, tests and GitHub Actions workflow. The original vulnerable line references below refer to the uploaded starter version, before remediation. The current line references refer to the patched `app.py` in `04_Fixes and Regression`.

**Validation status:** every finding was confirmed by source-code inspection and then exercised at runtime against both the original vulnerable starter and the patched application. 13 of 14 findings were reproduced on the original build and confirmed fixed on the patched build; P3-04 is present in the code but not remotely exploitable on the shipped Werkzeug version, and is documented as latent. The regression suite (15 tests) passes. Before/after evidence, reproduction steps and screenshots are in `../03_Validation_and_Risk Assessment/VALIDATION_EVIDENCE.md`.

## Findings summary

| ID | Owner | Finding | Severity | STRIDE | Runtime validation (see VALIDATION_EVIDENCE.md) |
|---|---|---|---|---|---|
| P2-01 | Person 2 | Predictable Flask session signing key | Critical | Spoofing, Elevation of Privilege | Validated (§3.1) |
| P2-02 | Person 2 | Player can promote their own account to admin | High | Elevation of Privilege, Tampering | Validated (§3.2) |
| P2-03 | Person 2 | SQL injection in login identity lookup | High | Spoofing, Elevation of Privilege | Validated (§3.3) |
| P2-04 | Person 2 | Missing CSRF protection on state-changing routes | Medium | Tampering | Validated (§3.4) |
| P2-05 | Person 2 | Published demo credentials provide known accounts | Critical | Spoofing, Elevation of Privilege | Validated (§3.5) |
| P3-01 | Person 3 | Server-side template injection through dynamic page construction | High | Information Disclosure, Elevation of Privilege | Validated (§3.6) |
| P3-02 | Person 3 | SQL injection in challenge search | Medium | Information Disclosure, Tampering | Validated (§3.7) |
| P3-03 | Person 3 | Challenge upload allows path traversal and arbitrary file overwrite | High | Tampering, Elevation of Privilege | Validated (§3.8) |
| P3-04 | Person 3 | Challenge download allows path traversal and arbitrary file read | Medium | Information Disclosure | Latent in code, not remotely exploitable (§3.9) |
| P3-05 | Person 3 | Team activity API has an IDOR and exposes submitted flag values | High | Information Disclosure | Validated (§3.10) |
| P3-06 | Person 3 | Challenge API discloses flag hashes and internal fields | Medium | Information Disclosure | Validated (§3.11) |
| P3-07 | Person 3 | Unpublished challenges are accessible directly | Medium | Information Disclosure, Tampering | Validated (§3.12) |
| P3-08 | Person 3 | Repeated correct submissions award points repeatedly | Medium | Tampering | Validated (§3.13) |
| P3-09 | Person 3 | Stored XSS in challenge descriptions and announcements | High | Tampering, Information Disclosure | Validated (§3.14) |

The project asks for at least 8 findings overall; this review documents 14. The course notes/syllabus were not included, so it is not possible to certify which issues were not directly covered in class. Strong candidates for the team's “not directly covered” requirement are P3-01, P3-05, P3-06, P3-07 and P3-08. Compare these with the actual lecture topics before claiming the four required novel findings.

---

# Person 2 - Manual Code Review Part 1

## P2-01 - Predictable Flask session signing key

**Affected location:** `app.py`, original line 7 (`SECRET_KEY` configuration). Patched location: `app.py:27-43`.

**Attacker role and preconditions:** unauthenticated remote user who can reach the application; the supplied default secret has not been replaced.

**Reproduction steps (original starter, localhost only):**

1. Start the original vulnerable project with its supplied configuration.
2. In a local Python shell in that project, create a Flask session cookie using the app's own session serializer and the known default key:

   ```python
   from app import app
   serializer = app.session_interface.get_signing_serializer(app)
   forged_cookie = serializer.dumps({"user_id": 1, "role": "admin"})
   print(forged_cookie)
   ```

3. Set the returned value as the browser's `session` cookie and request `/manage`.

**Expected behavior:** a client must not be able to construct a valid authenticated session without a secret known only to the server.

**Actual behavior:** the fallback key is a fixed literal in source code. Flask's signed-cookie session can therefore be forged by anyone who knows that value. The seeded database places the admin account at ID 1, and `role_required` trusts the signed `user_id` before checking that user's database role.

**Impact and affected assets:** authentication integrity, administrator-only challenge management, competition configuration and other privileged functions. A forged session can impersonate an existing privileged user.

**STRIDE:** Spoofing; Elevation of Privilege.

**Severity rationale:** Critical when the application is reachable and the supplied fallback remains active. The signing key is public and session forgery does not require valid account credentials.

**Remediation implemented:** startup now fails unless `SECRET_KEY` is explicitly provided by the operator; the predictable fallback was removed. The README explains how to generate a random key. The app also no longer stores the role in the client session as an authorization source.

**Before/after evidence:** before, the original line 7 contains `cyberrange-dev-secret-change-me`. After, `app.py:27-43` requires a configured secret and raises a clear startup error if absent. Regression test: `test_secret_key_has_no_known_development_fallback`.

## P2-02 - A player can promote their own account to administrator

**Affected location:** `POST /profile`, original lines 238-245. Patched location: `app.py:587-610`.

**Attacker role and preconditions:** any authenticated player account.

**Reproduction steps (original starter):**

1. Log in as the demo player `maya`.
2. Send a POST request to `/profile` with `email=maya@cyberrange.local&role=admin`.
3. Open `/manage`.

**Expected behavior:** users may update permitted profile fields, but only a trusted administrator workflow may change an account's role.

**Actual behavior:** the route reads the arbitrary `role` form value and writes it directly into the current user's database record. The role decorator then reads that new value from the database, so the promotion takes effect immediately.

**Impact and affected assets:** account roles, challenge creation, challenge publication and administrative functions. A normal player can obtain author/admin permissions without approval.

**STRIDE:** Elevation of Privilege; Tampering.

**Severity rationale:** High. The attack requires only an ordinary account and a single request; no administrator interaction is required.

**Remediation implemented:** `/profile` now accepts and updates only the email field. The role is displayed as read-only text; changing it requires a separate privileged workflow that is not exposed to players.

**Before/after evidence:** before, original lines 239-240 update `users.role` using the submitted form value. After, `app.py:590-596` updates only `email`. Regression test: `test_profile_cannot_promote_player_to_admin`.

## P2-03 - SQL injection in login identity lookup

**Affected location:** `POST /login`, original lines 139-147, especially line 142. Patched location: `app.py:373-392`.

**Attacker role and preconditions:** unauthenticated user who can reach the login form.

**Reproduction steps (original starter, localhost only):**

1. In a local Python shell, generate a password hash for a password you choose:

   ```python
   from werkzeug.security import generate_password_hash
   print(generate_password_hash("Known_Test_Password_2026!"))
   ```

2. Use the resulting hash in an identity value shaped like this, replacing `HASH_HERE` with the generated hash:

   ```text
   no-such-user' UNION SELECT 1,'attacker','attacker@example.test','HASH_HERE','admin' -- 
   ```

3. Submit that as the `identity` value and `Known_Test_Password_2026!` as the password.
4. On the original seeded database, request `/manage` after the redirect.

**Expected behavior:** identity input is treated only as data and cannot change the SQL query's structure or selected user record.

**Actual behavior:** the original route interpolates `identity` into SQL using string formatting. A crafted UNION row can supply a password hash chosen by the attacker; the subsequent password-hash check can then pass for a row using the seeded administrator ID.

**Impact and affected assets:** login integrity, account identity and privileged administration.

**STRIDE:** Spoofing; Elevation of Privilege.

**Severity rationale:** High. The input is unauthenticated and can be crafted to alter the returned row while satisfying the application's password-hash check.

**Remediation implemented:** login now uses `WHERE username=? OR email=?` with bound parameters. The session is cleared before the authenticated user ID is stored.

**Before/after evidence:** before, original line 142 uses `%` interpolation. After, `app.py:378-381` binds both values as query parameters. Regression test: `test_login_identity_is_not_sql_injection`.

## P2-04 - Missing CSRF protection on state-changing routes

**Affected locations:** original POST routes `/register`, `/login`, `/submit/<id>`, `/team/join`, `/profile`, `/manage/new` and `/manage/announcement`; original `/logout` is a state-changing GET. Patched locations: `app.py:77-87`, `app.py:315-323`, and hidden token fields in each POST form.

**Attacker role and preconditions:** attacker can cause a signed-in user to visit an attacker-controlled page; the victim has an active session in the target app.

**Reproduction steps (original starter, browser/local lab):**

1. Log in to the original app as a test user.
2. From a second local origin or an attacker-controlled test page, submit an HTML form to a state-changing route such as `/profile` or `/team/join` using the victim's browser.
3. Observe whether the request is processed without any per-session anti-CSRF value.

**Expected behavior:** state-changing requests require a secret anti-CSRF value tied to the user's session. Logout should also use POST rather than a link-triggered GET.

**Actual behavior:** the original forms and routes have no CSRF token validation. The logout action uses GET and changes session state.

**Impact and affected assets:** profile data, team membership, challenge submissions, author content and authenticated session state can be changed through a victim's browser.

**STRIDE:** Tampering.

**Severity rationale:** Medium. Exploitation depends on a signed-in victim and browser cookie behavior, but no server-side request token is required in the original code.

**Remediation implemented:** a per-session random token is generated and checked on POST/PUT/PATCH/DELETE requests. HTML forms include the hidden field; JSON clients can use the `X-CSRF-Token` header. Logout is now POST and clears the session.

**Before/after evidence:** before, the original forms contain no hidden token and `/logout` accepts GET. After, `app.py:315-323` performs constant-time token comparison; the layout and POST forms include `_csrf_token`. Regression test: `test_state_changing_request_requires_csrf_token`.

## P2-05 - Published demo credentials provide known accounts

**Affected locations:** original `setup()` lines 63-72; original `/login` page line 151; starter README demo-account table. Patched locations: `app.py` demo seeding in `setup()` and `app.py:388-392`; revised `README.md` optional demo-account section.

**Attacker role and preconditions:** unauthenticated user who can access the login page or source repository; the original demo accounts are still present.

**Reproduction steps (original starter):**

1. Open `/login` without authenticating.
2. Read the displayed demo usernames and passwords.
3. Log in using `admin` and the displayed admin password, then request `/manage`.

**Expected behavior:** privileged credentials must never be published in an application page or committed as fixed production defaults. Bootstrap credentials should be operator-supplied and unique.

**Actual behavior:** the original login page publishes all demo passwords, and `setup()` creates those same fixed-password accounts in an empty database.

**Impact and affected assets:** administrator identity, challenge management and competition integrity.

**STRIDE:** Spoofing; Elevation of Privilege.

**Severity rationale:** Critical if the starter is deployed without removing the demo accounts. An attacker does not need a vulnerability exploit or victim interaction; the login page itself discloses the credentials.

**Remediation implemented:** fixed demo passwords were removed. Demo identities are created only when the operator explicitly supplies individual `CYBERRANGE_*_PASSWORD` environment variables. Passwords must be at least 12 characters. Credentials are no longer shown on `/login` or hard-coded in the revised README.

**Before/after evidence:** before, original `setup()` and login page contain fixed credentials. After, revised `setup()` reads opt-in environment variables; `app.py:388-392` contains no credential list. Regression test: `test_login_page_does_not_disclose_demo_passwords`.

**Important migration note:** delete the old local `instance/cyberrange.sqlite` database before the first run of the patched version, or separately remove the old seeded demo accounts. Changing the source does not retroactively remove accounts already stored in an existing SQLite database.

---

# Person 3 - Manual Code Review Part 2

## P3-01 - Server-side template injection through dynamic page construction

**Affected locations:** original `page()` lines 28-29 and string-built pages such as `/search` lines 260-261; patched locations: `app.py:71-75` and static-template `/search` at `app.py:628-647`.

**Attacker role and preconditions:** authenticated user who can submit a search query. Similar unsafe construction also affected database-backed content rendered through dynamically assembled page strings.

**Reproduction steps (original starter):**

1. Log in with a normal account.
2. Request `/search?q=%7B%7B7*7%7D%7D` (equivalent to `q={{7*7}}`).
3. Inspect the search form's value. A second safe proof is to submit a Jinja expression referencing `config['SECRET_KEY']` and check whether the configured value appears in the response.

**Expected behavior:** user-controlled search text and stored content are rendered as values and HTML-escaped; they are never compiled as Jinja template source.

**Actual behavior:** `search()` concatenates the raw query into an HTML string, then `page()` passes that string to `render_template_string`. Jinja evaluates template expressions supplied by the user on the server.

**Impact and affected assets:** server-side configuration and secret values, rendered content and potentially the server-side template context. Do not claim remote code execution unless a separate, safe local test demonstrates it; this review confirms the unsafe evaluation pattern and the configuration-disclosure path.

**STRIDE:** Information Disclosure; Elevation of Privilege (if the exposed configuration enables session forgery).

**Severity rationale:** High. Attacker-controlled template expressions execute in the server's Jinja context and can disclose application configuration. RCE is not asserted.

**Remediation implemented:** `page()` is used only with fixed, developer-authored template strings. Dynamic data is passed separately as template context. The search route now uses a static template and passes `query` and `rows` as values.

**Before/after evidence:** before, original `page()` compiles its `body` argument and `/search` inserts `q` into that source. After, `app.py:71-75` documents the trusted-template contract and `app.py:639-647` uses fixed markup with `query=query`. Regression test: `test_search_input_is_not_evaluated_as_a_jinja_template`.

## P3-02 - SQL injection in challenge search

**Affected location:** `GET /search`, original lines 257-259. Patched location: `app.py:628-638`.

**Attacker role and preconditions:** authenticated player.

**Reproduction steps (original starter):**

1. Log in as `maya`.
2. Request `/search?q=%27%20OR%201%3D1%20--%20` (the query value is `' OR 1=1 -- `).
3. Observe that the search condition becomes true and returns challenge rows that do not match the supplied search term, including unpublished rows.

**Expected behavior:** the query string is treated as a literal search value, and results are limited to published challenges.

**Actual behavior:** the original route builds SQL with an f-string containing `q`, allowing the user to change the WHERE expression.

**Impact and affected assets:** challenge metadata and publication boundaries; depending on the crafted query, the attacker can alter the result set and disclose data selected by the query.

**STRIDE:** Information Disclosure; Tampering.

**Severity rationale:** Medium. The route requires authentication, and the demonstrated impact is unauthorized query manipulation/data disclosure rather than arbitrary database command execution.

**Remediation implemented:** parameterized `LIKE ?` expressions are used, and the search query filters to `is_published=1`.

**Before/after evidence:** before, original lines 258-259 use an f-string. After, `app.py:633-638` binds two parameters. Regression test: `test_search_query_is_parameterized`.

## P3-03 - Challenge upload allows path traversal and arbitrary file overwrite

**Affected location:** `POST /manage/new`, original lines 274-277. Patched location: `app.py:662-674`.

**Attacker role and preconditions:** authenticated author or administrator; the application process has write access to the target path.

**Reproduction steps (original starter, harmless proof only):**

1. Log in as the seeded author `sara`.
2. Submit a new challenge with a small harmless file whose multipart filename is `../../upload-poc.txt`.
3. Check the project directory above `instance/uploads` for `upload-poc.txt`. Do not overwrite application source files during testing.

**Expected behavior:** uploaded files remain inside the designated upload directory, receive server-generated names and are subject to size limits.

**Actual behavior:** the original route trusts `f.filename` and joins it directly to the upload directory. A filename containing parent-directory components can write outside that directory. There is also no upload-size limit.

**Impact and affected assets:** application source/configuration files and filesystem integrity. Depending on permissions and deployment/restart behavior, overwriting executable application files can lead to application compromise. Large uploads can also consume disk space.

**STRIDE:** Tampering; Elevation of Privilege; Denial of Service (unbounded size).

**Severity rationale:** High. An author account can potentially write to any path writable by the application process, not only the intended uploads folder.

**Remediation implemented:** uploaded names are normalized with `secure_filename`, stored with a random UUID prefix, saved only under the configured upload directory, and limited by `MAX_CONTENT_LENGTH` (16 MB).

**Before/after evidence:** before, original line 277 saves to `os.path.join(UPLOAD_FOLDER, f.filename)`. After, `app.py:669-674` sanitizes and randomizes the filename. Regression test: `test_upload_filename_cannot_escape_upload_directory`.

## P3-04 - Challenge download allows path traversal and arbitrary file read

**Affected location:** `GET /challenge-file/<path:filename>`, original lines 247-252. Patched location: `app.py:613-625`.

**Attacker role and preconditions:** any authenticated user; the target file must be readable by the application process. Use a client that preserves dot segments when testing.

**Reproduction steps (original starter, localhost only):**

1. Log in as any demo player.
2. Send a request such as `curl --path-as-is -b cookies.txt http://127.0.0.1:5000/challenge-file/../../app.py` (or an encoded equivalent supported by the local server).
3. Check whether the response contains the Python source instead of a challenge attachment.

**Expected behavior:** only files attached to published challenges and contained within the upload directory are downloadable.

**Actual behavior:** the original route joins the user-supplied path to the upload directory and calls `send_file` without checking that the resolved path remains inside the directory or belongs to a published challenge.

**Impact and affected assets:** application source, configuration files and other files readable by the service account.

**STRIDE:** Information Disclosure.

**Severity rationale:** Medium. The code has an unsafe path construction and the potential impact could be high, but the issue did not reproduce over HTTP on the shipped Werkzeug 3.1.3 stack. The demonstrated likelihood on this stack is low, so the overall severity is Medium and the finding is retained as latent defence-in-depth.

**Remediation implemented:** the route first checks that the exact filename is attached to a published challenge, then uses Flask/Werkzeug `send_from_directory`, which performs safe path handling.

**Before/after evidence:** before, original lines 250-252 use `os.path.join` and `send_file`. After, `app.py:617-625` checks the published attachment and uses `send_from_directory`. Regression test: `test_download_endpoint_rejects_path_traversal`.

## P3-05 - Team activity API has an IDOR and exposes submitted flag values

**Affected location:** `GET /api/team/<tid>/activity`, original lines 310-316. Related team detail route: original lines 218-224. Patched location: `app.py:751-767`.

**Attacker role and preconditions:** authenticated player who is not a member of the target team.

**Reproduction steps (original starter):**

1. Log in as `maya`, who belongs to team 1 in the seeded database.
2. Request `/api/team/2/activity`.
3. Inspect the JSON response for other players' usernames, submission status, timestamps and `submitted_flag` values. Compare with `/api/team/1/activity`.

**Expected behavior:** access to team-specific activity is limited to members of that team or another explicitly authorized competition role. Raw submitted flag contents should not be returned by an activity API.

**Actual behavior:** the original API checks only that the requester is logged in. It accepts any team ID and returns activity rows including raw submitted flags.

**Impact and affected assets:** competitor submissions, challenge answers, team activity and competition integrity. A player can inspect another team's correct submissions and reuse its answers.

**STRIDE:** Information Disclosure.

**Severity rationale:** High. Any authenticated player can access other teams' records by changing an integer in the URL; the response includes sensitive submitted text.

**Remediation implemented:** the API now checks membership before returning activity and returns only submission ID, username, correctness and timestamp. Raw submitted flags are no longer stored by the submission route.

**Before/after evidence:** before, original lines 313-315 query by `team_id` without a membership check and include `submitted_flag`. After, `app.py:754-767` checks membership and selects no submitted value. Regression test: `test_team_activity_is_limited_to_team_members_and_hides_flag_values`.

## P3-06 - Challenge API discloses flag hashes and internal challenge fields

**Affected location:** `GET /api/challenge/<cid>`, original lines 303-308. Patched location: `app.py:738-748`.

**Attacker role and preconditions:** any authenticated player.

**Reproduction steps (original starter):**

1. Log in as `maya`.
2. Request `/api/challenge/1`.
3. Inspect the JSON fields. The original `SELECT *` response includes `flag_hash`, `hint`, `file_name` and publication metadata.

**Expected behavior:** public challenge APIs return only fields needed by players. Stored answer hashes and internal challenge data remain server-side.

**Actual behavior:** the original API serializes the entire database row, including the password hash of the correct flag. Hashes may be subject to offline guessing, especially when competition flags follow predictable formats.

**Impact and affected assets:** answer confidentiality and challenge integrity. A guessed or recovered flag can be submitted by an attacker without solving the challenge.

**STRIDE:** Information Disclosure.

**Severity rationale:** Medium. The endpoint requires authentication and the hash is not plaintext, but it provides a reusable offline target and discloses internal fields.

**Remediation implemented:** the API selects an explicit allowlist of public columns and returns 404 for non-published challenges. `flag_hash`, hint and file internals are omitted.

**Before/after evidence:** before, original line 306 uses `SELECT *` and line 308 serializes the full row. After, `app.py:741-748` selects only public fields. Regression test: `test_challenge_api_does_not_disclose_secret_fields`.

## P3-07 - Unpublished challenges are accessible through direct routes

**Affected locations:** original `/competition/<cid>` lines 169-178, `/challenge/<id>` lines 180-189 and `/submit/<id>` lines 191-208. Patched locations: `app.py:430-470` and `app.py:473-514`.

**Attacker role and preconditions:** authenticated player who knows or guesses a challenge ID.

**Reproduction steps (original starter):**

1. Log in as `maya`.
2. Open `/competition/1`; inspect the list for `Team Spirit`, which is seeded with `is_published=0`.
3. Request `/challenge/3` directly and inspect its description and hint.
4. Optionally submit the hidden challenge's flag if known; the original submission route also does not check publication status.

**Expected behavior:** unpublished challenges are visible only to authorized authors/admins, and ordinary players cannot view or submit them.

**Actual behavior:** the competition list selects every challenge, and the detail/submission routes fetch by ID without checking `is_published`.

**Impact and affected assets:** draft challenge content, hints, answer confidentiality and competition schedule/integrity.

**STRIDE:** Information Disclosure; Tampering.

**Severity rationale:** Medium. An authenticated player can disclose content that an author intended to keep unpublished by guessing or enumerating IDs.

**Remediation implemented:** competition listing, challenge detail, challenge API, file download and submission queries require `is_published=1`.

**Before/after evidence:** before, original `SELECT * FROM challenges WHERE id=?` and competition query have no publication predicate. After, `app.py:438` and `app.py:457` require publication; the submission and API routes do as well. Regression test: `test_unpublished_challenge_is_not_accessible`.

## P3-08 - Repeated correct submissions award points repeatedly

**Affected location:** `POST /submit/<challenge_id>`, original lines 198-205. Patched location: `app.py:492-513`, plus the unique index created in `setup()`.

**Attacker role and preconditions:** authenticated member of a team who knows a correct flag.

**Reproduction steps (original starter):**

1. Log in as `maya` (team 1).
2. Submit `flag{cookie_crumbs}` to `/submit/1` twice.
3. Open `/leaderboard/1` or inspect the `solves` table. The original code inserts a new solve row on every correct attempt.

**Expected behavior:** one team receives points at most once for a given challenge, even if members submit simultaneously.

**Actual behavior:** every correct POST inserts another row into `solves`; the schema has no unique constraint and the route has no prior-solve check. Repeated requests, including concurrent requests, can inflate the score.

**Impact and affected assets:** leaderboard accuracy, competition fairness and scoring integrity.

**STRIDE:** Tampering.

**Severity rationale:** Medium. It requires a valid team account and a known flag, but the integrity impact is direct and repeatable.

**Remediation implemented:** a unique index enforces one `(team_id, challenge_id)` solve. Existing duplicates are deduplicated during setup. The handler uses `INSERT OR IGNORE` and reports when the team has already solved the challenge.

**Before/after evidence:** before, original lines 203-204 insert unconditionally. After, `app.py:502-510` uses the uniqueness rule and checks `rowcount`. Regression test: `test_correct_flag_awards_points_only_once`.

## P3-09 - Stored XSS in challenge descriptions and announcements

**Affected locations:** original `/challenge/<id>` line 186 uses `c.description|safe`; original dashboard lines 164-167 concatenate announcement data into HTML before passing it to the template renderer. Patched locations: `app.py:411-430`, `app.py:450-470`, and `app.py:713-725`.

**Attacker role and preconditions:** an author account (or administrator) that can create challenge content or announcements; players later view the affected page.

**Reproduction steps (original starter, localhost only):**

1. Log in as `sara`.
2. Create a challenge with description `<script>alert(document.domain)</script>`.
3. Log in as a player and open the challenge page.
4. Repeat with an announcement body if testing the dashboard rendering path.

**Expected behavior:** challenge and announcement content is displayed as text unless the application deliberately supports a reviewed/sanitized markup format.

**Actual behavior:** the original challenge template marks the description safe, and dynamically concatenated announcement HTML is rendered without normal variable autoescaping. Attacker-controlled script markup can execute in a player's browser under the CyberRange origin.

**Impact and affected assets:** authenticated user sessions, player actions, challenge submissions and any data accessible to the victim's browser session.

**STRIDE:** Tampering; Information Disclosure.

**Severity rationale:** High where author content is viewed by many players. Exploitation requires an author-level account or compromise of one, but execution occurs in every player's browser that views the content.

**Remediation implemented:** route templates are fixed strings with user content passed as normal context variables; Jinja autoescaping is retained. The explicit `|safe` filter was removed. A restrictive Content Security Policy is also added as defense in depth.

**Before/after evidence:** before, original challenge line 186 uses `|safe`. After, the challenge template renders `{{c.description}}` without `safe`; dashboard announcements are also rendered from context in a static template. Regression test: `test_challenge_description_is_html_escaped`.

---

## Code-review notes and limitations

1. The original application also stores submitted flags in plaintext. The patched submission handler stores `NULL` in the legacy `submitted_flag` column, and the activity API no longer exposes it. If an existing database contains old plaintext attempts, delete or securely migrate those records; changing the route does not scrub historical rows.
2. The original default accounts and demo credentials may already exist in `instance/cyberrange.sqlite`. Reset that local database before testing the patched seed behavior. Do not place production credentials in the repository or upload them in a report.
3. P2-04 CSRF requires a browser reproduction with a victim session; a normal test-client POST alone is not proof of cross-origin exploitability. The regression test verifies that the patched server rejects missing tokens.
4. P3-03 and P3-04 should be tested only with harmless proof files and files inside the isolated lab. Do not overwrite source/configuration or read host secrets as part of the demo.
5. Severity is an initial product-security assessment, not a formal CVSS calculation. Adjust it if the deployment architecture, network exposure, role trust model or course rubric establishes different conditions.

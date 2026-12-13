# Security Review - Manual Validation and Submission Checklist

> **Status update (2026-12-12):** the included Windows test log records 15 passing regression tests. The validation report documents 13 findings reproduced on the original build and confirmed fixed on the patched build; P3-04 is latent and did not reproduce over HTTP on the shipped Werkzeug version. See `../03_Validation_and_Risk Assessment/VALIDATION_EVIDENCE.md`. This checklist distinguishes evidence already included from actions that still require the team's own GitHub repository.

This checklist separates work already prepared in the project from actions that a team member must perform in the local lab or GitHub repository.

## A. Run the patched application and regression tests

The supplied `../04_Fixes and Regression/pytest-results.txt` records **15 passed** on Windows. The root-level CI workflow now installs the root `requirements.txt` and runs all root-level tests. To reproduce locally from the repository root, use:

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

Set a secret key before running tests/application.

**PowerShell:**

```powershell
$env:SECRET_KEY = (python -c "import secrets; print(secrets.token_hex(32))")
pytest -v
```

**Linux/macOS:**

```bash
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
pytest -v
```

The regression tests set isolated demo passwords for their test database. They do not require real team credentials. The included test log is historical evidence; the newly corrected GitHub Actions workflow still needs a real PR run.

## B. Reproduce and capture evidence against the original vulnerable version

Use a fresh copy of the original `sswdproject.zip` starter application, not the patched code. Keep it bound to localhost. Its original demo users were:

| Account | Username | Original starter password | Role |
|---|---|---|---|
| Administrator | `admin` | `AdminPass!2026` | admin |
| Player | `maya` | `MayaPass!2026` | player |
| Player | `omar` | `OmarPass!2026` | player |
| Author | `sara` | `SaraPass!2026` | author |

The evidence package already contains before/after screenshots and a machine-readable validation record for 13 reproduced findings, exceeding the assignment minimum of five. The following table describes the recorded checks; only repeat them if a reviewer requests a live demonstration:

| Finding | Local validation | Evidence to save |
|---|---|---|
| P2-01 | Sign a session cookie with the known default key and access `/manage` | Script output and successful response; redact cookie value in report |
| P2-02 | As `maya`, POST `role=admin` to `/profile`, then open `/manage` | Before: `/manage` is accessible after the profile POST |
| P2-03 | Use the UNION-based identity payload described in the finding, with a password hash generated locally | Request body with hash redacted and resulting authenticated admin page |
| P3-01 | Search with `{{7*7}}` and then a Jinja expression reading `config['SECRET_KEY']` | Search response showing evaluated value; redact the key |
| P3-02 | Search using `' OR 1=1 -- ` | Response containing unrelated and unpublished challenges |
| P3-03 | As `sara`, upload harmless `../../upload-poc.txt` | Multipart request and proof file appearing outside uploads; then delete it |
| P3-04 | Use `curl --path-as-is` to request `../../app.py` through `/challenge-file/` | HTTP response showing source returned; do not access unrelated host files |
| P3-05 | As `maya`, request `/api/team/2/activity` | JSON showing another team's activity and submitted flag values; redact values |
| P3-06 | Request `/api/challenge/1` | JSON showing the `flag_hash` field |
| P3-07 | Request `/challenge/3` and `/competition/1` | Response showing unpublished `Team Spirit` content |
| P3-08 | Submit `flag{cookie_crumbs}` twice | Two solve rows or doubled score in the original database |
| P3-09 | As `sara`, save a challenge description containing a harmless script alert | Browser screenshot showing script execution on the player page |

The UNION-based login test, session-cookie forgery, template injection and file path checks should be performed only in the isolated starter environment. Avoid publishing live cookies, password hashes or secret values in the final report.

## C. Demonstrate the fixes in the patched version

Run `pytest -v` and save the complete terminal output. At minimum, the following regression tests should pass:

- `test_secret_key_has_no_known_development_fallback`
- `test_profile_cannot_promote_player_to_admin`
- `test_login_identity_is_not_sql_injection`
- `test_state_changing_request_requires_csrf_token`
- `test_search_query_is_parameterized`
- `test_search_input_is_not_evaluated_as_a_jinja_template`
- `test_challenge_api_does_not_disclose_secret_fields`
- `test_unpublished_challenge_is_not_accessible`
- `test_team_activity_is_limited_to_team_members_and_hides_flag_values`
- `test_upload_filename_cannot_escape_upload_directory`
- `test_download_endpoint_rejects_path_traversal`
- `test_correct_flag_awards_points_only_once`
- `test_challenge_description_is_html_escaped`

The before/after evidence files for the listed issues are already included in `../03_Validation_and_Risk Assessment/Screenshots/`. For a live demonstration, use these pairs:

1. Player `/manage` access before/after the profile-role POST.
2. `GET /api/team/2/activity` as a team-1 player: original data exposure versus patched 403.
3. `GET /api/challenge/1`: original secret fields versus patched allowlisted JSON.
4. `/challenge/3`: original unpublished content versus patched 404.
5. Challenge description with `<script>`: original execution versus patched escaped text.
6. Repeated correct flag submissions: original duplicate score versus one solve in the patched version.

## D. Git and GitHub actions still requiring a team member

The uploaded ZIP contains no `.git` directory, commit history, remote URL, GitHub Issues or Pull Requests. Therefore this review cannot truthfully create PRs, comments or issue records in your team's existing repository.

On the team's actual GitHub repository, create separate branches and one Issue/PR per finding or per logically grouped fix. A practical split is:

- Person 2: `fix/person-2-auth-session-csrf`
- Person 3: `fix/person-3-search-template-files`
- Person 3: `fix/person-3-api-challenge-access`
- Person 3: `fix/person-3-scoring-xss`

Use the finding IDs in branch names, commit subjects, Issue titles and PR descriptions. Example commit subjects:

```text
fix(P2-01): require an operator-provided session secret
fix(P2-02): prevent self-service role changes
fix(P3-05): restrict team activity to team members
fix(P3-08): enforce one solve per team and challenge
```

For each Issue/PR:

1. Include the finding ID, affected route, attacker preconditions, impact and reproduction evidence.
2. Link the regression test by name.
3. Include before-and-after screenshots or request/response captures.
4. Ask a second team member to review the code and tests; record at least one substantive review comment and its resolution.
5. Merge only after CI passes and the reviewer approves.

The authoritative workflow is at the repository root: `.github/workflows/tests.yml`. It installs the root `requirements.txt` and runs all tests from the root on pushes and pull requests.

## E. Remaining team/manual work

- Confirm which findings count as “not directly covered in class” against the actual lecture material; do not claim the four-out-of-class requirement is complete until the team has checked the lecture notes.
- Run the corrected root-level GitHub Actions workflow on a real pull request and save the run URL plus the uploaded Markdown/JSON agent report. This ZIP cannot contain a genuine run result because it has no Git history or GitHub execution record.
- Create the actual GitHub Issues, Pull Requests, review comments and merges in the team's repository. A branch/PR plan is included as `GIT_BRANCH_PLAN.md`, but it is a plan, not proof that those actions occurred.
- Before any local patched-app demo, use a fresh test database and a strong local `SECRET_KEY`; do not reuse a development database containing demo credentials or old submission data.
- The instructor asks that every member understand the whole implementation, security assessment and remediation process. Prepare to explain at least the flow, preconditions, impact and fix for each assigned finding.

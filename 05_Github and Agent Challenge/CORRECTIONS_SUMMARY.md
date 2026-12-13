# Corrections made to this ZIP

- Preserved the original five deliverable folders, PDFs, editable `.tm7`, CSV, screenshots, validation data, patch, and test log.
- Preserved the DFD's A3 placement on Account & Session Management. The DFD asset table correctly describes A3 as a signed session cookie; it is not assigned to the SQLite database.
- Added a repository-root `app.py`, `requirements.txt`, `tests/`, `security_agent/`, `security_reports/`, and `.github/workflows/` so GitHub Actions and the documented commands resolve from the repository root.
- Corrected the test workflow to install the root requirements file and run all regression and agent unit tests.
- Corrected the PR security workflow to install Bandit, Semgrep and pip-audit, run the agent on changed PR lines, and upload Markdown/JSON reports.
- Updated the agent to use nearby source context for its preliminary validation classification. The agent remains advisory and requires human review.
- Corrected P3-04 severity to Medium consistently and clarified that it is latent on the shipped Werkzeug version.
- Corrected the risk assessment and manual checklist to state 13 findings were reproduced and one is latent, rather than claiming all 14 were reproduced.
- Added `GIT_BRANCH_PLAN.md` because the risk assessment references it. It is a plan, not proof of actual GitHub activity.

## Checks performed while preparing this ZIP

- Security-agent unit tests: 19 passed.
- Python compile check: passed for the root app, tests and agent package.
- Workflow YAML files parsed successfully.
- The full Flask regression suite could not be rerun in this environment because Flask/Werkzeug were not installed and package downloads were unavailable. The ZIP retains the team's existing Windows test log showing 15 regression tests passed.

## Still requires the team

- Add this project to the actual GitHub repository and open a pull request so both workflows run.
- Record the real Actions run URL and download the generated `security-review-report` artifact. No fake report or fabricated GitHub run was added.
- Create real Issues, branches, PRs, review comments and merge records as required by the assignment.
- Confirm at least four findings are not directly covered in class against the lecture material.
- Add human-approved false-positive entries only if a reviewer actually approves a specific finding; the registry is intentionally empty.

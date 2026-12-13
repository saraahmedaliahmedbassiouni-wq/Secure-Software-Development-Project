# CyberRange — Security Review Agent (Implementation Prepared; Live PR Run Pending)

Owner: Person 6 (GitHub Actions, agent challenge and integration)

## Objective

The agent analyzes GitHub pull requests for the CyberRange Flask application. It helps reviewers identify,
validate and prioritize security issues. Humans review and approve every change.

## How each requirement is met

| Requirement | Where it is implemented |
|---|---|
| Review only changed files and lines | `/security_agent/cli.py`: `parse_unified_diff`, `git_changed_lines`, `build_report` (findings outside changed lines are excluded and counted) |
| Run at least two scanners | `/security_agent/scanners.py`: Bandit and Semgrep on Python, `pip-audit` on requirements |
| Normalize and correlate duplicates | `scanners.py` returns one shared finding format; `cli.py`: `correlate` merges findings on the same file and line |
| Validate with code context; separate actionable from false positives | `/security_agent/cli.py`: `validate_in_context` examines the flagged line and nearby source lines (placeholders in SQL, asserts in tests, config-driven values) and `classify_with_reason` records why. Findings get `actionable`, `likely_false_positive` or `approved_false_positive`, each with a `validation_reason` |
| Map to STRIDE and explain | `/security_agent/stride.py`: `map_stride` returns categories and a reason |
| Severity and confidence with evidence | Each finding carries scanner severity, confidence, rule ids, evidence text and code context |
| False-positive record, human-approved and scoped | `/security_agent/false_positives.json`. An entry is honored only with `approved_by`, `path`, `rule` and `reason`; an optional `line` narrows it further. Each entry covers one file and one rule |
| Graceful scanner failure, report what was not scanned | `scanners.py` returns `not_installed`, `error`, `timeout` or `skipped` statuses; `cli.py` lists them under "Not scanned" |
| Markdown and JSON reports | `/security_reports/security-review.md` and `/security_reports/security-review.json`, written by `cli.py`. See `/security_reports/README.md` |
| GitHub Actions on PR events, artifact upload | `/.github/workflows/security-review.yml` at repository root (on non-draft `pull_request`, uploads `security-review-report`) |
| Human approval, no automatic code changes | The agent only writes to `security_reports/`. It has no commit, push or merge code |

## Report contents

Each finding includes: ID and title, file and line, severity and confidence, STRIDE mapping and reasoning,
potential impact, evidence, code context, recommended remediation (from a fixed table in `stride.py`, which
the reviewer confirms), human review status and validation status.

## Design

1. `git diff --unified=0 base...head` gives the changed line numbers.
2. Scanners run on changed files only. Each scanner's status is recorded whether it succeeds or fails.
3. Results outside changed lines are dropped and counted.
4. Results on the same file and line are merged.
5. Each merged finding is checked against the approved false-positive registry, and then labelled.
6. Each finding is mapped to STRIDE.
7. The reports are written. Nothing else in the repository is changed.

## Limitations

- Scanner output is advisory. Reviewers validate every finding manually.
- Semgrep needs internet access to download rules and is run in GitHub Actions. It is not run on Windows.
- The STRIDE map is a fixed table. Unmatched findings are marked `Unclassified`.
- Only lines changed in the PR are reviewed.
- Severity and confidence come from the scanners, not from the agent.
- The code-context check examines the flagged line and nearby lines, but it does not trace data across functions or prove exploitability.

## Results

**Pending real GitHub run — do not mark complete until a PR workflow has run.** From the first GitHub Actions run on a pull request, record: the run link, the scanner status
table, the number of changed files, the findings, the false positives approved (with approver), and the
artifact name. Do not record a result that was not produced by a run.


## Repository layout correction

The runnable Python package, tests, `app.py`, `requirements.txt`, and authoritative workflows are now placed at the repository root so the documented commands and GitHub Actions runner paths resolve. The original numbered deliverable folders are preserved for traceability.

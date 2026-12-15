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

First real run of the agent on a pull request.

- Pull request: #7 (`feat/person-6-security-review-agent` into `main`)
- Workflow run: https://github.com/saraahmedaliahmedbassiouni-wq/Secure-Software-Development-Project/actions/runs/49157332936 (result: success)
- Head commit reviewed: `5fad698`
- Changed files: 16 (10 not scanned: workflow, Markdown, JSON and text files)
- Raw scanner results: 6, all on changed lines (0 excluded)
- Artifact: `security-review-report` (`security-review.md` and `security-review.json`)

### Scanner status

| Scanner | Status | Detail |
|---|---|---|
| Bandit | ran | 6 raw results |
| Semgrep | ran | 0 raw results |
| pip-audit | skipped | no changed requirements file |

### Findings

The 6 raw Bandit results were merged into 5 findings (B607 and B603 on the same line became SR-002). All are low severity.

| ID | Location | Rule | Agent STRIDE mapping | Human review |
|---|---|---|---|---|
| SR-001 | `security_agent/cli.py:11` | B404 import of `subprocess` | Unclassified | false positive, approved by Sara Ahmed |
| SR-002 | `security_agent/cli.py:40` | B607, B603 `subprocess.run` with `git` | Tampering, Information Disclosure | false positive, approved by Sara Ahmed |
| SR-003 | `security_agent/scanners.py:9` | B404 import of `subprocess` | Unclassified | false positive, approved by Sara Ahmed |
| SR-004 | `security_agent/scanners.py:30` | B603 `subprocess.run` | Unclassified | false positive, approved by Sara Ahmed |
| SR-005 | `security_agent/stride.py:49` | B105 possible hard-coded password | Spoofing, Information Disclosure | false positive, approved by Sara Ahmed |

### Approved false positives

All five findings were reviewed by Sara Ahmed and recorded in `security_agent/false_positives.json`. Each entry is scoped to one file, one rule and one line, so it cannot hide any other finding.

| Finding | File:line (current `main`) | Rule | Reason |
|---|---|---|---|
| SR-001 | `security_agent/cli.py:6` | B404 | Import only; the call is covered by SR-002. |
| SR-002 | `security_agent/cli.py:34` | B603, B607 | `git diff` with a fixed argument list, `shell=False`; refs come from the workflow; `git` is provided by the runner. |
| SR-003 | `security_agent/scanners.py:4` | B404 | Import only; the call is covered by SR-004. |
| SR-004 | `security_agent/scanners.py:25` | B603 | Scanner commands built in the module, `shell=False`, with a timeout; no untrusted input. |
| SR-005 | `security_agent/stride.py:49` | B105 | A remediation help sentence containing the word "secret", not a credential. |

Line numbers differ from the first run because comments were later removed from `cli.py` and `scanners.py`; the flagged code is unchanged.

### Observations

- SR-005 matched a remediation help sentence that contains the word "secret", not a credential.
- SR-002 was mapped to path-related STRIDE categories because of the rule name, although the call runs `git diff` with a fixed argument list.
- Three findings are `Unclassified`, which shows the limit of the fixed STRIDE table described above.

## Repository layout correction

The runnable Python package, tests, `app.py`, `requirements.txt`, and authoritative workflows are now placed at the repository root so the documented commands and GitHub Actions runner paths resolve. The original numbered deliverable folders are preserved for traceability.

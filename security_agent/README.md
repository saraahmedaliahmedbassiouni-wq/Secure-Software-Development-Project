# CyberRange Security Review Agent

An AI-assisted helper that reviews the **changed lines of a pull request** for security problems.
It gives reviewers a short, explained list to check. It does not replace human review.

## What it does

1. Reads the pull request diff (`git diff --unified=0 base...head`) to find the files and line numbers that changed.
2. Runs the scanners on the changed Python files and on a changed `requirements*.txt`:
   Bandit and Semgrep (code), and pip-audit (dependencies).
3. Drops results on lines the pull request did not change, and counts them.
4. Normalizes the results into one format and merges findings on the same file and line.
5. Checks each finding against the flagged line and nearby source lines and labels it `actionable`,
   `likely_false_positive` or `approved_false_positive`, with the reason.
6. Maps each finding to STRIDE categories, with the reasoning, and adds impact and a suggested fix.
7. Writes `security-review.md` and `security-review.json` to the repository-root `security_reports/`.

It never edits, commits, pushes or merges code. It only writes to the output folder.

## Setup

```bash
pip install bandit semgrep pip-audit
```

Python 3.10 or newer. Semgrep downloads its rules (`p/python`), so it needs internet access.
Semgrep does not run on Windows; it runs in GitHub Actions on Ubuntu.

## Running it

In GitHub: nothing to do. `/.github/workflows/security-review.yml` runs on every non-draft pull request
(opened, updated or reopened) and uploads the reports as the **security-review-report** artifact.
The same report is added to the run summary.

Locally, from the repository root:

```bash
python -m security_agent --base origin/main --head HEAD --out security_reports
```

Options: `--base` (required), `--head` (default `HEAD`), `--out` (default `security_reports`),
`--repo` (default `.`), `--semgrep-config` (default `p/python`).

## How a reviewer uses the report

1. Open the pull request, then **Actions → Security review agent → security-review-report** (or the run summary).
2. Read **Scanner status** and **Not scanned** first. They say what was not checked.
3. Go through the findings. Each shows the file and line, severity, confidence, STRIDE category and reasoning,
   evidence, impact, a suggested fix, and the code around it.
4. Decide for each one: fix it, or record it as a false positive (below). Fix by changing the code in the pull request.
5. Approve the pull request only when every finding is handled. The agent has no say in approval.

## Validation labels

| Label | Meaning |
|---|---|
| `actionable` | Nothing in the code suggests a false alarm. Check and fix. |
| `likely_false_positive` | The code context suggests a false alarm (for example a query that uses `?` placeholders, or an assert in a test). Still listed, with the reason. A human must confirm. |
| `approved_false_positive` | A named human approved it in `false_positives.json`. |

## False-positive record

`/security_agent/false_positives.json` is a list. An entry is used only if **all** of these are set:

```json
{
  "path": "app.py",
  "rule": "B608",
  "line": 120,
  "approved_by": "Name of the human reviewer",
  "reason": "Why this is not a real problem"
}
```

`path`, `rule`, `approved_by` and `reason` are required. `line` is optional and narrows the entry to one line.
An entry matches one file and one rule only, so it can never hide a different rule or file. Entries missing
any required field are ignored. Add entries in a pull request so a second person sees them. The supplied registry is intentionally empty because no real human approval was recorded in the ZIP; do not invent an approver.

## Reading the report

Severity and confidence come from the scanners. STRIDE mapping uses the fixed table in `stride.py`;
anything that does not match is marked `Unclassified` for a human to decide.
Each finding has a human review status: `pending`, or `approved as false positive`.

## Limitations

- Scanner output is advisory. Every finding needs a human check.
- Only Python files and `requirements*.txt` are scanned. Other changed files appear under **Not scanned**.
- Only lines changed in the pull request are reported. An existing problem on an unchanged line is not shown.
- The code-context check examines nearby source lines, but it cannot follow data across functions or prove exploitability by itself.
- The STRIDE table and the suggested fixes are fixed text, not generated per finding.
- If a scanner is missing, fails or times out (600 seconds), the review continues and the report says so.
- Results depend on the scanners' rules. A clean report does not mean the change is secure.

## Tests

```bash
pytest -v tests/test_security_agent.py
```

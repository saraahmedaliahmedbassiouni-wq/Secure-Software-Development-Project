"""Review only the lines changed between a base and head commit.

Usage (from the repository root):
    python -m security_agent --base origin/main --head HEAD --out security_reports
"""
import argparse
import datetime
import json
import os
import re
import subprocess
import sys

from . import scanners
from .stride import map_stride, remediation_for

FP_REGISTRY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "false_positives.json")
RANK = {"low": 1, "medium": 2, "high": 3}


def parse_unified_diff(text):
    """Return {repo-relative path: set of changed line numbers on the new side}."""
    changed, current = {}, None
    for line in text.splitlines():
        if line.startswith("+++ "):
            path = line[4:].strip()
            current = None if path == "/dev/null" else (path[2:] if path.startswith("b/") else path)
            if current:
                changed.setdefault(current, set())
        elif line.startswith("@@") and current:
            match = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if match:
                start = int(match.group(1))
                count = int(match.group(2)) if match.group(2) is not None else 1
                changed[current].update(range(start, start + count))
    return changed


def git_changed_lines(base, head):
    proc = subprocess.run(
        ["git", "diff", "--unified=0", "--no-color", f"{base}...{head}"],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        raise SystemExit(f"git diff failed: {proc.stderr.strip()}")
    return parse_unified_diff(proc.stdout)


def load_approved_false_positives(path=FP_REGISTRY):
    """Only entries a human approved AND scoped are honored.

    An entry needs `approved_by` (a named person), `path`, `rule` and a written
    `reason`. An optional `line` narrows the scope further. Anything less is ignored,
    so a vague or unsigned entry can never hide a finding.
    """
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as fh:
        entries = json.load(fh)
    required = ("approved_by", "path", "rule", "reason")
    return [e for e in entries if all(str(e.get(k, "")).strip() for k in required)]


def snippet(path, line, radius=2):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return ""
    lo, hi = max(0, line - 1 - radius), min(len(lines), line + radius)
    return "\n".join(f"{i + 1}: {lines[i]}" for i in range(lo, hi))


def source_line(path, line):
    """The exact source line a scanner flagged ('' if the file cannot be read)."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return ""
    return lines[line - 1] if 1 <= line <= len(lines) else ""


UNSAFE_SQL_BUILD = re.compile(r"""\bf["']|\.format\(|["']\s*%\s*[\(\w]|["']\s*\+|\+\s*["']""")
ENV_LOOKUP = re.compile(r"os\.environ|os\.getenv|getenv\(|app\.config")


def validate_in_context(finding, line_text=""):
    """Look at the flagged line and decide whether it is likely a false positive.

    Returns (status, reason). Status is `actionable` or `likely_false_positive`.
    The reason always says what in the code led to the decision so a reviewer can
    check it. Nothing here suppresses a finding: a likely false positive is still
    listed, and only a human-approved registry entry can mark it as approved.
    """
    rule = str(finding.get("rule", "")).upper()
    path = str(finding.get("file", "")).replace("\\", "/")
    in_tests = path.startswith("tests/") or "/tests/" in path or os.path.basename(path).startswith("test_")

    if in_tests and rule in ("B101", "B105", "B106", "B107", "B311"):
        return "likely_false_positive", f"{rule} is raised in test code, which is not deployed."
    if rule.startswith("B608") and "?" in line_text and not UNSAFE_SQL_BUILD.search(line_text):
        return "likely_false_positive", "The query uses ? placeholders and the line does not build SQL from strings."
    if rule in ("B105", "B106", "B107") and (ENV_LOOKUP.search(line_text) or re.search(r"=\s*(\"\"|'')\s*$", line_text)):
        return "likely_false_positive", "The value is read from configuration or is empty, not a hard-coded secret."
    if rule.startswith("B201") and ENV_LOOKUP.search(line_text) and "debug=True" not in line_text.replace(" ", ""):
        return "likely_false_positive", "Debug mode is driven by configuration, not forced on."
    if finding.get("confidence") == "low" and finding.get("severity") == "low":
        return "likely_false_positive", "The scanner rates both severity and confidence as low and the code gave no reason to raise them."
    return "actionable", "No code-context reason to dismiss it; a reviewer should confirm."


def classify_with_reason(finding, approved, line_text=""):
    """Return (status, reason, registry entry or None)."""
    for entry in approved:
        if entry.get("path") != finding["file"] or entry.get("rule") != finding["rule"]:
            continue
        if "line" in entry and finding.get("line") is not None and int(entry["line"]) != int(finding["line"]):
            continue
        return "approved_false_positive", f"Approved by {entry['approved_by']}: {entry['reason']}", entry
    status, reason = validate_in_context(finding, line_text)
    return status, reason, None


def classify(finding, approved):
    """Return (validation status, matching registry entry or None)."""
    status, _, entry = classify_with_reason(finding, approved, "")
    return status, entry


def correlate(findings):
    """Merge findings that point at the same file and line into one entry."""
    groups = {}
    for f in findings:
        g = groups.setdefault((f["file"], f["line"]), {
            "file": f["file"], "line": f["line"], "sources": [], "rules": [],
            "titles": [], "messages": [], "severity": "low", "confidence": "low",
        })
        for key, value in (("sources", f["scanner"]), ("rules", f["rule"]), ("titles", f["title"])):
            if value not in g[key]:
                g[key].append(value)
        if f["message"] and f["message"] not in g["messages"]:
            g["messages"].append(f["message"])
        if RANK.get(f["severity"], 1) > RANK[g["severity"]]:
            g["severity"] = f["severity"]
        if RANK.get(f["confidence"], 1) > RANK[g["confidence"]]:
            g["confidence"] = f["confidence"]
    return sorted(groups.values(), key=lambda g: (g["file"], g["line"]))


def build_report(base, head, changed, statuses, raw, approved):
    in_scope = [f for f in raw if f["line"] in changed.get(f["file"], set())]
    outside = len(raw) - len(in_scope)
    findings = []
    for idx, g in enumerate(correlate(in_scope), start=1):
        status, validation_reason, entry = classify_with_reason(
            {"file": g["file"], "line": g["line"], "rule": g["rules"][0], "severity": g["severity"],
             "confidence": g["confidence"]}, approved, snippet(g["file"], g["line"]))
        categories, reason = map_stride({"rule": g["rules"][0], "title": g["titles"][0],
                                         "message": " ".join(g["messages"])})
        finding_for_mapping = {"rule": g["rules"][0], "title": g["titles"][0], "message": " ".join(g["messages"])}
        findings.append({
            "id": f"SR-{idx:03d}",
            "title": g["titles"][0],
            "file": g["file"],
            "line": g["line"],
            "sources": g["sources"],
            "rules": g["rules"],
            "severity": g["severity"],
            "confidence": g["confidence"],
            "validation_status": status,
            "validation_reason": validation_reason,
            "stride": categories,
            "stride_reasoning": reason,
            "impact": reason,
            "remediation": remediation_for(finding_for_mapping),
            "evidence": " ".join(g["messages"])[:500],
            "code_context": snippet(g["file"], g["line"]),
            "approved_false_positive_by": entry["approved_by"] if entry else None,
            "human_review_status": "approved as false positive" if entry else "pending",
        })
    not_scanned = [p for p in changed if not (p.endswith(".py") or re.search(r"requirements.*\.txt$", p))]
    not_scanned += [f"{s.name}: {s.status} ({s.detail})" for s in statuses if s.status != "ran"]
    return {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "base": base,
        "head": head,
        "files_changed": sorted(changed),
        "scanner_status": [s.to_dict() for s in statuses],
        "raw_results": len(raw),
        "raw_outside_changed_lines": outside,
        "findings": findings,
        "not_scanned": not_scanned,
        "notes": ["Agent output is advisory. A human reviewer must confirm every finding before action.",
                  "The agent does not modify, commit or merge code."],
    }


def to_markdown(report):
    lines = [
        "# Security Review Agent Report",
        "",
        f"- Base: `{report['base']}`  Head: `{report['head']}`  Generated: {report['generated_at']}",
        f"- Changed files: {len(report['files_changed'])}  Raw scanner results: {report['raw_results']} "
        f"({report['raw_outside_changed_lines']} outside changed lines, excluded)",
        "",
        "## Scanner status",
        "",
        "| Scanner | Status | Detail |",
        "|---|---|---|",
    ]
    lines += [f"| {s['name']} | {s['status']} | {s['detail']} |" for s in report["scanner_status"]]
    lines += ["", "## Not scanned", ""]
    lines += [f"- {item}" for item in report["not_scanned"]] or ["- Nothing skipped."]
    lines += ["", "## Findings", ""]
    if not report["findings"]:
        lines.append("No findings on changed lines.")
    for f in report["findings"]:
        lines += [
            f"### {f['id']}: {f['title']}",
            "",
            f"- File and line: `{f['file']}:{f['line']}`",
            f"- Severity: {f['severity']}  Confidence: {f['confidence']}  Validation: {f['validation_status']}",
            f"- Why: {f['validation_reason']}",
            f"- STRIDE: {', '.join(f['stride'])} (reasoning: {f['stride_reasoning']})",
            f"- Sources: {', '.join(f['sources'])}  Rules: {', '.join(f['rules'])}",
            f"- Potential impact: {f['impact']}",
            f"- Evidence: {f['evidence']}",
            f"- Recommended remediation: {f['remediation']}",
            f"- Human review: {f['human_review_status']}",
            "",
            "```python",
            f["code_context"],
            "```",
            "",
        ]
    lines += ["", "## Notes", ""] + [f"- {n}" for n in report["notes"]] + [""]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="security_agent", description=__doc__.split("\n")[0])
    parser.add_argument("--base", required=True, help="base commit or branch, e.g. origin/main")
    parser.add_argument("--head", default="HEAD", help="head commit of the PR")
    parser.add_argument("--out", default="security_reports", help="output folder")
    parser.add_argument("--repo", default=".", help="repository root")
    parser.add_argument("--semgrep-config", default="p/python")
    args = parser.parse_args(argv)

    os.chdir(args.repo)
    changed = git_changed_lines(args.base, args.head)
    py_files = sorted(p for p in changed if p.endswith(".py") and os.path.exists(p))
    req_files = sorted(p for p in changed if re.search(r"requirements.*\.txt$", p) and os.path.exists(p))

    raw, statuses = [], []
    for findings, status in (
        scanners.run_bandit(py_files),
        scanners.run_semgrep(py_files, args.semgrep_config),
    ):
        raw += findings
        statuses.append(status)
    if not req_files:
        statuses.append(scanners.ScanStatus("pip-audit", "skipped", "no changed requirements file"))
    for req in req_files:
        findings, status = scanners.run_pip_audit(req)
        raw += findings
        statuses.append(status)

    report = build_report(args.base, args.head, changed, statuses, raw, load_approved_false_positives())
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "security-review.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    with open(os.path.join(args.out, "security-review.md"), "w", encoding="utf-8") as fh:
        fh.write(to_markdown(report))

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(to_markdown(report))
    print(f"Reviewed {len(changed)} changed files; {len(report['findings'])} findings on changed lines.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

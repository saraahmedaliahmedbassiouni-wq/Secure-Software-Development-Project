"""Scanner adapters. Each returns (raw_findings, ScanStatus).

A missing, failing or timed-out scanner never stops the review: it is recorded
in the report's scanner status list and in "not scanned" so reviewers know
what was not covered.
"""
import json
import shutil
import subprocess
from dataclasses import asdict, dataclass

TIMEOUT_SECONDS = 600


@dataclass
class ScanStatus:
    name: str
    status: str  # ran | skipped | not_installed | error | timeout
    detail: str = ""

    def to_dict(self):
        return asdict(self)


def _normalize_path(path):
    return path[2:] if path.startswith("./") else path


def _run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT_SECONDS)


def run_bandit(py_files):
    if not py_files:
        return [], ScanStatus("bandit", "skipped", "no changed Python files")
    if not shutil.which("bandit"):
        return [], ScanStatus("bandit", "not_installed", "bandit is not on PATH")
    try:
        proc = _run(["bandit", "-q", "-f", "json", "-r", *py_files])
    except subprocess.TimeoutExpired:
        return [], ScanStatus("bandit", "timeout", f"exceeded {TIMEOUT_SECONDS}s")
    except OSError as exc:
        return [], ScanStatus("bandit", "error", f"could not start scanner: {exc}")
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return [], ScanStatus("bandit", "error", f"unreadable output (exit {proc.returncode}): {proc.stderr.strip()[:200]}")
    findings = [
        {
            "scanner": "bandit",
            "file": _normalize_path(r["filename"]),
            "line": int(r["line_number"]),
            "rule": r["test_id"],
            "title": r["test_name"],
            "message": r["issue_text"],
            "severity": r["issue_severity"].lower(),
            "confidence": r["issue_confidence"].lower(),
        }
        for r in data.get("results", [])
    ]
    return findings, ScanStatus("bandit", "ran", f"{len(findings)} raw results")


def run_semgrep(py_files, config):
    if not py_files:
        return [], ScanStatus("semgrep", "skipped", "no changed Python files")
    if not shutil.which("semgrep"):
        return [], ScanStatus("semgrep", "not_installed", "semgrep is not on PATH")
    try:
        proc = _run(["semgrep", "scan", "--config", config, "--json", "--quiet", *py_files])
    except subprocess.TimeoutExpired:
        return [], ScanStatus("semgrep", "timeout", f"exceeded {TIMEOUT_SECONDS}s")
    except OSError as exc:
        return [], ScanStatus("semgrep", "error", f"could not start scanner: {exc}")
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return [], ScanStatus("semgrep", "error", f"unreadable output (exit {proc.returncode})")
    sev_map = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
    findings = [
        {
            "scanner": "semgrep",
            "file": _normalize_path(r["path"]),
            "line": int(r["start"]["line"]),
            "rule": r["check_id"],
            "title": r["check_id"].split(".")[-1],
            "message": r["extra"].get("message", ""),
            "severity": sev_map.get(r["extra"].get("severity", ""), "low"),
            "confidence": "medium",
        }
        for r in data.get("results", [])
    ]
    status = "ran"
    detail = f"{len(findings)} raw results"
    if data.get("errors"):
        detail += f"; {len(data['errors'])} rule/file errors reported by semgrep"
    return findings, ScanStatus("semgrep", status, detail)


def run_pip_audit(req_file):
    if not shutil.which("pip-audit"):
        return [], ScanStatus("pip-audit", "not_installed", "pip-audit is not on PATH")
    try:
        proc = _run(["pip-audit", "-r", req_file, "-f", "json", "--progress-spinner", "off"])
    except subprocess.TimeoutExpired:
        return [], ScanStatus("pip-audit", "timeout", f"exceeded {TIMEOUT_SECONDS}s")
    except OSError as exc:
        return [], ScanStatus("pip-audit", "error", f"could not start scanner: {exc}")
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return [], ScanStatus("pip-audit", "error", f"unreadable output (exit {proc.returncode}): {proc.stderr.strip()[:200]}")
    with open(req_file, encoding="utf-8") as fh:
        req_lines = fh.read().splitlines()
    findings = []
    for dep in data.get("dependencies", []):
        name = dep["name"]
        line = next((i + 1 for i, text in enumerate(req_lines) if text.lower().startswith(name.lower())), 1)
        for vuln in dep.get("vulns", []):
            findings.append({
                "scanner": "pip-audit",
                "file": req_file,
                "line": line,
                "rule": vuln["id"],
                "title": f"Vulnerable dependency {name}=={dep['version']}",
                "message": (vuln.get("description") or "")[:300],
                "severity": "high",
                "confidence": "high",
            })
    return findings, ScanStatus("pip-audit", "ran", f"{len(findings)} known vulnerabilities")

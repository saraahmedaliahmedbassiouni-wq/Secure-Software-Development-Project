"""Map a validated finding to STRIDE categories, with the reasoning."""

# (match key, STRIDE categories, reasoning). A key matches when the finding's
# rule id starts with it or the key appears in its title or message.
STRIDE_RULES = [
    ("B201", ["Information Disclosure"], "Flask debug mode can expose stack traces and an interactive debugger."),
    ("B104", ["Information Disclosure", "Elevation of Privilege"], "Binding to all interfaces exposes the service to unintended clients."),
    ("B105", ["Spoofing", "Information Disclosure"], "A hard-coded credential lets an attacker impersonate a user or service."),
    ("B106", ["Spoofing", "Information Disclosure"], "A hard-coded credential lets an attacker impersonate a user or service."),
    ("B107", ["Spoofing", "Information Disclosure"], "A hard-coded credential lets an attacker impersonate a user or service."),
    ("B301", ["Elevation of Privilege"], "Unsafe deserialization can run attacker-chosen code in the server process."),
    ("B303", ["Tampering"], "A weak hash can let an attacker forge or alter protected values."),
    ("B311", ["Spoofing"], "A non-cryptographic random source can make tokens predictable."),
    ("B324", ["Tampering"], "A weak hash can let an attacker forge or alter protected values."),
    ("B501", ["Spoofing", "Information Disclosure"], "Disabled TLS certificate checks allow man-in-the-middle interception."),
    ("B602", ["Elevation of Privilege"], "Shell execution with untrusted input can run attacker commands."),
    ("B608", ["Tampering", "Information Disclosure"], "SQL built from strings lets input change the query, read or modify data."),
    ("B701", ["Tampering", "Information Disclosure"], "Autoescape disabled lets untrusted content execute in a user's browser."),
    ("sql", ["Tampering", "Information Disclosure"], "SQL built from user input lets an attacker change the query."),
    ("xss", ["Tampering", "Information Disclosure"], "Unescaped output lets an attacker run script in another user's browser."),
    ("template", ["Elevation of Privilege", "Information Disclosure"], "User input rendered as a template can expose or execute server-side code."),
    ("path", ["Tampering", "Information Disclosure"], "Unvalidated file paths can read or overwrite files outside the upload folder."),
    ("vulnerable dependency", ["Tampering"], "A dependency with a known vulnerability can be exploited through the application."),
    ("secret", ["Information Disclosure", "Spoofing"], "A predictable or exposed secret can forge sessions or tokens."),
]

UNCLASSIFIED = (["Unclassified"], "No STRIDE rule matched; a reviewer must classify this finding.")

# Suggested fixes, keyed like STRIDE_RULES. A reviewer confirms each one before it is applied.
REMEDIATION = {
    "B201": "Turn debug mode off in production; read the flag from configuration, default to off.",
    "B104": "Bind to 127.0.0.1 unless external access is required and protected.",
    "B105": "Move the secret to an environment variable or secret store; rotate the exposed value.",
    "B106": "Move the secret to an environment variable or secret store; rotate the exposed value.",
    "B107": "Move the secret to an environment variable or secret store; rotate the exposed value.",
    "B301": "Do not deserialize untrusted data with pickle; use JSON or a safe schema.",
    "B303": "Use a modern hash such as SHA-256 or a password hash such as werkzeug's generate_password_hash.",
    "B311": "Use the secrets module for tokens and identifiers.",
    "B324": "Use SHA-256 or stronger, or a password hash for stored passwords.",
    "B501": "Keep certificate verification enabled; pass a trusted CA bundle if needed.",
    "B602": "Avoid shell=True; pass arguments as a list and validate them.",
    "B608": "Use parameterized queries with placeholders instead of string formatting.",
    "B701": "Enable Jinja2 autoescape, or escape output explicitly.",
    "sql": "Use parameterized queries with placeholders.",
    "xss": "Escape output, or sanitize HTML with an allow-list before rendering.",
    "template": "Do not pass user input into render_template_string; pass it as a context variable.",
    "path": "Resolve the path and check it stays inside the allowed folder before use.",
    "vulnerable dependency": "Upgrade the package to a fixed version listed by pip-audit.",
    "secret": "Generate secrets at runtime from a secure source and never store them in code.",
}


def _match(finding):
    rule = (finding.get("rule") or "").upper()
    text = f"{finding.get('title', '')} {finding.get('message', '')}".lower()
    for key, categories, reason in STRIDE_RULES:
        if rule.startswith(key.upper()) or key.lower() in text:
            return key, categories, reason
    return None, UNCLASSIFIED[0], UNCLASSIFIED[1]


def map_stride(finding):
    _, categories, reason = _match(finding)
    return categories, reason


def remediation_for(finding):
    key, _, _ = _match(finding)
    return REMEDIATION.get(key, "Reviewer to determine the fix after manual validation.")

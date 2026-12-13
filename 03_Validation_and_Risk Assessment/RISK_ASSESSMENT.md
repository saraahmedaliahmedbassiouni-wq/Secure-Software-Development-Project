# CyberRange — Risk Assessment & Prioritization

**Role:** Person 4 — Vulnerability Validation and Risk Assessment
**Date:** 2026-12-09
**Basis:** the 14 team findings assessed against §VALIDATION_EVIDENCE.md. Thirteen were reproduced on the original build and confirmed fixed on the patched build; P3-04 is a latent code weakness that did not reproduce over HTTP on the shipped Werkzeug version.
Severity is a product-security judgement (not a formal CVSS score); confidence
reflects how directly the evidence supports the claim.

## 1. Scoring model

- **Likelihood** — how easily a realistic attacker reaches the preconditions
  (High = unauthenticated or any logged-in user, trivial steps; Low = needs an
  uncommon stack, special client, or privileged role).
- **Impact** — damage if exploited (High = account/admin takeover, secret
  disclosure, script execution in victims; Medium = integrity/limited
  disclosure within the app).
- **Severity** — overall priority, weighing both plus blast radius.
- **Confidence** — High = directly reproduced end-to-end; Medium = mechanism
  proven but full chain depends on context.

## 2. Risk register (prioritized)

| Rank | ID | Finding | Severity | Conf. | Likelihood | Impact | STRIDE |
|------|----|---------|----------|-------|-----------|--------|--------|
| 1 | P2-05 | Demo credentials on login page | **Critical** | High | High | High | S, EoP |
| 2 | P2-01 | Predictable session signing key | **Critical** | High | Medium | High | S, EoP |
| 3 | P2-02 | Player self-promotion to admin | **High** | High | High | High | EoP, T |
| 4 | P3-05 | IDOR + flag disclosure (team API) | **High** | High | High | High | ID |
| 5 | P2-03 | SQL injection in login | **High** | High | Medium | High | S, EoP |
| 6 | P3-09 | Stored XSS in challenge content | **High** | Medium | Medium | High | T, ID |
| 7 | P3-03 | Path traversal file write (upload) | **High** | High | Medium | High | T, EoP, DoS |
| 8 | P3-01 | Server-side template injection | **High** | High | Medium | High | ID, EoP |
| 9 | P3-08 | Repeated-submission double-score | Medium | High | High | Medium | T |
| 10 | P3-06 | API discloses `flag_hash` | Medium | High | Medium | Medium | ID |
| 11 | P3-07 | Unpublished challenges accessible | Medium | High | Medium | Medium | ID, T |
| 12 | P3-02 | SQL injection in search | Medium | High | Medium | Medium | ID, T |
| 13 | P2-04 | Missing CSRF protection | Medium | High | Medium | Medium | T |
| 14 | P3-04 | Path traversal (download) | Medium | Medium | **Low** | High | ID |

### Ranking rationale
- **P2-05 and P2-01 top the list** because they are *unauthenticated* paths to a
  full admin takeover — no vulnerability chaining or victim needed. P2-05 is
  ranked first: reading a password off a page is easier than forging a cookie.
- **P2-02, P3-05** are ranked high among the authenticated set because any single
  ordinary account exploits them in one request, with high impact (admin rights;
  rival answers/PII).
- **P2-03, P3-09, P3-03, P3-01** are High impact but each needs either a crafted payload,
  an author account (XSS, upload), or yields disclosure rather than direct takeover.
- **The Medium band** are real integrity/disclosure issues gated by
  authentication and bounded blast radius.
- **P3-04 is ranked last** despite a High *potential* impact: it did not
  reproduce over HTTP on Werkzeug 3.1.3 (routing strips `..`), so realistic
  likelihood on the shipped stack is Low. It stays on the register because the
  code is unsafe and a different serving layer could re-enable it.

## 3. Likelihood × Impact matrix

```
            IMPACT →        Medium                     High
 LIKELIHOOD
   High                 P3-08                    P2-05, P2-02, P3-05
   Medium          P3-06, P3-07, P3-02, P2-04    P2-01, P2-03, P3-01, P3-03, P3-09
   Low                   —                        P3-04
```

Top-right (High/High) is the "fix first" quadrant: **P2-05, P2-02, P3-05**, with
**P2-01** immediately behind on impact.

## 4. Attacker roles, preconditions, affected assets

| ID | Attacker role | Preconditions | Affected assets |
|----|---------------|---------------|-----------------|
| P2-01 | Unauthenticated remote | Default `SECRET_KEY` unchanged | All sessions, admin functions |
| P2-02 | Any authenticated player | A normal account | Roles, challenge mgmt, publication |
| P2-03 | Unauthenticated | Reachable login form | Login integrity, admin identity |
| P2-04 | Web attacker + victim | Signed-in victim visits attacker page | Profile, membership, submissions |
| P2-05 | Unauthenticated | Demo accounts still seeded | Admin identity, competition integrity |
| P3-01 | Authenticated player | A normal account | Server config/secrets, template context |
| P3-02 | Authenticated player | A normal account | Challenge metadata, publication boundary |
| P3-03 | Author/admin account | Process can write to the target path | Application files, filesystem integrity, disk space |
| P3-04 | Authenticated player | Client preserves `..`; vulnerable routing | Source/config files readable by service |
| P3-05 | Authenticated non-member | A normal account | Rival submissions, answers, usernames |
| P3-06 | Authenticated player | A normal account | Flag answer confidentiality |
| P3-07 | Authenticated player | Knows/guesses an ID | Draft content, hints, answers |
| P3-08 | Authenticated team member | Knows a correct flag | Leaderboard accuracy, fairness |
| P3-09 | Author/admin account | Can author content players view | Player sessions, actions, data |

## 5. Recommended remediation order

The order matches the team's `GIT_BRANCH_PLAN.md` and is sound; from a pure
risk standpoint Person 4 recommends:

1. **Unauthenticated takeover first** — P2-05, P2-01 (and the login SQLi P2-03).
   These remove the paths that need no account at all.
2. **Authenticated privilege/disclosure** — P2-02, P3-05, P3-09, P3-03, P3-01.
3. **Integrity / bounded disclosure** — P3-08, P3-06, P3-07, P3-02, P2-04.
4. **Defence-in-depth / latent** — P3-04.

All 14 are already addressed in the submitted patch, and §VALIDATION_EVIDENCE.md
confirms each fix. The ordering above is for a real-world rollout where fixes
ship incrementally.

## 6. Residual risk after the patch

- **Operational:** P2-01/P2-05 fixes depend on operators (a) setting a strong
  `SECRET_KEY` and (b) **deleting any pre-existing `instance/cyberrange.sqlite`**
  so old demo accounts and plaintext submitted flags are purged. Changing source
  does not scrub rows already in an existing DB. This is the single most
  important deployment caveat.
- **P3-04:** residual risk is tied to the serving layer, not the view. Keep the
  `send_from_directory` + published-attachment check; revisit if the app is ever
  fronted by a different static-file handler.
- **Auditing (Repudiation):** the threat model notes limited audit logging. No
  code finding was raised for it, but adding an audit trail for role changes,
  challenge edits and submissions would close the main remaining STRIDE gap.

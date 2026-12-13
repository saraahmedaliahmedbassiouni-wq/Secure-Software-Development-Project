# Git branch, issue and pull-request plan

This is the team's execution plan, not evidence that GitHub actions have already happened. Create the issues, branches and PRs in the shared GitHub repository and link each record here before submission.

| Work area | Suggested branch | Scope |
|---|---|---|
| Person 2 — authentication/session/CSRF | `fix/person-2-auth-session-csrf` | P2-01 through P2-05 |
| Person 3 — challenge/search/content | `fix/person-3-challenge-search-content` | P3-01 through P3-04, P3-09 |
| Person 3 — API/team/scoring | `fix/person-3-api-team-scoring` | P3-05 through P3-08 |
| Person 5 — regression tests/integration | `test/person-5-regression-integration` | Regression suite and patch integration |
| Person 6 — review agent/CI | `feat/person-6-security-review-agent` | Root `.github/workflows/`, `security_agent/`, agent tests and reports README |

For each issue/PR: include finding IDs, affected routes, impact, reproduction/evidence, remediation, and regression test names. Require a second member's substantive review and passing CI before merge. Use meaningful commits such as `fix(P2-02): prevent self-service role changes`.

Record the real GitHub issue number, PR URL, reviewer and merge commit in the team's submission notes. Do not invent these values in this plan.

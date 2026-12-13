# Validation & Risk Assessment

| Item | Purpose |
|---|---|
| `VALIDATION_EVIDENCE.md` | Per-finding before/after proof, with screenshot links and an index (§5) |
| `VALIDATION_EVIDENCE.json` | Machine-readable results of the same checks |
| `RISK_ASSESSMENT.md` | Severity, confidence, likelihood × impact, prioritization, residual risk |
| `Screenshots/` | Manual before/after browser captures (naming: `NN_<ID>_before|after`) |
| `harness/` | Scripts and raw outputs used to reproduce the evidence |
| `original_build/` | Untouched vulnerable starter app, used as `ORIG` for the "before" runs |

The patched app is `../04_Fixes and Regression`. Reproduction steps are in `VALIDATION_EVIDENCE.md` §2. Localhost only.

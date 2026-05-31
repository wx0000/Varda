# AI collaboration history

How this project was built with AI — planning sessions, build sessions, and the reviewed plans they were bridged from. Part of the submission.

## Naming convention
- Transcripts (raw session logs, `.txt`): `YYYY-MM-DD-<phase>-<role>.txt`
  - `<phase>`: `p0`, `p1`, `p2`, … (maps to PROGRESS.md phases)
  - `<role>`: `planning` = T2 plan-mode terminal (design + adversarial stress-test); `build` = T1 executor terminal (implementation + tests); `strategy` = desktop lead chat if exported
- Plan artifacts (`.md`): `<phase>-<topic>.md` — the reviewed plan each build session was bridged from (e.g. `p1-parsers.md`). No date prefix; `.md` + topic distinguishes an artifact from a session log.

## Index
### P0 — scaffold
- `2026-05-30-p0-build.txt` — scaffold session: planning + build in one terminal (before the T1/T2 split introduced at P1)
### P1 — parsers
- `p1-parsers.md` — reviewed plan (bridged T2 → T1)
- `2026-05-30-p1-planning.txt` — parser design + adversarial stress-test against the real logs (T2)
- `2026-05-30-p1-build.txt` — implementation, locale hardening, table-driven tests (T1)
### P2 — detection
- `p2-detection.md` — reviewed plan (bridged T2 → T1)
- `2026-05-30-p2-planning.txt` — adversarial rule stress-test + reviewed plan (T2)
- `2026-05-30-p2-build.txt` — config-driven rule engine, D1–D5 rules, F-trap negatives (T1)
### P3 — correlation
- `p3-correlation.md` — reviewed plan (bridged T2 → T1)
- `2026-05-31-p3-planning.txt` — cross-file correlation design + adversarial stress-test (T2)
- `2026-05-31-p3-build.txt` — correlator implementation, attack story, 18 tests (T1)
### P4 — report
- `p4-report.md` — reviewed plan
- `2026-05-31-p4-build.txt` — reporter, config-driven grounded dismissals, E2E gate unlocked; planning + build ran in one terminal this phase (no separate p4-planning) (T1)
### P5 — README / ARCHITECTURE / scaling
- `2026-05-31-p5-build.txt` — README brought in line with the shipped code 1:1, `dismissals:` block documented, verbatim example output, correlation-by-actor; docs-only, no plan-mode bridge (T1)
- `2026-05-31-p5-bookkeeping-build.txt` — end-of-session bookkeeping: ticked the P5 PROGRESS checkboxes and dropped the now-cut P6 cross-model step (T1)
### P7 — hardening & closeout
> P6 (cross-model concept check) was dropped — no value for a golden-dataset-bounded tool — so numbering goes P5 → P7.
- `2026-05-31-p7-build.txt` — robustness: tolerant UTF-8 decode, graceful I/O errors + exit codes 0/1/2, additive `--format json` renderer (T1)
- `2026-05-31-p7-docs-build.txt` — README reconcile (exit-code contract, JSON usage, Known limitations) + CLAUDE.md / PROGRESS.md brought to reality; docs-only (T1)

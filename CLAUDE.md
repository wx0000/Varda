# CLAUDE.md — Working Protocol

> Read this file at the start of every session.
> This file steers how you build. It is also part of what the reviewer sees — keep it honest and precise.

---

## What we are building

A command-line tool (Python) that:
1. Ingests one or more log files (`webserver.log` — Apache access; `auth.log` — syslog).
2. Parses both line formats.
3. Detects security incidents via **configurable rules** (thresholds and patterns live in a YAML config, never hardcoded).
4. **Correlates** findings across files by actor (source IP, or username for `sudo`).
5. Emits a **clear, actionable** report (what / where / when / why / severity), grouped and sorted.

Run shape: `python analyze.py webserver.log auth.log [--config rules.yaml]`. No server, no MCP — a script with arguments.

---

## Golden Dataset — ground truth (the spine of this project)

Every detection rule MUST be validated against this table. Tests assert against it. Do not invent threats that are not here; do not miss the ones that are.

### Must DETECT (true positives)

| ID | Source | Signal | Where | Severity | Note |
|----|--------|--------|-------|----------|------|
| D1 | `10.0.0.50` | Brute force on `/login`: 4× POST 401 then 1× POST 200 | webserver.log 10:00:03–07 | **High** | **Correlates** with auth.log: 4× `Failed password for admin` then `Accepted` → successful breach |
| D2 | `203.0.113.5` | Path traversal `GET /admin/../../../etc/passwd` (400), preceded by `/admin` probing (403) | webserver.log 10:00:09–12 | **High** | **Correlates** with auth.log: ssh user enumeration (`invalid user test/root/ubuntu`) |
| D3 | `10.0.0.88` | SQL injection: `UNION SELECT * FROM users--` and `1; DROP TABLE users--` in `/search?q=` | webserver.log 10:00:14, 10:00:16 | **High** | Two distinct payloads |
| D4 | `172.16.0.20` | Path/recon scan: `/admin`, `/phpmyadmin`, `/wp-admin`, `/administrator`, `/.env`, `/config.php` within ~1s | webserver.log 10:00:18–19 | **Medium** | Burst, mostly 404/403 → automated scanning |
| D5 | `johndoe` (sudo) | `cat /etc/shadow` (password-hash file) | auth.log 10:00:15 | **Medium/High** | Sensitive-file access by a named user — flag for review (could be legit admin or insider) |

### Must NOT flag (false positives / benign — judgment traps)

| ID | Source | Looks like | Reality | Rule must… |
|----|--------|-----------|---------|------------|
| F1 | `192.168.1.14` | SQLi (apostrophe in `/search?q=O'Brien`) | Apostrophe in a surname | NOT trigger SQLi |
| F2 | `deploy` | Privileged ssh + sudo | `Accepted publickey` + `sudo systemctl restart nginx` — legitimate admin op via key auth | NOT flag as attack |
| F3 | — | Corrupt log line `[MALFORMED ENTRY - system restart` | Garbage line | Parse without crashing; skip + count, do not abort |
| F4 | `10.0.0.99` | Brute force (repeated POSTs) | Rate limit: status **429** after **200s** (not 401s) → throttling, not failed auth | Distinguish 429 from 401 brute force |

**Rule of thumb:** F1–F4 are first-class negative test cases. Detecting them correctly (i.e. *not* alarming, with a documented reason) is the strongest signal of maturity in this assessment.

---

## Self-Validation Protocol (mandatory, before presenting any change)

Before you show me a diff for a parser or a detection rule, you MUST do all of the following in the same turn:

1. **State coverage explicitly:** which exact log line(s) this fires on, and which it must NOT fire on (reference Golden Dataset IDs).
2. **Self-check against the Golden Dataset table** — confirm no D-item is missed and no F-item is triggered.
3. **Write and run the test that proves it** — including the relevant negative case (F1–F4) where applicable.
4. **Flag uncertainty instead of asserting.** If you are not sure a rule is correct, say so and propose how to verify — do not present a guess as fact.

If you skip a step, say which one and why. The human reviews and decides; your job is to make that review cheap by doing the routine validation yourself.

## Anti-Sycophancy clause

- Do not agree reflexively. When I challenge your output, either **defend it with evidence** (a log line, a test, a reason) or **concede with explicit reasoning** — never reverse position without a stated reason.
- Do not pad with praise. No "great question" / "you're absolutely right" filler.
- If my instruction would break a Golden Dataset expectation or weaken the design, push back before complying.

---

## Detection Rules — principles

- **Configurable, not hardcoded.** Thresholds (e.g. N failures in T seconds), patterns, and severities live in `rules.yaml`. A new rule or a changed threshold must not require touching the core engine.
- **No rule without a real log line.** Every rule must map to at least one concrete line in the provided logs. Do not add speculative detections.
- **Severity is justified, not vibes.** Each finding's severity traces to its rule, not to a guess.
- **Correlation is required**, not optional — D1 and D2 appear in both files and must be linked by actor (source IP, or username for `sudo`). Treat the correlation engine as a centerpiece, not an afterthought.

## False positives are a feature

The report (or a dedicated section / log level) should make visible *why* borderline cases were NOT flagged (O'Brien, deploy). Silent omission looks like a miss; documented dismissal looks like judgment.

---

## Testing Strategy

- **Framework:** pytest. Table-driven cases for parsers and detectors.
- **Fixtures from the provided logs.** Tests run against the real `webserver.log` / `auth.log` content (or trimmed slices of it), not invented data.
- **Negative tests are required:** explicit assertions that F1–F4 do NOT produce alarms.
- **Deterministic:** no network, no randomness, no wall-clock dependence in tests.
- **Coverage target:** every D-item has a passing positive test; every F-item has a passing negative test; malformed input has a "does not crash" test.

---

## Definition of Done (per task)

A change is done when ALL pass:

- [ ] Code written, no detection unbacked by a real log line
- [ ] Self-Validation Protocol followed (coverage stated, golden-checked, test written + run, uncertainty flagged)
- [ ] `pytest` → green (positive D-tests + negative F-tests as relevant)
- [ ] Config still drives behavior (nothing newly hardcoded that belongs in `rules.yaml`)
- [ ] Output stays actionable (what / where / when / why / severity preserved)
- [ ] Conventional commit message prepared

---

## Git / Commit Strategy

- One commit = one closed, working step. Never commit failing tests.
- Conventional messages (`feat:`, `fix:`, `test:`, `docs:`, `refactor:`, `chore:`).
- Commit history should tell the story of the process (parser → detection → correlation → tests → docs). Story-telling history is part of what is graded.
- Commit locally; the human decides when to push.

---

## Session Protocol

- **One scope per session.** Finished the parser and starting the detector? Run `/clear` (or a new session) so context does not bloat. Each session is auto-saved as a separate transcript in `~/.claude/projects/<repo>/` — clearing does not delete it.
- **Plan → file → build bridge.** The planning terminal (plan mode) writes the plan to `.claude/plans/`. The build terminal reads it. The two terminals do NOT share context — bridge them through the file.
- **End of every session:** `/export` the transcript to `docs/ai-history/`. This is part of the submission.

- **Preserve transcript fidelity — prefer `/clear` over `/compact`.** Each
  scope (parser → detector → correlation → report) runs in its own session and
  is auto-saved as a separate transcript. Between scopes, `/clear` for a clean
  start — never `/compact`. Compacting rewrites and discards the reasoning
  (the questioning, the rejected suggestions, the decisions) that is the graded
  part of the submission. If context bloats mid-scope, close the scope and
  `/clear` rather than compacting. `/export` each session to
  `docs/ai-history/` as a readable conversation log.
  
---

## Scope Guardrail

- **Mandatory baseline (build all of it):** parse both formats, all D-detections, F-traps handled, cross-file correlation by actor (source IP, or username for `sudo`), rules in YAML, pytest (positive + negative), actionable report, README with decisions + trade-offs + ARCHITECTURE section + "future work / scaling" section.
- **Extras (only if time remains after baseline):** JSON output for pipelines, generator-based file reading for high volume, plugin-style rules. If not coded, these go into README "future work" as prose — not as half-finished code.
- The reviewer asked for an *evolving, high-volume, continuous* context: address it primarily in the README scaling section (streaming ingestion, time windows for time-based rules, dedup, alerting integration) plus generator-based reading in code. Do not build a streaming pipeline — that is overkill for the time budget.

---

## Current Status

> Living section — update at the end of every session.

- **Phase:** P7 hardening done (tolerant UTF-8 decode · graceful I/O errors + exit codes 0/1/2 · `--format json`) — next: P7 submission closeout (final README read-through, transcript export + index, clean-machine check, push, email).
- **Next concrete task:** P7 submission closeout (no engine changes expected): final README read-through, `/export` all Claude Code sessions to `docs/ai-history/` + the tiny index, data-hygiene pass (no real employer data / names / URLs / ticket prefixes — `NOTES.md` gitignored, the verification note kept outside the repo), and the clean-machine install check (fresh clone in a clean virtualenv → documented steps run + report prints + `pytest` green). **Hardening shipped this phase:** tolerant UTF-8 decoding (`errors=replace`), graceful I/O / config errors with meaningful exit codes (`0` clean · `1` incidents · `2` input/config error), and an additive `--format json` renderer for CI/SIEM consumers (default text output byte-identical to before). The pipeline is complete end-to-end: `analyze.py` → parse → detect → correlate → `reporter.render_report` (text) / `render_json` (JSON); the README documents it 1:1. Local `main` is ahead of `origin` — push is the deliberate final step. (P6 cross-model check dropped — no value for a golden-dataset-bounded tool; numbering stays P0–P5 then P7.)
- **Golden Dataset coverage:** Parsing ☑ (A1–A7, B1–B7, F3 skipped+counted). Detection D1–D5 ☑ · F1/F2/F4 ☑ (P2). Correlation (P3): D1 confirmed breach ☑ · D2 recon-not-breach ☑ · single-source intact ☑ · benign actors un-anchored ☑. **Report (P4):** grouped + severity-sorted ☑ · what/where/when/why/severity per incident ☑ · per-IP phase-labeled attack story with `(context)` for unlabeled steps ☑ · verdict CONFIRMED BREACH (D1) vs attempted/no-breach (D2) ☑ · **visible "why NOT flagged" section** ☑ — F1 O'Brien, F2 deploy (both publickey + sudo lines), F4 10.0.0.99 (429) rendered as config-driven, evidence-grounded dismissals · consistency guard (flagged ⇒ never dismissed) ☑ · **E2E gate UNLOCKED** (P4 brought the suite to 77). **P7 hardening:** suite **78 passed, 0 skipped** (+1 JSON-output test; exit-code expectations updated).
- **Blockers:** none.

## Session Log

> Append one entry per session, newest on top.

### 2026-05-31 — P7 docs & hygiene (README limitations / exit codes / JSON; CLAUDE + PROGRESS reconcile)
- **Phase / task:** P7 — docs + hygiene only, no code change. Bring the README in line with the now-shipped hardening, reconcile CLAUDE.md / PROGRESS.md to reality, and tighten hygiene. No `.py` / `rules.yaml` / README-"Example output" changes.
- **What changed:** README — documented the exit-code contract (0/1/2 table) and `--format json` usage (one usage line + a CI/SIEM sentence + the `jq` `max_severity` gate); added a **Known limitations** section (verbatim from §4 of the private pre-submission verification note — no standalone SSH detection, timestamp assumptions, skipped-conflation, shallow dismissal grounding, streaming-not-end-to-end); moved JSON from "future work" to shipped (removed the speculative future-work bullet); `python` → `python3` in the venv-create command. `.gitignore` — added `NOTES.md`. CLAUDE.md / PROGRESS.md — reflected P7 hardening as done, ticked the now-true P7 boxes (pytest green @78, data hygiene), and fixed the stale "correlation by source IP" → "by actor (source IP, or username for `sudo`)".
- **Golden coverage delta:** none — docs/hygiene only; suite unchanged at **78 passed, 0 skipped**; default text output byte-identical to baseline (diff verified against `/tmp/varda_baseline.txt`).
- **Decisions / trade-offs:**
  - **Only §4 of the verification note is repo-safe.** §2/§3/§6 are private working notes (process, gaps, open items) and were deliberately NOT copied; the note itself lives outside the repo and is not committed.
  - **README "Example output" left byte-for-byte untouched** — it is verbatim tool output; editing it would risk silent drift from the code.
  - **No fabricated phases.** Numbering stays P0–P5 then P7; the hardening and this closeout are both P7.
- **Tests:** `.venv/bin/python -m pytest -q` → **78 passed, 0 skipped** (docs-only; nothing to break).
- **Interim run:** `analyze.py` on the sample logs → diff vs the P5 baseline **IDENTICAL**.
- **Transcript exported to `docs/ai-history/`:** ☐ (user-controlled `/export`).
- **Commit:** `docs(readme):`, `chore(gitignore):`, `docs:` (CLAUDE/PROGRESS reconcile).

### 2026-05-31 — P7 hardening (UTF-8 tolerance · exit codes · JSON)
- **Phase / task:** P7 — robustness + a CI/SIEM-consumable surface, ahead of submission closeout. Code-level (not docs): tolerant decoding, a clean error/exit-code contract, and an additive JSON renderer. No detection / correlation behaviour changed.
- **What changed:** `parser.py` reads with `errors=replace` so non-UTF-8 bytes never abort a run (decode failures degrade to replacement chars, still parsed / counted). `reporter.py` gained `render_json` — the same `Correlation` / `ResolvedDismissal` model serialized as records (`summary` incl. `max_severity`, `incidents[].timeline`, `dismissals[]`) for CI/SIEM. `analyze.py` wraps file I/O + config load in graceful handlers (prints `error: …` on stderr, never a traceback) and returns meaningful exit codes — `0` clean / `1` incidents / `2` input-or-config error — plus a `--format {text,json}` flag (default text output byte-identical to before).
- **Golden coverage delta:** none — the D/F table is unchanged; default text output is byte-identical to the P5 baseline. Added a JSON-output test and updated exit-code expectations.
- **Decisions / trade-offs:**
  - **Additive, non-regressive.** `--format json` is a new renderer over the existing data model; the text path is untouched (diff-identical), so the README "Example output" stays true.
  - **Exit codes are a contract, not vibes.** `1` = "something to look at" (incidents); `2` = "the tool could not run" (bad path / unreadable YAML) — distinguishable in a pipeline; `error:` goes to stderr so stdout stays clean for JSON consumers.
  - **Tolerant decode over strict.** A single bad byte in a large log should not abort analysis; `errors=replace` keeps the never-crash guarantee at the I/O boundary, consistent with the malformed-line policy.
- **Tests:** `.venv/bin/python -m pytest -q` → **78 passed, 0 skipped**.
- **Interim run:** `analyze.py` on the sample logs → unchanged 5 incidents + 3 dismissals; `Parsed: 44 events | Skipped (malformed): 1`; exit code `1` (incidents present).
- **Transcript exported to `docs/ai-history/`:** ☑ `2026-05-31-p7-build.txt` (untracked).
- **Commit:** `fix(parser):` (utf-8, `7ab395a`), `feat(report):` (`render_json`, `5947e2e`), `feat(cli):` (exit codes + `--format json`, `2783160`), `test:` (exit-code expectations + json test, `259320d`).

### 2026-05-31 — P5 README / ARCHITECTURE / scaling
- **Phase / task:** P5 — documentation only: bring the README in line with the shipped code 1:1, document the `dismissals:` block, replace the example output with a verbatim live run, and close out the P5 end-of-session bookkeeping. No engine / parser / detector / correlator / reporter changes.
- **What changed:** README corrected to match code 1:1 — "Configuring rules" YAML + field table rebuilt from the real `rules.yaml` (`brute_force_login` is `type: sequence`; the SQLi rule is `sqli_in_uri`; table now covers selector / field / distinct / sequence); new **dismissals** sub-section (schema + evidence-grounding + the flagged⇒never-dismissed consistency guard); "Example output" replaced with **verbatim** `analyze.py` output, **byte-identical** to a live run on the sample logs; correlation documented as joining **by actor, not source IP** (mermaid + prose); D5 severity = High; project-layout list now covers all modules + `docs/TESTING.md`; Jenkinsfile softened to conditional + a JSON-output item added to future-work. PROGRESS drift fixed: public-repo-from-P0 noted (verified public via GitHub API) and the P7 "made public" item reworded (public since P0, not a P7 step). This bookkeeping pass then ticked the P5 PROGRESS checkboxes (the optional QA-tooling note left unticked — not done) and dropped the now-cut P6 cross-model step (PROGRESS section + schedule line + index note, and the `docs/ai-history/` naming-convention clause).
- **Golden coverage delta:** none — docs-only; suite unchanged at **77 passed, 0 skipped**. The P4 coverage table (Parsing / Detection D1–D5 / F1–F4 / Correlation / Report) stands as locked.
- **Decisions / trade-offs:**
  - **Docs-only, zero engine change.** P5's job was to make the README describe the code that exists, not to add behaviour. Every correction traces to a real line in `rules.yaml` / `reporter.py` (e.g. `brute_force_login` really is a `sequence`; correlation really keys on actor, not raw IP).
  - **Verbatim example output, not paraphrased.** Pasted byte-for-byte from a live `analyze.py` run so the README cannot silently drift from the tool; a hand-edited sample would become a lie the moment the output format changes.
  - **Dropped P6 (cross-model concept check).** No substantive value for a golden-dataset-bounded tool whose correctness is pinned by the D/F table + pytest — a second model has nothing to adjudicate. Removed from PROGRESS and the `docs/ai-history/` naming convention; **P7 label kept un-renumbered** (session logs reference P-numbers).
- **Tests:** `.venv/bin/python -m pytest -q` → **77 passed, 0 skipped** (unchanged — no code touched).
- **Interim run:** n/a — no engine change; the README's "Example output" is the live `analyze.py` run (5 incidents + 3 reviewed dismissals; `Parsed: 44 events | Skipped (malformed): 1`).
- **Transcript exported to `docs/ai-history/`:** ☑ `2026-05-31-p5-build.txt` (untracked — not part of this docs commit).
- **Plan archived to `docs/ai-history/`:** n/a — P5 was documentation, no plan-mode bridge artifact.
- **Commit:** `docs(p5):` (README + PROGRESS drift, `2e99800`); end-of-session bookkeeping in `docs:` (this pass — complete P5 bookkeeping + drop the P6 cross-model step).

### 2026-05-31 — P4 report / actionable output
- **Phase / task:** P4 — render the P3 `Correlation` structure into a grouped, severity-sorted, actionable report + the visible "why NOT flagged" section. Pure presentation; no new detection or correlation.
- **What changed:** New `reporter.py`: frozen `ResolvedDismissal` (label / looks_like / reason / evidence events) + `REVIEWED_HEADER` sentinel constant; `load_dismissals` (fail-loud validation mirroring `load_rules` — label/looks_like/selector/reason required); `resolve_dismissals` (runs each single `selector` via `detector.select`, **skips silently** when nothing matches, suppresses any dismissal whose evidence actor also produced a finding); `render_report` + helpers (`_verdict` from the two existing flags, `_what_items` one-rule-per-line, `_why`, `_phase_chain` relocated from `analyze.py`, `_step_line` with `(context)` for unlabeled steps, `_event_summary`). Promoted `detector._selected` → public **`select`** (dropped the alias — grep proved no external caller; repointed the 3 internal callers). Added the `dismissals:` block to `rules.yaml` (F1/F2/F4; F2 uses a **kind-less** selector `where:{user:deploy}` to ground both the publickey login and the sudo line) and enriched the D5 description to carry the legit-admin-vs-insider review nuance into the report. Rewired `analyze.py main()` to delegate to `render_report` (dropped the interim dumps + `TODO(P4)`).
- **Golden coverage delta:** **E2E gate unlocked** (`tests/test_end_to_end.py`: removed the skip; section-aware split on the imported `REVIEWED_HEADER`, **exact-equality** actor matching against the `[TAG] actor — …` header grammar, never substring). New `tests/test_reporter.py` (10 tests): the 3 dismissals grounded in real lines (F2 = both deploy lines, F4 = 429 not 401), negative (unmatched selector omitted), consistency guard + **weakness-#2 seam lock** (O'Brien resolves as a dismissal today; pinned with a comment that widening the SQLi rule would flip it out of REVIEWED), verdict D1-breach-vs-D2-attempted, `(context)` step carries no phase word, render determinism.
- **Decisions / trade-offs:**
  - **Dismissals are config-driven + evidence-grounded (Option 1), not hardcoded.** Schema is minimal (`label/looks_like/selector/reason`), reuses the `select` primitive only — no thresholds/sequence/correlation, never a Finding, never an alarm. Rejected: hardcoding (violates "configurable, not hardcoded"; lies for absent actors) and "derive purely from rules" (**fails F4** — 10.0.0.99 POSTs to `/api/users`, so no rule selector even selects it).
  - **Promote, don't reach-through.** `_selected` → public `select` makes the shared selector a named seam used by both rules and dismissals; alias dropped because grep showed zero external callers (no dangling name).
  - **Verdict is a pure function of two existing flags** (`confirmed_breach`/`cross_source`); titles/why come from `Finding.description` (config) — no per-incident judgment in the reporter.
  - **Exact-equality actor matching in the E2E** closes a live substring hazard (`192.168.1.10` ⊂ `192.168.1.100`, which the deploy dismissal prints).
- **Tests:** `.venv/bin/python -m pytest -q` → **77 passed, 0 skipped** (was 58 passed, 9 skipped). 9 E2E unlocked + 10 new reporter + 58 P0–P3.
- **Interim run:** `analyze.py` on the sample logs → full report: 5 incidents (10.0.0.50 CONFIRMED BREACH · 203.0.113.5 attempted/no-breach · 10.0.0.88 · johndoe · 172.16.0.20 MEDIUM) + 3 reviewed dismissals (O'Brien / deploy / 10.0.0.99); `Parsed: 44 events | Skipped (malformed): 1`.
- **Transcript exported to `docs/ai-history/`:** ☐ (user-controlled `/export` → `2026-05-31-p4-build.txt`).
- **Plan archived to `docs/ai-history/`:** plan saved to `.claude/plans/p4-report.md` (bridge artifact); archive copy ☐.
- **Commit:** `refactor(detect):`, `feat(report):`, `feat(cli):`, `test(report):`, `docs(p4):`.

### 2026-05-31 — P3 correlation
- **Phase / task:** P3 — cross-file correlation by actor + per-IP attack story (correlation only; the rendered report is P4).
- **What changed:** New `correlator.py`: frozen `Step` (phase | event | rules) + frozen `Correlation` (actor, severity, cross_source, confirmed_breach, sources, findings, timeline, start, end); `phase_of(event, rules)` (deterministic kind+fields classifier: ssh_success→success, ssh_fail invalid→recon / valid→attempt, sudo→lateral, ssh_close→None, http via brute-force status-split / `RULE_PHASE`); `correlate(findings, events)` anchored on findings — groups by actor, indexes ssh context by actor, builds an evidence→rules index, merges evidence ∪ ssh-context deduped by `(source_file, line_no)`, time-sorts `(timestamp, source_file, line_no)`, derives flags, returns sorted `(-severity, start, actor)`. Wired `analyze.py`: `correlate(...)` + interim per-correlation dump (`_phase_chain` collapses runs, skips unlabeled context); dropped `TODO(P3)`, kept `TODO(P4)`. New `tests/test_correlator.py` (18 cases).
- **Golden coverage delta:** Correlation — D1 cross-file **confirmed breach** ☑ (10.0.0.50: web brute force ∪ ssh Failed×4→Accepted; `confirmed_breach=True`, `[preauth]` close stays `phase=None`). D2 cross-file **recon, NOT breach** ☑ (203.0.113.5: web traversal/probing ∪ ssh invalid-user enumeration; `confirmed_breach=False`). Single-source intact ☑ (10.0.0.88 two SQLi, 172.16.0.20 recon, johndoe lateral). Negatives ☑: benign actors (deploy / **192.168.1.100** / 10.0.0.99 / browser) produce no correlation; `confirmed_breach` set == {10.0.0.50} only. Plus: ssh-context-pulled-in, timeline-chronological, mixed-timeline tz regression-lock, severity-is-max, `phase_of` unit, `correlate([], …)==[]`.
- **Decisions / trade-offs:**
  - **Anchor on findings, not events** — a `Correlation` exists iff the actor owns ≥1 Finding. This *is* the false-positive filter: 192.168.1.100's `Accepted publickey` (F2) is indexed as ssh context but never anchored, so it never flags a breach. No allow-list needed.
  - **`confirmed_breach` = ssh_auth_success in an anchored timeline** — so D1 (web finding + ssh success) is a breach, F2 (ssh success, no finding) is not, D2 (ssh failures only) is not. The flag is the Golden D1-vs-D2 distinction.
  - **ssh context scoped to `SSH_CONTEXT_KINDS`** (not all of an actor's events) — pulls the auth-side narrative without dragging benign web 200s into the story. `sudo_command` is excluded, so sudo events stay standalone (johndoe's is its own finding's evidence; deploy's appears nowhere).
  - **`ssh_connection_closed` → `phase=None`** — kept in the timeline as context so the session teardown is visible, but unlabeled so D1's arc ends at *success*, not an inflated *lateral*.
  - **`phase_of` knows rule names** — the one documented coupling (web recon/attempt split). brute_force_login splits on status (it spans attempt→success in one rule). Multi-rule events resolve to the highest-`PHASE_ORDER` phase (defensive — never happens; rules are orthogonal). Config-driven `phase:` hint deferred to README future-work.
  - tz-comparability **verified, not patched**: both parser helpers already emit tz-aware UTC, so a mixed timeline sorts cleanly; added a regression-lock test rather than touching the parser.
- **Tests:** `.venv/bin/python -m pytest -q` → **58 passed, 9 skipped** (9 = P4 E2E gate, still skipped). 18 new P3 + 40 P0/P1/P2.
- **Interim run:** `analyze.py` on the sample logs → 7 findings (unchanged) + **5 correlations**: 10.0.0.50 cross/breach high (attempt×8→success×2) · 203.0.113.5 cross high (recon×6→attempt) · 10.0.0.88 high (attempt×2) · johndoe high (lateral) · 172.16.0.20 medium (recon×6); silent on every benign actor.
- **Transcript exported to `docs/ai-history/`:** ☐ (user-controlled `/export`).
- **Plan archived to `docs/ai-history/`:** ☐ (end-of-session step).
- **Commit:** `feat(correlate):`, `test(correlate):`, `feat(cli):`, `docs(p3):`.

### 2026-05-30 — P2 detection
- **Phase / task:** P2 — config-driven detection engine + D1–D5 rules (detection only; correlation is P3, report is P4).
- **What changed:** New `detector.py`: frozen `Finding` (rule, severity, actor, description, timestamp, evidence events) + `load_rules` (validate, precompile regex, fail loud on unknown type), `_selected` (kind + `where` predicates: equality / `status_in`), and three evaluators — `apply_regex`, `apply_threshold` (sliding window, optional `distinct`), `apply_sequence` (N failures then a success). `detect` dispatches on `type`; `detect(events, [])` == []. Filled `rules.yaml` with six rules (D1 brute_force_login, D3 sqli_in_uri, D2 path_traversal + repeated_forbidden_access, D4 recon_path_scan, D5 sensitive_file_access). Wired `analyze.py` to collect events, load rules, run `detect`, print interim findings. New `tests/test_detector.py` (16 tests).
- **Golden coverage delta:** Detection D1–D5 ☑ (one positive per D; D3 asserts two payloads, D5 asserts severity=high). F1/F2/F4 ☑ (each asserts *no finding at all* for that actor). Engine: empty-ruleset, orthogonality (probing vs recon never both fire), config-drive (min_failures→99 kills D1 with no code change), regex/sequence/threshold unit tests.
- **Decisions / trade-offs:**
  - **D5 severity = high** (reviewer override of the plan's `medium`): escalate a password-hash-file read; the report's "why" carries the legit-admin-vs-insider nuance.
  - **SQLi pattern kept narrow** (`union select` / `drop table` — the two real payload families); honors "no speculative detections". Widening it is a one-line config change that must re-run the F1 test.
  - **`repeated_forbidden_access` as its own rule** = the configurable form of D2's preceding `/admin` probing; orthogonal to recon (403-only vs distinct 403/404) so the two never both fire on one IP, and it feeds the P3 attack story.
  - **No ssh detection rules in P2** — failed→accepted / `invalid user` are P3 correlation inputs, already tagged by the parser.
  - Engine is pure/deterministic: windows from event timestamps, no clock/network/random.
- **Tests:** `.venv/bin/python -m pytest -q` → **40 passed, 9 skipped** (9 = the P4 E2E gate, still skipped). 16 new P2 + 24 P0/P1.
- **Interim run:** `analyze.py` on the sample logs → 7 findings; fires 10.0.0.50 / 10.0.0.88 (×2) / 203.0.113.5 (×2) / 172.16.0.20 / johndoe; silent on 192.168.1.14 / deploy / 10.0.0.99.
- **Transcript exported to `docs/ai-history/`:** ☐ (user-controlled `/export`).
- **Plan archived to `docs/ai-history/`:** ☐ (end-of-session step).
- **Commit:** `feat(detect):`, `feat(rules):`, `test(detect):`, `feat(cli):`, `docs(p2):`.

### 2026-05-30 — P1 parsers
- **Phase / task:** P1 — Apache access + syslog auth line parsers (parsing only; detection is P2).
- **What changed:** New `parser.py`: frozen `Event` (source_file, line_no, raw_line, timestamp, kind, actor, fields) + mutable `ParseStats`; `parse_apache_line`, `parse_syslog_line`, `parse_line` (filename-agnostic dispatcher), lazy `iter_events`. `analyze.py` `main()` now drives `iter_events` per file and prints a per-file parse summary (still detects nothing). New `tests/test_parser.py`: table-driven A1–A7 (Apache) + B1–B7 (syslog), dispatch-disjointness, F3/blank/garbage negatives, integration over the real logs.
- **Golden coverage delta:** Parsing complete for all D1–D5 / F1–F4 lines (fields asserted by named cases); F3 malformed line skipped + counted, never raised. D/F *detection* still ☐ (P2).
- **Decisions / trade-offs:**
  - **Locale-independent month parsing (deviation from plan, reviewer-approved):** replaced `strptime("%b")` with an explicit English month-map in *both* parsers. Verified parsing succeeds under `LC_TIME=pl_PL.UTF-8`, where `%b` raises `ValueError` (`Jul`→`lip`); output byte-identical. This machine's OS locale is pl_PL, so the dependency was a live risk.
  - One normalized `Event` for both formats so P3 never reconciles two schemas; `actor` = source IP, or username when there is none (the D5 / sudo branch).
  - Timestamp helpers return `None` (→ counted skip) on a malformed timestamp instead of raising — extends the never-crash guarantee beyond the single F3 line.
  - Stated assumption: syslog has no year/timezone → assume **year 2025 + UTC** (module constant + docstring), matching the Apache `+0000`.
- **Tests:** `pytest -q` → **24 passed** in 0.02s (22 P1 + 2 P0 smoke).
- **Transcript exported to `docs/ai-history/`:** ☐ (user-controlled `/export`).
- **Plan archived to `docs/ai-history/p1-parsers.md`:** ☑.
- **Commit:** `feat(parser): …`, `test(parser): …`, `feat(cli): …`, `docs(p1): …`.

### 2026-05-30 — P0 scaffold
- **Phase / task:** P0 — setup & skeleton.
- **What changed:** Created `.gitignore`, `README.md` (5-section skeleton, placeholders only), `analyze.py` (argparse + 4 phase-tagged TODO stubs, no logic), `conftest.py` (empty, marks pytest rootdir so `import analyze` works from `tests/`), `requirements.txt` (`pytest==8.3.3`, `PyYAML==6.0.2`), `rules.yaml` (commented schema + `rules: []`), `tests/test_smoke.py` (entrypoint callable + `main()` returns 0 on sample logs).
- **Golden coverage delta:** None — no parser or detector yet. D1–D5 ☐ · F1–F4 ☐.
- **Decisions / trade-offs:**
  - Flat layout (run shape is `python analyze.py …` — a script, not an installable package; `src/` would be ceremony with no consumer).
  - Stubs live directly in `analyze.py` rather than a `varda/` package — package split is deferred to P1/P2 when modules actually grow.
  - Root-level empty `conftest.py` rather than `pytest.ini` / `pyproject.toml` — lightest way to make `import analyze` resolve from `tests/`.
- **Tests:** `pytest -q` → **2 passed** in 0.01s.
- **Transcript exported to `docs/ai-history/`:** ☐ (user-controlled `/export`).
- **Commit:** `chore: scaffold project skeleton`.

### (template)
- **Phase / task:**
- **What changed:** (files, what was built)
- **Golden coverage delta:** (which D/F items now have passing tests)
- **Decisions / trade-offs:**
- **Tests:** pytest result
- **Transcript exported to `docs/ai-history/`:** ☐
- **Commit:** message

## End-of-Session Cycle

Run in order before closing every session — do not skip:

1. **Tests green** — `pytest` passes (positive D-tests + negative F-tests for whatever this session touched).
2. **Update `CLAUDE.md`** — Current Status (phase, next task, Golden coverage checkboxes) + a new Session Log entry.
3. **Update `PROGRESS.md`** — tick the checkboxes for what was completed.
4. **Data hygiene** — confirm no real company data, names, URLs, or ticket prefixes anywhere. (Easy to forget; verify before any push.)
5. **Export transcript** — `/export` this session into `docs/ai-history/`. (This is part of the submission; easy to forget mid-flow.)
6. **Archive plan** — Copy the finalized plan from `.claude/plans/` into `docs/ai-history/` per phase (`.claude/` is gitignored).
7. **Commit** — one conventional commit per logical change, human-readable message stating *what* and *why* (e.g. `feat(detect): add brute-force rule with configurable threshold`, `test(detect): assert O'Brien query is not flagged as SQLi`). Commit locally; the human decides when to push.

If a step does not apply this session, say which one and why — do not silently skip it.

---

## AI Collaboration note (this is graded)

The conversation transcript shows *how* the work was done. Value lives in the moments where the human questions output, finds a hole, rejects a suggestion, and decides. Do not optimize the transcript to look clean — optimize the actual reasoning. The human is the judge; the models are advisors.

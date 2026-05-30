# CLAUDE.md — Working Protocol

> Read this file at the start of every session.
> This file steers how you build. It is also part of what the reviewer sees — keep it honest and precise.

---

## What we are building

A command-line tool (Python) that:
1. Ingests one or more log files (`webserver.log` — Apache access; `auth.log` — syslog).
2. Parses both line formats.
3. Detects security incidents via **configurable rules** (thresholds and patterns live in a YAML config, never hardcoded).
4. **Correlates** findings across files by source IP.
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
- **Correlation is required**, not optional — D1 and D2 appear in both files and must be linked by IP. Treat the correlation engine as a centerpiece, not an afterthought.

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

- **Mandatory baseline (build all of it):** parse both formats, all D-detections, F-traps handled, cross-file correlation by IP, rules in YAML, pytest (positive + negative), actionable report, README with decisions + trade-offs + ARCHITECTURE section + "future work / scaling" section.
- **Extras (only if time remains after baseline):** JSON output for pipelines, generator-based file reading for high volume, plugin-style rules. If not coded, these go into README "future work" as prose — not as half-finished code.
- The reviewer asked for an *evolving, high-volume, continuous* context: address it primarily in the README scaling section (streaming ingestion, time windows for time-based rules, dedup, alerting integration) plus generator-based reading in code. Do not build a streaming pipeline — that is overkill for the time budget.

---

## Current Status

> Living section — update at the end of every session.

- **Phase:** P2 done — next P3 cross-file correlation by IP.
- **Next concrete task:** P3 correlation — join web + auth findings by source IP into a per-IP attack story (recon → attempt → success), chronological. D1 link: web brute force + ssh failed→accepted (10.0.0.50). D2 link: web traversal/probing + ssh user enumeration (203.0.113.5). The parser already tags the ssh side (`ssh_auth_failure` / `ssh_auth_success`) as correlation inputs; P2 deliberately added no ssh detection rules.
- **Golden Dataset coverage:** Parsing complete — every D1–D5 / F1–F4 line tokenizes into a correct `Event` (tests A1–A7, B1–B7, F3 malformed skipped + counted). *Detection* D1–D5 ☑ · F1/F2/F4 ☑ (P2) — positive per D (D3 = two payloads, D5 = high), negative (no-finding) per F. Interim CLI = 7 findings; silent on 192.168.1.14 / deploy / 10.0.0.99. E2E gate still skipped until P4.
- **Blockers:** none.

## Session Log

> Append one entry per session, newest on top.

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

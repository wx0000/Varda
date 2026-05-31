# PROGRESS.md — build checklist & schedule

> Cross off as you go. Deadline: **Sunday 17:00**. Saturday evening is the safety buffer so Sunday is polish, not firefighting.

---

## Remember while building

- **Question every generation.** Don't accept a diff blind. After Claude Code writes a rule/parser: read it, ask one probing question, pull a test. Useful prompts: *"which log lines does this fire on / not fire on?"*, *"prove with a test that O'Brien is not flagged"*, *"where does this crash on malformed input?"*, *"give me 3 inputs that break this"*, *"what's the weakest part here?"*
- **Catch sycophancy.** If you push back and it instantly flips, ask *"are you agreeing because I'm right, or because I pushed?"* Make it defend or concede with a reason.
- **Demand proof, not assertion.** Replace "looks good" with "prove it with a test."
- **Hygiene.** Public repo from the first push — assume everything is visible. No real employer data, names, URLs, or ticket prefixes anywhere.
- **Transcript.** `/export` every Claude Code session into `docs/ai-history/`. It's part of the submission — easy to forget mid-flow.
- **Commit per logical step**, conventional + human-readable message. Never commit failing tests.
- **Bounded creativity.** 1–2 sharp creative moves done well beat five half-baked ones. The correlation engine and the "attack story" output are where creativity lands.

---

## Phases (tie each to the Golden Dataset in CLAUDE.md)

### P0 — Setup & skeleton  *(tonight)*
- [x] Repo created, opened in VS Code, two Claude Code terminals running, `claude` tested on the repo
- [x] `CLAUDE.md` + `PROGRESS.md` at repo root
- [x] Project structure scaffolded (layout justified briefly)
- [x] `analyze.py` CLI entrypoint — argument parsing only, logic stubbed with TODOs
- [x] `rules.yaml` stub (commented structure, no real rules yet)
- [x] `tests/` dir + one placeholder test that imports the entrypoint and passes
- [x] README skeleton (Overview · How to run · Architecture · Design decisions · Future work/scaling)
- [x] `.gitignore` (python), deps pinned
- [x] Commit: `chore: scaffold project skeleton`

### P1 — Parsers
- [x] Apache access-log line parser (webserver.log)
- [x] Syslog auth-log line parser (auth.log)
- [x] **F3** — malformed line handled: skip + count, never crash
- [x] Table-driven tests for both parsers (incl. the malformed line)

### P2 — Detection rules + YAML config
- [x] Thresholds/patterns/severities live in `rules.yaml`, not hardcoded
- [x] **D1** brute force on `/login` (web side: N×401 then 200)
- [x] **D3** SQL injection (`UNION SELECT`, `DROP TABLE`)
- [x] **D2** path traversal (`/etc/passwd`) + `/admin` probing (web side)
- [x] **D4** recon scan (path burst within ~1s)
- [x] **D5** sensitive-file access (`cat /etc/shadow`)
- [x] **F1** — O'Brien apostrophe NOT flagged as SQLi  *(negative test)*
- [x] **F4** — 429 distinguished from 401 brute force  *(negative test)*
- [x] Positive test per D-item, negative test per F-item

### P3 — Cross-file correlation
- [x] Correlate findings by actor (source IP, or username for `sudo`) across web + auth
- [x] **D1** linked (web brute force + ssh failed→accepted)
- [x] **D2** linked (web traversal + ssh user enumeration)
- [x] "Attack story" per IP (recon → attempt → success → lateral), in chronological order

### P4 — Report / actionable output
- [x] Grouped by IP/incident, sorted by severity
- [x] Each finding: what · where · when · why (rule + evidence line) · severity
- [x] **F2** — "why NOT flagged" visible for deploy (legit admin) and O'Brien
- [x] Output reads cleanly without going back to raw logs

### P5 — README + ARCHITECTURE + scaling
- [x] How to run (exact command)
- [x] Design decisions + trade-offs (the thinking, not just "how to run")
- [x] ARCHITECTURE: components, data flow, `rules.yaml` schema, known limitations
- [x] Future work / scaling: streaming ingestion, time windows for time-based rules, dedup, alerting integration (prose, not code)
- [ ] (optional) one-line methodology note referencing your own QA tooling discipline

### P7 — Final & submit

**Hardening shipped this phase (robustness + CI/SIEM surface):**
- [x] Tolerant UTF-8 decoding (`errors=replace`) — non-UTF-8 bytes never abort a run
- [x] Graceful I/O / config errors + meaningful exit codes (`0` clean · `1` incidents · `2` input/config error)
- [x] `--format json` output for CI/SIEM consumers (additive; default text output byte-identical; shares the `Correlation` / `ResolvedDismissal` model)

**Submission closeout:**
- [x] Full `pytest` green (all D-positives + all F-negatives + malformed) — **78 passed, 0 skipped**
- [x] Data hygiene pass (no real employer data anywhere; `NOTES.md` gitignored, the verification note kept outside the repo)
- [ ] `/export` all Claude Code sessions → `docs/ai-history/` + a tiny index (planning / build)
- [x] Repo public since the first push at P0 (not a P7 step — just confirm it is still public before sending the link)
- [ ] Final read-through of README
- [ ] Email sent to recruiter with the repo link
- [ ] **Clean-machine install check.** On a second machine (or a fresh clone
      in a clean virtualenv), follow the README install section verbatim —
      nothing from memory, nothing already on PATH. Definition of done:
      - `git clone` + the documented install steps succeed with zero manual fixes.
      - `python analyze.py sample-logs/webserver.log sample-logs/auth.log`
        runs and prints the report.
      - `pytest` → green.
      If any step needs an undocumented fix, the README is wrong, not the
      machine — fix the README, not your shell. (Independent reproduction is
      the validation discipline: don't trust that it "works on my box.")

---

## Block schedule (time-boxed — adjust to reality, no pressure)

**Tonight (Sat ~01:50 → ~02:45):** P0 setup + skeleton via Claude Code, commit. Then sleep.

**Saturday (from ~09:00):**
- 09:00–11:00 — P1 parsers + tests
- 11:00–13:00 — P2 detection rules + YAML + F1/F4 traps + tests
- *(break for the dinner — ~2–3.5h)*
- 16:30–18:30 — P3 correlation + attack story
- 18:30–20:30 — P4 report/output + "why not flagged"
- 20:30–22:30 — buffer: catch up / polish / start README
- *(optional late)* — begin P5 if energy holds

**Sunday (10:00 → 17:00):**
- 10:00–12:00 — P5 README + ARCHITECTURE + scaling
- *(lunch)*
- 14:00–15:30 — P7 final: full test pass, hygiene, export transcripts + index
- 15:30–16:30 — make repo public, final read, send email
- **16:30–17:00 — hard-stop buffer.** Nothing new after 16:30.

---

## Tonight's exact next steps

1. Paste `project-instructions.md` into this Claude.ai project's settings.
2. Create a fresh repo, open in VS Code, drop `CLAUDE.md` + `PROGRESS.md` at root.
3. Start Claude Code in the repo terminal. Paste the **scaffold prompt** (in chat) to build P0.
4. Review its plan → YES → let it scaffold → commit → sleep.
